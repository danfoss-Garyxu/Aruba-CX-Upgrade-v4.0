"""Load and strictly validate inventory.yaml (shared) and stepN_xxx.yaml (step settings).

Unknown keys, wrong types, and empty device entries are hard errors, so a bad indent or typo is not ignored.
It supports:
  1. Match the .swi file name and SHA256 from the inventory.yaml images table by version (a model or hop may override a field),
     and check that the version embedded in the file name matches the configured version, so a changed version cannot keep an old SHA256.
  2. Paste a quoted Windows 11 "Copy as path" value straight into a path field.
"""
from __future__ import annotations

import copy
import getpass
import ipaddress
import os
import re
from pathlib import Path

import urllib3
import yaml

from .common import BASE_DIR, ConfigError, Device, norm_version, ver_tuple

DEFAULT_CONNECTION = {
    "ssh_port": 22,
    "https_port": 443,
    "verify_ssl": False,
    "use_proxy": False,
    "api_version": "auto",
    "request_timeout": 30,
    "max_workers": 10,
    "log_dir": "logs",
    "report_dir": "reports",
    "backup_dir": "backups",
}
INVENTORY_KEYS = {"target_version", "min_source_version", "min_rest_source_version", "local_path",
                  "allow_central_connected", "allow_vsf_member_missing", "cpu_warn_percent",
                  "connection", "credentials", "images", "models", "devices"}
CREDENTIAL_KEYS = {"username", "password", "password_env"}
IMAGE_KEYS = {"file", "sha256", "local_path", "url"}
MODEL_KEYS = IMAGE_KEYS | {"part_numbers", "target_version", "min_source_version", "image_family", "hops"}
HOP_KEYS = IMAGE_KEYS | {"version", "below"}
DEVICE_KEYS = {"ip", "ips", "model", "username", "password", "wave"}
# 6300F/6300M/6300L share the 6400-6300 image and hops; 6200F/6200M share the 6200 image and hops (case-insensitive).
_MODEL_ALIAS = {
    "6300F": "6300",
    "6300M": "6300",
    "6300L": "6300",
    "6200F": "6200",
    "6200M": "6200",
}
_IMAGE_PLATFORM = {"6300": "6400-6300", "6200": "6200"}


def canonical_model(name: str) -> str:
    """Map 6300F/6300M/6300L to 6300 and 6200F/6200M to 6200 (case-insensitive). An empty string stays empty."""
    text = str(name or "").strip()
    return _MODEL_ALIAS.get(text.upper(), text)


SFTP_KEYS = {"host", "port", "username", "password", "password_env", "key_file", "remote_dir", "strict_host_key"}

# Quoted Windows 11 "Copy as path" values on path fields:
# Both block style (local_path: "C:\...") and flow style (- {version: ..., local_path: "C:\..."}) are accepted.
_PATH_KEY_SET = frozenset({
    "local_path", "key_file", "log_dir", "report_dir", "backup_dir", "image_cache_dir", "baseline_report",
})
_PATH_KEYS = "|".join(sorted(_PATH_KEY_SET))
_WIN_PATH_RE = re.compile(r'(?<![\w-])((?:' + _PATH_KEYS + r')\s*:\s*)"([^"\r\n]*\\[^"\r\n]*)"')
_ALREADY_ESCAPED_RE = re.compile(r"^(?:[^\\]|\\\\)+$")
# Extract the version from an Aruba .swi file name. Underscores and dots are both accepted
# (AOS-CX_6400-6300_10_16_1060.swi / ArubaOS-CX_6200_10.10.1181.swi -> 10.16.1060 / 10.10.1181)
_SWI_VER_RE = re.compile(r"(?<!\d)(\d{2})[._](\d{1,2})[._](\d{3,4})(?!\d)")
# Platform part of an image file name (ArubaOS-CX_6200_10_10_1181.swi -> 6200, AOS-CX_6400-6300_10_16_1060.swi -> 6400-6300)
_SWI_PLAT_RE = re.compile(r"^(?:ArubaOS-CX|AOS-CX)_(\d{4}(?:-\d{4})?)_", re.I)


def _preprocess_win_paths(raw_yaml: str) -> str:
    """Turn an unescaped quoted Windows path into a YAML single-quoted literal. Paths already escaped with double backslashes are left alone."""
    def repl(m):
        if _ALREADY_ESCAPED_RE.match(m.group(2)):
            return m.group(0)
        return f"{m.group(1)}'{m.group(2).replace(chr(39), chr(39) * 2)}'"
    return _WIN_PATH_RE.sub(repl, raw_yaml)


def clean_path_str(where: str, val) -> str:
    """Validate a path string: reject booleans and complex types, strip whitespace and a wrapping pair of quotes (Windows paths contain no quotes)."""
    if val is None:
        return ""
    if isinstance(val, bool) or not isinstance(val, (str, int, float)):
        raise ConfigError(f"{where} must be a path string, got {val!r}")
    s = str(val).strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        s = s[1:-1].strip()
    return s


def resolve_path(p: str | Path, *, prefer_cwd: bool = False) -> Path:
    if isinstance(p, str):
        p = clean_path_str("path", p)
    p = Path(p).expanduser()
    if p.is_absolute():
        return p
    # Explicit CLI flags prefer cwd; relative paths inside YAML (e.g. local_path: "..") prefer BASE_DIR next to the scripts
    if prefer_cwd:
        return (Path.cwd() / p) if (Path.cwd() / p).exists() else BASE_DIR / p
    return (BASE_DIR / p) if (BASE_DIR / p).exists() else Path.cwd() / p


class _UniqueKeyLoader(yaml.SafeLoader):
    def flatten_mapping(self, node):
        seen = set()
        for key_node, _ in node.value:
            if not isinstance(key_node, yaml.ScalarNode):
                continue
            key = "<<" if key_node.tag == "tag:yaml.org,2002:merge" else self.construct_object(key_node)
            if key in seen:
                raise ConfigError(f"duplicate YAML key {key!r} on line {key_node.start_mark.line + 1}")
            seen.add(key)
        super().flatten_mapping(node)


def load_yaml(path: Path) -> dict:
    if not path.is_file():
        raise ConfigError(f"config file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = yaml.load(_preprocess_win_paths(raw), Loader=_UniqueKeyLoader) or {}
    except ConfigError as e:
        raise ConfigError(f"{path.name}: {e}") from e
    except yaml.YAMLError as e:
        hint = ""
        if "double-quoted" in str(e) or "escape" in str(e):
            hint = (" | hint: a quoted Windows path is rewritten only on local_path / key_file / *_dir / baseline_report; "
                    "for other fields use single quotes 'C:\\...' or write \\ as \\\\")
        raise ConfigError(f"YAML syntax error {path.name}: {e}{hint}")
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name} top level must be a mapping")
    return data


def check_keys(where: str, data, allowed: set):
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a mapping, got {type(data).__name__}")
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(f"{where} has unsupported keys {sorted(unknown)}; allowed: {sorted(allowed)}")
    return data


def as_int(where: str, value, minimum: int = 0) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{where} must be an integer, got boolean {value}")
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise ConfigError(f"{where} must be an integer, got {value!r}")
    if n < minimum:
        raise ConfigError(f"{where} must not be below {minimum}, got {n}")
    return n


def as_bool(where: str, value) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be true/false, got {value!r}")
    return value


def coerce_like(where: str, data: dict, defaults: dict) -> dict:
    """
    Coerce values to the default type: int fields must be integers (>=0), bool fields must be true/false,
    string fields must not be booleans. An empty value is kept only when the default is "" (and for baseline_report);
    other strings cannot be empty. All path fields run through clean_path_str.
    """
    for k, default in defaults.items():
        if k not in data:
            continue
        if isinstance(default, bool):
            data[k] = as_bool(f"{where}.{k}", data[k])
        elif isinstance(default, int):
            data[k] = as_int(f"{where}.{k}", data[k])
        elif isinstance(default, str):
            v = data[k]
            if isinstance(v, bool):
                raise ConfigError(f"{where}.{k} must be a string, got boolean {v}")
            if v is None:
                if default == "" or k == "baseline_report":
                    data[k] = ""
                    continue
                raise ConfigError(f"{where}.{k} must not be empty")
            if not isinstance(v, (str, int, float)):
                raise ConfigError(f"{where}.{k} must be a string, got {type(v).__name__}")
            cleaned = clean_path_str(f"{where}.{k}", v) if k in _PATH_KEY_SET else str(v).strip()
            if not cleaned and default != "" and k != "baseline_report":
                raise ConfigError(f"{where}.{k} must not be empty")
            data[k] = cleaned
    return data


def expand_ips(entry: dict) -> list[str]:
    ips = entry.get("ips")
    if ips is not None and not isinstance(ips, list):
        raise ConfigError(f"devices[].ips must be a list, for example ips: [\"10.1.1.30-35\"]; got: {ips!r}")
    raw = ([entry["ip"]] if entry.get("ip") else []) + list(ips or [])
    out = []
    for v in raw:
        if isinstance(v, bool):
            raise ConfigError(f"invalid IP or range: {v!r}")
        v = str(v).strip()
        try:
            if "-" in v:
                a, b = (x.strip() for x in v.split("-", 1))
                start = ipaddress.IPv4Address(a)
                end = ipaddress.IPv4Address(b if "." in b else ".".join(a.split(".")[:3] + [b]))
                if end < start or int(end) - int(start) > 255:
                    raise ValueError
                out += [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
            else:
                out.append(str(ipaddress.ip_address(v)))
        except ValueError:
            raise ConfigError(f"invalid IP or range: {v!r}") from None
    if not out:
        raise ConfigError("device entry has no ip/ips")
    return out


def resolve_secret(value, env_name: str, prompt: str) -> str:
    if value:
        return str(value)
    if env_name and os.environ.get(env_name):
        return os.environ[env_name]
    try:
        return getpass.getpass(prompt)
    except EOFError:
        raise ConfigError(f"password not provided and stdin is non-interactive (or set {env_name})") from None


def swi_filename_version(filename: str) -> str:
    """Extract the version from an image file name (ArubaOS-CX_6400-6300_10_13_1090.swi -> '10.13.1090'). Return '' when there is none."""
    m = _SWI_VER_RE.search(filename or "")
    return f"{int(m.group(1))}.{int(m.group(2)):02d}.{m.group(3)}" if m else ""


def swi_filename_platform(filename: str) -> str:
    """Extract the platform part of an image file name ('6200' / '6400-6300'). Return '' when there is none."""
    m = _SWI_PLAT_RE.match(Path(filename or "").name)
    return m.group(1) if m else ""


def _parse_image_fields(where: str, d: dict) -> dict:
    img = {}
    for k in IMAGE_KEYS:
        v = d.get(k)
        if k == "local_path":
            img[k] = clean_path_str(f"{where}.local_path", v)
        else:
            if isinstance(v, bool):
                raise ConfigError(f"{where}.{k} must be a string, got boolean {v}")
            img[k] = str(v or "").strip()
    if img["sha256"] and not re.fullmatch(r"[0-9a-fA-F]{64}", img["sha256"]):
        raise ConfigError(f"{where}.sha256 must be a 64-hex SHA256: {img['sha256']!r}")
    img["sha256"] = img["sha256"].lower()
    return img


def _resolve_version_image(where: str, version: str, raw_dict: dict, images_map: dict[tuple, dict]) -> dict:
    """
    Resolve file / sha256 / local_path / url for the configured version:
      1. Start from inventory.yaml images[version], matched by ver_tuple(version)
      2. A non-empty field on the model or hop overrides that field
      3. The final name must be a .swi, and a version embedded in the name (for example 10_13_1090) must match the configured version.
    """
    override = _parse_image_fields(where, raw_dict)
    base = images_map.get(ver_tuple(version))
    if base:
        merged = {k: (override[k] if override[k] else base[k]) for k in IMAGE_KEYS}
    else:
        merged = override
    if not merged["file"]:
        known = ", ".join(v["version"] for _, v in sorted(images_map.items())) if images_map else "(no images table)"
        raise ConfigError(
            f"{where}: version {version} has no image or SHA256 in inventory.yaml images "
            f"(configured versions: {known}), and file is not set under {where} "
        )
    if not merged["file"].lower().endswith(".swi"):
        raise ConfigError(f"{where}.file must be a .swi file name: {merged['file']!r}")
    fver = swi_filename_version(merged["file"])
    if fver and ver_tuple(fver) != ver_tuple(version):
        raise ConfigError(
            f"{where}: configured version ({version}) does not match image file {merged['file']!r} embedded version ({fver}) , "
            f"check version, or set the image and SHA256 for that version in images"
        )
    if merged["local_path"]:
        lp_name = Path(merged["local_path"]).name
        if lp_name.lower().endswith(".swi"):
            lp_ver = swi_filename_version(lp_name)
            if lp_ver and ver_tuple(lp_ver) != ver_tuple(version):
                raise ConfigError(
                    f"{where}.local_path ({lp_name}) version ({lp_ver}) does not match target version ({version})"
                )
    merged["version"] = version
    return merged


def load_inventory(path: Path, *, limit: str | None = None) -> tuple[dict, list[Device]]:
    inv = check_keys(path.name, load_yaml(path), INVENTORY_KEYS)
    inv["local_path"] = clean_path_str("inventory.local_path", inv.get("local_path"))
    conn = dict(DEFAULT_CONNECTION)
    conn.update(coerce_like("connection", dict(check_keys("connection", inv.get("connection"), set(DEFAULT_CONNECTION))),
                            DEFAULT_CONNECTION))
    conn["max_workers"] = max(1, min(20, conn["max_workers"]))
    for k in ("ssh_port", "https_port", "request_timeout"):
        if conn[k] < 1:
            raise ConfigError(f"connection.{k} must be >= 1")
    for k in ("ssh_port", "https_port"):
        if conn[k] > 65535:
            raise ConfigError(f"connection.{k} must not be above 65535, got {conn[k]}")
    if conn["api_version"] != "auto" and not re.fullmatch(r"v10\.(?:0[4-9]|1\d)", conn["api_version"]):
        raise ConfigError(f"connection.api_version is not supported: {conn['api_version']!r} (use auto, or v10.04 through v10.16)")
    if not conn["verify_ssl"]:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    inv["connection"] = conn
    for k in ("allow_central_connected", "allow_vsf_member_missing"):
        if k in inv:
            inv[k] = as_bool(k, inv[k])
    if "cpu_warn_percent" in inv:
        inv["cpu_warn_percent"] = as_int("cpu_warn_percent", inv["cpu_warn_percent"])

    if isinstance(inv.get("target_version"), bool) or not norm_version(inv.get("target_version")):
        raise ConfigError("inventory.yaml has no valid target_version")
    inv["target_version"] = norm_version(inv["target_version"])

    # Minimum REST source version (optional). Omitted means 10.05.0. Allowed values are 10.04 through 10.07.
    if inv.get("min_rest_source_version"):
        raw_mrsv = str(inv["min_rest_source_version"]).strip()
        # A two-part value such as "10.05" is accepted. norm_version expects three parts, so ".0" is appended
        mrsv = norm_version(raw_mrsv) or norm_version(f"{raw_mrsv}.0")
        if not mrsv:
            raise ConfigError(f"min_rest_source_version is invalid: {inv['min_rest_source_version']!r}")
        if ver_tuple(mrsv) < (10, 4, 0) or ver_tuple(mrsv) > (10, 7, 0):
            raise ConfigError("min_rest_source_version must be 10.04 through 10.07 (the built-in floor is 10.05.0)")
        inv["min_rest_source_version"] = mrsv
    else:
        inv["min_rest_source_version"] = "10.05.0"

    # Parse top-level images. Two layouts are accepted:
    #   1. Grouped by image family (preferred; the same version is a different image per platform): images: { "6400-6300": {"10.16.1060": {...}}, "6200": {...} }
    #   2. Flat by version (legacy, treated as the "" family): images: { "10.16.1060": {file: ...} }
    raw_images = inv.get("images")
    images_by_family: dict[str, dict[tuple, dict]] = {}
    images_out: dict = {}
    if raw_images is not None:
        if not isinstance(raw_images, dict):
            raise ConfigError("inventory.yaml images must be a mapping")

        def _is_version_map(d: dict) -> bool:
            return bool(d) and all(not isinstance(k, bool) and norm_version(k) for k in d)

        families = {"": raw_images} if _is_version_map(raw_images) else raw_images
        for family, ver_map in families.items():
            fam = str(family).strip()
            if not isinstance(ver_map, dict) or not _is_version_map(ver_map):
                raise ConfigError(f"images[{family!r}] must map a version to {{file, sha256, ...}}")
            by_tuple: dict[tuple, dict] = {}
            out_fam: dict[str, dict] = {}
            for raw_ver, img_cfg in ver_map.items():
                ver = norm_version(raw_ver)
                vt = ver_tuple(ver)
                if vt in by_tuple:
                    raise ConfigError(f"images[{fam or 'default'}] duplicate version: {ver}")
                img_dict = check_keys(f"images[{fam}][{ver}]", img_cfg, IMAGE_KEYS)
                parsed = _resolve_version_image(f"images[{fam}][{ver}]", ver, img_dict, {})
                plat = swi_filename_platform(parsed["file"])
                if re.fullmatch(r"\d{4}(?:-\d{4})?", fam) and plat and plat != fam:
                    raise ConfigError(f"images[{fam}][{ver}]: image {parsed['file']!r} is for platform {plat}, "
                                      f"not the {fam} group (the wrong platform image would be pushed to the switch)")
                by_tuple[vt] = parsed
                out_fam[ver] = parsed
            images_by_family[fam] = by_tuple
            images_out[fam] = out_fam
    inv["images"] = images_out

    def _family_map(where: str, family) -> dict[tuple, dict]:
        """image_family selects the image group. If omitted and there is exactly one group, that group is used; otherwise it must be set."""
        fam = str(family or "").strip()
        if fam:
            if fam not in images_by_family:
                raise ConfigError(f"{where}.image_family {fam!r} is not defined in images (have: {sorted(images_by_family)})")
            return images_by_family[fam]
        if len(images_by_family) == 1:
            return next(iter(images_by_family.values()))
        if "" in images_by_family:
            return images_by_family[""]
        if images_by_family:
            raise ConfigError(f"{where} image_family is not set, and images has more than one family {sorted(images_by_family)}")
        return {}

    raw_models = inv.get("models")
    if not isinstance(raw_models, dict) or not raw_models:
        raise ConfigError("inventory.yaml models must be a non-empty mapping, for example models: {6300: {...}}")
    models = dict(raw_models)
    seen_pns: dict[str, str] = {}
    for name, prof in models.items():
        canon_name = canonical_model(name)
        prof = dict(check_keys(f"models.{name}", prof, MODEL_KEYS))
        pns = prof.get("part_numbers")
        if not isinstance(pns, list) or not pns:
            raise ConfigError(f"models.{name}.part_numbers must be a non-empty list")
        norm_pns = []
        for p in pns:
            if isinstance(p, bool) or not str(p or "").strip():
                raise ConfigError(f"models.{name}.part_numbers has an invalid part number: {p!r}")
            pn = str(p).strip().upper()
            if pn in seen_pns and seen_pns[pn] != canon_name:
                raise ConfigError(f"part number {pn} is listed under both {seen_pns[pn]} and {name} ")
            seen_pns[pn] = canon_name
            norm_pns.append(pn)
        if isinstance(prof.get("target_version"), bool):
            raise ConfigError(f"models.{name}.target_version must be a version string")
        model_target = norm_version(prof.get("target_version") or inv["target_version"])
        if not model_target:
            raise ConfigError(f"models.{name}.target_version is invalid")
        family_map = _family_map(f"models.{name}", prof.get("image_family"))
        out = {"part_numbers": norm_pns,
               "image": _resolve_version_image(f"models.{name}", model_target, prof, family_map),
               "target_version": model_target,
               "min_source_version": norm_version(prof.get("min_source_version") or inv.get("min_source_version")),
               "hops": []}
        hops = prof.get("hops") or []
        if not isinstance(hops, list):
            raise ConfigError(f"models.{name}.hops must be a list")
        for i, h in enumerate(hops):
            h = check_keys(f"models.{name}.hops[{i}]", h, HOP_KEYS)
            if isinstance(h.get("version"), bool) or isinstance(h.get("below"), bool):
                raise ConfigError(f"models.{name}.hops[{i}] version/below must be version strings")
            version, below = norm_version(h.get("version")), norm_version(h.get("below"))
            if not version or not below:
                raise ConfigError(f"models.{name}.hops[{i}] needs a valid version and below")
            out["hops"].append({
                "version": version,
                "below": below,
                "image": _resolve_version_image(f"models.{name}.hops[{i}]", version, h, family_map),
            })
        family = _IMAGE_PLATFORM.get(canon_name)
        if family:
            for img in [out["image"], *(h["image"] for h in out["hops"])]:
                platform = swi_filename_platform(img["file"])
                if platform != family:
                    raise ConfigError(f"models.{name} version {img['version']} requires a canonical {family} filename, "
                                      f"got {img['file']!r} (platform {platform or 'unknown'})")
                for key in ("local_path", "url"):
                    source = img[key].split("?", 1)[0].split("#", 1)[0]
                    source_platform = swi_filename_platform(source) if source.lower().endswith(".swi") else ""
                    if source_platform and source_platform != family:
                        raise ConfigError(f"models.{name} version {img['version']}: {key} points to {source_platform}, expected {family}")
        out["hops"].sort(key=lambda x: ver_tuple(x["version"]))
        models[name] = out
    merged: dict = {}
    for name, prof in models.items():
        key = canonical_model(name)
        current = merged.get(key)
        if current is None:
            merged[key] = prof
            continue
        def _plan(item):
            return (item["image"]["file"], item["image"]["sha256"], item["target_version"],
                    tuple((h["version"], h["below"], h["image"]["file"], h["image"]["sha256"]) for h in item["hops"]))
        if _plan(current) != _plan(prof):
            raise ConfigError(f"models.{name} and {key} do not share the same image or hops, so they cannot be one platform")
        current["part_numbers"] = list(dict.fromkeys(current["part_numbers"] + prof["part_numbers"]))
    inv["models"] = merged

    cred = check_keys("credentials", inv.get("credentials"), CREDENTIAL_KEYS)
    for ck in CREDENTIAL_KEYS:
        if ck in cred and isinstance(cred[ck], bool):
            raise ConfigError(f"credentials.{ck} must be a string, got boolean {cred[ck]}")
    raw_devices, seen = [], set()
    entries = inv.get("devices") or []
    if not isinstance(entries, list):
        raise ConfigError("devices must be a list")
    for entry in entries:
        entry = check_keys("devices[]", entry, DEVICE_KEYS)
        for dk in ("model", "username", "password"):
            if dk in entry and isinstance(entry[dk], bool):
                raise ConfigError(f"devices[].{dk} must be a string, got boolean {entry[dk]}")
        model = canonical_model(entry.get("model") or "")
        if model and model not in inv["models"]:
            raise ConfigError(f"devices[].model '{model}' is not defined in models")
        wave = as_int(f"devices[{entry.get('ip') or entry.get('ips')}].wave", entry["wave"], 1) \
            if entry.get("wave") is not None else 1
        entry_user = str(entry.get("username") or "").strip()
        entry_pw = entry.get("password")
        for ip in expand_ips(entry):
            if ip in seen:
                raise ConfigError(f"duplicate device IP: {ip}")
            seen.add(ip)
            raw_devices.append((ip, model, entry_user, entry_pw, wave))
    if not raw_devices:
        raise ConfigError("inventory.yaml has no devices")

    # Validate --limit before prompting for credentials so an invalid IP aborts immediately
    if limit is not None:
        keep = {x.strip() for x in limit.split(",")}
        if "" in keep:
            raise ConfigError("--limit must not be empty or contain empty entries; no devices contacted")
        missing = keep - seen
        if missing:
            raise ConfigError("IPs in --limit missing from inventory: " + ", ".join(sorted(missing)) + "; no devices contacted")
        raw_devices = [d for d in raw_devices if d[0] in keep]

    username = str(cred.get("username") or "").strip()
    if any(not d[2] for d in raw_devices):
        if not username:
            try:
                username = input("Switch username (RADIUS account):  ").strip()
            except EOFError:
                raise ConfigError("credentials.username is empty and stdin is non-interactive") from None
        if not username:
            raise ConfigError("switch username must not be empty")

    password = None
    per_user_pw: dict[str, str] = {}
    devices = []
    for ip, model, entry_user, entry_pw, wave in raw_devices:
        dev_user = entry_user or username
        if entry_pw:
            pw = str(entry_pw)
        elif not entry_user or dev_user == username:
            if password is None:
                password = resolve_secret(cred.get("password"), cred.get("password_env", "ARUBA_CX_PASSWORD"),
                                          f"Switch account {username} password: ")
            pw = password
        else:
            if dev_user not in per_user_pw:
                per_user_pw[dev_user] = resolve_secret("", "", f"Device account {dev_user} password: ")
            pw = per_user_pw[dev_user]
        devices.append(Device(ip=ip, model=model, username=dev_user, password=pw, wave=wave))
    return inv, devices


def load_step(path: Path, defaults: dict, extra_sections: dict | None = None) -> dict:
    """
    A step YAML may contain only settings (plus sections declared in extra_sections, such as sftp for step2).
    settings are merged with the script defaults. Any unknown top-level or nested key is an error.
    The sftp section, or any of its fields, may be empty when uploading from local_path.
    """
    extra_sections = extra_sections or {}
    step = check_keys(path.name, load_yaml(path), {"settings"} | set(extra_sections))
    st = copy.deepcopy(defaults)
    st.update(coerce_like(f"{path.name} settings",
                          dict(check_keys(f"{path.name} settings", step.get("settings"), set(defaults))), defaults))
    step["settings"] = st
    for sec, keys in extra_sections.items():
        sec_data = dict(check_keys(f"{path.name} {sec}", step.get(sec), keys))
        if sec == "sftp":
            if sec_data.get("port") in (None, ""):
                sec_data.pop("port", None)
            elif "port" in sec_data:
                p = as_int(f"{path.name} sftp.port", sec_data["port"], 1)
                if p > 65535:
                    raise ConfigError(f"{path.name} sftp.port must not be above 65535, got {p}")
                sec_data["port"] = p
            if "strict_host_key" in sec_data and sec_data["strict_host_key"] is not None:
                sec_data["strict_host_key"] = as_bool(f"{path.name} sftp.strict_host_key", sec_data["strict_host_key"])
            if "key_file" in sec_data:
                sec_data["key_file"] = clean_path_str(f"{path.name} sftp.key_file", sec_data["key_file"])
            for sk in ("host", "username", "password", "password_env", "remote_dir"):
                if sk in sec_data:
                    if isinstance(sec_data[sk], bool):
                        raise ConfigError(f"{path.name} sftp.{sk} must be a string, got boolean {sec_data[sk]}")
                    sec_data[sk] = "" if sec_data[sk] is None else str(sec_data[sk]).strip()
            if sec_data.get("host") and re.search(r"[\s;&|`$<>]", sec_data["host"]):
                raise ConfigError(f"{path.name} sftp.host contains illegal characters: {sec_data['host']!r}")
        elif "port" in sec_data:
            sec_data["port"] = as_int(f"{path.name} {sec}.port", sec_data["port"], 1)
        step[sec] = sec_data
    return step
