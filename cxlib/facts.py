"""Collect, parse, and assess device facts (read-only)."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote, unquote

from .common import PARTITIONS, Blocked, Result, StepError, norm_version, ver_tuple

HTTPS_AUTH_PREFIX = "aaa authentication login https-server"
RW_CMD = "https-server rest access-mode read-write"
RO_CMD = "https-server rest access-mode read-only"
# Same allow-list as cxlib/ssh.py. Both newly planned https-server lines and rollback lines must match it.
# Per HPE AOS-CX Security Guide: 'group' accepts one or more server-group names (e.g. group rg1 rg2 radius local).
_HTTPS_LINE_RE = re.compile(
    r"aaa authentication login https-server( (group( (?!(?:group|radius|tacacs|local|none)(?:\s|$))[\w.-]+)+|radius|tacacs|local|none))+"
)
VSF_READY_STATUS = {"conductor", "standby", "member", "master", "commander"}
CHASSIS_NOT_READY = {"absent", "empty", "not_present", "notpresent", "initializing", "booting", "down", "failed", "offline"}
VSF_REST_NOT_READY = {
    "not_present", "notpresent", "not_ready", "notready", "missing", "absent", "booting", "initializing",
    "join_in_progress", "in_progress", "downloading", "version_mismatch", "mismatch", "incompatible_os",
    "communication_failure", "in_other_fragment", "hw_failure", "unsupported", "unknown",
    "down", "failed", "offline", "error", "shutdown",
}
# Platforms with VSF support (system/vsf_members); non-VSF models (such as 6400/8325) return HTTP 404 there
VSF_PLATFORMS = frozenset({"6200", "6300"})
# A single leading space is still treated as a top-level command (copy/paste leftover).
TOP_KEYWORDS = ("interface ", "vlan ", "vsf ", "aaa ", "https-server ", "router ", "vrf ", "hostname ",
                "aruba-central", "hpe-anw-central", "configuration-lockout ")


# --------------------------------------------------------------------------- #
# CLI output parsers
# --------------------------------------------------------------------------- #
def _kv(out: str) -> dict:
    d = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            d.setdefault(k.strip().lower(), v.strip())
    return d


def parse_show_system(out: str) -> dict:
    d = _kv(out)
    product = d.get("product name", "")
    # Prefer standard 6-char HPE SKUs (e.g. JL665A / R8S89A / S0E91A / JL724B), avoiding descriptive tokens like 'Pwr2Prt' or 'SFP56'
    m_pn = (re.search(r"\b(?:[A-Z]{2}\d{3}[A-Z]|[A-Z]\d[A-Z]\d{2}[A-Z])\b", product, re.I)
            or re.search(r"\b(?=[A-Z0-9]*\d)([A-Z][A-Z0-9]{3,5}[A-Z])\b", product, re.I)) if product else None
    pn = m_pn.group(0).upper() if m_pn else ""
    m_cpu = re.search(r"\d+", d.get("cpu util (%)", ""))
    return {
        "hostname": d.get("hostname", ""),
        "product_name": product,
        "part_number": pn,
        "serial": d.get("chassis serial nbr", ""),
        "version": d.get("arubaos-cx version", "") or d.get("aos-cx version", "") or d.get("system description", ""),
        "cpu": int(m_cpu.group(0)) if m_cpu else -1,
    }


def parse_show_version(out: str) -> dict:
    d = _kv(out)
    return {"version": d.get("version", ""), "active_image": d.get("active image", "").lower()}


def parse_show_images(out: str) -> dict:
    res = {"primary_version": "", "secondary_version": "", "default_image": ""}
    section = None
    for line in out.splitlines():
        s = line.strip()
        m = re.search(r"\b(primary|secondary) image\b", s, re.I)
        if m and ":" not in s:
            section = m.group(1).lower()
            continue
        if ":" in s:
            k, v = (x.strip() for x in s.split(":", 1))
            k = k.lower()
            if k == "version" and section and not res[f"{section}_version"]:
                res[f"{section}_version"] = v
            elif k == "default image":
                res["default_image"] = v.lower()
    return res


def parse_show_https_server(out: str) -> dict:
    """Parse show https-server: live REST access mode (including the default) and enabled VRFs. Empty when unrecognized."""
    m = re.search(r"^[ \t]*REST[ \t]+access[ \t]+mode[ \t]*:?[ \t]*(read[-_ ]write|read[-_ ]only)[ \t\r]*$",
                  out or "", re.I | re.M)
    mode = m.group(1).lower().replace("_", "-").replace(" ", "-") if m else ""
    vrfs = []
    for line in (out or "").splitlines():
        mm = re.match(r"^\s*(?:HTTPS\s+Server\s+)?VRFs?\s*(?:enabled|configured)?\s*:\s*(.+)$", line, re.I)
        if mm:
            vrfs += [v for v in re.split(r"[,\s]+", mm.group(1)) if v and v.lower() not in ("<none>", "none", "-")]
    return {"rest_mode": mode, "vrfs": vrfs}


def parse_show_vsf(out: str) -> list[dict]:
    """
    Parse the show vsf member table: '<ID> [<MAC>] [<part number>] <status>'.
    Accepts both column-split ('--- ---') and solid ('----------') separator rules. A part number must contain a digit
    (JL665A / R8S89A). Slots with no part number or placeholder MAC ('--' / 'N/A', e.g. Not Present) are still captured.
    Ready only when status is Conductor/Standby/Member/Master/Commander and the part number is set.
    """
    lines = (out or "").splitlines()
    sep = next((i for i, ln in enumerate(lines) if re.match(r"^\s*-{3,}(?:\s+-{2,})*\s*$", ln)), None)
    if sep is None:
        return []   # A member table always has a --- rule. Without it there is no VSF table (fall back to vsf member in running-config)
    members = []
    for line in lines[sep + 1:]:
        if not line.strip():
            break
        m = re.match(r"^\s*(\d{1,2})\s+(?:(?:[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}|[0-9a-f]{6}-[0-9a-f]{6}|-{1,2}|n/?a)\s+)?"
                     r"(?:(?=[A-Z0-9]*\d)([A-Z][A-Z0-9]{4,6})\s+)?(\S.*?)\s*$", line, re.I)
        if not m or not 1 <= int(m.group(1)) <= 10:
            continue
        pn, status = (m.group(2) or "").upper(), m.group(3)
        members.append({"member": f"vsf {m.group(1)}", "part_number": pn, "status": status,
                        "ready": bool(pn) and status.strip().lower() in VSF_READY_STATUS,
                        "product_name": "", "serial": ""})
    return members


def parse_show_central(out: str) -> str:
    """show aruba-central / show hpe-anw-central -> connected / disconnected / disabled / unknown"""
    d = _kv(out or "")
    admin = next((v for k, v in d.items() if "admin state" in k), "").lower()
    conn = next((v for k, v in d.items() if "connection status" in k or k.endswith("status")), "").lower()
    if admin == "disabled":
        return "disabled"
    if conn:
        return "connected" if conn.startswith("connected") else "disconnected"
    return "unknown"


def parse_running(text: str) -> dict:
    """Parse show running-config: top-level commands, children, AAA/https/VSF/Central, interface VRFs (IPv4/IPv6). Banner text is skipped."""
    top, children = [], {}
    cur, banner_delim = None, None
    for raw in text.splitlines():
        line = raw.rstrip()
        if banner_delim is not None:
            # The banner end marker may be its own line or stuck to the last content line (for example "!!!!#")
            if line.strip().endswith(banner_delim):
                banner_delim = None
            continue
        if not line.strip():
            continue
        m = re.match(r"^banner \S+ (\S)$", line.strip())
        if m:
            banner_delim = m.group(1)
            continue
        if line.startswith("!"):
            cur = None
            continue
        is_top = not raw[0].isspace() or (
            raw.startswith(" ") and not raw.startswith("  ") and line.strip().startswith(TOP_KEYWORDS))
        if not is_top:
            if cur is not None:
                children.setdefault(cur, []).append(line.strip())
            continue
        cur = line.strip()
        top.append(cur)

    def first(prefix):
        return next((x for x in top if x.startswith(prefix + " ")), "")

    vsf = []
    for t in top:
        m = re.fullmatch(r"vsf member (\d+)", t)
        if m:
            typ = next((c.split()[1] for c in children.get(t, []) if c.startswith("type ")), "")
            vsf.append({"member": f"vsf {m.group(1)}", "part_number": typ.upper(), "product_name": "",
                        "serial": "", "status": "configured", "ready": True})
    central_cfg = "not configured"
    for blk in ("aruba-central", "hpe-anw-central"):
        if blk in top:
            central_cfg = "disabled" if "disable" in children.get(blk, []) else "enabled"
    if_vrf = {}
    if_vrfs: dict[str, set[str]] = {}
    for t in top:
        if not t.startswith("interface "):
            continue
        kids = children.get(t, [])
        vrf = "mgmt" if t == "interface mgmt" else next(
            (k.split()[2] for k in kids if k.startswith("vrf attach ")), "default")
        for k in kids:
            mm = re.match(r"^ipv?6?\s+(?:address|static)\s+([^\s/]+)(?:/\d+|\s+\d+\.\d+\.\d+\.\d+)?", k)
            if mm:
                try:
                    norm_ip = str(ipaddress.ip_address(mm.group(1)))
                except ValueError:
                    continue
                if_vrf[norm_ip] = vrf
                if_vrfs.setdefault(norm_ip, set()).add(vrf)
    rest_mode = first("https-server rest access-mode")
    return {
        "top": top,
        "https_auth": first(HTTPS_AUTH_PREFIX),
        "ssh_auth": first("aaa authentication login ssh"),
        "console_auth": first("aaa authentication login console"),
        "default_auth": first("aaa authentication login default"),
        "https_vrfs": [t.split()[-1] for t in top if re.fullmatch(r"https-server vrf \S+", t)],
        "rest_mode": rest_mode.split()[-1] if rest_mode else "",
        "vsf_members": vsf,
        "central_cfg": central_cfg,
        "central_lockout": any(t.startswith("configuration-lockout central managed") for t in top),
        "if_vrf": if_vrf,
        "if_vrfs": if_vrfs,
    }


def config_lines(text: str) -> list[str]:
    """Normalized lines for a running vs startup compare (comments and blank lines removed)."""
    return [ln.rstrip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("!")
            and not ln.startswith("Current configuration") and not ln.startswith("Startup configuration")]


def _auth_tail(line: str) -> str:
    """'aaa authentication login ssh group X local' -> 'group X local'. Empty when the line has fewer than 5 words."""
    return " ".join(line.split()[4:]) if line else ""


def plan_rest_enable(run: dict, rest_mode: str) -> tuple[list[tuple[str, str | None]], str]:
    """
    STEP 2 config changes (already-correct lines are left alone):
      1. In AOS-CX, the effective SSH login method order is: ssh -> default -> console.
         - When ssh is not set explicitly and default is set (for example default uses RADIUS while console uses break-glass local),
           both SSH and an unconfigured https-server already inherit default; console local must never overwrite https-server!
         - When https-server is missing and needs to match ssh (or console when neither ssh nor default exists),
           send 'aaa authentication login https-server <method>' with rollback 'no aaa authentication login https-server'.
         - When an existing https-server line differs from the effective SSH method (ssh -> default -> console),
           replace it and use the old line as rollback.
      2. When the live REST mode (show https-server) is read-only, set read-write.
         An unknown mode blocks the operation. Before write memory, a failed check
         rolls the mode back to read-only. After a successful write memory, read-write stays.
    An SSH login failure is not handled here. The step script blocks that in the credential pre-check.
    Returns ([(command, rollback or None)], blocker reason)
    """
    changes = []
    # Effective SSH authentication precedence: explicit ssh > global default > console
    src = run["ssh_auth"] or run["default_auth"] or run["console_auth"]
    desired_tail = _auth_tail(src)
    desired = f"{HTTPS_AUTH_PREFIX} {desired_tail}" if desired_tail else ""
    current = run["https_auth"]
    if not current:
        if not src:
            return [], "No aaa authentication login ssh/default/console line, so the https-server method cannot be chosen"
        # When https-server is absent and default_auth exists without an explicit ssh_auth, both already inherit default_auth
        if run["ssh_auth"] or not run["default_auth"]:
            if not desired or not _HTTPS_LINE_RE.fullmatch(desired):
                return [], (f"Planned https-server auth '{desired}' derived from SSH auth '{src}' is outside the command "
                            f"allow-list and cannot be sent automatically. Fix it manually")
            changes.append((desired, f"no {HTTPS_AUTH_PREFIX}"))
    elif desired and _auth_tail(current) != desired_tail:
        if not _HTTPS_LINE_RE.fullmatch(desired):
            return [], (f"Planned https-server auth '{desired}' derived from SSH auth '{src}' is outside the command "
                        f"allow-list and cannot be sent automatically. Fix it manually")
        if not _HTTPS_LINE_RE.fullmatch(current):
            return [], (f"Existing https-server auth '{current}' does not match effective SSH auth '{src}', "
                        f"and that line is outside the command allow-list, so it cannot be changed and rolled back safely. Fix it manually")
        changes.append((desired, current))
    elif not desired:
        return [], (f"Existing https-server auth '{current}', but no valid ssh/default/console auth line was found, "
                    f"so https-server auth cannot be synced from SSH. Fix it manually")
    if rest_mode == "read-only":
        changes.append((RW_CMD, RO_CMD))
    elif rest_mode != "read-write":
        return [], "Cannot confirm REST access mode; check show https-server. No config changed"
    return changes, ""


# --------------------------------------------------------------------------- #
# model / upgrade path
# --------------------------------------------------------------------------- #
def rest_path_blocker(current: str, target: str, min_rest_source: str = "10.05") -> str:
    """
    REST upgrade source limits:
      - Source < min_rest_source (default 10.05, compared as 10.05.0). 10.04 and earlier stay CLI/USB.
        10.05.x may go to 10.06.0110. 6300/6400 AOS-CX 10.06.0113 release notes (5200-8083a)
        document the first boot from FL.10.05 or earlier, and list 10.06.0110 in that same train.
      - Target >= 10.13: source must be >= 10.09.1060 (10.09 train) or >= 10.10.1020
    """
    c, t = ver_tuple(current), ver_tuple(target)
    # min_rest_source may be two-part ("10.05"). norm_version expects three parts, so ".0" is appended
    floor = norm_version(min_rest_source) or norm_version(f"{min_rest_source}.0") or "10.05.0"
    if c < ver_tuple(floor):
        return (f"source {norm_version(current)} is below the minimum REST source {floor}, and is not a REST upgrade. "
                f"Use a CLI/USB staged upgrade (if this platform supports a lower REST source, "
                f"set min_rest_source_version in inventory)")
    if t >= (10, 13, 0) and not ((c[:2] == (10, 9) and c >= (10, 9, 1060)) or c >= (10, 10, 1020)):
        return (f"REST upgrade to {norm_version(target)} requires source >= 10.09.1060 or >= 10.10.1020, "
                f"current {norm_version(current)}; configure a hop under inventory models.*.hops")
    return ""


def _plan_signature(prof: dict) -> tuple:
    return (prof["image"]["file"], prof["image"]["sha256"], prof["target_version"],
            tuple((h["version"], h["below"], h["image"]["file"], h["image"]["sha256"]) for h in prof["hops"]))


def resolve_profile(members: list[dict], dev_model: str, inv: dict) -> dict:
    """
    members contains online members only. Each member is matched to inventory.models by part number.
    6300F and 6300M are one 6300 platform. A mixed stack is allowed when every member shares the same image, target, and hops.
    """
    models = inv["models"]
    if not members:
        raise StepError("Model check failed: no online member part number was read")
    hits = []
    for m in members:
        name = next((n for n, p in models.items() if m["part_number"] in p["part_numbers"]), None)
        if not name:
            raise Blocked(f"Model check failed: {m['member']} part {m['part_number'] or '?'} "
                          f"{m.get('product_name', '')} is not in inventory models")
        hits.append(name)
    uniq = list(dict.fromkeys(hits))
    label = "+".join(uniq)
    pns = ",".join(m["part_number"] for m in members)
    if dev_model and dev_model not in uniq:
        raise Blocked(f"Model check failed: inventory says {dev_model}, the device is {label} ({pns})")
    if len({_plan_signature(models[n]) for n in uniq}) > 1:
        raise Blocked(f"Mixed stack {label} models do not share the same image, target, and hops, so it cannot be upgraded")
    name = dev_model or uniq[0]
    return {"label": label, "name": name, "profile": models[name]}


def _pick_next(current: str, final: str, active_hops: list[dict], final_image: dict) -> tuple[str, dict, bool]:
    """Next hop from current: the first hop with current < below and current < version, otherwise final."""
    for hop in active_hops:
        if ver_tuple(current) < ver_tuple(hop["below"]) and ver_tuple(current) < ver_tuple(hop["version"]):
            return hop["version"], hop["image"], True
    return final, final_image, False


def plan_upgrade(res: Result, current: str, booted: str, primary: str, secondary: str,
                 prof: dict, inv: dict) -> dict:
    """
    Pick this round's target version and its image (including SHA256):
      - Only hops strictly below final (target_version) are considered:
        If target_version is set to "10.10.1071" or "10.13.1090", hops at or above that version are ignored.
      - The chosen target is bound to that version's image (file + sha256 + local_path + url).
    """
    p = prof["profile"]
    final = p["target_version"]
    on_final = ver_tuple(current) == ver_tuple(final)
    active_hops = [h for h in p["hops"] if ver_tuple(h["version"]) < ver_tuple(final)]
    target, image, is_hop = final, p["image"], False
    if not on_final:
        target, image, is_hop = _pick_next(current, final, active_hops, p["image"])
    res.target_version = target + (" (hop)" if is_hop else "")
    res.image_file = image["file"]
    # For a manual check: the remaining path, walked hop by hop with the same rule as this round. Empty on the final version.
    # Example: 6200F on 10.13.1090 -> "10.16.1060" (skips 10.13.1200); 6300 on 10.10.1070 -> "10.13.1090 -> 10.16.1060"
    remaining, v = [], current
    while ver_tuple(v) < ver_tuple(final) and len(remaining) <= len(active_hops):
        v = _pick_next(v, final, active_hops, p["image"])[0]
        remaining.append(v)
    res.hop_path = " -> ".join(remaining)
    if booted not in PARTITIONS:
        raise StepError(f"Cannot identify the booted partition: {booted!r}")
    other = "secondary" if booted == "primary" else "primary"
    res.target_partition = booted if on_final else other
    if not on_final:
        if p["min_source_version"] and ver_tuple(current) < ver_tuple(p["min_source_version"]):
            raise Blocked(f"Upgrade path: current {norm_version(current)} is below min_source_version "
                          f"{p['min_source_version']}")
        if ver_tuple(current) > ver_tuple(final):
            raise Blocked(f"Current version {norm_version(current)} is newer than target {final}, this tool does not downgrade")
        why = rest_path_blocker(current, target, inv.get("min_rest_source_version", "10.05"))
        if why:
            raise Blocked(why)
        # 10.05.x -> 10.06.0110 is an allowed hop. The first boot from FL.10.05 installs ServiceOS and BootROM.
        # 6300/6400 10.06.0113 RN: run allow-unsafe-updates before that boot. This tool does not send that command.
        if ver_tuple(current) < (10, 6, 0):
            res.warnings.append(
                f"Source {norm_version(current)} is below 10.06.0. This round goes to {target}. "
                "The first boot from 10.05 installs ServiceOS and BootROM and is not failsafe "
                "(6300/6400 AOS-CX 10.06.0113 release notes, upgrade from FL.10.05 or earlier; "
                "10.06.0110 is the previous build in that train). The official procedure runs "
                "'allow-unsafe-updates 30' before boot. This tool only POSTs REST boot and does not "
                "send that command. Do not interrupt power. Test one switch first.")
    part_ver = {"primary": primary, "secondary": secondary}
    return {
        "on_target": on_final, "target": target, "final_target": final, "is_hop": is_hop, "image": image,
        "hop_versions": [h["version"] for h in active_hops], "current": norm_version(current), "booted": booted,
        "target_partition": res.target_partition, "profile": prof,
        "partition_has_target": ver_tuple(part_ver[other]) == ver_tuple(target),
    }


# --------------------------------------------------------------------------- #
# SSH assessment (STEP 1 / STEP 2, show commands only)
# --------------------------------------------------------------------------- #
def assess_cli(ssh, dev, inv: dict, res: Result) -> dict:
    res.warnings.clear()
    system = parse_show_system(ssh.show("show system"))
    version = parse_show_version(ssh.show("show version"))
    images = parse_show_images(ssh.show("show images"))
    running_raw = ssh.show("show running-config")
    run = parse_running(running_raw)
    https = parse_show_https_server(ssh.show("show https-server", required=False))
    vsf = parse_show_vsf(ssh.show("show vsf", required=False))
    central = parse_show_central(ssh.show("show aruba-central", required=False))
    if central == "unknown":
        central = parse_show_central(ssh.show("show hpe-anw-central", required=False))

    configured = {m["member"] for m in run["vsf_members"]}
    unseen = configured - {m["member"] for m in vsf}
    if len(configured) > 1 and unseen:
        raise Blocked("show vsf cannot confirm live status for configured members: "
                      + ", ".join(sorted(unseen)) + "; check the stack first, no device changes")
    if vsf:
        online = [m for m in vsf if m["ready"]]
        offline = [m for m in vsf if not m["ready"]]
    else:
        online = run["vsf_members"] or [{"member": "chassis", "part_number": system["part_number"],
                                         "product_name": system["product_name"], "serial": system["serial"]}]
        offline = []
    res.hostname = system["hostname"]
    res.part_numbers = ",".join(m["part_number"] for m in online)
    res.serials = system["serial"]
    res.members = len(online)
    res.vsf = " ".join(f"{m['member'].split()[-1]}:{m['status']}" for m in vsf) if vsf else ""
    current = version["version"] or system["version"]
    res.version_before = res.version_before or current
    res.primary_version = images["primary_version"]
    res.secondary_version = images["secondary_version"]
    res.booted_image = version["active_image"]
    rest_mode = https["rest_mode"]
    res.https_auth = run["https_auth"] or ("(inherits default)" if run["default_auth"] else "(not configured)")
    res.rest_mode = rest_mode or "(unknown)"
    res.central = central if central != "unknown" else f"cfg:{run['central_cfg']}"

    prof = resolve_profile(online, dev.model, inv)
    res.model = prof["label"]
    ctx = plan_upgrade(res, current, version["active_image"], images["primary_version"],
                       images["secondary_version"], prof, inv)

    changes, blocker = plan_rest_enable(run, rest_mode)
    blockers = [blocker] if blocker else []
    https_vrfs = sorted(set(https["vrfs"]) | set(run["https_vrfs"]))
    dev_vrfs = run["if_vrfs"].get(dev.ip, set())
    if not https_vrfs:
        blockers.append("https-server vrf is not configured. This tool does not add it; fix it manually")
    elif dev_vrfs and not (dev_vrfs & set(https_vrfs)):
        vrf_disp = "/".join(sorted(dev_vrfs))
        blockers.append(f"Management IP {dev.ip} is in vrf {vrf_disp}, but https-server vrf is not enabled there, fix it manually")
    if run["central_lockout"]:
        blockers.append("configuration-lockout central managed is set, so local CLI changes are locked. Handle this in Central")
    if central == "connected" and not inv.get("allow_central_connected", False):
        blockers.append("The switch is connected to Aruba Central, so a local change may be overwritten. Handle this in Central "
                        "(or set allow_central_connected: true in inventory after you confirm)")
    if offline:
        msg = "VSF member not ready: " + ", ".join(f"{m['member']} {m['part_number']} {m['status']}" for m in offline)
        if inv.get("allow_vsf_member_missing", False):
            res.warnings.append(msg)
        else:
            blockers.append(msg + " (restore it first, or set allow_vsf_member_missing: true in inventory)")
    if 0 <= system["cpu"] and system["cpu"] >= inv.get("cpu_warn_percent", 80):
        res.warnings.append(f"CPU utilization {system['cpu']}%, the image upload may be slow")
    return {**ctx, "raw_version": current, "run": run, "running_raw": running_raw, "central": central,
            "changes": changes, "blockers": blockers, "system": system, "offline": offline}


# --------------------------------------------------------------------------- #
# REST assessment (before the STEP 2 upload, and for STEP 3 / STEP 4; GET only)
# --------------------------------------------------------------------------- #
def _norm_state(raw: str) -> str:
    return (raw or "").strip().lower().replace(" ", "_").replace("-", "_")


def vsf_role_is_ready(raw: str) -> bool:
    """True only when the whole text is Conductor, Standby, Member, Master, or Commander."""
    return _norm_state(raw) in VSF_READY_STATUS


def rest_member_role(entry: dict) -> str:
    """
    REST equivalent of the show vsf Status column.
    role / member_role is used when it is one of those five words.
    status is used when it is itself one of those words.
    A bad operational status (booting, not_present, ...) wins over a role, so Booting is not Conductor.
    Operational text such as ready is not a ready role.
    """
    role = str(entry.get("role") or entry.get("member_role") or "").strip()
    status = str(entry.get("status") or "").strip()
    if status and not vsf_role_is_ready(status) and _norm_state(status) in VSF_REST_NOT_READY:
        return status
    if vsf_role_is_ready(role):
        return role
    return status or role


def default_image_problem(default_image, booted_image) -> str:
    """Empty when both names are the same primary or secondary partition. Otherwise the failure text."""
    default = str(default_image or "").strip().lower()
    booted = str(booted_image or "").strip().lower()
    if default in PARTITIONS and default == booted:
        return ""
    return (f"default boot image {default_image!r} does not match booted partition {booted_image!r}; "
            f"the next reboot would not stay on the running partition. "
            f"This tool will not send another boot; check show images and correct the default boot image manually")


def _chassis_member_id(member_key: str) -> int | None:
    if member_key == "chassis":
        return 1
    if "," in member_key:
        _, suffix = member_key.split(",", 1)
        if suffix.strip().isdigit():
            return int(suffix.strip())
    return None


def _chassis_sort_key(member_key: str) -> tuple[int, str]:
    """Sort members numerically: chassis,1, chassis,2, ..., chassis,10 (so chassis,10 is not ordered before chassis,2)."""
    mid = _chassis_member_id(member_key)
    return (mid if mid is not None else 0, member_key)


def firmware_state(c):
    data = c.get_json("firmware/status")
    raw = data.get("status") if isinstance(data, dict) else None
    state = raw.strip().lower() if isinstance(raw, str) else ""
    if state not in ("success", "none", "failure", "in_progress"):
        raise StepError(f"Cannot confirm firmware/status: {raw!r}")
    return state, data.get("reason", "")


def _get_vsf_members(c, *, required=False) -> dict[int, dict] | None:
    """
    Read the configured VSF member table with REST GET system/vsf_members (OVSDB VSF_Member):
      - VSF switches such as 6300/6200 return only configured members (a standalone is {1}, a two-member stack is {1, 2}).
        Unconfigured reserved slots (for example 3-10) are not in this table.
      - Platforms without VSF (for example 6400/8325) return HTTP 404, and this function returns None unless required=True.
    """
    for params in ({"depth": "2"}, None):
        r = c.request("GET", "system/vsf_members", params=params)
        if r.status_code == 404:
            if required:
                raise Blocked("Cannot confirm live VSF membership: system/vsf_members HTTP 404")
            return None
        if r.status_code == 200:
            try:
                payload = r.json()
            except ValueError:
                if required:
                    raise Blocked("Invalid JSON in VSF member table; membership is unknown")
                return None
            out: dict[int, dict] = {}
            if isinstance(payload, dict):
                for k, v in payload.items():
                    ks = unquote(str(k)).rstrip("/").split("/")[-1]
                    if ks.isdigit():
                        out[int(ks)] = v if isinstance(v, dict) else {}
            elif isinstance(payload, list):
                for item in payload:
                    if isinstance(item, dict) and not isinstance(item.get("id"), bool) and str(item.get("id", "")).isdigit():
                        out[int(item["id"])] = item
                    elif isinstance(item, str):
                        ks = unquote(item).rstrip("/").split("/")[-1]
                        if ks.isdigit():
                            out[int(ks)] = {}
            if required and (not out or len(out) != len(payload)):
                raise Blocked("VSF member table empty or contains unrecognized entries; membership is unknown")
            return out or None
        if params is None:
            if required:
                raise Blocked(f"Cannot confirm live VSF membership: system/vsf_members HTTP {r.status_code}")
            return None
    return None


def get_chassis(c, *, require_vsf=False) -> list[dict]:
    """
    Return chassis members that are in use or configured (including the ready flag).
    How empty slots are filtered:
      A 6300 supports up to 10 VSF members, and system/subsystems pre-creates chassis,1 through chassis,10.
      Unconfigured slots (chassis,3-10 on a two-member stack, or chassis,2-10 on a standalone) stay state 'empty' with an empty product_info.
      So the configured system/vsf_members table is used as well:
        - A reserved row that is not in vsf_members, has no hardware part number, and is an empty slot (empty/absent/not_present) is ignored.
        - A real member that is in vsf_members is kept even when power-off, not-joined, or reboot makes state empty or product_info blank.
          It is marked ready=False so a genuinely down stack member is never dropped.
    """
    vsf_cfg = _get_vsf_members(c, required=require_vsf)
    data = None
    for attrs in ("product_info,state", "product_info"):
        try:
            data = c.get_json("system/subsystems", {"attributes": attrs, "depth": "2"})
            break
        except StepError:
            continue
    if data is None:
        data = c.get_json("system/subsystems")
    items = data.items() if isinstance(data, dict) else [(str(u).rstrip("/").split("/")[-1], u) for u in data]
    members = []
    seen_ids: set[int] = set()
    for key, val in items:
        key = unquote(str(key))
        if not (key == "chassis" or key.startswith("chassis,")):
            continue
        mid = _chassis_member_id(key)
        # A URL reference for a slot that is not in vsf_members is skipped with no extra request
        if isinstance(val, str):
            if vsf_cfg is not None and mid is not None and mid not in vsf_cfg:
                continue
            loaded = None
            for item_attrs in ("product_info,state", "product_info"):
                try:
                    loaded = c.get_json(f"system/subsystems/{quote(key, safe=',')}", {"attributes": item_attrs})
                    break
                except StepError:
                    continue
            val = loaded if loaded is not None else c.get_json(f"system/subsystems/{quote(key, safe=',')}")
        val = val or {}
        pi = val.get("product_info") or {}
        state = str(val.get("state") or "").strip()
        state_norm = _norm_state(state)
        hw_pn = str(pi.get("part_number", "")).strip().upper()

        if vsf_cfg is not None and mid is not None:
            if mid not in vsf_cfg and not hw_pn and state_norm in ("empty", "absent", "not_present", "notpresent", ""):
                continue  # skip an unconfigured empty VSF slot (for example chassis,3 through chassis,10 on a two-member stack)
        elif mid is not None and mid >= 2 and not hw_pn and state_norm == "empty":
            continue      # fallback: when vsf_members cannot be read, skip empty reserved slots numbered >= 2

        vsf_entry = (vsf_cfg or {}).get(mid) or {}
        # ready requires a hardware part_number (product_info is empty while rebooting or offline). A preconfigured assigned_type is not enough.
        # When the VSF table exists, the role must be exactly Conductor/Standby/Member/Master/Commander, same as show vsf.
        # HTTP 404 has no table (vsf_cfg is None). That is not treated as a standalone stack; 6200/6300 call this with require_vsf=True.
        if vsf_cfg is None:
            role_ok = True
            disp_status = state or ("chassis" if hw_pn else "not ready")
        else:
            role_text = rest_member_role(vsf_entry)
            role_ok = vsf_role_is_ready(role_text)
            disp_status = role_text or "unknown"
        ready = bool(hw_pn) and (state_norm not in CHASSIS_NOT_READY) and role_ok
        cfg_pn = str(vsf_entry.get("part_number") or vsf_entry.get("assigned_type") or "").strip().upper()
        if mid is not None:
            seen_ids.add(mid)
        members.append({
            "member": key,
            "part_number": hw_pn or cfg_pn,
            "product_name": str(pi.get("product_name") or vsf_entry.get("product_name") or "").strip(),
            "serial": str(pi.get("serial_number") or vsf_entry.get("serial_number") or "").strip(),
            "status": disp_status,
            "ready": ready,
        })

    # A vsf_members entry missing from subsystems is added as not ready (ready=False)
    if vsf_cfg:
        for mid, vsf_entry in vsf_cfg.items():
            if mid not in seen_ids:
                vsf_status = str(vsf_entry.get("status") or "").strip()
                cfg_pn = str(vsf_entry.get("part_number") or vsf_entry.get("assigned_type") or "").strip().upper()
                members.append({
                    "member": f"chassis,{mid}",
                    "part_number": cfg_pn,
                    "product_name": str(vsf_entry.get("product_name") or "").strip(),
                    "serial": str(vsf_entry.get("serial_number") or "").strip(),
                    "status": vsf_status or "not_present",
                    "ready": False,
                })

    return sorted(members, key=lambda m: _chassis_sort_key(m["member"]))


def evaluate_rest(c, dev, inv: dict, res: Result, *, require_vsf=False) -> dict:
    """
    Evaluate device facts via REST GET.
    When require_vsf='auto', enforce live system/vsf_members verification on 6200/6300 VSF platforms,
    while allowing HTTP 404 on non-VSF chassis/VSX platforms.
    """
    sysinfo = c.get_json("system", {"attributes": "hostname,software_version"})
    fw = c.get_json("firmware")
    strict_vsf = (require_vsf is True)
    members = get_chassis(c, require_vsf=strict_vsf)
    online = [m for m in members if m["ready"]]
    prof = resolve_profile(online, dev.model, inv)
    if require_vsf == "auto" and any(part in VSF_PLATFORMS for part in prof["label"].split("+")):
        members = get_chassis(c, require_vsf=True)
        online = [m for m in members if m["ready"]]
        prof = resolve_profile(online, dev.model, inv)
    offline = [m for m in members if not m["ready"]]
    res.hostname = sysinfo.get("hostname", "") or res.hostname
    res.part_numbers = ",".join(m["part_number"] for m in online)
    res.serials = ",".join(m["serial"] for m in online)
    res.members = len(online)
    res.vsf = (f"{len(online)} online, {len(offline)} not ready" if offline else "") if len(members) > 1 else ""
    res.primary_version = fw.get("primary_version", "") or ""
    res.secondary_version = fw.get("secondary_version", "") or ""
    res.booted_image = fw.get("booted_image", "") or ""
    current = fw.get("current_version") or sysinfo.get("software_version", "")
    res.version_before = res.version_before or current
    res.model = prof["label"]
    ctx = plan_upgrade(res, current, res.booted_image, res.primary_version, res.secondary_version, prof, inv)
    return {**ctx, "firmware": fw, "system": sysinfo, "members": members, "offline": offline}


def offline_text(offline: list[dict]) -> str:
    return ", ".join(f"{m['member']} ({m['status']})" for m in offline)
