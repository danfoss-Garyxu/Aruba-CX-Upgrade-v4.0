"""Image fetch: upload a local file (including Windows 11 Copy as path and 1-level subdirectories) or download the .swi from SFTP into a local cache. Used only by step2 stage.

SHA256 rules:
  - Each image entry carries the target or hop version (for example 10.10.1071 / 10.13.1090 / 10.16.1060)
    and the file and sha256 bound to that version in inventory.yaml images.
  - Image source priority when transfer_method is sftp_relay or local:
      1. images[version].local_path for that version in inventory.yaml (or local_path on the model/hop)
      2. When transfer_method == "local", or sftp.host in step2_stage.yaml is empty:
         use settings.local_path in step2_stage.yaml (or the top-level local_path in inventory.yaml)
      3. otherwise download from the SFTP server in step2_stage.yaml into image_cache_dir (SHA256 is checked against the version after download)
"""
from __future__ import annotations

import hashlib
import posixpath
import threading
from collections import defaultdict
from pathlib import Path

from .common import BASE_DIR, LOG, StepError, ver_tuple
from .inventory import resolve_path, swi_filename_version

try:
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None


class ImageStore:
    def __init__(self, sftp_cfg: dict, cache_dir: str, fallback_local_path: str = "", force_local: bool = False):
        self.sftp_cfg = sftp_cfg or {}
        cpath = Path(cache_dir)
        self.cache_dir = cpath if cpath.is_absolute() else BASE_DIR / cpath
        self.fallback_local_path = (fallback_local_path or "").strip()
        self.force_local = force_local
        self.sftp_enabled = (not force_local) and bool(str(self.sftp_cfg.get("host") or "").strip())
        self.locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
        self.ready: dict[str, Path] = {}

    def use_local(self, prof: dict) -> bool:
        """True when this image is a local file and SFTP is not required."""
        if (prof.get("local_path") or "").strip():
            return True
        if not self.sftp_enabled and self.fallback_local_path:
            return True
        return False

    def remote_path(self, prof: dict) -> str:
        f = prof["file"]
        return f if f.startswith("/") else posixpath.join(self.sftp_cfg.get("remote_dir") or ".", f)

    def _connect(self):
        if paramiko is None:
            raise StepError("paramiko is missing, run pip install -r requirements.txt")
        s = self.sftp_cfg
        if not s.get("host"):
            raise StepError("No image source: sftp.host in step2_stage.yaml is empty and local_path is not set")
        ssh = paramiko.SSHClient()
        try:
            ssh.load_system_host_keys()
            if not s.get("strict_host_key", False):
                ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            key_file = str(resolve_path(s["key_file"])) if s.get("key_file") else None
            ssh.connect(s["host"], port=int(s.get("port", 22)), username=s.get("username") or None,
                        password=s.get("password") or None, key_filename=key_file,
                        timeout=30, allow_agent=False, look_for_keys=bool(key_file))
        except Exception as e:  # noqa: BLE001
            raise StepError(f"SFTP connection failed {s['host']}: {type(e).__name__}: {e}")
        return ssh, ssh.open_sftp()

    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def _verify_sha256(self, local: Path, prof: dict):
        """Check SHA256 against the image registered for this target or hop version."""
        ver = prof.get("version") or ""
        ver_label = f"version {ver} " if ver else ""
        expect = (prof.get("sha256") or "").strip().lower()
        if expect:
            actual = self._sha256(local)
            if actual != expect:
                raise StepError(
                    f"{ver_label}image SHA256 mismatch: {local} actual {actual}, "
                    f"expected ({ver or prof['file']}) {expect}"
                )

    def _find_renamed_in_dir(self, directory: Path, prof: dict) -> Path | None:
        """If a browser renamed the image (for example xxx(1).swi), accept it only when the version in the name and the SHA256 both match."""
        ver = prof.get("version") or ""
        expect = (prof.get("sha256") or "").strip().lower()
        if not (ver and expect and directory.is_dir()):
            return None
        vt = ver_tuple(ver)
        for cand in sorted(directory.glob("*.swi")):
            cver = swi_filename_version(cand.name)
            if cver and ver_tuple(cver) == vt and self._sha256(cand) == expect:
                return cand
        return None

    def _search_dir_and_subdirs(self, root_dir: Path, prof: dict) -> Path | None:
        """Locate prof['file'] inside root_dir or its immediate 1-level subdirectories (such as 6300MF/ and 6200F/)."""
        direct = root_dir / prof["file"]
        if direct.is_file():
            return direct
        subdirs = sorted(d for d in root_dir.iterdir() if d.is_dir())
        for sub in subdirs:
            cand = sub / prof["file"]
            if cand.is_file():
                return cand
        renamed = self._find_renamed_in_dir(root_dir, prof)
        if renamed is not None:
            return renamed
        for sub in subdirs:
            renamed = self._find_renamed_in_dir(sub, prof)
            if renamed is not None:
                return renamed
        return None

    def _resolve_local_file(self, prof: dict) -> Path:
        """
        Resolve the local .swi path for the version being installed:
          - A directory: find prof["file"] in that directory or its 1-level subdirectories (e.g. 6300MF/, 6200F/),
            or a renamed .swi whose version and SHA256 both match
          - A .swi file path (for example Windows 11 Copy as path):
              1) A per-version local_path is used as-is
              2) A shared fallback_local_path:
                 a) file name equals prof["file"] for this version -> use it
                 b) the same directory contains prof["file"] for this version -> use that file
                 c) a renamed file is accepted only when it is this version and the SHA256 matches
        """
        ver = prof.get("version") or ""
        ver_prefix = f"version {ver} " if ver else ""
        per_img = (prof.get("local_path") or "").strip()
        raw = per_img or self.fallback_local_path
        if not raw:
            raise StepError(f"{ver_prefix}no local_path is configured for image {prof['file']}")
        p = resolve_path(raw)
        if p.is_dir():
            found = self._search_dir_and_subdirs(p, prof)
            if found is not None:
                return found
            raise StepError(f"{ver_prefix}image {prof['file']} was not found in local directory {p} (or its 1-level subdirectories)")
        if per_img:
            if not p.is_file():
                raise StepError(f"{ver_prefix}local image does not exist: {p}")
            if p.suffix.lower() != ".swi":
                raise StepError(f"{ver_prefix}the local image must be a .swi file, got: {p}")
            return p
        # shared fallback_local_path points at a file
        if p.name.lower() == prof["file"].lower():
            if not p.is_file():
                raise StepError(f"{ver_prefix}local image does not exist: {p}")
            return p
        sibling = p.parent / prof["file"]
        if p.parent.is_dir() and sibling.is_file():
            return sibling
        renamed = self._find_renamed_in_dir(p.parent, prof)
        if renamed is not None:
            return renamed
        if not p.is_file():
            raise StepError(f"{ver_prefix}local image does not exist: {p}")
        if p.suffix.lower() != ".swi":
            raise StepError(f"{ver_prefix}the local image must be a .swi file, got: {p}")
        p_ver = swi_filename_version(p.name)
        if ver and p_ver and ver_tuple(p_ver) != ver_tuple(ver):
            raise StepError(
                f"{ver_prefix}image mismatch: local_path points at version {p_ver} ({p.name}), "
                f"and {p.parent} does not contain the version {ver} image {prof['file']}"
            )
        expect = (prof.get("sha256") or "").strip().lower()
        if expect and self._sha256(p) == expect:
            return p
        raise StepError(
            f"{ver_prefix}local path {p} file name ({p.name}) is not the required image ({prof['file']}), "
            f"and {prof['file']} is not in the same directory. To keep several versions or platforms together, set local_path to the parent image folder, "
            f"or set local_path on each version under images in inventory.yaml"
        )

    def _cache_key(self, prof: dict) -> str:
        return f"{prof.get('version') or ''}::{prof.get('local_path') or ''}::{prof['file']}::{prof.get('sha256') or ''}"

    def check_remote(self, prof: dict) -> tuple[int, Path | None]:
        """Check that the image is available and return (size in bytes, local path or None). Verified and cached once."""
        if self.use_local(prof):
            local = self._resolve_local_file(prof)
            self._verify_sha256(local, prof)
            self.ready[self._cache_key(prof)] = local
            return local.stat().st_size, local
        if not self.sftp_enabled:
            raise StepError(
                f"No image source for {prof['file']}: sftp.host in step2_stage.yaml is empty, "
                f"and local_path is not set in step2_stage.yaml or inventory.yaml"
            )
        local = self.get_local(prof)
        return local.stat().st_size, local

    def get_local(self, prof: dict) -> Path:
        key = self._cache_key(prof)
        with self.locks[key]:
            if key in self.ready:
                return self.ready[key]
            if self.use_local(prof):
                local = self._resolve_local_file(prof)
            else:
                local = self.cache_dir / posixpath.basename(prof["file"])
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                ssh, sftp = self._connect()
                try:
                    rpath = self.remote_path(prof)
                    try:
                        rsize = sftp.stat(rpath).st_size
                    except FileNotFoundError:
                        raise StepError(f"image file is not on SFTP {rpath}")
                    need_download = not (local.is_file() and local.stat().st_size == rsize)
                    if not need_download:
                        try:
                            self._verify_sha256(local, prof)
                        except StepError:
                            LOG.warning("Cached image %s failed SHA256 check, re-downloading from SFTP", local)
                            local.unlink(missing_ok=True)
                            need_download = True
                    if need_download:
                        LOG.info("from SFTP %s downloading %s (%.1f MB) ...", self.sftp_cfg["host"], rpath, rsize / 1e6)
                        tmp = local.with_suffix(local.suffix + ".part")
                        sftp.get(rpath, str(tmp))
                        if tmp.stat().st_size != rsize:
                            tmp.unlink(missing_ok=True)
                            raise StepError(f"image download is incomplete: {rpath}")
                        tmp.replace(local)
                finally:
                    sftp.close()
                    ssh.close()
                try:
                    self._verify_sha256(local, prof)
                except StepError:
                    local.unlink(missing_ok=True)
                    raise
                self.ready[key] = local
                return local
            self._verify_sha256(local, prof)
            self.ready[key] = local
            return local
