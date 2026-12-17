"""Shared types and helpers."""
from __future__ import annotations

import getpass
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent.parent
LOG = logging.getLogger("cx-upgrade")
PARTITIONS = ("primary", "secondary")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


class StepError(Exception):
    """Expected step failure. The message is written to the report."""


class PolicyError(StepError):
    """The current step is not allowed to do this."""


class AuthError(StepError):
    """Credentials rejected (SSH auth failure or REST HTTP 401). Used by the lockout circuit breaker."""


class LoginHttpError(StepError):
    """REST POST /login returned an HTTP status other than 200, 401, or 404.

    The account was sent to the switch. STEP 3 counts this toward max_auth_failures.
    STEP 2 does not: it still retries these inside rest_ready_timeout.
    An unsupported API version returns 404 and stays a StepError; that probe is not counted.
    """


class Blocked(StepError):
    """Preconditions failed. This device is refused (report status BLOCKED, nothing was changed)."""


class ConfigError(Exception):
    """YAML configuration error."""


@dataclass
class Device:
    ip: str
    model: str = ""
    username: str = ""
    password: str = ""
    wave: int = 1


@dataclass
class Result:
    ip: str
    yaml_model: str = ""
    wave: int = 1
    hostname: str = ""
    model: str = ""
    part_numbers: str = ""
    serials: str = ""
    members: int = 0
    version_before: str = ""
    primary_version: str = ""
    secondary_version: str = ""
    booted_image: str = ""
    vsf: str = ""
    target_version: str = ""
    hop_path: str = ""
    image_file: str = ""
    target_partition: str = ""
    version_after: str = ""
    next_version: str = ""
    config_diff: str = ""
    https_auth: str = ""
    rest_mode: str = ""
    rest_status: str = ""
    central: str = ""
    changes: list = field(default_factory=list)
    backup_file: str = ""
    phase: str = ""
    status: str = "PENDING"
    ok: bool = False
    message: str = ""
    warnings: list = field(default_factory=list)

    def fail(self, phase: str, msg: str, status: str = "FAILED"):
        self.phase, self.status, self.ok, self.message = phase, status, False, msg

    def succeed(self, phase: str, status: str, msg: str = ""):
        self.phase, self.status, self.ok, self.message = phase, status, True, msg


def norm_version(value) -> str:
    """'FL.10.16.1060' / 'AOS-CX 10.16.1060' -> '10.16.1060'"""
    m = _VERSION_RE.search(str(value or ""))
    return ".".join(m.groups()) if m else ""


def ver_tuple(value) -> tuple:
    v = norm_version(value)
    return tuple(int(x) for x in v.split(".")) if v else (0, 0, 0)


def write_private(path: Path, text: str):
    """Write a file that holds secrets (config backup): directory 0700, file 0600 on POSIX. Windows relies on the user-directory ACL."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path.parent, 0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, 0o600)
    else:
        path.write_text(text, encoding="utf-8")


def explain_exc(exc: Exception) -> str:
    if isinstance(exc, StepError):
        return str(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return f"HTTPS/SSL error: {exc}"
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return "REST unreachable: HTTPS connect timeout (check the network, ACL, and https-server vrf)"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return "REST unreachable: cannot open HTTPS (check the network and https-server vrf)"
    if isinstance(exc, requests.exceptions.ReadTimeout):
        return "REST read timeout"
    return f"{type(exc).__name__}: {exc}"


# Serializes HTTP credential prompts so concurrent threads prompt for one device at a time.
_HTTP_CRED_LOCK = threading.Lock()


def prompt_http_credentials(ip: str, reason: str):
    """
    When SSH login works but REST (API) authentication fails (for example https-server uses a local account instead of RADIUS),
    prompt the operator for that device's HTTP username and password.
    The prompt is serialized by a lock. Enter with an empty username or non-interactive EOF skips and returns None.
    """
    with _HTTP_CRED_LOCK:
        print(f"\n[{ip}] SSH login succeeded, but REST/API authentication failed: {reason}")
        print(f"[{ip}] https-server on this device may authenticate with a local account, not RADIUS.")
        try:
            user = input(f"[{ip}] HTTP username (press Enter to skip): ").strip()
            if not user:
                return None
            pw = getpass.getpass(f"[{ip}] HTTP password: ")
        except EOFError:
            # Skip cleanly when stdin is closed in non-interactive runs instead of failing the device with EOFError
            return None
        return (user, pw)
