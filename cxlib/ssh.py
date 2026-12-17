"""AOS-CX SSH client (netmiko).

Read-only mode (allow_config=False, step1 check) may run only READ_COMMANDS.
Config mode (allow_config=True, step2 stage only) also allows CONFIG_PATTERNS and write memory.
Any other command is rejected before it is sent.

[PRODUCTION WARNING] configure() and write_memory() change the device config. Only step2_stage.py calls them, after UPLOAD/upload is typed.
"""
from __future__ import annotations

import re
import time

from .common import AuthError, Device, PolicyError, StepError
from .facts import config_lines

try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
except ImportError:  # pragma: no cover
    ConnectHandler = None
    NetmikoAuthenticationException = NetmikoTimeoutException = ()

READ_COMMANDS = (
    "show system",
    "show version",
    "show images",
    "show running-config",
    "show startup-config",
    "show https-server",
    "show vsf",
    "show aruba-central",
    "show hpe-anw-central",
)
CONFIG_PATTERNS = [re.compile(p) for p in (
    # Per HPE AOS-CX Security Guide: 'group' accepts one or more server-group names (e.g. group rg1 rg2 radius local)
    r"aaa authentication login https-server( (group( (?!(?:group|radius|tacacs|local|none)(?:\s|$))[\w.-]+)+|radius|tacacs|local|none))+",
    r"no aaa authentication login https-server",
    r"https-server rest access-mode read-write",
    # Only rolls back a read-write change from this run before write memory.
    r"https-server rest access-mode read-only",
)]
CLI_ERROR_RE = re.compile(
    r"Invalid input|Incomplete command|Command incomplete|Ambiguous command|% ?Error|Unknown command",
    re.I,
)
WRITE_ERROR_RE = re.compile(
    r"\[failed\]|failed to|copying configuration[^\r\n]*fail",
    re.I,
)


def _norm_cfg_line(line: str) -> str:
    """Normalize whitespace on top-level lines when checking startup-config."""
    return " ".join(line.split())


class CXSSH:
    def __init__(self, dev: Device, port: int, allow_config: bool = False):
        self.dev, self.port, self.allow_config, self.conn = dev, port, allow_config, None

    def check_allowed(self, cmd: str, kind: str):
        if kind == "show":
            ok = cmd in READ_COMMANDS
        elif kind == "config":
            ok = self.allow_config and any(p.fullmatch(cmd) for p in CONFIG_PATTERNS)
        elif kind == "save":
            ok = self.allow_config and cmd == "write memory"
        else:
            ok = False
        if not ok:
            raise PolicyError(f"policy block: this step may not run CLI '{cmd}'")

    def __enter__(self):
        if ConnectHandler is None:
            raise StepError("netmiko is missing, run pip install -r requirements.txt")
        try:
            self.conn = ConnectHandler(device_type="aruba_aoscx", host=self.dev.ip, port=self.port,
                                       username=self.dev.username, password=self.dev.password,
                                       conn_timeout=20, auth_timeout=30, banner_timeout=30)
        except NetmikoAuthenticationException:
            raise AuthError("SSH login failed: bad username or password")
        except NetmikoTimeoutException:
            raise StepError("device unreachable: SSH timed out")
        except Exception as e:  # noqa: BLE001
            raise StepError(f"SSH connection failed: {type(e).__name__}: {e}")
        return self

    def __exit__(self, *exc):
        if self.conn:
            try:
                self.conn.disconnect()
            except Exception:  # noqa: BLE001
                pass

    def show(self, cmd: str, required: bool = True) -> str:
        self.check_allowed(cmd, "show")
        out = self.conn.send_command(cmd, read_timeout=120)
        if CLI_ERROR_RE.search(out[:300]):
            if required:
                raise StepError(f"'{cmd}' failed: {' '.join(out.split())[:200]}")
            return ""
        return out

    def configure(self, cmds: list[str]) -> str:
        # [PRODUCTION WARNING] sends config commands; only CONFIG_PATTERNS pass check_allowed
        for c in cmds:
            self.check_allowed(c, "config")
        out = self.conn.send_config_set(cmds, read_timeout=60, cmd_verify=True)
        if CLI_ERROR_RE.search(out):
            raise StepError(f"CLI error: {' '.join(out.split())[-300:]}")
        return out

    def write_memory(self, expect_present=(), expect_absent=(), timeout: int = 60) -> str:
        """
        Run write memory, then read show startup-config to confirm the save.
        Do not pass expect_string=r"#": let Netmiko match the full router prompt (Hostname#) so a '#'
        progress character during write memory cannot return early and desynchronize the SSH channel.
          expect_present: whole lines that must be in startup-config after the save
          expect_absent:  whole lines that must no longer be in startup-config
        The save can be asynchronous, so it is re-checked every 5 s for up to timeout seconds; then StepError.
        Returns a warning when the expected lines are saved but running and startup still differ elsewhere, otherwise "".
        """
        self.check_allowed("write memory", "save")
        # [PRODUCTION WARNING] saves the config (running-config -> startup-config)
        out = self.conn.send_command("write memory", read_timeout=120)
        if CLI_ERROR_RE.search(out) or WRITE_ERROR_RE.search(out):
            raise StepError(f"write memory error: {' '.join(out.split())[-200:]}")
        deadline = time.time() + timeout
        last_startup_raw = ""
        while True:
            last_startup_raw = self.show("show startup-config")
            startup_norm = {_norm_cfg_line(ln) for ln in config_lines(last_startup_raw)}
            missing = [ln for ln in expect_present if _norm_cfg_line(ln) not in startup_norm]
            leftover = [ln for ln in expect_absent if _norm_cfg_line(ln) in startup_norm]
            if not missing and not leftover:
                break
            if time.time() > deadline:
                raise StepError(f"startup-config not confirmed within {timeout}s after write memory: "
                                f"missing {missing}, still present {leftover}; the config is live in running-config "
                                f"but may not be saved, check show startup-config manually")
            time.sleep(5)
        running = config_lines(self.show("show running-config"))
        if running != config_lines(last_startup_raw):
            return ("write memory saved the expected lines, but running-config and startup-config still differ "
                    "elsewhere; review manually")
        return ""
