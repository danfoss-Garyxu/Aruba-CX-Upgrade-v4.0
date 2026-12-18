"""AOS-CX SSH client (netmiko).

Read-only mode (allow_config=False, step1 check) may run only READ_COMMANDS.
Config mode (allow_config=True, step2 stage only) also allows CONFIG_PATTERNS and write memory.
Any other command is rejected before it is sent.

[PRODUCTION WARNING] configure() and write_memory() change the device config. Only step2_stage.py calls them, after UPLOAD/upload is typed.
"""
from __future__ import annotations

import re
import time

from .common import LOG, AuthError, Device, PolicyError, StepError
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
# AOS-CX 10.10 pager (CLI guide), which can wrap on a narrow terminal:
#   -- MORE --, next page: Space, next line: Enter, quit: q
# 'no page' restores the terminal height. It does not give an unlimited page.
# Seen on CNSH01ST316/317/318: the SSH window was a few dozen lines, so a
# 2800-line running-config never reached the hostname prompt within 300s.
PAGER_MARK_RE = re.compile(r"--\s*more\s*--", re.I)
PAGER_LINE_RE = re.compile(
    r"^\s*(--\s*more\s*--.*|next page:.*|next line:.*|quit:\s*q\s*)$",
    re.I,
)
SHOW_TIMEOUT = 120
LONG_SHOW_TIMEOUT = 300
LONG_SHOWS = {"show running-config", "show startup-config"}
PAGE_LINES = "1000"


def _fold_backspaces(text: str) -> str:
    """Apply BS/DEL. The CLI uses them to erase --More-- from the line."""
    out: list[str] = []
    for ch in text:
        if ch in ("\b", "\x7f"):
            if out:
                out.pop()
        else:
            out.append(ch)
    return "".join(out)


def _last_line(text: str) -> str:
    for line in reversed(text.splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _pager_waiting(text: str) -> bool:
    """True when the screen is still the AOS-CX pager.

    The help text wraps, so the last line may be 'quit: q' while
    '-- MORE --' is a few lines above it. A finished page pushes that
    help text more than a few lines up.
    """
    tail = "\n".join(text.rstrip().splitlines()[-6:])
    return bool(PAGER_MARK_RE.search(tail))


def _pager_pos(text: str) -> int:
    """Offset of the pager mark that is currently on screen, or -1."""
    lines = text.rstrip().splitlines()
    tail = "\n".join(lines[-6:])
    match = PAGER_MARK_RE.search(tail)
    if not match:
        return -1
    return len(text) - len(tail) + match.start()


def _finalize_show(folded: str, cmd: str, prompt: str) -> str:
    """Drop the echoed command, the pager text, and the trailing hostname prompt."""
    lines = [ln for ln in folded.splitlines() if not PAGER_LINE_RE.match(ln)]
    echo_at = next((i for i, ln in enumerate(lines[:5]) if cmd in ln), None)
    if echo_at is not None:
        lines = lines[echo_at + 1:]
    while lines and lines[-1].strip() == prompt:
        lines.pop()
    return "\n".join(lines)


def _norm_cfg_line(line: str) -> str:
    """Normalize whitespace on top-level lines when checking startup-config."""
    return " ".join(line.split())


class CXSSH:
    def __init__(self, dev: Device, port: int, allow_config: bool = False):
        self.dev, self.port, self.allow_config, self.conn = dev, port, allow_config, None
        self.prompt = ""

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
        try:
            self._session_no_page()
        except Exception:
            try:
                self.conn.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self.conn = None
            raise
        return self

    def _session_no_page(self):
        """Set this SSH session to the maximum page size. Not saved.

        Hardcoded on purpose: it is not a show command and not a config command.
        HPE AOS-CX CLI: 'page <2-1000>' is session-only. 'no page' puts the
        page size back to the terminal height, which on this connection is a
        few dozen lines. Netmiko sends 'no page' at login, so set 1000 after that.
        """
        try:
            self.prompt = self.conn.find_prompt().strip()
        except Exception as e:  # noqa: BLE001
            raise StepError(f"SSH prompt not found after login: {type(e).__name__}: {e}")
        if not self.prompt:
            raise StepError("SSH prompt not found after login")
        out = self._read_interaction(f"page {PAGE_LINES}", 30)
        if CLI_ERROR_RE.search(out) or re.search(r"denied|not authorized|permission", out, re.I):
            LOG.warning("[%s] 'page %s' was rejected (%s); show commands will press Space at the pager",
                        self.dev.ip, PAGE_LINES, " ".join(out.split())[:160])

    def __exit__(self, *exc):
        if self.conn:
            try:
                self.conn.disconnect()
            except Exception:  # noqa: BLE001
                pass

    def show(self, cmd: str, required: bool = True) -> str:
        self.check_allowed(cmd, "show")
        timeout = LONG_SHOW_TIMEOUT if cmd in LONG_SHOWS else SHOW_TIMEOUT
        out = self._read_interaction(cmd, timeout)
        if CLI_ERROR_RE.search(out[:300]):
            if required:
                raise StepError(f"'{cmd}' failed: {' '.join(out.split())[:200]}")
            return ""
        return out

    def _read_interaction(self, cmd: str, timeout: int) -> str:
        """Send one command. Space continues the pager. The bare hostname prompt ends it.

        The echo 'hostname# <cmd>' is not the end. 'banner exec #' is not the end.
        Space does not enter configuration mode.
        """
        prompt = self.prompt or self.conn.find_prompt().strip()
        self.prompt = prompt
        self.conn.write_channel(self.conn.normalize_cmd(cmd))
        raw = ""
        deadline = time.time() + timeout
        last_space = 0.0
        answered_pos = -1
        while time.time() < deadline:
            chunk = self.conn.read_channel()
            if chunk:
                raw += chunk
            folded = _fold_backspaces(raw)
            # The echo line is "hostname# <cmd>", so a bare hostname# is the end
            # only after that echo has been seen. A prompt reprint before the
            # echo must not finish the command.
            if cmd in folded and _last_line(folded) == prompt:
                return _finalize_show(folded, cmd, prompt)
            pos = _pager_pos(folded)
            if pos >= 0:
                now = time.time()
                if pos != answered_pos or now - last_space >= 0.4:
                    self.conn.write_channel(" ")
                    last_space = now
                    answered_pos = pos
                else:
                    time.sleep(0.05)
                continue
            time.sleep(0.01 if chunk else 0.05)
        tail = _last_line(_fold_backspaces(raw))[:160]
        raise StepError(
            f"'{cmd}' timed out after {timeout}s waiting for {prompt}; "
            f"last line was {tail!r}"
        )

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
