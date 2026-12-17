#!/usr/bin/env python3
"""
==============================================================================
 STEP 3 - REBOOT       impact: device reboot, service outage (SERVICE OUTAGE)
                       Run only inside a maintenance window.
==============================================================================
 Per device:
   1. Credential pre-check (one serial SSH login; an auth failure stops the run so the RADIUS/AD account is not locked)
   2. REST uses the inventory account only (STEP 2 already proved https-server uses the same auth as SSH); no manual API account.
      - If REST returns 401/unreachable, first check via read-only SSH whether the device is ALREADY_ON_TARGET
        (skipped by STEP 2 without touching https-server); if so, mark ALREADY_ON_TARGET so later waves are not blocked!
      - If the switch still needs an upgrade and REST is 401 -> fail (it did not pass STEP 2) and do not reboot
   3. Read-only REST check: the non-running partition is already the target (STEP 2 done) and every VSF member is up
   4. Print the plan by inventory wave and wait for REBOOT or reboot
   5. write memory -> read-only SSH show running-config saved as the pre-reboot snapshot (compared in STEP 4)
      -> boot the target partition (a VSF stack reboots as one unit)
   6. Wait until the conductor is on the target version and every configured VSF member is ready again
      Each login 401, GET 401, or other login HTTP error (403 and any other POST /login status) counts once.
      A connection failure while the switch is down does not count. get_json does not call relogin().
      After max_auth_failures (default 3) polling stops
      After settling, default_image must equal the booted partition or the result is not REBOOTED
   Waves run from low to high. The next wave starts only after the previous one succeeds.
   Put access/downstream switches in wave 1 and aggregation/core in wave 2, so a core reboot does not drop the path to downstream switches
 What it does not do:
   - no config change; no image upload; the old version stays on the previous partition for rollback
   - SSH is used only for the login pre-check, ALREADY_ON_TARGET check, and show running-config (read-only allow-list)
 Usage:
   python step3_reboot.py [--limit IP1,IP2] [--yes]
==============================================================================
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

import requests

from cxlib.common import (BASE_DIR, LOG, AuthError, Blocked, LoginHttpError, StepError, explain_exc,
                          norm_version, ver_tuple, write_private)
from cxlib.facts import (VSF_PLATFORMS, assess_cli, config_lines, default_image_problem, evaluate_rest,
                          firmware_state, get_chassis, offline_text)
from cxlib.rest import PERM_BOOT, PERM_SAVE, CXClient
from cxlib.runner import banner, build_parser, canary_gate, confirm, finish, run_parallel, start
from cxlib.ssh import CXSSH

STEP = "step3_reboot"
TITLE = "STEP 3 - REBOOT  |  impact: device reboot, service outage (SERVICE OUTAGE)"
IMPACT = [
    "write memory runs and the switch boots the new partition (a VSF stack reboots together). Traffic stops during the reboot.",
    "Confirm this is a maintenance window. Waves run in order, and the next wave starts only after the previous one succeeds.",
]
DEFAULTS = {
    "max_workers": 10,
    "save_config_before_reboot": True,
    "snapshot_config_before_reboot": True,
    "stop_on_wave_failure": True,
    "initial_wait": 180,
    "poll_interval": 30,
    "reboot_timeout": 2400,
    "post_boot_settle": 60,
    "max_auth_failures": 3,
    "auth_retry_wait": 120,
}
COLUMNS = [("wave", "wave"), ("IP", "ip"), ("Hostname", "hostname"), ("Model", "model"), ("Members", "members"),
           ("Before", "version_before"), ("Target", "target_version"), ("Booted", "booted_image"),
           ("After", "version_after"), ("Snapshot", "backup_file"),
           ("Status", "status"), ("Detail", "message")]

# TCP/TLS never came up, so POST /boot never left this host.
# An EOF or reset after the request is not "not delivered": a switch often cuts TLS as it reboots.
_NOT_DELIVERED = frozenset({
    "NewConnectionError", "NameResolutionError", "ConnectTimeoutError", "ProxyError",
})
_TLS_CLOSED = ("eof", "reset", "broken pipe", "connection aborted", "violation of protocol")


def _tls_closed_after_send(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}".lower()
    return any(token in text for token in _TLS_CLOSED)


def boot_not_delivered(exc: BaseException) -> bool:
    """Return whether POST /boot was never delivered.

    True: connect timeout, connection refused, DNS failure, proxy failure, TLS handshake failure.
    The caller must not wait for a reboot.
    False: the request was sent, then the read timed out or the connection was cut.
    The switch may already be rebooting.
    """
    stack = [exc]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if not isinstance(cur, BaseException) or id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, requests.exceptions.ConnectTimeout):
            return True
        if isinstance(cur, requests.exceptions.SSLError):
            if not _tls_closed_after_send(cur):
                return True
        elif type(cur).__name__ in _NOT_DELIVERED:
            return True
        reason = getattr(cur, "reason", None)
        if isinstance(reason, BaseException):
            stack.append(reason)
        for arg in getattr(cur, "args", ()):
            if isinstance(arg, BaseException):
                stack.append(arg)
        if isinstance(cur.__cause__, BaseException):
            stack.append(cur.__cause__)
        if isinstance(cur.__context__, BaseException):
            stack.append(cur.__context__)
    return False


def issue_boot(client, partition: str) -> None:
    """Boot one switch from partition. StepError means the request was not delivered; do not wait."""
    try:
        # [PRODUCTION WARNING] Boots the target partition. Traffic stops. This is the only POST /boot.
        response = client.request("POST", "boot", params={"image": partition}, timeout=60)
    except (requests.exceptions.ConnectionError, requests.exceptions.ReadTimeout,
            requests.exceptions.ChunkedEncodingError) as exc:
        if boot_not_delivered(exc):
            raise StepError(f"boot request never reached the switch, not treated as a reboot: {exc}") from exc
        LOG.warning("connection dropped after the boot request was sent; waiting for the reboot: %s", exc)
        return
    if response.status_code not in (200, 202, 204):
        hint = " (REST may be read-only, or the account is not an administrator)" if response.status_code in (401, 403, 404, 405) else ""
        raise StepError(f"boot command failed: HTTP {response.status_code}{hint} {response.text[:200]}")


def main(argv=None) -> int:
    args = build_parser(__file__, "STEP 3 - REBOOT (reboot, service outage)", needs_confirm=True).parse_args(argv)
    inv, step, devices, results, run_id = start(args, STEP, DEFAULTS)
    st, conn = step["settings"], inv["connection"]
    banner(TITLE, IMPACT)
    workers = min(st["max_workers"], conn["max_workers"])
    members_before: dict[str, int] = {}
    member_plans = {}
    boot_plans = {}
    is_vsf_platform: dict[str, bool] = {}
    broot = Path(conn["backup_dir"])
    backup_dir = (broot if broot.is_absolute() else BASE_DIR / broot) / run_id

    def member_state(members):
        return {m["member"]: (m["part_number"], m["serial"], m["ready"]) for m in members}

    def check_versions(fw, system):
        current, software = fw.get("current_version"), system.get("software_version")
        if not norm_version(current) or not norm_version(software) or ver_tuple(current) != ver_tuple(software):
            raise Blocked(f"Cannot confirm running version: firmware.current_version={current!r}, system.software_version={software!r}")

    def reboot_context(c, dev, res):
        ctx = evaluate_rest(c, dev, inv, res, require_vsf="auto")
        is_vsf_platform[dev.ip] = any(part in VSF_PLATFORMS for part in res.model.split("+"))
        check_versions(ctx["firmware"], ctx["system"])
        if not ctx["on_target"]:
            state, reason = firmware_state(c)
            if state not in ("success", "none"):
                raise Blocked(f"firmware/status={state}: {reason}; transfer/sync not complete, no reboot")
        return ctx

    def probe(dev):
        with CXSSH(dev, conn["ssh_port"], allow_config=False):
            pass

    def _check_already_on_target_via_ssh(dev, res) -> bool:
        """
        Avoid the ALREADY_ON_TARGET deadlock when STEP 2 skipped a switch that is already on the target version
        without configuring https-server: if REST fails with 401/unreachable, verify via read-only SSH whether
        the switch is already on target; if so, mark ALREADY_ON_TARGET so other waves are not blocked.
        """
        try:
            with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
                cli_ctx = assess_cli(ssh, dev, inv, res)
        except Exception:  # noqa: BLE001
            return False
        if not cli_ctx["on_target"]:
            return False
        if cli_ctx["offline"] and not inv.get("allow_vsf_member_missing", False):
            res.warnings.append(f"Already on target, but VSF members not ready: {offline_text(cli_ctx['offline'])}")
        res.succeed("plan", "ALREADY_ON_TARGET", "already on the target version, not rebooting (confirmed over read-only SSH)")
        return True

    def plan(dev, res):
        try:
            with CXClient(dev, conn) as c:
                ctx = reboot_context(c, dev, res)
        except AuthError as e:
            if _check_already_on_target_via_ssh(dev, res):
                return
            raise StepError(f"{e}; SSH works but REST authentication failed, so this device did not pass STEP 2 "
                            f"(the https-server RADIUS auth path is not ready). Run STEP 2 again; not rebooted")
        except (StepError, requests.RequestException) as e:
            if not isinstance(e, Blocked) and _check_already_on_target_via_ssh(dev, res):
                return
            if isinstance(e, StepError) and "REST" in str(e) and not isinstance(e, Blocked):
                raise StepError(f"{e} (REST is not ready, finish STEP 2 first)")
            raise
        members_before[dev.ip] = res.members
        member_plans[dev.ip] = member_state(ctx["members"])
        boot_plans[dev.ip] = (ctx["target"], ctx["target_partition"])
        if ctx["on_target"]:
            res.succeed("plan", "ALREADY_ON_TARGET", "already on the target version, not rebooting")
        elif ctx["offline"] and not inv.get("allow_vsf_member_missing", False):
            raise Blocked(f"VSF members not ready: {offline_text(ctx['offline'])}, reboot refused")
        elif not ctx["partition_has_target"]:
            res.fail("plan", f"{ctx['target_partition']} partition is not the target version {ctx['target']}, run STEP 2 first",
                     status="NOT_STAGED")
        else:
            res.succeed("plan", "READY_TO_REBOOT", f"will boot {ctx['target_partition']} ({ctx['target']})")

    todo = canary_gate(devices, results, probe, "SSH")
    run_parallel(plan, todo, results, "plan", workers)
    if st["stop_on_wave_failure"]:
        failed_wave = min((d.wave for d in devices if not results[d.ip].ok), default=None)
        for d in devices:
            if failed_wave is not None and d.wave > failed_wave and results[d.ip].status == "READY_TO_REBOOT":
                results[d.ip].fail("plan", f"wave {failed_wave} failed preflight; later wave not rebooted", status="SKIPPED")
    todo = [d for d in devices if results[d.ip].status == "READY_TO_REBOOT"]
    if not todo:
        return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS)

    waves = sorted({d.wave for d in todo})
    print("\nReboot plan (service outage):")
    for w in waves:
        print(f"  wave {w}:")
        for d in (x for x in todo if x.wave == w):
            r = results[d.ip]
            print(f"    {d.ip:<16} {r.hostname:<16} {r.model:<12} members {r.members}  "
                  f"{norm_version(r.version_before)} -> {r.target_version} (boot {r.target_partition})")
            if ver_tuple(r.version_before) < (10, 6, 0):
                print("      10.05.x first boot installs ServiceOS and BootROM (not failsafe). "
                      "This tool does not send allow-unsafe-updates. Do not interrupt power. Test one switch first.")
    if not confirm("REBOOT", f"Reboot these {len(todo)} devices? Traffic will stop.", getattr(args, "yes", False)):
        for d in todo:
            results[d.ip].fail("confirm", "not confirmed, not rebooted (the image is already on the target partition)", status="CANCELLED")
        return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS)

    def snapshot(dev, res):
        """Save running-config (read-only show) before the reboot; STEP 4 compares against it. A failure cancels the reboot."""
        try:
            with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
                running = ssh.show("show running-config")
                if not config_lines(running):
                    raise StepError("show running-config returned no config lines")
        except StepError as e:
            raise StepError(f"pre-reboot config snapshot failed: {e}; reboot cancelled "
                            f"(if no compare is needed, set snapshot_config_before_reboot: false in step3_reboot.yaml)")
        safe = re.sub(r"[^\w.-]", "_", f"{dev.ip}_{res.hostname}")
        path = backup_dir / f"{safe}_prereboot_running-config.txt"
        write_private(path, running)
        res.backup_file = str(path)
        LOG.info("[%s] pre-reboot config snapshot: %s", dev.ip, path)

    def wait_back(dev, target):
        """
        Wait until the conductor is on the target version, then until every configured VSF member is ready.
        Login 401, GET 401, and any other POST /login HTTP status (including 403) each count once.
        get_json does not call relogin(), so a retry does not send another RADIUS login inside that attempt.
        After max_auth_failures failures in total, polling stops. Each of those failures waits
        auth_retry_wait seconds, so the RADIUS/AD account is not locked.
        TCP failures while the switch is still down are not counted and use poll_interval.
        """
        start_t = time.time()
        expect = members_before.get(dev.ip, 1)
        time.sleep(st["initial_wait"])
        last, version_ok, auth_fail = "", False, 0
        while time.time() - start_t < st["reboot_timeout"]:
            try:
                with CXClient(dev, conn) as c:
                    cur = c.get_json("firmware").get("current_version", "")
                    if ver_tuple(cur) != ver_tuple(target):
                        last = f"device is up but the version is still {cur}"
                    else:
                        if not version_ok:
                            LOG.info("[%s] conductor is running %s (%ds)", dev.ip, cur, time.time() - start_t)
                            version_ok = True
                        chassis = get_chassis(c, require_vsf=is_vsf_platform.get(dev.ip, True))
                        ready = [m for m in chassis if m["ready"]]
                        offline = [m for m in chassis if not m["ready"]]
                        if len(ready) >= expect and (not offline or inv.get("allow_vsf_member_missing", False)):
                            LOG.info("[%s] %d/%d members ready", dev.ip, len(ready), expect)
                            time.sleep(st["post_boot_settle"])
                            return
                        last = (f"conductor is on {target}, but not every VSF member is ready ({len(ready)}/{expect}): "
                                f"{offline_text(offline)}")
            except (AuthError, LoginHttpError) as e:
                auth_fail += 1
                last = str(e)
                LOG.warning("[%s] REST authentication failed after reboot (%d/%d): %s",
                            dev.ip, auth_fail, st["max_auth_failures"], e)
                if auth_fail >= st["max_auth_failures"]:
                    raise StepError(f"REST authentication failed {auth_fail} times after the reboot; polling stopped so the "
                                    f"RADIUS/AD account is not locked. The switch may already be on the new version, "
                                    f"check show version over SSH/console: {e}")
                time.sleep(st["auth_retry_wait"])
                continue
            except Exception as e:  # noqa: BLE001 - connection errors during the reboot are expected
                last = explain_exc(e)
            time.sleep(st["poll_interval"])
        raise StepError(f"not ready within {st['reboot_timeout']}s after reboot: {last}")

    def reboot(dev, res):
        with CXClient(dev, conn, perms={PERM_SAVE, PERM_BOOT}) as c:
            ctx = reboot_context(c, dev, res)
            if ctx["on_target"]:
                res.succeed("reboot", "ALREADY_ON_TARGET", "already on the target version, reboot was not sent")
                return
            if not ctx["partition_has_target"]:
                raise StepError(f"{ctx['target_partition']} partition is not the target version, reboot cancelled")
            now = member_state(ctx["members"])
            if now != member_plans[dev.ip]:
                raise Blocked(f"VSF membership differs from confirmation (part/serial/ready): "
                              f"expected {member_plans[dev.ip]}, got {now}; "
                              f"not ready: {offline_text(ctx['offline']) or '-'}; reboot cancelled")
            if (ctx["target"], ctx["target_partition"]) != boot_plans[dev.ip]:
                raise Blocked(f"Boot plan changed: expected {boot_plans[dev.ip]}, got "
                              f"{ctx['target']}/{ctx['target_partition']}; reboot cancelled")
            if st["save_config_before_reboot"]:
                # [PRODUCTION WARNING] REST config save (same as write memory).
                # HTTP 200/201/202/204 means the save is complete. A REST export and an SSH
                # show running/startup-config export differ, so SSH output is not used to judge this REST save.
                r = c.request("PUT", "fullconfigs/startup-config",
                              params={"from": f"{c.prefix}/fullconfigs/running-config"})
                if r.status_code not in (200, 201, 202, 204):
                    raise StepError(f"write memory failed: HTTP {r.status_code} {r.text[:200]}, reboot cancelled")
            if st["snapshot_config_before_reboot"]:
                try:
                    snapshot(dev, res)
                except StepError as exc:
                    # If write memory already succeeded, the snapshot error must not hide that.
                    saved = "write memory already ran and the config is saved; " if st["save_config_before_reboot"] else ""
                    raise StepError(f"{saved}{exc}") from exc
                except Exception as exc:
                    saved = "write memory already ran and the config is saved; " if st["save_config_before_reboot"] else ""
                    raise StepError(f"{saved}{explain_exc(exc)}; reboot cancelled") from exc
            part = ctx["target_partition"]
            LOG.info("[%s] rebooting from %s ...", dev.ip, part)
            issue_boot(c, part)
            c.logged_in = False
        res.phase, res.status = "reboot", "REBOOTING"
        wait_back(dev, ctx["target"])
        with CXClient(dev, conn) as c:
            fw = c.get_json("firmware")
            res.version_after = fw.get("current_version", "")
            res.booted_image = fw.get("booted_image", "")
            check_versions(fw, c.get_json("system", {"attributes": "software_version"}))
            if ver_tuple(res.version_after) != ver_tuple(ctx["target"]) or res.booted_image != part:
                raise StepError(f"Boot result after settling: expected {ctx['target']}/{part}, "
                                f"got {res.version_after}/{res.booted_image}")
            image_problem = default_image_problem(fw.get("default_image"), res.booted_image)
            if image_problem:
                raise StepError(image_problem)
            members = get_chassis(c, require_vsf=is_vsf_platform.get(dev.ip, True))
        now = member_state(members)
        res.members = sum(m["ready"] for m in members)
        lost = [key for key, state in member_plans[dev.ip].items() if state[2] and now.get(key) != state]
        offline = [m for m in members if not m["ready"]]
        if lost or (offline and not inv.get("allow_vsf_member_missing", False)):
            raise StepError(f"VSF after settling: previously online members missing or changed: {lost}; "
                            f"not ready: {offline_text(offline) or '-'}")
        res.succeed("reboot", "REBOOTED_WITH_WARNING" if res.warnings else "REBOOTED",
                    f"running {res.version_after}, run STEP 4")

    for i, w in enumerate(waves):
        group = [d for d in todo if d.wave == w]
        LOG.info("starting wave %s: %s", w, ", ".join(d.ip for d in group))
        run_parallel(reboot, group, results, "reboot", workers)
        failed = [d for d in group if not results[d.ip].ok]
        if failed and st["stop_on_wave_failure"] and i < len(waves) - 1:
            LOG.error("wave %s has %d failures, later waves are stopped", w, len(failed))
            for d in todo:
                if d.wave > w:
                    results[d.ip].fail("reboot", f"wave {w} had a failure, this device was not rebooted", status="SKIPPED")
            break

    return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS,
                  "run python step4_verify.py for the final check")


if __name__ == "__main__":
    sys.exit(main())
