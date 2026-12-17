#!/usr/bin/env python3
"""
==============================================================================
 STEP 2 - STAGE        impact: CONFIG CHANGE + image written to the standby partition
                       no reboot, no traffic impact
==============================================================================
 Per device:
   1. Credential pre-check (one serial login, auth failure stops the run) -> read-only SSH assessment -> type UPLOAD or upload
   2. Back up running-config and startup-config to backups/<timestamp>/ (mode 0600 on POSIX)
   3. Send the following (at most 2 lines; every other command is blocked):
        aaa authentication login https-server <copy of effective ssh/default/console method>
          sent when the line is missing, or when it differs from effective SSH auth (rollback restores the old line)
        https-server rest access-mode read-write   (only when show https-server is read-only)
   4. Checks: show https-server is read-write, the auth line is present, REST login works, and the account is an administrator.
      An SSH login failure is blocked by the credential pre-check. This step is the only gate for the REST (RADIUS) auth path:
      if SSH works but the same account still fails REST (401 / not an administrator), no manual account is accepted;
      the device fails here and is not carried into STEP 3.
      A failed pre-save check rolls back the auth line and read-write from this run, then does not save or upload.
      After write memory succeeds, read-write stays.
   5. write memory (save the config), then read show startup-config to confirm the new lines were saved
      (the command output text is not used to decide success)
   6. Check SHA256 for this round's target or hop, then write the image with REST to the partition that is not running,
      poll firmware/status until it finishes, and check the partition version
 What it does not do:
   - no other config is changed; the running partition is not overwritten; no reboot
 Usage:
   python step2_stage.py [--limit IP1,IP2] [--yes]
==============================================================================
"""
from __future__ import annotations

import re
import sys
import threading
import time
from pathlib import Path

import requests

from cxlib.common import BASE_DIR, LOG, AuthError, Blocked, ConfigError, StepError, explain_exc, ver_tuple, write_private
from cxlib.facts import RO_CMD, RW_CMD, assess_cli, evaluate_rest, firmware_state, offline_text, parse_running, parse_show_https_server
from cxlib.images import ImageStore
from cxlib.inventory import SFTP_KEYS, resolve_secret
from cxlib.rest import PERM_UPLOAD, CXClient
from cxlib.runner import banner, build_parser, canary_gate, close_logging, confirm, finish, run_parallel, start
from cxlib.ssh import CXSSH

try:
    from requests_toolbelt.multipart.encoder import MultipartEncoder
except ImportError:  # pragma: no cover
    MultipartEncoder = None

STEP = "step2_stage"
TITLE = "STEP 2 - STAGE  |  impact: CONFIG CHANGE + image written to the standby partition, no reboot"
IMPACT = [
    "Config that may change: https-server auth is set to the SSH method when it is missing or different; REST is set to read-write when it is not",
    "write memory runs, and the old image on the non-running partition is overwritten.",
    "No reboot. A failed pre-save check rolls back this run's auth line and read-write; after a successful save, read-write stays.",
]
DEFAULTS = {
    "max_workers": 10,
    "max_parallel_uploads": 5,
    "transfer_method": "sftp_relay",
    "local_path": "",
    "remote_vrf": "default",
    "image_cache_dir": "images",
    "upload_timeout": 3600,
    "transfer_timeout": 3600,
    "rest_ready_timeout": 90,
    "vsf_sync_wait": 120,
}
COLUMNS = [("IP", "ip"), ("Hostname", "hostname"), ("Model", "model"), ("Running version", "version_before"),
           ("primary", "primary_version"), ("secondary", "secondary_version"), ("Target", "target_version"),
           ("Target partition", "target_partition"), ("Changes", "changes"), ("Status", "status"), ("Detail", "message")]


def main(argv=None) -> int:
    args = build_parser(__file__, "STEP 2 - STAGE (config change + image upload, no reboot)", needs_confirm=True).parse_args(argv)
    inv, step, devices, results, run_id = start(args, STEP, DEFAULTS, {"sftp": SFTP_KEYS})
    st, conn = step["settings"], inv["connection"]
    if st["transfer_method"] not in ("sftp_relay", "local", "remote_url"):
        print("configuration error: transfer_method must be sftp_relay, local, or remote_url")
        close_logging()
        return 2
    if st["transfer_method"] in ("sftp_relay", "local") and MultipartEncoder is None:
        print("requests-toolbelt is missing (required for local/SFTP upload). Run pip install -r requirements.txt. No device was contacted")
        close_logging()
        return 2
    banner(TITLE, IMPACT)
    workers = min(st["max_workers"], conn["max_workers"])
    sftp_cfg = step["sftp"]
    fallback_local = st["local_path"] or inv.get("local_path", "")
    images = ImageStore(sftp_cfg, st["image_cache_dir"],
                        fallback_local_path=fallback_local,
                        force_local=(st["transfer_method"] == "local"))
    if images.sftp_enabled and fallback_local:
        LOG.info("sftp.host is set (%s), so images come from SFTP. To upload local_path instead, clear sftp.host or set transfer_method: local",
                 sftp_cfg["host"])
    upload_sem = threading.Semaphore(max(1, int(st["max_parallel_uploads"])))
    broot = Path(conn["backup_dir"])
    backup_dir = (broot if broot.is_absolute() else BASE_DIR / broot) / run_id
    planned_images: dict[str, dict] = {}
    needs_upload = {}

    # ---------------- phase A: credential pre-check + read-only assessment ----------------
    def probe(dev):
        with CXSSH(dev, conn["ssh_port"], allow_config=False):
            pass

    def plan(dev, res):
        with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
            ctx = assess_cli(ssh, dev, inv, res)
        res.changes = [c for c, _ in ctx["changes"]]
        if ctx["on_target"]:
            pending = res.changes
            res.changes = []
            if ctx["offline"] and not inv.get("allow_vsf_member_missing", False):
                res.warnings.append(f"Already on target, but VSF members not ready: {offline_text(ctx['offline'])}")
            if pending:
                res.warnings.append("Already on target, config was not sent: " + " ; ".join(pending))
            res.succeed("plan", "ALREADY_ON_TARGET", f"already running target {ctx['target']}, skipped, no config change")
        elif ctx["blockers"]:
            raise Blocked("; ".join(ctx["blockers"]))
        else:
            planned_images[dev.ip] = ctx["image"]
            needs_upload[dev.ip] = not ctx["partition_has_target"]
            res.succeed("plan", "PLANNED", f"image {ctx['image']['file']} -> {ctx['target_partition']}")

    todo = canary_gate(devices, results, probe, "SSH")
    run_parallel(plan, todo, results, "plan", workers)
    todo = [d for d in devices if results[d.ip].status == "PLANNED"]
    if not todo:
        return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS)

    unique_images = {
        (img.get("version", ""), img["file"], img.get("local_path", ""), img.get("url", ""), img.get("sha256", "")): img
        for ip, img in planned_images.items() if needs_upload[ip]
    }
    image_report = []   # for the manual check before UPLOAD: (version, file, source, SHA256, result)
    if st["transfer_method"] in ("sftp_relay", "local"):
        need_sftp = any(not images.use_local(img) for img in unique_images.values())
        if need_sftp and images.sftp_enabled:
            if not sftp_cfg.get("username"):
                try:
                    sftp_cfg["username"] = input(f"SFTP ({sftp_cfg['host']}) username: ").strip()
                except EOFError:
                    sftp_cfg["username"] = ""
                if not sftp_cfg["username"]:
                    print("configuration error: sftp.username must not be empty; no device was changed")
                    close_logging()
                    return 2
            if not sftp_cfg.get("password") and not sftp_cfg.get("key_file"):
                try:
                    sftp_cfg["password"] = resolve_secret("", sftp_cfg.get("password_env", "SFTP_PASSWORD"),
                                                          f"SFTP {sftp_cfg['username']}@{sftp_cfg['host']} password: ")
                except ConfigError as e:
                    print(f"configuration error: {e}; no device was changed")
                    close_logging()
                    return 2
        for _, img in sorted(unique_images.items()):
            ver = img.get("version") or "?"
            if not img.get("sha256"):
                LOG.warning("version %s (%s) has no sha256, SHA256 check skipped", ver, img["file"])
            try:
                size, local_file = images.check_remote(img)
                if local_file is None:
                    local_file = images.get_local(img)
                state = "match (computed)" if img.get("sha256") else "no sha256 configured, not checked"
                image_report.append((ver, img["file"], f"{local_file} ({size / 1e6:.1f} MB)",
                                     img.get("sha256") or "-", state))
            except (StepError, OSError) as e:
                ips = ", ".join(ip for ip, planned in planned_images.items() if planned == img)
                print(f"[{ips}] image check failed for {img['file']}: {e}; no device was changed")
                close_logging()
                return 2
    else:
        missing = [img["file"] for img in unique_images.values() if not img["url"]]
        if missing:
            print(f"remote_url requires a url in inventory for: {missing}; no device was changed")
            close_logging()
            return 2
        for _, img in sorted(unique_images.items()):
            image_report.append((img.get("version") or "?", img["file"], f"URL {img['url']}",
                                 img.get("sha256") or "-", "the switch pulls it; this tool cannot check SHA256"))

    print("\nImage check (verify version / file / SHA256 by hand):")
    for ver, fname, src, sha, state in sorted(image_report):
        print(f"  version {ver}  {fname}\n    source: {src}\n    SHA256: {sha}  [{state}]")
    print("\nUPLOAD plan:")
    for d in todo:
        r = results[d.ip]
        chg = " ; ".join(r.changes) if r.changes else "(no config change)"
        save = "write memory (save ALL running-config)" if r.changes or needs_upload[d.ip] else "no save or upload"
        img_act = (f"image {r.image_file} -> {r.target_partition} ({r.target_version})" if needs_upload[d.ip]
                   else f"{r.target_partition} partition already has target image ({r.target_version}, upload skipped)")
        print(f"  {d.ip:<16} {r.hostname:<16} {r.model:<12} config: {chg} ; {save} ; {img_act}")
    if not confirm("UPLOAD", f"Apply the config change and image upload to these {len(todo)} devices?", getattr(args, "yes", False)):
        for d in todo:
            results[d.ip].fail("confirm", "not confirmed, nothing was changed", status="CANCELLED")
        return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS)

    # ---------------- phase B: apply ----------------
    def rest_ready(dev) -> tuple:
        """REST login plus an administrator check.
        Each HTTP 401 is one authentication failure. get_json does not call relogin(), so there is no second RADIUS login inside one attempt.
        At most 2 authentication failures per device, then the change is rolled back.
        Login errors other than HTTP 401 (login HTTP 403, connection failure, timeout) log in again every 30 seconds until rest_ready_timeout.
        GET fullconfigs 401/403 still returns immediately. The switch sends these logins to RADIUS as the NAS.
        Returns (error, is_auth_failure). An empty error means the check passed."""
        deadline = time.time() + st["rest_ready_timeout"]
        last, auth_fail = "", 0
        while True:
            if time.time() >= deadline:
                return last, False
            try:
                with CXClient(dev, conn) as c:
                    c.get_json("system", {"attributes": "hostname"})
                    r = c.request("GET", "fullconfigs/running-config", timeout=max(conn["request_timeout"], 60))
                    if r.status_code in (401, 403):
                        return (f"this account is not an administrator over REST (GET fullconfigs returned HTTP {r.status_code}), "
                                f"check the RADIUS role"), False
                    if r.status_code != 200:
                        raise StepError(f"GET fullconfigs returned HTTP {r.status_code}")
                return "", False
            except AuthError as e:
                auth_fail += 1
                last = str(e)
                if auth_fail >= 2:
                    return last, True
                time.sleep(10)
                continue
            except Exception as e:  # noqa: BLE001
                last = explain_exc(e)
            time.sleep(30)

    def wait_fw_status(c, timeout):
        deadline = time.time() + timeout
        while True:
            state, reason = firmware_state(c)
            if state == "failure":
                raise StepError(f"firmware transfer/sync failed: {reason}")
            if state != "in_progress":
                return state
            if time.time() > deadline:
                raise StepError("firmware transfer/sync timed out (firmware/status is still in_progress)")
            time.sleep(10)

    def wait_partition(c, part, target, timeout=300):
        deadline = time.time() + timeout
        while True:
            ver = c.get_json("firmware").get(f"{part}_version", "")
            if ver_tuple(ver) == ver_tuple(target):
                return
            if time.time() > deadline:
                raise StepError(f"after the image write, {part} partition version is {ver!r}, not {target}")
            time.sleep(10)

    def upload_and_verify(dev, ctx, res):
        """Prepare the local image and acquire the upload slot BEFORE opening the upload REST session, avoiding the switch 20-min idle timeout while queued."""
        image, part = ctx["image"], ctx["target_partition"]
        local = images.get_local(image) if st["transfer_method"] in ("sftp_relay", "local") else None
        sem_held = False
        if local is not None:
            upload_sem.acquire()
            sem_held = True
        try:
            with CXClient(dev, conn, perms={PERM_UPLOAD}) as c:
                if firmware_state(c)[0] == "in_progress":
                    raise StepError("a firmware transfer is already in progress")
                active = c.get_json("firmware").get("booted_image")
                if active != ctx["booted"]:
                    raise Blocked(f"Active partition changed before upload: expected {ctx['booted']}, got {active!r}; not uploading to {part}")
                if local is not None:
                    LOG.info("[%s] uploading %s (version %s) -> %s ...",
                             res.ip, local, image.get("version", ctx["target"]), part)
                    with open(local, "rb") as f:
                        m = MultipartEncoder(fields={"fileupload": (image["file"], f, "application/octet-stream")})
                        r = c.request("POST", "firmware", params={"image": part}, data=m,
                                      headers={"Content-Type": m.content_type},
                                      timeout=(conn["request_timeout"], st["upload_timeout"]))
                    upload_sem.release()
                    sem_held = False
                    # Same rule as HPE pyaoscx file_upload: local POST /firmware is complete only on HTTP 200.
                    # 201/202/204 are not success, so an accepted-but-unfinished transfer is not treated as done.
                    if r.status_code != 200:
                        hint = " (REST may be read-only, or the account is not an administrator; a read-only write often returns HTTP 404)" if r.status_code in (401, 403, 404, 405) else ""
                        raise StepError(f"image upload failed: HTTP {r.status_code}{hint} {r.text[:200]}")
                else:
                    LOG.info("[%s] switch pulls %s -> %s ...", res.ip, image["url"], part)
                    r = c.request("PUT", "firmware",
                                  params={"image": part, "from": image["url"], "vrf": st["remote_vrf"]},
                                  timeout=(conn["request_timeout"], st["transfer_timeout"]))
                    # Per HPE pyaoscx, PUT firmware accepts HTTP 200 / 202 / 204 (or HTTP 400 'in progress')
                    if r.status_code not in (200, 202, 204) and "in progress" not in r.text.lower():
                        hint = " (REST may be read-only, or the account is not an administrator; a read-only write often returns HTTP 404)" if r.status_code in (401, 403, 404, 405) else ""
                        raise StepError(f"image pull request failed: HTTP {r.status_code}{hint} {r.text[:200]}")
                    time.sleep(5)
                wait_fw_status(c, st["transfer_timeout"])
                wait_partition(c, part, ctx["target"])
                if res.members > 1:
                    LOG.info("[%s] VSF %d members, waiting %ds for the image to sync", res.ip, res.members, st["vsf_sync_wait"])
                    time.sleep(st["vsf_sync_wait"])
                    wait_fw_status(c, st["transfer_timeout"])
                LOG.info("[%s] %s partition is now %s", res.ip, part, ctx["target"])
                fw = c.get_json("firmware")
                res.primary_version = fw.get("primary_version", "") or ""
                res.secondary_version = fw.get("secondary_version", "") or ""
        finally:
            if sem_held:
                upload_sem.release()

    def apply(dev, res):
        confirmed_partition = res.target_partition
        with CXSSH(dev, conn["ssh_port"], allow_config=True) as ssh:
            ctx = assess_cli(ssh, dev, inv, res)
            if ctx["on_target"]:
                res.succeed("stage", "ALREADY_ON_TARGET", "already on the target version, skipped")
                return
            if ctx["blockers"]:
                raise Blocked("; ".join(ctx["blockers"]))
            commands = [cmd for cmd, _ in ctx["changes"]]
            if commands != res.changes:
                raise Blocked(f"Config commands differ from confirmation: approved {res.changes}, now needed {commands}; "
                              "no device changes, review STEP 2 again")
            if ctx["image"] != planned_images[dev.ip]:
                raise Blocked("The required image differs from the checked plan; run STEP 2 again")
            if ctx["target_partition"] != confirmed_partition:
                raise Blocked(f"Target partition differs from confirmation: expected {confirmed_partition}, got {ctx['target_partition']}")
            if needs_upload[dev.ip] != (not ctx["partition_has_target"]):
                raise Blocked("Image readiness changed after confirmation; review the save/upload plan again")
            startup = ssh.show("show startup-config")
            if not startup.strip() or not ctx["running_raw"].strip():
                raise StepError("Empty startup-config or running-config; cannot back up, no device changes")
            safe = re.sub(r"[^\w.-]", "_", f"{dev.ip}_{res.hostname}")
            write_private(backup_dir / f"{safe}_running-config.txt", ctx["running_raw"])
            startup_path = backup_dir / (dev.ip.replace(":", "_") + ".txt")
            write_private(startup_path, startup)
            res.backup_file = str(startup_path)

            applied = []
            run_after = ctx["run"]
            res.changes = []
            try:
                # [PRODUCTION WARNING] config is sent below (at most 2 lines, limited by the cxlib/ssh.py allow-list); a failure rolls back
                for cmd, rb in ctx["changes"]:
                    LOG.info("[%s] sending: %s", dev.ip, cmd)
                    ssh.configure([cmd])
                    applied.append((cmd, rb))
                https_now = parse_show_https_server(ssh.show("show https-server", required=False))
                if https_now["rest_mode"] != "read-write":
                    raise StepError(f"after the change, show https-server reports REST {https_now['rest_mode']}, not read-write")
                if applied:
                    run_after = parse_running(ssh.show("show running-config"))
                for cmd, _ in applied:
                    if cmd.startswith("aaa authentication login https-server"):
                        actual = run_after["https_auth"]
                        if cmd.split() != actual.split():
                            raise StepError(f"HTTPS AAA differs from plan: expected {cmd!r}, got {actual!r}")
                err, is_auth = rest_ready(dev)
                if err and is_auth:
                    err = (f"{err}; SSH works, but with https-server using the same auth as SSH the same account is still "
                           f"rejected over REST. Check the RADIUS policy for HTTPS logins (Service-Type / NAS conditions)")
                if err:
                    raise StepError(f"REST check failed after the config change: {err}")
            except Exception as e:
                msg = explain_exc(e)
                rollback = [rb for _, rb in reversed(applied) if rb]
                skipped = [c for c, rb in applied if not rb]
                if rollback:
                    try:
                        ssh.configure(rollback)
                        msg += f" | rolled back ({' ; '.join(rollback)})"
                    except Exception as e2:  # noqa: BLE001
                        msg += f" | rollback failed: {explain_exc(e2)} — check the switch manually"
                if skipped:
                    msg += f" | these commands have no rollback and remain in running-config: {'; '.join(skipped)}"
                raise StepError(msg + " | config was not saved")
            res.changes = [c for c, _ in applied]
            # [PRODUCTION WARNING] save the config, then read startup-config to confirm the new lines were saved.
            # When a non-mgmt VRF (such as https-server vrf default) is enabled, AOS-CX defaults REST to read-only,
            # so read-write appears explicitly in running-config and is included in must_have to confirm persistence.
            top_norm = {" ".join(ln.split()) for ln in run_after["top"]}
            must_have = [c for c, _ in applied
                         if c.startswith("aaa authentication login https-server") or " ".join(c.split()) in top_norm]
            must_not = [RO_CMD] if any(c == RW_CMD for c, _ in applied) else []
            saved_config = bool(applied or needs_upload[dev.ip])
            if saved_config:
                try:
                    save_warn = ssh.write_memory(must_have, must_not)
                except StepError as e:
                    sent_hint = f"sent ({' ; '.join(res.changes)}) " if res.changes else ""
                    raise StepError(f"{sent_hint}{e} | image not uploaded")
                if save_warn:
                    res.warnings.append(save_warn)
                LOG.info("[%s] write memory done and startup-config confirmed", dev.ip)
            else:
                persisted = parse_running(startup)
                for cfg_key in ("https_auth", "default_auth" if not ctx["run"]["https_auth"] else None):
                    if cfg_key and persisted[cfg_key].split() != ctx["run"][cfg_key].split():
                        res.warnings.append(f"startup-config {cfg_key} differs from running config; authentication may change on reboot, not saved")
                if persisted["rest_mode"] == "read-only" or (ctx["run"]["rest_mode"] == "read-write" and not persisted["rest_mode"]):
                    res.warnings.append("startup-config does not confirm the current REST read-write mode; not saved")

        try:
            # Use a short-lived read-only session to inspect partitions/members and log out right away so no session sits idle in the upload queue
            with CXClient(dev, conn) as c:
                rctx = evaluate_rest(c, dev, inv, res, require_vsf="auto")
                if rctx["partition_has_target"]:
                    wait_fw_status(c, st["transfer_timeout"])
            if rctx["image"] != planned_images[dev.ip] or rctx["target_partition"] != ctx["target_partition"]:
                raise Blocked("REST image or target partition differs from the SSH plan; not uploading")
            if rctx["offline"] and not inv.get("allow_vsf_member_missing", False):
                raise Blocked(f"VSF members not ready: {offline_text(rctx['offline'])}, image was not uploaded")
            if rctx["partition_has_target"]:
                LOG.info("[%s] %s partition is already the target version, upload skipped", dev.ip, rctx["target_partition"])
            else:
                if not needs_upload[dev.ip]:
                    raise Blocked("REST did not confirm the staged image; upload was not approved. Run STEP 2 again")
                upload_and_verify(dev, rctx, res)
        except (StepError, requests.RequestException) as e:
            saved = "config was saved; " if saved_config else ""
            raise (Blocked if isinstance(e, Blocked) else StepError)(f"{saved}{explain_exc(e)}")
        hop = f" [hop; after STEP 4 run STEP 1-4 again to reach {rctx['final_target']}]" if rctx["is_hop"] else ""
        res.succeed("stage", "STAGED_WITH_WARNING" if res.warnings else "STAGED",
                    f"{rctx['target_partition']} partition is ready ({rctx['target']}), waiting for the STEP 3 reboot{hop}")

    run_parallel(apply, todo, results, "stage", workers)
    return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS,
                  "in a maintenance window, run python step3_reboot.py")


if __name__ == "__main__":
    sys.exit(main())
