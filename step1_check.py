#!/usr/bin/env python3
"""
==============================================================================
 STEP 1 - CHECK                        impact: READ-ONLY
==============================================================================
 What it does:
   - Credential pre-check: log in to one device first. An auth failure stops the run (so a RADIUS/AD account is not locked)
   - SSH runs only show system / version / images / running-config / startup-config /
     https-server / vsf / aruba-central (or hpe-anw-central)
   - Prints hostname, model (including a mixed stack), part numbers, VSF member state, running version, partition versions,
     https-server auth, the live REST mode, Central state, and the upgrade target (including hops)
   - Preview the STEP 2 commands without sending them, and warn when running-config and startup-config differ
   - https-server auth: missing or different from ssh/default/console -> STEP 2 sends the synced method (this step does not change it)
   - Optional read-only REST GET. An SSH login failure is blocked by the credential pre-check.
     If SSH works but the same username and password fail on REST, prompt for an API username and password and retry.
     The prompt appears once per run and the answer is reused for later devices (Enter = do not ask again this run);
     set prompt_api_credentials: false in step1_check.yaml to never ask.
     That account is for diagnosis in this step only and is not saved; STEP 2-4 use the inventory account only (401 after STEP 2 sends the RADIUS auth path = fail)
 What it does not do:
   - no config change, no save, no image upload, no reboot
 Usage:
   python step1_check.py [--limit IP1,IP2] [--export]
==============================================================================
"""
from __future__ import annotations

import sys
import threading
from dataclasses import replace
from pathlib import Path

import yaml

from cxlib.common import LOG, AuthError, explain_exc, prompt_http_credentials
from cxlib.facts import assess_cli, config_lines, offline_text
from cxlib.rest import CXClient
from cxlib.runner import banner, build_parser, canary_gate, finish, run_parallel, start
from cxlib.ssh import CXSSH

STEP = "step1_check"
TITLE = "STEP 1 - CHECK  |  impact: READ-ONLY"
IMPACT = ["show commands and REST GET only. No config change, no save, no upload, no reboot."]
DEFAULTS = {
    "max_workers": 10,
    "test_rest_login": True,
    "prompt_api_credentials": True,
    "compare_startup_config": True,
}
COLUMNS = [("IP", "ip"), ("Hostname", "hostname"), ("Model", "model"), ("Part numbers", "part_numbers"), ("VSF", "vsf"),
           ("Running version", "version_before"), ("Hop path", "hop_path"), ("This round", "target_version"),
           ("primary", "primary_version"), ("secondary", "secondary_version"),
           ("Booted", "booted_image"), ("HTTPS auth", "https_auth"),
           ("REST mode", "rest_mode"), ("REST login", "rest_status"), ("Central", "central"),
           ("Status", "status"), ("Detail", "message")]


def main(argv=None) -> int:
    ap = build_parser(__file__, "STEP 1 - CHECK (read-only)", needs_confirm=False)
    ap.add_argument("--export", action="store_true", help="write detected models to inventory.detected.yaml")
    args = ap.parse_args(argv)
    inv, step, devices, results, run_id = start(args, STEP, DEFAULTS)
    st, conn = step["settings"], inv["connection"]
    banner(TITLE, IMPACT)

    def probe(dev):
        with CXSSH(dev, conn["ssh_port"], allow_config=False):
            pass

    api_cred = {"asked": False, "cred": None}
    api_lock = threading.Lock()

    def manual_api_cred(ip: str, reason: str):
        """Ask for the API account once per run and reuse it; after Enter (skip) do not ask again this run."""
        if not st["prompt_api_credentials"]:
            return None
        with api_lock:
            if not api_cred["asked"]:
                print(f"\n[{ip}] note: the API account entered here is reused for every similar device in this STEP 1 run, "
                      f"for diagnosis only, and is not saved")
                api_cred["cred"] = prompt_http_credentials(ip, reason)
                api_cred["asked"] = True
            return api_cred["cred"]

    def check(dev, res):
        with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
            ctx = assess_cli(ssh, dev, inv, res)
            startup = ssh.show("show startup-config", required=False) if st["compare_startup_config"] else ""
        if startup and config_lines(startup) != config_lines(ctx["running_raw"]):
            res.warnings.append("running-config and startup-config differ (unsaved changes); "
                                "STEP 2 write memory will save the current running-config, confirm that first")
        if st["test_rest_login"]:
            try:
                with CXClient(dev, conn) as c:
                    c.get_json("system", {"attributes": "hostname"})
                res.rest_status = "OK"
            except AuthError as e:
                # SSH succeeded. The same account cannot log in to the API. The typed API account is checked here only.
                LOG.warning("[%s] SSH login succeeded but REST authentication failed for the same account: %s", dev.ip, e)
                res.rest_status = "FAIL"
                cred = manual_api_cred(dev.ip, str(e))
                if not cred:
                    res.warnings.append("SSH succeeded, the same account cannot log in to the API, and no API account was entered; "
                                        "STEP 2 will send https-server auth copied from SSH, and will roll back and fail if the same account still fails")
                else:
                    try:
                        with CXClient(replace(dev, username=cred[0], password=cred[1]), conn) as c:
                            c.get_json("system", {"attributes": "hostname"})
                        res.rest_status = "OK(manual)"
                        res.warnings.append("REST login succeeded with the manually entered API account; it is valid for this step only. "
                                            "STEP 2 will send https-server auth copied from SSH, and will roll back and fail if the same account still fails")
                    except Exception as e2:  # noqa: BLE001
                        LOG.warning("[%s] the manually entered API account also failed: %s", dev.ip, explain_exc(e2))
                        res.warnings.append(f"REST authentication failed (the manually entered API account also failed): {explain_exc(e2)}")
            except Exception as e:  # noqa: BLE001
                res.rest_status = "FAIL"
                LOG.info("[%s] REST login test: %s", dev.ip, explain_exc(e))
                if not ctx["changes"]:
                    res.warnings.append(f"REST config looks ready but login failed: {explain_exc(e)}")
        if ctx["on_target"]:
            pending = [c for c, _ in ctx["changes"]]
            res.changes = pending
            if ctx["offline"] and not inv.get("allow_vsf_member_missing", False):
                res.warnings.append(f"Already on target, but VSF members not ready: {offline_text(ctx['offline'])}")
            if pending:
                res.warnings.append("Already on the final version. This step and STEP 2 do not change this switch. "
                                    "https-server still differs from SSH and was not sent: " + " ; ".join(pending))
            res.succeed("check", "ALREADY_ON_TARGET", f"already running target {ctx['target']}, no upgrade needed")
            return
        if res.members > 1:
            res.warnings.append(f"VSF stack of {res.members} members, STEP 3 reboots the whole stack")
        res.changes = [c for c, _ in ctx["changes"]]
        if ctx["blockers"]:
            res.fail("check", "; ".join(ctx["blockers"]), status="BLOCKED")
            return
        plan = (" ; ".join(res.changes) + " ; ") if res.changes else ""
        img = (f"{ctx['target_partition']} partition already has the target image (upload skipped)" if ctx["partition_has_target"]
               else f"image {ctx['image']['file']} to {ctx['target_partition']}")
        hop = f" [hop, run STEP 1-4 again to reach {ctx['final_target']}]" if ctx["is_hop"] else ""
        save = "write memory (ALL running-config) ; " if res.changes or not ctx["partition_has_target"] else "no save ; "
        res.succeed("check", "READY", f"{ctx['current']} -> {ctx['target']}{hop} | STEP2 will: {plan}{save}{img}")

    todo = canary_gate(devices, results, probe, "SSH")
    run_parallel(check, todo, results, "check", min(st["max_workers"], conn["max_workers"]))

    if args.export:
        out = Path(args.inventory).with_name("inventory.detected.yaml")
        cfg_user = str((inv.get("credentials") or {}).get("username") or "").strip()
        distinct_users = {d.username for d in devices}
        rows = []
        for d in devices:
            row = {"ip": d.ip, "model": results[d.ip].model if results[d.ip].model in inv["models"] else "",
                   "wave": d.wave}
            if (cfg_user and d.username != cfg_user) or (not cfg_user and len(distinct_users) > 1):
                row["username"] = d.username
            rows.append(row)
        with open(out, "w", encoding="utf-8") as f:
            f.write("# written by step1_check.py --export; leave model empty for a mixed stack (auto-detect); wave is kept\n")
            yaml.safe_dump({"devices": rows}, f, allow_unicode=True, sort_keys=False)
        print(f"exported: {out}")

    return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS,
                  "when this looks right, run python step2_stage.py")


if __name__ == "__main__":
    sys.exit(main())
