#!/usr/bin/env python3
"""
==============================================================================
 STEP 4 - VERIFY                       impact: READ-ONLY
==============================================================================
 What it does:
   - Credential pre-check (one serial SSH login; an auth failure stops the run)
   - REST uses the inventory account only (no manual API account):
       * If the switch was ALREADY_ON_TARGET (skipped by STEP 2 without touching https-server) and REST returns 401/unreachable,
         fall back to read-only SSH verification and report VERIFIED instead of a false failure;
       * If the switch was supposed to upgrade via STEP 2/3 and REST is still 401 -> fail (the device did not pass STEP 2)
   - Read-only REST check: running version == this round's target (both firmware and system)
   - default boot partition must equal the running partition. A missing or different default_image is FAILED, not a warning
   - every VSF member is online
   - Compare with the STEP 1 report: version before, hostname, online member count, part numbers
   - Config compare (read-only SSH show running-config / startup-config):
       running-config after the upgrade vs this round's STEP 3 pre-reboot snapshot (IPv6-safe and filtered by baseline timestamp);
       differences are written to reports/<time>_step4_config_diff/<IP>.diff
       running-config vs startup-config after the upgrade
       a device whose STEP 1 baseline is ALREADY_ON_TARGET (not upgraded this round) skips the before/after compare
       and gets no "no snapshot" warning
   - Output: running version, next version (Next), remaining path (HopPath), and whether another upgrade is needed
       stopped on a hop (for example 10.10.1071 / 10.13.1090) -> HOP_DONE, run STEP 1-4 again
       on the final version (target_version)                  -> VERIFIED, Next says no upgrade needed
 What it does not do:
   - no config change, no save, no upload, no reboot
 Usage:
   python step4_verify.py [--limit IP1,IP2]
==============================================================================
"""
from __future__ import annotations

import difflib
import json
import re
import sys
from pathlib import Path

import requests

from cxlib.common import BASE_DIR, LOG, AuthError, StepError, explain_exc, norm_version, ver_tuple, write_private
from cxlib.facts import assess_cli, config_lines, default_image_problem, evaluate_rest, offline_text, parse_show_images
from cxlib.inventory import resolve_path
from cxlib.rest import CXClient
from cxlib.runner import banner, build_parser, canary_gate, finish, run_parallel, start
from cxlib.ssh import CXSSH

STEP = "step4_verify"
TITLE = "STEP 4 - VERIFY  |  impact: READ-ONLY"
IMPACT = ["REST GET and SSH show only. No config change, no save, no upload, no reboot."]
DEFAULTS = {
    "max_workers": 10,
    "baseline_report": "latest",
    "compare_config": True,
    "fail_on_warning": False,
}
COLUMNS = [("IP", "ip"), ("Hostname", "hostname"), ("Model", "model"), ("Members", "members"),
           ("Before", "version_before"), ("Running", "version_after"), ("Target", "target_version"),
           ("Next", "next_version"), ("HopPath", "hop_path"), ("primary", "primary_version"),
           ("secondary", "secondary_version"), ("Booted", "booted_image"), ("ConfigDiff", "config_diff"), ("Status", "status"), ("Detail", "message")]
NO_MORE_UPGRADE = "none (already on the final version)"
_RUN_ID_RE = re.compile(r"^(\d{8}_\d{6})_")


def load_baseline(setting: str, report_dir: str) -> tuple[dict, str]:
    """
    Load the STEP 1 JSON report as the pre-upgrade baseline and return (records_by_ip, baseline_run_id).
    latest = newest step1_check report; empty = skip the compare.
    """
    if not setting:
        return {}, ""
    rroot = Path(report_dir)
    rdir = rroot if rroot.is_absolute() else BASE_DIR / rroot
    if setting == "latest":
        files = sorted(rdir.glob("*_step1_check.json"))
        if not files:
            LOG.warning("no STEP 1 report found, baseline compare skipped")
            return {}, ""
        path = files[-1]
    else:
        path = resolve_path(setting)
    LOG.info("baseline report: %s", path)
    m = _RUN_ID_RE.match(path.name)
    baseline_run_id = m.group(1) if m else ""
    with open(path, encoding="utf-8") as f:
        return {r["ip"]: r for r in json.load(f) if r.get("hostname") or r.get("version_before")}, baseline_run_id


def main(argv=None) -> int:
    args = build_parser(__file__, "STEP 4 - VERIFY (read-only)", needs_confirm=False).parse_args(argv)
    inv, step, devices, results, run_id = start(args, STEP, DEFAULTS)
    st, conn = step["settings"], inv["connection"]
    banner(TITLE, IMPACT)
    baseline, baseline_run_id = load_baseline(st["baseline_report"], conn["report_dir"])
    rroot = Path(conn["report_dir"])
    diff_dir = (rroot if rroot.is_absolute() else BASE_DIR / rroot) / f"{run_id}_step4_config_diff"
    broot = Path(conn["backup_dir"])
    backup_root = broot if broot.is_absolute() else BASE_DIR / broot

    def probe(dev):
        with CXSSH(dev, conn["ssh_port"], allow_config=False):
            pass

    def latest_snapshot(ip: str, hostname: str):
        """
        Newest STEP 3 pre-reboot snapshot for this IP in this round under backups/<time>/:
          - Uses the same filename sanitization as step3_reboot.py (IPv6-safe)
          - When baseline_run_id is set, ignores snapshots older than this round's STEP 1 baseline
        """
        if not backup_root.is_dir():
            return None
        exact_prefix = re.sub(r"[^\w.-]", "_", f"{ip}_{hostname}") if hostname else ""
        safe_ip = re.sub(r"[^\w.-]", "_", ip)
        candidates = []
        if exact_prefix:
            candidates = list(backup_root.glob(f"*/{exact_prefix}_prereboot_running-config.txt"))
        if not candidates:
            candidates = list(backup_root.glob(f"*/{safe_ip}_*_prereboot_running-config.txt"))
        if baseline_run_id:
            candidates = [p for p in candidates if p.parent.name >= baseline_run_id]
        candidates.sort(key=lambda p: p.parent.name)
        return candidates[-1] if candidates else None

    def compare_config(dev, res, upgraded_this_round: bool):
        """upgraded_this_round=False (STEP 1 baseline is ALREADY_ON_TARGET): check running/startup only, no before/after compare."""
        snap = latest_snapshot(dev.ip, res.hostname)
        try:
            with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
                running = ssh.show("show running-config")
                startup = ssh.show("show startup-config", required=False)
        except StepError as e:
            res.config_diff = "not compared"
            res.warnings.append(f"could not read the config over SSH, config compare skipped: {explain_exc(e)}")
            return
        after = config_lines(running)
        if not config_lines(startup):
            res.warnings.append("No startup-config lines available; cannot confirm startup matches running-config")
        elif config_lines(startup) != after:
            res.warnings.append("after the upgrade, running-config differs from startup-config (unsaved config)")
        if not upgraded_this_round:
            res.config_diff = "not upgraded this round, not compared"
            return
        if snap is None:
            if not st["baseline_report"]:
                res.config_diff = "baseline disabled, no snapshot"
                return
            res.config_diff = "no snapshot"
            res.warnings.append("no STEP 3 pre-reboot snapshot for this round found (backups/<round_time>/<IP>_*_prereboot_running-config.txt), "
                                "before/after config compare skipped")
            return
        before = config_lines(snap.read_text(encoding="utf-8"))
        if before == after:
            res.config_diff = "identical"
            return
        diff = list(difflib.unified_diff(before, after, f"before reboot {snap}", "after upgrade show running-config",
                                         lineterm=""))
        added = sum(1 for ln in diff if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in diff if ln.startswith("-") and not ln.startswith("---"))
        path = diff_dir / (re.sub(r"[^\w.-]", "_", f"{dev.ip}_{res.hostname}") + ".diff")
        write_private(path, "\n".join(diff) + "\n")
        res.config_diff = f"+{added}/-{removed} lines"
        res.warnings.append(f"running-config changed across the upgrade (+{added}/-{removed} lines), see {path}; "
                            f"the new version may rewrite or add default lines, review it manually")

    def _verify_already_on_target_via_ssh(dev, res, b) -> bool:
        """
        Verify via read-only SSH when a switch was ALREADY_ON_TARGET in STEP 1 (or baseline is disabled)
        and STEP 2 skipped enabling https-server, avoiding a false REST 401 failure.
        """
        if b is not None and b.get("status") != "ALREADY_ON_TARGET":
            return False
        try:
            with CXSSH(dev, conn["ssh_port"], allow_config=False) as ssh:
                cli_ctx = assess_cli(ssh, dev, inv, res)
                imgs = parse_show_images(ssh.show("show images"))
        except Exception:  # noqa: BLE001
            return False
        if not cli_ctx["on_target"]:
            return False
        if cli_ctx["offline"] and not inv.get("allow_vsf_member_missing", False):
            res.warnings.append(f"VSF members not ready: {offline_text(cli_ctx['offline'])}")
        res.version_before = (b or {}).get("version_before") or cli_ctx["raw_version"]
        res.version_after = cli_ctx["raw_version"]
        res.next_version = NO_MORE_UPGRADE
        planned_partition = (b or {}).get("target_partition")
        if planned_partition and planned_partition != res.booted_image:
            raise StepError(f"Boot partition mismatch for this round: planned {planned_partition}, running {res.booted_image!r}")
        image_problem = default_image_problem(imgs["default_image"], res.booted_image)
        if image_problem:
            raise StepError(image_problem)
        if b:
            if b.get("hostname") and b["hostname"] != res.hostname:
                res.warnings.append(f"Hostname {b['hostname']} -> {res.hostname}")
            if b.get("members") and res.members != b["members"]:
                res.warnings.append(f"online members {b['members']} -> {res.members}")
            if b.get("part_numbers") and sorted(b["part_numbers"].split(",")) != sorted(res.part_numbers.split(",")):
                res.warnings.append(f"Part numbers {b['part_numbers']} -> {res.part_numbers}")
        if st["compare_config"]:
            compare_config(dev, res, upgraded_this_round=False)
        if res.warnings and st["fail_on_warning"]:
            raise StepError("verify warning: " + "; ".join(res.warnings))
        res.succeed("verify", "VERIFIED_WITH_WARNING" if res.warnings else "VERIFIED",
                    f"running {res.version_after} (final version, confirmed over read-only SSH), boot partition {res.booted_image}; "
                    f"no further upgrade needed")
        return True

    def verify(dev, res):
        b = baseline.get(dev.ip)
        res.version_before = (b or {}).get("version_before", "")
        try:
            with CXClient(dev, conn) as c:
                ctx = evaluate_rest(c, dev, inv, res, require_vsf="auto")
        except AuthError as e:
            if _verify_already_on_target_via_ssh(dev, res, b):
                return
            raise StepError(f"{e}; SSH works but REST authentication failed, so this device did not pass STEP 2 "
                            f"(the https-server RADIUS auth path is not ready)")
        except (StepError, requests.RequestException):
            if _verify_already_on_target_via_ssh(dev, res, b):
                return
            raise
        fw, sysinfo = ctx["firmware"], ctx["system"]
        res.version_after = fw.get("current_version", "")
        res.next_version = NO_MORE_UPGRADE if ctx["on_target"] else ctx["target"]
        cur = norm_version(fw.get("current_version"))
        if not cur or ver_tuple(sysinfo.get("software_version")) != ver_tuple(cur):
            raise StepError(f"Running version mismatch: firmware={fw.get('current_version')!r}, "
                            f"system={sysinfo.get('software_version')!r}")
        planned = (b or {}).get("target_version", "")
        planned_partition = (b or {}).get("target_partition")
        if planned_partition and planned_partition != fw.get("booted_image"):
            raise StepError(f"Boot partition mismatch for this round: planned {planned_partition}, running {fw.get('booted_image')!r}")
        if not planned_partition and st["baseline_report"]:
            res.warnings.append("No planned partition for this round; cannot confirm the switch booted as planned")
        if planned and ver_tuple(cur) != ver_tuple(planned):
            raise StepError(f"This round did not reach its target: STEP 1 planned {planned}, running {cur}")
        image_problem = default_image_problem(fw.get("default_image"), fw.get("booted_image"))
        if image_problem:
            raise StepError(image_problem)
        if ctx["offline"]:
            res.warnings.append(f"VSF members not ready: {offline_text(ctx['offline'])}")
        if b:
            if b.get("hostname") and b["hostname"] != res.hostname:
                res.warnings.append(f"Hostname {b['hostname']} -> {res.hostname}")
            if b.get("members") and res.members != b["members"]:
                res.warnings.append(f"online members {b['members']} -> {res.members}")
            if b.get("part_numbers") and sorted(b["part_numbers"].split(",")) != sorted(res.part_numbers.split(",")):
                res.warnings.append(f"Part numbers {b['part_numbers']} -> {res.part_numbers}")
        if st["compare_config"]:
            compare_config(dev, res, upgraded_this_round=not (b and b.get("status") == "ALREADY_ON_TARGET"))
        hop_tuples = {ver_tuple(hv) for hv in ctx["hop_versions"]}
        if not ctx["on_target"] and ver_tuple(cur) in hop_tuples:
            # HOP_DONE only when this round's STEP 1 baseline is below the hop version (the hop really just finished);
            # if the baseline is already this hop, this round should have moved on and the result is a failure
            start_ver = (b or {}).get("version_before", "")
            if not start_ver or ver_tuple(start_ver) < ver_tuple(cur):
                if not start_ver and st["baseline_report"]:
                    res.warnings.append("no STEP 1 baseline, cannot confirm this hop just completed; check it manually")
                if res.warnings and st["fail_on_warning"]:
                    raise StepError("verify warning: " + "; ".join(res.warnings))
                res.target_version = ctx["final_target"]
                res.succeed("verify", "HOP_DONE_WITH_WARNING" if res.warnings else "HOP_DONE",
                            f"hop version reached {cur}; another upgrade is needed: next version {ctx['target']}, "
                            f"remaining path {res.hop_path}; run STEP 1-4 again")
                return
        expected = ctx["target"]
        problems = []
        if ver_tuple(cur) != ver_tuple(expected):
            problems.append(f"Running version {fw.get('current_version')} != target {res.target_version}")
        if ver_tuple(sysinfo.get("software_version")) != ver_tuple(expected):
            problems.append(f"system version {sysinfo.get('software_version')} != target {res.target_version}")
        if problems:
            raise StepError("version check failed: " + "; ".join(problems)
                            + f"; this round did not take effect, next version is still {expected}")
        if res.warnings and st["fail_on_warning"]:
            raise StepError("verify warning: " + "; ".join(res.warnings))
        res.succeed("verify", "VERIFIED_WITH_WARNING" if res.warnings else "VERIFIED",
                    f"running {res.version_after} (final version), boot partition {fw.get('booted_image')}; "
                    f"no further upgrade needed")

    todo = canary_gate(devices, results, probe, "SSH")
    run_parallel(verify, todo, results, "verify", min(st["max_workers"], conn["max_workers"]))
    return finish([results[d.ip] for d in devices], run_id, STEP, inv, COLUMNS)


if __name__ == "__main__":
    sys.exit(main())
