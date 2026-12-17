"""Shared step runner: arguments, logging, banner, parallel execution, confirmation, reports."""
from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, fields
from datetime import datetime
from pathlib import Path

from .common import BASE_DIR, LOG, AuthError, Blocked, ConfigError, Result, explain_exc
from .inventory import load_inventory, load_step, resolve_path


def build_parser(step_file: str, description: str, needs_confirm: bool) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=description)
    ap.add_argument("-i", "--inventory", default=None,
                    help="shared device list (default: inventory.yaml next to the script)")
    ap.add_argument("-c", "--config", default=None,
                    help=f"this step's settings file (default: next to the script,  {Path(step_file).with_suffix('.yaml').name})")
    ap.set_defaults(step_file=step_file)
    ap.add_argument("--limit", help="process only these IPs, comma-separated")
    if needs_confirm:
        ap.add_argument("--yes", action="store_true", help="skip the manual confirmation (approved automation only)")
    ap.add_argument("-v", "--verbose", action="store_true")
    return ap


def banner(title: str, impact: list[str]):
    width = 78
    print("=" * width)
    print(f"  {title}")
    print("-" * width)
    for line in impact:
        print(f"  {line}")
    print("=" * width)


def start(args, step_name: str, step_defaults: dict, extra_sections: dict | None = None):
    """Load inventory and the step YAML, apply --limit, and start logging. Exit on failure."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    # When not passed explicitly, always use the file next to the script, so a same-named file in the cwd is not picked up;
    # an explicit relative path is resolved from the current directory
    script_dir = Path(args.step_file).resolve().parent
    args.config = (resolve_path(args.config, prefer_cwd=True) if args.config
                   else script_dir / Path(args.step_file).with_suffix(".yaml").name)
    args.inventory = resolve_path(args.inventory, prefer_cwd=True) if args.inventory else script_dir / "inventory.yaml"
    try:
        step = load_step(args.config, step_defaults, extra_sections)
        inv, devices = load_inventory(args.inventory, limit=args.limit)
    except (ConfigError, OSError) as e:
        print(f"configuration error: {e}")
        sys.exit(2)
    print(f"inventory: {args.inventory}\nstep config:   {args.config}")
    run_id = datetime.now().strftime("%Y%m%d_%H%M%S")
    setup_logging(inv["connection"]["log_dir"], f"{run_id}_{step_name}", args.verbose)
    LOG.info("%s: %d devices, target %s", step_name, len(devices), inv["target_version"])
    results = {d.ip: Result(ip=d.ip, yaml_model=d.model, wave=d.wave) for d in devices}
    return inv, step, devices, results, run_id


def _resolve_dir(raw_dir: str) -> Path:
    p = Path(raw_dir)
    return p if p.is_absolute() else BASE_DIR / p


def setup_logging(log_dir: str, name: str, verbose: bool):
    d = _resolve_dir(log_dir)
    d.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S")
    LOG.setLevel(logging.DEBUG)
    for h in list(LOG.handlers):
        h.close()
    LOG.handlers.clear()
    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(logging.DEBUG if verbose else logging.INFO)
    sh.setFormatter(fmt)
    fh = logging.FileHandler(d / f"{name}.log", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    LOG.addHandler(sh)
    LOG.addHandler(fh)


def close_logging():
    for h in list(LOG.handlers):
        h.close()
    LOG.handlers.clear()


def run_parallel(fn, devices, results: dict, phase: str, workers: int):
    def wrapped(dev):
        res = results[dev.ip]
        try:
            fn(dev, res)
        except Exception as e:  # noqa: BLE001
            res.fail(phase, explain_exc(e), status="BLOCKED" if isinstance(e, Blocked) else "FAILED")
            LOG.error("[%s] %s failed: %s", dev.ip, phase, res.message)
            LOG.debug("[%s] traceback", dev.ip, exc_info=True)

    if not devices:
        return
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(devices)))) as ex:
        for f in as_completed([ex.submit(wrapped, d) for d in devices]):
            f.result()


def canary_gate(devices, results: dict, probe, kind: str) -> list:
    """
    Account lockout guard: before parallel work, log in to one device per username+password.
      - AuthError: stop immediately. No other device for this account is logged in
      - Unreachable: record the failure and try the next device until one login succeeds
    Returns the devices that may continue in parallel.
    """
    groups: dict[tuple, list] = {}
    for d in devices:
        groups.setdefault((d.username, d.password), []).append(d)
    allowed = []
    for (user, _), group in groups.items():
        for d in group:
            try:
                probe(d)
                LOG.info("credential pre-check passed (%s): %s @ %s", kind, user, d.ip)
                allowed += group
                break
            except AuthError as e:
                LOG.error("credential pre-check failed (%s): %s @ %s: %s — stopped, no other device will be logged in", kind, user, d.ip, e)
                hint = ("; if the password is correct, check whether this device has not finished STEP 2 (https-server auth is not enabled)"
                        if kind == "REST"
                        else f"; if the password is correct, check whether RADIUS SSH authentication is enabled on {d.ip}")
                for x in group:
                    if results[x.ip].status == "PENDING":
                        results[x.ip].fail("auth-precheck", f"account {user} on {d.ip} authentication failed. To avoid locking the RADIUS/AD account "
                                                            f"all logins were stopped. Check the password and retry{hint}",
                                           status="AUTH_ABORT")
                break
            except Exception as e:  # noqa: BLE001
                results[d.ip].fail("auth-precheck", explain_exc(e))
                LOG.warning("credential pre-check %s unreachable, trying the next device: %s", d.ip, explain_exc(e))
    return [d for d in allowed if results[d.ip].status == "PENDING"]


def confirm(word: str, prompt: str, assume_yes: bool) -> bool:
    """
    Confirmation gate:
      - Accepts uppercase or lowercase confirmation words (UPLOAD / upload, REBOOT / reboot); anything else cancels.
      - Non-interactive EOF cancels cleanly without raising.
    """
    if assume_yes:
        print("--yes was set, skipping the confirmation")
        return True
    try:
        ans = input(f"\n{prompt} Type {word} or {word.lower()} to continue, anything else cancels: ").strip()
    except EOFError:
        return False
    return ans.upper() == word.upper()


def _cell(value) -> str:
    if isinstance(value, list):
        return "; ".join(str(x) for x in value)
    return str(value or "")


def print_table(results: list[Result], cols: list[tuple[str, str]]):
    """One block per device. Each field is its own line.

    A single wide row is wider than a Windows console. The console then wraps
    in the middle of a column, and a Chinese header (display width 2) shifts
    every column after it. ASCII labels on separate lines stay aligned.
    """
    if not results or not cols:
        return
    labels = [title for title, _ in cols]
    width = max(len(title) for title in labels)
    print()
    for result in results:
        print(f"[{result.ip}] {result.status}")
        for title, key in cols:
            if key == "ip":
                continue
            text = _cell(getattr(result, key))
            if text:
                print(f"  {title:<{width}}  {text}")
        print()


def write_report(results: list[Result], run_id: str, step_name: str, report_dir: str) -> Path:
    d = _resolve_dir(report_dir)
    d.mkdir(parents=True, exist_ok=True)
    base = d / f"{run_id}_{step_name}"
    data = [asdict(r) for r in results]
    fieldnames = [f.name for f in fields(Result)]
    with open(f"{base}.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    with open(f"{base}.csv", "w", newline="", encoding="utf-8-sig") as f:
        wr = csv.DictWriter(f, fieldnames=fieldnames)
        wr.writeheader()
        for row in data:
            row["warnings"] = "; ".join(row["warnings"])
            row["changes"] = "; ".join(row["changes"])
            wr.writerow(row)
    return base


def finish(results: list[Result], run_id: str, step_name: str, inv: dict, cols, next_hint: str = "") -> int:
    print_table(results, cols)
    base = write_report(results, run_id, step_name, inv["connection"]["report_dir"])
    print(f"report: {base}.csv / .json")
    print(f"log: {_resolve_dir(inv['connection']['log_dir']) / (run_id + '_' + step_name + '.log')}")
    bad = [r for r in results if not r.ok]
    warn = [r for r in results if r.ok and r.warnings]
    print(f"\nok {len(results) - len(bad)}, failed or not run {len(bad)}, warnings {len(warn)}")
    if bad:
        print("\nDevices with problems:")
        for r in bad:
            print(f"  {r.ip:<16} [{r.phase}] {r.message}")
    if warn:
        print("\nDevices that need attention:")
        for r in warn:
            print(f"  {r.ip:<16} " + "; ".join(r.warnings))
    if next_hint and any(r.ok for r in results):
        print(f"\nNext: {next_hint}")
    close_logging()
    return 1 if bad else 0
