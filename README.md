# Aruba AOS-CX bulk upgrade (Python + REST/SSH, no Ansible)

## Layout

| File | Role | Impact |
|---|---|---|
| [inventory.yaml](./inventory.yaml) | **Shared**: target version, accounts, model to image, device list, reboot wave | — |
| [step1_check.py](./step1_check.py) + [step1_check.yaml](./step1_check.yaml) | Check reachability / account / model / version / REST, preview STEP 2 changes | **READ-ONLY** |
| [step2_stage.py](./step2_stage.py) + [step2_stage.yaml](./step2_stage.yaml) | Enable REST (at most 2 lines) → write memory → write image to the standby partition | **CONFIG CHANGE + image upload, no reboot** |
| [step3_reboot.py](./step3_reboot.py) + [step3_reboot.yaml](./step3_reboot.yaml) | write memory → save a pre-reboot config snapshot → boot the new partition → wait until up | **REBOOT, service outage** |
| [step4_verify.py](./step4_verify.py) + [step4_verify.yaml](./step4_verify.yaml) | Check running version / boot partition against the STEP 1 report, compare config before/after, print the next version | **READ-ONLY** |
| [cxlib/](./cxlib/) | Shared library (parsers, REST/SSH clients, command allow-list). Usually leave it unchanged | — |

Each step **runs on its own** and does not continue to the next step. Every step re-reads live device state before it acts.
A key that does not belong in that step's YAML is a hard error, so parameters cannot be placed in the wrong file.

## Prepare

**Disable HPE ANW Central (hpe-anw-central) first.** Before any step, Central (Aruba Central / HPE ANW Central) must be shut off on the switch. `show hpe-anw-central` and `show aruba-central` must not say Connected. Do not rely on this tool to detect that: if another `*status` field appears first, or neither command yields a connection state, the tool can still change the local config, and Central can overwrite it later. Leave `allow_central_connected` in `inventory.yaml` set to `false`.

```powershell
pip install -r requirements.txt
```
1. Edit `inventory.yaml`: `target_version`, image `file` / `sha256` under `images`, and `devices` (IP / model / wave).
2. Choose an image source (see "Image source" below): set `local_path` for local files, or fill the `sftp` section in `step2_stage.yaml`.
3. Use a RADIUS account. Do not put the password in YAML. Enter it at runtime, or set `ARUBA_CX_PASSWORD` / `SFTP_PASSWORD`.

## Image source (STEP 2)
**Local file (when there is no SFTP server)**: in Windows 11 Explorer, right-click the image file or folder → "Copy as path",
paste it into `settings.local_path` in `step2_stage.yaml` (keep the quotes; do not rewrite backslashes), and leave `sftp.host: ""`:
```yaml
settings:
  local_path: "C:\images\aruba"
sftp:
  host: ""
```
- **Folder**: the tool looks up the `file:` name from `inventory.yaml` in that folder (put every hop image for a platform in the same folder).
- **File**: that file is used. When a hop image is required, the tool looks in the same folder. If a browser renamed the file (for example `xxx(1).swi`), it is accepted only when the version in the name and the SHA256 both match. The switch receives the canonical file name.
- `local_path` may also be set at the top of `inventory.yaml`, or per image under `images.<platform>.<version>` (or `models.*` / `hops`, highest priority).
- SHA256 and file existence are checked before upload. Failure exits with code 2 and does not change any device.

**Priority**: per-image `local_path` (`models` / `hops` / `images` version entry) > SFTP (when `sftp.host` is set) > `settings.local_path` / inventory top-level `local_path`.
If `sftp.host` is empty and no `local_path` is set, STEP 2 exits with an error. `transfer_method: local` forces local files and ignores SFTP.
Windows quoted paths are accepted on: `local_path`, `key_file`, `log_dir`, `report_dir`, `backup_dir`, `image_cache_dir`, `baseline_report`.

Images are grouped by platform (`images.6400-6300` and `images.6200`). The same version number is a different `.swi` on 6300 and 6200. A model selects its group with `image_family`. The version embedded in the file name must match the version key.

## Run order
```powershell
python step1_check.py      # read-only; Status column should be READY
python step2_stage.py      # type UPLOAD to confirm; no reboot
python step3_reboot.py     # maintenance window; type REBOOT to confirm
python step4_verify.py     # read-only; final check
```
Common flags: `--limit 10.1.1.1,10.1.1.2` processes only those IPs; `-v` prints debug logs.
`--yes` (step2/step3 only) skips the confirmation. Use it only for an approved automation.
If `-i` / `-c` are omitted, the tool always reads `inventory.yaml` and the matching step YAML **next to the script** (running from another directory does not pick up a different copy). The paths in use are printed at startup.

**Run STEP 1 once per round and do not re-run it midway**: STEP 4 uses the newest STEP 1 report in `reports/` as the "before upgrade" baseline.
Within one round of STEP 1 → 2 → 3 → 4 (above all after the STEP 3 reboot and before STEP 4), do not run `step1_check.py` again:
the new report replaces the baseline, the baseline version becomes the upgraded version, and STEP 4 reports a successful hop as `FAILED` ("version check failed ... this round did not take effect").
- To look at the current device state, run `step4_verify.py` (read-only). Do not use STEP 1 for that.
- If STEP 1 was already re-run: set `baseline_report` in `step4_verify.yaml` to the path of the first report of this round
  (for example `reports/20261130_104144_step1_check.json`), run STEP 4, then set it back to `latest`.
- Re-running STEP 1 with `--limit` also creates a new "latest" report. Devices missing from it get a "no STEP 1 baseline" warning in STEP 4.

**Run STEP 2 on one device with `--limit` the first time**: the serial login check of the account lockout guard covers SSH only.
After STEP 2 sends `aaa authentication login https-server ...`, the RADIUS → REST login path is used for the first time, and all devices test it in parallel
(each device rolls back after at most 2 authentication failures). If the RADIUS policy does not allow HTTPS logins, 10-20 devices in parallel produce dozens of rejects in a short time.
```powershell
python step2_stage.py --limit 10.1.1.1     # one device first; Status should be STAGED
python step2_stage.py                      # then the rest (a finished device gets no config and no upload again)
```
Do this for the first upgrade of each group of devices that share a RADIUS policy or site. If that one device reports "REST check failed after the config change", fix the RADIUS policy before continuing.

**Account lockout guard**: before any parallel work, each step logs in to one device serially over SSH.
An authentication failure aborts the whole group (`AUTH_ABORT`) and no other device is logged in, so a RADIUS/AD account is not locked. If that device is unreachable, the next device is tried.

**API account**: SSH login fails → blocked.
- STEP 1: SSH works but the same account gets REST (API) 401 (before STEP 2 https-server may still use local auth) → the operator is prompted
  for an API username and password once per run, and the answer is reused for later devices (Enter = do not ask again;
  `prompt_api_credentials: false` = never ask). Diagnostic only; not saved and not carried into later steps.
- STEP 2 is the only gate for the REST auth path: after https-server is given the same auth as SSH, if the same account still gets REST 401 / is not an administrator → roll back, no save, no upload, fail.
  Each HTTP 401 is one authentication failure. `get_json` does not call `relogin()`. `relogin()` would be another RADIUS login, so the retry loop does not call it. One device stops after 2 authentication failures.
  The PC running the script does not talk to RADIUS. Each REST login hits the switch, and the switch, as the NAS, sends the authentication to RADIUS. Errors other than HTTP 401 (including HTTP 403) retry once every 30 seconds inside `rest_ready_timeout` (default 90 seconds).
- STEP 3/4 use the inventory account only; REST 401 means the device did not pass STEP 2 and it fails (STEP 3 does not reboot it).
- While STEP 3 waits for a rebooted switch, each login 401 or GET 401 counts as one failure. There is no `relogin()` inside that retry. `max_auth_failures` failures in total (default 3, `auth_retry_wait` 120 s apart) stop the polling and fail the device, so the account is not locked.

**Config compare before/after**: after write memory and before the reboot, STEP 3 saves a read-only SSH `show running-config` snapshot to
`backups/<timestamp>/<IP>_<hostname>_prereboot_running-config.txt`. STEP 4 compares the post-upgrade running/startup-config with that snapshot line by line
(`!` comment lines ignored). Differences go to `reports/<timestamp>_step4_config_diff/<IP>_<hostname>.diff` and count as a warning (a new version can rewrite default lines; review them).
A device that was already on the target in STEP 1 (`ALREADY_ON_TARGET`) was not rebooted this round, so STEP 4 skips the before/after compare and gives no "no snapshot" warning.

## Hop upgrades
Each STEP 1-4 round moves one hop, driven by `models.*.hops` in `inventory.yaml` (STEP 1 `ThisRound` = this round, `HopPath` = remaining path):

| Running version | 6300 this round | 6200 this round |
|---|---|---|
| < 10.05.0 | BLOCKED (CLI/USB) | BLOCKED (CLI/USB) |
| >= 10.05.0 and < 10.06.0110 | 10.06.0110 | 10.06.0110 |
| 10.06.0110 to < 10.10.1020 | 10.10.1071 | 10.10.1181 |
| 10.10.1020 to 10.12.x | 10.13.1090 | 10.13.1200 |
| >= 10.13 and < 10.16.1060 | 10.16.1060 (final) | 10.16.1060 (final) |

Built-in REST floor: `min_rest_source_version` defaults to `10.05` and is compared as `10.05.0`, including when the inventory key is omitted. A source version < 10.05.0 is `BLOCKED` (use CLI/USB) and is not moved to 10.06.0110.
A version such as `10.05.0021` or `10.06.0100` (>= 10.05.0 and < 10.06.0110) goes to 10.06.0110 this round.
The 6300/6400 AOS-CX 10.06.0113 release notes document the first boot from FL.10.05 or earlier: ServiceOS and BootROM are updated, and that update is not failsafe. 10.06.0110 is the previous build in that same release note. The official procedure runs `allow-unsafe-updates 30` before the boot. This tool does not send that command. Do not interrupt power. Test one 10.05 switch before the rest of the group. The 6200 10.13 release notes allow 10.05.0001 as the source for 10.08, and require 10.06.0110 before 10.09 or 10.10. A separate 6200 10.06.0110 release-note sentence for "from ML.10.05" was not in the copies checked here.
A target >= 10.13 requires source >= 10.09.1060 or >= 10.10.1020.
STEP 4 after each round: an intermediate version shows `HOP_DONE` (`Next` = next version, run STEP 1-4 again); 10.16.1060 shows `VERIFIED` (`Next` = no upgrade needed).
A device already on 10.16.1060 is `ALREADY_ON_TARGET` and the hop path is empty.

`HOP_DONE` is used only when the STEP 1 baseline for this round is below the hop version (the hop really just completed). If STEP 3 was skipped and the device is still on the previous hop, STEP 4 reports `FAILED` (exit 1). With no baseline the result is `HOP_DONE_WITH_WARNING` and needs a manual check (`FAILED` when `fail_on_warning: true`).

## What STEP 2 changes (and only this)
A line that already matches SSH is not sent again.

| Case | Command |
|---|---|
| No `aaa authentication login https-server`, or that line differs from ssh/console (and there is no `... login default` to inherit) | Set it to the ssh method, else console. The new https-server line uses that same method. If a different line existed, rollback restores that line |
| `show https-server` says REST is not read-write | `https-server rest access-mode read-write` |

REST mode follows the live `show https-server` value (the read-write default does not appear in running-config).
An existing read-write mode is not touched. Only a live read-only value permits changing the mode to read-write. A missing or unrecognized live value blocks the operation; the mode in running-config never authorizes a write. read-only is sent only to roll back this run's change before write memory.

After the push, checks run in order: `show https-server` is read-write → the auth line is present → REST login works → administrator rights (GET fullconfigs is not 401/403):
- All pass → `write memory` → read `show startup-config` to confirm the new lines were saved (the command output text is not used) → upload the image for **this hop only** → poll `firmware/status` → check the partition version
- The new lines are still missing from startup-config 60 s after `write memory` → the device fails, no image is uploaded, and a manual check is requested (the config is live in running-config)
- SSH works but the same account still gets REST 401 → no manual account is accepted; rolled back as below and not carried into STEP 3
- Failed pre-save check → roll back this run's auth line and read-write, **do not save or upload**. An upload failure after saving does not undo the saved config, and read-write stays.

hpe-anw-central (Aruba Central) must already be disabled before the upgrade. A Connected result marks the device `BLOCKED`. A show command that does not yield a connection state does not replace that manual shutdown.

The device is `BLOCKED` and is not modified when:
`https-server vrf` is missing or does not include the management VRF / no ssh, console, or default auth line / the switch is connected to Aruba Central /
`configuration-lockout central managed` is set / a VSF member role is not exactly Conductor, Standby, Member, Master, or Commander (SSH `show vsf` and REST `role`/`status` use the same words; empty, `ready`, or `booting` is not ready) / the upgrade path is not allowed.
The original startup-config is saved to `backups/<timestamp>/<IP>.txt`, with running-config in a separate file in the same directory. Both must be read and written successfully before device changes. IPv6 colons become underscores. The backup root is `connection.backup_dir`.

**Handoff safeguards:**
- Reboot reads live VSF membership and the reboot candidate's `firmware/status` at preflight and after confirmation before saving. An unconfirmed member table (including HTTP 404/503) is not evidence of a standalone switch. Only `success` or `none` (idle) with the correct target partition version can proceed; no Stage report is required.
- Reboot checks `firmware.current_version` against `system.software_version` both at preflight and after confirmation. Missing or inconsistent versions prevent saving and rebooting. After settling, both versions must match this round's target, the booted partition must match the plan, `firmware.default_image` must be that same partition, and previously online VSF members must still be online with the same identities. A missing or different default image is a failure, not `REBOOTED`. The tool does not send another boot. `stop_on_wave_failure: true` skips later waves.
- STEP 3 REST `write memory` (PUT `fullconfigs/startup-config`) is complete when the switch returns HTTP 200/201/202/204. A config exported by the REST API and the same config exported by SSH `show running-config` / `show startup-config` are not the same text, so SSH output is not used to decide whether this REST save finished.
- A no-save Stage warns about relevant startup HTTPS authentication or REST mode differences without saving them. Check retains `ALREADY_ON_TARGET` but reports unready members as a warning against the IP; the warning does not trigger an upgrade.
- Duplicate YAML keys in inventory and step configs are rejected with filename, key and line number.
- Before saving, Stage checks the exact HTTPS AAA method and order it sent against the running config. No save or upload if config and standby image are already ready; otherwise `write memory` saves the entire running config. A missing or unknown firmware status is not success.
- With snapshots enabled, no valid config lines means no reboot. With config comparison enabled, unreadable post-upgrade startup-config produces a warning (failure with `fail_on_warning: true`).
- Only an omitted `--limit` selects the entire inventory. An empty value, an empty entry, or an IP missing from inventory aborts the whole run (exit 2) before contacting devices.
- After model/hop overrides, `file` must retain the canonical platform filename for 6200 and 6300. If Stage recomputes different config commands after confirmation, it lists the approved and current commands and stops without applying them.
- Verify compares the booted partition to this round's baseline `target_partition`. A wrong partition fails even at the correct version. A missing planned partition produces a warning; select the round's report explicitly with `baseline_report` if needed. `default_image` must equal the booted partition on both the REST and SSH paths. A missing or different default image fails the device (exit 1). It is not a warning, and `fail_on_warning` does not apply to it.
- Each of steps 1/2/3 maps live part numbers to 6300 or 6200 and compares that with the inventory model. A mismatch reports the IP, expected platform, actual platform and part numbers, and prevents upload/reboot. 6300F and 6300M both map to 6300.
- STEP 2 prepares local/SFTP images and checks configured SHA256 values before confirmation. It reads the active partition again immediately before upload; a change cancels the upload rather than redirecting it.
- STEP 3 reports expected and actual membership and cancels that reboot if member identity, count or readiness changes after confirmation. With `stop_on_wave_failure: true`, preflight failures also stop later waves.
- STEP 4 checks both `firmware` and `system` versions for hops and final upgrades, and checks the STEP 1 planned version when available.

An image file whose version is not this device's next hop is not uploaded. STEP 2 looks up only the file and SHA256 registered for the current hop. A hash mismatch exits with code 2 before any device is changed. An empty `sha256` skips the hash check and only checks that the file exists.

## Allow-list (enforced in code, independent of YAML)
| Step | SSH | REST writes |
|---|---|---|
| STEP 1 / STEP 4 | only `show system/version/images/running-config/startup-config/https-server/vsf/aruba-central/hpe-anw-central` | none |
| STEP 2 | those show commands + the two commands above and their rollback + `write memory` | upload an image to primary/secondary |
| STEP 3 | login pre-check + `show running-config` (pre-reboot snapshot) only | `write memory`, `boot` from the selected partition |

Any other command (`interface`, `vlan`, `reload`, changing ssh/console AAA) is rejected before it is sent.
REST ignores system proxies (`HTTPS_PROXY`) unless `connection.use_proxy: true`.

## Output
- A summary table plus "Devices with problems" (IP, phase, reason). Exit code 1 when anything failed
- `reports/<timestamp>_stepN_xxx.csv|json`, `logs/<timestamp>_stepN_xxx.log` (UTF-8)
- `backups/` contains full configs (including ciphertext). Keep them private

## Notes
- **Account**: after STEP 2, REST uses the same method as SSH (typically RADIUS). A RADIUS reject does not fall back to the local account (`local` applies only when RADIUS is unreachable).
  The RADIUS account needs the administrators role, or STEP 2 rolls back before write memory.
- **Mixed stack** (for example JL658A 6300M + JL665A 6300F): both are platform 6300 and use the same image. Set `model` to `6300` or leave it empty.
- A **VSF stack** reboots as one unit in STEP 3. After the conductor is up, the tool waits until every configured member is ready again (member count back to the pre-reboot value).
- **Reboot order**: `wave` runs from low to high. Reboot access switches (wave 1) before aggregation/core (wave 2), or a core reboot drops the management path to downstream switches.
- **Standby partition**: the image is written to the partition that is not running. That overwrites the old image there. The current version stays on the running partition for rollback (`boot system <original partition>`).
- **Unsaved config**: STEP 1 warns when running-config and startup-config differ. STEP 2 write memory saves the current running-config.

## Confirm on a real switch before production (cannot be verified offline)
Parsers follow common formats and fail closed (block, or skip rollback). Run all four steps on one test switch first:
1. The REST mode line in `show https-server` (`REST Access Mode : read-write`). If neither it nor running-config identifies the mode, STEP 2 makes no change. After configuration, read-write must also be confirmed.
2. The `show vsf` member table (`<ID> <MAC> <part number> <status>`). If running-config declares several members but the live table is missing, incomplete or unparseable, Check reports `BLOCKED` with the IP and unconfirmed member IDs. An independent Stage run blocks before changes too. Configured membership is not proof of readiness.
3. Whether an operators role really gets 401/403 on `GET fullconfigs/running-config` (administrator pre-check).
4. Whether REST image upload (`POST firmware`) and `aaa authentication login https-server` work on 10.05 (the source) and on 10.06.0110 (test one 6200F and one 6300). On a 10.05 switch, the first boot also installs ServiceOS and BootROM. Do not interrupt power.
5. Which running-config lines the new version rewrites on its own (the STEP 4 `.diff`); confirm on a test switch which changes are expected.
