# Linux Incident Response Kit (Digital Forensics - Final Project 4)

Collect a **live, compromised Linux server without changing it**, hash everything, find
persistence (cron, systemd, SSH keys, accounts, shell start-up files) and forged timestamps,
and produce **one UTC timeline + a PDF report** where every finding has its proof.

```
 suspect VM (live)            external disk / 2nd disk            analysis laptop
 ┌──────────────────┐  writes ┌──────────────────────┐  copy  ┌─────────────────────────────┐
 │ 1 COLLECT        │────────▶│ collection/          │───────▶│ 2 PROTECT  hash + custody   │
 │ collector.sh     │         │ + SHA256SUMS         │        │ 3 EXTRACT  persistence.json │
 └──────────────────┘         └──────────────────────┘        │ 4 DETECT   suspects.csv     │
                                                              │ 5 REPORT   report.pdf       │
                                                              └─────────────────────────────┘
```

| # | Module | File | Output |
|---|--------|------|--------|
| 1 | Collect | `m1_collect/collector.sh` | `collection/` (+ `SHA256SUMS`) |
| 2 | Protect | `m2_protect/custody.py` | `custody.jsonl` (hash-chained, append only) |
| 3 | Extract | `m3_extract/persistence_parser.py` | `persistence.json` |
| 4 | Detect  | `m4_detect/timestamp_checker.py` | `suspects.csv` |
| 5 | Report  | `m5_report/report.py` | `timeline.csv`, `findings.json`, `report.pdf` |

Formats between modules are in [`CONTRACT.md`](CONTRACT.md). Explanations + likely demo
questions per module are in [`docs/MODULE_NOTES.md`](docs/MODULE_NOTES.md).

## 0. Requirements

* Suspect VM: Ubuntu/Debian (uses `dpkg`/`debsums`), ext4 root, bash, **root** access.
  `sudo apt install debsums` **before** you plant the tricks (otherwise no package baseline).
* Analysis laptop: Python 3.8+, `pip install -r requirements.txt` (only `reportlab`, for the PDF).
* Optional trusted tools on the "USB": static `busybox`, `avml`, `debugfs` (see below).

## 1. Practice setup (do this first)

1. **Make a Ubuntu Server VM** (VirtualBox/VMware locally, or Azure B1s). Take a **snapshot** called `clean`.
2. **Add a second virtual disk** (this is your "external USB"), format and mount it:
   ```bash
   lsblk                                   # find the new disk, e.g. /dev/sdb
   sudo mkfs.ext4 /dev/sdb && sudo mkdir -p /mnt/usb && sudo mount /dev/sdb /mnt/usb
   ```
3. Copy the kit to it: `sudo cp -r linux-ir-kit /mnt/usb/` and (optional) put tools in
   `/mnt/usb/toolkit/busybox` and `/mnt/usb/toolkit/bin/{avml,debugfs}`.
4. `sudo apt install debsums` on the VM, then **snapshot again** (`clean+tools`).
5. Plant the practice tricks:
   ```bash
   sudo /mnt/usb/linux-ir-kit/tools/plant_tricks.sh --yes-this-is-a-practice-vm
   ```
   Roll back the snapshot (or run `cleanup_tricks.sh`) to reset.

## 2. Collect (on the suspect VM, as root)

```bash
sudo /mnt/usb/linux-ir-kit/m1_collect/collector.sh --out /mnt/usb/collection --case CASE-01 --examiner "Your Name"
#   --no-memory           skip the RAM dump       --toolkit DIR   trusted tools folder
```
The collector **refuses to run if `--out` is on the same disk as `/`**. Order of volatility:
RAM -> network -> processes -> system state -> persistence files -> file-system metadata ->
package baseline -> debugfs. At the end it writes `SHA256SUMS`.

## 3. Analyse (on your laptop)

Copy `collection/` off the USB, then:
```bash
./run_all.sh /path/to/collection /path/to/case CASE-01 "Your Name"
```
Open `case/report.pdf`. `run_all.sh` = hash on receipt (and compare with the collector's hashes) ->
extract -> detect -> report -> hash outputs -> **verify the evidence is still unchanged**.
You can also run each module alone (each has `--help`).

## 4. Tests

```bash
python3 tests/test_unit.py                 # offline, needs no VM: 23 checks (all rules, log parsing)
sudo tests/test_e2e.sh /mnt/usb            # on the practice VM: plant -> collect -> analyse -> assert
```

## 5. What was and was NOT tested

Tested (sandbox, Ubuntu 24.04, root): collector (without avml/busybox/debugfs), custody chain
and tamper detection, parser, detector rules R2-R4/R7 on real files, report PDF, unit tests
for every rule (R1-R7) on synthetic data, full end-to-end with 8 planted tricks.

**Not tested here - check on your VM** (these are the places surprises usually appear):
* `avml` RAM dump (needs root, free space ~ RAM size on the USB).
* `debugfs` crtime on a real ext4 root, and `find -printf %B@` birth time (needs findutils 4.9+, Ubuntu 22.04+).
* A real static `busybox` (flag differences for `ps`, `cp`): the collector falls back to system tools and logs them in `meta/untrusted_tools.txt`.
* `debsums -c` output on your image, `systemctl` on a booted systemd.
* If `plant_tricks.sh` / the demo team uses other Atomic tests, extend `PATTERNS` in `persistence_parser.py`.

## 6. Splitting the work (5 people, one module each, commit your own code)

| Person | Module | Folder | Be ready to explain |
|---|---|---|---|
| 1 | Collect | `m1_collect/` | order of volatility, why only write to USB, trusted binaries, `run()` |
| 2 | Protect | `m2_protect/` | SHA-256, hash chain, why edits are detected, `ingest`/`verify` |
| 3 | Extract | `m3_extract/` | where persistence hides, how a cron/systemd/authorized_keys line is parsed |
| 4 | Detect | `m4_detect/` | atime/mtime/ctime/crtime, rules R1-R7, false positives |
| 5 | Report | `m5_report/` | UTC timeline, evidence per finding, integrity banner |

Each member should **read, run and modify** their module (change a threshold, add a pattern),
and commit it from their own account - git history is checked and 20 points are scored per person.
