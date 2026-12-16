# Module notes - read your own module, then try to answer its questions without looking

## 1. Collect - `m1_collect/collector.sh`
**What it does.** Runs on the live suspect and copies evidence to an external disk in *order of volatility*.
**Key ideas**
* *Order of volatility*: RAM disappears first, then network connections/processes, then files, disk last.
* *Never write to the suspect disk*: the script stops if `--out` is on the same device as `/` (`stat -c %d`).
* *Trusted binaries*: `run()` prefers `toolkit/bin/<cmd>`, then busybox, and only then the suspect's own binary
  (logged in `meta/untrusted_tools.txt`) - an attacker may have replaced `ps`/`ls`.
* `/proc` is read directly (`21_proc_detail.tsv`) so a trojaned `ps` cannot hide a process.
* `find -printf` records **atime/mtime/ctime/birth time before copying**, because copying changes the copy's times.
* Finishes with `SHA256SUMS`; nothing is written afterwards.
* *Transient units*: `systemd-run --on-calendar ...` writes its timer/service only to `/run/systemd/transient`
  (or `/run/user/<uid>/systemd/transient` with `--user`). `/run` is a RAM disk and is wiped at reboot,
  so these are copied in the volatile step, not with the other files (Atomic T1053.006 tests 2 and 3).

**Likely questions**
* *Why not just `cp -r /` ?* It changes atimes, is slow, writes nothing about volatile state and may overwrite evidence.
* *Why RAM first?* Most volatile; contains running malware, keys, connections.
* *What can't it do?* It does not stop an attacker who is still logged in; tools that run on the VM still change the VM slightly (processes, atimes) - we document it.
* *Why `--allow-same-disk` exists?* Only for testing on a machine with a single disk.

## 2. Protect - `m2_protect/custody.py`
**What it does.** SHA-256 of every file; a **hash-chained** append-only log (`custody.jsonl`).
**Key ideas**
* Each entry contains `prev_hash` and its own `entry_hash`; change/delete/reorder any entry and every later hash breaks.
* `ingest` hashes the collection on receipt and compares it with the collector's `SHA256SUMS` (proves nothing changed in transit).
* `verify` re-hashes all evidence, detects changed, missing **and new** files, and can append a `verify` entry.
* Streams files in 1 MB blocks (RAM dump is ~1 GB, VM has 1 GiB RAM). Symlinks are hashed by their target text, never followed.

**Likely questions**: Why SHA-256 not MD5? (collisions). What if someone edits the log *and* recomputes all hashes? (chain alone is not signed - anchor the last hash somewhere else, e.g. print it in the report/send to the lecturer; a signature would be the next step.) Difference between *integrity* and *authenticity*?

## 3. Extract - `m3_extract/`
**What it does.** Reads the copies and turns them into structured JSON records following `CONTRACT.md`, each with *why* it looks suspicious:
* `persistence_parser.py` -> `persistence.json`: cron (`/etc/crontab`, `cron.d`, `cron.daily/*`, user crontabs), `at` jobs, systemd services/timers (+ the service a timer starts, plus transient units from `/run/.../systemd/transient`), `authorized_keys`, accounts (`passwd`, `shadow`, `group`, `sudoers`), shell start-up files (diffed against `/etc/skel`), `ld.so.preload`, `rc.local`, init scripts, motd, autostart, live process table, and `auth.log`/journal events.
* `auth_parser.py` -> `auth.json`: parses `/var/log/auth.log*`, `/var/log/secure*`, `logs/journal.txt`, binary `wtmp` & `btmp` (`struct utmp`), and `lastlog` (`struct lastlog`) to detect SSH brute-force bursts (and brute-force followed by successful login), root/system-account logins, `sudo`/`su` privilege escalations, and clock/log tampering.
* `process_net_parser.py` -> `process_net.json`: correlates `volatile/21_proc_detail.tsv` (`/proc`), `20_ps.txt` (`ps`), `10_ss_all.txt` / `11_ss_listening.txt` (`ss`/`netstat`), `15_proc_net_raw.txt` (`/proc/net/tcp|udp`), and `35_lsof.txt` (`lsof`) to uncover reverse shells, C2 outbound sockets, suspicious listeners, hidden `/proc` vs `ps` processes, kernel-thread masquerading, and deleted binaries/logs held open.
* `shell_history_parser.py` -> `shell_history.json`: extracts `.bash_history` (including `HISTTIMEFORMAT` `#epoch` timestamps), `.zsh_history` (extended `: epoch:elapsed;cmd`), and `.ash_history` to flag payload downloads (`curl`/`wget`), `chmod +s` setuid changes, log wiping, history clearing (`/dev/null` symlinks, `history -c`), and timestomping commands.

**Scoring.** `PATTERNS` adds weights (download-and-pipe-to-shell = 5, `/dev/tcp` = 5, runs from `/tmp` = 2 ...). Weights add up; >=5 high.
**Design choices**: password hashes are never copied; "not owned by any package" (from `dpkg` file lists) is a weak signal; `--known-good-keys` lets you whitelist fingerprints.

**Likely questions**: Why parse `/etc/skel`? (to ignore default lines). Why does a timer inherit its service's score? How do you convert syslog time without year/zone? (year from collection time, offset from `host_tz_offset`.) How do you parse `wtmp`/`btmp`/`lastlog` offline without `last`? (fixed-size C structs `struct utmp` 384B and `struct lastlog` 292B.) What false positives exist? (cloud-init `NOPASSWD` sudoers, legitimate keys - hence "verify").

## 4. Detect - `m4_detect/timestamp_checker.py`
**What it does.** Finds **timestomping** and changed package files.
**The four times**: `atime` access, `mtime` content change, `ctime` inode change, `crtime`/birth creation.
`touch -d/-t/-r` can set atime+mtime to anything but **cannot set ctime** (kernel sets it to *now*) and cannot change the birth time.
Rules: R1 mtime older than birth; R2 ctime much newer than mtime; R3 epoch/placeholder/future time; R4 mtime has exactly zero nanoseconds;
R5 `find` birth vs `debugfs` crtime disagree; R6 `debsums` says a package file changed; R7 executable in `/tmp`.
Only files *not owned by a package* are checked with R1-R4 (packages legitimately ship old mtimes).

**Likely questions**: Why can't an attacker fake ctime? (needs root + changing the system clock or raw disk writes.) What produces false positives? (`cp -p`, `tar`, `rsync -t` restore old mtimes.) Why look at nanoseconds? (`touch -t` can't express them, natural times almost never end in .000000000.) Why `debugfs` when `find %B` exists? (independent second source straight from the ext4 inode.)

## 5. Report - `m5_report/report.py`
**What it does.** Merges findings, re-verifies the custody chain and every evidence hash, builds one **UTC timeline** and a PDF.
**Key ideas**: every finding shows path/line, rule(s), ATT&CK id, timestamps and the SHA-256 from the custody log; the first page says VERIFIED/FAILED;
a forged mtime is plotted as "claimed" and the matching **ctime row marks the likely real time**; a cron/systemd entry that runs a forged file is cross-linked ("runs-forged-file").
**Baseline diff** (`--baseline`, 5th argument of `run_all.sh`): findings from a run on the clean snapshot are matched by a
fingerprint - persistence: file + the line found; timestamp-only: file + mtime (so re-stamping an old file with `touch -r`
still counts as new). Matches move to Appendix D; the main report keeps only what changed. The baseline file is copied into
the case folder and hashed into `custody.jsonl`, so anyone can check which baseline was used.

**Likely questions**: Why UTC everywhere? What does the report do if evidence changed? (page 1 turns red, "do not trust".) Why are low items only in the appendix?
Why baseline diff? (a real server already has odd-looking but normal files; comparing with its own clean state removes them.)
Can it hide an attack? (only if the attacker's change was already there when the baseline was taken, so the baseline must come
from a known-clean moment; everything suppressed is still listed in Appendix D.)

## Demo tips
* The demo team plants 3 Atomic Red Team tricks on *your* VM: run collect -> `run_all.sh` live; keep the snapshot so you can redo it.
* Know the one-line meaning of each finding rule in the report; examiners ask "why did you flag this?".
* If something is a false positive, say so and explain how you'd confirm it - that scores better than hiding it.
