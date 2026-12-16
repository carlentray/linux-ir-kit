#!/bin/bash
# End-to-end test on a PRACTICE VM (needs root):
#   clean baseline -> plant tricks -> collect -> analyse with baseline diff -> check findings.
#   sudo tests/test_e2e.sh /mnt/usb        (give the mount point of the 2nd disk; omit to test on the same disk)
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
USB=${1:-}
WORK=$(mktemp -d /var/tmp/e2e.XXXX)
EXTRA=""; BASE=$WORK
if [ -n "$USB" ]; then BASE="$USB/e2e-$$"; mkdir -p "$BASE"; else EXTRA="--allow-same-disk"; fi
"$HERE/tools/cleanup_tricks.sh" --yes-this-is-a-practice-vm >/dev/null 2>&1
# 1) baseline: the same machine BEFORE the tricks
bash "$HERE/m1_collect/collector.sh" --out "$BASE/baseline-collection" --case E2E-BASE --examiner tester --no-memory $EXTRA | tail -1
"$HERE/run_all.sh" "$BASE/baseline-collection" "$WORK/baseline-case" E2E-BASE tester > "$WORK/baseline.log" 2>&1 \
  || { tail -20 "$WORK/baseline.log"; exit 1; }
# same-disk test only: the baseline copy would itself be collected next time (on a real USB, -xdev skips it)
[ -z "$USB" ] && rm -rf "$BASE/baseline-collection"
# 2) incident
"$HERE/tools/plant_tricks.sh" --yes-this-is-a-practice-vm | tail -1
bash "$HERE/m1_collect/collector.sh" --out "$BASE/collection" --case E2E --examiner tester --no-memory $EXTRA | tail -1
"$HERE/tools/cleanup_tricks.sh" --yes-this-is-a-practice-vm
"$HERE/run_all.sh" "$BASE/collection" "$WORK/case" E2E tester "$WORK/baseline-case/findings.json" > "$WORK/run.log" 2>&1 || { tail -20 "$WORK/run.log"; exit 1; }
python3 - "$WORK/case" <<'PY'
import json, os, sys
cdir = sys.argv[1]
d = json.load(open(os.path.join(cdir, "findings.json"))); F = d["findings"]
def has(*needles, sev=("high", "medium")):
    return any(all(n in (f["path"] + f["title"] + f["excerpt"] + json.dumps(f["details"])) for n in needles) and f["severity"] in sev for f in F)
checks = [
 ("evidence integrity verified", d["integrity"]["ok"]),
 ("cron: root crontab -> /tmp/art-evil.sh", has("crontabs/root", "art-evil.sh") or has("art-evil.sh", "Cron")),
 ("cron: script in /etc/cron.daily", has("art-cron-script")),
 ("systemd: art-timer.timer", has("art-timer.timer")),
 ("systemd: art-systemd-service", has("art-systemd-service")),
 ("systemd: transient art-transient.timer", has("art-transient.timer")),
 ("ssh: extra authorized key", has("atomic-red-team-test")),
 ("account: evil_user", has("evil_user")),
 ("shell: .bashrc line", has("/root/.bashrc")),
 ("timestomp: mtime 1970 file", has("art-T1070.006-mod.txt")),
 ("timestomp: back-dated dropper art-evil.sh", has("/tmp/art-evil.sh", "timestamp-anomaly") or has("/tmp/art-evil.sh")),
 ("auth: brute-force / sudo escalation (auth.json)", os.path.isfile(os.path.join(cdir, "auth.json")) and has("198.51.100.250")),
 ("procnet: temp binary / C2 port 31337 (process_net.json)", os.path.isfile(os.path.join(cdir, "process_net.json")) and (has("art-c2-beacon") or has("31337"))),
 ("history: risky commands in .bash_history (shell_history.json)", os.path.isfile(os.path.join(cdir, "shell_history.json")) and has("/root/.bash_history", "art-history-trick")),
 ("baseline diff applied", bool(d.get("baseline"))),
]
TRICK = ("art-", "atomic-red-team", "evil_user", "Atomic Red Team", "198.51.100.250", "art_attacker", "31337")
noise = [f for f in F if not any(t in f["path"] + f["title"] + f["excerpt"] + json.dumps(f["details"]) for t in TRICK)]
print("baseline diff: %d findings moved to appendix D, %d new, of which %d not from a planted trick" % (
    len(d.get("baseline_findings", [])), len(F), len(noise)))
for f in noise[:15]:
    print("   noise?", f["id"], f["severity"], f["title"][:110])
bad = 0
for n, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + n); bad += not ok
print("%d/%d passed" % (len(checks) - bad, len(checks)))
sys.exit(1 if bad else 0)
PY
RC=$?
echo "outputs: $WORK/case/report.pdf"
exit $RC
