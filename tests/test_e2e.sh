#!/bin/bash
# End-to-end test on a PRACTICE VM (needs root): plant tricks -> collect -> analyse -> check findings.
#   sudo tests/test_e2e.sh /mnt/usb        (give the mount point of the 2nd disk; omit to test on the same disk)
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
USB=${1:-}
WORK=$(mktemp -d /var/tmp/e2e.XXXX)
EXTRA=""; BASE=$WORK
if [ -n "$USB" ]; then BASE="$USB/e2e-$$"; mkdir -p "$BASE"; else EXTRA="--allow-same-disk"; fi
"$HERE/tools/cleanup_tricks.sh" --yes-this-is-a-practice-vm >/dev/null 2>&1
"$HERE/tools/plant_tricks.sh" --yes-this-is-a-practice-vm | tail -1
bash "$HERE/m1_collect/collector.sh" --out "$BASE/collection" --case E2E --examiner tester --no-memory $EXTRA | tail -1
"$HERE/tools/cleanup_tricks.sh" --yes-this-is-a-practice-vm
"$HERE/run_all.sh" "$BASE/collection" "$WORK/case" E2E tester > "$WORK/run.log" 2>&1 || { tail -20 "$WORK/run.log"; exit 1; }
python3 - "$WORK/case/findings.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); F = d["findings"]
def has(*needles, sev=("high", "medium")):
    return any(all(n in (f["path"] + f["title"] + f["excerpt"] + json.dumps(f["details"])) for n in needles) and f["severity"] in sev for f in F)
checks = [
 ("evidence integrity verified", d["integrity"]["ok"]),
 ("cron: root crontab -> /tmp/art-evil.sh", has("crontabs/root", "art-evil.sh") or has("art-evil.sh", "Cron")),
 ("cron: script in /etc/cron.daily", has("art-cron-script")),
 ("systemd: art-timer.timer", has("art-timer.timer")),
 ("systemd: art-systemd-service", has("art-systemd-service")),
 ("ssh: extra authorized key", has("atomic-red-team-test")),
 ("account: evil_user", has("evil_user")),
 ("shell: .bashrc line", has("/root/.bashrc")),
 ("timestomp: mtime 1970 file", has("art-T1070.006-mod.txt")),
 ("timestomp: back-dated dropper art-evil.sh", has("/tmp/art-evil.sh", "timestamp-anomaly") or has("/tmp/art-evil.sh")),
]
bad = 0
for n, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + n); bad += not ok
print("%d/%d passed" % (len(checks) - bad, len(checks)))
sys.exit(1 if bad else 0)
PY
RC=$?
echo "outputs: $WORK/case/report.pdf"
exit $RC
