#!/bin/bash
# =============================================================================
# Analysis-laptop pipeline:  PROTECT (ingest) -> EXTRACT -> DETECT -> REPORT -> verify
#
#   ./run_all.sh <collection_dir> <case_dir> [case-id] [examiner] [baseline_findings.json]
#
#   collection_dir  folder produced by m1_collect/collector.sh (copied from the USB)
#   case_dir        where results go (custody.jsonl, persistence.json, suspects.csv, report.pdf ...)
#                   must NOT be inside collection_dir (evidence stays untouched)
#   baseline        optional: findings.json from a run on the CLEAN snapshot of the same VM;
#                   findings already present there move to appendix D (baseline diff)
# =============================================================================
set -eu
COL=${1:?usage: run_all.sh <collection_dir> <case_dir> [case-id] [examiner]}
CASE=${2:?usage: run_all.sh <collection_dir> <case_dir> [case-id] [examiner]}
CASE_ID=${3:-CASE-01}
EXAMINER=${4:-examiner}
BASELINE=${5:-}
[ -z "$BASELINE" ] || [ -f "$BASELINE" ] || { echo "ERROR: baseline file not found: $BASELINE"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
COL=$(cd "$COL" && pwd)
mkdir -p "$CASE"; CASE=$(cd "$CASE" && pwd)
case "$CASE/" in "$COL"/*) echo "ERROR: case_dir must not be inside the collection"; exit 1;; esac
LOG="$CASE/custody.jsonl"
step() { echo; echo "=== $* ==="; }

step "2 PROTECT: hash everything on receipt and compare with the collector's hashes"
[ -f "$LOG" ] || python3 "$HERE/m2_protect/custody.py" init --log "$LOG" --case "$CASE_ID" --examiner "$EXAMINER"
MAN=()
[ -f "$COL/SHA256SUMS" ] && MAN=(--manifest "$COL/SHA256SUMS")
python3 "$HERE/m2_protect/custody.py" ingest --log "$LOG" --base "$COL" "${MAN[@]}" || echo "WARNING: collector hashes do not match - see custody.jsonl"

step "3 EXTRACT: persistence, auth, process/network, and shell history records"
python3 "$HERE/m3_extract/persistence_parser.py" --collection "$COL" --out "$CASE/persistence.json"
python3 "$HERE/m3_extract/auth_parser.py" --collection "$COL" --out "$CASE/auth.json"
python3 "$HERE/m3_extract/process_net_parser.py" --collection "$COL" --out "$CASE/process_net.json"
python3 "$HERE/m3_extract/shell_history_parser.py" --collection "$COL" --out "$CASE/shell_history.json"

step "4 DETECT: forged timestamps / changed package files"
python3 "$HERE/m4_detect/timestamp_checker.py" --collection "$COL" --out "$CASE/suspects.csv"

step "5 REPORT: timeline + PDF"
BASE_ARGS=()
if [ -n "$BASELINE" ]; then
  [ "$BASELINE" -ef "$CASE/baseline_findings.json" ] || cp "$BASELINE" "$CASE/baseline_findings.json"   # keep the exact baseline used, next to the outputs
  python3 "$HERE/m2_protect/custody.py" add --log "$LOG" --path "$CASE/baseline_findings.json" --base "$CASE" \
          --action output --note "baseline reference (findings of the clean snapshot) used for the diff"
  BASE_ARGS=(--baseline "$CASE/baseline_findings.json")
fi
python3 "$HERE/m5_report/report.py" --collection "$COL" --persistence "$CASE/persistence.json" \
        --extra "$CASE/auth.json" "$CASE/process_net.json" "$CASE/shell_history.json" \
        --suspects "$CASE/suspects.csv" --custody "$LOG" --out "$CASE" "${BASE_ARGS[@]}"

step "2 PROTECT: hash the outputs, then verify the evidence is still unchanged"
for f in persistence.json auth.json process_net.json shell_history.json suspects.csv timeline.csv findings.json report.pdf; do
  python3 "$HERE/m2_protect/custody.py" add --log "$LOG" --path "$CASE/$f" --base "$CASE" --action output --note "analysis output"
done
python3 "$HERE/m2_protect/custody.py" verify --log "$LOG" --base "$COL" --out-base "$CASE" --record
echo; echo "Done. Open: $CASE/report.pdf"
