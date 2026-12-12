#!/bin/bash
# =============================================================================
# Analysis-laptop pipeline:  PROTECT (ingest) -> EXTRACT -> DETECT -> REPORT -> verify
#
#   ./run_all.sh <collection_dir> <case_dir> [case-id] [examiner]
#
#   collection_dir  folder produced by m1_collect/collector.sh (copied from the USB)
#   case_dir        where results go (custody.jsonl, persistence.json, suspects.csv, report.pdf ...)
#                   must NOT be inside collection_dir (evidence stays untouched)
# =============================================================================
set -eu
COL=${1:?usage: run_all.sh <collection_dir> <case_dir> [case-id] [examiner]}
CASE=${2:?usage: run_all.sh <collection_dir> <case_dir> [case-id] [examiner]}
CASE_ID=${3:-CASE-01}
EXAMINER=${4:-examiner}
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

step "3 EXTRACT: persistence records"
python3 "$HERE/m3_extract/persistence_parser.py" --collection "$COL" --out "$CASE/persistence.json"

step "4 DETECT: forged timestamps / changed package files"
python3 "$HERE/m4_detect/timestamp_checker.py" --collection "$COL" --out "$CASE/suspects.csv"

step "5 REPORT: timeline + PDF"
python3 "$HERE/m5_report/report.py" --collection "$COL" --persistence "$CASE/persistence.json" \
        --suspects "$CASE/suspects.csv" --custody "$LOG" --out "$CASE"

step "2 PROTECT: hash the outputs, then verify the evidence is still unchanged"
for f in persistence.json suspects.csv timeline.csv findings.json report.pdf; do
  python3 "$HERE/m2_protect/custody.py" add --log "$LOG" --path "$CASE/$f" --base "$CASE" --action output --note "analysis output"
done
python3 "$HERE/m2_protect/custody.py" verify --log "$LOG" --base "$COL" --out-base "$CASE" --record
echo; echo "Done. Open: $CASE/report.pdf"
