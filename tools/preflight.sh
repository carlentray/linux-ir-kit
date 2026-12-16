#!/bin/bash
# =============================================================================
# preflight.sh - check everything BEFORE the demo / before running collector.sh
#
#   sudo tools/preflight.sh --out /mnt/usb/collection [--toolkit DIR] [--no-memory]
#   tools/preflight.sh --analysis            (on the analysis laptop: python3 + reportlab)
#
# Read-only: it creates nothing and writes nothing (not even to --out).
# Exit code 0 = no FAIL (WARN is allowed), 1 = at least one FAIL.
# =============================================================================
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
OUT=""; TOOLKIT=""; DO_MEMORY=1; ANALYSIS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=${2:-}; shift 2;;
    --toolkit) TOOLKIT=${2:-}; shift 2;;
    --no-memory) DO_MEMORY=0; shift;;
    --analysis) ANALYSIS=1; shift;;
    -h|--help) sed -n '2,10p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

NOK=0; NWARN=0; NFAIL=0
ok()   { echo "[OK]   $*";   NOK=$((NOK+1)); }
warn() { echo "[WARN] $*"; NWARN=$((NWARN+1)); }
fail() { echo "[FAIL] $*"; NFAIL=$((NFAIL+1)); }

# ---- analysis laptop only ----------------------------------------------------
if [ "$ANALYSIS" = 1 ]; then
  echo "== analysis laptop =="
  if command -v python3 >/dev/null 2>&1; then ok "python3: $(python3 --version 2>&1)"; else fail "python3 not found"; fi
  if python3 -c "import reportlab" 2>/dev/null; then ok "reportlab installed (report.pdf can be built)"
  else fail "reportlab missing -> pip install -r requirements.txt"; fi
  for f in m2_protect/custody.py m3_extract/persistence_parser.py m3_extract/auth_parser.py m3_extract/process_net_parser.py m3_extract/shell_history_parser.py m4_detect/timestamp_checker.py m5_report/report.py run_all.sh; do
    [ -f "$HERE/$f" ] && ok "$f present" || fail "$f missing"
  done
  echo; echo "summary: $NOK ok, $NWARN warn, $NFAIL fail"
  [ "$NFAIL" = 0 ]; exit $?
fi

# ---- suspect VM side ---------------------------------------------------------
echo "== suspect VM / USB =="
[ "$(id -u)" = 0 ] && ok "running as root" || fail "not root (RAM dump, other users' files and debugfs will fail) -> use sudo"

COLL="$HERE/m1_collect/collector.sh"
if [ -f "$COLL" ]; then
  if bash -n "$COLL" 2>/dev/null; then ok "collector.sh syntax OK"; else fail "collector.sh has a syntax error"; fi
else
  fail "collector.sh not found at $COLL"
fi

# --out must exist (or its parent) and must be on a different disk than /
if [ -z "$OUT" ]; then
  fail "--out not given (cannot check disk, free space, filesystem type)"
  P=""
else
  OUT=${OUT%/}; P=$OUT
  while [ ! -e "$P" ]; do P=${P%/*}; [ -z "$P" ] && P=/; done
  if [ "$(stat -c %d "$P")" = "$(stat -c %d /)" ]; then
    fail "--out ($OUT) is on the SAME disk as / -> collector.sh will refuse. Mount the USB and use --out /mnt/usb/..."
  else
    ok "--out is on a different disk than / (checked at $P)"
  fi
  [ -e "$OUT" ] && warn "--out already exists ($OUT): use a fresh folder so old files do not end up in SHA256SUMS"
  FST=$(stat -f -c %T "$P" 2>/dev/null || echo unknown)
  case "$FST" in
    msdos|vfat|exfat|fuseblk|ntfs)
      warn "USB filesystem is '$FST': no unix owner/permissions, coarse timestamps, and FAT32 cannot hold a file >4 GB (RAM dump). Prefer ext4." ;;
    *) ok "USB filesystem type: $FST" ;;
  esac
fi

# ---- toolkit location (collector default is m1_collect/toolkit, README says /mnt/usb/toolkit) ----
FOUND=""
if [ -n "$TOOLKIT" ]; then
  [ -d "$TOOLKIT" ] && FOUND=$TOOLKIT
else
  for c in "$HERE/m1_collect/toolkit" "$HERE/toolkit" "$HERE/../toolkit" ${P:+"$P/toolkit" "${P%/*}/toolkit"}; do
    [ -d "$c" ] && { FOUND=$(cd "$c" && pwd); break; }
  done
fi
if [ -z "$FOUND" ]; then
  fail "no toolkit dir found (looked in m1_collect/toolkit, ../toolkit, next to --out). collector.sh would silently use the suspect's own binaries"
else
  if [ "$FOUND" = "$HERE/m1_collect/toolkit" ]; then
    ok "toolkit dir: $FOUND (collector.sh default)"
  else
    warn "toolkit dir is $FOUND, NOT the collector.sh default -> run the collector with:  --toolkit $FOUND"
  fi

  # busybox
  BB="$FOUND/busybox"
  if [ -x "$BB" ]; then
    ok "busybox present and executable"
    if command -v file >/dev/null 2>&1; then
      file -L "$BB" | grep -qiE "statically linked|static-pie" && ok "busybox is statically linked" \
        || warn "busybox does not look static (file says: $(file -L "$BB" | cut -d: -f2 | cut -c1-70)) - it would depend on the suspect's libc"
    elif command -v ldd >/dev/null 2>&1; then
      ldd "$BB" 2>&1 | grep -qiE "not a dynamic|statically linked" && ok "busybox is statically linked" \
        || warn "busybox looks dynamically linked - it would depend on the suspect's libc"
    else
      warn "cannot check whether busybox is static (no 'file' or 'ldd')"
    fi
    APPLETS=" $("$BB" --list 2>/dev/null | tr '\n' ' ') "
    MISSING=""
    for a in date mkdir cp tr readlink sha256sum ps netstat ip df who last find grep stat; do
      case "$APPLETS" in *" $a "*) ;; *) MISSING="$MISSING $a";; esac
    done
    [ -z "$MISSING" ] && ok "busybox has all applets the collector uses" \
      || warn "busybox lacks:$MISSING -> those fall back to the suspect's binaries (listed in meta/untrusted_tools.txt)"
  else
    fail "busybox missing or not executable: $BB"
  fi

  # avml
  if [ "$DO_MEMORY" = 1 ]; then
    [ -x "$FOUND/bin/avml" ] && ok "avml present and executable" \
      || fail "avml missing or not executable: $FOUND/bin/avml (RAM is the most volatile item; use --no-memory only if you accept losing it)"
  else
    warn "RAM dump disabled (--no-memory)"
  fi

  # debugfs
  [ -x "$FOUND/bin/debugfs" ] && ok "debugfs present and executable (toolkit)" \
    || { command -v debugfs >/dev/null 2>&1 && warn "debugfs not in toolkit; the suspect's own debugfs would be used" \
         || warn "no debugfs at all -> crtime (R-rules using birth time from debugfs) will be skipped"; }
fi

# root filesystem must be ext2/3/4 for debugfs
RFS=$(awk '$2=="/"{t=$3} END{print t}' /proc/mounts 2>/dev/null)
case "$RFS" in
  ext2|ext3|ext4) ok "root filesystem is $RFS (debugfs crtime possible)";;
  *) warn "root filesystem is '${RFS:-unknown}': debugfs crtime step will be skipped";;
esac

# debsums on the suspect
if command -v debsums >/dev/null 2>&1; then ok "debsums installed (package baseline, rule R6)"
else warn "debsums NOT installed on this host -> 'sudo apt install debsums' BEFORE the tricks are planted"; fi

# free space for the RAM dump
if [ "$DO_MEMORY" = 1 ] && [ -n "$P" ]; then
  MEMKB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
  FREEKB=$(df -Pk "$P" | awk 'NR==2{print $4}')
  NEED=$(( MEMKB + MEMKB/10 + 512*1024 ))      # RAM size + 10% + 512 MB for everything else
  if [ "${FREEKB:-0}" -ge "$NEED" ]; then
    ok "USB free space $((FREEKB/1024)) MB >= needed ~$((NEED/1024)) MB (RAM $((MEMKB/1024)) MB)"
  else
    fail "USB free space $((FREEKB/1024)) MB < needed ~$((NEED/1024)) MB (RAM $((MEMKB/1024)) MB)"
  fi
fi

echo
echo "summary: $NOK ok, $NWARN warn, $NFAIL fail"
[ "$NFAIL" = 0 ] && echo "READY (read the WARN lines once)." || echo "NOT READY - fix the FAIL lines first."
[ "$NFAIL" = 0 ]
