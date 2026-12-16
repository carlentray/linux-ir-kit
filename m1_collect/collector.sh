#!/bin/bash
# =============================================================================
# Module 1 - COLLECT: live collector for a (possibly compromised) Linux host
#
# Goals (these are what the lecturer scores):
#   * collect in ORDER OF VOLATILITY  (RAM -> network -> processes -> files)
#   * write ONLY to the external disk, never to the suspect's own disk
#   * prefer TRUSTED binaries from the USB toolkit over the suspect's binaries
#     (an attacker may have replaced /bin/ps, /bin/ls, ...)
#   * log what was used, hash everything at the end (SHA256SUMS)
#
# Expected USB layout:
#   /mnt/usb/collector.sh               <- this script
#   /mnt/usb/toolkit/busybox            <- static busybox (optional but best)
#   /mnt/usb/toolkit/bin/avml           <- memory dumper (optional)
#   /mnt/usb/toolkit/bin/debugfs        <- static/own debugfs (optional)
#   /mnt/usb/toolkit/bin/<anything>     <- any tool placed here wins over busybox
#
# Usage (as root on the suspect VM):
#   sudo /mnt/usb/collector.sh --out /mnt/usb/collection --case CASE-01 --examiner "Name"
#
# Flags:
#   --out DIR            output directory (must be on a different disk than /)
#   --toolkit DIR        trusted tools (default: <script dir>/toolkit)
#   --no-memory          skip the RAM dump
#   --allow-same-disk    TESTING ONLY: allow --out on the same disk as /
# =============================================================================
set -u
umask 077
ORIG_TZ_OFFSET=$(date +%z 2>/dev/null || echo "+0000")   # needed to read old-style syslog times
export LC_ALL=C TZ=UTC

VERSION="1.0"
SELF_DIR=$(cd "${0%/*}" 2>/dev/null && pwd || echo .)
TOOLKIT="$SELF_DIR/toolkit"
OUT=""
CASE_ID="CASE"
EXAMINER="examiner"
DO_MEMORY=1
ALLOW_SAME=0

while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT=$2; shift 2;;
    --toolkit) TOOLKIT=$2; shift 2;;
    --case) CASE_ID=$2; shift 2;;
    --examiner) EXAMINER=$2; shift 2;;
    --no-memory) DO_MEMORY=0; shift;;
    --allow-same-disk) ALLOW_SAME=1; shift;;
    -h|--help) sed -n '2,28p' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 1;;
  esac
done

BB=""
[ -x "$TOOLKIT/busybox" ] && BB="$TOOLKIT/busybox"
APPLETS=""
[ -n "$BB" ] && APPLETS=" $("$BB" --list 2>/dev/null | "$BB" tr '\n' ' ') "
UNTRUSTED=""

# ---- helpers ---------------------------------------------------------------
note_untrusted() {                         # remember which suspect binaries we had to use
  case " $UNTRUSTED " in *" $1 "*) ;; *)
    UNTRUSTED="$UNTRUSTED $1"
    echo "$1" >> "$OUT/meta/untrusted_tools.txt";;
  esac
}
run() {                                    # run <cmd> args... with the most trusted binary
  local n=$1; shift
  if [ -x "$TOOLKIT/bin/$n" ]; then "$TOOLKIT/bin/$n" "$@"
  elif [ -n "$BB" ] && case "$APPLETS" in *" $n "*) true;; *) false;; esac; then "$BB" "$n" "$@"
  else note_untrusted "$n"; command "$n" "$@"; fi
}
now() { run date -u +%Y-%m-%dT%H:%M:%SZ; }
log() { echo "$(now) $*" >> "$OUT/meta/collector.log"; }
have() { [ -x "$TOOLKIT/bin/$1" ] || command -v "$1" >/dev/null 2>&1; }
jesc() { local s=$1; s=${s//\\/\\\\}; s=${s//\"/\\\"}; printf '%s' "$s"; }

copy_path() {                              # copy_path /etc/passwd  -> $OUT/fs/etc/passwd (keeps mtime, mode, owner)
  local src=$1 d
  [ -e "$src" ] || [ -L "$src" ] || return 0
  d=${src%/*}; [ -z "$d" ] && d=/
  run mkdir -p "$OUT/fs$d" && run cp -a "$src" "$OUT/fs$d/" 2>>"$OUT/meta/collector.log" \
    || log "WARN copy failed: $src"
}

# ---- safety checks BEFORE anything is created ------------------------------
[ -z "$OUT" ] && { echo "ERROR: --out DIR is required (external disk!)" >&2; exit 1; }
OUT=${OUT%/}
P=$OUT
while [ ! -e "$P" ]; do P=${P%/*}; [ -z "$P" ] && P=/; done
if [ "$(stat -c %d "$P")" = "$(stat -c %d /)" ] && [ "$ALLOW_SAME" != 1 ]; then
  echo "ERROR: $OUT is on the same disk as / (the suspect's disk)." >&2
  echo "       Mount the external disk (e.g. /mnt/usb) and use --out /mnt/usb/..." >&2
  exit 1
fi
[ "$(id -u)" != 0 ] && echo "WARNING: not root - RAM, other users' files and debugfs will fail" >&2

mkdir -p "$OUT"/{meta,volatile,memory,fs,fsmeta,pkg,logs} || exit 1
START_UTC=$(now); START_EPOCH=$(run date +%s)
log "collector $VERSION started; out=$OUT toolkit=$TOOLKIT busybox=${BB:-none}"
[ "$ALLOW_SAME" = 1 ] && log "WARN --allow-same-disk used (testing only)"

# ---- STEP 0a: fingerprint this script and the trusted toolkit ----------------
# Answers "why should anyone trust busybox/avml/debugfs?": their SHA-256 is recorded BEFORE they
# are used for collection, so the examiner can compare against hashes from a known-good machine.
# (SHA256SUMS at the end covers this file too, so it is protected like the rest of the evidence.)
{
  echo "# sha256  path   (computed on the suspect host by collector.sh, before the toolkit is used)"
  for f in "$0" "$TOOLKIT/busybox" "$TOOLKIT"/bin/*; do
    [ -f "$f" ] || continue
    h=$(run sha256sum "$f" 2>/dev/null); h=${h%% *}
    printf '%s  %s\n' "${h:-UNAVAILABLE}" "$f"
  done
} > "$OUT/meta/toolkit_hashes.txt"
log "toolkit + collector fingerprints written to meta/toolkit_hashes.txt"
[ -d "$TOOLKIT" ] || log "WARN toolkit dir not found: $TOOLKIT (all tools will be the suspect's own - see untrusted_tools.txt)"

# ---- STEP 0: who/when/what (tiny, so do it first) --------------------------
ROOTDEV=""
while read -r dev mp rest; do [ "$mp" = "/" ] && ROOTDEV=$dev; done < /proc/mounts
{
  echo "date_utc: $START_UTC"
  echo "epoch: $START_EPOCH"
  echo "uptime: $(cat /proc/uptime)"
  echo "hostname: $(cat /proc/sys/kernel/hostname)"
  echo "kernel: $(cat /proc/version)"
} > "$OUT/volatile/00_identity.txt"
{
  printf '{\n'
  printf '  "tool_version": "%s",\n' "$VERSION"
  printf '  "case_id": "%s",\n' "$(jesc "$CASE_ID")"
  printf '  "examiner": "%s",\n' "$(jesc "$EXAMINER")"
  printf '  "hostname": "%s",\n' "$(jesc "$(cat /proc/sys/kernel/hostname)")"
  printf '  "collection_start_utc": "%s",\n' "$START_UTC"
  printf '  "collection_start_epoch": %s,\n' "$START_EPOCH"
  printf '  "host_tz_offset": "%s",\n' "$ORIG_TZ_OFFSET"
  printf '  "root_device": "%s",\n' "$(jesc "$ROOTDEV")"
  printf '  "toolkit": "%s",\n' "$(jesc "$TOOLKIT")"
  printf '  "busybox_used": %s\n' "$([ -n "$BB" ] && echo true || echo false)"
  printf '}\n'
} > "$OUT/meta/collection_info.json"

# ---- STEP 1: RAM (most volatile) -------------------------------------------
if [ "$DO_MEMORY" = 1 ]; then
  if [ -x "$TOOLKIT/bin/avml" ]; then
    log "memory: avml -> $OUT/memory/mem.lime"
    # newer avml needs the "acquire" subcommand; older builds take the file name directly
    { "$TOOLKIT/bin/avml" acquire "$OUT/memory/mem.lime" || "$TOOLKIT/bin/avml" "$OUT/memory/mem.lime"; } \
      >>"$OUT/meta/collector.log" 2>&1 \
      || log "WARN avml failed (needs root; check free space on the USB)"
  else
    log "memory: skipped (no $TOOLKIT/bin/avml)"
  fi
else
  log "memory: skipped (--no-memory)"
fi

# ---- STEP 2: network state --------------------------------------------------
log "step: network"
run ss -tunap > "$OUT/volatile/10_ss_all.txt" 2>>"$OUT/meta/collector.log" \
  || run netstat -tunap > "$OUT/volatile/10_ss_all.txt" 2>>"$OUT/meta/collector.log"
run ss -ltnup > "$OUT/volatile/11_ss_listening.txt" 2>>"$OUT/meta/collector.log" || true
run ip addr > "$OUT/volatile/12_ip_addr.txt" 2>>"$OUT/meta/collector.log" || true
run ip route > "$OUT/volatile/13_ip_route.txt" 2>>"$OUT/meta/collector.log" || true
run ip neigh > "$OUT/volatile/14_arp.txt" 2>>"$OUT/meta/collector.log" || true
cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 > "$OUT/volatile/15_proc_net_raw.txt" 2>/dev/null

# ---- STEP 3: processes ------------------------------------------------------
log "step: processes"
run ps -eo pid,ppid,user,etime,args > "$OUT/volatile/20_ps.txt" 2>>"$OUT/meta/collector.log" \
  || run ps -o pid,ppid,user,args > "$OUT/volatile/20_ps.txt" 2>>"$OUT/meta/collector.log" \
  || run ps > "$OUT/volatile/20_ps.txt" 2>>"$OUT/meta/collector.log"
# Read /proc directly: does not depend on a (possibly trojaned) ps.
{
  printf 'pid\tppid\tuid\texe\tcwd\tcmdline\n'
  for p in /proc/[0-9]*; do
    pid=${p#/proc/}
    [ -r "$p/status" ] || continue
    uid=""; ppid=""
    while read -r k v; do
      case $k in Uid:) set -- $v; uid=$1;; PPid:) ppid=$v;; esac
    done < "$p/status"
    exe=$(run readlink "$p/exe" 2>/dev/null); cwd=$(run readlink "$p/cwd" 2>/dev/null)
    cmd=$(run tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
    cmd=${cmd//$'\t'/ }; cmd=${cmd//$'\n'/ }
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$ppid" "$uid" "$exe" "$cwd" "$cmd"
  done
} > "$OUT/volatile/21_proc_detail.tsv" 2>>"$OUT/meta/collector.log"

# ---- STEP 4: system state ---------------------------------------------------
log "step: system state"
cat /proc/modules > "$OUT/volatile/30_modules.txt" 2>/dev/null
cat /proc/mounts  > "$OUT/volatile/31_mounts.txt" 2>/dev/null
run df -P > "$OUT/volatile/32_df.txt" 2>>"$OUT/meta/collector.log" || true
run who -a > "$OUT/volatile/33_who.txt" 2>>"$OUT/meta/collector.log" || true
run last -F > "$OUT/volatile/34_last.txt" 2>>"$OUT/meta/collector.log" || true
have lastb && run lastb -F > "$OUT/volatile/34b_lastb.txt" 2>>"$OUT/meta/collector.log" || true
have lastlog && run lastlog > "$OUT/volatile/34c_lastlog.txt" 2>>"$OUT/meta/collector.log" || true
run lsof -nP > "$OUT/volatile/35_lsof.txt" 2>>"$OUT/meta/collector.log" || true
cat /proc/sys/kernel/tainted > "$OUT/volatile/36_tainted.txt" 2>/dev/null
if have systemctl; then
  run systemctl list-units --all --no-pager --plain > "$OUT/volatile/40_systemd_units.txt" 2>>"$OUT/meta/collector.log"
  run systemctl list-timers --all --no-pager > "$OUT/volatile/41_systemd_timers.txt" 2>>"$OUT/meta/collector.log"
  run systemctl list-unit-files --no-pager > "$OUT/volatile/42_systemd_unit_files.txt" 2>>"$OUT/meta/collector.log"
fi
# Transient units made with `systemd-run --on-calendar ...` (Atomic T1053.006 tests 2 and 3) live
# only in RAM-backed /run and are gone after a reboot, so grab them here, not with the files below.
for d in /run/systemd/transient /run/user/*/systemd/transient; do
  [ -d "$d" ] || continue
  copy_path "$d"
  run find "$d" -maxdepth 1 -type f -printf '%i\t%y\t%m\t%U\t%G\t%s\t%A@\t%T@\t%C@\t%B@\t%p\n' \
    >> "$OUT/volatile/43_transient_units_meta.tsv" 2>>"$OUT/meta/collector.log"
done
run ls -laR /tmp /var/tmp /dev/shm > "$OUT/volatile/50_tmp_listing.txt" 2>>"$OUT/meta/collector.log" || true

# ---- STEP 5: configuration files that can hold persistence ------------------
log "step: copy persistence files"
for f in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
         /etc/cron.monthly /etc/anacrontab /var/spool/cron /var/spool/at /var/spool/anacron \
         /etc/systemd /usr/lib/systemd/system /etc/rc.local /etc/init.d /etc/rc.d \
         /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d \
         /etc/ssh/sshd_config /etc/ssh/sshd_config.d /etc/ld.so.preload /etc/ld.so.conf \
         /etc/ld.so.conf.d /etc/profile /etc/profile.d /etc/bash.bashrc /etc/environment \
         /etc/skel /etc/update-motd.d /etc/xdg/autostart /etc/pam.d /etc/hosts /etc/resolv.conf \
         /etc/os-release /etc/hostname /etc/machine-id; do
  copy_path "$f"
done
for h in /root /home/*; do
  [ -d "$h" ] || continue
  for f in .bashrc .bash_profile .bash_login .profile .bash_logout .zshrc .zprofile .pam_environment \
           .ssh .config/systemd .config/autostart .bash_history .zsh_history .ash_history .viminfo .python_history; do
    copy_path "$h/$f"
  done
done
for f in /var/log/auth.log* /var/log/secure* /var/log/syslog* /var/log/messages* /var/log/kern.log* \
         /var/log/dpkg.log* /var/log/wtmp* /var/log/btmp* /var/log/lastlog /var/log/audit; do
  copy_path "$f"
done
have journalctl && run journalctl --no-pager --utc -o short-iso -n 100000 \
  > "$OUT/logs/journal.txt" 2>>"$OUT/meta/collector.log"

# ---- STEP 6: file-system metadata (times!) and package baseline -------------
log "step: filesystem metadata"
# %A@ %T@ %C@ %B@ = atime, mtime, ctime, birth time (epoch.nanoseconds)
FIND=find
if [ -x "$TOOLKIT/bin/find" ]; then FIND="$TOOLKIT/bin/find"; else note_untrusted find; fi
"$FIND" / -xdev -path "$OUT" -prune -o -printf '%i\t%y\t%m\t%U\t%G\t%s\t%A@\t%T@\t%C@\t%B@\t%p\n' \
  > "$OUT/fsmeta/fs_meta.tsv" 2>>"$OUT/meta/collector.log"

if [ -d /var/lib/dpkg/info ]; then
  log "step: package baseline (dpkg/debsums)"
  cat /var/lib/dpkg/info/*.list > "$OUT/pkg/pkg_files.txt" 2>>"$OUT/meta/collector.log"
  if have dpkg-query; then
    run dpkg-query -W -f='${Package} ${Version}\n' > "$OUT/pkg/packages.txt" 2>>"$OUT/meta/collector.log"
  fi
  if have debsums; then
    run debsums -c > "$OUT/pkg/debsums_changed.txt" 2>"$OUT/pkg/debsums_stderr.txt"
  else
    log "WARN debsums not installed on the suspect (apt install debsums BEFORE the incident)"
  fi
fi

# crtime (creation time) comes from the ext4 inode via debugfs.
# Probe first: debugfs only works on ext2/3/4 and needs root; skip cleanly otherwise.
DEBUGFS_OK=0
if have debugfs && [ -b "$ROOTDEV" ]; then
  if run debugfs -R "stat <2>" "$ROOTDEV" 2>/dev/null | run grep -q "Inode:"; then DEBUGFS_OK=1; fi
fi
if [ "$DEBUGFS_OK" = 1 ]; then
  log "step: debugfs stat on $ROOTDEV"
  "$FIND" /etc /home /root /tmp /var/tmp /opt /usr/local /usr/lib/systemd /var/spool /srv \
     -xdev -type f -printf 'stat <%i>\n' 2>/dev/null > "$OUT/meta/debugfs_cmds.txt"
  run debugfs -f "$OUT/meta/debugfs_cmds.txt" "$ROOTDEV" \
     > "$OUT/fsmeta/debugfs_stat.txt" 2>>"$OUT/meta/collector.log" \
     || log "WARN debugfs returned an error"
else
  log "debugfs skipped (not available, not root, or '$ROOTDEV' is not an ext2/3/4 block device)"
fi

# Pre-warm: make sure "untrusted tool" notes are written BEFORE hashing starts.
run sha256sum /dev/null >/dev/null 2>&1; run readlink /dev/null >/dev/null 2>&1

# ---- FINISH: end marker, then manifest of hashes (written LAST) --------------
echo "collection_end_utc: $(now)" > "$OUT/meta/collection_end.txt"
log "hashing collection into SHA256SUMS"
# De-duplicate the untrusted-tool list (note_untrusted ran in sub-shells too).
if [ -f "$OUT/meta/untrusted_tools.txt" ]; then
  declare -A SEEN_T; : > "$OUT/meta/untrusted_tools.new"
  while read -r t; do
    [ -n "$t" ] && [ -z "${SEEN_T[$t]:-}" ] && { SEEN_T[$t]=1; echo "$t" >> "$OUT/meta/untrusted_tools.new"; }
  done < "$OUT/meta/untrusted_tools.txt"
  mv "$OUT/meta/untrusted_tools.new" "$OUT/meta/untrusted_tools.txt"
fi

( cd "$OUT" || exit 1
  find . \( -type f -o -type l \) ! -name SHA256SUMS | LC_ALL=C sort | while IFS= read -r f; do
    f=${f#./}
    if [ -L "$f" ]; then
      t=$(readlink "$f"); h=$(printf '%s' "$t" | run sha256sum); h=${h%% *}
    else
      h=$(run sha256sum "$f" 2>/dev/null); h=${h%% *}
    fi
    printf '%s  %s\n' "$h" "$f"
  done > SHA256SUMS )
# NOTE: nothing may be written to $OUT after this point (it would change a hashed file).
echo "done. collection in $OUT  (files hashed in $OUT/SHA256SUMS)"
