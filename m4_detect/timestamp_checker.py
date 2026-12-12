#!/usr/bin/env python3
"""
Module 4 - DETECT: find files whose timestamps were faked (timestomping) and
package files that were changed.

Why this works (explain this at the demo):
  Linux keeps FOUR times per file.  `touch -d/-t/-r` can set atime and mtime to any
  value, but the kernel sets ctime (inode change time) to *now* every time and a
  normal user cannot set it.  The creation (birth) time is written once when the file
  is created.  So a forged time leaves contradictions:

    R1  mtime is OLDER than the birth time        (a file cannot be edited before it exists)
    R2  ctime is much NEWER than mtime            (inode was touched long after "last edit")
    R3  mtime/atime is epoch 0, before 1990, or in the future
    R4  mtime has exactly .000000000 nanoseconds while ctime does not (touch -t sets whole seconds)
    R5  birth time from `find` and crtime from `debugfs` disagree
    R6  debsums says a package file differs from the package's checksum
    R7  executable file inside /tmp, /var/tmp, /dev/shm

Only files NOT owned by an installed package are checked with R1-R4 (packages
legitimately ship old mtimes), unless debsums says the package file was changed.

Usage:
  python3 timestamp_checker.py --collection collection/ --out out/suspects.csv
"""
import argparse
import csv
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
from fcommon import Collection, iso, severity, parse_iso_to_utc  # noqa: E402

SCOPE = ("/etc/", "/root/", "/home/", "/tmp/", "/var/tmp/", "/dev/shm/", "/opt/", "/usr/local/",
         "/var/spool/", "/srv/", "/usr/lib/systemd/", "/lib/systemd/", "/boot/")
SKIP_PARTS = ("/__pycache__/", "/.cache/", "/var/lib/", "/var/cache/", "/node_modules/", "/.git/objects/")
BINARY_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/", "/usr/lib/", "/usr/local/bin/")
TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/")
EPOCH_LIMIT = 631152000          # 1990-01-01


def parse_debugfs(path):
    """debugfs_stat.txt -> {inode: {'crtime':(s,ns), 'mtime':..., 'ctime':..., 'atime':...}}"""
    out, cur = {}, None
    if not os.path.exists(path):
        return out
    hdr = re.compile(r"^debugfs:\s+stat\s+<(\d+)>")
    tim = re.compile(r"^\s*(ctime|atime|mtime|crtime):\s+0x([0-9a-fA-F]+)(?::([0-9a-fA-F]+))?")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = hdr.match(line)
            if m:
                cur = out.setdefault(m.group(1), {})
                continue
            m = tim.match(line)
            if m and cur is not None:
                sec = int(m.group(2), 16)
                if sec & 0x80000000:                  # signed 32-bit (pre-1970)
                    sec -= 1 << 32
                nsec = (int(m.group(3), 16) >> 2) if m.group(3) else 0
                cur[m.group(1)] = (sec, nsec)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True, help="suspects.csv (must not be inside the collection)")
    ap.add_argument("--ctime-gap", type=int, default=3600, help="R2 threshold in seconds (default 3600)")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")

    meta = col.meta
    if not meta:
        sys.exit("no fsmeta/fs_meta.tsv in the collection - nothing to check")
    dbg = parse_debugfs(col.rel("fsmeta", "debugfs_stat.txt"))
    inode_path = {}
    for p, m in meta.items():
        inode_path.setdefault(m.inode, p)

    changed = set()
    dp = col.rel("pkg", "debsums_changed.txt")
    if os.path.exists(dp):
        with open(dp, encoding="utf-8", errors="replace") as f:
            changed = {l.strip() for l in f if l.strip().startswith("/")}

    start = parse_iso_to_utc(col.info.get("collection_start_utc", "") or "")
    start_epoch = int(start.timestamp()) if start else None

    rows = []
    checked = 0
    for path, m in meta.items():
        if m.ftype != "f":
            continue
        in_scope = path.startswith(SCOPE) and not any(s in path for s in SKIP_PARTS)
        is_changed_pkg = path in changed
        if not in_scope and not is_changed_pkg:
            continue
        owned = col.pkg_owned(path)
        if owned and not is_changed_pkg:
            continue
        if path in ("/etc/passwd-", "/etc/shadow-", "/etc/group-", "/etc/gshadow-", "/etc/subuid-", "/etc/subgid-"):
            continue                  # backup copies made by useradd/passwd: keep the old mtime by design
        checked += 1
        reasons, score = [], 0

        def hit(code, weight, text):
            nonlocal score
            reasons.append("%s: %s" % (code, text))
            score += weight

        d = dbg.get(m.inode, {})
        birth = m.btime or d.get("crtime")
        # R1
        if birth and m.mtime and m.mtime[0] < birth[0] - 2:
            hit("R1", 4, "modified (%s) BEFORE it was created (%s)" % (iso(m.mtime), iso(birth)))
        # R2
        if m.ctime and m.mtime and m.ctime[0] - m.mtime[0] > a.ctime_gap:
            hit("R2", 2, "inode changed %s, %s after the claimed last edit (%s)" % (
                iso(m.ctime), "%d h" % ((m.ctime[0] - m.mtime[0]) // 3600), iso(m.mtime)))
        # R3
        # (If the ctime is ALSO a placeholder date the whole tree was built that way -
        #  container image / reproducible build - which is not a forgery.)
        image_built = bool(m.ctime and m.ctime[0] < EPOCH_LIMIT)
        for label, t in (("mtime", m.mtime), ("atime", m.atime)):
            if t is None or image_built:
                continue
            if t[0] < EPOCH_LIMIT:
                hit("R3", 5 if label == "mtime" else 3, "%s is %s (epoch/placeholder date)" % (label, iso(t)))
            elif start_epoch and t[0] > start_epoch + 60:
                hit("R3", 4, "%s %s is in the future (collected %s)" % (label, iso(t), iso(start_epoch)))
        # R4
        if m.mtime and m.ctime and m.mtime[1] == 0 and m.ctime[1] != 0:
            hit("R4", 2, "mtime has zero nanoseconds but ctime does not (typical of touch -t / -d)")
        # R5
        if m.btime and d.get("crtime") and abs(m.btime[0] - d["crtime"][0]) > 2:
            hit("R5", 3, "birth time differs: find=%s debugfs=%s" % (iso(m.btime), iso(d["crtime"])))
        # R6
        if is_changed_pkg:
            hit("R6", 6 if path.startswith(BINARY_DIRS) else 4, "package file no longer matches its package checksum (debsums)")
        # R7
        if path.startswith(TEMP) and (int(m.mode, 8) & 0o111 if m.mode.isdigit() else False):
            hit("R7", 2, "executable file in a world-writable directory (mode %s)" % m.mode)
        if score:
            rows.append({
                "path": path, "severity": severity(score), "score": score, "reasons": " | ".join(reasons),
                "mtime_utc": iso(m.mtime), "atime_utc": iso(m.atime), "ctime_utc": iso(m.ctime),
                "btime_utc": iso(m.btime), "crtime_debugfs_utc": iso(d.get("crtime")),
                "size": m.size, "uid": m.uid, "mode": m.mode,
                "in_package": "" if owned is None else str(owned).lower(),
                "evidence": "fsmeta/fs_meta.tsv" + ("; fsmeta/debugfs_stat.txt" if d else ""),
            })
    rows.sort(key=lambda r: (-r["score"], r["path"]))
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    cols = ["path", "severity", "score", "reasons", "mtime_utc", "atime_utc", "ctime_utc", "btime_utc",
            "crtime_debugfs_utc", "size", "uid", "mode", "in_package", "evidence"]
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    c = {}
    for r in rows:
        c[r["severity"]] = c.get(r["severity"], 0) + 1
    print("files checked: %d  suspects: %d (high=%d medium=%d low=%d)  debugfs inodes: %d" % (
        checked, len(rows), c.get("high", 0), c.get("medium", 0), c.get("low", 0), len(dbg)))


if __name__ == "__main__":
    main()
