"""
Shared helpers used by modules 3, 4 and 5 (kept tiny on purpose).
Nothing in here ever writes to the collection directory: it is evidence.
"""
import json
import os
import re
from datetime import datetime, timezone, timedelta

# ---------------------------------------------------------------- time helpers
def parse_epoch(s):
    """'1797105464.8019306600' -> (sec, nsec).  None when unknown (-1, blank).

    Negative values are real pre-1970 times, e.g. `touch -t 197001010000` on a
    host in UTC+7 (WIB) gives -25200.  Only find's "-1" marker means unknown."""
    s = (s or "").strip()
    a, _, b = s.partition(".")
    if not s or a == "-1":
        return None
    try:
        return int(a), int((b.lstrip("-") + "000000000")[:9])
    except ValueError:
        return None


def iso(ts):
    """(sec, nsec) or int sec -> '2026-12-12T19:58:03Z' (always UTC)."""
    if ts is None:
        return None
    sec = ts[0] if isinstance(ts, tuple) else int(ts)
    try:
        return datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


_ISO_RE = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d+))?\s*(Z|[+-]\d\d:?\d\d)?")


def parse_iso_to_utc(text):
    """Find an ISO-8601 timestamp at the start of `text`; return aware UTC datetime or None."""
    m = _ISO_RE.match(text)
    if not m:
        return None
    y, mo, d, h, mi, s, frac, tz = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=timezone.utc)
    except ValueError:
        return None
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        t = tz[1:].replace(":", "")
        dt = dt - sign * timedelta(hours=int(t[:2]), minutes=int(t[2:]))
    return dt


def utc_str(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


# ------------------------------------------------------------- collection API
class FsMeta:
    __slots__ = ("inode", "ftype", "mode", "uid", "gid", "size", "atime", "mtime", "ctime", "btime", "path")

    def __init__(self, f):
        self.inode, self.ftype, self.mode, self.uid, self.gid = f[0], f[1], f[2], f[3], f[4]
        self.size = int(f[5]) if f[5].isdigit() else 0
        self.atime, self.mtime = parse_epoch(f[6]), parse_epoch(f[7])
        self.ctime, self.btime = parse_epoch(f[8]), parse_epoch(f[9])
        self.path = f[10]


def load_fs_meta(path):
    """fsmeta/fs_meta.tsv -> {original_path: FsMeta}"""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            f = line.rstrip("\n").split("\t", 10)
            if len(f) == 11:
                out[f[10]] = FsMeta(f)
    return out


class Collection:
    """Read-only view of a collection/ directory produced by module 1."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.info = self.load_json("meta/collection_info.json") or {}
        self._meta = None
        self._pkg = None

    # -- paths
    def rel(self, *parts):
        return os.path.join(self.root, *parts)

    def fs(self, orig):                       # '/etc/passwd' -> <root>/fs/etc/passwd
        return os.path.join(self.root, "fs", orig.lstrip("/"))

    def evidence_rel(self, orig):             # path as stored in custody.jsonl
        return os.path.join("fs", orig.lstrip("/"))

    def exists(self, orig):
        p = self.fs(orig)
        return os.path.lexists(p)

    def read(self, orig):
        try:
            with open(self.fs(orig), "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except (OSError, IsADirectoryError):
            return None

    def listdir(self, orig):
        try:
            return sorted(os.listdir(self.fs(orig)))
        except OSError:
            return []

    def isdir(self, orig):
        return os.path.isdir(self.fs(orig)) and not os.path.islink(self.fs(orig))

    def walk(self, orig):
        """Yield original paths of regular files below orig (symlinks not followed)."""
        base = self.fs(orig)
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs.sort()
            for n in sorted(files):
                p = os.path.join(root, n)
                if os.path.islink(p):
                    continue
                yield "/" + os.path.relpath(p, os.path.join(self.root, "fs"))

    def homes(self):
        """[(user, home)] for /root and each /home/<user> that was collected."""
        out = []
        if os.path.isdir(self.fs("/root")):
            out.append(("root", "/root"))
        for n in self.listdir("/home"):
            if os.path.isdir(self.fs("/home/" + n)):
                out.append((n, "/home/" + n))
        return out

    # -- metadata
    def load_json(self, rel):
        try:
            with open(self.rel(rel), "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    @property
    def meta(self):
        if self._meta is None:
            self._meta = load_fs_meta(self.rel("fsmeta", "fs_meta.tsv"))
        return self._meta

    def times(self, orig):
        """ISO times for a file from fs_meta (atime/mtime/ctime/btime) or {}."""
        m = self.meta.get(orig)
        if not m:
            return {}
        return {"atime_utc": iso(m.atime), "mtime_utc": iso(m.mtime),
                "ctime_utc": iso(m.ctime), "btime_utc": iso(m.btime)}

    @property
    def pkg_files(self):
        """Set of paths owned by an installed dpkg package, or None if unknown."""
        if self._pkg is None:
            p = self.rel("pkg", "pkg_files.txt")
            if not os.path.exists(p):
                self._pkg = False
            else:
                s = set()
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        s.add(line.rstrip("\n"))
                self._pkg = s
        return self._pkg or None

    def pkg_owned(self, orig):
        pk = self.pkg_files
        if pk is None:
            return None
        if orig in pk:
            return True
        # merged-/usr: /lib/x == /usr/lib/x
        for a, b in (("/lib/", "/usr/lib/"), ("/usr/lib/", "/lib/"), ("/bin/", "/usr/bin/"),
                     ("/sbin/", "/usr/sbin/")):
            if orig.startswith(a) and (b + orig[len(a):]) in pk:
                return True
        return False


def severity(score):
    if score >= 5:
        return "high"
    if score >= 3:
        return "medium"
    if score >= 1:
        return "low"
    return "info"


def snippet(text, n=300):
    text = (text or "").replace("\r", "")
    return text if len(text) <= n else text[: n - 3] + "..."
