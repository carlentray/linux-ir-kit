#!/usr/bin/env python3
"""
Module 2 - PROTECT: hasher + chain-of-custody log.

Every entry in custody.jsonl stores the hash of the previous entry
(prev_hash), so editing, deleting or re-ordering any entry breaks the chain
from that point on. File hashes are SHA-256.

Commands
  init     start a new log (writes the genesis entry)
  ingest   hash every file under a directory (and optionally compare with the
           SHA256SUMS written by the collector on the suspect VM)
  add      hash a single file or directory with a custom action name
  verify   check the chain AND re-hash every file listed in the log

Examples
  python3 custody.py init   --log case/custody.jsonl --case CASE-01 --examiner "Raynard"
  python3 custody.py ingest --log case/custody.jsonl --base collection \
                            --manifest collection/SHA256SUMS
  python3 custody.py verify --log case/custody.jsonl --base collection --record

Exit code of `verify` is 0 when everything is intact and 2 when not.
"""
import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

GENESIS = "0" * 64
CHUNK = 1024 * 1024


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_file(path):
    """Stream a file so big evidence files do not fill RAM (VM has 1 GiB)."""
    h = hashlib.sha256()
    if os.path.islink(path):
        # A symlink is evidence too: hash where it points, never follow it.
        h.update(os.readlink(path).encode("utf-8", "surrogateescape"))
        return h.hexdigest(), 0
    size = 0
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            size += len(block)
            h.update(block)
    return h.hexdigest(), size


def canonical(entry):
    """Same bytes every time: sorted keys, no spaces."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def entry_hash(entry_without_hash):
    return hashlib.sha256(canonical(entry_without_hash)).hexdigest()


class CustodyLog:
    def __init__(self, path):
        self.path = path

    def read(self):
        entries = []
        if not os.path.exists(self.path):
            return entries
        with open(self.path, "r", encoding="utf-8") as f:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    entries.append({"_corrupt_line": n})
        return entries

    def append(self, **fields):
        entries = self.read()
        prev = entries[-1].get("entry_hash", GENESIS) if entries else GENESIS
        entry = {"seq": len(entries) + 1, "ts_utc": utc_now(), **fields,
                 "prev_hash": prev}
        entry["entry_hash"] = entry_hash(entry)
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:   # append only
            f.write(json.dumps(entry, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return entry

    def verify_chain(self):
        """Return (ok, problems). Walks the chain and stops reporting at the
        first break, because everything after a break is untrusted."""
        problems = []
        prev = GENESIS
        for i, e in enumerate(self.read(), 1):
            if "_corrupt_line" in e:
                problems.append(f"line {e['_corrupt_line']}: not valid JSON")
                break
            if e.get("seq") != i:
                problems.append(f"entry {i}: seq is {e.get('seq')} (entry removed or reordered?)")
                break
            if e.get("prev_hash") != prev:
                problems.append(f"entry {i}: prev_hash does not match entry {i-1}")
                break
            claimed = e.get("entry_hash")
            body = {k: v for k, v in e.items() if k != "entry_hash"}
            if entry_hash(body) != claimed:
                problems.append(f"entry {i}: content was edited (entry_hash mismatch)")
                break
            prev = claimed
        return (not problems), problems


def walk_files(base):
    """All files and symlinks under base, sorted, never following symlinks."""
    out = []
    for root, dirs, files in os.walk(base, followlinks=False):
        dirs.sort()
        for name in sorted(files + [d for d in dirs if os.path.islink(os.path.join(root, d))]):
            out.append(os.path.join(root, name))
    return sorted(set(out))


def read_manifest(path):
    """Parse sha256sum output: '<hash>  <relative path>'."""
    m = {}
    with open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
        for line in f:
            line = line.rstrip("\n")
            if len(line) > 66 and line[64:66] in ("  ", " *"):
                p = line[66:]
                if p.startswith("./"):
                    p = p[2:]
                m[p] = line[:64]
    return m


def cmd_init(a):
    log = CustodyLog(a.log)
    if log.read():
        sys.exit("log already exists; refusing to overwrite (append-only)")
    e = log.append(action="init", case=a.case, examiner=a.examiner,
                   host=os.uname().nodename, note="custody log created")
    print(f"created {a.log} (entry_hash {e['entry_hash'][:16]}...)")


def cmd_ingest(a):
    log = CustodyLog(a.log)
    base = os.path.abspath(a.base)
    manifest = read_manifest(a.manifest) if a.manifest else None
    files = walk_files(base)
    mism = missing = 0
    seen = set()
    for p in files:
        rel = os.path.relpath(p, base)
        digest, size = sha256_file(p)
        fields = dict(action="ingest", path=rel, sha256=digest, size=size)
        if manifest is not None and rel in manifest:
            seen.add(rel)
            fields["matches_collector_hash"] = (manifest[rel] == digest)
            if manifest[rel] != digest:
                mism += 1
        elif manifest is not None:
            fields["matches_collector_hash"] = None   # file not in manifest
            fields["note"] = "not listed in collector manifest"
        log.append(**fields)
    if manifest is not None:
        for rel in manifest:
            if rel not in seen:
                missing += 1
                log.append(action="ingest-missing", path=rel,
                           note="listed by collector but not found")
    log.append(action="ingest-summary", files=len(files),
               manifest_mismatches=mism, manifest_missing=missing,
               note="all files hashed on receipt")
    print(f"hashed {len(files)} files; manifest mismatches={mism} missing={missing}")
    return 0 if (mism == 0 and missing == 0) else 2


def cmd_add(a):
    log = CustodyLog(a.log)
    target = os.path.abspath(a.path)
    paths = walk_files(target) if os.path.isdir(target) else [target]
    base = os.path.abspath(a.base) if a.base else os.path.dirname(target)
    for p in paths:
        digest, size = sha256_file(p)
        log.append(action=a.action, path=os.path.relpath(p, base),
                   sha256=digest, size=size, note=a.note or "")
    print(f"logged {len(paths)} file(s) as '{a.action}'")


def cmd_verify(a):
    log = CustodyLog(a.log)
    entries = log.read()
    ok_chain, problems = log.verify_chain()
    base = os.path.abspath(a.base) if a.base else None
    # Latest hash recorded for each path = what the file must still be.
    expected = {}
    for e in entries:
        if "path" in e and "sha256" in e and e.get("action") in ("ingest", "collected", "received"):
            expected.setdefault(e["path"], e["sha256"])   # first sighting is the truth
    outputs = {}
    for e in entries:                                      # analysis outputs live in a different folder
        if "path" in e and "sha256" in e and e.get("action") == "output":
            outputs[e["path"]] = e["sha256"]               # latest version is the truth
    changed, gone = [], []
    for root, table in ((base, expected), (a.out_base, outputs)):
        if not root:
            continue
        for rel, want in table.items():
            p = os.path.join(root, rel)
            if not os.path.lexists(p):
                gone.append(rel)
            elif sha256_file(p)[0] != want:
                changed.append(rel)
    unlisted = []
    if base:                                               # files that appeared after hashing are a change too
        known = set(expected)
        unlisted = [os.path.relpath(p_, base) for p_ in walk_files(os.path.abspath(base))
                    if os.path.relpath(p_, base) not in known]
    expected = {**expected, **(outputs if a.out_base else {})}
    ok = ok_chain and not changed and not gone and not unlisted
    print(f"chain: {'OK' if ok_chain else 'BROKEN'} ({len(entries)} entries)")
    for p in problems:
        print("  !", p)
    if base or a.out_base:
        print(f"files: {len(expected)} checked, {len(changed)} changed, {len(gone)} missing")
        for rel in changed:
            print("  ! CHANGED", rel)
        for rel in gone:
            print("  ! MISSING", rel)
        for rel in unlisted:
            print("  ! NEW FILE not in custody log", rel)
    if a.record:
        log.append(action="verify", ok=ok, chain_ok=ok_chain,
                   files_checked=len(expected), changed=len(changed),
                   missing=len(gone), unlisted=len(unlisted), note="integrity check")
    print("RESULT:", "INTACT" if ok else "TAMPERED OR CHANGED")
    return 0 if ok else 2


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init");   p.add_argument("--log", required=True)
    p.add_argument("--case", default="CASE"); p.add_argument("--examiner", default="examiner")
    p.set_defaults(fn=cmd_init)
    p = sub.add_parser("ingest"); p.add_argument("--log", required=True)
    p.add_argument("--base", required=True); p.add_argument("--manifest")
    p.set_defaults(fn=cmd_ingest)
    p = sub.add_parser("add");    p.add_argument("--log", required=True)
    p.add_argument("--path", required=True); p.add_argument("--base")
    p.add_argument("--action", default="output"); p.add_argument("--note")
    p.set_defaults(fn=cmd_add)
    p = sub.add_parser("verify"); p.add_argument("--log", required=True)
    p.add_argument("--base", help="evidence folder (collection)")
    p.add_argument("--out-base", help="folder holding analysis outputs logged with action 'output'")
    p.add_argument("--record", action="store_true")
    p.set_defaults(fn=cmd_verify)
    a = ap.parse_args()
    sys.exit(a.fn(a) or 0)


if __name__ == "__main__":
    main()
