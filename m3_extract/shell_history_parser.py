#!/usr/bin/env python3
"""
Module 3 - EXTRACT (Shell History): extract .bash_history / .zsh_history and flag risky commands.

Reads (read-only) the copies made by module 1 and writes ONE json file
following the CONTRACT.md module-3 schema:

    shell_history.json
      items[]       extracted user commands with risk indicators, MITRE ATT&CK
                    techniques, weights, and file timestamps
      log_events[]  timestamped history commands (bash HISTTIMEFORMAT / zsh extended)

Usage:
  python3 shell_history_parser.py --collection collection/ --out out/shell_history.json
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
from fcommon import Collection, iso, utc_str, severity, snippet  # noqa: E402

# (name, regex, weight, why, mitre_technique)
HISTORY_PATTERNS = [
    ("download-and-execute", r"(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", 5,
     "downloads payload from network and pipes directly to a shell", "T1059.004"),
    ("payload-download", r"\b(curl|wget|fetch|axel)\b[^\n]*(https?://|ftp://|-O\b|-o\b|--output)", 3,
     "downloads remote file/payload", "T1105"),
    ("remote-copy-tool", r"\b(scp|sftp|rsync|tftp)\b[^\n]*(@|:)", 2,
     "transfers files to or from a remote host", "T1105"),
    ("reverse-shell-devtcp", r"/dev/(tcp|udp)/", 5,
     "bash /dev/tcp socket = classic reverse shell", "T1059.004"),
    ("netcat-exec", r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-zA-Z]*[ec]\b", 5,
     "netcat with -e/-c spawns remote shell", "T1059"),
    ("netcat-tool", r"\b(nc|ncat|netcat|socat)\s", 2,
     "network relay tool commonly used for reverse/bind shells", "T1059"),
    ("mkfifo", r"\bmkfifo\b", 3,
     "creates named pipe, often used for reverse shell relay", "T1059.004"),
    ("setuid-chmod", r"\bchmod\s+(?:[ugoa]*\+s|[0-7]?[4267][0-7]{3})\b", 5,
     "sets SUID/SGID bit (privilege escalation / backdoor)", "T1548.001"),
    ("chmod-exec", r"\bchmod\s+(\+x|[0-7]?[0-7][0-7][5-7])\b", 2,
     "grants execute permission", "T1222.002"),
    ("chown-root", r"\bchown\s+(?:-R\s+)?root[:\s]", 3,
     "changes file ownership to root", "T1548.001"),
    ("setcap-priv", r"\bsetcap\b", 4,
     "assigns Linux capabilities to a binary", "T1548.001"),
    ("log-deletion", r"(?:\b(?:rm|shred|truncate)\b[^\n]*(?:/var/log/|wtmp|btmp|lastlog|auth\.log|secure)|(?:^|[;&|]\s*)(?:cat\s+/dev/null|echo\s+['\"]?['\"]?|:\s*)>\s*/var/log/|journalctl\s+--vacuum|\bsed\s+-i[^\n]*/var/log/)", 5,
     "deletes, truncates, or alters system/auth logs", "T1070.002"),
    ("history-clearing", r"(\bhistory\s+-[cdw]\b|\bunset\s+HISTFILE\b|\bHIST(FILE)?SIZE=0\b|\b(rm|shred|truncate)\b[^\n]*\.(bash|zsh|ash)_history\b|ln\s+-[sf]+\s+/dev/null\s+[^\n]*history)", 5,
     "clears or disables shell command history", "T1070.003"),
    ("timestomp-command", r"\btouch\s+[^\n]*(-[tdr]\b|--date\b|--reference\b)", 5,
     "forges file timestamps using touch", "T1070.006"),
    ("base64-decode", r"\b(base64|base32)\s+(-d|--decode)\b|\bxxd\s+-r\b|\bopenssl\s+enc\s+-d\b", 3,
     "decodes obfuscated/encoded payload", "T1140"),
    ("interpreter-oneliner", r"\b(python[23]?|perl|ruby|php|node)\s+-[cer]\b", 3,
     "runs inline interpreter script one-liner", "T1059"),
    ("ssh-key-injection", r"authorized_keys", 3,
     "references SSH authorized_keys (persistence / lateral movement)", "T1098.004"),
    ("persistence-cron-systemd", r"(\bcrontab\b|/etc/cron|/var/spool/cron|\bsystemctl\s+enable\b|\bsystemd-run\b|/etc/systemd/system|/etc/ld\.so\.preload)", 3,
     "installs or modifies persistence mechanism", "T1053.003"),
    ("account-manipulation", r"\b(useradd|adduser|usermod|passwd|chpasswd|visudo)\b|/etc/sudoers", 3,
     "creates/modifies accounts, passwords, or sudo privileges", "T1136.001"),
    ("credential-dump", r"/etc/(shadow|gshadow)|mimipenguin|lazagne|linpeas", 4,
     "accesses password hashes or runs privilege-escalation enumeration", "T1003.008"),
    ("temp-dir-path", r"(?<![\w.])/(tmp|var/tmp|dev/shm)/", 2,
     "references world-writable temp directory", "T1059"),
    ("hidden-path", r"/\.[A-Za-z0-9_][^/\s]*/", 1,
     "references hidden directory path", "T1564.001"),
    ("sim-marker", r"(Atomic Red Team|atomicredteam|art-(timer|systemd|service)|T1[0-9]{3}(\.[0-9]{3})?)", 2,
     "contains attack-simulation marker string", "T1059"),
]
HIST_PAT = [(n, re.compile(rx, re.I), w, why, tech) for n, rx, w, why, tech in HISTORY_PATTERNS]

_BASH_TS_RE = re.compile(r"^#(\d{9,12})$")
_ZSH_EXT_RE = re.compile(r"^:\s*(\d+):(\d+);(.*)$")


class ShellHistoryParser:
    def __init__(self, col, max_info_per_file=300):
        self.col = col
        self.items = []
        self.log_events = []
        self.max_info_per_file = max_info_per_file
        self.total_commands = 0

    def add_item(self, category, source, content, owner=None, line_no=None, subcat=None,
                 indicators=None, details=None, technique=None):
        ind = list(indicators or [])
        score = sum(i["weight"] for i in ind)
        item = {
            "id": "H-%04d" % (len(self.items) + 1),
            "category": category,
            "subcategory": subcat,
            "technique": technique or "T1059",
            "source_path": source,
            "evidence_path": self.col.evidence_rel(source) if source else None,
            "line_no": line_no,
            "owner": owner,
            "content": snippet(content, 500),
            "details": details or {},
            "indicators": ind,
            "score": score,
            "severity": severity(score),
            "file_times": self.col.times(source) if source else {},
        }
        self.items.append(item)
        return item

    @staticmethod
    def scan_command(cmd):
        ind = []
        techs = []
        for name, rx, w, why, tech in HIST_PAT:
            if rx.search(cmd):
                ind.append({"name": name, "weight": w, "why": why})
                techs.append(tech)
        # Extra correlation: chmod +x on a temp path
        if any(i["name"] == "chmod-exec" for i in ind) and any(i["name"] == "temp-dir-path" for i in ind):
            ind.append({"name": "chmod-temp-exec", "weight": 2,
                        "why": "makes a file in a temp directory executable"})
        return ind, (techs[0] if techs else "T1059")

    @staticmethod
    def parse_bash_history(text):
        """Yield (line_no, ts_utc, cmd) from .bash_history (supports HISTTIMEFORMAT #epoch)."""
        pending_ts = None
        for n, raw in enumerate((text or "").splitlines(), 1):
            s = raw.rstrip("\r")
            m = _BASH_TS_RE.match(s.strip())
            if m:
                try:
                    pending_ts = iso(int(m.group(1)))
                except ValueError:
                    pending_ts = None
                continue
            cmd = s.strip()
            if cmd:
                yield n, pending_ts, cmd
            pending_ts = None

    @staticmethod
    def parse_zsh_history(text):
        """Yield (line_no, ts_utc, cmd, elapsed) from .zsh_history (plain or extended format)."""
        lines = (text or "").splitlines()
        i = 0
        while i < len(lines):
            n = i + 1
            raw = lines[i].rstrip("\r")
            # Join backslash-continued multiline zsh history entries
            while raw.endswith("\\") and i + 1 < len(lines):
                i += 1
                raw = raw[:-1] + "\n" + lines[i].rstrip("\r")
            i += 1
            s = raw.strip()
            if not s:
                continue
            m = _ZSH_EXT_RE.match(s)
            if m:
                try:
                    ts = iso(int(m.group(1)))
                except ValueError:
                    ts = None
                elapsed = int(m.group(2))
                cmd = m.group(3).strip()
                if cmd:
                    yield n, ts, cmd, elapsed
            else:
                yield n, None, s, None

    def _emit_command(self, path, user, shell_kind, line_no, ts_utc, cmd, info_counter, extra_details=None):
        self.total_commands += 1
        ind, tech = self.scan_command(cmd)
        score = sum(i["weight"] for i in ind)
        sev = severity(score)
        details = {"shell": shell_kind, "command": cmd}
        if ts_utc:
            details["ts_utc"] = ts_utc
        if extra_details:
            details.update(extra_details)

        if score == 0:
            if info_counter[0] >= self.max_info_per_file:
                return
            info_counter[0] += 1

        self.add_item(
            "shell-history", path, cmd, owner=user, line_no=line_no,
            subcat=shell_kind, indicators=ind, details=details, technique=tech,
        )

        if ts_utc and (score > 0 or info_counter[0] <= 100):
            self.log_events.append({
                "ts_utc": ts_utc,
                "kind": "shell-history",
                "summary": "%s (%s): %s" % (user, shell_kind, snippet(cmd, 180)),
                "source": path,
                "line_no": line_no,
                "raw": snippet(cmd, 300),
                "score": score,
                "severity": sev,
                "indicators": ind,
            })

    def run(self):
        c = self.col
        hist_files = [(".bash_history", "bash"), (".zsh_history", "zsh"), (".ash_history", "ash")]
        for user, home in c.homes():
            for fn, skind in hist_files:
                path = "%s/%s" % (home, fn)
                fs_path = c.fs(path)
                if not os.path.lexists(fs_path):
                    continue
                if os.path.islink(fs_path):
                    target = ""
                    try:
                        target = os.readlink(fs_path)
                    except OSError:
                        pass
                    if target == "/dev/null":
                        self.add_item(
                            "history-evasion", path,
                            "%s is a symlink to /dev/null (history logging disabled)" % path,
                            owner=user, subcat="history-evasion",
                            indicators=[{"name": "history-symlink-devnull", "weight": 4,
                                         "why": "history file symlinked to /dev/null to prevent command logging"}],
                            details={"symlink_target": target, "shell": skind},
                            technique="T1070.003",
                        )
                    continue

                text = c.read(path)
                if text is None:
                    continue
                info_counter = [0]
                if skind == "zsh":
                    for n, ts, cmd, elapsed in self.parse_zsh_history(text):
                        ex = {"elapsed_sec": elapsed} if elapsed is not None else None
                        self._emit_command(path, user, skind, n, ts, cmd, info_counter, ex)
                else:
                    for n, ts, cmd in self.parse_bash_history(text):
                        self._emit_command(path, user, skind, n, ts, cmd, info_counter)

        self.log_events.sort(key=lambda e: e["ts_utc"] or "")
        return self


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True, help="shell_history.json (must NOT be inside the collection)")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")
    p = ShellHistoryParser(col).run()
    sev, cat = {}, {}
    for it in p.items:
        sev[it["severity"]] = sev.get(it["severity"], 0) + 1
        cat[it["category"]] = cat.get(it["category"], 0) + 1
    out = {
        "schema": "shell_history/1",
        "generated_utc": utc_str(datetime.now(timezone.utc)),
        "collection": {
            "host": col.info.get("hostname"),
            "start_utc": col.info.get("collection_start_utc"),
            "case_id": col.info.get("case_id"),
            "examiner": col.info.get("examiner"),
        },
        "summary": {
            "items": len(p.items),
            "total_commands_parsed": p.total_commands,
            "by_severity": sev,
            "by_category": cat,
            "log_events": len(p.log_events),
        },
        "items": p.items,
        "log_events": p.log_events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("shell history items: %d (commands=%d; high=%d medium=%d low=%d info=%d)  log events: %d" % (
        len(p.items), p.total_commands, sev.get("high", 0), sev.get("medium", 0),
        sev.get("low", 0), sev.get("info", 0), len(p.log_events)))


if __name__ == "__main__":
    main()
