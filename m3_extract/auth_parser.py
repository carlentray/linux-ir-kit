#!/usr/bin/env python3
"""
Module 3 - EXTRACT (Auth): parse authentication logs, wtmp, btmp, and lastlog.

Reads (read-only) the copies made by module 1 and writes ONE json file
following the CONTRACT.md module-3 schema:

    auth.json
      items[]       detected brute-force bursts, suspicious SSH logins, lastlog/wtmp
                    anomalies, sudo/su privilege escalations, and log tampering signs
      log_events[]  normalized UTC events from auth.log / secure / journal / wtmp / btmp

Usage:
  python3 auth_parser.py --collection collection/ --out out/auth.json
"""
import argparse
import gzip
import json
import os
import re
import socket
import struct
import sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
from fcommon import Collection, iso, parse_iso_to_utc, utc_str, severity, snippet  # noqa: E402

# struct utmp (384 bytes on x86_64/arm64 glibc) and struct lastlog (292 bytes)
UTMP_FMT = "<h2xi32s4s32s256shhiii4i20s"
UTMP_SIZE = struct.calcsize(UTMP_FMT)
LASTLOG_FMT = "<I32s256s"
LASTLOG_SIZE = struct.calcsize(LASTLOG_FMT)

UT_BOOT_TIME = 2
UT_NEW_TIME = 3
UT_OLD_TIME = 4
UT_LOGIN_PROCESS = 6
UT_USER_PROCESS = 7

MITRE = {
    "ssh-bruteforce": "T1110.001",
    "btmp-bruteforce": "T1110.001",
    "ssh-login": "T1078",
    "wtmp-login": "T1078",
    "lastlog": "T1078",
    "sudo-escalation": "T1548.003",
    "su-escalation": "T1548.003",
    "log-tamper": "T1070.002",
    "clock-tamper": "T1070.006",
}

SUDO_SENSITIVE_PATTERNS = [
    ("sudo-root-shell", r"^(?:/usr/bin/|/bin/)?(?:su|bash|sh|zsh|dash|ksh)(?:\s|$)|(?:^|\s)-[is](?:\s|$)", 3,
     "escalated to an interactive root shell via sudo"),
    ("sudo-download-exec", r"(curl|wget|fetch)\b[^|;&\n]*\|\s*(ba|z|da|k)?sh\b", 5,
     "downloaded and piped remote script to shell via sudo"),
    ("sudo-sudoers-edit", r"\b(visudo|/etc/sudoers(?:\.d/)?)\b", 3,
     "modified sudoers configuration"),
    ("sudo-account-change", r"\b(useradd|adduser|usermod|passwd|chpasswd|userdel|groupadd)\b", 2,
     "created or modified local accounts/passwords via sudo"),
    ("sudo-persistence-target", r"(authorized_keys|/etc/cron|/var/spool/cron|/etc/systemd|/etc/ld\.so\.preload|/etc/rc\.local)", 3,
     "touched persistence location via sudo"),
    ("sudo-perm-change", r"\b(chmod\s+(?:[0-7]*[4267][0-7]{3}|[ugoa]*\+s|\+x)|chown\s+root)\b", 3,
     "changed setuid/setgid or executable permissions via sudo"),
    ("sudo-timestomp", r"\btouch\s+.*(-[tdr]|--date|--reference)", 4,
     "manipulated file timestamps via sudo"),
    ("sudo-log-wipe", r"(/var/log/|wtmp|btmp|lastlog|journalctl\s+--vacuum|\bshred\b|\btruncate\b)", 4,
     "accessed or wiped log files via sudo"),
    ("sudo-temp-exec", r"(?<![\w.])/(tmp|var/tmp|dev/shm)/", 2,
     "executed or accessed file in world-writable temp directory via sudo"),
]
SUDO_PAT = [(n, re.compile(rx, re.I), w, why) for n, rx, w, why in SUDO_SENSITIVE_PATTERNS]

_TRAD_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s")
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _cstr(b):
    return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()


def _decode_addr(addr_tuple):
    a0, a1, a2, a3 = addr_tuple
    if not (a0 or a1 or a2 or a3):
        return ""
    if a1 == 0 and a2 == 0 and a3 == 0:
        try:
            return socket.inet_ntop(socket.AF_INET, struct.pack("<i", a0))
        except OSError:
            return ""
    try:
        return socket.inet_ntop(socket.AF_INET6, struct.pack("<4i", a0, a1, a2, a3))
    except OSError:
        return ""


def parse_utmp_bytes(data):
    """Parse raw Linux utmp/wtmp/btmp binary bytes into a list of dicts."""
    records = []
    n = len(data) // UTMP_SIZE
    for idx in range(n):
        chunk = data[idx * UTMP_SIZE : (idx + 1) * UTMP_SIZE]
        (ut_type, ut_pid, ut_line, ut_id, ut_user, ut_host,
         e_term, e_exit, ut_session, tv_sec, tv_usec,
         a0, a1, a2, a3, _res) = struct.unpack(UTMP_FMT, chunk)
        if ut_type == 0:
            continue
        records.append({
            "index": idx + 1,
            "ut_type": ut_type,
            "pid": ut_pid,
            "line": _cstr(ut_line),
            "id": _cstr(ut_id),
            "user": _cstr(ut_user),
            "host": _cstr(ut_host),
            "exit_termination": e_term,
            "exit_status": e_exit,
            "ts_sec": tv_sec,
            "ts_utc": iso(tv_sec) if tv_sec > 0 else None,
            "ip": _decode_addr((a0, a1, a2, a3)),
        })
    return records


class AuthParser:
    def __init__(self, col):
        self.col = col
        self.items = []
        self.log_events = []
        self._seen_events = set()
        self.uid_map = {}       # name -> uid
        self.uid_to_name = {}   # uid -> name
        self.shell_of = {}
        self.failed_by_ip = defaultdict(list)
        self.failed_by_user = defaultdict(list)
        self.accepted_logins = []
        self.btmp_by_ip = defaultdict(list)
        self.btmp_by_user = defaultdict(list)

    def add_item(self, category, source, content, owner=None, line_no=None, subcat=None,
                 indicators=None, details=None, technique=None, use_fs_times=True):
        ind = list(indicators or [])
        score = sum(i["weight"] for i in ind)
        is_fs = use_fs_times and source and source.startswith("/") and self.col.exists(source)
        ev_path = self.col.evidence_rel(source) if (source and source.startswith("/")) else source
        item = {
            "id": "A-%04d" % (len(self.items) + 1),
            "category": category,
            "subcategory": subcat,
            "technique": technique or MITRE.get(subcat or category) or MITRE.get(category),
            "source_path": source,
            "evidence_path": ev_path,
            "line_no": line_no,
            "owner": owner,
            "content": snippet(content, 500),
            "details": details or {},
            "indicators": ind,
            "score": score,
            "severity": severity(score),
            "file_times": self.col.times(source) if is_fs else {},
        }
        self.items.append(item)
        return item

    def add_event(self, ts_utc, kind, summary, source, line_no, raw, indicators=None):
        ind = list(indicators or [])
        key = (ts_utc or "", kind, summary)
        if key in self._seen_events:
            return
        self._seen_events.add(key)
        score = sum(i["weight"] for i in ind)
        self.log_events.append({
            "ts_utc": ts_utc,
            "kind": kind,
            "summary": snippet(summary, 220),
            "source": source,
            "line_no": line_no,
            "raw": snippet(raw, 300),
            "score": score,
            "severity": severity(score),
            "indicators": ind,
        })

    def _load_accounts(self):
        passwd = self.col.read("/etc/passwd") or ""
        for line in passwd.splitlines():
            f = line.split(":")
            if len(f) < 7 or line.startswith("#"):
                continue
            name, _, uid, _, _, _, shell = f[:7]
            try:
                uidn = int(uid)
            except ValueError:
                continue
            self.uid_map[name] = uidn
            self.uid_to_name.setdefault(uidn, name)
            self.shell_of[name] = shell

    def _parse_log_ts(self, line, year, tzoff, start_dt):
        dt = parse_iso_to_utc(line)
        if dt is not None:
            return dt
        m = _TRAD_SYSLOG_RE.match(line)
        if not m:
            return None
        try:
            local = datetime(year, _MONTHS[m.group(1)], int(m.group(2)),
                             int(m.group(3)), int(m.group(4)), int(m.group(5)))
        except ValueError:
            return None
        sign = 1 if tzoff.startswith("+") else -1
        off_clean = tzoff[1:].replace(":", "")
        try:
            hh, mm = int(off_clean[:2]), int(off_clean[2:4])
        except ValueError:
            hh, mm = 0, 0
        dt = (local - sign * timedelta(hours=hh, minutes=mm)).replace(tzinfo=timezone.utc)
        if dt > start_dt + timedelta(days=1):
            dt = dt.replace(year=dt.year - 1)
        return dt

    def _read_text_maybe_gz(self, orig_path):
        fs_path = self.col.fs(orig_path)
        if not os.path.isfile(fs_path) or os.path.islink(fs_path):
            return None
        try:
            if orig_path.endswith(".gz"):
                with gzip.open(fs_path, "rt", encoding="utf-8", errors="replace") as f:
                    return f.read()
            with open(fs_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return None

    def _read_bytes_maybe_gz(self, orig_path):
        fs_path = self.col.fs(orig_path)
        if not os.path.isfile(fs_path) or os.path.islink(fs_path):
            return None
        try:
            if orig_path.endswith(".gz"):
                with gzip.open(fs_path, "rb") as f:
                    return f.read()
            with open(fs_path, "rb") as f:
                return f.read()
        except OSError:
            return None

    # ---- auth.log / secure / journal.txt ------------------------------------
    def parse_text_auth_logs(self):
        info = self.col.info
        try:
            year = int((info.get("collection_start_utc") or "")[:4])
        except ValueError:
            year = datetime.now(timezone.utc).year
        tzoff = info.get("host_tz_offset", "+0000") or "+0000"
        start_dt = parse_iso_to_utc(info.get("collection_start_utc", "") or "") or datetime.now(timezone.utc)

        sources = []
        for n in self.col.listdir("/var/log"):
            if re.match(r"^(auth\.log|secure)(\.\d+(\.gz)?)?$", n):
                sources.append(("/var/log/" + n, self._read_text_maybe_gz("/var/log/" + n)))
        jp = self.col.rel("logs", "journal.txt")
        if os.path.isfile(jp):
            try:
                with open(jp, "r", encoding="utf-8", errors="replace") as f:
                    sources.append(("logs/journal.txt", f.read()))
            except OSError:
                pass

        # Regexes for auth events
        rx_failed_pw = re.compile(r"sshd\[\d+\]: Failed (\S+) for (invalid user )?(\S+) from (\S+)(?: port (\d+))?")
        rx_invalid_user = re.compile(r"sshd\[\d+\]: Invalid user (\S+) from (\S+)(?: port (\d+))?")
        rx_pam_fail = re.compile(r"pam_unix\([^)]+\): authentication failure;.*?\brhost=(\S+)(?:.*?\buser=(\S+))?")
        rx_max_auth = re.compile(r"sshd\[\d+\]: error: maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+)")
        rx_accepted = re.compile(r"sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+)(?: port (\d+))?")
        rx_sudo_cmd = re.compile(r"sudo:\s+(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$")
        rx_sudo_fail = re.compile(r"sudo:\s+(\S+)\s*:.*?(user NOT in sudoers|incorrect password attempts|authentication failure)(?:.*?COMMAND=(.*))?")
        rx_su_ok = re.compile(r"su(?:\[\d+\])?:\s*\(to (\S+)\)\s+(\S+)\s+on\s+(\S+)")
        rx_su_fail = re.compile(r"su(?:\[\d+\])?:\s*(?:FAILED SU|pam_unix\(su:auth\): authentication failure).*?(?:\(to (\S+)\)\s+(\S+)|ruser=(\S+).*?user=(\S+))")
        rx_useradd = re.compile(r"useradd\[\d+\]: new user: name=([^,\s]+)")

        for src, text in sources:
            if text is None:
                continue
            if src in ("/var/log/auth.log", "/var/log/secure") and len(text.strip()) == 0:
                self.add_item("auth-tamper", src, "Authentication log file exists but is empty (0 bytes / whitespace only)",
                              subcat="log-tamper",
                              indicators=[{"name": "empty-auth-log", "weight": 4,
                                           "why": "primary auth log is empty (possible log clearing / truncation)"}],
                              details={"size": len(text)})
                continue
            for n, line in enumerate(text.splitlines(), 1):
                dt = self._parse_log_ts(line, year, tzoff, start_dt)
                ts = utc_str(dt)
                if not ts:
                    continue

                m = rx_failed_pw.search(line)
                if m:
                    method, inv, user, ip, port = m.groups()
                    ev = {"ts_utc": ts, "user": user, "ip": ip, "port": port, "method": method,
                          "invalid_user": bool(inv), "source": src, "line_no": n, "raw": line.strip()}
                    self.failed_by_ip[ip].append(ev)
                    self.failed_by_user[user].append(ev)
                    self.add_event(ts, "ssh-failed",
                                   "Failed SSH %s for %s%s from %s" % (method, "invalid user " if inv else "", user, ip),
                                   src, n, line.strip(),
                                   [{"name": "ssh-failed", "weight": 1, "why": "failed SSH authentication attempt"}])
                    continue

                m = rx_invalid_user.search(line)
                if m:
                    user, ip, port = m.groups()
                    ev = {"ts_utc": ts, "user": user, "ip": ip, "port": port, "method": "invalid-user",
                          "invalid_user": True, "source": src, "line_no": n, "raw": line.strip()}
                    self.failed_by_ip[ip].append(ev)
                    self.failed_by_user[user].append(ev)
                    self.add_event(ts, "ssh-failed",
                                   "Invalid SSH user %s from %s" % (user, ip),
                                   src, n, line.strip(),
                                   [{"name": "ssh-invalid-user", "weight": 1, "why": "SSH login attempt with non-existent username"}])
                    continue

                m = rx_max_auth.search(line)
                if m:
                    user, ip = m.groups()
                    ev = {"ts_utc": ts, "user": user, "ip": ip, "port": None, "method": "max-attempts",
                          "invalid_user": False, "source": src, "line_no": n, "raw": line.strip()}
                    self.failed_by_ip[ip].append(ev)
                    self.failed_by_user[user].append(ev)
                    continue

                m = rx_pam_fail.search(line)
                if m and "sshd" in line:
                    ip, user = m.group(1), m.group(2) or "unknown"
                    ev = {"ts_utc": ts, "user": user, "ip": ip, "port": None, "method": "pam",
                          "invalid_user": False, "source": src, "line_no": n, "raw": line.strip()}
                    self.failed_by_ip[ip].append(ev)
                    continue

                m = rx_accepted.search(line)
                if m:
                    method, user, ip, port = m.groups()
                    rec = {"ts_utc": ts, "method": method, "user": user, "ip": ip, "port": port,
                           "source": src, "line_no": n, "raw": line.strip()}
                    self.accepted_logins.append(rec)
                    ind = []
                    if user == "root":
                        ind.append({"name": "ssh-root-login", "weight": 3, "why": "direct SSH login as root"})
                    if method == "password":
                        ind.append({"name": "ssh-password-login", "weight": 1, "why": "SSH authenticated with password"})
                    uidn = self.uid_map.get(user)
                    if uidn is not None and uidn < 1000 and user != "root":
                        ind.append({"name": "ssh-system-account", "weight": 4,
                                    "why": "SSH login into system account (uid=%d)" % uidn})
                    self.add_event(ts, "ssh-login",
                                   "SSH login (%s) as %s from %s" % (method, user, ip),
                                   src, n, line.strip(), ind)
                    continue

                m = rx_sudo_fail.search(line)
                if m:
                    user, reason, cmd = m.groups()
                    ind = [{"name": "sudo-auth-failure", "weight": 3, "why": "failed sudo attempt (%s)" % reason}]
                    self.add_event(ts, "sudo-failure", "sudo failure by %s: %s" % (user, reason), src, n, line.strip(), ind)
                    self.add_item("auth-sudo", src, line.strip(), owner=user, line_no=n, subcat="sudo-escalation",
                                  indicators=ind, details={"target_user": "root", "reason": reason, "command": (cmd or "").strip()},
                                  use_fs_times=src.startswith("/"))
                    continue

                m = rx_sudo_cmd.search(line)
                if m:
                    user, target, cmd = m.groups()
                    cmd = cmd.strip()
                    ind = []
                    for pname, prx, pw, pwhy in SUDO_PAT:
                        if prx.search(cmd):
                            ind.append({"name": pname, "weight": pw, "why": pwhy})
                    if target == "root" and ind:
                        ind.append({"name": "sudo-to-root", "weight": 1, "why": "sudo command executed as root"})
                    self.add_event(ts, "sudo-command", "sudo %s -> %s: %s" % (user, target, cmd),
                                   src, n, line.strip(), ind)
                    if ind:
                        self.add_item("auth-sudo", src, line.strip(), owner=user, line_no=n, subcat="sudo-escalation",
                                      indicators=ind,
                                      details={"ts_utc": ts, "target_user": target, "command": cmd},
                                      use_fs_times=src.startswith("/"))
                    continue

                m = rx_su_ok.search(line)
                if m:
                    target, user, tty = m.groups()
                    ind = []
                    if target == "root" and user != "root":
                        ind.append({"name": "su-to-root", "weight": 2, "why": "non-root user switched to root via su"})
                    self.add_event(ts, "su-session", "su from %s to %s on %s" % (user, target, tty), src, n, line.strip(), ind)
                    if ind:
                        self.add_item("auth-sudo", src, line.strip(), owner=user, line_no=n, subcat="su-escalation",
                                      indicators=ind, details={"ts_utc": ts, "target_user": target, "tty": tty},
                                      use_fs_times=src.startswith("/"))
                    continue

                m = rx_su_fail.search(line)
                if m:
                    target = m.group(1) or m.group(4) or "root"
                    user = m.group(2) or m.group(3) or "unknown"
                    ind = [{"name": "su-auth-failure", "weight": 3, "why": "failed su privilege escalation attempt"}]
                    self.add_event(ts, "su-failure", "failed su from %s to %s" % (user, target), src, n, line.strip(), ind)
                    self.add_item("auth-sudo", src, line.strip(), owner=user, line_no=n, subcat="su-escalation",
                                  indicators=ind, details={"ts_utc": ts, "target_user": target},
                                  use_fs_times=src.startswith("/"))
                    continue

                m = rx_useradd.search(line)
                if m:
                    self.add_event(ts, "account-created", "new account created: %s" % m.group(1), src, n, line.strip(),
                                   [{"name": "account-created", "weight": 3, "why": "local account created"}])

    # ---- correlation for brute-force & suspicious SSH logins ----------------
    def correlate_ssh_activity(self):
        # 1. Brute-force bursts from text logs
        for ip, evs in sorted(self.failed_by_ip.items()):
            cnt = len(evs)
            users = sorted({e["user"] for e in evs})
            first_ts = min((e["ts_utc"] for e in evs if e["ts_utc"]), default=None)
            last_ts = max((e["ts_utc"] for e in evs if e["ts_utc"]), default=None)
            succeeded = [a for a in self.accepted_logins if a["ip"] == ip]

            ind = []
            if cnt >= 10:
                ind.append({"name": "bruteforce-burst", "weight": 5,
                            "why": "%d failed SSH login attempts from %s" % (cnt, ip)})
            elif cnt >= 5:
                ind.append({"name": "multiple-failed-logins", "weight": 3,
                            "why": "%d failed SSH login attempts from %s" % (cnt, ip)})
            elif cnt >= 3:
                ind.append({"name": "repeated-failed-logins", "weight": 2,
                            "why": "%d failed SSH login attempts from %s" % (cnt, ip)})

            if succeeded and cnt >= 2:
                ind.append({"name": "bruteforce-then-success", "weight": 4,
                            "why": "IP %s succeeded in logging in after %d failed attempts" % (ip, cnt)})

            if len(users) >= 4:
                ind.append({"name": "user-enumeration", "weight": 2,
                            "why": "targeted %d distinct usernames (%s)" % (len(users), ", ".join(users[:5]))})

            if ind:
                sample = evs[0]
                self.add_item(
                    "auth-bruteforce",
                    sample["source"],
                    "SSH brute-force from %s: %d failed attempts (%s -> %s), targeted users: %s" % (
                        ip, cnt, first_ts or "?", last_ts or "?", ", ".join(users[:6])),
                    owner=users[0] if len(users) == 1 else ", ".join(users[:3]),
                    line_no=sample["line_no"],
                    subcat="ssh-bruteforce",
                    indicators=ind,
                    details={
                        "source_ip": ip,
                        "failed_count": cnt,
                        "target_users": users,
                        "first_utc": first_ts,
                        "last_utc": last_ts,
                        "subsequent_success": bool(succeeded),
                        "accepted_users": sorted({a["user"] for a in succeeded}),
                    },
                    use_fs_times=sample["source"].startswith("/"),
                )
                if last_ts:
                    self.add_event(
                        last_ts, "auth-bruteforce",
                        "SSH brute-force burst from %s (%d failures%s)" % (ip, cnt, ", FOLLOWED BY LOGIN" if succeeded else ""),
                        sample["source"], sample["line_no"], sample["raw"], ind,
                    )

        # 2. Individual suspicious accepted SSH logins
        for a in self.accepted_logins:
            ind = []
            user, ip, method = a["user"], a["ip"], a["method"]
            if user == "root":
                ind.append({"name": "ssh-root-login", "weight": 3, "why": "direct SSH login as root"})
            if method == "password":
                ind.append({"name": "ssh-password-login", "weight": 1, "why": "SSH login authenticated via password"})
            uidn = self.uid_map.get(user)
            if uidn is not None and uidn < 1000 and user != "root":
                ind.append({"name": "ssh-system-account", "weight": 4,
                            "why": "SSH login into system account (uid=%d)" % uidn})
            prior_fails = [f for f in self.failed_by_ip.get(ip, []) if (f["ts_utc"] or "") <= (a["ts_utc"] or "")]
            if len(prior_fails) >= 2:
                ind.append({"name": "login-after-failures", "weight": 4,
                            "why": "successful login after %d failed attempts from %s" % (len(prior_fails), ip)})
            self.add_item(
                "auth-session",
                a["source"],
                a["raw"],
                owner=user,
                line_no=a["line_no"],
                subcat="ssh-login",
                indicators=ind,
                details={"ts_utc": a["ts_utc"], "method": method, "user": user, "source_ip": ip, "port": a["port"],
                         "prior_failures_from_ip": len(prior_fails)},
                use_fs_times=a["source"].startswith("/"),
            )

    # ---- binary wtmp / btmp / lastlog + volatile/33_who.txt / 34_last.txt ---
    def parse_wtmp_btmp(self):
        c = self.col
        wtmp_files = sorted(n for n in c.listdir("/var/log") if re.match(r"^wtmp(\.\d+(\.gz)?)?$", n))
        btmp_files = sorted(n for n in c.listdir("/var/log") if re.match(r"^btmp(\.\d+(\.gz)?)?$", n))

        wtmp_total_records = 0
        prev_old_time = None
        for n in wtmp_files:
            path = "/var/log/" + n
            raw = self._read_bytes_maybe_gz(path)
            if raw is None:
                continue
            if n == "wtmp" and len(raw) == 0 and self.accepted_logins:
                self.add_item("auth-tamper", path, "wtmp file is 0 bytes despite SSH logins in auth logs",
                              subcat="log-tamper",
                              indicators=[{"name": "empty-wtmp", "weight": 4,
                                           "why": "/var/log/wtmp is empty while logins exist in logs (possible log wiping)"}])
                continue
            recs = parse_utmp_bytes(raw)
            wtmp_total_records += len(recs)
            for r in recs:
                ut = r["ut_type"]
                ts = r["ts_utc"]
                host_str = r["ip"] or r["host"] or "-"
                if ut == UT_OLD_TIME:
                    prev_old_time = r["ts_sec"]
                elif ut == UT_NEW_TIME:
                    delta = (r["ts_sec"] - prev_old_time) if prev_old_time is not None else None
                    ind = [{"name": "system-clock-change", "weight": 3,
                            "why": "system clock altered (wtmp OLD_TIME/NEW_TIME, delta=%ss)" % (delta if delta is not None else "?")}]
                    self.add_item("auth-tamper", path,
                                  "Clock change recorded in wtmp at %s (delta=%ss)" % (ts, delta),
                                  line_no=r["index"], subcat="clock-tamper", indicators=ind,
                                  details={"ts_utc": ts, "delta_seconds": delta})
                    self.add_event(ts, "clock-change", "System clock changed (delta=%ss)" % delta,
                                   path, r["index"], "wtmp NEW_TIME %s" % ts, ind)
                    prev_old_time = None
                elif ut == UT_BOOT_TIME and ts:
                    self.add_event(ts, "system-boot", "System boot recorded in wtmp", path, r["index"], "wtmp BOOT_TIME %s" % ts)
                elif ut == UT_USER_PROCESS and r["user"]:
                    user = r["user"]
                    ind = []
                    uidn = self.uid_map.get(user)
                    if uidn is not None and uidn < 1000 and user != "root":
                        ind.append({"name": "wtmp-system-account-login", "weight": 4,
                                    "why": "wtmp records interactive session for system account %s (uid=%d)" % (user, uidn)})
                    if user == "root" and r["host"] not in ("", "localhost", "127.0.0.1", "::1") and not r["line"].startswith("tty"):
                        ind.append({"name": "wtmp-remote-root", "weight": 2,
                                    "why": "wtmp records remote root login from %s" % host_str})
                    self.add_event(ts, "wtmp-login",
                                   "wtmp login: %s on %s from %s" % (user, r["line"] or "?", host_str),
                                   path, r["index"],
                                   "user=%s line=%s host=%s ip=%s" % (user, r["line"], r["host"], r["ip"]), ind)
                    if ind:
                        self.add_item("auth-session", path,
                                      "wtmp session for %s on %s from %s at %s" % (user, r["line"], host_str, ts),
                                      owner=user, line_no=r["index"], subcat="wtmp-login", indicators=ind,
                                      details={"ts_utc": ts, "tty": r["line"], "host": r["host"], "ip": r["ip"], "pid": r["pid"]})

        # Fallback to volatile/34_last.txt when binary wtmp wasn't collected or readable
        last_txt = c.rel("volatile", "34_last.txt")
        if wtmp_total_records == 0 and os.path.isfile(last_txt):
            try:
                with open(last_txt, "r", encoding="utf-8", errors="replace") as f:
                    for n, line in enumerate(f, 1):
                        s = line.strip()
                        if not s or s.startswith(("wtmp begins", "reboot ")):
                            continue
                        parts = s.split()
                        if len(parts) >= 3:
                            user = parts[0]
                            uidn = self.uid_map.get(user)
                            if uidn is not None and uidn < 1000 and user != "root":
                                self.add_item("auth-session", "volatile/34_last.txt", s, owner=user, line_no=n,
                                              subcat="wtmp-login",
                                              indicators=[{"name": "last-system-account", "weight": 3,
                                                           "why": "last output shows login by system account %s" % user}],
                                              use_fs_times=False)
            except OSError:
                pass

        # Binary btmp (failed login database)
        for n in btmp_files:
            path = "/var/log/" + n
            raw = self._read_bytes_maybe_gz(path)
            if not raw:
                continue
            for r in parse_utmp_bytes(raw):
                if r["ut_type"] not in (UT_LOGIN_PROCESS, UT_USER_PROCESS):
                    continue
                host_str = r["ip"] or r["host"] or "unknown"
                user = r["user"] or "unknown"
                ev = {"ts_utc": r["ts_utc"], "user": user, "ip": host_str, "line": r["line"],
                      "source": path, "index": r["index"]}
                self.btmp_by_ip[host_str].append(ev)
                self.btmp_by_user[user].append(ev)
                if r["ts_utc"]:
                    self.add_event(r["ts_utc"], "btmp-failed",
                                   "btmp failed login: %s from %s (%s)" % (user, host_str, r["line"] or "?"),
                                   path, r["index"],
                                   "btmp user=%s host=%s ip=%s line=%s" % (user, r["host"], r["ip"], r["line"]))

        for host_str, evs in sorted(self.btmp_by_ip.items()):
            cnt = len(evs)
            if cnt < 3:
                continue
            users = sorted({e["user"] for e in evs})
            first_ts = min((e["ts_utc"] for e in evs if e["ts_utc"]), default=None)
            last_ts = max((e["ts_utc"] for e in evs if e["ts_utc"]), default=None)
            ind = []
            if cnt >= 10:
                ind.append({"name": "btmp-bruteforce-burst", "weight": 5,
                            "why": "%d failed logins recorded in btmp from %s" % (cnt, host_str)})
            else:
                ind.append({"name": "btmp-multiple-failures", "weight": 3,
                            "why": "%d failed logins recorded in btmp from %s" % (cnt, host_str)})
            self.add_item(
                "auth-bruteforce",
                evs[0]["source"],
                "btmp failed login burst from %s: %d attempts (%s -> %s), users: %s" % (
                    host_str, cnt, first_ts or "?", last_ts or "?", ", ".join(users[:6])),
                owner=users[0] if len(users) == 1 else ", ".join(users[:3]),
                line_no=evs[0]["index"],
                subcat="btmp-bruteforce",
                indicators=ind,
                details={"source_host": host_str, "failed_count": cnt, "target_users": users,
                         "first_utc": first_ts, "last_utc": last_ts},
            )

    def parse_lastlog(self):
        path = "/var/log/lastlog"
        fs_path = self.col.fs(path)
        if not os.path.isfile(fs_path) or os.path.islink(fs_path):
            return
        try:
            fsize = os.path.getsize(fs_path)
            with open(fs_path, "rb") as f:
                for uidn, name in sorted(self.uid_to_name.items()):
                    if uidn < 0 or uidn > 1_000_000:
                        continue
                    off = uidn * LASTLOG_SIZE
                    if off + LASTLOG_SIZE > fsize:
                        continue
                    f.seek(off)
                    chunk = f.read(LASTLOG_SIZE)
                    if len(chunk) != LASTLOG_SIZE:
                        continue
                    ll_time, ll_line, ll_host = struct.unpack(LASTLOG_FMT, chunk)
                    if ll_time == 0:
                        continue
                    ts = iso(ll_time)
                    tty = _cstr(ll_line)
                    host = _cstr(ll_host)
                    ind = []
                    if uidn < 1000 and name != "root":
                        ind.append({"name": "system-account-lastlog", "weight": 3,
                                    "why": "system account %s (uid=%d) has a lastlog login record" % (name, uidn)})
                    if name == "root" and host not in ("", "localhost", "127.0.0.1", "::1"):
                        ind.append({"name": "root-remote-lastlog", "weight": 2,
                                    "why": "lastlog shows remote root login from %s" % host})
                    self.add_item(
                        "auth-session", path,
                        "lastlog %s (uid=%d): %s on %s from %s" % (name, uidn, ts or "?", tty or "-", host or "local"),
                        owner=name, subcat="lastlog", indicators=ind,
                        details={"uid": uidn, "ts_utc": ts, "tty": tty, "host": host},
                    )
        except OSError:
            return

    def run(self):
        self._load_accounts()
        self.parse_text_auth_logs()
        self.correlate_ssh_activity()
        self.parse_wtmp_btmp()
        self.parse_lastlog()
        self.log_events.sort(key=lambda e: e["ts_utc"] or "")
        return self


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True, help="auth.json (must NOT be inside the collection)")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")
    p = AuthParser(col).run()
    sev, cat = {}, {}
    for it in p.items:
        sev[it["severity"]] = sev.get(it["severity"], 0) + 1
        cat[it["category"]] = cat.get(it["category"], 0) + 1
    out = {
        "schema": "auth/1",
        "generated_utc": utc_str(datetime.now(timezone.utc)),
        "collection": {
            "host": col.info.get("hostname"),
            "start_utc": col.info.get("collection_start_utc"),
            "case_id": col.info.get("case_id"),
            "examiner": col.info.get("examiner"),
        },
        "summary": {"items": len(p.items), "by_severity": sev, "by_category": cat, "log_events": len(p.log_events)},
        "items": p.items,
        "log_events": p.log_events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("auth items: %d  (high=%d medium=%d low=%d info=%d)  log events: %d" % (
        len(p.items), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0), len(p.log_events)))


if __name__ == "__main__":
    main()
