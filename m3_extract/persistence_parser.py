#!/usr/bin/env python3
"""
Module 3 - EXTRACT: turn the raw collection into readable persistence records.

Reads (read-only) the copies made by module 1 and writes ONE json file:

    persistence.json
      items[]       one record per persistence entry found (cron line, systemd unit,
                    authorized key, account, shell-startup line, runtime process ...)
      log_events[]  useradd / sudo / ssh-login / cron events from auth.log + journal

Every item has: category, technique (MITRE ATT&CK id), source_path, content,
indicators[] (WHY it looks suspicious, with weights), score and severity.
Nothing is hidden: harmless entries are kept with severity "info" so a reviewer can
see what was checked.

Usage:
  python3 persistence_parser.py --collection collection/ --out out/persistence.json
  python3 persistence_parser.py ... --known-good-keys expected_fingerprints.txt
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
from fcommon import Collection, iso, parse_iso_to_utc, utc_str, severity, snippet  # noqa: E402

# --------------------------------------------------------------------------
# What looks suspicious inside a command line.  (name, regex, weight, why)
# Weights add up: >=5 high, 3-4 medium, 1-2 low.
# --------------------------------------------------------------------------
PATTERNS = [
    ("download-and-execute", r"(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", 5,
     "downloads from the network and pipes straight into a shell"),
    ("reverse-shell-devtcp", r"/dev/(tcp|udp)/", 5, "bash /dev/tcp socket = classic reverse shell"),
    ("interactive-bash", r"\b(ba)?sh\s+-i\b", 4, "interactive shell started from a script"),
    ("netcat-exec", r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-zA-Z]*[ec]\b", 5, "netcat with -e/-c runs a program over the network"),
    ("netcat", r"\b(nc|ncat|netcat|socat)\s", 2, "network tool commonly used for backdoors"),
    ("mkfifo", r"\bmkfifo\b", 3, "named pipe, used for shell relays"),
    ("base64-decode", r"base64\s+(-d|--decode)", 3, "decodes hidden data before running it"),
    ("interpreter-oneliner", r"\b(python[23]?|perl|ruby|php|node)\s+-[ce]\b", 3, "inline script one-liner"),
    ("eval", r"\beval\b", 2, "eval of constructed text"),
    ("temp-dir-path", r"(?<![\w.])/(tmp|var/tmp|dev/shm)/", 2, "runs from or writes to a world-writable directory"),
    ("chmod-exec", r"\bchmod\s+(\+x|[0-7]?[0-7][0-7][5-7])\b", 2, "makes a file executable"),
    ("hidden-path", r"/\.[A-Za-z0-9_][^/\s]*/", 1, "path inside a hidden directory"),
    ("background-detach", r"\b(nohup|setsid|disown)\b", 1, "detaches from the terminal"),
    ("alias-hijack", r"^\s*alias\s+(sudo|su|ls|ps|ssh|cat|netstat|ss|passwd)\s*=\s*['\"]?(?!\1\b)", 4, "aliases a common command to something else (credential theft / hiding)"),
    ("ld-preload", r"LD_PRELOAD", 4, "LD_PRELOAD can load attacker code into every program"),
    ("prompt-command", r"PROMPT_COMMAND\s*=", 2, "runs a command at every shell prompt"),
    ("sim-marker", r"(Atomic Red Team|atomicredteam|art-(timer|systemd|service)|T1[0-9]{3}(\.[0-9]{3})?)", 2,
     "contains an attack-simulation marker string"),
    ("ssh-key-injection", r"authorized_keys", 3, "writes to authorized_keys"),
    ("account-tool", r"\b(useradd|adduser|usermod|passwd|chpasswd)\b", 2, "creates or changes an account"),
]
PAT = [(n, re.compile(rx, re.I), w, why) for n, rx, w, why in PATTERNS]

MITRE = {
    "cron": "T1053.003", "at": "T1053.002", "systemd-service": "T1543.002", "systemd-timer": "T1053.006",
    "authorized_key": "T1098.004", "account": "T1136.001", "sudoers": "T1548.003", "group": "T1098",
    "shell-startup": "T1546.004", "ld-preload": "T1574.006", "rc-local": "T1037.004",
    "init-script": "T1037", "motd": "T1037", "autostart": "T1547.013", "sshd-config": "T1098.004",
    "runtime": "T1059", "login-shell": "T1136.001",
}
LOGIN_SHELLS = {"/bin/bash", "/bin/sh", "/bin/zsh", "/bin/dash", "/bin/ksh", "/usr/bin/bash",
                "/usr/bin/zsh", "/usr/bin/sh", "/bin/rbash", "/usr/bin/fish", "/bin/fish"}
TEMP_PREFIXES = ("/tmp", "/var/tmp", "/dev/shm")


# --------------------------------------------------------------------------
class Parser:
    def __init__(self, col, known_keys=None):
        self.col = col
        self.items = []
        self.log_events = []
        self.known_keys = known_keys or set()

    # ---- record builder ---------------------------------------------------
    def add(self, category, source, content, owner=None, line_no=None, subcat=None,
            indicators=None, details=None, extra_times_of=None, technique=None):
        ind = list(indicators or [])
        score = sum(i["weight"] for i in ind)
        item = {
            "id": "P-%04d" % (len(self.items) + 1),
            "category": category,
            "subcategory": subcat,
            "technique": technique or MITRE.get(subcat or category) or MITRE.get(category),
            "source_path": source,
            "evidence_path": self.col.evidence_rel(source) if source else None,
            "line_no": line_no,
            "owner": owner,
            "content": snippet(content, 500),
            "details": details or {},
            "indicators": ind,
            "score": score,
            "severity": severity(score),
            "file_times": self.col.times(extra_times_of or source) if (extra_times_of or source) else {},
        }
        self.items.append(item)
        return item

    @staticmethod
    def scan(text):
        """Run every PATTERN over text -> indicator list."""
        out = []
        for name, rx, w, why in PAT:
            if rx.search(text or ""):
                out.append({"name": name, "weight": w, "why": why})
        return out

    def unowned(self, path, weight=1):
        """Indicator when a file in a package-managed area belongs to no package."""
        if self.col.pkg_owned(path) is False:
            return [{"name": "not-in-any-package", "weight": weight,
                     "why": "file is not owned by any installed package (created by an admin, script or attacker)"}]
        return []

    # ---- cron -------------------------------------------------------------
    @staticmethod
    def parse_cron_line(line, system):
        line = line.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            return None
        if line.startswith("@"):
            parts = line.split(None, 2 if system else 1)
            if len(parts) < (3 if system else 2):
                return None
            return (parts[0], parts[1] if system else None, parts[-1])
        parts = line.split(None, 6 if system else 5)
        if len(parts) < (7 if system else 6):
            return None
        return (" ".join(parts[:5]), parts[5] if system else None, parts[-1])

    def do_cron(self):
        c = self.col
        files = []   # (path, system_format, owner)
        if c.exists("/etc/crontab"):
            files.append(("/etc/crontab", True, None))
        for p in c.walk("/etc/cron.d"):
            files.append((p, True, None))
        for d in ("/var/spool/cron/crontabs", "/var/spool/cron"):
            for p in c.walk(d):
                if not any(p == f[0] for f in files) and "/atjobs/" not in p and "/atspool/" not in p:
                    files.append((p, False, os.path.basename(p)))
        for path, system, owner in files:
            text = c.read(path) or ""
            for n, line in enumerate(text.splitlines(), 1):
                parsed = self.parse_cron_line(line, system)
                if not parsed:
                    continue
                sched, user, cmd = parsed
                ind = self.scan(cmd)
                if any(i["name"] == "temp-dir-path" for i in ind):
                    ind.append({"name": "cron-from-temp", "weight": 2,
                                "why": "scheduled job runs a file from a world-writable directory"})
                if sched.replace(" ", "") == "*****" and ind:
                    ind.append({"name": "runs-every-minute", "weight": 1, "why": "executes every minute"})
                if path.startswith("/etc/cron.d/") or path.startswith("/var/spool/"):
                    ind += self.unowned(path, 1) if path.startswith("/etc/cron.d/") else []
                self.add("cron", path, line.strip(), owner=user or owner, line_no=n, subcat="cron",
                         indicators=ind, details={"schedule": sched, "command": cmd, "run_as": user or owner})
        for d in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
            for p in c.walk(d):
                text = c.read(p) or ""
                ind = self.scan(text) + self.unowned(p, 2)
                self.add("cron", p, text[:500], owner="root", subcat="cron",
                         indicators=ind, details={"kind": "cron.* script", "schedule": d.rsplit(".", 1)[-1]})
        for p in c.walk("/etc/anacrontab"):
            pass
        # at jobs
        for d in ("/var/spool/cron/atjobs", "/var/spool/at", "/var/spool/cron/atspool"):
            for p in c.walk(d):
                text = c.read(p) or ""
                ind = [{"name": "at-job", "weight": 2, "why": "a pending 'at' job (one-shot scheduled command)"}] + self.scan(text)
                self.add("at", p, text[:500], subcat="at", indicators=ind)

    # ---- systemd ----------------------------------------------------------
    @staticmethod
    def parse_unit(text):
        """Tiny INI reader that keeps duplicate keys (ExecStart can repeat)."""
        sec, out = None, {}
        for raw in (text or "").splitlines():
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("[") and line.endswith("]"):
                sec = line[1:-1]
                out.setdefault(sec, [])
            elif "=" in line and sec is not None:
                k, v = line.split("=", 1)
                out[sec].append((k.strip(), v.strip()))
        return out

    def do_systemd(self):
        c = self.col
        scan_dirs = [("/etc/systemd/system", 1), ("/usr/lib/systemd/system", 1)]
        for user, home in c.homes():
            scan_dirs.append((home + "/.config/systemd/user", 1))
        # transient units (systemd-run): system level and per-user level, both under /run
        scan_dirs.append(("/run/systemd/transient", 1))
        for uid in sorted(c.listdir("/run/user")):
            scan_dirs.append(("/run/user/%s/systemd/transient" % uid, 1))
        uid_name = {}
        for line in (c.read("/etc/passwd") or "").splitlines():
            f = line.split(":")
            if len(f) > 2:
                uid_name.setdefault(f[2], f[0])
        unit_items = {}
        for base, w_unowned in scan_dirs:
            for p in c.walk(base):
                name = os.path.basename(p)
                is_dropin = "/" + name.rsplit(".", 1)[0] + ".d/" in p or os.path.dirname(p).endswith(".d")
                if not (name.endswith((".service", ".timer", ".socket", ".path")) or is_dropin):
                    continue
                owned = c.pkg_owned(p)
                # packaged units in /usr/lib are the OS: only show ones nobody owns
                if base.startswith("/usr/lib") and owned is not False:
                    continue
                text = c.read(p) or ""
                u = self.parse_unit(text)
                execs = [v for sec in ("Service",) for k, v in u.get(sec, []) if k.startswith("Exec")]
                ind = []
                for e in execs:
                    for i in self.scan(e):
                        if i not in ind:
                            ind.append(i)
                if owned is False:
                    ind.append({"name": "not-in-any-package", "weight": 2 if base.startswith("/usr/lib") else 1,
                                "why": "unit file is not owned by any installed package"})
                wanted = [v for k, v in u.get("Install", []) if k == "WantedBy"]
                kind = "systemd-timer" if name.endswith(".timer") else "systemd-service"
                owner = "root" if not base.endswith("/user") else base.split("/")[2] if base.startswith("/home") else "root"
                transient = base.endswith("/systemd/transient")
                if transient:
                    if base.startswith("/run/user/"):
                        uid = base.split("/")[3]
                        owner = uid_name.get(uid, "uid " + uid)
                    ind.append({"name": "transient-unit", "weight": 3,
                                "why": "made at runtime with systemd-run: no file in /etc, gone after reboot"})
                it = self.add("systemd", p, text.strip(), owner=owner, subcat=kind, indicators=ind,
                              details={"unit": name, "exec": execs, "wanted_by": wanted,
                                       "timer": {k: v for k, v in u.get("Timer", [])} if kind == "systemd-timer" else None,
                                       "in_package": owned})
                unit_items[name] = it
        # enabled?  look for *.wants symlinks
        for name, it in unit_items.items():
            enabled = []
            for wd in c.listdir("/etc/systemd/system"):
                if wd.endswith((".wants", ".requires")) and name in c.listdir("/etc/systemd/system/" + wd):
                    enabled.append(wd)
            it["details"]["enabled_via"] = enabled
        # a timer inherits the risk of the service it starts
        for name, it in unit_items.items():
            if it["subcategory"] != "systemd-timer":
                continue
            target = (it["details"].get("timer") or {}).get("Unit") or name[:-6] + ".service"
            svc = unit_items.get(target)
            it["details"]["starts"] = target
            if svc and svc["indicators"]:
                for i in svc["indicators"]:
                    j = dict(i, why=i["why"] + " (in %s, started by this timer)" % target)
                    it["indicators"].append(j)
                it["score"] = sum(i["weight"] for i in it["indicators"])
                it["severity"] = severity(it["score"])

    # ---- ssh --------------------------------------------------------------
    KEY_RE = re.compile(r"(?:^|\s)((?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-[a-z0-9@.\-]+))\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$")

    @staticmethod
    def fingerprint(b64):
        try:
            blob = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        except Exception:
            return None
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")

    def do_ssh(self):
        c = self.col
        for user, home in c.homes():
            for fn in ("authorized_keys", "authorized_keys2"):
                path = "%s/.ssh/%s" % (home, fn)
                text = c.read(path)
                if text is None:
                    continue
                keylines = []
                for n, line in enumerate(text.splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    m = self.KEY_RE.search(s)
                    if m:
                        keylines.append((n, s, m))
                for idx, (n, s, m) in enumerate(keylines):
                    ktype, blob, comment = m.group(1), m.group(2), (m.group(3) or "").strip()
                    options = s[: m.start(1)].strip()
                    fp = self.fingerprint(blob)
                    ind = []
                    if fp in self.known_keys:
                        ind.append({"name": "known-good-key", "weight": 0, "why": "fingerprint is in the expected-keys list"})
                    else:
                        ind.append({"name": "authorized-key", "weight": 3,
                                    "why": "this key lets its holder log in without a password; verify it is expected"})
                        if user == "root":
                            ind.append({"name": "root-key", "weight": 1, "why": "key grants direct root login"})
                        if len(keylines) > 1 and idx == len(keylines) - 1:
                            ind.append({"name": "last-appended-key", "weight": 1,
                                        "why": "last line of a file with several keys (new keys are appended here)"})
                        if re.search(r"command\s*=", options):
                            ind.append({"name": "forced-command", "weight": 3, "why": "key runs a forced command"})
                        if re.search(r"(?i)(evil|backdoor|attack|atomic|art\b|pwn|hack)", comment):
                            ind.append({"name": "suspicious-comment", "weight": 2, "why": "key comment looks like an attacker label"})
                    self.add("authorized_key", path, "%s %s... %s" % (ktype, blob[:24], comment), owner=user,
                             line_no=n, subcat="authorized_key", indicators=ind,
                             details={"key_type": ktype, "fingerprint": fp, "comment": comment, "options": options,
                                      "key_number": idx + 1, "keys_in_file": len(keylines)})
        # sshd_config
        text = c.read("/etc/ssh/sshd_config")
        if text is not None:
            checks = [
                (r"^\s*PermitRootLogin\s+yes\b", 2, "root can log in over SSH"),
                (r"^\s*PermitEmptyPasswords\s+yes\b", 4, "empty passwords allowed"),
                (r"^\s*AuthorizedKeysCommand\s+\S+", 3, "keys fetched by a command"),
                (r"^\s*AuthorizedKeysFile\s+(?!\.ssh/authorized_keys(\s|$))\S+", 3, "non-standard authorized keys location"),
                (r"^\s*ForceCommand\s+", 2, "ForceCommand set"),
                (r"^\s*PermitUserEnvironment\s+yes\b", 3, "users can set environment for sshd"),
            ]
            for n, line in enumerate(text.splitlines(), 1):
                for rx, w, why in checks:
                    if re.search(rx, line):
                        self.add("sshd-config", "/etc/ssh/sshd_config", line.strip(), line_no=n, subcat="sshd-config",
                                 indicators=[{"name": "sshd-setting", "weight": w, "why": why}])

    # ---- accounts ---------------------------------------------------------
    def do_accounts(self):
        c = self.col
        passwd = c.read("/etc/passwd") or ""
        shadow = c.read("/etc/shadow")
        uid_of, shell_of = {}, {}
        for n, line in enumerate(passwd.splitlines(), 1):
            f = line.split(":")
            if len(f) < 7 or line.startswith("#"):
                continue
            name, pw, uid, gid, gecos, home, shell = f[:7]
            try:
                uidn = int(uid)
            except ValueError:
                continue
            uid_of[name], shell_of[name] = uidn, shell
            ind = []
            if uidn == 0 and name != "root":
                ind.append({"name": "second-uid0", "weight": 6, "why": "extra account with UID 0 = full root"})
            if name != "root" and uidn < 1000 and shell in LOGIN_SHELLS:
                ind.append({"name": "system-account-with-shell", "weight": 3,
                            "why": "system account (UID<1000) that can log in with an interactive shell"})
            if pw not in ("x", "*", "!"):
                ind.append({"name": "password-in-passwd", "weight": 4, "why": "password field in /etc/passwd is not 'x'"})
            if home.startswith(TEMP_PREFIXES):
                ind.append({"name": "home-in-temp", "weight": 3, "why": "home directory in a temp location"})
            times = {}
            if home in c.meta:
                times = c.times(home)
            kind = "regular user" if uidn >= 1000 and uidn < 65534 else ("root" if uidn == 0 else "system account")
            self.add("account", "/etc/passwd", line, owner=name, line_no=n, subcat="account", indicators=ind,
                     details={"uid": uidn, "gid": gid, "gecos": gecos, "home": home, "shell": shell, "kind": kind,
                              "home_created_utc": times.get("btime_utc") or times.get("ctime_utc")})
        if shadow is not None:
            for n, line in enumerate(shadow.splitlines(), 1):
                f = line.split(":")
                if len(f) < 3:
                    continue
                name, h = f[0], f[1]
                ind, htype = [], "locked/none"
                if h == "":
                    ind.append({"name": "empty-password", "weight": 5, "why": "account has an EMPTY password"})
                    htype = "empty"
                elif not h.startswith(("!", "*")):
                    m = re.match(r"\$(\w+)\$", h)
                    htype = "hash $%s$" % m.group(1) if m else "hash"
                    if uid_of.get(name, 1000) < 1000 and name != "root":
                        ind.append({"name": "system-account-has-password", "weight": 3,
                                    "why": "system account has a usable password set"})
                    if m and m.group(1) in ("1", "5") or (m is None):
                        ind.append({"name": "weak-hash", "weight": 1, "why": "weak or unknown password hash type"})
                if ind or name in uid_of and uid_of[name] >= 1000:
                    # the hash itself is deliberately NOT copied into the output
                    self.add("account", "/etc/shadow", "%s: [%s] (hash not copied)" % (name, htype), owner=name,
                             line_no=n, subcat="account", indicators=ind,
                             details={"password": htype, "last_change_days": f[2]})
        # groups
        for n, line in enumerate((c.read("/etc/group") or "").splitlines(), 1):
            f = line.split(":")
            if len(f) < 4 or f[0] not in ("sudo", "admin", "wheel", "root", "docker", "lxd", "shadow", "disk", "adm"):
                continue
            for member in [m for m in f[3].split(",") if m]:
                ind = []
                if f[0] in ("sudo", "admin", "wheel", "docker", "lxd", "root", "shadow", "disk"):
                    ind.append({"name": "privileged-group", "weight": 1, "why": "member of group '%s' (privilege escalation path)" % f[0]})
                    if uid_of.get(member, 1000) < 1000 and member != "root":
                        ind.append({"name": "system-account-privileged", "weight": 2,
                                    "why": "system account added to privileged group"})
                self.add("group", "/etc/group", "%s -> %s" % (member, f[0]), owner=member, line_no=n,
                         subcat="group", indicators=ind)
        # sudoers
        sfiles = ["/etc/sudoers"] + [p for p in c.walk("/etc/sudoers.d")]
        for sp in sfiles:
            for n, line in enumerate((c.read(sp) or "").splitlines(), 1):
                s = line.strip()
                if not s or s.startswith("#") or s.startswith(("Defaults", "@include", "Cmnd_Alias", "User_Alias", "Host_Alias", "Runas_Alias")):
                    continue
                who = s.split()[0]
                ind = []
                if "NOPASSWD" in s:
                    ind.append({"name": "nopasswd", "weight": 3, "why": "sudo without a password"})
                if who not in ("root", "%admin", "%sudo") and sp == "/etc/sudoers":
                    ind.append({"name": "extra-sudoer", "weight": 2, "why": "extra principal granted sudo rights"})
                if sp != "/etc/sudoers":
                    ind += self.unowned(sp, 1)
                self.add("sudoers", sp, s, owner=who, line_no=n, subcat="sudoers", indicators=ind)

    # ---- shell start files --------------------------------------------------
    def skel_lines(self, fname):
        text = self.col.read("/etc/skel/" + fname)
        return None if text is None else {l.strip() for l in text.splitlines()}

    def do_shell(self):
        c = self.col
        per_user = [".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zprofile", ".pam_environment"]
        for user, home in c.homes():
            for fn in per_user:
                path = "%s/%s" % (home, fn)
                text = c.read(path)
                if text is None:
                    continue
                skel = self.skel_lines(fn)
                for n, line in enumerate(text.splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    added = skel is not None and s not in skel
                    if skel is not None and not added:
                        continue                      # same as the distribution default
                    ind = self.scan(s)
                    if added:
                        ind.append({"name": "added-line", "weight": 1, "why": "line is not in the distribution default (/etc/skel)"})
                    elif skel is None and ind:
                        pass
                    if ind:
                        self.add("shell-startup", path, s, owner=user, line_no=n, subcat="shell-startup", indicators=ind,
                                 details={"added_vs_skel": added})
        for path in ["/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/zsh/zshrc"] + list(c.walk("/etc/profile.d")):
            text = c.read(path)
            if text is None:
                continue
            extra = self.unowned(path, 2) if path.startswith("/etc/profile.d/") else []
            for n, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                ind = self.scan(s)
                if ind:
                    self.add("shell-startup", path, s, owner="(all users)", line_no=n, subcat="shell-startup",
                             indicators=ind + extra, details={"scope": "system-wide"})
            if extra and not any(i["source_path"] == path for i in self.items):
                self.add("shell-startup", path, text[:300], owner="(all users)", subcat="shell-startup", indicators=extra,
                         details={"scope": "system-wide", "note": "new file in /etc/profile.d"})

    # ---- misc persistence spots --------------------------------------------
    def do_misc(self):
        c = self.col
        pre = c.read("/etc/ld.so.preload")
        if pre is not None:
            for n, line in enumerate(pre.splitlines(), 1):
                if line.strip() and not line.strip().startswith("#"):
                    self.add("ld-preload", "/etc/ld.so.preload", line.strip(), line_no=n, subcat="ld-preload",
                             indicators=[{"name": "ld.so.preload", "weight": 6, "why": "library forced into every process"}])
        rc = c.read("/etc/rc.local")
        if rc is not None:
            for n, line in enumerate(rc.splitlines(), 1):
                s = line.strip()
                if not s or s.startswith("#") or s == "exit 0":
                    continue
                self.add("rc-local", "/etc/rc.local", s, owner="root", line_no=n, subcat="rc-local",
                         indicators=[{"name": "rc.local-command", "weight": 2, "why": "command runs at every boot"}] + self.scan(s))
        for d, sub in (("/etc/init.d", "init-script"), ("/etc/update-motd.d", "motd"), ("/etc/xdg/autostart", "autostart")):
            for p in c.walk(d):
                text = c.read(p) or ""
                ind = self.scan(text) + self.unowned(p, 2)
                if ind:
                    self.add(sub, p, text[:400], owner="root", subcat=sub, indicators=ind)
        for user, home in c.homes():
            for p in c.walk(home + "/.config/autostart"):
                text = c.read(p) or ""
                ex = "; ".join(l for l in text.splitlines() if l.startswith("Exec="))
                self.add("autostart", p, ex or text[:300], owner=user, subcat="autostart",
                         indicators=[{"name": "user-autostart", "weight": 2, "why": "program starts at desktop login"}] + self.scan(text))

    # ---- live process table --------------------------------------------------
    def do_runtime(self):
        path = self.col.rel("volatile", "21_proc_detail.tsv")
        if not os.path.exists(path):
            return
        own = os.getpid()
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            next(f, None)
            for n, line in enumerate(f, 2):
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 6:
                    continue
                pid, ppid, uid, exe, cwd, cmd = parts[:6]
                if not exe and not cmd:
                    continue                      # kernel thread
                ind = []
                if "(deleted)" in exe:
                    ind.append({"name": "deleted-binary", "weight": 4, "why": "process runs a binary that was deleted from disk"})
                if exe.startswith(TEMP_PREFIXES):
                    ind.append({"name": "runs-from-temp", "weight": 3, "why": "executable lives in a world-writable directory"})
                elif cwd.startswith(TEMP_PREFIXES) and cmd:
                    ind.append({"name": "cwd-in-temp", "weight": 1, "why": "working directory is a temp directory"})
                ind += self.scan(cmd)
                if ind:
                    self.add("runtime", "volatile/21_proc_detail.tsv", "pid %s ppid %s uid %s exe=%s cmd=%s" % (pid, ppid, uid, exe, cmd),
                             owner="uid " + uid, line_no=n, subcat="runtime", indicators=ind,
                             details={"pid": pid, "ppid": ppid, "exe": exe, "cwd": cwd, "cmdline": cmd})
        # fix evidence path for non-fs sources
        for it in self.items:
            if it["category"] == "runtime":
                it["evidence_path"] = it["source_path"]
                it["file_times"] = {}

    # ---- authentication / syslog events ---------------------------------------
    def do_logs(self):
        c = self.col
        info = c.info
        year = None
        try:
            year = int(info.get("collection_start_utc", "")[:4])
        except ValueError:
            year = datetime.now(timezone.utc).year
        tzoff = info.get("host_tz_offset", "+0000")
        start_dt = parse_iso_to_utc(info.get("collection_start_utc", "") or "") or datetime.now(timezone.utc)

        sources = []
        for n in c.listdir("/var/log"):
            if re.match(r"^(auth\.log|secure)(\.1)?$", n):
                sources.append("/var/log/" + n)
        jp = c.rel("logs", "journal.txt")

        rules = [
            ("account-created", re.compile(r"useradd\[\d+\]: new user: name=(\S+?),"), 3, "new account created: {0}"),
            ("account-created", re.compile(r"useradd\[\d+\]: new user: name=(\S+?)$"), 3, "new account created: {0}"),
            ("account-modified", re.compile(r"(usermod|chsh|userdel|groupadd|gpasswd)\[\d+\]: (.*)"), 2, "{0}: {1}"),
            ("password-changed", re.compile(r"password changed for (\S+)"), 2, "password changed for {0}"),
            ("ssh-login", re.compile(r"sshd\[\d+\]: Accepted (\w+) for (\S+) from (\S+)"), 0, "SSH login ({0}) as {1} from {2}"),
            ("sudo-command", re.compile(r"sudo: +(\S+) : .*?COMMAND=(.*)$"), 0, "sudo by {0}: {1}"),
            ("cron-exec", re.compile(r"CRON\[\d+\]: \((\S+)\) CMD \((.*)\)$"), 0, "cron ran for {0}: {1}"),
        ]
        interesting_sudo = re.compile(r"(useradd|usermod|adduser|passwd|crontab|systemctl|chmod|chattr|ssh-keygen|tee\s|touch\s|/etc/|visudo|curl|wget)")
        seen = set()
        sudo_count = 0

        def emit(dt, src, n, line):
            nonlocal sudo_count
            for kind, rx, w, fmt in rules:
                m = rx.search(line)
                if not m:
                    continue
                msg = fmt.format(*m.groups())
                ind = []
                if w:
                    ind.append({"name": kind, "weight": w, "why": kind.replace("-", " ")})
                if kind == "sudo-command":
                    if not interesting_sudo.search(m.group(2)):
                        return
                    sudo_count += 1
                    if sudo_count > 400:
                        return
                    ind += self.scan(m.group(2))
                if kind == "cron-exec":
                    ind += self.scan(m.group(2))
                    if not ind:
                        return                      # ordinary cron noise
                key = (utc_str(dt), msg)
                if key in seen:
                    return
                seen.add(key)
                score = sum(i["weight"] for i in ind)
                self.log_events.append({"ts_utc": utc_str(dt), "kind": kind, "summary": snippet(msg, 220),
                                        "source": src, "line_no": n, "raw": snippet(line.strip(), 300),
                                        "score": score, "severity": severity(score), "indicators": ind})
                return

        trad = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s")
        months = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
        for src in sources:
            text = c.read(src) or ""
            for n, line in enumerate(text.splitlines(), 1):
                dt = parse_iso_to_utc(line)
                if dt is None:
                    m = trad.match(line)
                    if not m:
                        continue
                    try:
                        local = datetime(year, months[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
                    except ValueError:
                        continue
                    sign = 1 if tzoff[0] == "+" else -1
                    from datetime import timedelta
                    dt = (local - sign * timedelta(hours=int(tzoff[1:3]), minutes=int(tzoff[3:5]))).replace(tzinfo=timezone.utc)
                    if dt > start_dt:       # log from the previous year
                        dt = dt.replace(year=dt.year - 1)
                emit(dt, src, n, line)
        if os.path.exists(jp):
            with open(jp, "r", encoding="utf-8", errors="replace") as f:
                for n, line in enumerate(f, 1):
                    dt = parse_iso_to_utc(line)
                    if dt:
                        emit(dt, "logs/journal.txt", n, line)
        self.log_events.sort(key=lambda e: e["ts_utc"] or "")

    # ---- run --------------------------------------------------------------------
    def run(self):
        for fn in (self.do_cron, self.do_systemd, self.do_ssh, self.do_accounts, self.do_shell,
                   self.do_misc, self.do_runtime, self.do_logs):
            fn()
        return self


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True, help="persistence.json (must NOT be inside the collection)")
    ap.add_argument("--known-good-keys", help="file with one SSH fingerprint (SHA256:...) per line")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")
    known = set()
    if a.known_good_keys:
        with open(a.known_good_keys) as f:
            known = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    p = Parser(col, known).run()
    sev = {}
    cat = {}
    for it in p.items:
        sev[it["severity"]] = sev.get(it["severity"], 0) + 1
        cat[it["category"]] = cat.get(it["category"], 0) + 1
    out = {
        "schema": "persistence/1",
        "generated_utc": utc_str(datetime.now(timezone.utc)),
        "collection": {"host": col.info.get("hostname"), "start_utc": col.info.get("collection_start_utc"),
                       "case_id": col.info.get("case_id"), "examiner": col.info.get("examiner")},
        "summary": {"items": len(p.items), "by_severity": sev, "by_category": cat, "log_events": len(p.log_events)},
        "items": p.items,
        "log_events": p.log_events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("persistence items: %d  (high=%d medium=%d low=%d info=%d)  log events: %d" % (
        len(p.items), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0), len(p.log_events)))


if __name__ == "__main__":
    main()
