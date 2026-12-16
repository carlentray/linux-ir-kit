#!/usr/bin/env python3
"""
Module 3 - EXTRACT (Process & Network): correlate /proc, ps, ss/netstat, and lsof.

Reads (read-only) the copies made by module 1 and writes ONE json file
following the CONTRACT.md module-3 schema:

    process_net.json
      items[]       suspicious processes, reverse shells, C2 sockets, suspicious
                    listeners, hidden /proc vs ps mismatches, and deleted open files
      log_events[]  [] (volatile snapshot has no timestamped log stream)

Usage:
  python3 process_net_parser.py --collection collection/ --out out/process_net.json
"""
import argparse
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
from fcommon import Collection, utc_str, severity, snippet  # noqa: E402

TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
SHELL_NAMES = {"bash", "sh", "dash", "zsh", "ksh", "ash", "rbash", "fish"}
INTERPRETER_NAMES = {"python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "lua"}
NETTOOL_NAMES = {"nc", "ncat", "netcat", "socat", "telnet"}
C2_PORTS = {1234, 1337, 2222, 3333, 4444, 4445, 5555, 6666, 7777, 8443, 8888, 9001, 9999, 12345, 31337}

CMD_PATTERNS = [
    ("download-and-execute", r"(curl|wget|fetch)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", 5,
     "downloads from network and pipes into a shell"),
    ("reverse-shell-devtcp", r"/dev/(tcp|udp)/", 5, "bash /dev/tcp socket = classic reverse shell"),
    ("interactive-shell", r"\b(ba|z|da|k)?sh\s+-i\b", 4, "interactive shell flag (-i) in command line"),
    ("netcat-exec", r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-zA-Z]*[ec]\b", 5, "netcat with -e/-c executes shell over network"),
    ("netcat-tool", r"\b(nc|ncat|netcat|socat)\s", 2, "network relay tool commonly used for reverse/bind shells"),
    ("mkfifo", r"\bmkfifo\b", 3, "named pipe, commonly used for shell I/O relays"),
    ("base64-decode", r"base64\s+(-d|--decode)", 3, "decodes base64 payload inline"),
    ("interpreter-oneliner", r"\b(python[23]?|perl|ruby|php|node)\s+-[cer]\b", 3, "inline interpreter one-liner"),
    ("temp-dir-path", r"(?<![\w.])/(tmp|var/tmp|dev/shm)/", 2, "runs script or references path inside a temp directory"),
    ("cryptominer-stratum", r"stratum\+tcp://|xmrig|minerd", 5, "cryptomining stratum protocol / binary string"),
]
CMD_PAT = [(n, re.compile(rx, re.I), w, why) for n, rx, w, why in CMD_PATTERNS]

MITRE = {
    "reverse-shell": "T1059.004",
    "c2-connection": "T1071",
    "suspicious-listener": "T1571",
    "hidden-process": "T1014",
    "hidden-socket": "T1014",
    "masquerading": "T1036.004",
    "deleted-binary": "T1070.004",
    "open-file": "T1070.004",
    "process": "T1059",
}

COLLECTOR_HELPER_CMDS = {"ps", "readlink", "tr", "cat", "awk", "sed", "ss", "netstat", "lsof", "find", "sha256sum", "date"}


def _split_addr_port(addr):
    addr = (addr or "").strip()
    if not addr or addr in ("*", "*:*"):
        return "", None
    if addr.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\*|\d+)$", addr)
        if m:
            host = m.group(1).split("%")[0]
            port = int(m.group(2)) if m.group(2).isdigit() else None
            return host, port
    if ":" in addr:
        host, port_s = addr.rsplit(":", 1)
        host = host.split("%")[0]
        port = int(port_s) if port_s.isdigit() else None
        return host, port
    return addr, None


def _is_external_ip(host):
    if not host or host in ("*", "0.0.0.0", "::", "localhost"):
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)
    except ValueError:
        return False


def _is_wildcard_bind(host):
    return host in ("0.0.0.0", "::", "*", "")


def _decode_proc_net_addr(hex_addr_port):
    h_ip, _, h_port = hex_addr_port.partition(":")
    try:
        port = int(h_port, 16)
    except ValueError:
        port = None
    try:
        if len(h_ip) == 8:
            b = bytes.fromhex(h_ip)[::-1]
            ip = str(ipaddress.IPv4Address(b))
            return ip, port
        if len(h_ip) == 32:
            raw = bytes.fromhex(h_ip)
            # Linux /proc/net/tcp6 stores four 32-bit little-endian words
            fixed = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
            ip = str(ipaddress.IPv6Address(fixed))
            return ip, port
    except ValueError:
        pass
    return h_ip, port


class ProcessNetParser:
    def __init__(self, col):
        self.col = col
        self.items = []
        self.log_events = []
        self.procs = {}       # pid(str) -> dict from 21_proc_detail.tsv
        self.ps_rows = {}     # pid(str) -> dict from 20_ps.txt
        self.sockets = []     # parsed ss / netstat sockets
        self.proc_net = []    # parsed /proc/net/tcp|udp
        self.lsof_rows = []   # parsed lsof entries
        self.uid_to_name = {}

    def add_item(self, category, source, content, owner=None, line_no=None, subcat=None,
                 indicators=None, details=None, technique=None):
        ind = list(indicators or [])
        score = sum(i["weight"] for i in ind)
        item = {
            "id": "N-%04d" % (len(self.items) + 1),
            "category": category,
            "subcategory": subcat,
            "technique": technique or MITRE.get(subcat or category) or MITRE.get(category),
            "source_path": source,
            "evidence_path": source,
            "line_no": line_no,
            "owner": owner,
            "content": snippet(content, 500),
            "details": details or {},
            "indicators": ind,
            "score": score,
            "severity": severity(score),
            "file_times": {},
        }
        self.items.append(item)
        return item

    def _load_uid_map(self):
        for line in (self.col.read("/etc/passwd") or "").splitlines():
            f = line.split(":")
            if len(f) > 2:
                self.uid_to_name.setdefault(f[2], f[0])

    @staticmethod
    def _scan_cmd(text):
        out = []
        for name, rx, w, why in CMD_PAT:
            if rx.search(text or ""):
                out.append({"name": name, "weight": w, "why": why})
        return out

    # ---- parsers for volatile/* --------------------------------------------
    def parse_proc_detail(self):
        path = self.col.rel("volatile", "21_proc_detail.tsv")
        if not os.path.isfile(path):
            return
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            header = next(f, None)
            if not header:
                return
            for n, line in enumerate(f, 2):
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 6:
                    continue
                pid, ppid, uid, exe, cwd, cmd = parts[:6]
                if not exe and not cmd:
                    continue
                self.procs[pid] = {
                    "pid": pid, "ppid": ppid, "uid": uid,
                    "owner": self.uid_to_name.get(uid, "uid " + uid),
                    "exe": exe, "cwd": cwd, "cmdline": cmd.strip(), "line_no": n,
                }

    def parse_ps(self):
        path = self.col.rel("volatile", "20_ps.txt")
        if not os.path.isfile(path):
            return
        # Column layout comes from the header line: procps "ps -eo pid,ppid,user,etime,args" prints
        # PID PPID USER ELAPSED COMMAND, busybox (no etime) prints PID PPID USER COMMAND or PID USER TIME COMMAND.
        cols = ["PID", "PPID", "USER", "ELAPSED", "COMMAND"]
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("PID"):
                    cols = s.split()
                    continue
                parts = s.split(None, len(cols) - 1)
                if len(parts) < len(cols) or not parts[0].isdigit():
                    continue
                row = dict(zip(cols, parts))
                pid = row.get("PID", "")
                self.ps_rows[pid] = {
                    "pid": pid, "ppid": row.get("PPID", ""), "user": row.get("USER", ""),
                    "etime": row.get("ELAPSED", row.get("TIME", "")),
                    "args": row.get("COMMAND", row.get("CMD", row.get("ARGS", ""))), "line_no": n,
                }

    def parse_ss_netstat(self):
        ss_user_re = re.compile(r'\("([^"]+)",pid=(\d+),fd=(\d+)\)')
        netstat_pid_re = re.compile(r'^(\d+)/(.+)$')
        seen_sock = set()

        for rel in ("volatile/10_ss_all.txt", "volatile/11_ss_listening.txt"):
            path = self.col.rel(rel)
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for n, line in enumerate(f, 1):
                    s = line.strip()
                    if not s or s.startswith(("Netid", "State", "Proto", "Active ")):
                        continue
                    parts = s.split()
                    if len(parts) < 5:
                        continue
                    proto = parts[0].lower()
                    if not proto.startswith(("tcp", "udp", "raw")):
                        continue

                    # ss format: Netid State Recv-Q Send-Q Local Peer [Process...]
                    if parts[1] in ("ESTAB", "LISTEN", "SYN-SENT", "SYN-RECV", "TIME-WAIT",
                                    "CLOSE-WAIT", "LAST-ACK", "FIN-WAIT-1", "FIN-WAIT-2", "UNCONN", "CLOSING"):
                        state = parts[1]
                        local_raw = parts[4]
                        peer_raw = parts[5] if len(parts) > 5 else ""
                        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""
                        owners = [{"name": m.group(1), "pid": m.group(2), "fd": m.group(3)}
                                  for m in ss_user_re.finditer(proc_col)]
                    else:
                        # netstat format: Proto Recv-Q Send-Q Local Foreign [State] [PID/Program]
                        local_raw = parts[3]
                        peer_raw = parts[4]
                        state = ""
                        proc_col = ""
                        if len(parts) >= 6:
                            if parts[5] in ("LISTEN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "TIME_WAIT",
                                            "CLOSE_WAIT", "LAST_ACK", "FIN_WAIT1", "FIN_WAIT2"):
                                state = parts[5]
                                proc_col = " ".join(parts[6:])
                            else:
                                proc_col = " ".join(parts[5:])
                        owners = []
                        m = netstat_pid_re.match(proc_col.strip())
                        if m:
                            owners.append({"name": m.group(2), "pid": m.group(1), "fd": None})

                    lhost, lport = _split_addr_port(local_raw)
                    phost, pport = _split_addr_port(peer_raw)
                    norm_state = "LISTEN" if "LISTEN" in state else ("ESTAB" if state in ("ESTAB", "ESTABLISHED") else state)
                    key = (proto, norm_state, lhost, lport, phost, pport, tuple((o["pid"], o["name"]) for o in owners))
                    if key in seen_sock:
                        continue
                    seen_sock.add(key)
                    self.sockets.append({
                        "source": rel, "line_no": n, "raw": s,
                        "proto": proto, "state": norm_state or state,
                        "local_host": lhost, "local_port": lport,
                        "peer_host": phost, "peer_port": pport,
                        "owners": owners,
                    })

    def parse_proc_net_raw(self):
        path = self.col.rel("volatile", "15_proc_net_raw.txt")
        if not os.path.isfile(path):
            return
        state_map = {"01": "ESTAB", "02": "SYN-SENT", "03": "SYN-RECV", "07": "CLOSE", "0A": "LISTEN"}
        proto = "tcp"
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("sl "):
                    proto = "udp" if "drops" in s else "tcp"
                    continue
                parts = s.split()
                if len(parts) < 10 or not parts[0].endswith(":"):
                    continue
                lhost, lport = _decode_proc_net_addr(parts[1])
                phost, pport = _decode_proc_net_addr(parts[2])
                st = state_map.get(parts[3].upper(), parts[3].upper())
                uid = parts[7]
                inode = parts[9]
                self.proc_net.append({
                    "source": "volatile/15_proc_net_raw.txt", "line_no": n, "raw": s,
                    "proto": proto, "state": st, "local_host": lhost, "local_port": lport,
                    "peer_host": phost, "peer_port": pport, "uid": uid, "inode": inode,
                })

    def parse_lsof(self):
        path = self.col.rel("volatile", "35_lsof.txt")
        if not os.path.isfile(path):
            return
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for n, line in enumerate(f, 1):
                s = line.rstrip("\n")
                if not s or s.startswith("COMMAND "):
                    continue
                parts = s.split(None, 8)
                if len(parts) < 8:
                    continue
                cmd = parts[0]
                if not parts[1].isdigit():
                    continue
                pid = parts[1]
                # Standard lsof -nP: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
                # Sometimes TID appears if threads shown, handle 9 fields cleanly
                if len(parts) == 9:
                    user, fd, ftype, dev, size_off, node, name = parts[2], parts[3], parts[4], parts[5], parts[6], parts[7], parts[8]
                else:
                    user, fd, ftype, dev, size_off, node, name = parts[2], parts[3], parts[4], parts[5], parts[6], "", parts[7]
                self.lsof_rows.append({
                    "line_no": n, "raw": s, "command": cmd, "pid": pid, "user": user,
                    "fd": fd, "type": ftype, "node": node, "name": name,
                })

    # ---- correlation & detection -------------------------------------------
    def analyze(self):
        sock_by_pid = defaultdict(list)
        for sk in self.sockets:
            for o in sk["owners"]:
                sock_by_pid[o["pid"]].append(sk)

        lsof_socks_by_pid = defaultdict(list)
        lsof_files_by_pid = defaultdict(list)
        for lr in self.lsof_rows:
            if lr["type"] in ("IPv4", "IPv6") or lr["node"] in ("TCP", "UDP"):
                lsof_socks_by_pid[lr["pid"]].append(lr)
            else:
                lsof_files_by_pid[lr["pid"]].append(lr)

        collector_pids = {p for p, info in self.procs.items() if "collector.sh" in info["cmdline"]}

        # 1. Analyze processes in /proc/pid (21_proc_detail.tsv)
        for pid, pr in self.procs.items():
            exe = pr["exe"]
            cwd = pr["cwd"]
            cmd = pr["cmdline"]
            base_exe = os.path.basename(exe.replace(" (deleted)", ""))
            cmd0 = os.path.basename(cmd.split()[0]) if cmd.split() else ""
            proc_name = base_exe or cmd0
            ind = []

            if "(deleted)" in exe:
                ind.append({"name": "deleted-binary", "weight": 4,
                            "why": "process executes a binary that was deleted from disk"})
            if exe.startswith(TEMP_PREFIXES):
                ind.append({"name": "runs-from-temp", "weight": 3,
                            "why": "executable runs from world-writable temp directory"})
            elif cwd.startswith(TEMP_PREFIXES) and cmd:
                ind.append({"name": "cwd-in-temp", "weight": 1,
                            "why": "working directory is a temp directory"})

            ind += self._scan_cmd(cmd)

            # Check ps vs /proc mismatch (hidden process or masqueraded process name)
            ps_row = self.ps_rows.get(pid)
            if self.ps_rows and ps_row is None:
                is_col_child = pr["ppid"] in collector_pids or pid in collector_pids or "collector.sh" in cmd
                if not is_col_child and cmd0 not in COLLECTOR_HELPER_CMDS:
                    ind.append({"name": "hidden-from-ps", "weight": 5,
                                "why": "PID %s exists in /proc but is missing from ps output (possible rootkit hiding)" % pid})
            elif ps_row:
                ps_comm = ps_row["args"].split()[0] if ps_row["args"].split() else ""
                # Masquerading as kernel thread [kworker...] while backed by real disk exe
                if ps_comm.startswith("[") and ps_comm.endswith("]") and exe:
                    ind.append({"name": "kernel-thread-masquerade", "weight": 5,
                                "why": "process masquerades as kernel thread '%s' in ps while executing '%s'" % (ps_comm, exe)})

            # Correlate with ss/netstat sockets and lsof network FDs
            psocks = sock_by_pid.get(pid, [])
            plsof_socks = lsof_socks_by_pid.get(pid, [])
            ext_estab = [sk for sk in psocks if sk["state"] == "ESTAB" and _is_external_ip(sk["peer_host"])]
            listeners = [sk for sk in psocks if sk["state"] == "LISTEN"]
            std_net_fds = [lr for lr in plsof_socks if lr["fd"].rstrip("urw") in ("0", "1", "2")]
            ss_std_fds = [o for sk in psocks for o in sk["owners"] if o["pid"] == pid and o.get("fd") in ("0", "1", "2")]

            is_shell_or_net = proc_name in SHELL_NAMES or proc_name in NETTOOL_NAMES
            is_interp = proc_name in INTERPRETER_NAMES

            if (is_shell_or_net and (ext_estab or plsof_socks)) or std_net_fds or ss_std_fds:
                ind.append({"name": "reverse-shell-socket", "weight": 6,
                            "why": "shell/network tool (%s) has active socket or stdio redirected to network FD" % proc_name})
            elif is_interp and ext_estab:
                ind.append({"name": "interpreter-external-conn", "weight": 4,
                            "why": "interpreter (%s) holds an external established connection" % proc_name})

            for sk in ext_estab:
                if sk["peer_port"] in C2_PORTS:
                    ind.append({"name": "c2-common-port", "weight": 3,
                                "why": "established connection to suspicious port %s:%s" % (sk["peer_host"], sk["peer_port"])})
                    break
            for sk in listeners:
                if (is_shell_or_net or is_interp or exe.startswith(TEMP_PREFIXES)) and _is_wildcard_bind(sk["local_host"]):
                    ind.append({"name": "suspicious-listener", "weight": 4,
                                "why": "non-standard listener (%s) bound to %s:%s" % (proc_name, sk["local_host"] or "*", sk["local_port"])})
                    break
                if sk["local_port"] in C2_PORTS:
                    ind.append({"name": "c2-port-listener", "weight": 3,
                                "why": "process (%s) listening on common C2/backdoor port %s" % (proc_name, sk["local_port"])})
                    break

            if ind:
                subcat = "reverse-shell" if any(i["name"] in ("reverse-shell-socket", "reverse-shell-devtcp", "netcat-exec") for i in ind) \
                    else ("hidden-process" if any(i["name"] == "hidden-from-ps" for i in ind)
                          else ("masquerading" if any(i["name"] == "kernel-thread-masquerade" for i in ind)
                                else ("c2-connection" if ext_estab else "process")))
                self.add_item(
                    "process-net", "volatile/21_proc_detail.tsv",
                    "pid=%s ppid=%s owner=%s exe=%s cmd=%s" % (pid, pr["ppid"], pr["owner"], exe, cmd),
                    owner=pr["owner"], line_no=pr["line_no"], subcat=subcat, indicators=ind,
                    details={
                        "pid": pid, "ppid": pr["ppid"], "uid": pr["uid"], "exe": exe, "cwd": cwd, "cmdline": cmd,
                        "sockets": [{"proto": s["proto"], "state": s["state"],
                                     "local": "%s:%s" % (s["local_host"], s["local_port"]),
                                     "peer": "%s:%s" % (s["peer_host"], s["peer_port"])} for s in psocks],
                        "lsof_net": [lr["name"] for lr in plsof_socks],
                    },
                )

        # 2. Analyze network sockets not already escalated via /proc (e.g. if 21_proc_detail lacked pid)
        flagged_pids = {it["details"].get("pid") for it in self.items if it["details"].get("pid")}
        for sk in self.sockets:
            pids_here = [o["pid"] for o in sk["owners"]]
            if pids_here and all(p in flagged_pids for p in pids_here):
                continue
            ind = []
            proc_names = [o["name"] for o in sk["owners"]]
            if sk["state"] == "ESTAB" and _is_external_ip(sk["peer_host"]):
                if sk["peer_port"] in C2_PORTS:
                    ind.append({"name": "c2-common-port", "weight": 3,
                                "why": "established external socket to common C2 port %s:%s" % (sk["peer_host"], sk["peer_port"])})
                if any(os.path.basename(n) in (SHELL_NAMES | NETTOOL_NAMES) for n in proc_names):
                    ind.append({"name": "shell-or-netcat-socket", "weight": 5,
                                "why": "shell/netcat process owns established external socket"})
            elif sk["state"] == "LISTEN":
                if any(os.path.basename(n) in (SHELL_NAMES | NETTOOL_NAMES) for n in proc_names):
                    ind.append({"name": "suspicious-listener", "weight": 5,
                                "why": "shell/netcat listening on %s:%s" % (sk["local_host"], sk["local_port"])})
                elif sk["local_port"] in C2_PORTS:
                    ind.append({"name": "c2-port-listener", "weight": 3,
                                "why": "listener on common backdoor/C2 port %s" % sk["local_port"]})

            # Keep info records for LISTEN / external ESTAB sockets so analysts see network surface
            if ind or sk["state"] == "LISTEN" or (sk["state"] == "ESTAB" and _is_external_ip(sk["peer_host"])):
                subcat = "suspicious-listener" if sk["state"] == "LISTEN" else "c2-connection"
                owner = None
                if pids_here and pids_here[0] in self.procs:
                    owner = self.procs[pids_here[0]]["owner"]
                self.add_item(
                    "net-socket", sk["source"], sk["raw"], owner=owner, line_no=sk["line_no"],
                    subcat=subcat, indicators=ind,
                    details={"proto": sk["proto"], "state": sk["state"],
                             "local_host": sk["local_host"], "local_port": sk["local_port"],
                             "peer_host": sk["peer_host"], "peer_port": sk["peer_port"],
                             "owners": sk["owners"]},
                )

        # 3. Cross-check /proc/net/tcp|udp vs ss/netstat
        if self.proc_net and self.sockets:
            known_tuples = {(s["proto"].rstrip("46"), s["state"], s["local_port"], s["peer_host"], s["peer_port"])
                            for s in self.sockets}
            for pn in self.proc_net:
                if pn["state"] not in ("ESTAB", "LISTEN"):
                    continue
                if pn["state"] == "ESTAB" and not _is_external_ip(pn["peer_host"]):
                    continue
                if pn["state"] == "LISTEN" and pn["local_host"] in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54"):
                    continue
                tup = (pn["proto"], pn["state"], pn["local_port"], pn["peer_host"], pn["peer_port"])
                if tup not in known_tuples:
                    ind = [{"name": "hidden-socket-proc-net", "weight": 4,
                            "why": "socket in /proc/net/%s (%s %s:%s -> %s:%s) missing from ss/netstat output" % (
                                pn["proto"], pn["state"], pn["local_host"], pn["local_port"], pn["peer_host"], pn["peer_port"])}]
                    self.add_item(
                        "net-socket", pn["source"],
                        "%s %s %s:%s -> %s:%s uid=%s inode=%s" % (
                            pn["proto"], pn["state"], pn["local_host"], pn["local_port"],
                            pn["peer_host"], pn["peer_port"], pn["uid"], pn["inode"]),
                        owner=self.uid_to_name.get(pn["uid"], "uid " + pn["uid"]),
                        line_no=pn["line_no"], subcat="hidden-socket", indicators=ind, details=pn,
                    )

        # 4. Open deleted files & temp executables in lsof
        for lr in self.lsof_rows:
            name = lr["name"]
            fd = lr["fd"]
            ind = []
            if "(deleted)" in name:
                if fd == "txt":
                    ind.append({"name": "lsof-deleted-exe", "weight": 4,
                                "why": "process runs a deleted executable (lsof txt FD)"})
                elif name.startswith("/var/log/"):
                    ind.append({"name": "lsof-deleted-log", "weight": 4,
                                "why": "deleted log file still held open by a process (anti-forensics / log wipe)"})
                elif name.startswith(TEMP_PREFIXES):
                    ind.append({"name": "lsof-deleted-temp", "weight": 3,
                                "why": "deleted file in temp directory still held open"})
            elif fd == "txt" and name.startswith(TEMP_PREFIXES):
                ind.append({"name": "lsof-temp-exe", "weight": 3,
                            "why": "process executable resides in world-writable temp directory"})
            if ind:
                self.add_item(
                    "open-file", "volatile/35_lsof.txt", lr["raw"],
                    owner=lr["user"], line_no=lr["line_no"], subcat="open-file", indicators=ind,
                    details={"pid": lr["pid"], "command": lr["command"], "fd": fd, "type": lr["type"], "name": name},
                )

    def run(self):
        self._load_uid_map()
        self.parse_proc_detail()
        self.parse_ps()
        self.parse_ss_netstat()
        self.parse_proc_net_raw()
        self.parse_lsof()
        self.analyze()
        return self


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True, help="process_net.json (must NOT be inside the collection)")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")
    p = ProcessNetParser(col).run()
    sev, cat = {}, {}
    for it in p.items:
        sev[it["severity"]] = sev.get(it["severity"], 0) + 1
        cat[it["category"]] = cat.get(it["category"], 0) + 1
    out = {
        "schema": "process_net/1",
        "generated_utc": utc_str(datetime.now(timezone.utc)),
        "collection": {
            "host": col.info.get("hostname"),
            "start_utc": col.info.get("collection_start_utc"),
            "case_id": col.info.get("case_id"),
            "examiner": col.info.get("examiner"),
        },
        "summary": {"items": len(p.items), "by_severity": sev, "by_category": cat, "log_events": 0},
        "items": p.items,
        "log_events": p.log_events,
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print("process/net items: %d  (high=%d medium=%d low=%d info=%d)" % (
        len(p.items), sev.get("high", 0), sev.get("medium", 0), sev.get("low", 0), sev.get("info", 0)))


if __name__ == "__main__":
    main()
