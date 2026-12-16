#!/usr/bin/env python3
"""
Module 5 - REPORT: one UTC timeline + a PDF report where every finding has its proof.

Inputs  (all read-only)
  --collection  collection/          module 1 output
  --persistence persistence.json     module 3 output
  --suspects    suspects.csv         module 4 output
  --custody     custody.jsonl        module 2 output (chain is re-verified here)
  --baseline    findings.json        optional: findings.json of a run on the CLEAN snapshot of the
                                     same machine.  Findings that were already there are moved to
                                     an appendix, so the main report shows only what changed.
Outputs (written to --out)
  timeline.csv   every event in UTC, sorted
  findings.json  machine-readable findings
  report.pdf     the human report

Rules this module follows:
  * ALL times are shown in UTC.
  * A finding is only reported with evidence: file path, line, the SHA-256 recorded in
    the custody log, and which rule fired.
  * If the custody chain or any evidence hash does not verify, the report says so on page 1.
"""
import argparse
import csv
import json
import os
import sys
from datetime import datetime, timezone
from xml.sax.saxutils import escape

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "common"))
sys.path.insert(0, os.path.join(HERE, "..", "m2_protect"))
from fcommon import Collection, severity  # noqa: E402
from custody import CustodyLog, sha256_file  # noqa: E402

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
MITRE_NAMES = {
    "T1053.003": "Scheduled Task/Job: Cron", "T1053.002": "Scheduled Task/Job: At",
    "T1053.006": "Scheduled Task/Job: Systemd Timers", "T1543.002": "Create/Modify System Process: Systemd Service",
    "T1098.004": "Account Manipulation: SSH Authorized Keys", "T1136.001": "Create Account: Local Account",
    "T1546.004": "Event Triggered Execution: Unix Shell Configuration Modification",
    "T1070.006": "Indicator Removal: Timestomp", "T1548.003": "Abuse Elevation Control: Sudo",
    "T1574.006": "Hijack Execution Flow: LD_PRELOAD", "T1037.004": "Boot/Logon Init Scripts: RC Scripts",
    "T1037": "Boot or Logon Initialization Scripts", "T1547.013": "Boot/Logon Autostart: XDG Autostart",
    "T1059": "Command and Scripting Interpreter", "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1098": "Account Manipulation", "T1554": "Compromise Client Software Binary",
    "T1110.001": "Brute Force: Password Guessing", "T1078": "Valid Accounts",
    "T1021.004": "Remote Services: SSH", "T1070.002": "Indicator Removal: Clear System Logs",
    "T1070.003": "Indicator Removal: Clear Command History", "T1070.004": "Indicator Removal: File Deletion",
    "T1014": "Rootkit", "T1036.004": "Masquerading: Masquerade Task or Service",
    "T1071": "Application Layer Protocol", "T1571": "Non-Standard Port",
    "T1105": "Ingress Tool Transfer", "T1140": "Deobfuscate/Decode Files or Information",
    "T1548.001": "Abuse Elevation Control: Setuid and Setgid",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1222.002": "File and Directory Permissions Modification",
    "T1564.001": "Hide Artifacts: Hidden Files and Directories",
}


# ---------------------------------------------------------------- integrity
def check_integrity(custody_path, base):
    log = CustodyLog(custody_path)
    entries = log.read()
    ok_chain, problems = log.verify_chain()
    expected, sha = {}, {}
    for e in entries:
        if "path" in e and "sha256" in e and e.get("action") in ("ingest", "collected", "received"):
            expected.setdefault(e["path"], e["sha256"])
    sha.update(expected)
    changed, missing = [], []
    for rel, want in expected.items():
        p = os.path.join(base, rel)
        if not os.path.lexists(p):
            missing.append(rel)
        elif sha256_file(p)[0] != want:
            changed.append(rel)
    mism = [e for e in entries if e.get("matches_collector_hash") is False]
    return {
        "entries": len(entries), "chain_ok": ok_chain, "problems": problems,
        "files_checked": len(expected), "changed": changed, "missing": missing,
        "collector_manifest_mismatches": [e["path"] for e in mism],
        "first_hash": entries[0]["entry_hash"] if entries else None,
        "last_hash": entries[-1]["entry_hash"] if entries else None,
        "ok": bool(entries) and ok_chain and not changed and not missing and not mism,
    }, sha


# ----------------------------------------------------------------- findings
def title_for(it):
    c, d = it["category"], it.get("details") or {}
    if c == "cron" and d.get("kind") == "cron.* script":
        return "Script in cron.%s: %s" % (d.get("schedule"), os.path.basename(it["source_path"]))
    if c == "cron":
        return "Cron job: %s" % (it["content"].splitlines()[0][:80] if it["content"] else it["source_path"])
    if c == "systemd":
        return "systemd %s: %s" % ("timer" if it["subcategory"] == "systemd-timer" else "service", d.get("unit"))
    if c == "authorized_key":
        return "SSH key %s for %s (%s)" % ((d.get("fingerprint") or "?")[:20], it.get("owner"), d.get("comment") or "no comment")
    if c == "account":
        return "Account %s (%s)" % (it.get("owner"), d.get("kind") or d.get("password") or "")
    if c == "shell-startup":
        return "Shell start-up line in %s" % it["source_path"]
    if c == "runtime":
        return "Suspicious running process (pid %s)" % d.get("pid")
    if c == "auth-bruteforce":
        return "Brute-force from %s (%s failures)" % (d.get("source_ip") or d.get("source_host") or "?", d.get("failed_count") or "?")
    if c == "auth-session":
        return "Auth session (%s) for %s" % (it.get("subcategory") or "login", it.get("owner") or "?")
    if c == "auth-sudo":
        return "Privilege escalation (%s) by %s" % (it.get("subcategory") or "sudo", it.get("owner") or "?")
    if c == "auth-tamper":
        return "Auth/log tampering indicator: %s" % it["source_path"]
    if c == "process-net":
        return "Suspicious process/network activity (pid %s)" % d.get("pid")
    if c == "net-socket":
        return "Network socket (%s %s:%s)" % (d.get("state") or "", d.get("local_host") or "*", d.get("local_port") or "?")
    if c == "open-file":
        return "Suspicious open file (pid %s): %s" % (d.get("pid"), d.get("name") or "")
    if c == "shell-history":
        return "Risky shell command by %s" % (it.get("owner") or "?")
    if c == "history-evasion":
        return "Shell history disabled for %s" % (it.get("owner") or "?")
    return "%s: %s" % (c, it["source_path"])


def build_findings(pers, suspects):
    findings = []
    by_path = {}
    for s in suspects:
        by_path.setdefault(s["path"], []).append(s)
    used = set()
    for it in pers["items"]:
        if SEV_ORDER[it["severity"]] > 1:         # only medium and high become findings
            continue
        f = {
            "title": title_for(it), "severity": it["severity"], "score": it["score"],
            "techniques": [it["technique"]] if it.get("technique") else [],
            "path": it["source_path"], "line_no": it.get("line_no"), "owner": it.get("owner"),
            "excerpt": it["content"], "why": [(i["name"], i["why"]) for i in it["indicators"] if i["weight"] > 0],
            "evidence_path": it.get("evidence_path"), "times": dict(it.get("file_times") or {}),
            "source_module": "3-extract", "details": it.get("details") or {},
        }
        for s in by_path.get(it["source_path"], []):
            used.add(s["path"])
            f["why"].append(("timestamp-anomaly", s["reasons"]))
            f["score"] += int(s["score"])
            f["techniques"].append("T1070.006")
            f["timestomp"] = True
        # does this item RUN a file whose timestamps were forged?  (e.g. cron -> /tmp/evil.sh)
        for sp, rows in by_path.items():
            if sp != it["source_path"] and sp in (it.get("content") or "") + json.dumps(it.get("details") or {}):
                f["why"].append(("runs-forged-file", "executes %s, whose timestamps look forged (%s)" % (sp, rows[0]["reasons"].split("|")[0].strip())))
                f["score"] += 3
                f["related_paths"] = f.get("related_paths", []) + [sp]
        findings.append(f)
    for p, rows in by_path.items():
        if p in used:
            continue
        for s in rows:
            if SEV_ORDER[s["severity"]] > 1:
                continue
            tech = ["T1070.006"]
            if "R6" in s["reasons"]:
                tech = ["T1554"]
            findings.append({
                "title": "Timestamp anomaly / altered file: %s" % p, "severity": s["severity"], "score": int(s["score"]),
                "techniques": tech, "path": p, "line_no": None, "owner": None,
                "excerpt": "", "why": [("timestamp-anomaly", r.strip()) for r in s["reasons"].split("|")],
                "evidence_path": "fsmeta/fs_meta.tsv", "times": {k: s[k] for k in ("mtime_utc", "atime_utc", "ctime_utc", "btime_utc") if s.get(k)},
                "source_module": "4-detect", "details": {"uid": s["uid"], "mode": s["mode"]}, "timestomp": True,
            })
    for f in findings:
        f["severity"] = severity(f["score"])
    findings.sort(key=lambda f: (SEV_ORDER[f["severity"]], -f["score"], f["path"]))
    for n, f in enumerate(findings, 1):
        f["id"] = "F-%03d" % n
        f["techniques"] = sorted({t for t in f["techniques"] if t})
    return findings


# ----------------------------------------------------------------- baseline diff
def fingerprint(f):
    """What makes a finding 'the same' on two machines states.
    Persistence: the file and the line that was found.  Timestamp-only: the file and its mtime,
    so an existing file that is re-stamped (touch -r) counts as new."""
    if f.get("source_module") == "4-detect":
        return (f["path"], "", f["times"].get("mtime_utc") or "")
    return (f["path"], (f.get("excerpt") or "").strip(), "")


def apply_baseline(findings, baseline_path):
    """Split findings into (new, already_on_baseline, info).  IDs: F-xxx new, B-xxx baseline."""
    with open(baseline_path, encoding="utf-8") as fh:
        base = json.load(fh)
    known = {fingerprint(f) for f in base.get("findings", []) + base.get("baseline_findings", [])}
    new = [f for f in findings if fingerprint(f) not in known]
    old = [f for f in findings if fingerprint(f) in known]
    for n, f in enumerate(new, 1):
        f["id"] = "F-%03d" % n
    for n, f in enumerate(old, 1):
        f["id"] = "B-%03d" % n
        f["baseline"] = True
    info = {"file": os.path.abspath(baseline_path), "sha256": sha256_file(baseline_path)[0],
            "baseline_collected_utc": base.get("collection_start_utc"),
            "baseline_findings": len(known), "suppressed": len(old), "new": len(new)}
    return new, old, info


# ----------------------------------------------------------------- timeline
def build_timeline(col, findings, pers, since=None):
    ev = []

    def add(ts, source, event, fid="", detail="", flag=""):
        if ts:
            ev.append({"ts_utc": ts, "source": source, "event": event, "finding": fid, "detail": detail, "flag": flag})

    add(col.info.get("collection_start_utc"), "collector", "Evidence collection started", detail="host %s" % col.info.get("hostname"))
    end = None
    try:
        with open(col.rel("meta", "collection_end.txt")) as f:
            end = f.read().split(":", 1)[1].strip()
    except (OSError, IndexError):
        pass
    add(end, "collector", "Evidence collection finished")
    for f in findings:
        t = f["times"]
        fid = f["id"]
        stomp = f.get("timestomp")
        if t.get("btime_utc"):
            add(t["btime_utc"], "filesystem", "File created: %s" % f["path"], fid)
        if t.get("mtime_utc"):
            add(t["mtime_utc"], "filesystem", "Content modified (mtime%s): %s" % (", CLAIMED - may be forged" if stomp else "", f["path"]), fid,
                flag="forged?" if stomp else "")
        if t.get("ctime_utc"):
            add(t["ctime_utc"], "filesystem", "Inode changed (ctime%s): %s" % (", most likely the REAL last change" if stomp else "", f["path"]), fid)
    for e in pers.get("log_events", []):
        if since and e["ts_utc"] and e["ts_utc"] < since:
            continue                               # already in the logs when the clean baseline was taken
        if e["severity"] != "info" or e["kind"] in ("ssh-login", "sudo-command", "account-created", "wtmp-login", "su-session", "clock-change"):
            add(e["ts_utc"], e["source"], "%s: %s" % (e["kind"], e["summary"]), detail=e["raw"][:160])
    seen, out = set(), []
    for e in sorted(ev, key=lambda x: (x["ts_utc"], x["event"])):
        k = (e["ts_utc"], e["event"])
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out


# -------------------------------------------------------------------- PDF
def build_pdf(path, col, integrity, findings, timeline, pers, sha, base_info=None, base_old=()):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether)

    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=9.5)
    mono = ParagraphStyle("m", parent=small, fontName="Courier", fontSize=7, leading=8.5, backColor=colors.HexColor("#F3F4F6"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=16, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=12, spaceBefore=8, spaceAfter=4)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, spaceBefore=6, spaceAfter=2)
    sevcol = {"high": colors.HexColor("#B91C1C"), "medium": colors.HexColor("#C2410C"),
              "low": colors.HexColor("#A16207"), "info": colors.HexColor("#4B5563")}

    def P(t, st=body):
        return Paragraph(escape(str(t)).replace("\n", "<br/>"), st)

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7)
        c.setFillColor(colors.grey)
        c.drawString(15 * mm, 8 * mm, "Linux IR Kit - case %s - host %s - all times UTC" % (col.info.get("case_id"), col.info.get("hostname")))
        c.drawRightString(195 * mm, 8 * mm, "page %d" % d.page)
        c.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
                            title="Incident response report - %s" % col.info.get("hostname"), author=str(col.info.get("examiner") or ""))
    W = 180 * mm
    st = []
    st.append(Paragraph("Linux Incident Response Report", h1))
    meta = [["Case", col.info.get("case_id")], ["Examiner", col.info.get("examiner")], ["Host", col.info.get("hostname")],
            ["Collected (UTC)", col.info.get("collection_start_utc")],
            ["Report generated (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")],
            ["Tool", "Linux IR Kit v1.0 (modules: collect, protect, extract, detect, report)"]]
    t = Table([[P(a, small), P(b, body)] for a, b in meta], colWidths=[38 * mm, W - 38 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    st += [t, Spacer(1, 6)]

    # evidence integrity box
    ok = integrity["ok"]
    box = [Paragraph("<b>Evidence integrity: %s</b>" % ("VERIFIED - evidence unchanged" if ok else "FAILED - do not trust these results"), body),
           P("Custody log: %d entries, hash chain %s. %d evidence files re-hashed now: %d changed, %d missing, %d differ from the collector's own hashes." % (
               integrity["entries"], "intact" if integrity["chain_ok"] else "BROKEN", integrity["files_checked"],
               len(integrity["changed"]), len(integrity["missing"]), len(integrity["collector_manifest_mismatches"])), small)]
    if not integrity["entries"]:
        box.append(P("! custody log is empty or missing - evidence was never hashed", small))
    for pr in integrity["problems"][:5]:
        box.append(P("! " + pr, small))
    for ch in (integrity["changed"] + integrity["missing"])[:8]:
        box.append(P("! " + ch, small))
    bt = Table([[box]], colWidths=[W])
    bt.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#15803D") if ok else colors.HexColor("#B91C1C")),
                            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F0FDF4") if ok else colors.HexColor("#FEF2F2")),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 4)]))
    st += [bt, Spacer(1, 6)]

    # summary
    cnt = {k: sum(1 for f in findings if f["severity"] == k) for k in ("high", "medium")}
    low = sum(1 for i in pers["items"] if i["severity"] == "low")
    st.append(Paragraph("1. Executive summary", h2))
    st.append(P("%d findings need attention (%d high, %d medium). A further %d low-severity items are listed in the appendix for review. "
                "Persistence mechanisms and timestamp tampering are reported separately below; each finding names the evidence file, "
                "its SHA-256 from the custody log, and the rule that fired." % (len(findings), cnt["high"], cnt["medium"], low)))
    if base_info:
        st.append(Paragraph("<b>Baseline diff.</b> " + escape("Compared with a run on the clean snapshot of this machine (collected %s, findings.json SHA-256 %s...). "
                    "%d findings were already present there and are listed in Appendix D, not above; %d are new since the baseline. "
                    "Log events older than the baseline are left out of the timeline." % (
                        base_info.get("baseline_collected_utc") or "?", base_info["sha256"][:16], base_info["suppressed"], base_info["new"])), body))
    rows = [[P("ID", small), P("Sev", small), P("Finding", small), P("ATT&CK", small)]]
    for f in findings:
        rows.append([P(f["id"], small), Paragraph('<font color="%s"><b>%s</b></font>' % (sevcol[f["severity"]].hexval().replace("0x", "#"), f["severity"].upper()), small),
                     P(f["title"], small), P(", ".join(f["techniques"]), small)])
    if len(rows) > 1:
        t = Table(rows, colWidths=[14 * mm, 16 * mm, 118 * mm, 32 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E5E7EB")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        st.append(t)
    else:
        st.append(P("No medium or high findings."))

    # findings
    st.append(PageBreak())
    st.append(Paragraph("2. Findings with proof", h2))
    for f in findings:
        h = Paragraph('<font color="%s"><b>%s [%s]</b></font> %s' % (sevcol[f["severity"]].hexval().replace("0x", "#"), f["id"], f["severity"].upper(), escape(f["title"])), h3)
        blk = [h]
        ev_sha = sha.get(f.get("evidence_path") or "", "")
        meta_rows = [
            ["Where", "%s%s" % (f["path"], (" : line %s" % f["line_no"]) if f.get("line_no") else "")],
            ["Account", f.get("owner") or "-"],
            ["ATT&CK", "; ".join("%s %s" % (t, MITRE_NAMES.get(t, "")) for t in f["techniques"]) or "-"],
            ["Evidence file", "%s" % (f.get("evidence_path") or "-")],
            ["SHA-256 (custody)", ev_sha or "(see custody.jsonl)"],
            ["Timestamps (UTC)", "  ".join("%s=%s" % (k.replace("_utc", ""), v) for k, v in f["times"].items() if v) or "-"],
        ]
        mt = Table([[P(a, small), P(b, small)] for a, b in meta_rows], colWidths=[30 * mm, W - 30 * mm])
        mt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        blk.append(mt)
        if f.get("excerpt"):
            blk.append(Spacer(1, 2))
            blk.append(Paragraph(escape(f["excerpt"][:420]).replace("\n", "<br/>"), mono))
        blk.append(Spacer(1, 2))
        blk.append(P("Why it was flagged:", small))
        for name, why in f["why"]:
            blk.append(P("- [%s] %s" % (name, why), small))
        st.append(KeepTogether(blk[:3]))
        st.extend(blk[3:])
        st.append(Spacer(1, 4))

    # timeline
    st.append(PageBreak())
    st.append(Paragraph("3. Timeline (UTC)", h2))
    st.append(P("Events are sorted by time. 'ctime' cannot be set by an attacker with touch, so when a file's mtime was forged the ctime row marks "
                "the most likely real moment of change. Full list: timeline.csv.", small))
    rows = [[P("UTC time", small), P("Event", small), P("Finding", small)]]
    for e in timeline[:350]:
        rows.append([P(e["ts_utc"], small), P(e["event"] + ("  [%s]" % e["flag"] if e["flag"] else ""), small), P(e["finding"], small)])
    t = Table(rows, colWidths=[34 * mm, 128 * mm, 18 * mm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E5E7EB")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    st.append(t)
    if len(timeline) > 350:
        st.append(P("... %d more events in timeline.csv" % (len(timeline) - 350), small))

    # appendix
    st.append(PageBreak())
    st.append(Paragraph("4. Appendix", h2))
    st.append(Paragraph("A. Low-severity items for manual review", h3))
    lows = [i for i in pers["items"] if i["severity"] == "low"][:60]
    if lows:
        rows = [[P("Where", small), P("What", small), P("Reason", small)]]
        for i in lows:
            rows.append([P(i["source_path"], small), P(i["content"][:90], small), P("; ".join(x["name"] for x in i["indicators"]), small)])
        t = Table(rows, colWidths=[55 * mm, 70 * mm, 55 * mm], repeatRows=1)
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        st.append(t)
    else:
        st.append(P("none", small))
    st.append(Paragraph("B. Method and limitations", h3))
    for line in [
        "Collection followed the order of volatility (RAM, network, processes, files) and wrote only to external storage; the suspect disk was not written to.",
        "Copying files changes their atime; ctime of the COPIES is meaningless, so all timestamp analysis uses metadata recorded on the suspect before copying (fsmeta/fs_meta.tsv).",
        "Forged-timestamp rules are heuristics. Files restored with 'cp -p' or 'tar' can look like R2/R4 hits; confirm with the other rules and context.",
        "Findings with only package-ownership or 'authorized key' indicators need a human to confirm whether the item is expected.",
        "Password hashes are never copied into this report. The RAM image (if collected) is preserved but not analysed by this tool.",
    ]:
        st.append(P("- " + line, small))
    st.append(Paragraph("C. Custody log anchors", h3))
    st.append(P("First entry hash: %s\nLast entry hash:  %s\nEntries: %d" % (integrity["first_hash"], integrity["last_hash"], integrity["entries"]), mono))
    if base_info:
        st.append(Paragraph("D. Already present on the clean baseline (%d)" % len(base_old), h3))
        st.append(P("Same file and same content (or same mtime) as in the baseline run, so not caused by the incident. "
                    "Baseline file: %s  SHA-256 %s" % (base_info["file"], base_info["sha256"]), small))
        if base_old:
            rows = [[P("ID", small), P("Sev", small), P("Finding", small)]]
            for f in list(base_old)[:200]:
                rows.append([P(f["id"], small), P(f["severity"], small), P(f["title"], small)])
            t = Table(rows, colWidths=[14 * mm, 16 * mm, 150 * mm], repeatRows=1)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            st.append(t)
            if len(base_old) > 200:
                st.append(P("... %d more in findings.json" % (len(base_old) - 200), small))
    doc.build(st, onFirstPage=footer, onLaterPages=footer)


def merge_extractions(pers, extra_paths):
    """Merge items and log_events from additional m3_extract outputs into pers."""
    if not extra_paths:
        return pers
    extras = []
    for p in extra_paths:
        with open(p, encoding="utf-8") as f:
            extras.append(json.load(f))
    pnet_pids = {str((it.get("details") or {}).get("pid"))
                 for ex in extras for it in ex.get("items", [])
                 if it.get("category") == "process-net" and (it.get("details") or {}).get("pid")}
    merged_items = [it for it in pers.get("items", [])
                    if not (it.get("category") == "runtime" and str((it.get("details") or {}).get("pid")) in pnet_pids)]
    for ex in extras:
        merged_items.extend(ex.get("items", []))
    seen_ev = set()
    merged_events = []
    for e in pers.get("log_events", []) + [ev for ex in extras for ev in ex.get("log_events", [])]:
        k = (e.get("ts_utc") or "", e.get("kind") or "", e.get("summary") or "")
        if k in seen_ev:
            continue
        seen_ev.add(k)
        merged_events.append(e)
    merged_events.sort(key=lambda e: e.get("ts_utc") or "")
    out = dict(pers)
    out["items"] = merged_items
    out["log_events"] = merged_events
    return out


# -------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--persistence", required=True)
    ap.add_argument("--extra", nargs="*", default=[], help="optional extra m3_extract JSON outputs (auth.json, process_net.json, shell_history.json)")
    ap.add_argument("--suspects", required=True)
    ap.add_argument("--custody", required=True)
    ap.add_argument("--out", required=True, help="output directory (not inside the collection)")
    ap.add_argument("--baseline", help="findings.json from a run on the clean snapshot (optional)")
    a = ap.parse_args()
    col = Collection(a.collection)
    if os.path.abspath(a.out).startswith(col.root + os.sep):
        sys.exit("refusing to write output inside the evidence directory")
    os.makedirs(a.out, exist_ok=True)
    with open(a.persistence, encoding="utf-8") as f:
        pers = json.load(f)
    pers = merge_extractions(pers, a.extra)
    with open(a.suspects, newline="", encoding="utf-8") as f:
        suspects = list(csv.DictReader(f))
    integrity, sha = check_integrity(a.custody, col.root)
    findings = build_findings(pers, suspects)
    base_info, base_old = None, []
    if a.baseline:
        findings, base_old, base_info = apply_baseline(findings, a.baseline)
    timeline = build_timeline(col, findings, pers, since=(base_info or {}).get("baseline_collected_utc"))
    with open(os.path.join(a.out, "timeline.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["ts_utc", "source", "event", "finding", "detail", "flag"])
        w.writeheader()
        w.writerows(timeline)
    with open(os.path.join(a.out, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({"integrity": integrity, "collection_start_utc": col.info.get("collection_start_utc"),
                   "baseline": base_info, "findings": findings, "baseline_findings": base_old}, f, indent=2)
    build_pdf(os.path.join(a.out, "report.pdf"), col, integrity, findings, timeline, pers, sha, base_info, base_old)
    print("findings: %d (high=%d medium=%d)  timeline events: %d  integrity: %s" % (
        len(findings), sum(f["severity"] == "high" for f in findings), sum(f["severity"] == "medium" for f in findings),
        len(timeline), "VERIFIED" if integrity["ok"] else "FAILED"))
    if base_info:
        print("baseline diff: %d already on the clean baseline (appendix D), %d new" % (base_info["suppressed"], base_info["new"]))


if __name__ == "__main__":
    main()
