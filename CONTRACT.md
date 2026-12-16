# Contract between modules

All times **UTC**, ISO-8601 (`2026-12-12T19:58:03Z`). Paths inside the collection are relative to `collection/`.

## collection/ (module 1 output = evidence, never edited)
```
meta/collection_info.json   case_id, examiner, hostname, collection_start_utc, host_tz_offset, root_device
meta/collector.log          what ran;   meta/untrusted_tools.txt  suspect binaries that had to be used
volatile/*.txt              ss, ip, ps, lsof, mounts, systemd lists ...;  21_proc_detail.tsv (from /proc)
memory/mem.lime             RAM image (avml), optional
fs/<original path>          copies of persistence files (mtime/mode kept; atime/ctime of the COPY are meaningless)
fsmeta/fs_meta.tsv          times recorded on the SUSPECT before copying (the real timestamps)
fsmeta/debugfs_stat.txt     output of `debugfs -f` (crtime), optional
pkg/pkg_files.txt           every path owned by a dpkg package;  pkg/debsums_changed.txt  changed package files
logs/journal.txt            journalctl export
SHA256SUMS                  '<sha256>  <relative path>' for every file (symlink = hash of the link text)
```
`fsmeta/fs_meta.tsv` columns (tab separated, path last):
`inode  type  mode  uid  gid  size  atime  mtime  ctime  btime  path` - times are `epoch.nanoseconds`; `btime` is `-1...` when unknown.

## custody.jsonl (module 2)
One JSON object per line: `seq, ts_utc, action, path, sha256, size, note, prev_hash, entry_hash`
(`entry_hash = sha256(canonical JSON of the entry without entry_hash)`; first `prev_hash` is 64 zeros).
Actions: `init`, `ingest`, `ingest-summary`, `output`, `verify`.

## Module 3 outputs (`persistence.json`, `auth.json`, `process_net.json`, `shell_history.json`)
`{schema, generated_utc, collection{}, summary{}, items[], log_events[]}`
item: `id, category, subcategory, technique, source_path, evidence_path, line_no, owner, content, details{}, indicators[{name,weight,why}], score, severity, file_times{}`
log_event: `ts_utc, kind, summary, source, line_no, raw, score, severity, indicators[]`
Severity from score: >=5 high, 3-4 medium, 1-2 low, 0 info.

## suspects.csv (module 4)
`path, severity, score, reasons, mtime_utc, atime_utc, ctime_utc, btime_utc, crtime_debugfs_utc, size, uid, mode, in_package, evidence`

## Outputs of module 5
`timeline.csv (ts_utc, source, event, finding, detail, flag)`, `findings.json`, `report.pdf`.
