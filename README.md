# Linux Incident Response Kit (Digital Forensics - Final Project 4)

## Ini tuh buat apa?

Bayangin ada server Linux yang udah kena hack. Pertanyaannya: **apa yang ditinggalin penyerang, dan gimana kita buktiin tanpa ngerusak buktinya?**

Tool ini ngejawab itu dalam 5 tahap:

1. **Ngumpulin bukti** dari server yang masih nyala, tanpa nulis apa pun ke disk server itu (hasilnya disimpan ke disk eksternal).
2. **Ngejaga bukti** dengan hash SHA-256 dan custody log yang di-chain, jadi kalau ada yang diubah, ketahuan.
3. **Ngebaca bukti** jadi data yang bisa dibaca manusia: cron job, service systemd, SSH key, akun baru, baris di `.bashrc`, dan lain-lain.
4. **Nyari yang mencurigakan**: tempat persistence (cara penyerang biar tetap masuk) dan file yang timestamp-nya dipalsuin (timestomping).
5. **Bikin laporan**: satu timeline berbasis UTC dan `report.pdf`, di mana tiap temuan punya bukti dan hash-nya.

Pas demo, tim lain bakal nanam 3 trik persistence (Atomic Red Team) di VM kita, dan tool ini harus bisa nemuin semuanya.

```
 VM yang dicurigai (live)     disk eksternal / disk ke-2        laptop analisis
 ┌──────────────────┐  tulis ┌──────────────────────┐  copy  ┌─────────────────────────────┐
 │ 1 COLLECT        │───────▶│ collection/          │───────▶│ 2 PROTECT  hash + custody   │
 │ collector.sh     │        │ + SHA256SUMS         │        │ 3 EXTRACT  persistence.json │
 └──────────────────┘        └──────────────────────┘        │ 4 DETECT   suspects.csv     │
                                                             │ 5 REPORT   report.pdf       │
                                                             └─────────────────────────────┘
```

| # | Modul | File | Output |
|---|-------|------|--------|
| 1 | Collect | `m1_collect/collector.sh` | `collection/` (+ `SHA256SUMS`) |
| 2 | Protect | `m2_protect/custody.py` | `custody.jsonl` (hash di-chain, append only) |
| 3 | Extract | `m3_extract/persistence_parser.py` | `persistence.json` |
| 4 | Detect  | `m4_detect/timestamp_checker.py` | `suspects.csv` |
| 5 | Report  | `m5_report/report.py` | `timeline.csv`, `findings.json`, `report.pdf` |

Format data antar modul ada di [`CONTRACT.md`](CONTRACT.md). Penjelasan tiap modul beserta pertanyaan yang mungkin muncul pas demo ada di [`docs/MODULE_NOTES.md`](docs/MODULE_NOTES.md).

## 0. Kebutuhan

* VM yang dicurigai: Ubuntu/Debian (pakai `dpkg`/`debsums`), root ext4, bash, akses **root**.
  Jalanin `sudo apt install debsums` **sebelum** nanam trik, kalau nggak, baseline package-nya nggak ada.
* Laptop analisis: Python 3.8+, lalu `pip install -r requirements.txt` (cuma `reportlab`, buat bikin PDF).
* Opsional, tool tepercaya di "USB": `busybox` static, `avml`, `debugfs` (lihat di bawah).

## 1. Setup latihan (kerjain ini dulu)

1. **Bikin VM Ubuntu Server** (VirtualBox/VMware lokal, atau Azure B1s). Bikin **snapshot** bernama `clean`.
2. **Tambah disk virtual kedua** (ini "USB eksternal" kita), lalu format dan mount:
   ```bash
   lsblk                                   # cari disk barunya, mis. /dev/sdb
   sudo mkfs.ext4 /dev/sdb && sudo mkdir -p /mnt/usb && sudo mount /dev/sdb /mnt/usb
   ```
3. Copy kit ke disk itu: `sudo cp -r linux-ir-kit /mnt/usb/`. Kalau ada, taruh tool di
   `/mnt/usb/toolkit/busybox` dan `/mnt/usb/toolkit/bin/{avml,debugfs}`.
4. `sudo apt install debsums` di VM, lalu **snapshot lagi** (`clean+tools`).
5. Tanam trik latihan:
   ```bash
   sudo /mnt/usb/linux-ir-kit/tools/plant_tricks.sh --yes-this-is-a-practice-vm
   ```
   Buat reset: rollback snapshot, atau jalanin `cleanup_tricks.sh`.

## 2. Collect (di VM yang dicurigai, sebagai root)

```bash
sudo /mnt/usb/linux-ir-kit/m1_collect/collector.sh --out /mnt/usb/collection --case CASE-01 --examiner "Nama Lu"
#   --no-memory      lewati dump RAM        --toolkit DIR   folder tool tepercaya
```
Collector **nolak jalan kalau `--out` ada di disk yang sama dengan `/`**. Urutan pengumpulan (order of volatility):
RAM → jaringan → proses → state sistem → file persistence → metadata file system →
baseline package → debugfs. Di akhir, dia nulis `SHA256SUMS`.

## 3. Analisis (di laptop)

Copy folder `collection/` dari USB, lalu:
```bash
./run_all.sh /path/ke/collection /path/ke/case CASE-01 "Nama Lu"
```
Buka `case/report.pdf`. `run_all.sh` ngelakuin: hash saat diterima (dan dibandingin dengan hash dari collector) →
extract → detect → report → hash output → **verifikasi bukti masih utuh**.
Tiap modul juga bisa dijalanin sendiri (`--help`).

## 4. Tes

```bash
python3 tests/test_unit.py                 # offline, nggak butuh VM: 23 pengecekan (semua aturan, parsing log)
sudo tests/test_e2e.sh /mnt/usb            # di VM latihan: tanam → collect → analisis → cek hasil
```

## 5. Apa yang sudah dan BELUM dites

Sudah dites (sandbox, Ubuntu 24.04, root): collector (tanpa avml/busybox/debugfs), custody chain
dan deteksi tampering, parser, aturan detector R2-R4/R7 di file asli, PDF report, unit test untuk
semua aturan (R1-R7) di data sintetis, dan end-to-end penuh dengan 8 trik yang ditanam.

**Belum dites di sini, cek di VM lu** (biasanya kejutan muncul di sini):
* Dump RAM pakai `avml` (butuh root, ruang kosong di USB kira-kira sebesar RAM).
* `debugfs` crtime di root ext4 asli, dan birth time dari `find -printf %B@` (butuh findutils 4.9+, Ubuntu 22.04+).
* `busybox` static asli (flag `ps` dan `cp` bisa beda): collector akan fallback ke tool sistem dan nyatet di `meta/untrusted_tools.txt`.
* Output `debsums -c` di image lu, dan `systemctl` di systemd yang beneran jalan.
* Kalau tim demo pakai Atomic test selain yang ada di `plant_tricks.sh`, tambahin di `PATTERNS` dalam `persistence_parser.py`.

## 6. Pembagian kerja (5 orang, satu modul per orang, commit kode sendiri)

| Orang | Modul | Folder | Harus bisa jelasin |
|---|---|---|---|
| 1 | Collect | `m1_collect/` | order of volatility, kenapa cuma nulis ke USB, binary tepercaya, `run()` |
| 2 | Protect | `m2_protect/` | SHA-256, hash chain, kenapa edit ketahuan, `ingest`/`verify` |
| 3 | Extract | `m3_extract/` | di mana persistence bersembunyi, cara parse baris cron/systemd/authorized_keys |
| 4 | Detect  | `m4_detect/` | atime/mtime/ctime/crtime, aturan R1-R7, false positive |
| 5 | Report  | `m5_report/` | timeline UTC, bukti per temuan, banner integritas |