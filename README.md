# Linux Incident Response Kit

Proyek Akhir Digital Forensics (ET234712), Kelompok 9, Proyek 4: Linux Incident Response Kit.

## Anggota Kelompok 9
| No. | Nama | NRP |
|---:|---|---|
| 1 |  M. Abhinaya Al Faruqi | 5027231011 |
| 2 | Revalina Erica P. | 5027241007 |
| 3 | Salsa Bil Ulla | 5027241052 |
| 4 | Raynard Carlent | 5027241109 |

## Deskripsi

Perangkat ini digunakan untuk menangani insiden pada server Linux yang diduga telah diretas. Permasalahan yang diselesaikan adalah: apa yang ditinggalkan penyerang pada server tersebut, dan bagaimana membuktikannya tanpa merusak atau mengubah barang bukti.

Perangkat ini bekerja dalam lima tahap:

1. **Pengumpulan bukti** dari server yang masih menyala tanpa menulis apa pun ke disk server tersebut. Hasil pengumpulan disimpan pada disk eksternal.
2. **Pengamanan bukti** menggunakan hash SHA-256 dan custody log yang saling terhubung (hash chain), sehingga setiap perubahan pada bukti atau log dapat terdeteksi.
3. **Ekstraksi bukti** menjadi catatan yang mudah dibaca, antara lain mekanisme persistence (`cron`, `systemd`, kunci SSH, akun, konfigurasi shell), jejak autentikasi (`auth.log`/`secure`, `wtmp`, `btmp`, `lastlog`, `sudo`), korelasi proses & jaringan (`/proc`, `ps`, `ss`/`netstat`, `lsof`), serta riwayat perintah shell (`.bash_history`, `.zsh_history`).
4. **Deteksi hal mencurigakan**, yaitu mekanisme persistence, brute-force & eskalasi `sudo`, reverse shell / koneksi C2, perintah riwayat shell berisiko, serta file yang stempel waktunya dipalsukan (timestomping).
5. **Pelaporan** berupa satu timeline berbasis UTC dan berkas `report.pdf`, dengan setiap temuan disertai bukti dan nilai hash-nya.

Pada saat demo, tim lain akan menanam tiga teknik persistence (Atomic Red Team) pada mesin virtual (VM) kami, dan perangkat ini harus dapat menemukannya.

```
 VM yang diperiksa (live)     disk eksternal / disk kedua       laptop analisis
 ┌──────────────────┐ tulis  ┌──────────────────────┐ salin  ┌─────────────────────────────┐
 │ 1 COLLECT        │───────▶│ collection/          │───────▶│ 2 PROTECT  hash + custody   │
 │ collector.sh     │        │ + SHA256SUMS         │        │ 3 EXTRACT  pers/auth/net/sh │
 └──────────────────┘        └──────────────────────┘        │ 4 DETECT   suspects.csv     │
                                                             │ 5 REPORT   report.pdf       │
                                                             └─────────────────────────────┘
```

| No | Modul | Berkas | Keluaran |
|----|-------|--------|----------|
| 1 | Collect | `m1_collect/collector.sh` | `collection/` (+ `SHA256SUMS`) |
| 2 | Protect | `m2_protect/custody.py` | `custody.jsonl` (hash chain, hanya dapat ditambah) |
| 3 | Extract (Persistence) | `m3_extract/persistence_parser.py` | `persistence.json` |
| 3b | Extract (Auth & Login) | `m3_extract/auth_parser.py` | `auth.json` |
| 3c | Extract (Process & Net) | `m3_extract/process_net_parser.py` | `process_net.json` |
| 3d | Extract (Shell History) | `m3_extract/shell_history_parser.py` | `shell_history.json` |
| 4 | Detect | `m4_detect/timestamp_checker.py` | `suspects.csv` |
| 5 | Report | `m5_report/report.py` | `timeline.csv`, `findings.json`, `report.pdf` |

Format data antarmodul dijelaskan pada [`CONTRACT.md`](CONTRACT.md). Penjelasan tiap modul beserta pertanyaan yang mungkin diajukan saat demo terdapat pada [`docs/MODULE_NOTES.md`](docs/MODULE_NOTES.md).

## 1. Prasyarat

* VM yang diperiksa: Ubuntu atau Debian (menggunakan `dpkg` dan `debsums`), sistem berkas root ext4, bash, serta akses **root**. Jalankan `sudo apt install debsums` **sebelum** menanam trik latihan. Apabila tidak, baseline package tidak tersedia.
* Laptop analisis: Python 3.8 atau lebih baru, kemudian jalankan `pip install -r requirements.txt` (hanya `reportlab`, untuk membuat PDF).
* Opsional, peralatan tepercaya pada disk eksternal: `busybox` statis, `avml`, dan `debugfs`.

## 2. Persiapan Latihan

1. Buat **VM Ubuntu Server** (VirtualBox, VMware, atau Azure B1s), lalu buat **snapshot** bernama `clean`.
2. Tambahkan **disk virtual kedua** sebagai pengganti disk eksternal, kemudian format dan mount:
   ```bash
   lsblk                                   # cari disk baru, misalnya /dev/sdb
   sudo mkfs.ext4 /dev/sdb && sudo mkdir -p /mnt/usb && sudo mount /dev/sdb /mnt/usb
   ```
3. Salin perangkat ke disk tersebut dengan `sudo cp -r linux-ir-kit /mnt/usb/`, lalu siapkan peralatan tepercaya di `m1_collect/toolkit/` (lokasi bawaan collector; lokasi lain dapat dipakai dengan `--toolkit DIR`):
   ```bash
   T=/mnt/usb/linux-ir-kit/m1_collect/toolkit
   sudo mkdir -p $T/bin
   sudo wget -O $T/bin/avml https://github.com/microsoft/avml/releases/download/v0.21.0/avml && sudo chmod +x $T/bin/avml
   cd /tmp && apt download busybox-static && dpkg -x busybox-static_*.deb bb && sudo cp bb/usr/bin/busybox $T/busybox
   ```
4. Jalankan `sudo apt install debsums` pada VM, lalu buat snapshot kedua (`clean+tools`).
5. Tanam trik latihan:
   ```bash
   sudo /mnt/usb/linux-ir-kit/tools/plant_tricks.sh --yes-this-is-a-practice-vm
   ```
   Untuk mengembalikan kondisi awal, lakukan rollback snapshot atau jalankan `cleanup_tricks.sh`.

## 3. Pengumpulan Bukti (pada VM yang diperiksa, sebagai root)

```bash
sudo /mnt/usb/linux-ir-kit/m1_collect/collector.sh --out /mnt/usb/collection --case CASE-01 --examiner "Nama Pemeriksa"
#   --no-memory      melewati dump RAM        --toolkit DIR   folder peralatan tepercaya
```

Collector menolak berjalan apabila `--out` berada pada disk yang sama dengan `/`. Urutan pengumpulan mengikuti order of volatility: RAM, jaringan, proses, kondisi sistem, berkas persistence, metadata sistem berkas, baseline package, dan debugfs. Pada akhir proses, collector menulis `SHA256SUMS`.

## 4. Analisis (pada laptop)

Salin folder `collection/` dari disk eksternal, kemudian jalankan:

```bash
./run_all.sh /path/ke/collection /path/ke/case CASE-01 "Nama Pemeriksa"
```

Buka `case/report.pdf`. Skrip `run_all.sh` melakukan hash saat bukti diterima (dan membandingkannya dengan hash dari collector), ekstraksi, deteksi, pelaporan, hash terhadap keluaran, lalu **verifikasi bahwa bukti tidak berubah**. Setiap modul juga dapat dijalankan secara terpisah (`--help`).

### Mode baseline diff

Sebelum VM diserahkan ke tim penanam, kumpulkan dan analisis kondisi bersihnya terlebih dahulu. Setelah trik ditanam, analisis ulang dengan `findings.json` dari kondisi bersih sebagai argumen kelima:

```bash
# 1. VM masih bersih
sudo .../collector.sh --out /mnt/usb/baseline --case CASE-01-BASE --examiner "Nama"
./run_all.sh /mnt/usb/baseline /mnt/usb/case-base CASE-01-BASE "Nama"
# 2. setelah trik ditanam
sudo .../collector.sh --out /mnt/usb/collection --case CASE-01 --examiner "Nama"
./run_all.sh /mnt/usb/collection /mnt/usb/case CASE-01 "Nama" /mnt/usb/case-base/findings.json
```

Temuan yang sudah ada pada kondisi bersih dipindahkan ke Lampiran D, sehingga bagian utama laporan hanya berisi perubahan sejak baseline. Salinan baseline disimpan sebagai `case/baseline_findings.json` dan hash-nya dicatat di `custody.jsonl`.

## 5. Pengujian

```bash
python3 tests/test_unit.py                 # offline, tanpa VM: 45 pengecekan (persistence, auth/wtmp/btmp/lastlog, proses/net, history, R1-R7, merge report)
sudo tests/test_e2e.sh /mnt/usb            # pada VM latihan: baseline bersih, tanam (termasuk auth-log, proc-net, shell-history), kumpulkan, analisis dengan baseline diff, verifikasi hasil
```

## 6. Status Pengujian

**Lingkungan pengujian:** VM Ubuntu Server 24.04.5 di VirtualBox, root ext4 tanpa LVM, systemd aktif, `debsums` terpasang, disk kedua sebagai pengganti disk eksternal.

* `tests/test_unit.py`: 45/45 lulus (versi akhir).
* `tests/test_e2e.sh`: versi akhir 15/15 lulus. Trik yang diuji: cron (crontab root dan cron.daily), systemd service, systemd timer, timer transient (`systemd-run`), SSH authorized key, akun baru, baris `.bashrc`, timestomp (`touch -t`, `touch -r`, tanggal 1970), brute-force SSH dan eskalasi `sudo`, program di `/tmp` dengan port 31337, dan perintah berisiko di `.bash_history`.
* Baseline diff (versi akhir): 130 temuan kondisi bersih dipindahkan ke Lampiran D; laporan utama memuat 23 temuan, 22 di antaranya dari trik yang ditanam (1 sisanya efek skrip pembersih pengujian).
* `tools/preflight.sh`: READY (12 OK, 1 WARN: `debugfs` belum ada di toolkit).
* Zona waktu: versi sebelumnya (12 pengecekan) juga lulus 12/12 dengan zona waktu Asia/Jakarta, untuk memastikan perbaikan bug epoch negatif.
* Deteksi manipulasi: perubahan 1 byte pada berkas bukti dan perubahan 1 entri pada `custody.jsonl` terdeteksi oleh `custody.py verify`.
* Toolkit tepercaya: dump RAM 2 GB dengan `avml` 0.21.0 (subcommand `acquire`) dan `busybox` statis 1.36.1; koleksi dengan dump RAM diverifikasi `INTACT`. Tool yang tidak tersedia di busybox tetap memakai versi sistem dan tercatat di `meta/untrusted_tools.txt`.


**Belum diuji:**

* Teknik persistence di luar daftar di atas, misalnya PAM, kernel module, udev rule, dan setuid. Teknik baru dapat ditambahkan pada `PATTERNS` di `persistence_parser.py`.

## 7. Dokumentasi Uji Coba

Dokumentasi berikut diambil dari satu kali uji coba (16 Desember 2026) pada VM latihan `ir-kel9` dengan disk kedua `/dev/sdb` (10 GB) yang di-mount ke `/mnt/usb`. Angka di bagian ini berasal dari uji coba tersebut, sehingga dapat sedikit berbeda dari angka pada bagian Status Pengujian.

### 7.1 Mount disk & preflight
![Mount disk dan preflight](Dokumentasi/01-mount-preflight.png)

`tools/preflight.sh --out /mnt/usb/collection` memeriksa kesiapan sebelum pengumpulan: berjalan sebagai root, `--out` berada di disk berbeda dari `/`, `busybox` statis dengan applet lengkap, `avml` tersedia, root ext4, `debsums` terpasang, dan ruang kosong disk cukup. Hasil: **READY (12 OK, 1 WARN, 0 FAIL)**. WARN: `debugfs` belum ada di toolkit, sehingga `debugfs` milik sistem yang diperiksa yang dipakai.

### 7.2 Baseline kondisi bersih (DEMO-BASE)
![Baseline kondisi bersih](Dokumentasi/02-baseline.png)

Pengumpulan pada kondisi bersih (`--no-memory`), lalu `run_all.sh`. Hasil: 744 berkas di-hash saat diterima (0 mismatch, 0 missing), 114 temuan kondisi bersih, integritas **VERIFIED**, custody chain **OK (754 entri)**, hasil akhir **INTACT**.

### 7.3 Penanaman trik & pengumpulan bukti (DEMO-01)
![Penanaman trik dan pengumpulan](Dokumentasi/03-plant-collect.png)

`tools/plant_tricks.sh --yes-this-is-a-practice-vm` menanam crontab root, `cron.daily`, systemd timer/service/transient timer, SSH authorized key, akun `evil_user`, baris `.bashrc`, timestomp, event brute-force dan `sudo` di auth log, program `/tmp/art-c2-beacon` dengan listener `127.0.0.1:31337`, serta perintah berisiko di `.bash_history`. Setelah itu `collector.sh` dijalankan untuk kasus DEMO-01 (dengan dump RAM).

### 7.4 Analisis dengan baseline diff
![Analisis DEMO-01](Dokumentasi/04-run-all-demo01.png)

`run_all.sh` dengan `case-base/findings.json` sebagai argumen kelima. Hasil: 753 berkas di-hash (0 mismatch, 0 missing), **24 temuan baru** (high=21, medium=3), 113 temuan kondisi bersih dipindahkan ke Lampiran D, 39 event timeline, integritas **VERIFIED**, custody chain **OK (764 entri)**, 762 berkas dicek ulang (0 berubah, 0 hilang), hasil akhir **INTACT**. Laporan: `/mnt/usb/case/report.pdf`.

### 7.5 Dump RAM & tool tidak tepercaya
![Dump RAM dan untrusted tools](Dokumentasi/05-memory-untrusted.png)

Dump RAM `collection/memory/mem.lime` berukuran 2,0 GB. `meta/untrusted_tools.txt` mencatat tool yang tidak tersedia di busybox sehingga memakai versi sistem: `ss`, `lastb`, `lastlog`, `lsof`, `systemctl`, `journalctl`, `find`, `dpkg-query`, `debsums`.

### 7.6 Contoh laporan (`report.pdf` kasus DEMO-01)
![Ringkasan laporan](Dokumentasi/06-report-ringkasan.png)
![Contoh temuan dengan bukti](Dokumentasi/07-report-temuan.png)
![Timeline UTC](Dokumentasi/08-report-timeline.png)

**Ringkasan (hal. 1):** integritas bukti **VERIFIED**; custody log 756 entri dengan hash chain utuh; 753 berkas di-hash ulang tanpa perubahan. Laporan memuat 24 temuan (21 high, 3 medium) beserta teknik MITRE ATT&CK, sedangkan 113 temuan kondisi bersih dipindahkan ke Lampiran D.

**Temuan dengan bukti (hal. 4):** setiap temuan mencantumkan lokasi, akun, teknik ATT&CK, berkas bukti beserta SHA-256 dari custody log, stempel waktu, dan alasan temuan ditandai. Contohnya login SSH sebagai root dari 198.51.100.250 setelah 15 percobaan gagal (F-008), serta cron yang menjalankan `/tmp/art-evil.sh` yang stempel waktunya terdeteksi dipalsukan (F-009).

**Timeline (hal. 10):** seluruh peristiwa diurutkan dalam UTC. mtime yang dipalsukan ditandai *CLAIMED - may be forged*, sedangkan ctime ditandai sebagai waktu perubahan yang paling mungkin sebenarnya.

## 8. Pembagian Modul

| Anggota | Modul | Folder | Materi yang perlu dikuasai |
|---|---|---|---|
| 1 | Collect | `m1_collect/` | order of volatility, alasan penulisan hanya ke disk eksternal, binary tepercaya, fungsi `run()` |
| 2 | Protect | `m2_protect/` | SHA-256, hash chain, alasan perubahan dapat terdeteksi, perintah `ingest` dan `verify` |
| 3 | Extract | `m3_extract/` | lokasi persistence, parsing cron/systemd/authorized_keys, parsing `auth.log`/`wtmp`/`btmp`/`lastlog`, korelasi `/proc`+`ss`+`lsof`, serta ekstraksi `.bash_history`/`.zsh_history` |
| 4 | Detect | `m4_detect/` | atime, mtime, ctime, crtime, aturan R1 sampai R7, false positive |
| 4 | Report | `m5_report/` | timeline UTC, bukti pada setiap temuan, banner integritas |
