# Linux Incident Response Kit

Proyek Akhir Digital Forensics (ET234712), Kelompok 9, Proyek 4: Linux Incident Response Kit.

## Anggota Kelompok 9
| No. | Nama | NRP |
|---:|---|---|
| 1 | Almendo Jekson Darwin Naftali Kambu | 5027221073 |
| 2 | M. Abhinaya Al Faruqi | 5027231011 |
| 3 | Revalina Erica P. | 5027241007 |
| 4 | Salsa Bil Ulla | 5027241052 |
| 5 | Raynard Carlent | 5027241109 |

## Deskripsi

Perangkat ini digunakan untuk menangani insiden pada server Linux yang diduga telah diretas. Permasalahan yang diselesaikan adalah: apa yang ditinggalkan penyerang pada server tersebut, dan bagaimana membuktikannya tanpa merusak atau mengubah barang bukti.

Perangkat ini bekerja dalam lima tahap:

1. **Pengumpulan bukti** dari server yang masih menyala tanpa menulis apa pun ke disk server tersebut. Hasil pengumpulan disimpan pada disk eksternal.
2. **Pengamanan bukti** menggunakan hash SHA-256 dan custody log yang saling terhubung (hash chain), sehingga setiap perubahan pada bukti atau log dapat terdeteksi.
3. **Ekstraksi bukti** menjadi catatan yang mudah dibaca, antara lain cron job, service systemd, SSH key, akun pengguna, dan konfigurasi shell.
4. **Deteksi hal mencurigakan**, yaitu mekanisme persistence (cara penyerang mempertahankan akses) serta file yang stempel waktunya dipalsukan (timestomping).
5. **Pelaporan** berupa satu timeline berbasis UTC dan berkas `report.pdf`, dengan setiap temuan disertai bukti dan nilai hash-nya.

Pada saat demo, tim lain akan menanam tiga teknik persistence (Atomic Red Team) pada mesin virtual (VM) kami, dan perangkat ini harus dapat menemukannya.

```
 VM yang diperiksa (live)     disk eksternal / disk kedua       laptop analisis
 ┌──────────────────┐ tulis  ┌──────────────────────┐ salin  ┌─────────────────────────────┐
 │ 1 COLLECT        │───────▶│ collection/          │───────▶│ 2 PROTECT  hash + custody   │
 │ collector.sh     │        │ + SHA256SUMS         │        │ 3 EXTRACT  persistence.json │
 └──────────────────┘        └──────────────────────┘        │ 4 DETECT   suspects.csv     │
                                                             │ 5 REPORT   report.pdf       │
                                                             └─────────────────────────────┘
```

| No | Modul | Berkas | Keluaran |
|----|-------|--------|----------|
| 1 | Collect | `m1_collect/collector.sh` | `collection/` (+ `SHA256SUMS`) |
| 2 | Protect | `m2_protect/custody.py` | `custody.jsonl` (hash chain, hanya dapat ditambah) |
| 3 | Extract | `m3_extract/persistence_parser.py` | `persistence.json` |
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
3. Salin perangkat ke disk tersebut dengan `sudo cp -r linux-ir-kit /mnt/usb/`. Apabila tersedia, letakkan peralatan tepercaya pada `/mnt/usb/toolkit/busybox` dan `/mnt/usb/toolkit/bin/{avml,debugfs}`.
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

## 5. Pengujian

```bash
python3 tests/test_unit.py                 # offline, tanpa VM: 23 pengecekan (seluruh aturan dan parsing log)
sudo tests/test_e2e.sh /mnt/usb            # pada VM latihan: tanam, kumpulkan, analisis, verifikasi hasil
```

## 6. Status Pengujian

Telah diuji pada lingkungan sandbox (Ubuntu 24.04, root): collector (tanpa avml, busybox, dan debugfs), custody chain beserta deteksi manipulasi, parser, aturan detektor R2 sampai R4 dan R7 pada berkas nyata, pembuatan PDF, pengujian unit untuk seluruh aturan (R1 sampai R7) pada data sintetis, serta pengujian end-to-end dengan delapan trik yang ditanam.

**Belum diuji pada lingkungan tersebut dan perlu diperiksa pada VM sendiri:**

* Dump RAM menggunakan `avml` (memerlukan root dan ruang kosong pada disk eksternal sebesar kurang lebih ukuran RAM).
* `debugfs` crtime pada root ext4 yang sesungguhnya, serta birth time dari `find -printf %B@` (memerlukan findutils 4.9 atau lebih baru, yaitu Ubuntu 22.04 ke atas).
* `busybox` statis yang sesungguhnya. Opsi `ps` dan `cp` dapat berbeda. Apabila terjadi perbedaan, collector menggunakan peralatan sistem dan mencatatnya pada `meta/untrusted_tools.txt`.
* Keluaran `debsums -c` pada image yang digunakan, serta `systemctl` pada sistem dengan systemd yang berjalan.
* Apabila tim penguji menggunakan Atomic test selain yang tersedia pada `plant_tricks.sh`, tambahkan pola baru pada `PATTERNS` di berkas `persistence_parser.py`.

## 7. Pembagian Modul

| Anggota | Modul | Folder | Materi yang perlu dikuasai |
|---|---|---|---|
| 1 | Collect | `m1_collect/` | order of volatility, alasan penulisan hanya ke disk eksternal, binary tepercaya, fungsi `run()` |
| 2 | Protect | `m2_protect/` | SHA-256, hash chain, alasan perubahan dapat terdeteksi, perintah `ingest` dan `verify` |
| 3 | Extract | `m3_extract/` | lokasi persistence, cara parsing baris cron, systemd, dan authorized_keys |
| 4 | Detect | `m4_detect/` | atime, mtime, ctime, crtime, aturan R1 sampai R7, false positive |
| 5 | Report | `m5_report/` | timeline UTC, bukti pada setiap temuan, banner integritas |
