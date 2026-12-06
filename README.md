# gcp-inventory (struktur modular)

Refactor dari `inventory.py` (v4) dan `to_csv.py` menjadi beberapa modul. **Perilaku dan output tidak berubah**:
sudah diuji regresi berdampingan dengan versi lama (lihat bagian *Pengujian*).

## Struktur

```
common/
  flags.py            katalog flag: severity & deskripsi (dipakai inventory dan report)

inventory/            pengumpul data (dulu inventory.py)
  __main__.py         alur utama: argumen CLI, cek jadwal, orkestrasi
  config.py           konstanta & environment variable
  state.py            state bersama satu run (client API, ERRORS, CHECKS/SCOPE aktif)
  util.py             logging, err(), iso()
  clients.py          pembuatan client Google Cloud
  flags.py            aturan flag binding IAM (fungsi murni)
  collectors/
    projects.py       daftar project (sesuai SCOPE) + billing
    hierarchy.py      nama org/folder per project + IAM warisan folder/org
    cloudrun.py       Cloud Run services & jobs
    iam.py            service account, user-managed key, IAM binding project
    roles.py          analisis isi permission role (deteksi role berbahaya / custom role)
    apikeys.py        API key & restriksinya
    orgpolicy.py      status organization policy efektif
    traffic.py        trafik API AI per credential & response code
  output/
    files.py          simpan JSON/CSV ke ./out atau bucket
    bigquery.py       tulis ke BigQuery (opsional)

report/               pembuat laporan (dulu to_csv.py)
  __main__.py         alur utama
  config.py           INCLUDE_INHERITED, SOURCE_SYSTEM, kolom CSV
  findings.py         inventory.json -> daftar temuan + ringkasan per project
  runs.py             runs.csv, run_errors.csv, hash file, penulis CSV
  excel.py            inventory_report.xlsx

tests/
  test_units.py       unit test logika murni (tanpa akses GCP)
  regression/         uji regresi versi lama vs baru dengan API Google palsu
```

### Pemetaan ke Panduan Audit

| Bagian Panduan Audit | File |
|---|---|
| Step 1 — trafik AI per credential | `inventory/collectors/traffic.py` |
| Step 2A — API key & restriksi | `inventory/collectors/apikeys.py` |
| Step 2B — user-managed SA key | `inventory/collectors/iam.py` |
| Bagian 2 poin 2 — Organization Policy | `inventory/collectors/orgpolicy.py` |
| Bagian 2 poin 3 — Active users & IAM roles | `inventory/collectors/iam.py`, `hierarchy.py`, `roles.py` |

## Cara menjalankan

Jalankan dari **folder root repo** (folder yang berisi `inventory/`, `report/`, `common/`).

| Dulu | Sekarang |
|---|---|
| `python inventory.py --local --force` | `python -m inventory --local --force` |
| `python to_csv.py` | `python -m report` |
| `python to_csv.py path/inventory.json` | `python -m report path/inventory.json` |

Semua argumen CLI dan environment variable **sama persis** dengan versi lama.

## Perubahan yang perlu dilakukan saat deploy

Dockerfile harus menyalin ketiga folder paket dan menjalankan modulnya, misalnya:

```dockerfile
COPY common/ ./common/
COPY inventory/ ./inventory/
COPY report/ ./report/
CMD ["python", "-m", "inventory"]
```

Sesuaikan dengan Dockerfile yang ada (base image, `WORKDIR`, `requirements.txt`). Setelah image baru
di-build, update Cloud Run Job ke image tersebut lalu **Execute sekali dengan override `FORCE=1`**
untuk memastikan job berjalan dan file muncul di bucket.

## Catatan desain

- **State bersama di `inventory/state.py`.** Client API, daftar error, dan CHECKS/SCOPE yang bisa berubah
  saat runtime disimpan di satu modul dan diakses sebagai `state.NAMA`. Ini menggantikan variabel `global`
  di versi lama tanpa mengubah perilaku.
- **Katalog flag di `common/flags.py`.** Severity tiap flag kini di satu tempat. Kalau menambah flag baru
  di inventory, daftarkan juga di sini; flag yang tidak terdaftar otomatis dianggap "Low" di laporan.
- **Logika spike dipisah jadi fungsi murni** (`to_hourly`, `summarize`, `detect_flags` di `traffic.py`)
  supaya bisa diuji dengan angka buatan tanpa mengirim request ke Gemini/Vertex AI.

## Pengujian

### Unit test (tanpa akses GCP, tanpa library google-cloud)

```bash
python -m unittest discover -s tests -v
```

Beberapa test sengaja mendokumentasikan **perilaku yang diketahui** sebagai temuan QA, misalnya burst trafik
yang hanya 1–2 jam, atau trafik tinggi yang konstan, tidak memicu flag SPIKE.

### Uji regresi (versi lama vs baru)

Butuh `openpyxl`. Taruh `inventory.py` dan `to_csv.py` versi lama di satu folder, lalu:

```bash
python tests/regression/run_regression.py /path/ke/folder_versi_lama
```

Script ini memakai API Google palsu (`tests/regression/fake_google.py`) dengan data yang mencakup semua jenis
flag dan error, menjalankan kedua versi di 10 skenario (default, scope, split, upload bucket, BigQuery, library
hilang, jadwal dilewati, tanpa BUCKET, env tambahan, faktor spike rendah), lalu membandingkan seluruh output
termasuk CSV dan isi Excel laporan (dengan `INCLUDE_INHERITED` False dan True).
Hasil yang diharapkan: `10/10 skenario identik`.

Jalankan ulang uji ini setiap kali kode diubah, untuk memastikan perubahan tidak menggeser hasil audit
tanpa disengaja. Kalau perubahan memang disengaja (mis. menambah flag baru), uji regresi akan menunjukkan
skenario mana yang berubah; periksa bahwa perbedaannya memang yang dimaksud.
