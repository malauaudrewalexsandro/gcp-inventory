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

## Persiapan lingkungan (venv)

Semua perintah dijalankan di dalam **virtual environment (venv)** supaya library proyek tidak bercampur
dengan Python global. Folder `.venv` dibuat sekali per mesin dan **tidak di-commit** ke Git.

### 1. Buat venv (sekali saja)

Windows (PowerShell), dari folder root repo:

```powershell
python -m venv .venv
```

Linux / macOS / Cloud Shell:

```bash
python3 -m venv .venv
```

### 2. Aktifkan venv (setiap membuka terminal baru)

| Sistem | Perintah |
|---|---|
| Windows PowerShell | `.\.venv\Scripts\Activate.ps1` |
| Windows CMD | `.venv\Scripts\activate.bat` |
| Linux / macOS / Cloud Shell | `source .venv/bin/activate` |

Kalau berhasil, prompt diawali `(.venv)`. Untuk keluar dari venv: `deactivate`.

Jika PowerShell menolak dengan pesan *running scripts is disabled*, jalankan sekali:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 3. Pasang library

```bash
pip install -r requirements.txt
pip install "python-dotenv[cli]"   # hanya untuk lokal: membaca file .env
```

`python-dotenv` tidak dibutuhkan di Cloud Run Job, karena di sana nilai env diatur di konfigurasi job.

### 4. Isi file `.env` (lokal saja)

Buat `.env` di folder root repo (sejajar dengan `inventory/`). Contoh untuk lab:

```env
SCOPE=projects/<project-id>
BUCKET=<bucket-milik-sendiri>
BQ_DATASET=<project>.<dataset_mentah>
REPORT_BQ_DATASET=<project>.<dataset_bersih>
ALLOWED_DOMAINS=mii.co.id,metrodata.co.id
```

Selalu isi `SCOPE` saat menjalankan dari laptop. Tanpa `SCOPE`, script membaca **semua** project yang
terlihat oleh akunmu, termasuk project di luar lingkup uji.

### 5. Login (Application Default Credentials)

Script memakai ADC. Jangan mengunduh key JSON service account. Pakai impersonation:

```bash
gcloud auth application-default login --impersonate-service-account=<sa>@<project>.iam.gserviceaccount.com
```

Akunmu butuh role **Service Account Token Creator** pada SA tersebut. Pastikan API yang dipakai
(Resource Manager, Cloud Run, IAM, API Keys, Org Policy, Monitoring, BigQuery) aktif di *quota project* ADC.

### 6. Pastikan `.gitignore` berisi

```
.venv/
.env
out/
__pycache__/
```

## Cara menjalankan

Jalankan dari **folder root repo** (folder yang berisi `inventory/`, `report/`, `common/`), dengan venv aktif.

Windows: `dotenv run` dari Python global tidak melihat library di venv. Panggil Python milik venv secara langsung:

```powershell
dotenv run -- .\.venv\Scripts\python.exe -m inventory --local --force
.\.venv\Scripts\python.exe -m report
```

Linux / Cloud Shell (venv aktif):

```bash
dotenv run -- python -m inventory --local --force
python -m report
```

| Dulu | Sekarang |
|---|---|
| `python inventory.py --local --force` | `python -m inventory --local --force` |
| `python to_csv.py` | `python -m report` |
| `python to_csv.py path/inventory.json` | `python -m report path/inventory.json` |

Setiap run memiliki `run_id` yang tercatat di metadata hasil. ID yang sama ditampilkan pada log
`Selesai` paling akhir, misalnya `run_id=20261205T133324`, untuk memudahkan pencarian run terkait.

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

## Masalah umum di lokal

| Gejala | Penyebab & solusi |
|---|---|
| `ModuleNotFoundError: No module named 'google'` | venv belum aktif, atau `dotenv run` memakai Python global. Aktifkan venv, atau pakai `.\.venv\Scripts\python.exe`. |
| `No module named inventory` | Perintah tidak dijalankan dari folder root repo. |
| Nilai di `.env` tidak terbaca | Jalankan lewat `dotenv run -- …`. Python biasa tidak membaca `.env` dengan sendirinya. |
| `DefaultCredentialsError` | ADC belum dibuat. Jalankan perintah login di langkah 5. |
| `SERVICE_DISABLED` / `has not been used in project` | API belum aktif di quota project ADC. Aktifkan API tersebut, atau set quota project yang benar dengan `gcloud auth application-default set-quota-project <project>`. |
| `python3` tidak dikenal di Windows | Di Windows pakai `python` atau `py`. |

## Pengujian

### Unit test (tanpa akses GCP, tanpa library google-cloud)

Dengan venv aktif:

```bash
python -m unittest discover -s tests -v
```

Windows tanpa mengaktifkan venv: `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`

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