"""GCP inventory v4, READ-ONLY.

Tidak ada create/update/delete ke resource yang diaudit.
Penulisan hanya ke hasil: file ke bucket Cloud Storage (atau ./out kalau --local),
dan (opsional, hanya jika BQ_DATASET di-set) baris ke dataset BigQuery yang ditentukan.

Cara jalan (dari folder root repo):
    python -m inventory --local --force

Struktur paket:
    config.py      konstanta & pengaturan dari environment variable
    state.py       state bersama selama satu run (client API, daftar error, CHECKS/SCOPE aktif)
    util.py        logging, pencatat error, format tanggal
    clients.py     pembuatan client Google Cloud
    flags.py       aturan flag untuk binding IAM
    collectors/    satu file per jenis data yang dikumpulkan
    output/        penyimpanan hasil (file JSON/CSV dan BigQuery)
    __main__.py    alur utama (argumen CLI, jadwal, orkestrasi)
"""
