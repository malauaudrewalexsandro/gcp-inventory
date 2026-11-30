# GCP Inventory (READ-ONLY)

Script audit inventory Google Cloud. Hanya MEMBACA. Tidak membuat, mengubah, atau menghapus resource.
Satu-satunya "tulis" adalah file hasil: ke folder `out/` (mode --local) atau ke bucket Cloud Storage (mode job).

## Isi
- inventory.py   : script utama
- to_csv.py      : ubah inventory.json menjadi 1 CSV + 1 Excel rapi
- requirements.txt

## Uji coba (cara tercepat: Cloud Shell, tanpa deploy, tanpa key)
1. Buka Cloud Shell (console.cloud.google.com, ikon >_ kanan atas), upload semua file ini ke home.
2. Jalankan:

    cd ~/gcp-inventory
    python3 -m venv .venv && source .venv/bin/activate
    pip install -q -r requirements.txt
    export PROJECT_ID=<project-yang-dipakai-Cloud-Shell>
    python inventory.py --local --force
    python to_csv.py

3. Hasil ada di out/YYYY/MM/DD/ : inventory.json, inventory_report.csv, inventory_report.xlsx
   (download lewat menu titik tiga di Cloud Shell -> Download).

Script memakai akun yang sedang login di Cloud Shell, jadi hanya project yang bisa dilihat akun itu yang masuk laporan.
Untuk cakupan seluruh organisasi, akun/robot perlu role read-only di level Organization.

## Opsi
    --local        tulis ke ./out (tanpa bucket)
    --force        abaikan aturan hanya minggu ke-1/ke-3
    --limit N      batasi N project (untuk tes cepat)
    --checks LIST  pilih pengecekan tambahan: apikeys,orgpolicy,traffic (default semuanya)
    --no-audit     lewati audit service account / key / IAM
    --split        mode lama: banyak file JSON+CSV

## Yang dicek
Project + billing, Cloud Run (service & job), Service Account, key user-managed (umur), IAM binding
(flag: role primitif, admin, domain eksternal, public, member terhapus), API Keys tanpa restriksi (isi key tidak diambil),
Org Policy kunci, trafik API AI 30 hari (generativelanguage/aiplatform; flag spike 200/429).

## Role read-only yang dibutuhkan (untuk cakupan organisasi)
Organization: roles/browser, roles/resourcemanager.folderViewer, roles/cloudasset.viewer, roles/iam.securityReviewer,
roles/run.viewer, roles/serviceusage.apiKeysViewer, roles/orgpolicy.policyViewer, roles/monitoring.viewer
Billing account: roles/billing.viewer
(Untuk mode job terjadwal: roles/run.invoker pada Cloud Run Job.)

## Mode terjadwal (sudah berjalan di prj-rnd-metrodata)
Cloud Run Job `gcp-inventory-job` (region asia-southeast2) dipicu Cloud Scheduler tiap Rabu 01:00 WIB;
script hanya berjalan di Rabu minggu ke-1 dan ke-3 tiap bulan. Hasil: JSON di bucket privat, folder tahun/bulan/hari.
Image dibangun dari Dockerfile + requirements.txt, disimpan di Artifact Registry. Service account ter-attach, tanpa JSON key.
