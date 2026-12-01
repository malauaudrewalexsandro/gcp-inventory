# GCP Inventory v4 (READ-ONLY)

Audit inventory dan keamanan Google Cloud. Hanya MEMBACA resource yang diaudit.
Penulisan hanya ke hasil: folder `out/` (--local), bucket Cloud Storage (mode job), dan (opsional) dataset BigQuery.

## Isi
- inventory.py : script utama
- to_csv.py    : inventory.json -> 1 CSV + 1 Excel rapi
- requirements.txt, Dockerfile, .dockerignore

## Yang baru di v4
1. **Scope**: `--scope organizations/ID` | `folders/ID` | `projects/ID` (boleh beberapa, pisah koma; atau env SCOPE).
   Folder ditelusuri rekursif. Tanpa scope = semua project yang terlihat oleh akun.
2. **Deteksi role admin lebih luas**: nama role berakhiran Admin/admin (compute.admin, storage.admin, bigquery.admin,
   compute.instanceAdmin.v1, dst) + 4 role IAM lama. Tambahan sendiri: env ADMIN_ROLES_EXTRA.
3. **Custom role**: isi izin tiap role dibaca. Role (bawaan atau custom) yang memuat izin berbahaya
   (`*.setIamPolicy`, `iam.serviceAccounts.actAs`, `getAccessToken`, `signBlob/signJwt`, `iam.serviceAccountKeys.create`,
   `iam.roles.create/update`, `orgpolicy.policy.set`, `*.projects.delete`) diberi flag `RISKY_PERMISSIONS`,
   walau namanya tidak mengandung "admin". Tambahan: env RISKY_PERMISSIONS_EXTRA. Dataset baru: `roles`.
4. **IAM warisan**: IAM di level folder dan organisasi (dataset `iam_hierarchy`), diwarisi semua project di bawahnya.
5. **Org Policy**: ditambah `iam.managed.disableServiceAccountKeyCreation` (versi managed), upload key, OS Login,
   public access prevention GCS, public IP Cloud SQL, dll (10 constraint). Tambahan: env ORG_CONSTRAINTS_EXTRA="nama:bool,nama2:list".
6. **BigQuery (opsional)**: `--bq-dataset project.dataset` (atau env BQ_DATASET). Tiap run di-APPEND (ada run_id, run_at, scope),
   tabel dibuat otomatis, dataset harus sudah ada. Semua kolom STRING kecuali run_at (TIMESTAMP). BELUM diuji ke BigQuery asli.

## Uji coba
    python -m venv .venv ; .venv\Scripts\Activate.ps1        (Windows)   |  source .venv/bin/activate (Linux/Cloud Shell)
    pip install -r requirements.txt
    gcloud auth application-default login
    gcloud auth application-default set-quota-project <project-id>
    python inventory.py --local --force --scope organizations/<ORG_ID>
    python to_csv.py

Hasil: out/YYYY/MM/DD/inventory.json, inventory_report.csv, inventory_report.xlsx

## Opsi
    --scope S        batasi cakupan (lihat di atas)
    --bq-dataset D   tulis juga ke BigQuery (project.dataset)
    --checks LIST    apikeys,orgpolicy,traffic,roles,hierarchy (default: semuanya)
    --local --force --limit N --no-audit --split

## Flag
IAM: PRIMITIVE_ROLE, ADMIN_ROLE, CUSTOM_ROLE (informasi), RISKY_PERMISSIONS, EXTERNAL_DOMAIN, PUBLIC, DELETED_MEMBER, SA_WITH_PRIMITIVE_ROLE
Key SA: USER_MANAGED_KEY, KEY_OLDER_THAN_90D, NO_EXPIRY
API key: UNRESTRICTED_API, NO_APP_RESTRICTION, EMPTY_APP_RESTRICTION (AI_API_ALLOWED = informasi)
Org Policy: NOT_ENFORCED | Trafik AI: HAS_429, SPIKE_200, SPIKE_429

## Role read-only yang dibutuhkan
Organization/folder: browser, resourcemanager.folderViewer, iam.securityReviewer, run.viewer, serviceusage.apiKeysViewer,
orgpolicy.policyViewer, monitoring.viewer, (cloudasset.viewer untuk rencana berikutnya). Billing account: billing.viewer.
Mode job: run.invoker pada job. BigQuery (jika dipakai): bigquery.dataEditor pada dataset + bigquery.jobUser pada project.
Jika scope menghasilkan 0 project dengan error "scope:list_projects/list_folders", role melihat project/folder belum ada.

## Perubahan (rapihin laporan)
- inventory.py: tiap project punya `org_id`, `org_name` (nama organisasi) dan `folder_path` (nama folder).
- to_csv.py: Excel jadi SATU sheet "Laporan Audit": banner + kartu ringkasan di atas, lalu blok per project
  (baris pita berisi nama project, project ID, org/folder, billing, jumlah resource, jumlah temuan; temuannya di bawahnya).
  Blok bisa dilipat lewat tombol 1/2 di kiri. Project tanpa temuan tetap muncul dengan tanda "bersih".
- CSV ramping untuk BigQuery: findings.csv (11 kolom) dan projects.csv (13 kolom). run_id, level, billing_account, state dibuang.
- Severity diatur di tabel FLAG_INFO di atas to_csv.py.
