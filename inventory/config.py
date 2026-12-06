"""Konfigurasi statis. Semua nilai dibaca SEKALI dari environment variable saat modul ini di-import.

Nilai yang masih bisa diubah lewat argumen CLI saat runtime (CHECKS, SCOPE, BQ_DATASET)
disimpan di state.py; di sini hanya nilai default-nya.
"""
import os
import re
from datetime import datetime, timedelta, timezone

# =============================================================================
# Waktu & identitas run
# =============================================================================
WIB = timezone(timedelta(hours=7))          # semua waktu di laporan memakai WIB
NOW = datetime.now(WIB)                     # waktu mulai run; dipakai untuk umur key & nama folder output
PREFIX = NOW.strftime("%Y/%m/%d")           # folder output: YYYY/MM/DD
VERSION = "v4"                              # versi tool, dicatat di meta & BigQuery
RUN_ID = NOW.strftime("%Y%m%dT%H%M%S")      # ID unik per run, contoh 20261202T010000

# =============================================================================
# Output
# =============================================================================
BUCKET = os.environ.get("BUCKET", "")       # bucket tujuan file hasil (wajib kecuali --local)

# Batasi cakupan: "organizations/ID", "folders/ID" atau "projects/ID" (boleh beberapa, pisah koma).
# Kosong = semua project yang terlihat oleh identitas yang menjalankan script.
DEFAULT_SCOPE = os.environ.get("SCOPE", "")

# Format: project.dataset. Kosong = tidak menulis ke BigQuery.
DEFAULT_BQ_DATASET = os.environ.get("BQ_DATASET", "")

# =============================================================================
# Jadwal & performa
# =============================================================================
# Jalan hanya pada hari-Rabu ke-N dalam bulan (N = 1 untuk tgl 1-7, 3 untuk tgl 15-21, dst).
# Scheduler memicu tiap Rabu; script yang memutuskan lanjut atau lewat. Bypass: --force atau env FORCE=1.
RUN_WEEKS = {int(w) for w in os.environ.get("RUN_WEEKS", "1,3").split(",") if w.strip()}

# Jumlah project yang diproses bersamaan (thread pool).
WORKERS = int(os.environ.get("WORKERS", "8"))

# Region yang dicek untuk Cloud Run Jobs (API Jobs tidak mendukung wildcard region).
RUN_REGIONS = [
    r.strip() for r in os.environ.get(
        "RUN_REGIONS",
        "asia-southeast2,asia-southeast1,asia-east1,asia-east2,asia-northeast1,asia-northeast2,"
        "asia-northeast3,asia-south1,asia-south2,australia-southeast1,australia-southeast2,"
        "europe-central2,europe-north1,europe-southwest1,europe-west1,europe-west2,europe-west3,"
        "europe-west4,europe-west6,europe-west8,europe-west9,europe-west10,europe-west12,"
        "me-central1,me-central2,me-west1,northamerica-northeast1,northamerica-northeast2,"
        "southamerica-east1,southamerica-west1,us-central1,us-east1,us-east4,us-east5,"
        "us-south1,us-west1,us-west2,us-west3,us-west4,africa-south1",
    ).split(",") if r.strip()
]

# Pengecekan tambahan dari Panduan Audit Token AI. Matikan sebagian lewat env CHECKS, mis. CHECKS=apikeys,orgpolicy
DEFAULT_CHECKS = {
    c.strip() for c in os.environ.get("CHECKS", "apikeys,orgpolicy,traffic,roles,hierarchy").split(",") if c.strip()
}

# =============================================================================
# Aturan: Service Account key & domain
# =============================================================================
# Domain email yang dianggap "internal". User/group di luar daftar ini diberi flag EXTERNAL_DOMAIN.
ALLOWED_DOMAINS = {
    d.strip().lower()
    for d in os.environ.get("ALLOWED_DOMAINS", "mii.co.id,metrodata.co.id").split(",")
    if d.strip()
}
# Key yang lebih tua dari ini (hari) diberi flag KEY_OLDER_THAN_<N>D.
KEY_MAX_AGE_DAYS = int(os.environ.get("KEY_MAX_AGE_DAYS", "90"))

# =============================================================================
# Aturan: trafik API AI (Cloud Monitoring)
# =============================================================================
TRAFFIC_DAYS = int(os.environ.get("TRAFFIC_DAYS", "30"))                  # jendela waktu yang dibaca
SPIKE_FACTOR = float(os.environ.get("SPIKE_FACTOR", "5"))                 # puncak per jam >= N x rata-rata jam aktif
SPIKE_MIN_REQ_HOUR = float(os.environ.get("SPIKE_MIN_REQ_HOUR", "1000"))  # dan puncak minimal N request/jam
SPIKE_MIN_ACTIVE_HOURS = int(os.environ.get("SPIKE_MIN_ACTIVE_HOURS", "3"))  # minimal jam aktif untuk SPIKE
SPIKE_BASELINE = os.environ.get("SPIKE_BASELINE", "active")              # "active" = lama, "window" = bagi semua jam di jendela
AI_SERVICES = "generativelanguage.googleapis.com|aiplatform.googleapis.com"  # regex service AI yang dipantau

# =============================================================================
# Aturan: Organization Policy
# =============================================================================
# constraint: tipe ("bool" = enforce on/off, "list" = daftar nilai)
ORG_CONSTRAINTS = {
    "iam.disableServiceAccountKeyCreation": "bool",
    "iam.managed.disableServiceAccountKeyCreation": "bool",   # versi managed (menggantikan yang legacy)
    "iam.disableServiceAccountKeyUpload": "bool",
    "iam.allowedPolicyMemberDomains": "list",
    "iam.automaticIamGrantsForDefaultServiceAccounts": "bool",
    "compute.vmExternalIpAccess": "list",
    "compute.requireOsLogin": "bool",
    "storage.publicAccessPrevention": "bool",
    "sql.restrictPublicIp": "bool",
    "ainotebooks.restrictPublicIp": "bool",
}
# Tambahan lewat env: ORG_CONSTRAINTS_EXTRA="nama1:bool,nama2:list"
for _item in os.environ.get("ORG_CONSTRAINTS_EXTRA", "").split(","):
    if ":" in _item:
        _n, _t = _item.strip().split(":", 1)
        ORG_CONSTRAINTS[_n.strip()] = _t.strip() or "bool"

# =============================================================================
# Aturan: role IAM
# =============================================================================
# Role dasar (sangat luas). Binding dengan role ini diberi flag PRIMITIVE_ROLE.
PRIMITIVE_ROLES = {"roles/owner", "roles/editor", "roles/writer"}

# Role yang pasti dianggap admin. Bisa ditambah lewat env ADMIN_ROLES_EXTRA="roles/a,roles/b".
ADMIN_ROLES = {
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountKeyAdmin",
} | {r.strip() for r in os.environ.get("ADMIN_ROLES_EXTRA", "").split(",") if r.strip()}

# Role dianggap "admin" juga jika namanya berakhiran Admin / admin / admin.vN
# (mis. roles/compute.admin, roles/storage.admin, roles/bigquery.admin, roles/compute.instanceAdmin.v1,
# custom role bernama ...Admin)
ADMIN_NAME_RE = re.compile(r"admin(\.v\d+)?$", re.IGNORECASE)

# Izin yang berbahaya (eskalasi hak akses / kontrol identitas). Role apa pun (bawaan atau custom)
# yang memuat izin ini diberi flag RISKY_PERMISSIONS. Bisa ditambah lewat env RISKY_PERMISSIONS_EXTRA.
RISKY_PERMISSIONS = {
    "iam.serviceAccounts.actAs",
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccountKeys.create",
    "iam.roles.create",
    "iam.roles.update",
    "orgpolicy.policy.set",
    "resourcemanager.projects.delete",
    "resourcemanager.folders.delete",
} | {p.strip() for p in os.environ.get("RISKY_PERMISSIONS_EXTRA", "").split(",") if p.strip()}
# Izin yang berakhiran salah satu dari ini juga dianggap berbahaya (bisa mengubah akses ke resource).
RISKY_PERMISSION_SUFFIXES = (".setIamPolicy",)

# =============================================================================
# Kolom tiap dataset (urutan kolom di CSV mode --split dan di BigQuery)
# =============================================================================
PROJECT_FIELDS = ["project_id", "project_number", "display_name", "state", "parent",
                  "billing_account", "billing_enabled", "create_time", "labels", "org_id", "org_name", "folder_path"]
RUN_FIELDS = ["project_id", "kind", "name", "location", "uri", "image", "service_account",
              "ingress", "creator", "create_time", "update_time", "labels"]
SA_FIELDS = ["project_id", "email", "unique_id", "display_name", "disabled", "user_managed_key_count"]
KEY_FIELDS = ["project_id", "service_account", "key_id", "created", "expires", "age_days", "flags"]
IAM_FIELDS = ["project_id", "role", "member", "member_type", "has_condition", "flags"]
HIER_FIELDS = ["resource", "resource_type", "display_name", "role", "member", "member_type", "has_condition", "flags"]
ROLE_FIELDS = ["role", "role_type", "title", "permission_count", "risky_permissions", "flags"]
ERR_FIELDS = ["project_id", "step", "error"]
APIKEY_FIELDS = ["project_id", "key_uid", "display_name", "created", "allowed_apis", "app_restriction",
                 "allowed_ips", "allowed_referrers", "allowed_android_apps", "allowed_ios_bundles", "flags"]
ORGPOLICY_FIELDS = ["project_id", "constraint", "type", "status", "detail", "flags"]
TRAFFIC_FIELDS = ["project_id", "service", "method", "credential_id", "credential_type", "response_code",
                  "total_requests_est", "peak_req_per_hour", "avg_req_per_active_hour", "active_hours",
                  "peak_time", "window_days", "flags"]