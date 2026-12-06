"""Pengaturan laporan dan daftar kolom tiap CSV."""
import os

# Ubah ke True untuk ikut melaporkan IAM binding yang diwarisi dari level organisasi/folder.
INCLUDE_INHERITED = os.environ.get("INCLUDE_INHERITED", "0") == "1"

# Ditulis di setiap baris CSV supaya asal tiap record bisa ditelusuri.
SOURCE_SYSTEM = "gcp-inventory"

# Urutan severity (angka kecil = lebih parah). Dipakai untuk sorting dan memilih severity tertinggi.
SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# --- Kolom tiap CSV (urutan = urutan kolom di file) ---
FINDING_COLS = ["run_id", "run_ts", "run_date", "source_system", "finding_id", "severity", "category", "level", "org_name", "folder_path",
                "project_id", "project_name", "object", "finding", "detail", "flags"]
PROJECT_COLS = ["run_id", "run_ts", "run_date", "source_system", "org_name", "folder_path", "project_id", "project_name", "state",
                "billing_enabled", "billing_account", "cloudrun_count", "service_accounts", "user_managed_keys",
                "api_keys", "iam_bindings", "findings_high", "findings_medium", "findings_low"]
RUN_COLS = ["run_id", "run_ts", "run_date", "source_system", "scope", "tool_version", "schema_version", "completeness_status",
            "projects_scanned", "error_count", "findings_total", "findings_high", "findings_medium", "findings_low",
            "service_accounts", "user_managed_keys", "api_keys", "iam_bindings_scanned", "inherited_iam_included",
            "extra_checks", "source_sha256", "findings_csv_sha256", "projects_csv_sha256"]
RUN_ERR_COLS = ["run_id", "run_ts", "run_date", "source_system", "project_id", "step", "error"]
