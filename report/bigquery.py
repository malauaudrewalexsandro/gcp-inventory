"""Kirim LAPISAN DATA BERSIH (hasil report) ke BigQuery.

Berbeda dengan inventory/output/bigquery.py yang mengirim data MENTAH (semua kolom STRING, tanpa severity),
modul ini mengirim tabel yang siap dibaca dan dianalisis:

    findings     1 baris per temuan, sudah ada severity        cluster: severity, project_id, category
    projects     1 baris per project + jumlah temuan            cluster: project_id
    runs         1 baris per scan (kelengkapan, hash file)
    run_errors   1 baris per langkah pengumpulan yang gagal     cluster: project_id
    view latest_findings / latest_projects / daily_trend

Aturan penyimpanan:
- Semua tabel DIPARTISI per kolom run_date (tanggal run, WIB).
- Setiap run MENGGANTIKAN partisi tanggal yang sama (WRITE_TRUNCATE ke tabel$YYYYMMDD),
  sehingga menjalankan ulang di hari yang sama TIDAK menimbulkan duplikat.
  Konsekuensinya: kalau dalam satu hari dijalankan dua kali dengan SCOPE berbeda ke dataset yang sama,
  hasil run kedua menggantikan yang pertama. Pakai dataset terpisah untuk scope yang berbeda.
- Dataset harus sudah ada (dibuat sekali oleh admin). Tabel & view dibuat otomatis.

Izin yang dibutuhkan identitas yang menjalankan:
- roles/bigquery.dataEditor di dataset (buat/ganti tabel, hapus partisi, buat view)
- roles/bigquery.jobUser di project (load job & query DDL untuk view)
"""
from . import config

# =============================================================================
# Skema tabel: (nama_kolom, tipe BigQuery). Urutan mengikuti kolom CSV di report/config.py.
# =============================================================================
_RUN_COLS = [("run_id", "STRING"), ("run_ts", "TIMESTAMP"), ("run_date", "DATE"), ("source_system", "STRING")]

TABLES = {
    "findings": {
        "rows": "findings",
        "schema": _RUN_COLS + [(c, "STRING") for c in (
            "finding_id", "severity", "category", "level", "org_name", "folder_path",
            "project_id", "project_name", "object", "finding", "detail", "flags")],
        "cluster": ["severity", "project_id", "category"],
    },
    "projects": {
        "rows": "projects",
        "schema": _RUN_COLS + [
            ("org_name", "STRING"), ("folder_path", "STRING"), ("project_id", "STRING"), ("project_name", "STRING"),
            ("state", "STRING"), ("billing_enabled", "BOOL"), ("billing_account", "STRING"),
            ("cloudrun_count", "INT64"), ("service_accounts", "INT64"), ("user_managed_keys", "INT64"),
            ("api_keys", "INT64"), ("iam_bindings", "INT64"),
            ("findings_high", "INT64"), ("findings_medium", "INT64"), ("findings_low", "INT64")],
        "cluster": ["project_id"],
    },
    "runs": {
        "rows": "run",
        "schema": _RUN_COLS + [
            ("scope", "STRING"), ("tool_version", "STRING"), ("schema_version", "INT64"),
            ("completeness_status", "STRING"), ("projects_scanned", "INT64"), ("error_count", "INT64"),
            ("findings_total", "INT64"), ("findings_high", "INT64"), ("findings_medium", "INT64"),
            ("findings_low", "INT64"), ("service_accounts", "INT64"), ("user_managed_keys", "INT64"),
            ("api_keys", "INT64"), ("iam_bindings_scanned", "INT64"), ("inherited_iam_included", "BOOL"),
            ("extra_checks", "STRING"), ("source_sha256", "STRING"), ("findings_csv_sha256", "STRING"),
            ("projects_csv_sha256", "STRING")],
        "cluster": None,
    },
    "run_errors": {
        "rows": "run_errors",
        "schema": _RUN_COLS + [("project_id", "STRING"), ("step", "STRING"), ("error", "STRING")],
        "cluster": ["project_id"],
    },
}

# =============================================================================
# View siap pakai. "Terbaru" ditentukan dari tabel runs (bukan findings), supaya hari tanpa temuan
# tetap dianggap run terbaru dan view tidak menampilkan temuan lama.
# =============================================================================
VIEWS = {
    "latest_findings": (
        "SELECT * FROM `{ds}.findings` "
        "WHERE run_date = (SELECT MAX(run_date) FROM `{ds}.runs`)"),
    "latest_projects": (
        "SELECT * FROM `{ds}.projects` "
        "WHERE run_date = (SELECT MAX(run_date) FROM `{ds}.runs`)"),
    "daily_trend": (
        "SELECT r.run_date, ANY_VALUE(r.completeness_status) AS completeness_status, "
        "ANY_VALUE(r.projects_scanned) AS projects_scanned, "
        "COUNT(f.finding_id) AS findings_total, "
        "COUNTIF(f.severity = 'High') AS findings_high, "
        "COUNTIF(f.severity = 'Medium') AS findings_medium, "
        "COUNTIF(f.severity = 'Low') AS findings_low "
        "FROM `{ds}.runs` r LEFT JOIN `{ds}.findings` f ON f.run_date = r.run_date "
        "GROUP BY r.run_date"),
}


def to_value(value, bq_type):
    """Ubah nilai dari laporan ke tipe BigQuery. String kosong / None -> NULL (bukan "")."""
    if value is None or value == "":
        return None
    if bq_type == "INT64":
        return int(value)
    if bq_type == "BOOL":
        return value if isinstance(value, bool) else str(value).strip().lower() in ("true", "1", "yes")
    if bq_type == "DATE":
        return str(value)[:10]          # "2026-12-02T17:33:19+07:00" -> "2026-12-02"
    return str(value)                   # STRING dan TIMESTAMP (ISO 8601 dengan offset diterima BigQuery)


def to_row(row, schema):
    """Satu baris laporan -> dict siap load. source_system diisi otomatis seperti di CSV."""
    out = {}
    for name, bq_type in schema:
        v = config.SOURCE_SYSTEM if name == "source_system" else row.get(name)
        out[name] = to_value(v, bq_type)
    return out


def _rows_for(result, key):
    """Ambil daftar baris dari hasil pipeline.build_all; "run" berupa satu dict, dijadikan list."""
    rows = result[key]
    return [rows] if isinstance(rows, dict) else list(rows)


def _ensure_table(client, bigquery, table_id, spec):
    """Buat tabel (partisi per run_date, + clustering bila ada) jika belum ada. Tabel yang sudah ada tidak diubah."""
    table = bigquery.Table(table_id, schema=[bigquery.SchemaField(n, t) for n, t in spec["schema"]])
    table.time_partitioning = bigquery.TimePartitioning(type_=bigquery.TimePartitioningType.DAY, field="run_date")
    if spec["cluster"]:
        table.clustering_fields = spec["cluster"]
    client.create_table(table, exists_ok=True)


def publish(result, dataset, log=print):
    """Kirim hasil pipeline.build_all ke BigQuery.

    dataset: "project.dataset", mis. "prj-rnd-metrodata.security_inventory".
    log:     fungsi pencatat (print atau logger.info).
    Kembalikan dict {nama_tabel: jumlah_baris} untuk dicatat di log.
    """
    from google.cloud import bigquery

    proj, _, ds = dataset.partition(".")
    if not proj or not ds:
        raise ValueError("REPORT_BQ_DATASET harus berformat project.dataset")
    run_date = result["run"].get("run_date") or ""
    if len(run_date) != 10:
        raise ValueError(f"run_date tidak valid di hasil laporan: {run_date!r}")
    partition = run_date.replace("-", "")           # 2026-12-02 -> 20261202
    client = bigquery.Client(project=proj)

    counts = {}
    for name, spec in TABLES.items():
        table_id = f"{proj}.{ds}.{name}"
        _ensure_table(client, bigquery, table_id, spec)
        rows = [to_row(r, spec["schema"]) for r in _rows_for(result, spec["rows"])]
        target = f"{table_id}${partition}"          # partition decorator: hanya partisi tanggal ini
        if rows:
            cfg = bigquery.LoadJobConfig(
                schema=[bigquery.SchemaField(n, t) for n, t in spec["schema"]],
                write_disposition=bigquery.WriteDisposition.WRITE_TRUNCATE,   # ganti partisi hari ini
            )
            client.load_table_from_json(rows, target, job_config=cfg).result()
        else:
            # Tidak ada baris (mis. tidak ada temuan): kosongkan partisi hari ini supaya data run
            # sebelumnya di hari yang sama tidak tertinggal.
            client.delete_table(target, not_found_ok=True)
        counts[name] = len(rows)
        log(f"BigQuery (bersih): {table_id} partisi {run_date} = {len(rows)} baris")

    # View dibuat ulang setiap run supaya definisinya selalu sesuai versi kode.
    for name, sql in VIEWS.items():
        client.query(f"CREATE OR REPLACE VIEW `{proj}.{ds}.{name}` AS {sql.format(ds=f'{proj}.{ds}')}").result()
    log(f"BigQuery (bersih): view {', '.join(VIEWS)} diperbarui")
    return counts
