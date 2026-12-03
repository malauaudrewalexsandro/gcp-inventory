"""Tulis hasil run ke BigQuery (opsional, hanya jika BQ_DATASET di-set).

Setiap run DITAMBAHKAN (append), jadi tabel menyimpan riwayat per run.
Setiap baris diberi kolom run_id, run_at dan scope supaya bisa difilter per run.
"""
import json
from datetime import timezone

from .. import config, state
from ..util import err, log

# Nama dataset di output -> daftar kolomnya (sekaligus nama tabel di BigQuery).
_FIELDS_BY_NAME = {
    "projects": config.PROJECT_FIELDS, "cloudrun": config.RUN_FIELDS, "service_accounts": config.SA_FIELDS,
    "sa_keys": config.KEY_FIELDS, "iam_bindings": config.IAM_FIELDS, "iam_hierarchy": config.HIER_FIELDS,
    "roles": config.ROLE_FIELDS, "api_keys": config.APIKEY_FIELDS, "org_policies": config.ORGPOLICY_FIELDS,
    "ai_traffic": config.TRAFFIC_FIELDS, "errors": config.ERR_FIELDS,
}


def _bq_value(v):
    """Ubah nilai Python menjadi string untuk BigQuery (semua kolom bertipe STRING)."""
    if v is None:
        return None
    if isinstance(v, list):
        return ";".join(map(str, v))
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def write_bigquery(datasets, summary):
    """Tambahkan hasil run ke dataset BigQuery (APPEND, jadi ada riwayat per run). Tabel dibuat otomatis jika belum ada,
    datasetnya harus sudah ada. Semua kolom STRING kecuali run_at (TIMESTAMP); gunakan CAST saat query."""
    from google.cloud import bigquery

    proj, _, ds = state.BQ_DATASET.partition(".")
    if not proj or not ds:
        raise ValueError("BQ_DATASET harus berformat project.dataset")
    client = bigquery.Client(project=proj)
    run_at = config.NOW.astimezone(timezone.utc).isoformat()

    def load(table, schema_fields, rows):
        # Skema: 3 kolom identitas run + kolom dataset (semua STRING).
        schema = [bigquery.SchemaField("run_id", "STRING"), bigquery.SchemaField("run_at", "TIMESTAMP"),
                  bigquery.SchemaField("scope", "STRING")] + [bigquery.SchemaField(f, "STRING") for f in schema_fields]
        cfg = bigquery.LoadJobConfig(
            schema=schema,
            write_disposition=bigquery.WriteDisposition.WRITE_APPEND,              # tambah, jangan timpa
            create_disposition=bigquery.CreateDisposition.CREATE_IF_NEEDED,        # buat tabel jika belum ada
            schema_update_options=[bigquery.SchemaUpdateOption.ALLOW_FIELD_ADDITION],  # boleh tambah kolom baru
        )
        client.load_table_from_json(rows, f"{proj}.{ds}.{table}", job_config=cfg).result()
        log.info("BigQuery: %s.%s.%s (+%d baris)", proj, ds, table, len(rows))

    base = {"run_id": config.RUN_ID, "run_at": run_at, "scope": state.SCOPE}

    # Tabel "runs": satu baris ringkasan per run.
    try:
        load("runs", ["version", "summary_json"], [dict(base, version=config.VERSION,
                                                        summary_json=json.dumps(summary, ensure_ascii=False))])
    except Exception as e:
        err("-", "bigquery:runs", e)

    # Satu tabel per dataset. Dataset kosong dilewati. Gagal satu tabel tidak menghentikan yang lain.
    for name, rows in datasets.items():
        fields = _FIELDS_BY_NAME.get(name)
        if not fields or not rows:
            continue
        try:
            load(name, fields, [dict(base, **{k: _bq_value(r.get(k)) for k in fields}) for r in rows])
        except Exception as e:
            err("-", f"bigquery:{name}", e)
