"""Satu langkah lengkap pembuatan laporan dari isi inventory.json, tanpa menulis file apa pun.

Dipakai oleh dua jalur supaya hasilnya selalu sama:
- `python -m report`        : hasilnya ditulis ke CSV/Excel (dan opsional ke BigQuery).
- `python -m inventory`     : jika env REPORT_BQ_DATASET di-set, laporan langsung dibuat di dalam
                              Cloud Run Job dan dikirim ke BigQuery (lapisan data bersih).
"""
import hashlib
import json

from . import config
from .findings import build
from .runs import build_runs, csv_text, sha256_text


def build_all(data, src_bytes):
    """Bangun semua bahan laporan.

    data:      isi inventory.json yang sudah di-parse (dict).
    src_bytes: isi mentah inventory.json (bytes), untuk hash bukti integritas di runs.csv.

    Kembalikan dict berisi:
      meta, org, findings, projects, run (1 baris runs), run_errors,
      csv: {nama_file: isi_teks} untuk keempat CSV.
    """
    meta, org, findings, prow = build(data)

    # CSV temuan & project dibuat dulu karena hash-nya dicatat di baris runs.
    findings_csv = csv_text(config.FINDING_COLS, findings)
    projects_csv = csv_text(config.PROJECT_COLS, prow)
    run_row, err_rows = build_runs(data, meta, findings, prow, hashlib.sha256(src_bytes).hexdigest(),
                                   sha256_text(findings_csv), sha256_text(projects_csv))

    return {
        "meta": meta, "org": org, "findings": findings, "projects": prow,
        "run": run_row, "run_errors": err_rows,
        "csv": {
            "findings.csv": findings_csv,
            "projects.csv": projects_csv,
            "runs.csv": csv_text(config.RUN_COLS, [run_row]),
            "run_errors.csv": csv_text(config.RUN_ERR_COLS, err_rows),
        },
    }


def build_from_text(inventory_json_text):
    """Sama dengan build_all, tetapi menerima isi inventory.json sebagai teks (dipakai di dalam inventory)."""
    return build_all(json.loads(inventory_json_text), inventory_json_text.encode("utf-8"))
