"""Ringkasan per scan (runs.csv), daftar langkah gagal (run_errors.csv), hash file, dan penulis CSV."""
import csv
import hashlib
import io
from collections import Counter

from . import config


def sha256_file(path):
    """Hash SHA-256 sebuah file, dicatat di runs.csv sebagai bukti integritas (file tidak diubah setelah dibuat)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def completeness(prow, errors):
    """Status kelengkapan scan untuk auditor.

    PARTIAL              : daftar project/folder itu sendiri mungkin tidak lengkap (error di langkah scope),
                           atau tidak ada project sama sekali.
    COMPLETE_WITH_ERRORS : semua project terlihat, tetapi sebagian pengecekan gagal dibaca.
    COMPLETE             : tidak ada error.
    """
    if not prow or any(str(e.get("step", "")).startswith("scope") for e in errors):
        return "PARTIAL"
    if errors:
        return "COMPLETE_WITH_ERRORS"
    return "COMPLETE"


def build_runs(data, meta, findings, prow, src_hash, f_hash, p_hash):
    """One row per scan. completeness_status tells an auditor whether the scan could see everything.

    Kembalikan (baris_runs, daftar_baris_run_errors).
    """
    errors = data.get("errors", []) or []
    run_ts = meta.get("run_date_wib", "") or ""
    sev = Counter(f["severity"] for f in findings)
    run_row = {
        "run_id": meta.get("run_id", ""), "run_ts": run_ts, "run_date": run_ts[:10], "scope": meta.get("scope", ""),
        "tool_version": meta.get("version", ""), "schema_version": meta.get("schema_version", ""),
        "completeness_status": completeness(prow, errors), "projects_scanned": len(prow), "error_count": len(errors),
        "findings_total": len(findings), "findings_high": sev["High"], "findings_medium": sev["Medium"],
        "findings_low": sev["Low"], "service_accounts": meta.get("service_accounts", ""),
        "user_managed_keys": meta.get("user_managed_keys", ""), "api_keys": meta.get("api_keys", ""),
        "iam_bindings_scanned": meta.get("iam_bindings", ""), "inherited_iam_included": config.INCLUDE_INHERITED,
        "extra_checks": ",".join(meta.get("extra_checks", []) or []), "source_sha256": src_hash,
        "findings_csv_sha256": f_hash, "projects_csv_sha256": p_hash}
    err_rows = [{"run_id": meta.get("run_id", ""), "run_ts": run_ts, "run_date": run_ts[:10], "project_id": e.get("project_id", ""),
                 "step": e.get("step", ""), "error": e.get("error", "")} for e in errors]
    return run_row, err_rows


def csv_text(cols, rows):
    """Isi CSV sebagai teks (kolom tetap, source_system diisi otomatis).

    Dipakai untuk menulis file DAN menghitung hash di memori, supaya hash di runs.csv selalu sama
    dengan isi file, baik laporan dibuat dari file maupun langsung di dalam Cloud Run Job.
    """
    buf = io.StringIO(newline="")
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows({**r, "source_system": config.SOURCE_SYSTEM} for r in rows)
    return buf.getvalue()


def sha256_text(text):
    """Hash SHA-256 dari teks (UTF-8), sama dengan hash file yang berisi teks tersebut."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_csv(path, cols, rows):
    """Tulis CSV dengan kolom tetap. Kolom source_system diisi otomatis. Tanpa BOM supaya aman untuk `bq load`."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        f.write(csv_text(cols, rows))
