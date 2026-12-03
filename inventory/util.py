"""Utilitas kecil yang dipakai di semua modul: logging, pencatat error, format tanggal."""
import logging

from . import state

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("inventory")


def err(project, step, e):
    """Catat kegagalan satu langkah tanpa menghentikan run.

    project: project_id terkait, atau "-" kalau bukan error per project.
    step:    nama langkah, mis. "billing", "run_jobs:asia-southeast2", "orgpolicy:<constraint>".
    e:       exception yang terjadi.
    """
    # Pesan dibuat satu baris dan dipotong 300 karakter supaya rapi di laporan.
    msg = f"{type(e).__name__}: {e}".replace("\n", " ")[:300]

    # Cloud Run API yang tidak aktif di sebuah project itu wajar (project tidak memakai Cloud Run),
    # jadi tidak dihitung sebagai error, hanya dicatat di log.
    if step.startswith("run_") and ("has not been used" in msg or "SERVICE_DISABLED" in msg or "is disabled" in msg):
        log.info("[%s] %s dilewati: API tidak aktif", project, step)
        return

    state.ERRORS.append({"project_id": project, "step": step, "error": msg})
    log.warning("[%s] %s gagal: %s", project, step, msg)


def iso(dt):
    """Ubah datetime menjadi string ISO. Nilai kosong / epoch (tahun <= 1970) menjadi string kosong."""
    try:
        return dt.isoformat() if dt and dt.year > 1970 else ""
    except Exception:
        return ""
