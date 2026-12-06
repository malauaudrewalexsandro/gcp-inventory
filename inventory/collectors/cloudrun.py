"""Inventaris Cloud Run: services (semua region sekaligus) dan jobs (dicek per region)."""
import json

from .. import config, state
from ..util import err, iso

# Jenis error yang membuat pengecekan region lain tidak ada gunanya (tidak ada akses, API mati,
# atau jaringan bermasalah). Kalau terjadi, loop region dihentikan supaya error tidak tercatat 40 kali.
_STOP_ERRORS = ("PermissionDenied", "Forbidden", "ServiceUnavailable", "DeadlineExceeded", "RetryError")


def list_run(pid):
    """Kembalikan daftar baris Cloud Run (kind = "service" atau "job") untuk satu project."""
    rows = []

    # --- Services: "locations/-" = wildcard, semua region dalam satu panggilan ---
    try:
        for s in state.RUN_SVC.list_services(parent=f"projects/{pid}/locations/-"):
            t = s.template   # template revisi = konfigurasi container yang sedang dipakai
            rows.append({
                "project_id": pid, "kind": "service",
                # name: projects/<p>/locations/<region>/services/<nama>
                "name": s.name.split("/")[-1], "location": s.name.split("/")[3],
                "uri": s.uri,
                "image": t.containers[0].image if t.containers else "",   # hanya container pertama
                "service_account": t.service_account,
                "ingress": s.ingress.name,                                 # siapa yang boleh mengakses
                "creator": s.creator,
                "create_time": iso(s.create_time), "update_time": iso(s.update_time),
                "labels": json.dumps(dict(s.labels)),
            })
    except Exception as e:
        err(pid, "run_services", e)

    # --- Jobs: API Jobs tidak mendukung wildcard region, jadi loop per region ---
    for region in config.RUN_REGIONS:
        try:
            for j in state.RUN_JOB.list_jobs(parent=f"projects/{pid}/locations/{region}"):
                t = j.template.template   # job -> template eksekusi -> template task (berisi container)
                rows.append({
                    "project_id": pid, "kind": "job",
                    "name": j.name.split("/")[-1], "location": region,
                    "uri": "",       # job tidak punya URL
                    "image": t.containers[0].image if t.containers else "",
                    "service_account": t.service_account,
                    "ingress": "",   # job tidak menerima trafik HTTP
                    "creator": j.creator,
                    "create_time": iso(j.create_time), "update_time": iso(j.update_time),
                    "labels": json.dumps(dict(j.labels)),
                })
        except Exception as e:
            if "LOCATION_POLICY_VIOLATED" in str(e):
                continue  # region dilarang/tidak tersedia: lanjut ke region berikut
            err(pid, f"run_jobs:{region}", e)
            if type(e).__name__ in _STOP_ERRORS:
                break
    return rows
