"""Trafik API AI per credential dan response code (Panduan Audit Step 1).

Sumber data: metrik bawaan serviceruntime.googleapis.com/api/request_count, dibaca lewat endpoint
PromQL Cloud Monitoring dengan resolusi per jam selama TRAFFIC_DAYS hari.

Logika perhitungan dipisah ke fungsi murni (to_hourly, summarize, detect_flags) supaya bisa
diuji dengan angka buatan tanpa mengirim request sungguhan ke Gemini/Vertex AI.
"""
import time
from datetime import datetime

from .. import config, state
from ..util import err


def build_query():
    """Query PromQL yang sama dengan Panduan Audit Step 1."""
    return (
        "sum by (project_id, service, method, credential_id, response_code) ("
        'rate(serviceruntime_googleapis_com:api_request_count{monitored_resource="consumed_api",'
        f'service=~"{config.AI_SERVICES}"}}[1h]))'
    )


def to_hourly(values):
    """Ubah nilai PromQL [(timestamp, "rate/detik"), ...] menjadi [(timestamp, request/jam), ...].

    Nilai NaN/Inf dibuang, dan jam tanpa trafik (nilai 0) tidak dihitung sebagai jam aktif.
    """
    vals = [(float(t), float(v)) for t, v in values if v not in ("NaN", "+Inf", "-Inf")]
    return [(t, v * 3600) for t, v in vals if v > 0]  # rate/detik x 3600 = perkiraan request/jam


def summarize(hourly):
    """Ringkas satu series: (total, waktu_puncak, puncak, rata_rata_per_jam_aktif)."""
    total = sum(v for _, v in hourly)
    peak_t, peak = max(hourly, key=lambda x: x[1])
    avg = total / len(hourly)   # rata-rata ikut menghitung jam puncaknya sendiri
    return total, peak_t, peak, avg


def detect_flags(code, active_hours, peak, avg, factor=None, min_req=None, min_hours=None):
    """Flag trafik untuk satu series.

    - HAS_429  : ada respons 429 (kuota/limit tertembus).
    - SPIKE_xxx: untuk kode 200/429, jika minimal 3 jam aktif, puncak >= factor x rata-rata,
                 dan puncak >= min_req request/jam.
    factor/min_req default dari config (SPIKE_FACTOR, SPIKE_MIN_REQ_HOUR).

    Catatan perilaku (sama dengan versi lama): burst yang hanya terjadi di 1-2 jam TIDAK
    menghasilkan SPIKE karena syarat minimal 3 jam aktif.
    """
    factor = config.SPIKE_FACTOR if factor is None else factor
    min_req = config.SPIKE_MIN_REQ_HOUR if min_req is None else min_req
    min_hours = config.SPIKE_MIN_ACTIVE_HOURS if min_hours is None else min_hours
    flags = []
    if code == "429":
        flags.append("HAS_429")
    if code in ("200", "429") and active_hours >= min_hours and peak >= factor * avg and peak >= min_req:
        flags.append(f"SPIKE_{code}")
    return flags


def ai_traffic(pid):
    """Trafik API AI per credential_id dan response_code (Cloud Monitoring PromQL, query_range per jam)."""
    from google.auth.transport.requests import AuthorizedSession
    rows = []
    # Jendela waktu dihitung mundur dari "sekarang", sehingga batas tiap jam mengikuti waktu run
    # (bukan jam dinding).
    end = time.time()
    try:
        resp = AuthorizedSession(state.ADC).get(
            f"https://monitoring.googleapis.com/v1/projects/{pid}/location/global/prometheus/api/v1/query_range",
            params={"query": build_query(), "start": end - config.TRAFFIC_DAYS * 86400, "end": end, "step": "3600s"},
            timeout=90,
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("status") != "success":
            raise RuntimeError(f"PromQL status={body.get('status')} {str(body)[:150]}")

        # Satu series = satu kombinasi (service, method, credential_id, response_code).
        for series in body.get("data", {}).get("result", []):
            m = series.get("metric", {})
            hourly = to_hourly(series.get("values", []))
            if not hourly:
                continue  # tidak ada trafik sama sekali di jendela waktu ini
            total, peak_t, peak, avg = summarize(hourly)
            code = str(m.get("response_code", ""))
            base = total / (config.TRAFFIC_DAYS * 24) if config.SPIKE_BASELINE == "window" else avg
            cred = m.get("credential_id", "")   # contoh: "apikey:<uid>" atau "serviceaccount:<id>"
            rows.append({
                "project_id": pid, "service": m.get("service", ""), "method": m.get("method", ""),
                "credential_id": cred, "credential_type": cred.split(":", 1)[0] if ":" in cred else "",
                "response_code": code, "total_requests_est": round(total), "peak_req_per_hour": round(peak),
                "avg_req_per_active_hour": round(avg), "active_hours": len(hourly),
                "peak_time": datetime.fromtimestamp(peak_t, config.WIB).isoformat(),
                "window_days": config.TRAFFIC_DAYS,
                "flags": ";".join(detect_flags(code, len(hourly), peak, base)),
            })
    except Exception as e:
        err(pid, "ai_traffic", e)
    return rows
