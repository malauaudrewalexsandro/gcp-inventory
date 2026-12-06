"""Simpan hasil run sebagai file, ke ./out/YYYY/MM/DD (--local) atau ke bucket gs://BUCKET/YYYY/MM/DD."""
import csv
import io
import json
import os

from .. import config, state

# Folder out selalu di root project (sebelah folder inventory/ dan report/), tidak ikut folder terminal.
OUT_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "out"))
from ..util import log


def _write(path, data, content_type, local):
    """Tulis satu file. local=True -> ./out/<path>; local=False -> upload ke bucket."""
    if local:
        full = os.path.join(OUT_DIR, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(data)
    else:
        state.STORAGE.bucket(config.BUCKET).blob(path).upload_from_string(data, content_type=content_type)


def save(name, rows, fields, local):
    """Mode lama (--split): satu dataset menjadi dua file, <name>.json dan <name>.csv."""
    # CSV: nilai list digabung dengan ";" supaya muat di satu sel.
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    w.writerows([{k: (";".join(map(str, v)) if isinstance(v, list) else v) for k, v in r.items()} for r in rows])
    files = {
        f"{name}.json": (json.dumps(rows, indent=2, ensure_ascii=False, default=str), "application/json"),
        f"{name}.csv": (buf.getvalue(), "text/csv"),
    }
    for fn, (data, ctype) in files.items():
        path = f"{config.PREFIX}/{fn}"
        _write(path, data, ctype, local)
        log.info("tersimpan: %s (%d baris)", path, len(rows))


def save_summary(summary, local):
    """Mode lama (--split): ringkasan run sebagai summary.json."""
    data = json.dumps(summary, indent=2, ensure_ascii=False)
    path = f"{config.PREFIX}/summary.json"
    _write(path, data, "application/json", local)
    log.info("tersimpan: %s", path)


def save_single(summary, datasets, local):
    """Mode default: SATU file per run, inventory.json = {"meta": ringkasan, "projects": [...], "cloudrun": [...], ...}"""
    def unpack(rows):
        # labels disimpan sebagai string JSON saat pengumpulan; di file tunggal dijadikan objek supaya mudah dibaca.
        out = []
        for r in rows:
            r = dict(r)
            if isinstance(r.get("labels"), str):
                try:
                    r["labels"] = json.loads(r["labels"])
                except ValueError:
                    pass
            out.append(r)
        return out

    payload = {"meta": summary}
    payload.update({k: unpack(v) for k, v in datasets.items()})
    data = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    path = f"{config.PREFIX}/inventory.json"
    _write(path, data, "application/json", local)
    log.info("tersimpan: %s (%s)", path, ", ".join(f"{k}={len(v)}" for k, v in datasets.items()))
    # Teks yang sama persis dengan isi file dikembalikan, supaya laporan bisa dibuat langsung
    # di dalam run yang sama (lihat REPORT_BQ_DATASET di inventory/__main__.py).
    return data
