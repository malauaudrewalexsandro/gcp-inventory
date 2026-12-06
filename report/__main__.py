"""Alur utama pembuat laporan: baca inventory.json -> temuan -> 4 CSV -> Excel -> (opsional) BigQuery.

Contoh:
    python -m report                                         # inventory.json terbaru di out/
    python -m report out/2026/12/02/inventory.json           # file tertentu
    python -m report --bq-dataset prj-x.security_inventory   # sekaligus kirim lapisan bersih ke BigQuery
    (atau set env REPORT_BQ_DATASET=prj-x.security_inventory)
"""
import argparse
import glob
import json
import os
import sys

from .excel import write_xlsx
from .pipeline import build_all

# Folder out selalu di root project, tidak ikut folder terminal.
OUT_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "out"))


def parse_args():
    ap = argparse.ArgumentParser(prog="python -m report")
    ap.add_argument("source", nargs="?", default=None,
                    help="path inventory.json (default: file terbaru di out/)")
    ap.add_argument("--bq-dataset", default=os.environ.get("REPORT_BQ_DATASET", ""),
                    help="kirim lapisan data bersih ke BigQuery: project.dataset (atau env REPORT_BQ_DATASET)")
    return ap.parse_args()


def find_source(arg):
    """Path inventory.json: dari argumen, atau file terbaru di out/ (hasil mode --local)."""
    if arg:
        return arg
    files = sorted(glob.glob(os.path.join(OUT_DIR, "**", "inventory.json"), recursive=True), key=os.path.getmtime)
    if not files:
        sys.exit("inventory.json not found in out/")
    return files[-1]


def main():
    args = parse_args()
    src = find_source(args.source)
    with open(src, "rb") as f:
        raw = f.read()                       # bytes mentah, untuk hash bukti integritas
    data = json.loads(raw.decode("utf-8"))
    result = build_all(data, raw)
    folder = os.path.dirname(src)

    # --- 4 CSV (isi & hash sudah dihitung di pipeline, jadi hash di runs.csv pasti cocok dengan file) ---
    for name, text in result["csv"].items():
        with open(os.path.join(folder, name), "w", newline="", encoding="utf-8") as f:
            f.write(text)
    print(f"OK: findings.csv ({len(result['findings'])} rows), projects.csv ({len(result['projects'])} rows), "
          f"runs.csv (1 row), run_errors.csv ({len(result['run_errors'])} rows)")
    print(f"Scan completeness: {result['run']['completeness_status']}")

    # --- Excel (opsional: dilewati jika openpyxl belum terpasang) ---
    try:
        write_xlsx(os.path.join(folder, "inventory_report.xlsx"), data,
                   result["meta"], result["org"], result["findings"], result["projects"])
        print("OK: inventory_report.xlsx")
    except ImportError:
        print("openpyxl is missing. Run: pip install openpyxl")

    # --- BigQuery lapisan bersih (opsional) ---
    if args.bq_dataset:
        from .bigquery import publish
        try:
            publish(result, args.bq_dataset)
        except Exception as e:
            sys.exit(f"Gagal kirim ke BigQuery {args.bq_dataset}: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
