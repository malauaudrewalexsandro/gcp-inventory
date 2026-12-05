"""Alur utama inventory: argumen CLI -> cek jadwal -> kumpulkan data -> ringkasan -> simpan.

Jalankan dari folder root repo:
    python -m inventory --local --force                 # tes lokal, tulis ke ./out
    python -m inventory --scope folders/123 --local     # batasi ke satu folder
    python -m inventory                                 # mode produksi (upload ke BUCKET)
"""
import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from . import config, state
from .clients import init_clients
from .collectors.apikeys import list_api_keys
from .collectors.cloudrun import list_run
from .collectors.hierarchy import enrich_hierarchy, hierarchy_iam
from .collectors.iam import audit_project
from .collectors.orgpolicy import check_org_policies
from .collectors.projects import get_billing, list_projects
from .collectors.roles import analyze_roles, apply_role_flags
from .collectors.traffic import ai_traffic
from .flags import has_risk
from .output.bigquery import write_bigquery
from .output.files import save, save_single, save_summary
from .util import err, log


def parse_args():
    """Argumen CLI. Semua opsional; nilai default diambil dari environment variable (lihat config.py)."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--scope", default=None,
                    help="batasi ke organizations/ID, folders/ID atau projects/ID (pisah koma). Kosong = semua yang terlihat")
    ap.add_argument("--bq-dataset", default=None, help="tulis juga ke BigQuery: project.dataset (atau env BQ_DATASET)")
    ap.add_argument("--checks", default=None,
                    help="pengecekan tambahan, pisah koma: apikeys,orgpolicy,traffic,roles,hierarchy (kosong = matikan semua)")
    ap.add_argument("--local", action="store_true", help="tulis ke ./out, tidak upload ke bucket")
    ap.add_argument("--no-audit", action="store_true", help="lewati audit SA/key/IAM")
    ap.add_argument("--limit", type=int, default=0, help="batasi jumlah project (untuk tes)")
    ap.add_argument("--force", action="store_true", help="abaikan pengecekan minggu ke-1/ke-3")
    ap.add_argument("--split", action="store_true", help="mode lama: banyak file JSON+CSV (atau env SPLIT=1)")
    return ap.parse_args()


def should_run(args):
    """True jika hari ini termasuk jadwal (Rabu minggu ke-N di RUN_WEEKS), atau dipaksa --force / FORCE=1."""
    force = args.force or os.environ.get("FORCE") == "1"
    week_of_month = (config.NOW.day - 1) // 7 + 1   # tgl 1-7 = minggu 1, 8-14 = minggu 2, dst.
    if not force and config.RUN_WEEKS and week_of_month not in config.RUN_WEEKS:
        log.info("Lewat: hari ini minggu ke-%d, jadwal hanya minggu %s. Pakai --force atau FORCE=1 untuk paksa.",
                 week_of_month, sorted(config.RUN_WEEKS))
        return False
    return True


def collect_per_project(projects, no_audit):
    """Jalankan semua pengecekan per project secara paralel (WORKERS thread). Kembalikan dict berisi list gabungan."""
    def work(p):
        # Satu worker memproses satu project dari awal sampai akhir, lalu mengambil project berikutnya.
        pid = p["project_id"]
        p["billing_account"], p["billing_enabled"] = get_billing(pid)
        run_rows = list_run(pid)
        audit = ([], [], []) if no_audit else audit_project(pid)
        extra = (
            list_api_keys(pid) if "apikeys" in state.CHECKS else [],
            check_org_policies(pid) if "orgpolicy" in state.CHECKS else [],
            ai_traffic(pid) if "traffic" in state.CHECKS else [],
        )
        return run_rows, audit, extra

    # ex.map menjaga urutan hasil sesuai urutan project, jadi output stabil antar run.
    with ThreadPoolExecutor(max_workers=config.WORKERS) as ex:
        results = list(ex.map(work, projects))

    # Gabungkan hasil semua project per jenis data.
    out = {k: [] for k in ("cloudrun", "service_accounts", "sa_keys", "iam_bindings",
                           "api_keys", "org_policies", "ai_traffic")}
    for run_rows, (sas, keys, bindings), (akeys, opols, traffic) in results:
        out["cloudrun"] += run_rows
        out["service_accounts"] += sas
        out["sa_keys"] += keys
        out["iam_bindings"] += bindings
        out["api_keys"] += akeys
        out["org_policies"] += opols
        out["ai_traffic"] += traffic
    return out


def build_summary(projects, data, hier_rows, role_rows, no_audit):
    """Ringkasan run (bagian "meta" di inventory.json). Angka errors diisi ulang di akhir run."""
    summary = {
        "schema_version": 3,
        "version": config.VERSION,
        "run_id": config.RUN_ID,
        "scope": state.SCOPE or "(semua yang terlihat)",
        "run_date_wib": config.NOW.isoformat(),
        "projects": len(projects),
        "cloudrun_items": len(data["cloudrun"]),
        "service_accounts": len(data["service_accounts"]),
        "user_managed_keys": len(data["sa_keys"]),
        "iam_bindings": len(data["iam_bindings"]),
        "flagged_iam_bindings": sum(1 for r in data["iam_bindings"] if has_risk(r["flags"])),
        "errors": 0,  # diisi ulang di akhir
        "audit_enabled": not no_audit,
        "extra_checks": sorted(state.CHECKS),
    }
    if "hierarchy" in state.CHECKS and not no_audit:
        summary["iam_hierarchy_bindings"] = len(hier_rows)
        summary["flagged_iam_hierarchy"] = sum(1 for r in hier_rows if has_risk(r["flags"]))
    if "roles" in state.CHECKS and not no_audit:
        summary["roles_analyzed"] = len(role_rows)
        summary["custom_roles"] = sum(1 for r in role_rows if r["role_type"] == "CUSTOM")
        summary["roles_with_risky_permissions"] = sum(1 for r in role_rows if "RISKY_PERMISSIONS" in r["flags"])
    if "apikeys" in state.CHECKS:
        summary["api_keys"] = len(data["api_keys"])
        risk = {"UNRESTRICTED_API", "NO_APP_RESTRICTION", "EMPTY_APP_RESTRICTION"}  # AI_API_ALLOWED hanya informasi
        summary["api_keys_flagged"] = sum(1 for r in data["api_keys"] if risk & set(r["flags"].split(";")))
    if "orgpolicy" in state.CHECKS:
        summary["org_policy_checks"] = len(data["org_policies"])
        summary["org_policy_not_enforced"] = sum(1 for r in data["org_policies"] if r["status"] == "NOT_ENFORCED")
    if "traffic" in state.CHECKS:
        summary["ai_traffic_series"] = len(data["ai_traffic"])
        summary["ai_traffic_flagged"] = sum(1 for r in data["ai_traffic"] if r["flags"])
    return summary


def build_datasets(projects, data, hier_rows, role_rows, no_audit):
    """Susun dataset yang akan disimpan, sesuai pengecekan yang aktif (urutan kunci = urutan di file output)."""
    datasets = {"projects": projects, "cloudrun": data["cloudrun"]}
    if not no_audit:
        datasets.update({"service_accounts": data["service_accounts"], "sa_keys": data["sa_keys"],
                         "iam_bindings": data["iam_bindings"]})
        if "hierarchy" in state.CHECKS:
            datasets["iam_hierarchy"] = hier_rows
        if "roles" in state.CHECKS:
            datasets["roles"] = role_rows
    if "apikeys" in state.CHECKS:
        datasets["api_keys"] = data["api_keys"]
    if "orgpolicy" in state.CHECKS:
        datasets["org_policies"] = data["org_policies"]
    if "traffic" in state.CHECKS:
        datasets["ai_traffic"] = data["ai_traffic"]
    return datasets


def save_split(projects, data, hier_rows, role_rows, summary, args):
    """Mode lama (--split / SPLIT=1): satu pasang file JSON+CSV per dataset, plus summary.json."""
    save("projects", projects, config.PROJECT_FIELDS, args.local)
    save("cloudrun", data["cloudrun"], config.RUN_FIELDS, args.local)
    if not args.no_audit:
        save("service_accounts", data["service_accounts"], config.SA_FIELDS, args.local)
        save("sa_keys", data["sa_keys"], config.KEY_FIELDS, args.local)
        save("iam_bindings", data["iam_bindings"], config.IAM_FIELDS, args.local)
        if "hierarchy" in state.CHECKS:
            save("iam_hierarchy", hier_rows, config.HIER_FIELDS, args.local)
        if "roles" in state.CHECKS:
            save("roles", role_rows, config.ROLE_FIELDS, args.local)
    if "apikeys" in state.CHECKS:
        save("api_keys", data["api_keys"], config.APIKEY_FIELDS, args.local)
    if "orgpolicy" in state.CHECKS:
        save("org_policies", data["org_policies"], config.ORGPOLICY_FIELDS, args.local)
    if "traffic" in state.CHECKS:
        save("ai_traffic", data["ai_traffic"], config.TRAFFIC_FIELDS, args.local)
    save("errors", state.ERRORS, config.ERR_FIELDS, args.local)
    save_summary(summary, args.local)


def main():
    args = parse_args()

    # --- 1. Cek jadwal & prasyarat ---
    if not should_run(args):
        return
    if not args.local and not config.BUCKET:
        sys.exit("env BUCKET belum di-set (atau pakai --local)")

    # --- 2. Terapkan argumen CLI yang menimpa environment variable ---
    if args.checks is not None:
        state.CHECKS = {c.strip() for c in args.checks.split(",") if c.strip()}
    if args.scope is not None:
        state.SCOPE = args.scope
    if args.bq_dataset is not None:
        state.BQ_DATASET = args.bq_dataset
    init_clients(need_storage=not args.local)
    if state.SCOPE:
        log.info("Scope: %s", state.SCOPE)

    # --- 3. Daftar project. Gagal atau kosong -> job ditandai gagal (exit 1) supaya alert menyala ---
    try:
        projects = list_projects(state.SCOPE)
    except Exception as e:
        log.error("Gagal list project: %s", e)
        sys.exit(1)
    if not projects:
        log.error("0 project terlihat: hak akses robot kemungkinan belum ada atau dicabut. Job ditandai gagal.")
        sys.exit(1)
    if args.limit:
        projects = projects[: args.limit]
    log.info("Project terlihat: %d", len(projects))
    enrich_hierarchy(projects)  # nama organisasi + path folder untuk tiap project

    # --- 4. Pengecekan per project (paralel) ---
    data = collect_per_project(projects, args.no_audit)

    # --- 5. IAM di level folder/org (diwarisi) dan analisis izin per role (menangkap custom role setara admin) ---
    hier_rows, role_rows = [], []
    if not args.no_audit:
        if "hierarchy" in state.CHECKS:
            hier_rows = hierarchy_iam(projects)
        if "roles" in state.CHECKS:
            roles_used = {b["role"] for b in data["iam_bindings"]} | {b["role"] for b in hier_rows}
            role_rows = analyze_roles(roles_used)
            apply_role_flags([data["iam_bindings"], hier_rows], role_rows)

    # --- 6. Ringkasan & dataset ---
    summary = build_summary(projects, data, hier_rows, role_rows, args.no_audit)
    datasets = build_datasets(projects, data, hier_rows, role_rows, args.no_audit)
    summary["errors"] = len(state.ERRORS)

    # --- 7. (Opsional) BigQuery, ditulis SEBELUM file supaya error BigQuery ikut tercatat di file ---
    if state.BQ_DATASET:
        try:
            write_bigquery(dict(datasets, errors=list(state.ERRORS)), summary)
        except Exception as e:
            err("-", "bigquery", e)
    datasets["errors"] = state.ERRORS
    summary["errors"] = len(state.ERRORS)

    # --- 8. Simpan file ---
    inventory_text = None
    if args.split or os.environ.get("SPLIT") == "1":
        save_split(projects, data, hier_rows, role_rows, summary, args)
    else:
        inventory_text = save_single(summary, datasets, args.local)  # default: SATU file per run
    # --- 9. (Opsional) Lapisan data BERSIH ke BigQuery: temuan ber-severity, partisi per tanggal ---
    publish_clean_layer(inventory_text)
    log.info("Selesai. error per-project: %d (lihat bagian errors). run_id=%s",
             len(state.ERRORS), config.RUN_ID)


def publish_clean_layer(inventory_text):
    """Jika env REPORT_BQ_DATASET di-set, buat laporan dari inventory.json run ini lalu kirim ke BigQuery.

    Dijalankan SETELAH file tersimpan, jadi bukti mentah tetap aman walau langkah ini gagal.
    Kalau gagal, job ditandai gagal (exit 1) supaya alert menyala.
    """
    dataset = os.environ.get("REPORT_BQ_DATASET", "")
    if not dataset:
        return
    if inventory_text is None:
        log.warning("REPORT_BQ_DATASET diabaikan: mode --split tidak menghasilkan inventory.json tunggal")
        return
    # Import di sini supaya paket report hanya dibutuhkan saat fitur ini dipakai.
    from report.bigquery import publish
    from report.pipeline import build_from_text
    try:
        publish(build_from_text(inventory_text), dataset, log=log.info)
    except Exception as e:
        log.error("Gagal kirim lapisan bersih ke BigQuery %s: %s: %s", dataset, type(e).__name__, e)
        sys.exit(1)


if __name__ == "__main__":
    main()
