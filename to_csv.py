"""Ubah inventory.json menjadi SATU file CSV (semua bagian digabung).
Pakai:  python to_csv.py                      (otomatis cari inventory.json terbaru di out/)
        python to_csv.py path/inventory.json  (atau tunjuk file sendiri)
Hasil : inventory_report.csv di folder yang sama dengan inventory.json
"""
import csv, glob, json, os, sys

COLS = ["bagian", "project_id", "nama", "jenis", "detail", "status", "flag", "tanggal"]

def j(*parts):
    return " | ".join(str(p) for p in parts if p not in ("", None, []))

def lst(v):
    return ",".join(v) if isinstance(v, list) else (v or "")

MAP = {
 "projects": lambda r: ("PROJECT", r["project_id"], r.get("display_name"), r.get("state"),
        j("parent=" + str(r.get("parent", "")), "billing=" + str(r.get("billing_account", ""))),
        "billing_aktif" if r.get("billing_enabled") is True else ("billing_nonaktif" if r.get("billing_enabled") is False else ""),
        "", r.get("create_time")),
 "cloudrun": lambda r: ("CLOUD RUN", r["project_id"], r.get("name"), r.get("kind"),
        j(r.get("location"), r.get("image"), "sa=" + str(r.get("service_account", ""))),
        r.get("ingress"), "", r.get("create_time")),
 "service_accounts": lambda r: ("SERVICE ACCOUNT", r["project_id"], r.get("email"), "service_account",
        j(r.get("display_name"), "user_managed_keys=" + str(r.get("user_managed_key_count", 0))),
        "DISABLED" if r.get("disabled") else "ACTIVE", "", ""),
 "sa_keys": lambda r: ("SA KEY", r["project_id"], r.get("service_account"), "user_managed_key",
        j("key_id=" + str(r.get("key_id", "")), "umur_hari=" + str(r.get("age_days", ""))),
        "", r.get("flags"), r.get("created")),
 "iam_bindings": lambda r: ("IAM", r["project_id"], r.get("member"), r.get("member_type"),
        r.get("role"), "kondisional" if r.get("has_condition") else "", r.get("flags"), ""),
 "iam_hierarchy": lambda r: ("IAM WARISAN", r.get("resource"), r.get("member"), r.get("member_type"),
        j(r.get("role"), r.get("resource_type"), r.get("display_name")),
        "kondisional" if r.get("has_condition") else "", r.get("flags"), ""),
 "roles": lambda r: ("ROLE", "", r.get("role"), r.get("role_type"),
        j(r.get("title"), "izin=" + str(r.get("permission_count", "")), "berisiko=" + lst(r.get("risky_permissions"))),
        "", r.get("flags"), ""),
 "api_keys": lambda r: ("API KEY", r["project_id"], r.get("display_name"), r.get("app_restriction"),
        j("apis=" + lst(r.get("allowed_apis")), "ips=" + lst(r.get("allowed_ips")), "referrers=" + lst(r.get("allowed_referrers"))),
        "", r.get("flags"), r.get("created")),
 "org_policies": lambda r: ("ORG POLICY", r["project_id"], r.get("constraint"), r.get("type"),
        r.get("detail"), r.get("status"), r.get("flags"), ""),
 "ai_traffic": lambda r: ("AI TRAFFIC", r["project_id"], j(r.get("service"), r.get("credential_id")),
        r.get("credential_type"),
        j("kode=" + str(r.get("response_code", "")), "total~" + str(r.get("total_requests_est", "")),
          "puncak/jam=" + str(r.get("peak_req_per_hour", "")), "window=" + str(r.get("window_days", "")) + "hari"),
        "", r.get("flags"), r.get("peak_time")),
 "errors": lambda r: ("ERROR", r.get("project_id"), r.get("step"), "error", r.get("error"), "", "", ""),
}
ORDER = ["projects", "cloudrun", "service_accounts", "sa_keys", "iam_bindings", "iam_hierarchy", "roles",
         "api_keys", "org_policies", "ai_traffic", "errors"]

def main():
    if len(sys.argv) > 1:
        src = sys.argv[1]
    else:
        files = sorted(glob.glob("out/**/inventory.json", recursive=True), key=os.path.getmtime)
        if not files:
            sys.exit("inventory.json tidak ditemukan di out/")
        src = files[-1]
    data = json.load(open(src, encoding="utf-8"))
    rows = []
    for k, v in (data.get("meta") or {}).items():
        if isinstance(v, (str, int, float, bool)):
            rows.append(["RINGKASAN", "", k, "", str(v), "", "", ""])
    for key in ORDER:
        for r in data.get(key, []):
            rows.append([("" if x is None else x) for x in MAP[key](r)])
    dst = os.path.join(os.path.dirname(src), "inventory_report.csv")
    with open(dst, "w", newline="", encoding="utf-8-sig") as f:  # utf-8-sig supaya Excel baca benar
        w = csv.writer(f)
        w.writerow(COLS)
        w.writerows(rows)
    print(f"OK: {dst} ({len(rows)} baris)")
    make_xlsx(data, rows, os.path.join(os.path.dirname(src), "inventory_report.xlsx"))


def make_xlsx(data, rows, dst):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        from openpyxl.utils import get_column_letter
    except ImportError:
        print("openpyxl belum ada. Jalankan: pip install openpyxl  lalu ulangi untuk membuat Excel rapi.")
        return
    head_fill = PatternFill("solid", fgColor="1F3864")
    warn_fill = PatternFill("solid", fgColor="FDE9E7")
    zebra = PatternFill("solid", fgColor="F5F7FA")
    thin = Side(style="thin", color="D0D5DD")
    box = Border(top=thin, bottom=thin, left=thin, right=thin)
    RISK = {"PRIMITIVE_ROLE", "ADMIN_ROLE", "EXTERNAL_DOMAIN", "PUBLIC", "DELETED_MEMBER", "SA_WITH_PRIMITIVE_ROLE",
            "UNRESTRICTED_API", "NO_APP_RESTRICTION", "EMPTY_APP_RESTRICTION", "NOT_ENFORCED", "HAS_429",
            "RISKY_PERMISSIONS", "ROLE_UNREADABLE"}

    def sheet(ws, header, body, flag_col=None):
        ws.append(header)
        for r in body:
            ws.append(["" if v is None else (", ".join(map(str, v)) if isinstance(v, list) else (json.dumps(v, ensure_ascii=False) if isinstance(v, dict) else v)) for v in r])
        for c in ws[1]:
            c.font = Font(name="Arial", bold=True, color="FFFFFF", size=10)
            c.fill = head_fill
            c.alignment = Alignment(vertical="center", wrap_text=True)
        ws.row_dimensions[1].height = 24
        for i, row in enumerate(ws.iter_rows(min_row=2), start=2):
            flagged = False
            if flag_col is not None:
                fv = str(row[flag_col].value or "")
                flagged = any(x in RISK or x.startswith("SPIKE_") or x.startswith("KEY_") for x in fv.split(";"))
            for c in row:
                c.font = Font(name="Arial", size=10)
                c.border = box
                c.alignment = Alignment(vertical="top", wrap_text=True)
                if flagged:
                    c.fill = warn_fill
                elif i % 2 == 0:
                    c.fill = zebra
        for idx, col in enumerate(ws.columns, start=1):
            width = max((len(str(c.value)) if c.value is not None else 0) for c in col)
            ws.column_dimensions[get_column_letter(idx)].width = min(max(12, width + 2), 60)
        ws.freeze_panes = "A2"
        if ws.max_row > 1:
            ws.auto_filter.ref = ws.dimensions

    wb = Workbook()
    ws = wb.active
    ws.title = "Ringkasan"
    ws.append(["Item", "Nilai"])
    for k, v in (data.get("meta") or {}).items():
        ws.append([k, v if isinstance(v, (str, int, float, bool)) else json.dumps(v, ensure_ascii=False)])
    for c in ws[1]:
        c.font = Font(name="Arial", bold=True, color="FFFFFF"); c.fill = head_fill
    for r in ws.iter_rows(min_row=2):
        for c in r:
            c.font = Font(name="Arial", size=10); c.alignment = Alignment(wrap_text=True, vertical="top")
    ws.column_dimensions["A"].width = 32; ws.column_dimensions["B"].width = 70

    sheet(wb.create_sheet("Semua Data"), COLS, rows, flag_col=6)
    names = {"projects": "Project", "cloudrun": "Cloud Run", "service_accounts": "Service Account", "sa_keys": "SA Key",
             "iam_bindings": "IAM", "iam_hierarchy": "IAM Warisan", "roles": "Role", "api_keys": "API Key", "org_policies": "Org Policy", "ai_traffic": "AI Traffic", "errors": "Error"}
    for key in ORDER:
        recs = data.get(key, [])
        if not recs:
            continue
        cols = [c for c in recs[0].keys() if c != "labels"] if key != "projects" else list(recs[0].keys())
        fcol = cols.index("flags") if "flags" in cols else None
        sheet(wb.create_sheet(names[key]), cols, [[r.get(c) for c in cols] for r in recs], flag_col=fcol)
    wb.save(dst)
    print(f"OK: {dst}")

main()
