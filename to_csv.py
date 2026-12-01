"""Ubah inventory.json menjadi laporan SATU SHEET Excel + 2 CSV ramping siap BigQuery.

Pakai:  python to_csv.py                       (otomatis ambil inventory.json terbaru di out/)
        python to_csv.py path/inventory.json   (atau tunjuk file sendiri)

Hasil (di folder yang sama dengan inventory.json):
  inventory_report.xlsx : 1 sheet "Laporan Audit" (ringkasan di atas, lalu blok per project yang bisa dilipat)
  findings.csv          : 1 baris per temuan (bukti audit, siap `bq load`)
  projects.csv          : 1 baris per project (konteks + jumlah temuan)
"""
import csv, glob, json, os, sys
from collections import Counter, defaultdict

SEV_ORDER = {"Tinggi": 0, "Sedang": 1, "Rendah": 2}

# flag -> (severity, penjelasan singkat). Ubah di sini kalau Pak Tan mau menggeser tingkat risikonya.
FLAG_INFO = {
    "PUBLIC": ("Tinggi", "Dibuka untuk publik (allUsers/allAuthenticatedUsers)"),
    "SA_WITH_PRIMITIVE_ROLE": ("Tinggi", "Service account memegang role primitif"),
    "RISKY_PERMISSIONS": ("Tinggi", "Role memuat izin eskalasi hak akses"),
    "PRIMITIVE_ROLE": ("Sedang", "Role primitif (Owner/Editor/Writer)"),
    "ADMIN_ROLE": ("Sedang", "Role setara admin"),
    "EXTERNAL_DOMAIN": ("Sedang", "Member dari domain di luar daftar yang diizinkan"),
    "DELETED_MEMBER": ("Rendah", "Member sudah dihapus tapi binding masih ada"),
    "USER_MANAGED_KEY": ("Rendah", "Service account memakai key buatan sendiri"),
    "NO_EXPIRY": ("Sedang", "Key tanpa tanggal kedaluwarsa"),
    "UNRESTRICTED_API": ("Tinggi", "API key tanpa pembatasan API"),
    "NO_APP_RESTRICTION": ("Tinggi", "API key tanpa pembatasan aplikasi/IP/referrer"),
    "EMPTY_APP_RESTRICTION": ("Tinggi", "Pembatasan aplikasi API key ada tapi kosong"),
    "NOT_ENFORCED": ("Sedang", "Org policy belum di-enforce"),
    "HAS_429": ("Sedang", "Ada response 429 (kuota/limit terlampaui) pada API AI"),
    "SPIKE_200": ("Tinggi", "Lonjakan trafik API AI (sukses)"),
    "SPIKE_429": ("Tinggi", "Lonjakan trafik API AI (429)"),
}
INFO_ONLY = {"CUSTOM_ROLE", "AI_API_ALLOWED"}

FINDING_COLS = ["run_date", "severity", "category", "org_name", "folder_path", "project_id", "project_name",
                "object", "finding", "detail", "flags"]
PROJECT_COLS = ["run_date", "org_name", "folder_path", "project_id", "project_name", "billing_enabled",
                "cloudrun_count", "service_accounts", "user_managed_keys", "api_keys", "findings_high",
                "findings_medium", "findings_low"]


def flag_list(s):
    return [f for f in (s or "").split(";") if f]


def describe(flags):
    """-> (severity, kalimat temuan, flag mentah) atau None kalau tidak ada temuan."""
    sev, texts, raw = 9, [], []
    for f in flags:
        if f in INFO_ONLY:
            continue
        key = "KEY_OLDER" if f.startswith("KEY_OLDER_THAN_") else f
        if key == "KEY_OLDER":
            s, t = "Tinggi", "Key lebih tua dari batas umur (%s)" % f.replace("KEY_OLDER_THAN_", "")
        else:
            s, t = FLAG_INFO.get(f, ("Rendah", f))
        sev = min(sev, SEV_ORDER[s])
        texts.append(t)
        raw.append(f)
    if not raw:
        return None
    if "EXTERNAL_DOMAIN" in raw and len(raw) > 1:
        sev = 0  # domain luar + hak besar = Tinggi
    return [k for k, v in SEV_ORDER.items() if v == sev][0], "; ".join(texts), ";".join(raw)


def lst(v):
    return ", ".join(map(str, v)) if isinstance(v, list) else (v or "")


def build(data):
    meta = data.get("meta") or {}
    run_id, run_date = meta.get("run_id", ""), (meta.get("run_date_wib", "") or "")[:10]
    projects = {p["project_id"]: p for p in data.get("projects", [])}
    orgs = Counter(p.get("org_name") or p.get("org_id") or "" for p in projects.values())
    main_org = orgs.most_common(1)[0][0] if orgs else ""

    def ctx(pid):
        p = projects.get(pid, {})
        return {"org_name": p.get("org_name") or p.get("org_id") or "", "folder_path": p.get("folder_path", ""),
                "project_id": pid, "project_name": p.get("display_name", "")}

    findings = []

    def add(category, level, base, obj, d, detail):
        if not d:
            return
        sev, text, raw = d
        row = {"run_id": run_id, "run_date": run_date, "severity": sev, "category": category, "level": level,
               "object": obj, "finding": text, "detail": detail, "flags": raw}
        row.update(base)
        findings.append(row)

    risky_perm = {r["role"]: r.get("risky_permissions") or [] for r in data.get("roles", [])}

    for b in data.get("iam_bindings", []):
        det = b["role"] + (" | izin berisiko: " + lst(risky_perm.get(b["role"])) if risky_perm.get(b["role"]) else "")
        if b.get("has_condition"):
            det += " | kondisional"
        add("IAM", "Project", ctx(b["project_id"]), b["member"], describe(flag_list(b["flags"])), det)

    for h in data.get("iam_hierarchy", []):
        is_org = h["resource_type"] == "organization"
        base = {"org_name": main_org if not is_org else (h.get("display_name") or h["resource"]),
                "folder_path": "" if is_org else (h.get("display_name") or h["resource"]),
                "project_id": "", "project_name": "(semua project di bawahnya)"}
        det = h["role"] + (" | izin berisiko: " + lst(risky_perm.get(h["role"])) if risky_perm.get(h["role"]) else "")
        add("IAM Warisan", "Organisasi" if is_org else "Folder", base, h["member"],
            describe(flag_list(h["flags"])), det)

    for k in data.get("sa_keys", []):
        add("SA Key", "Project", ctx(k["project_id"]), k["service_account"], describe(flag_list(k["flags"])),
            "key %s | umur %s hari | dibuat %s" % (k["key_id"][:8], k.get("age_days", ""), (k.get("created") or "")[:10]))

    for a in data.get("api_keys", []):
        det = "API: %s | app: %s" % (lst(a.get("allowed_apis")) or "semua", a.get("app_restriction") or "tanpa batas")
        add("API Key", "Project", ctx(a["project_id"]), a.get("display_name") or a["key_uid"],
            describe(flag_list(a["flags"])), det)

    pol = defaultdict(list)
    for o in data.get("org_policies", []):
        if o.get("status") == "NOT_ENFORCED":
            pol[o["project_id"]].append(o["constraint"])
    for pid, cons in pol.items():  # satu baris per project, bukan satu per constraint
        add("Org Policy", "Project", ctx(pid), "%d constraint" % len(cons), describe(["NOT_ENFORCED"]), ", ".join(cons))

    for t in data.get("ai_traffic", []):
        if t.get("flags"):
            det = "%s | kode %s | puncak %s/jam | total ~%s (%s hari)" % (
                t.get("service"), t.get("response_code"), t.get("peak_req_per_hour"), t.get("total_requests_est"),
                t.get("window_days"))
            add("AI Traffic", "Project", ctx(t["project_id"]), t.get("credential_id") or "(tanpa credential)",
                describe(flag_list(t["flags"])), det)

    findings.sort(key=lambda r: (SEV_ORDER[r["severity"]], r["category"], r["project_id"], r["object"]))

    cnt = defaultdict(Counter)
    for f in findings:
        cnt[f["project_id"]][f["severity"]] += 1
    c_run, c_sa, c_key, c_api, c_iam = (Counter(r["project_id"] for r in data.get(n, []))
                                        for n in ("cloudrun", "service_accounts", "sa_keys", "api_keys", "iam_bindings"))
    prow = []
    for pid, p in projects.items():
        c = ctx(pid)
        prow.append({"run_id": run_id, "run_date": run_date, **c, "state": p.get("state", ""),
                     "billing_enabled": p.get("billing_enabled", ""), "billing_account": (p.get("billing_account") or "").replace("billingAccounts/", ""),
                     "cloudrun_count": c_run[pid], "service_accounts": c_sa[pid], "user_managed_keys": c_key[pid],
                     "api_keys": c_api[pid], "iam_bindings": c_iam[pid], "findings_high": cnt[pid]["Tinggi"],
                     "findings_medium": cnt[pid]["Sedang"], "findings_low": cnt[pid]["Rendah"]})
    prow.sort(key=lambda r: (-r["findings_high"], -r["findings_medium"], r["project_id"]))
    return meta, main_org, findings, prow


def write_csv(path, cols, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:  # tanpa BOM: aman untuk bq load
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def write_xlsx(path, data, meta, org, findings, prow):
    """SATU sheet: banner + ringkasan di atas, lalu blok per project (baris pita + temuan di bawahnya, bisa dilipat)."""
    import math
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.worksheet.properties import Outline

    FONT = "Calibri"
    NAVY, INK, MUTED = "1F3864", "263238", "78909C"
    fill = lambda c: PatternFill("solid", fgColor=c)
    SEV = {"Tinggi": ("C62828", "FDECEA"), "Sedang": ("B26A00", "FFF4DE"), "Rendah": ("2E7D32", "E8F5E9")}
    hair = Side(style="thin", color="E3E8EE")
    line = Border(bottom=hair)
    f = lambda **k: Font(name=FONT, size=k.pop("size", 10), color=k.pop("color", INK), **k)
    W = {"A": 10, "B": 14, "C": 36, "D": 46, "E": 58}
    COLS = ["A", "B", "C", "D", "E"]

    wb = Workbook()
    ws = wb.active
    ws.title = "Laporan Audit"
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.outlinePr = Outline(summaryBelow=False)
    for c, w in W.items():
        ws.column_dimensions[c].width = w

    def merged(row, text, font, bg=None, height=None, align="left", c1="A", c2="E"):
        ws.merge_cells(f"{c1}{row}:{c2}{row}")
        cell = ws[f"{c1}{row}"]
        cell.value, cell.font = text, font
        cell.alignment = Alignment(horizontal=align, vertical="center", wrap_text=True, indent=1 if align == "left" else 0)
        if bg:
            for col in COLS[COLS.index(c1):COLS.index(c2) + 1]:
                ws[f"{col}{row}"].fill = fill(bg)
        if height:
            ws.row_dimensions[row].height = height

    n = Counter(x["severity"] for x in findings)
    clean = sum(1 for r in prow if r["findings_high"] + r["findings_medium"] + r["findings_low"] == 0)
    run_dt = (meta.get("run_date_wib") or "")[:16].replace("T", " ")

    # --- banner
    merged(1, "Laporan Audit Keamanan Google Cloud", Font(name=FONT, size=18, bold=True, color="FFFFFF"), NAVY, 34)
    merged(2, f"{org or '-'}   |   dibuat {run_dt} WIB   |   cakupan: {meta.get('scope', '')}",
           Font(name=FONT, size=10, color="DCE6F5"), NAVY, 20)
    ws.row_dimensions[3].height = 8

    # --- kartu ringkasan (angka besar + label)
    cards = [("A", "B", "Tinggi", n["Tinggi"]), ("C", "C", "Sedang", n["Sedang"]), ("D", "D", "Rendah", n["Rendah"])]
    for c1, c2, sev, val in cards:
        fg, bg = SEV[sev]
        merged(4, val, Font(name=FONT, size=22, bold=True, color=fg), bg, 36, "center", c1, c2)
        merged(5, f"temuan {sev}", Font(name=FONT, size=10, bold=True, color=fg), bg, 18, "center", c1, c2)
    merged(4, len(prow), Font(name=FONT, size=22, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    errs = len(data.get("errors", []))
    tail = f"project diperiksa  |  {clean} bersih" + (f"  |  {errs} langkah gagal dibaca" if errs else "")
    merged(5, tail, Font(name=FONT, size=10, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    ws.row_dimensions[6].height = 10

    # --- header kolom
    HR = 7
    for col, h in zip(COLS, ["Severity", "Kategori", "Objek", "Temuan", "Detail"]):
        c = ws[f"{col}{HR}"]
        c.value, c.font, c.fill = h, Font(name=FONT, size=10, bold=True, color="FFFFFF"), fill("37474F")
        c.alignment = Alignment(vertical="center", horizontal="center" if col == "A" else "left", indent=0 if col == "A" else 1)
    ws.row_dimensions[HR].height = 22
    ws.freeze_panes = f"A{HR + 1}"

    def height(vals):
        lines = max(math.ceil(len(str(v or "")) * 1.05 / W[c]) for v, c in zip(vals, COLS[2:])) if vals else 1
        return max(18, 14 * lines + 5)

    def finding_row(row, x):
        fg, bg = SEV[x["severity"]]
        vals = [x["severity"], x["category"], x["object"], x["finding"], x["detail"]]
        for col, v in zip(COLS, vals):
            c = ws[f"{col}{row}"]
            c.value, c.border = v, line
            c.font = f(size=9, color=INK)
            c.alignment = Alignment(vertical="center", wrap_text=True, indent=0 if col == "A" else 1,
                                    horizontal="center" if col == "A" else "left")
        a = ws[f"A{row}"]
        a.fill, a.font = fill(bg), Font(name=FONT, size=9, bold=True, color=fg)
        ws.row_dimensions[row].height = height(vals[2:])
        ws.row_dimensions[row].outlineLevel = 1

    def band(row, title, sub, right):
        ws.merge_cells(f"A{row}:C{row}")
        ws.merge_cells(f"D{row}:E{row}")
        l, r = ws[f"A{row}"], ws[f"D{row}"]
        l.value, r.value = f"{title}\n{sub}" if sub else title, right
        l.font, r.font = f(size=11, bold=True, color=NAVY), f(size=9, color=MUTED)
        l.alignment = Alignment(vertical="center", wrap_text=True, indent=1)
        r.alignment = Alignment(vertical="center", horizontal="right", wrap_text=True, indent=1)
        for col in COLS:
            ws[f"{col}{row}"].fill = fill("EAF0FA")
            ws[f"{col}{row}"].border = Border(top=Side(style="medium", color="B6C7E3"))
        ws.row_dimensions[row].height = 38 if sub else 26

    by_proj = defaultdict(list)
    inherited = []
    for x in findings:
        (inherited if x["level"] != "Project" else by_proj[x["project_id"]]).append(x)

    row = HR + 1
    if inherited:
        band(row, "Organisasi & Folder (diwarisi semua project di bawahnya)", "",
             " · ".join(f"{k} {v}" for k, v in Counter(x["severity"] for x in inherited).items()))
        row += 1
        for x in inherited:
            finding_row(row, x)
            row += 1

    for p in prow:
        pid = p["project_id"]
        items = by_proj.get(pid, [])
        title = f"{p['project_name'] or pid}   ·   {pid}"
        place = " / ".join(x for x in (p["org_name"], p["folder_path"]) if x)
        bill = {True: "billing aktif", False: "billing nonaktif"}.get(p["billing_enabled"], "")
        sub = "  |  ".join(x for x in (place, bill) if x)
        inv = (f"Cloud Run {p['cloudrun_count']} · SA {p['service_accounts']} · SA key {p['user_managed_keys']}"
               f" · API key {p['api_keys']}")
        cnt = " · ".join(f"{k} {v}" for k, v in (("Tinggi", p["findings_high"]), ("Sedang", p["findings_medium"]),
                                                  ("Rendah", p["findings_low"])) if v) or "bersih ✓"
        band(row, title, sub, f"{inv}\n{cnt}")
        row += 1
        for x in items:
            finding_row(row, x)
            row += 1

    if errs:
        row += 1
        merged(row, f"Catatan: {errs} langkah pengumpulan data gagal (biasanya izin kurang). Detail ada di inventory.json bagian errors.",
               f(size=9, color=MUTED), None, 22)

    ws.page_setup.orientation, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = "landscape", 1, 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.print_title_rows = f"{HR}:{HR}"
    wb.save(path)


def main():
    if len(sys.argv) > 1:
        src = sys.argv[1]
    else:
        files = sorted(glob.glob("out/**/inventory.json", recursive=True), key=os.path.getmtime)
        if not files:
            sys.exit("inventory.json tidak ditemukan di out/")
        src = files[-1]
    data = json.load(open(src, encoding="utf-8"))
    meta, org, findings, prow = build(data)
    folder = os.path.dirname(src)
    write_csv(os.path.join(folder, "findings.csv"), FINDING_COLS, findings)
    write_csv(os.path.join(folder, "projects.csv"), PROJECT_COLS, prow)
    print(f"OK: findings.csv ({len(findings)} baris), projects.csv ({len(prow)} baris)")
    try:
        write_xlsx(os.path.join(folder, "inventory_report.xlsx"), data, meta, org, findings, prow)
        print("OK: inventory_report.xlsx")
    except ImportError:
        print("openpyxl belum ada. Jalankan: pip install openpyxl")


if __name__ == "__main__":
    main()
