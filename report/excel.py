"""Pembuatan inventory_report.xlsx: SATU sheet berisi banner + ringkasan di atas,
lalu blok per project (baris judul + temuan di bawahnya, bisa dilipat/collapse)."""
import math
from collections import Counter, defaultdict

# --- Gaya visual ---
FONT = "Calibri"
NAVY, INK, MUTED = "1F3864", "263238", "78909C"
# severity -> (warna teks, warna latar)
SEV_COLORS = {"High": ("C62828", "FDECEA"), "Medium": ("B26A00", "FFF4DE"), "Low": ("2E7D32", "E8F5E9")}
# Lebar kolom A-E: Severity, Category, Object, Finding, Detail
WIDTHS = {"A": 10, "B": 24, "C": 36, "D": 46, "E": 58}
COLS = ["A", "B", "C", "D", "E"]
HEADER_ROW = 7   # baris header tabel; baris 1-6 untuk banner dan kartu ringkasan


def write_xlsx(path, data, meta, org, findings, prow):
    """ONE sheet: banner + summary on top, then per-project blocks (band row + findings below, collapsible)."""
    # openpyxl di-import di sini supaya CSV tetap bisa dibuat walau openpyxl belum terpasang.
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.worksheet.properties import Outline

    fill = lambda c: PatternFill("solid", fgColor=c)
    hair = Side(style="thin", color="E3E8EE")
    line = Border(bottom=hair)
    f = lambda **k: Font(name=FONT, size=k.pop("size", 10), color=k.pop("color", INK), **k)

    wb = Workbook()
    ws = wb.active
    ws.title = "Audit Report"
    ws.sheet_view.showGridLines = False
    ws.sheet_properties.outlinePr = Outline(summaryBelow=False)   # tombol collapse di baris judul (atas)
    for c, w in WIDTHS.items():
        ws.column_dimensions[c].width = w

    def merged(row, text, font, bg=None, height=None, align="left", c1="A", c2="E"):
        """Gabungkan sel c1:c2 di satu baris, isi teks, dan beri warna latar."""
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

    # --- Baris 1-2: banner judul ---
    merged(1, "Google Cloud Security Audit Report", Font(name=FONT, size=18, bold=True, color="FFFFFF"), NAVY, 34)
    merged(2, f"{org or '-'}   |   generated {run_dt} WIB   |   scope: {meta.get('scope', '')}",
           Font(name=FONT, size=10, color="DCE6F5"), NAVY, 20)
    ws.row_dimensions[3].height = 8

    # --- Baris 4-5: kartu ringkasan (angka besar + label) per severity, dan jumlah project ---
    cards = [("A", "B", "High", n["High"]), ("C", "C", "Medium", n["Medium"]), ("D", "D", "Low", n["Low"])]
    for c1, c2, sev, val in cards:
        fg, bg = SEV_COLORS[sev]
        merged(4, val, Font(name=FONT, size=22, bold=True, color=fg), bg, 36, "center", c1, c2)
        merged(5, f"{sev} findings", Font(name=FONT, size=10, bold=True, color=fg), bg, 18, "center", c1, c2)
    merged(4, len(prow), Font(name=FONT, size=22, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    errs = len(data.get("errors", []))
    tail = f"projects reviewed  |  {clean} clean" + (f"  |  {errs} steps failed" if errs else "")
    merged(5, tail, Font(name=FONT, size=10, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    ws.row_dimensions[6].height = 10

    # --- Baris 7: header kolom tabel (dibekukan saat scroll) ---
    for col, h in zip(COLS, ["Severity", "Category", "Object", "Finding", "Detail"]):
        c = ws[f"{col}{HEADER_ROW}"]
        c.value, c.font, c.fill = h, Font(name=FONT, size=10, bold=True, color="FFFFFF"), fill("37474F")
        c.alignment = Alignment(vertical="center", horizontal="center" if col == "A" else "left", indent=0 if col == "A" else 1)
    ws.row_dimensions[HEADER_ROW].height = 22
    ws.freeze_panes = f"A{HEADER_ROW + 1}"

    def height(vals):
        """Perkirakan tinggi baris dari panjang teks kolom C-E supaya teks yang dibungkus tidak terpotong."""
        lines = max(math.ceil(len(str(v or "")) * 1.05 / WIDTHS[c]) for v, c in zip(vals, COLS[2:])) if vals else 1
        return max(18, 14 * lines + 5)

    def finding_row(row, x):
        """Satu baris temuan; kolom Severity diwarnai sesuai tingkatnya. outlineLevel=1 -> bisa dilipat."""
        fg, bg = SEV_COLORS[x["severity"]]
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
        """Baris judul blok (nama project/level): judul+subjudul di kiri, ringkasan angka di kanan."""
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

    # Pisahkan temuan level project dan temuan yang diwarisi dari org/folder.
    by_proj = defaultdict(list)
    inherited = []
    for x in findings:
        (inherited if x["level"] != "Project" else by_proj[x["project_id"]]).append(x)

    row = HEADER_ROW + 1

    # --- Blok org/folder (hanya ada jika INCLUDE_INHERITED = True) ---
    if inherited:
        band(row, "Organization & Folder (inherited by all projects below)", "",
             " · ".join(f"{k} {v}" for k, v in Counter(x["severity"] for x in inherited).items()))
        row += 1
        for x in inherited:
            finding_row(row, x)
            row += 1

    # --- Satu blok per project (urutan: temuan High terbanyak di atas) ---
    for p in prow:
        pid = p["project_id"]
        items = by_proj.get(pid, [])
        title = f"{p['project_name'] or pid}   ·   {pid}"
        place = " / ".join(x for x in (p["org_name"], p["folder_path"]) if x)
        bill = {True: "billing enabled", False: "billing disabled"}.get(p["billing_enabled"], "")
        sub = "  |  ".join(x for x in (place, bill) if x)
        inv = (f"Cloud Run {p['cloudrun_count']} · Service Accounts {p['service_accounts']} · Service Account keys {p['user_managed_keys']}"
               f" · API keys {p['api_keys']}")
        cnt = " · ".join(f"{k} {v}" for k, v in (("High", p["findings_high"]), ("Medium", p["findings_medium"]),
                                                  ("Low", p["findings_low"])) if v) or "clean ✓"
        band(row, title, sub, f"{inv}\n{cnt}")
        row += 1
        for x in items:
            finding_row(row, x)
            row += 1

    # --- Catatan di bawah jika ada langkah pengumpulan yang gagal ---
    if errs:
        row += 1
        merged(row, f"Note: {errs} data-collection steps failed (usually missing permissions). See the errors section in inventory.json.",
               f(size=9, color=MUTED), None, 22)

    # --- Pengaturan cetak: landscape, muat selebar halaman, header tabel diulang tiap halaman ---
    ws.page_setup.orientation, ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = "landscape", 1, 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.print_title_rows = f"{HEADER_ROW}:{HEADER_ROW}"
    wb.save(path)
