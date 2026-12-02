"""Convert inventory.json into a SINGLE-SHEET Excel report + 4 CSVs ready for BigQuery.

Usage:  python to_csv.py                       (automatically picks the latest inventory.json in out/)
        python to_csv.py path/inventory.json   (or point to a specific file)

Output (same folder as inventory.json):
  inventory_report.xlsx : 1 sheet "Audit Report" (summary on top, then collapsible per-project blocks)
  findings.csv          : 1 row per finding (audit evidence, ready for `bq load`)
  projects.csv          : 1 row per project (context + finding counts)
  runs.csv              : 1 row per scan (scope, tool version, completeness, file hashes)
  run_errors.csv        : 1 row per failed collection step (proves what could NOT be read)
"""
import csv, glob, hashlib, json, os, sys
from collections import Counter, defaultdict

# Set to True to also report IAM bindings inherited from the organization/folder level.
INCLUDE_INHERITED = False

# Written to every CSV row so the origin of each record is traceable.
SOURCE_SYSTEM = "gcp-inventory"

SEV_ORDER = {"High": 0, "Medium": 1, "Low": 2}

# flag -> (severity, short description). Change the severity here to shift a risk level.
FLAG_INFO = {
    "PUBLIC": ("High", "Exposed to the public (allUsers/allAuthenticatedUsers)"),
    "SA_WITH_PRIMITIVE_ROLE": ("High", "Service account holds a primitive role"),
    "RISKY_PERMISSIONS": ("High", "Role contains privilege-escalation permissions"),
    "PRIMITIVE_ROLE": ("Medium", "Primitive role (Owner/Editor/Writer)"),
    "ADMIN_ROLE": ("Medium", "Admin-equivalent role"),
    "EXTERNAL_DOMAIN": ("Medium", "Member from a domain outside the allowed list"),
    "DELETED_MEMBER": ("Low", "Deleted member still has a binding"),
    "USER_MANAGED_KEY": ("Low", "Service account uses a user-managed key"),
    "NO_EXPIRY": ("Medium", "Key has no expiration date"),
    "UNRESTRICTED_API": ("High", "API key has no API restriction"),
    "NO_APP_RESTRICTION": ("High", "API key has no application/IP/referrer restriction"),
    "EMPTY_APP_RESTRICTION": ("High", "API key application restriction exists but is empty"),
    "NOT_ENFORCED": ("Medium", "Organization policy not enforced"),
    "HAS_429": ("Medium", "429 responses (quota/limit exceeded) on AI API"),
    "SPIKE_200": ("High", "AI API traffic spike (successful)"),
    "SPIKE_429": ("High", "AI API traffic spike (429)"),
}
INFO_ONLY = {"CUSTOM_ROLE", "AI_API_ALLOWED"}

FINDING_COLS = ["run_id", "run_ts", "run_date", "source_system", "finding_id", "severity", "category", "level", "org_name", "folder_path",
                "project_id", "project_name", "object", "finding", "detail", "flags"]
PROJECT_COLS = ["run_id", "run_ts", "run_date", "source_system", "org_name", "folder_path", "project_id", "project_name", "state",
                "billing_enabled", "billing_account", "cloudrun_count", "service_accounts", "user_managed_keys",
                "api_keys", "iam_bindings", "findings_high", "findings_medium", "findings_low"]
RUN_COLS = ["run_id", "run_ts", "run_date", "source_system", "scope", "tool_version", "schema_version", "completeness_status",
            "projects_scanned", "error_count", "findings_total", "findings_high", "findings_medium", "findings_low",
            "service_accounts", "user_managed_keys", "api_keys", "iam_bindings_scanned", "inherited_iam_included",
            "extra_checks", "source_sha256", "findings_csv_sha256", "projects_csv_sha256"]
RUN_ERR_COLS = ["run_id", "run_ts", "run_date", "source_system", "project_id", "step", "error"]


def flag_list(s):
    return [f for f in (s or "").split(";") if f]


def describe(flags):
    """-> (severity, finding text, raw flags) or None if there is no finding."""
    sev, texts, raw = 9, [], []
    for f in flags:
        if f in INFO_ONLY:
            continue
        key = "KEY_OLDER" if f.startswith("KEY_OLDER_THAN_") else f
        if key == "KEY_OLDER":
            s, t = "High", "Key older than age limit (%s)" % f.replace("KEY_OLDER_THAN_", "")
        else:
            s, t = FLAG_INFO.get(f, ("Low", f))
        sev = min(sev, SEV_ORDER[s])
        texts.append(t)
        raw.append(f)
    if not raw:
        return None
    if "EXTERNAL_DOMAIN" in raw and len(raw) > 1:
        sev = 0  # external domain + broad privileges = High
    return [k for k, v in SEV_ORDER.items() if v == sev][0], "; ".join(texts), ";".join(raw)


def lst(v):
    return ", ".join(map(str, v)) if isinstance(v, list) else (v or "")


def build(data):
    meta = data.get("meta") or {}
    run_id, run_ts = meta.get("run_id", ""), meta.get("run_date_wib", "") or ""
    run_date = run_ts[:10]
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
        row = {"run_id": run_id, "run_ts": run_ts, "run_date": run_date, "severity": sev, "category": category, "level": level,
               "object": obj, "finding": text, "detail": detail, "flags": raw}
        row.update(base)
        # stable id: the same issue keeps the same id across runs (used to track open/closed over time)
        key = "|".join([row["project_id"], category, str(obj), text, str(detail).split(" | ")[0]])
        row["finding_id"] = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        findings.append(row)

    risky_perm = {r["role"]: r.get("risky_permissions") or [] for r in data.get("roles", [])}

    for b in data.get("iam_bindings", []):
        det = b["role"] + (" | risky permissions: " + lst(risky_perm.get(b["role"])) if risky_perm.get(b["role"]) else "")
        if b.get("has_condition"):
            det += " | conditional"
        add("Identity & Access (IAM)", "Project", ctx(b["project_id"]), b["member"], describe(flag_list(b["flags"])), det)

    for h in (data.get("iam_hierarchy", []) if INCLUDE_INHERITED else []):
        is_org = h["resource_type"] == "organization"
        base = {"org_name": main_org if not is_org else (h.get("display_name") or h["resource"]),
                "folder_path": "" if is_org else (h.get("display_name") or h["resource"]),
                "project_id": "", "project_name": "(all projects below)"}
        det = h["role"] + (" | risky permissions: " + lst(risky_perm.get(h["role"])) if risky_perm.get(h["role"]) else "")
        add("Inherited Access (IAM)", "Organization" if is_org else "Folder", base, h["member"],
            describe(flag_list(h["flags"])), det)

    for k in data.get("sa_keys", []):
        add("Service Account Key", "Project", ctx(k["project_id"]), k["service_account"], describe(flag_list(k["flags"])),
            "key %s | age %s days | created %s" % (k["key_id"][:8], k.get("age_days", ""), (k.get("created") or "")[:10]))

    for a in data.get("api_keys", []):
        det = "API: %s | app: %s" % (lst(a.get("allowed_apis")) or "all", a.get("app_restriction") or "unrestricted")
        add("API Key", "Project", ctx(a["project_id"]), a.get("display_name") or a["key_uid"],
            describe(flag_list(a["flags"])), det)

    pol = defaultdict(list)
    for o in data.get("org_policies", []):
        if o.get("status") == "NOT_ENFORCED":
            pol[o["project_id"]].append(o["constraint"])
    for pid, cons in pol.items():  # one row per project, not one per constraint
        add("Organization Policy", "Project", ctx(pid), "%d constraint(s)" % len(cons), describe(["NOT_ENFORCED"]), ", ".join(cons))

    for t in data.get("ai_traffic", []):
        if t.get("flags"):
            det = "%s | code %s | peak %s/hour | total ~%s (%s days)" % (
                t.get("service"), t.get("response_code"), t.get("peak_req_per_hour"), t.get("total_requests_est"),
                t.get("window_days"))
            add("AI Traffic", "Project", ctx(t["project_id"]), t.get("credential_id") or "(no credential)",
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
        prow.append({"run_id": run_id, "run_ts": run_ts, "run_date": run_date, **c, "state": p.get("state", ""),
                     "billing_enabled": p.get("billing_enabled", ""), "billing_account": (p.get("billing_account") or "").replace("billingAccounts/", ""),
                     "cloudrun_count": c_run[pid], "service_accounts": c_sa[pid], "user_managed_keys": c_key[pid],
                     "api_keys": c_api[pid], "iam_bindings": c_iam[pid], "findings_high": cnt[pid]["High"],
                     "findings_medium": cnt[pid]["Medium"], "findings_low": cnt[pid]["Low"]})
    prow.sort(key=lambda r: (-r["findings_high"], -r["findings_medium"], r["project_id"]))
    return meta, main_org, findings, prow


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_runs(data, meta, findings, prow, src_hash, f_hash, p_hash):
    """One row per scan. completeness_status tells an auditor whether the scan could see everything."""
    errors = data.get("errors", []) or []
    run_ts = meta.get("run_date_wib", "") or ""
    if not prow or any(str(e.get("step", "")).startswith("scope") for e in errors):
        status = "PARTIAL"                # the list of projects/folders itself may be incomplete
    elif errors:
        status = "COMPLETE_WITH_ERRORS"   # all projects seen, but some checks could not be read
    else:
        status = "COMPLETE"
    sev = Counter(f["severity"] for f in findings)
    run_row = {
        "run_id": meta.get("run_id", ""), "run_ts": run_ts, "run_date": run_ts[:10], "scope": meta.get("scope", ""),
        "tool_version": meta.get("version", ""), "schema_version": meta.get("schema_version", ""),
        "completeness_status": status, "projects_scanned": len(prow), "error_count": len(errors),
        "findings_total": len(findings), "findings_high": sev["High"], "findings_medium": sev["Medium"],
        "findings_low": sev["Low"], "service_accounts": meta.get("service_accounts", ""),
        "user_managed_keys": meta.get("user_managed_keys", ""), "api_keys": meta.get("api_keys", ""),
        "iam_bindings_scanned": meta.get("iam_bindings", ""), "inherited_iam_included": INCLUDE_INHERITED,
        "extra_checks": ",".join(meta.get("extra_checks", []) or []), "source_sha256": src_hash,
        "findings_csv_sha256": f_hash, "projects_csv_sha256": p_hash}
    err_rows = [{"run_id": meta.get("run_id", ""), "run_ts": run_ts, "run_date": run_ts[:10], "project_id": e.get("project_id", ""),
                 "step": e.get("step", ""), "error": e.get("error", "")} for e in errors]
    return run_row, err_rows


def write_csv(path, cols, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:  # no BOM: safe for bq load
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows({**r, "source_system": SOURCE_SYSTEM} for r in rows)


def write_xlsx(path, data, meta, org, findings, prow):
    """ONE sheet: banner + summary on top, then per-project blocks (band row + findings below, collapsible)."""
    import math
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.worksheet.properties import Outline

    FONT = "Calibri"
    NAVY, INK, MUTED = "1F3864", "263238", "78909C"
    fill = lambda c: PatternFill("solid", fgColor=c)
    SEV = {"High": ("C62828", "FDECEA"), "Medium": ("B26A00", "FFF4DE"), "Low": ("2E7D32", "E8F5E9")}
    hair = Side(style="thin", color="E3E8EE")
    line = Border(bottom=hair)
    f = lambda **k: Font(name=FONT, size=k.pop("size", 10), color=k.pop("color", INK), **k)
    W = {"A": 10, "B": 24, "C": 36, "D": 46, "E": 58}
    COLS = ["A", "B", "C", "D", "E"]

    wb = Workbook()
    ws = wb.active
    ws.title = "Audit Report"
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
    merged(1, "Google Cloud Security Audit Report", Font(name=FONT, size=18, bold=True, color="FFFFFF"), NAVY, 34)
    merged(2, f"{org or '-'}   |   generated {run_dt} WIB   |   scope: {meta.get('scope', '')}",
           Font(name=FONT, size=10, color="DCE6F5"), NAVY, 20)
    ws.row_dimensions[3].height = 8

    # --- kartu ringkasan (angka besar + label)
    cards = [("A", "B", "High", n["High"]), ("C", "C", "Medium", n["Medium"]), ("D", "D", "Low", n["Low"])]
    for c1, c2, sev, val in cards:
        fg, bg = SEV[sev]
        merged(4, val, Font(name=FONT, size=22, bold=True, color=fg), bg, 36, "center", c1, c2)
        merged(5, f"{sev} findings", Font(name=FONT, size=10, bold=True, color=fg), bg, 18, "center", c1, c2)
    merged(4, len(prow), Font(name=FONT, size=22, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    errs = len(data.get("errors", []))
    tail = f"projects reviewed  |  {clean} clean" + (f"  |  {errs} steps failed" if errs else "")
    merged(5, tail, Font(name=FONT, size=10, bold=True, color=NAVY), "EAF0FA", None, "center", "E", "E")
    ws.row_dimensions[6].height = 10

    # --- header kolom
    HR = 7
    for col, h in zip(COLS, ["Severity", "Category", "Object", "Finding", "Detail"]):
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
        band(row, "Organization & Folder (inherited by all projects below)", "",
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

    if errs:
        row += 1
        merged(row, f"Note: {errs} data-collection steps failed (usually missing permissions). See the errors section in inventory.json.",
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
            sys.exit("inventory.json not found in out/")
        src = files[-1]
    data = json.load(open(src, encoding="utf-8"))
    meta, org, findings, prow = build(data)
    folder = os.path.dirname(src)
    write_csv(os.path.join(folder, "findings.csv"), FINDING_COLS, findings)
    write_csv(os.path.join(folder, "projects.csv"), PROJECT_COLS, prow)
    run_row, err_rows = build_runs(data, meta, findings, prow, sha256_file(src),
                                   sha256_file(os.path.join(folder, "findings.csv")),
                                   sha256_file(os.path.join(folder, "projects.csv")))
    write_csv(os.path.join(folder, "runs.csv"), RUN_COLS, [run_row])
    write_csv(os.path.join(folder, "run_errors.csv"), RUN_ERR_COLS, err_rows)
    print(f"OK: findings.csv ({len(findings)} rows), projects.csv ({len(prow)} rows), runs.csv (1 row), "
          f"run_errors.csv ({len(err_rows)} rows)")
    print(f"Scan completeness: {run_row['completeness_status']}")
    try:
        write_xlsx(os.path.join(folder, "inventory_report.xlsx"), data, meta, org, findings, prow)
        print("OK: inventory_report.xlsx")
    except ImportError:
        print("openpyxl is missing. Run: pip install openpyxl")


if __name__ == "__main__":
    main()