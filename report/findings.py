"""Ubah isi inventory.json menjadi daftar temuan (findings) dan ringkasan per project.

Satu temuan = satu objek (member IAM, key, API key, dll.) yang punya minimal satu flag risiko.
"""
import hashlib
from collections import Counter, defaultdict

from common.flags import FLAG_INFO, REPORT_INFO_FLAGS

from . import config


def flag_list(s):
    """"A;B;;C" -> ["A", "B", "C"]."""
    return [f for f in (s or "").split(";") if f]


def describe(flags):
    """Tentukan severity dan teks temuan dari daftar flag.

    Kembalikan (severity, teks_temuan, flag_mentah) atau None jika tidak ada temuan
    (mis. hanya berisi flag informasi seperti CUSTOM_ROLE / AI_API_ALLOWED).
    Severity = yang paling parah di antara flag-flagnya.
    """
    sev, texts, raw = 9, [], []
    for f in flags:
        if f in REPORT_INFO_FLAGS:
            continue
        # KEY_OLDER_THAN_<N>D namanya dinamis, jadi ditangani khusus (selalu High).
        key = "KEY_OLDER" if f.startswith("KEY_OLDER_THAN_") else f
        if key == "KEY_OLDER":
            s, t = "High", "Key older than age limit (%s)" % f.replace("KEY_OLDER_THAN_", "")
        else:
            s, t = FLAG_INFO.get(f, ("Low", f))   # flag tak terdaftar -> Low, teksnya = nama flag
        sev = min(sev, config.SEV_ORDER[s])
        texts.append(t)
        raw.append(f)
    if not raw:
        return None
    if "EXTERNAL_DOMAIN" in raw and len(raw) > 1:
        sev = 0  # external domain + broad privileges = High
    return [k for k, v in config.SEV_ORDER.items() if v == sev][0], "; ".join(texts), ";".join(raw)


def lst(v):
    """List -> "a, b, c"; nilai lain dikembalikan apa adanya (kosong -> "")."""
    return ", ".join(map(str, v)) if isinstance(v, list) else (v or "")


def build(data):
    """Bangun semua bahan laporan dari inventory.json.

    Kembalikan (meta, nama_org_utama, daftar_temuan, daftar_baris_project).
    """
    meta = data.get("meta") or {}
    run_id, run_ts = meta.get("run_id", ""), meta.get("run_date_wib", "") or ""
    run_date = run_ts[:10]
    projects = {p["project_id"]: p for p in data.get("projects", [])}

    # Org "utama" = org yang paling banyak project-nya; dipakai untuk judul laporan.
    orgs = Counter(p.get("org_name") or p.get("org_id") or "" for p in projects.values())
    main_org = orgs.most_common(1)[0][0] if orgs else ""

    def ctx(pid):
        """Konteks lokasi sebuah project (org, folder, nama) untuk ditempel ke tiap temuan."""
        p = projects.get(pid, {})
        return {"org_name": p.get("org_name") or p.get("org_id") or "", "folder_path": p.get("folder_path", ""),
                "project_id": pid, "project_name": p.get("display_name", "")}

    findings = []

    def add(category, level, base, obj, d, detail):
        """Tambahkan satu temuan. d = hasil describe(); None berarti bukan temuan, jadi dilewati."""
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

    # Daftar permission berbahaya per role (dari dataset "roles"), untuk ditampilkan di detail temuan IAM.
    risky_perm = {r["role"]: r.get("risky_permissions") or [] for r in data.get("roles", [])}

    # --- IAM binding level project ---
    for b in data.get("iam_bindings", []):
        det = b["role"] + (" | risky permissions: " + lst(risky_perm.get(b["role"])) if risky_perm.get(b["role"]) else "")
        if b.get("has_condition"):
            det += " | conditional"
        add("Identity & Access (IAM)", "Project", ctx(b["project_id"]), b["member"], describe(flag_list(b["flags"])), det)

    # --- IAM yang diwarisi dari folder/org (hanya jika INCLUDE_INHERITED) ---
    for h in (data.get("iam_hierarchy", []) if config.INCLUDE_INHERITED else []):
        is_org = h["resource_type"] == "organization"
        base = {"org_name": main_org if not is_org else (h.get("display_name") or h["resource"]),
                "folder_path": "" if is_org else (h.get("display_name") or h["resource"]),
                "project_id": "", "project_name": "(all projects below)"}
        det = h["role"] + (" | risky permissions: " + lst(risky_perm.get(h["role"])) if risky_perm.get(h["role"]) else "")
        add("Inherited Access (IAM)", "Organization" if is_org else "Folder", base, h["member"],
            describe(flag_list(h["flags"])), det)

    # --- Service account key ---
    for k in data.get("sa_keys", []):
        add("Service Account Key", "Project", ctx(k["project_id"]), k["service_account"], describe(flag_list(k["flags"])),
            "key %s | age %s days | created %s" % (k["key_id"][:8], k.get("age_days", ""), (k.get("created") or "")[:10]))

    # --- API key ---
    for a in data.get("api_keys", []):
        det = "API: %s | app: %s" % (lst(a.get("allowed_apis")) or "all", a.get("app_restriction") or "unrestricted")
        add("API Key", "Project", ctx(a["project_id"]), a.get("display_name") or a["key_uid"],
            describe(flag_list(a["flags"])), det)

    # --- Organization policy: SATU temuan per project (bukan per constraint) ---
    pol = defaultdict(list)
    for o in data.get("org_policies", []):
        if o.get("status") == "NOT_ENFORCED":
            pol[o["project_id"]].append(o["constraint"])
    for pid, cons in pol.items():
        add("Organization Policy", "Project", ctx(pid), "%d constraint(s)" % len(cons), describe(["NOT_ENFORCED"]), ", ".join(cons))

    # --- Trafik AI: hanya series yang punya flag ---
    for t in data.get("ai_traffic", []):
        if t.get("flags"):
            det = "%s %s | code %s | peak %s/hour | total ~%s (%s days)" % (
                t.get("service"), t.get("method"), t.get("response_code"), t.get("peak_req_per_hour"),
                t.get("total_requests_est"), t.get("window_days"))
            add("AI Traffic", "Project", ctx(t["project_id"]), t.get("credential_id") or "(no credential)",
                describe(flag_list(t["flags"])), det)

    # Urutkan: severity paling parah dulu, lalu kategori, project, objek.
    findings.sort(key=lambda r: (config.SEV_ORDER[r["severity"]], r["category"], r["project_id"], r["object"]))

    # --- Ringkasan per project: jumlah inventaris + jumlah temuan per severity ---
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
    # Project dengan temuan High terbanyak di atas.
    prow.sort(key=lambda r: (-r["findings_high"], -r["findings_medium"], r["project_id"]))
    return meta, main_org, findings, prow
