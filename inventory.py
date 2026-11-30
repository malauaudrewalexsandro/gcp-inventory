#!/usr/bin/env python3
"""
GCP inventory, READ-ONLY. Tidak ada create/update/delete ke resource yang diaudit.
Satu-satunya write: file hasil ke bucket Cloud Storage (atau ./out kalau --local).
"""
import argparse
import csv
import io
import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from google.cloud import billing_v1, iam_admin_v1, resourcemanager_v3, run_v2, storage

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("inventory")

WIB = timezone(timedelta(hours=7))
NOW = datetime.now(WIB)
PREFIX = NOW.strftime("%Y/%m/%d")

BUCKET = os.environ.get("BUCKET", "")
ALLOWED_DOMAINS = {
    d.strip().lower()
    for d in os.environ.get("ALLOWED_DOMAINS", "mii.co.id,metrodata.co.id").split(",")
    if d.strip()
}
KEY_MAX_AGE_DAYS = int(os.environ.get("KEY_MAX_AGE_DAYS", "90"))
WORKERS = int(os.environ.get("WORKERS", "8"))
# Jalan hanya pada hari-Rabu ke-N dalam bulan (N = 1 untuk tgl 1-7, 3 untuk tgl 15-21, dst).
# Scheduler memicu tiap Rabu; script yang memutuskan lanjut atau lewat. Bypass: --force atau env FORCE=1.
RUN_WEEKS = {int(w) for w in os.environ.get("RUN_WEEKS", "1,3").split(",") if w.strip()}
RUN_REGIONS = [
    r.strip() for r in os.environ.get(
        "RUN_REGIONS",
        "asia-southeast2,asia-southeast1,asia-east1,asia-east2,asia-northeast1,asia-northeast2,"
        "asia-northeast3,asia-south1,asia-south2,australia-southeast1,australia-southeast2,"
        "europe-central2,europe-north1,europe-southwest1,europe-west1,europe-west2,europe-west3,"
        "europe-west4,europe-west6,europe-west8,europe-west9,europe-west10,europe-west12,"
        "me-central1,me-central2,me-west1,northamerica-northeast1,northamerica-northeast2,"
        "southamerica-east1,southamerica-west1,us-central1,us-east1,us-east4,us-east5,"
        "us-south1,us-west1,us-west2,us-west3,us-west4,africa-south1",
    ).split(",") if r.strip()
]
# Pengecekan tambahan dari Panduan Audit Token AI. Matikan sebagian lewat env CHECKS, mis. CHECKS=apikeys,orgpolicy
CHECKS = {c.strip() for c in os.environ.get("CHECKS", "apikeys,orgpolicy,traffic").split(",") if c.strip()}
TRAFFIC_DAYS = int(os.environ.get("TRAFFIC_DAYS", "30"))
SPIKE_FACTOR = float(os.environ.get("SPIKE_FACTOR", "5"))   # puncak per jam >= N x rata-rata jam aktif
SPIKE_MIN_REQ_HOUR = float(os.environ.get("SPIKE_MIN_REQ_HOUR", "1000"))  # dan puncak minimal N request/jam
AI_SERVICES = "generativelanguage.googleapis.com|aiplatform.googleapis.com"
# constraint: tipe ("bool" = enforce on/off, "list" = daftar nilai)
ORG_CONSTRAINTS = {
    "iam.disableServiceAccountKeyCreation": "bool",
    "iam.allowedPolicyMemberDomains": "list",
    "compute.vmExternalIpAccess": "list",
    "ainotebooks.restrictPublicIp": "bool",
}
PRIMITIVE_ROLES = {"roles/owner", "roles/editor", "roles/writer"}
ADMIN_ROLES = {
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountKeyAdmin",
}

PROJECT_FIELDS = ["project_id", "project_number", "display_name", "state", "parent",
                  "billing_account", "billing_enabled", "create_time", "labels"]
RUN_FIELDS = ["project_id", "kind", "name", "location", "uri", "image", "service_account",
              "ingress", "creator", "create_time", "update_time", "labels"]
SA_FIELDS = ["project_id", "email", "unique_id", "display_name", "disabled", "user_managed_key_count"]
KEY_FIELDS = ["project_id", "service_account", "key_id", "created", "expires", "age_days", "flags"]
IAM_FIELDS = ["project_id", "role", "member", "member_type", "has_condition", "flags"]
ERR_FIELDS = ["project_id", "step", "error"]
APIKEY_FIELDS = ["project_id", "key_uid", "display_name", "created", "allowed_apis", "app_restriction",
                 "allowed_ips", "allowed_referrers", "allowed_android_apps", "allowed_ios_bundles", "flags"]
ORGPOLICY_FIELDS = ["project_id", "constraint", "type", "status", "detail", "flags"]
TRAFFIC_FIELDS = ["project_id", "service", "method", "credential_id", "credential_type", "response_code",
                  "total_requests_est", "peak_req_per_hour", "avg_req_per_active_hour", "active_hours",
                  "peak_time", "window_days", "flags"]

ERRORS = []
RM = BILLING = RUN_SVC = RUN_JOB = IAM = STORAGE = APIKEYS = ORGPOLICY = ADC = None


def init_clients(need_storage):
    global RM, BILLING, RUN_SVC, RUN_JOB, IAM, STORAGE, APIKEYS, ORGPOLICY, ADC, CHECKS
    RM = resourcemanager_v3.ProjectsClient()
    BILLING = billing_v1.CloudBillingClient()
    RUN_SVC = run_v2.ServicesClient()
    RUN_JOB = run_v2.JobsClient()
    IAM = iam_admin_v1.IAMClient()
    if need_storage:
        STORAGE = storage.Client()
    # Library tambahan di-import saat dibutuhkan: kalau belum terpasang, pengecekannya dilewati dan dicatat
    if "apikeys" in CHECKS:
        try:
            from google.cloud import api_keys_v2
            APIKEYS = api_keys_v2.ApiKeysClient()
        except Exception as e:
            err("-", "init:apikeys", e)
            CHECKS = CHECKS - {"apikeys"}
    if "orgpolicy" in CHECKS:
        try:
            from google.cloud import orgpolicy_v2
            ORGPOLICY = orgpolicy_v2.OrgPolicyClient()
        except Exception as e:
            err("-", "init:orgpolicy", e)
            CHECKS = CHECKS - {"orgpolicy"}
    if "traffic" in CHECKS:
        try:
            import google.auth
            ADC, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        except Exception as e:
            err("-", "init:traffic", e)
            CHECKS = CHECKS - {"traffic"}


def err(project, step, e):
    msg = f"{type(e).__name__}: {e}".replace("\n", " ")[:300]
    ERRORS.append({"project_id": project, "step": step, "error": msg})
    log.warning("[%s] %s gagal: %s", project, step, msg)


def iso(dt):
    try:
        return dt.isoformat() if dt and dt.year > 1970 else ""
    except Exception:
        return ""


def list_projects():
    rows = []
    for p in RM.search_projects(request={"query": "state:ACTIVE"}):
        rows.append({
            "project_id": p.project_id,
            "project_number": p.name.split("/")[-1],
            "display_name": p.display_name,
            "state": p.state.name,
            "parent": p.parent,
            "billing_account": "",
            "billing_enabled": "",
            "create_time": iso(p.create_time),
            "labels": json.dumps(dict(p.labels)),
        })
    return rows


def get_billing(pid):
    try:
        info = BILLING.get_project_billing_info(name=f"projects/{pid}")
        return info.billing_account_name, info.billing_enabled
    except Exception as e:
        err(pid, "billing", e)
        return "", ""


def list_run(pid):
    rows = []
    try:
        for s in RUN_SVC.list_services(parent=f"projects/{pid}/locations/-"):
            t = s.template
            rows.append({
                "project_id": pid, "kind": "service",
                "name": s.name.split("/")[-1], "location": s.name.split("/")[3],
                "uri": s.uri,
                "image": t.containers[0].image if t.containers else "",
                "service_account": t.service_account,
                "ingress": s.ingress.name,
                "creator": s.creator,
                "create_time": iso(s.create_time), "update_time": iso(s.update_time),
                "labels": json.dumps(dict(s.labels)),
            })
    except Exception as e:
        err(pid, "run_services", e)
    # API Jobs tidak mendukung wildcard region, jadi loop per region
    for region in RUN_REGIONS:
        try:
            for j in RUN_JOB.list_jobs(parent=f"projects/{pid}/locations/{region}"):
                t = j.template.template
                rows.append({
                    "project_id": pid, "kind": "job",
                    "name": j.name.split("/")[-1], "location": region,
                    "uri": "",
                    "image": t.containers[0].image if t.containers else "",
                    "service_account": t.service_account,
                    "ingress": "",
                    "creator": j.creator,
                    "create_time": iso(j.create_time), "update_time": iso(j.update_time),
                    "labels": json.dumps(dict(j.labels)),
                })
        except Exception as e:
            err(pid, f"run_jobs:{region}", e)
            if type(e).__name__ in ("PermissionDenied", "Forbidden"):
                break  # tidak ada akses / API mati di project ini, tidak perlu cek region lain
    return rows


def audit_project(pid):
    sas, keys, bindings = [], [], []
    user_managed = iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED

    # Service account + user-managed key
    try:
        for sa in IAM.list_service_accounts(request={"name": f"projects/{pid}"}):
            count = 0
            try:
                resp = IAM.list_service_account_keys(request={
                    "name": f"projects/{pid}/serviceAccounts/{sa.email}",
                    "key_types": [user_managed],
                })
                for k in resp.keys:
                    count += 1
                    age = (NOW - k.valid_after_time).days if k.valid_after_time else ""
                    flags = ["USER_MANAGED_KEY"]
                    if age != "" and age > KEY_MAX_AGE_DAYS:
                        flags.append(f"KEY_OLDER_THAN_{KEY_MAX_AGE_DAYS}D")
                    if k.valid_before_time and k.valid_before_time.year >= 9999:
                        flags.append("NO_EXPIRY")
                    keys.append({
                        "project_id": pid, "service_account": sa.email,
                        "key_id": k.name.split("/")[-1],
                        "created": iso(k.valid_after_time), "expires": iso(k.valid_before_time),
                        "age_days": age, "flags": ";".join(flags),
                    })
            except Exception as e:
                err(pid, f"sa_keys:{sa.email}", e)
            sas.append({
                "project_id": pid, "email": sa.email, "unique_id": sa.unique_id,
                "display_name": sa.display_name, "disabled": sa.disabled,
                "user_managed_key_count": count,
            })
    except Exception as e:
        err(pid, "service_accounts", e)

    # IAM policy + flag risiko
    try:
        policy = RM.get_iam_policy(request={"resource": f"projects/{pid}"})
        for b in policy.bindings:
            has_cond = bool(b.condition and b.condition.expression)
            for m in b.members:
                mtype, _, ident = m.partition(":")
                flags = []
                if m in ("allUsers", "allAuthenticatedUsers"):
                    flags.append("PUBLIC")
                if mtype == "deleted":
                    flags.append("DELETED_MEMBER")
                if mtype in ("user", "group") and "@" in ident:
                    if ident.split("@")[-1].lower() not in ALLOWED_DOMAINS:
                        flags.append("EXTERNAL_DOMAIN")
                if b.role in PRIMITIVE_ROLES:
                    flags.append("PRIMITIVE_ROLE")
                    if mtype == "serviceAccount":
                        flags.append("SA_WITH_PRIMITIVE_ROLE")
                elif b.role in ADMIN_ROLES:
                    flags.append("ADMIN_ROLE")
                bindings.append({
                    "project_id": pid, "role": b.role, "member": m, "member_type": mtype,
                    "has_condition": has_cond, "flags": ";".join(flags),
                })
    except Exception as e:
        err(pid, "iam_policy", e)
    return sas, keys, bindings


def list_api_keys(pid):
    """Daftar API key + restriksinya. TIDAK pernah mengambil isi key (get_key_string tidak dipanggil)."""
    rows = []
    try:
        for k in APIKEYS.list_keys(request={"parent": f"projects/{pid}/locations/global"}):
            r = k.restrictions
            apis = [t.service for t in r.api_targets]
            app = r._pb.WhichOneof("client_restrictions") or ""
            ips = list(r.server_key_restrictions.allowed_ips)
            refs = list(r.browser_key_restrictions.allowed_referrers)
            android = [a.package_name for a in r.android_key_restrictions.allowed_applications]
            ios = list(r.ios_key_restrictions.allowed_bundle_ids)
            flags = []
            if not apis:
                flags.append("UNRESTRICTED_API")
            if not app:
                flags.append("NO_APP_RESTRICTION")
            elif (app == "server_key_restrictions" and not ips) or (app == "browser_key_restrictions" and not refs):
                flags.append("EMPTY_APP_RESTRICTION")
            if any(a in ("generativelanguage.googleapis.com", "aiplatform.googleapis.com") for a in apis):
                flags.append("AI_API_ALLOWED")
            rows.append({
                "project_id": pid, "key_uid": k.uid, "display_name": k.display_name,
                "created": iso(k.create_time), "allowed_apis": apis,
                "app_restriction": app.replace("_key_restrictions", ""),
                "allowed_ips": ips, "allowed_referrers": refs,
                "allowed_android_apps": android, "allowed_ios_bundles": ios,
                "flags": ";".join(flags),
            })
    except Exception as e:
        err(pid, "api_keys", e)
    return rows


def check_org_policies(pid):
    """Status efektif (setelah pewarisan org/folder) tiap constraint di ORG_CONSTRAINTS."""
    rows = []
    for constraint, ctype in ORG_CONSTRAINTS.items():
        try:
            pol = ORGPOLICY.get_effective_policy(name=f"projects/{pid}/policies/{constraint}")
            enforced, details = False, []
            for rule in (pol.spec.rules if pol.spec else []):
                kind = rule._pb.WhichOneof("kind")
                if kind == "enforce":
                    enforced = enforced or bool(rule.enforce)
                elif kind == "deny_all":
                    enforced = True
                    details.append("deny_all")
                elif kind == "allow_all":
                    details.append("allow_all")
                elif kind == "values":
                    if rule.values.allowed_values:
                        enforced = True
                        details.append("allowed=" + ",".join(rule.values.allowed_values))
                    if rule.values.denied_values:
                        enforced = True
                        details.append("denied=" + ",".join(rule.values.denied_values))
            status = "ENFORCED" if enforced else "NOT_ENFORCED"
            rows.append({"project_id": pid, "constraint": constraint, "type": ctype, "status": status,
                         "detail": "; ".join(details), "flags": "" if enforced else "NOT_ENFORCED"})
        except Exception as e:
            if type(e).__name__ in ("NotFound", "InvalidArgument"):
                # constraint tidak ada / tidak berlaku di org ini
                rows.append({"project_id": pid, "constraint": constraint, "type": ctype,
                             "status": "UNAVAILABLE", "detail": type(e).__name__, "flags": ""})
            else:
                err(pid, f"orgpolicy:{constraint}", e)
    return rows


def ai_traffic(pid):
    """Trafik API AI per credential_id dan response_code (Cloud Monitoring PromQL, query_range per jam)."""
    from google.auth.transport.requests import AuthorizedSession
    rows = []
    query = (
        "sum by (project_id, service, method, credential_id, response_code) ("
        'rate(serviceruntime_googleapis_com:api_request_count{monitored_resource="consumed_api",'
        f'service=~"{AI_SERVICES}"}}[1h]))'
    )
    end = time.time()
    try:
        resp = AuthorizedSession(ADC).get(
            f"https://monitoring.googleapis.com/v1/projects/{pid}/location/global/prometheus/api/v1/query_range",
            params={"query": query, "start": end - TRAFFIC_DAYS * 86400, "end": end, "step": "3600s"},
            timeout=90,
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("status") != "success":
            raise RuntimeError(f"PromQL status={body.get('status')} {str(body)[:150]}")
        for series in body.get("data", {}).get("result", []):
            m = series.get("metric", {})
            vals = [(float(t), float(v)) for t, v in series.get("values", []) if v not in ("NaN", "+Inf", "-Inf")]
            hourly = [(t, v * 3600) for t, v in vals if v > 0]  # rate/detik x 3600 = perkiraan request/jam
            if not hourly:
                continue
            total = sum(v for _, v in hourly)
            peak_t, peak = max(hourly, key=lambda x: x[1])
            avg = total / len(hourly)
            code = str(m.get("response_code", ""))
            cred = m.get("credential_id", "")
            flags = []
            if code == "429":
                flags.append("HAS_429")
            if code in ("200", "429") and len(hourly) >= 3 and peak >= SPIKE_FACTOR * avg and peak >= SPIKE_MIN_REQ_HOUR:
                flags.append(f"SPIKE_{code}")
            rows.append({
                "project_id": pid, "service": m.get("service", ""), "method": m.get("method", ""),
                "credential_id": cred, "credential_type": cred.split(":", 1)[0] if ":" in cred else "",
                "response_code": code, "total_requests_est": round(total), "peak_req_per_hour": round(peak),
                "avg_req_per_active_hour": round(avg), "active_hours": len(hourly),
                "peak_time": datetime.fromtimestamp(peak_t, WIB).isoformat(), "window_days": TRAFFIC_DAYS,
                "flags": ";".join(flags),
            })
    except Exception as e:
        err(pid, "ai_traffic", e)
    return rows


def save(name, rows, fields, local):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    w.writerows([{k: (";".join(map(str, v)) if isinstance(v, list) else v) for k, v in r.items()} for r in rows])
    files = {
        f"{name}.json": (json.dumps(rows, indent=2, ensure_ascii=False, default=str), "application/json"),
        f"{name}.csv": (buf.getvalue(), "text/csv"),
    }
    for fn, (data, ctype) in files.items():
        path = f"{PREFIX}/{fn}"
        if local:
            full = os.path.join("out", path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as f:
                f.write(data)
        else:
            STORAGE.bucket(BUCKET).blob(path).upload_from_string(data, content_type=ctype)
        log.info("tersimpan: %s (%d baris)", path, len(rows))


def save_summary(summary, local):
    data = json.dumps(summary, indent=2, ensure_ascii=False)
    path = f"{PREFIX}/summary.json"
    if local:
        full = os.path.join("out", path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(data)
    else:
        STORAGE.bucket(BUCKET).blob(path).upload_from_string(data, content_type="application/json")
    log.info("tersimpan: %s", path)


def save_single(summary, datasets, local):
    """Satu file per run: {"meta": ringkasan, "projects": [...], "cloudrun": [...], ...}"""
    def unpack(rows):
        out = []
        for r in rows:
            r = dict(r)
            if isinstance(r.get("labels"), str):  # labels disimpan sebagai string JSON, jadikan objek
                try:
                    r["labels"] = json.loads(r["labels"])
                except ValueError:
                    pass
            out.append(r)
        return out

    payload = {"meta": summary}
    payload.update({k: unpack(v) for k, v in datasets.items()})
    data = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    path = f"{PREFIX}/inventory.json"
    if local:
        full = os.path.join("out", path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(data)
    else:
        STORAGE.bucket(BUCKET).blob(path).upload_from_string(data, content_type="application/json")
    log.info("tersimpan: %s (%s)", path, ", ".join(f"{k}={len(v)}" for k, v in datasets.items()))


def main():
    global CHECKS
    ap = argparse.ArgumentParser()
    ap.add_argument("--checks", default=None,
                    help="pengecekan tambahan, pisah koma: apikeys,orgpolicy,traffic (kosong = matikan semua)")
    ap.add_argument("--local", action="store_true", help="tulis ke ./out, tidak upload ke bucket")
    ap.add_argument("--no-audit", action="store_true", help="lewati audit SA/key/IAM")
    ap.add_argument("--limit", type=int, default=0, help="batasi jumlah project (untuk tes)")
    ap.add_argument("--force", action="store_true", help="abaikan pengecekan minggu ke-1/ke-3")
    ap.add_argument("--split", action="store_true", help="mode lama: banyak file JSON+CSV (atau env SPLIT=1)")
    args = ap.parse_args()

    force = args.force or os.environ.get("FORCE") == "1"
    week_of_month = (NOW.day - 1) // 7 + 1
    if not force and RUN_WEEKS and week_of_month not in RUN_WEEKS:
        log.info("Lewat: hari ini minggu ke-%d, jadwal hanya minggu %s. Pakai --force atau FORCE=1 untuk paksa.",
                 week_of_month, sorted(RUN_WEEKS))
        return

    if not args.local and not BUCKET:
        sys.exit("env BUCKET belum di-set (atau pakai --local)")

    if args.checks is not None:
        CHECKS = {c.strip() for c in args.checks.split(",") if c.strip()}
    init_clients(need_storage=not args.local)

    try:
        projects = list_projects()
    except Exception as e:
        log.error("Gagal list project: %s", e)
        sys.exit(1)
    if not projects:
        log.error("0 project terlihat: hak akses robot kemungkinan belum ada atau dicabut. Job ditandai gagal.")
        sys.exit(1)
    if args.limit:
        projects = projects[: args.limit]
    log.info("Project terlihat: %d", len(projects))

    def work(p):
        pid = p["project_id"]
        p["billing_account"], p["billing_enabled"] = get_billing(pid)
        run_rows = list_run(pid)
        audit = ([], [], []) if args.no_audit else audit_project(pid)
        extra = (
            list_api_keys(pid) if "apikeys" in CHECKS else [],
            check_org_policies(pid) if "orgpolicy" in CHECKS else [],
            ai_traffic(pid) if "traffic" in CHECKS else [],
        )
        return run_rows, audit, extra

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        results = list(ex.map(work, projects))

    run_all, sa_all, key_all, iam_all = [], [], [], []
    apikey_all, orgpol_all, traffic_all = [], [], []
    for run_rows, (sas, keys, bindings), (akeys, opols, traffic) in results:
        run_all += run_rows
        sa_all += sas
        key_all += keys
        iam_all += bindings
        apikey_all += akeys
        orgpol_all += opols
        traffic_all += traffic

    summary = {
        "schema_version": 2,
        "run_date_wib": NOW.isoformat(),
        "projects": len(projects),
        "cloudrun_items": len(run_all),
        "service_accounts": len(sa_all),
        "user_managed_keys": len(key_all),
        "iam_bindings": len(iam_all),
        "flagged_iam_bindings": sum(1 for r in iam_all if r["flags"]),
        "errors": len(ERRORS),
        "audit_enabled": not args.no_audit,
        "extra_checks": sorted(CHECKS),
    }
    if "apikeys" in CHECKS:
        summary["api_keys"] = len(apikey_all)
        risk = {"UNRESTRICTED_API", "NO_APP_RESTRICTION", "EMPTY_APP_RESTRICTION"}  # AI_API_ALLOWED hanya informasi
        summary["api_keys_flagged"] = sum(1 for r in apikey_all if risk & set(r["flags"].split(";")))
    if "orgpolicy" in CHECKS:
        summary["org_policy_checks"] = len(orgpol_all)
        summary["org_policy_not_enforced"] = sum(1 for r in orgpol_all if r["status"] == "NOT_ENFORCED")
    if "traffic" in CHECKS:
        summary["ai_traffic_series"] = len(traffic_all)
        summary["ai_traffic_flagged"] = sum(1 for r in traffic_all if r["flags"])

    if args.split or os.environ.get("SPLIT") == "1":
        # Mode lama: banyak file JSON + CSV per dataset
        save("projects", projects, PROJECT_FIELDS, args.local)
        save("cloudrun", run_all, RUN_FIELDS, args.local)
        if not args.no_audit:
            save("service_accounts", sa_all, SA_FIELDS, args.local)
            save("sa_keys", key_all, KEY_FIELDS, args.local)
            save("iam_bindings", iam_all, IAM_FIELDS, args.local)
        if "apikeys" in CHECKS:
            save("api_keys", apikey_all, APIKEY_FIELDS, args.local)
        if "orgpolicy" in CHECKS:
            save("org_policies", orgpol_all, ORGPOLICY_FIELDS, args.local)
        if "traffic" in CHECKS:
            save("ai_traffic", traffic_all, TRAFFIC_FIELDS, args.local)
        save("errors", ERRORS, ERR_FIELDS, args.local)
        save_summary(summary, args.local)
    else:
        # Default: SATU file per run (meta + semua dataset)
        datasets = {"projects": projects, "cloudrun": run_all}
        if not args.no_audit:
            datasets.update({"service_accounts": sa_all, "sa_keys": key_all, "iam_bindings": iam_all})
        if "apikeys" in CHECKS:
            datasets["api_keys"] = apikey_all
        if "orgpolicy" in CHECKS:
            datasets["org_policies"] = orgpol_all
        if "traffic" in CHECKS:
            datasets["ai_traffic"] = traffic_all
        datasets["errors"] = ERRORS
        save_single(summary, datasets, args.local)
    log.info("Selesai. error per-project: %d (lihat bagian errors)", len(ERRORS))


if __name__ == "__main__":
    main()
