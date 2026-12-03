"""API Google Cloud PALSU untuk uji regresi tanpa akses GCP.

Memasang modul tiruan `google.cloud.*`, `google.auth` dan `google.auth.transport.requests` ke sys.modules,
berisi data buatan yang sengaja mencakup banyak cabang logika: project aktif/terhapus, folder bertingkat,
binding berisiko, custom role, API key berbagai restriksi, org policy berbagai jenis, trafik dengan spike,
serta berbagai jenis error (PermissionDenied, NotFound, SERVICE_DISABLED, dll.).

Dipakai oleh run_regression.py. Tidak dipakai di produksi.

Environment variable khusus:
    FAKE_GCS_DIR     folder tujuan "upload" bucket palsu (mode non --local)
    FAKE_BQ_DUMP     file JSON tempat mencatat semua load BigQuery palsu
    FAKE_NO_APIKEYS  jika "1", modul api_keys_v2 sengaja tidak tersedia (uji kegagalan init)
"""
import atexit
import json
import os
import sys
import types
from datetime import datetime, timezone
from types import SimpleNamespace as NS

UTC = timezone.utc


# =============================================================================
# Exception tiruan (nama class-nya yang dicek oleh kode, mis. type(e).__name__ == "PermissionDenied")
# =============================================================================
class PermissionDenied(Exception):
    pass


class NotFound(Exception):
    pass


class InvalidArgument(Exception):
    pass


class ServiceUnavailable(Exception):
    pass


class Oneof:
    """Tiruan `_pb` protobuf: WhichOneof() mengembalikan nama field oneof yang terisi."""
    def __init__(self, value):
        self.value = value

    def WhichOneof(self, _name):
        return self.value


def dt(y, m, d):
    return datetime(y, m, d, tzinfo=UTC)


# =============================================================================
# Data: hierarki org -> folder -> project
# =============================================================================
def _project(pid, num, parent, state="ACTIVE"):
    return NS(project_id=pid, name=f"projects/{num}", display_name=pid.upper(), state=NS(name=state),
              parent=parent, create_time=dt(2026, 1, 15), labels={"team": "qa"} if pid == "p-alpha" else {})


PROJECTS = [
    _project("p-alpha", 111, "folders/100"),
    _project("p-beta", 222, "folders/200"),
    _project("p-gamma", 333, "organizations/999"),
    _project("p-deleted", 444, "folders/100", state="DELETE_REQUESTED"),
]
FOLDERS = {
    "folders/100": NS(name="folders/100", parent="organizations/999", display_name="Engineering", state=NS(name="ACTIVE")),
    "folders/200": NS(name="folders/200", parent="folders/100", display_name="Team-A", state=NS(name="ACTIVE")),
    "folders/300": NS(name="folders/300", parent="folders/100", display_name="Old", state=NS(name="DELETE_REQUESTED")),
}


def _b(role, members, cond=""):
    """Binding IAM tiruan."""
    return NS(role=role, members=members, condition=NS(expression=cond) if cond is not None else None)


IAM_POLICIES = {
    "projects/p-alpha": [
        _b("roles/owner", ["user:a@mii.co.id", "serviceAccount:sa1@p-alpha.iam.gserviceaccount.com"]),
        _b("roles/editor", ["user:x@gmail.com"]),
        _b("roles/viewer", ["allUsers", "deleted:user:old@mii.co.id?uid=1"]),
        _b("roles/compute.admin", ["group:ops@metrodata.co.id"], cond="request.time < timestamp('2027-01-01')"),
        _b("projects/p-alpha/roles/devopsCustom", ["serviceAccount:ci@p-alpha.iam.gserviceaccount.com"]),
        _b("roles/iam.serviceAccountUser", ["user:b@mii.co.id"]),
        _b("roles/writer", ["user:c@mii.co.id"], cond=None),
        # Role admin tanpa izin berbahaya & member internal -> hanya ADMIN_ROLE (menguji severity-nya sendiri).
        _b("roles/bigquery.admin", ["user:f@mii.co.id"]),
        _b("roles/compute.instanceAdmin.v1", ["user:h@metrodata.co.id"]),
    ],
    "projects/p-beta": [
        _b("roles/viewer", ["user:d@metrodata.co.id"]),
        _b("organizations/999/roles/oldRole", ["user:e@mii.co.id"]),
        _b("roles/unknown.role", ["group:g@outside.org"]),
    ],
    "folders/100": [
        _b("roles/resourcemanager.folderAdmin", ["user:z@outside.com"]),
        _b("roles/editor", ["serviceAccount:x@other.iam.gserviceaccount.com"]),
    ],
    "organizations/999": [
        _b("roles/resourcemanager.organizationAdmin", ["user:root@example.com"]),
        _b("roles/viewer", ["domain:example.com"]),
    ],
}
ROLES = {
    "roles/compute.admin": NS(title="Compute Admin", deleted=False,
                              included_permissions=["compute.instances.create", "iam.serviceAccounts.actAs"]),
    "roles/viewer": NS(title="Viewer", deleted=False, included_permissions=["resourcemanager.projects.get"]),
    "roles/bigquery.admin": NS(title="BigQuery Admin", deleted=False, included_permissions=["bigquery.tables.delete"]),
    "roles/compute.instanceAdmin.v1": NS(title="Compute Instance Admin", deleted=False,
                                         included_permissions=["compute.instances.delete"]),
    "roles/iam.serviceAccountUser": NS(title="SA User", deleted=False, included_permissions=["iam.serviceAccounts.actAs"]),
    "roles/resourcemanager.folderAdmin": NS(title="Folder Admin", deleted=False,
                                            included_permissions=["resourcemanager.folders.setIamPolicy"]),
    "roles/resourcemanager.organizationAdmin": NS(title="Org Admin", deleted=False,
                                                  included_permissions=["resourcemanager.organizations.setIamPolicy",
                                                                        "orgpolicy.policy.set"]),
    "projects/p-alpha/roles/devopsCustom": NS(title="Devops custom", deleted=False,
                                              included_permissions=["iam.serviceAccountKeys.create",
                                                                    "storage.buckets.setIamPolicy", "compute.disks.get"]),
    "organizations/999/roles/oldRole": NS(title="Old", deleted=True, included_permissions=[]),
}


# =============================================================================
# Client tiruan
# =============================================================================
class ProjectsClient:
    def search_projects(self, request):
        return [p for p in PROJECTS if p.state.name == "ACTIVE"]

    def get_project(self, name):
        for p in PROJECTS:
            if f"projects/{p.project_id}" == name:
                return p
        raise NotFound(f"{name} not found")

    def list_projects(self, parent):
        return [p for p in PROJECTS if p.parent == parent]

    def get_iam_policy(self, request):
        res = request["resource"]
        if res == "projects/p-gamma":
            raise PermissionDenied("caller lacks resourcemanager.projects.getIamPolicy")
        return NS(bindings=IAM_POLICIES.get(res, []))


class FoldersClient:
    def get_folder(self, name):
        if name not in FOLDERS:
            raise NotFound(name)
        return FOLDERS[name]

    def list_folders(self, parent):
        return [f for f in FOLDERS.values() if f.parent == parent]

    def get_iam_policy(self, request):
        res = request["resource"]
        if res == "folders/200":
            raise PermissionDenied("no folder iam access")
        return NS(bindings=IAM_POLICIES.get(res, []))


class OrganizationsClient:
    def get_organization(self, name):
        return NS(display_name="example.com")

    def get_iam_policy(self, request):
        return NS(bindings=IAM_POLICIES.get(request["resource"], []))


class CloudBillingClient:
    def get_project_billing_info(self, name):
        if name == "projects/p-gamma":
            raise PermissionDenied("billing denied")
        return NS(billing_account_name="billingAccounts/AAA-BBB", billing_enabled=(name != "projects/p-beta"))


class ServicesClient:
    def list_services(self, parent):
        if parent.startswith("projects/p-alpha/"):
            return [NS(name="projects/p-alpha/locations/asia-southeast2/services/svc-a", uri="https://svc-a.run.app",
                       template=NS(containers=[NS(image="img/svc:1")], service_account="run@p-alpha.iam.gserviceaccount.com"),
                       ingress=NS(name="INGRESS_TRAFFIC_ALL"), creator="dev@mii.co.id",
                       create_time=dt(2026, 2, 1), update_time=dt(2026, 3, 1), labels={"env": "dev"})]
        if parent.startswith("projects/p-beta/"):
            raise PermissionDenied("Cloud Run Admin API has not been used in project p-beta (SERVICE_DISABLED)")
        return []


class JobsClient:
    def list_jobs(self, parent):
        if parent == "projects/p-alpha/locations/asia-southeast2":
            return [NS(name="projects/p-alpha/locations/asia-southeast2/jobs/job-a",
                       template=NS(template=NS(containers=[], service_account="job@p-alpha.iam.gserviceaccount.com")),
                       creator="dev@mii.co.id", create_time=dt(1970, 1, 1), update_time=None, labels={})]
        if parent == "projects/p-alpha/locations/us-central1":
            raise NotFound("region not found")             # error biasa: dicatat, loop lanjut
        if parent.startswith("projects/p-beta/"):
            raise PermissionDenied("SERVICE_DISABLED")     # dilewati (bukan error) dan loop berhenti
        if parent.startswith("projects/p-gamma/"):
            raise ServiceUnavailable("network down")       # dicatat sekali, loop berhenti
        return []


class _KeyType:
    USER_MANAGED = "USER_MANAGED"


class IAMClient:
    def list_service_accounts(self, request):
        name = request["name"]
        if name == "projects/p-gamma":
            raise PermissionDenied("iam.serviceAccounts.list denied")
        if name == "projects/p-alpha":
            return [NS(email="sa1@p-alpha.iam.gserviceaccount.com", unique_id="1001", display_name="SA one", disabled=False),
                    NS(email="sa2@p-alpha.iam.gserviceaccount.com", unique_id="1002", display_name="SA two", disabled=True)]
        return [NS(email="only@p-beta.iam.gserviceaccount.com", unique_id="2001", display_name="", disabled=False)]

    def list_service_account_keys(self, request):
        name = request["name"]
        if "sa2@" in name:
            raise PermissionDenied("keys denied")
        if "sa1@" in name:
            return NS(keys=[
                NS(name=f"{name}/keys/aaaaaaaa1111", valid_after_time=dt(2025, 1, 1), valid_before_time=datetime(9999, 12, 31, tzinfo=UTC)),
                NS(name=f"{name}/keys/bbbbbbbb2222", valid_after_time=dt(2026, 11, 1), valid_before_time=dt(2027, 1, 1)),
                NS(name=f"{name}/keys/cccccccc3333", valid_after_time=None, valid_before_time=None),
            ])
        return NS(keys=[])

    def get_role(self, request):
        name = request["name"]
        if name not in ROLES:
            raise NotFound(f"role {name} not found")
        return ROLES[name]


class StorageClient:
    """Bucket palsu: upload ditulis ke folder FAKE_GCS_DIR/<bucket>/<path>."""
    def bucket(self, b):
        base = os.environ.get("FAKE_GCS_DIR", "fake_gcs")

        class Blob:
            def __init__(self, path):
                self.path = path

            def upload_from_string(self, data, content_type=None):
                full = os.path.join(base, b, self.path)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as f:
                    f.write(data)
                with open(full + ".content_type", "w") as f:
                    f.write(str(content_type))

        return NS(blob=Blob)


def _key(uid, name, apis, which, ips=(), refs=(), android=(), ios=()):
    """API key tiruan."""
    return NS(uid=uid, display_name=name, create_time=dt(2026, 4, 1), restrictions=NS(
        api_targets=[NS(service=a) for a in apis], _pb=Oneof(which),
        server_key_restrictions=NS(allowed_ips=list(ips)),
        browser_key_restrictions=NS(allowed_referrers=list(refs)),
        android_key_restrictions=NS(allowed_applications=[NS(package_name=p) for p in android]),
        ios_key_restrictions=NS(allowed_bundle_ids=list(ios))))


class ApiKeysClient:
    def list_keys(self, request):
        parent = request["parent"]
        if parent.startswith("projects/p-gamma/"):
            raise PermissionDenied("apikeys denied")
        if parent.startswith("projects/p-alpha/"):
            return [
                _key("uid-1", "unrestricted", [], None),
                _key("uid-2", "ai-empty-ip", ["generativelanguage.googleapis.com"], "server_key_restrictions"),
                _key("uid-3", "maps-web", ["maps.googleapis.com"], "browser_key_restrictions", refs=["https://x.id/*"]),
                _key("uid-4", "", ["aiplatform.googleapis.com"], "android_key_restrictions", android=["com.x"]),
                _key("uid-5", "ai-ok", ["generativelanguage.googleapis.com"], "server_key_restrictions", ips=["1.2.3.4"]),
            ]
        return []


def _rule(kind, enforce=False, allowed=(), denied=()):
    return NS(_pb=Oneof(kind), enforce=enforce, values=NS(allowed_values=list(allowed), denied_values=list(denied)))


ORG_POLICY = {
    "iam.disableServiceAccountKeyCreation": NS(spec=NS(rules=[_rule("enforce", True)])),
    "iam.managed.disableServiceAccountKeyCreation": NotFound("constraint not found"),
    "iam.disableServiceAccountKeyUpload": NS(spec=None),
    "iam.allowedPolicyMemberDomains": NS(spec=NS(rules=[_rule("values", allowed=["C0abc"])])),
    "iam.automaticIamGrantsForDefaultServiceAccounts": NS(spec=NS(rules=[_rule("values", denied=["x"])])),
    "compute.vmExternalIpAccess": NS(spec=NS(rules=[_rule("deny_all")])),
    "compute.requireOsLogin": NS(spec=NS(rules=[_rule("enforce", False)])),
    "storage.publicAccessPrevention": NS(spec=NS(rules=[_rule("allow_all")])),
    "sql.restrictPublicIp": InvalidArgument("not applicable"),
    "ainotebooks.restrictPublicIp": NS(spec=NS(rules=[_rule("enforce", True), _rule("enforce", False)])),
}


class OrgPolicyClient:
    def get_effective_policy(self, name):
        constraint = name.rsplit("/", 1)[-1]
        if name.startswith("projects/p-gamma/"):
            raise PermissionDenied("orgpolicy denied")
        if name.startswith("projects/p-beta/") and constraint == "ainotebooks.restrictPublicIp":
            raise PermissionDenied("orgpolicy denied for this constraint")
        v = ORG_POLICY.get(constraint, NS(spec=None))
        if isinstance(v, Exception):
            raise v
        return v


# --- Trafik: timestamp tetap supaya peak_time sama di setiap run ---
T0 = 1764547200.0  # 2025-12-01 00:00 UTC


def _series(code, method, cred, values):
    return {"metric": {"project_id": "p-alpha", "service": "generativelanguage.googleapis.com", "method": method,
                       "credential_id": cred, "response_code": code},
            "values": [[T0 + i * 3600, v] for i, v in enumerate(values)]}


class _Resp:
    def __init__(self, status_code, body):
        self.status_code, self.body = status_code, body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self.body


class AuthorizedSession:
    def __init__(self, creds):
        self.creds = creds

    def get(self, url, params=None, timeout=None):
        if "/projects/p-alpha/" in url:
            return _Resp(200, {"status": "success", "data": {"result": [
                _series("200", "CountTokens", "apikey:uid-5", ["0.001", "0.001", "0.05", "NaN", "0"]),
                _series("429", "GenerateContent", "apikey:uid-1", ["0.01", "0.01", "0.2"]),
                _series("200", "ListModels", "serviceaccount:123", ["0", "0"]),
                _series("404", "CountTokens", "", ["0.0003"]),
                _series("200", "GenerateContent", "apikey:uid-2", ["0.5", "0.5", "0.5"]),
                # Tepat 2 jam aktif dengan lonjakan: TIDAK boleh SPIKE (syarat minimal 3 jam aktif).
                _series("200", "EmbedContent", "apikey:uid-4", ["0.001", "0.05"]),
                # Tepat 3 jam aktif di batas ambang (puncak == factor x rata-rata) untuk menguji operator >=.
                _series("429", "CountTokens", "apikey:uid-3", ["0.001", "0.001", "0.004"]),
            ]}})
        if "/projects/p-beta/" in url:
            return _Resp(200, {"status": "error", "error": "bad query"})
        return _Resp(403, {})


# =============================================================================
# BigQuery tiruan: semua load dicatat lalu ditulis ke FAKE_BQ_DUMP saat proses selesai
# =============================================================================
BQ_LOADS = []


def _dump_bq():
    path = os.environ.get("FAKE_BQ_DUMP")
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(BQ_LOADS, f, indent=1, default=str)


atexit.register(_dump_bq)


class _BQClient:
    def __init__(self, project=None):
        self.project = project

    def load_table_from_json(self, rows, table, job_config=None):
        if table.endswith(".roles"):
            raise PermissionDenied("bq denied for roles table")   # uji: gagal satu tabel, lainnya lanjut
        BQ_LOADS.append({"table": table, "rows": rows,
                         "schema": [list(s) for s in job_config.kw["schema"]],
                         "options": {k: str(v) for k, v in job_config.kw.items() if k != "schema"}})
        return NS(result=lambda: None)


class _LoadJobConfig:
    def __init__(self, **kw):
        self.kw = kw


def install():
    """Pasang semua modul tiruan ke sys.modules."""
    def mod(name, **attrs):
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        sys.modules[name] = m
        return m

    google = mod("google")
    cloud = mod("google.cloud")
    google.cloud = cloud
    cloud.billing_v1 = mod("google.cloud.billing_v1", CloudBillingClient=CloudBillingClient)
    cloud.iam_admin_v1 = mod("google.cloud.iam_admin_v1", IAMClient=IAMClient,
                             ListServiceAccountKeysRequest=NS(KeyType=_KeyType))
    cloud.resourcemanager_v3 = mod("google.cloud.resourcemanager_v3", ProjectsClient=ProjectsClient,
                                   FoldersClient=FoldersClient, OrganizationsClient=OrganizationsClient)
    cloud.run_v2 = mod("google.cloud.run_v2", ServicesClient=ServicesClient, JobsClient=JobsClient)
    cloud.storage = mod("google.cloud.storage", Client=StorageClient)
    if os.environ.get("FAKE_NO_APIKEYS") != "1":
        cloud.api_keys_v2 = mod("google.cloud.api_keys_v2", ApiKeysClient=ApiKeysClient)
    cloud.orgpolicy_v2 = mod("google.cloud.orgpolicy_v2", OrgPolicyClient=OrgPolicyClient)
    cloud.bigquery = mod("google.cloud.bigquery", Client=_BQClient,
                         SchemaField=lambda name, typ: (name, typ), LoadJobConfig=_LoadJobConfig,
                         WriteDisposition=NS(WRITE_APPEND="WRITE_APPEND"),
                         CreateDisposition=NS(CREATE_IF_NEEDED="CREATE_IF_NEEDED"),
                         SchemaUpdateOption=NS(ALLOW_FIELD_ADDITION="ALLOW_FIELD_ADDITION"))
    auth = mod("google.auth", default=lambda scopes=None: (NS(token="fake"), "fake-project"))
    google.auth = auth
    transport = mod("google.auth.transport")
    auth.transport = transport
    transport.requests = mod("google.auth.transport.requests", AuthorizedSession=AuthorizedSession)
