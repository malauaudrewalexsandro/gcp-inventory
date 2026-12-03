"""Pembuatan semua client Google Cloud.

Credentials diambil otomatis lewat ADC (Application Default Credentials):
- di Cloud Run: identitas service account yang terpasang di job,
- di lokal: hasil `gcloud auth application-default login`.
"""
from google.cloud import billing_v1, iam_admin_v1, resourcemanager_v3, run_v2, storage

from . import state
from .util import err


def init_clients(need_storage):
    """Buat client dan simpan di state.

    need_storage: True jika hasil akan di-upload ke bucket (bukan --local).
    """
    # --- Client inti: kalau gagal (mis. credentials tidak ada), run memang harus berhenti ---
    state.RM = resourcemanager_v3.ProjectsClient()
    state.FOLDERS = resourcemanager_v3.FoldersClient()
    state.ORGS = resourcemanager_v3.OrganizationsClient()
    state.BILLING = billing_v1.CloudBillingClient()
    state.RUN_SVC = run_v2.ServicesClient()
    state.RUN_JOB = run_v2.JobsClient()
    state.IAM = iam_admin_v1.IAMClient()
    if need_storage:
        state.STORAGE = storage.Client()

    # --- Client tambahan: library di-import saat dibutuhkan. Kalau belum terpasang,
    #     pengecekannya dilewati (dihapus dari CHECKS) dan kegagalannya dicatat di errors ---
    if "apikeys" in state.CHECKS:
        try:
            from google.cloud import api_keys_v2
            state.APIKEYS = api_keys_v2.ApiKeysClient()
        except Exception as e:
            err("-", "init:apikeys", e)
            state.CHECKS = state.CHECKS - {"apikeys"}

    if "orgpolicy" in state.CHECKS:
        try:
            from google.cloud import orgpolicy_v2
            state.ORGPOLICY = orgpolicy_v2.OrgPolicyClient()
        except Exception as e:
            err("-", "init:orgpolicy", e)
            state.CHECKS = state.CHECKS - {"orgpolicy"}

    if "traffic" in state.CHECKS:
        try:
            # Trafik dibaca lewat HTTP biasa (endpoint PromQL), jadi yang dibutuhkan credentials mentah.
            import google.auth
            state.ADC, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        except Exception as e:
            err("-", "init:traffic", e)
            state.CHECKS = state.CHECKS - {"traffic"}
