"""Daftar API key dan restriksinya (Panduan Audit Step 2A).

Isi key TIDAK pernah diambil: get_key_string tidak dipanggil, list_keys hanya mengembalikan metadata.
"""
from .. import state
from ..util import err, iso

# Service AI yang dipantau; key yang diizinkan ke salah satunya diberi flag informasi AI_API_ALLOWED.
_AI_APIS = ("generativelanguage.googleapis.com", "aiplatform.googleapis.com")


def _key_flags(apis, app, ips, refs):
    """Flag risiko sebuah API key berdasarkan restriksinya."""
    flags = []
    if not apis:
        flags.append("UNRESTRICTED_API")          # boleh memanggil API apa saja
    if not app:
        flags.append("NO_APP_RESTRICTION")        # boleh dipakai dari mana saja (IP/website/app apa pun)
    elif (app == "server_key_restrictions" and not ips) or (app == "browser_key_restrictions" and not refs):
        flags.append("EMPTY_APP_RESTRICTION")     # jenis restriksi dipilih tapi daftarnya kosong
    if any(a in _AI_APIS for a in apis):
        flags.append("AI_API_ALLOWED")            # informasi saja: key bisa dipakai ke Gemini/Vertex AI
    return flags


def list_api_keys(pid):
    """Daftar API key + restriksinya. TIDAK pernah mengambil isi key (get_key_string tidak dipanggil)."""
    rows = []
    try:
        for k in state.APIKEYS.list_keys(request={"parent": f"projects/{pid}/locations/global"}):
            r = k.restrictions
            apis = [t.service for t in r.api_targets]                       # API restrictions
            app = r._pb.WhichOneof("client_restrictions") or ""            # jenis application restriction
            ips = list(r.server_key_restrictions.allowed_ips)               # IP addresses
            refs = list(r.browser_key_restrictions.allowed_referrers)       # Websites
            android = [a.package_name for a in r.android_key_restrictions.allowed_applications]
            ios = list(r.ios_key_restrictions.allowed_bundle_ids)
            rows.append({
                "project_id": pid, "key_uid": k.uid, "display_name": k.display_name,
                "created": iso(k.create_time), "allowed_apis": apis,
                "app_restriction": app.replace("_key_restrictions", ""),   # server / browser / android / ios
                "allowed_ips": ips, "allowed_referrers": refs,
                "allowed_android_apps": android, "allowed_ios_bundles": ios,
                "flags": ";".join(_key_flags(apis, app, ips, refs)),
            })
    except Exception as e:
        err(pid, "api_keys", e)
    return rows
