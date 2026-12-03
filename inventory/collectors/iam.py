"""Audit identitas di level project:
- service account dan user-managed key-nya (Panduan Audit Step 2B),
- IAM binding project beserta flag risikonya (Panduan Audit Bagian 2 poin 3).
"""
from google.cloud import iam_admin_v1

from .. import config, state
from ..flags import base_flags
from ..util import err, iso


def _key_flags(k):
    """Flag untuk satu user-managed key: selalu USER_MANAGED_KEY, plus umur & masa berlaku. Kembalikan (umur_hari, flags)."""
    age = (config.NOW - k.valid_after_time).days if k.valid_after_time else ""
    flags = ["USER_MANAGED_KEY"]
    if age != "" and age > config.KEY_MAX_AGE_DAYS:
        flags.append(f"KEY_OLDER_THAN_{config.KEY_MAX_AGE_DAYS}D")
    # Key tanpa kedaluwarsa dilaporkan API dengan tanggal berakhir tahun 9999.
    if k.valid_before_time and k.valid_before_time.year >= 9999:
        flags.append("NO_EXPIRY")
    return age, flags


def audit_project(pid):
    """Kembalikan (service_accounts, sa_keys, iam_bindings) untuk satu project."""
    sas, keys, bindings = [], [], []
    user_managed = iam_admin_v1.ListServiceAccountKeysRequest.KeyType.USER_MANAGED

    # --- Service account + user-managed key (key JSON buatan user; key milik Google tidak diambil) ---
    try:
        for sa in state.IAM.list_service_accounts(request={"name": f"projects/{pid}"}):
            count = 0
            try:
                resp = state.IAM.list_service_account_keys(request={
                    "name": f"projects/{pid}/serviceAccounts/{sa.email}",
                    "key_types": [user_managed],
                })
                for k in resp.keys:
                    count += 1
                    age, flags = _key_flags(k)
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

    # --- IAM policy project + flag risiko (satu baris per role per member) ---
    # Catatan: hanya binding di level project; yang diwarisi dari folder/org ada di hierarchy.py.
    try:
        policy = state.RM.get_iam_policy(request={"resource": f"projects/{pid}"})
        for b in policy.bindings:
            has_cond = bool(b.condition and b.condition.expression)   # binding dengan IAM condition
            for m in b.members:
                mtype, flags = base_flags(b.role, m)
                bindings.append({
                    "project_id": pid, "role": b.role, "member": m, "member_type": mtype,
                    "has_condition": has_cond, "flags": ";".join(flags),
                })
    except Exception as e:
        err(pid, "iam_policy", e)

    return sas, keys, bindings
