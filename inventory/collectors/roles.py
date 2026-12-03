"""Analisis isi permission tiap role yang dipakai.

Menangkap role berbahaya walaupun namanya tidak mengandung "admin", terutama custom role
(mis. "Compute_devops_custom" yang ternyata berisi iam.serviceAccountKeys.create).
"""
from concurrent.futures import ThreadPoolExecutor

from .. import config, state
from ..flags import is_custom_role
from ..util import err


def _risky(perms):
    """Ambil permission yang termasuk RISKY_PERMISSIONS atau berakhiran .setIamPolicy, terurut."""
    return sorted(p for p in perms if p in config.RISKY_PERMISSIONS or p.endswith(config.RISKY_PERMISSION_SUFFIXES))


def analyze_roles(role_names):
    """Baca daftar izin tiap role (bawaan maupun custom) dan tandai yang memuat izin berbahaya (RISKY_PERMISSIONS).

    Satu baris output per role unik. Role dasar (Owner/Editor/Writer) tidak dibaca isinya karena
    sudah ditandai PRIMITIVE_ROLE di binding.
    """
    def one(role):
        rtype = "PRIMITIVE" if role in config.PRIMITIVE_ROLES else ("CUSTOM" if is_custom_role(role) else "PREDEFINED")
        row = {"role": role, "role_type": rtype, "title": "", "permission_count": "",
               "risky_permissions": [], "flags": ""}
        if rtype == "PRIMITIVE":
            return row  # sudah ditandai PRIMITIVE_ROLE di binding
        try:
            r = state.IAM.get_role(request={"name": role})
            perms = list(r.included_permissions)
            risky = _risky(perms)
            flags = []
            if risky:
                flags.append("RISKY_PERMISSIONS")
            if r.deleted:
                flags.append("ROLE_DELETED")   # custom role yang sudah dihapus tapi masih dirujuk
            row.update({"title": r.title, "permission_count": len(perms), "risky_permissions": risky,
                        "flags": ";".join(flags)})
        except Exception as e:
            err("-", f"role:{role}", e)
            row["flags"] = "ROLE_UNREADABLE"     # tidak bisa dibaca -> perlu ditinjau manual
        return row

    # Dibaca paralel; urutan hasil mengikuti urutan nama role (sorted) supaya stabil antar run.
    with ThreadPoolExecutor(max_workers=config.WORKERS) as ex:
        return list(ex.map(one, sorted(role_names)))


def apply_role_flags(binding_lists, role_rows):
    """Tambahkan flag RISKY_PERMISSIONS ke binding yang rolenya memuat izin berbahaya.

    binding_lists: list berisi beberapa list binding (mis. [binding_project, binding_hierarki]); diubah di tempat.
    role_rows:     hasil analyze_roles().
    """
    risky = {r["role"] for r in role_rows if "RISKY_PERMISSIONS" in r["flags"].split(";")}
    for rows in binding_lists:
        for b in rows:
            fl = [f for f in b["flags"].split(";") if f]
            if b["role"] in risky and "RISKY_PERMISSIONS" not in fl:
                fl.append("RISKY_PERMISSIONS")
            b["flags"] = ";".join(fl)
