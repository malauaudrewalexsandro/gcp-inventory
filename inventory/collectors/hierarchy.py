"""Hierarki resource (organisasi -> folder -> project).

Dua kegunaan:
1. enrich_hierarchy(): menambahkan nama organisasi dan path folder ke tiap project (untuk laporan).
2. hierarchy_iam():    membaca IAM di level folder dan organisasi. Binding di level ini DIWARISI
                       oleh semua project di bawahnya, jadi tidak terlihat di IAM project saja.
"""
from .. import state
from ..flags import base_flags
from ..util import err


def _folder_info(name):
    """Ambil parent dan display_name sebuah folder. Hasil di-cache (aman dipakai banyak thread)."""
    with state.LOCK:
        if name in state.FOLDER_CACHE:
            return state.FOLDER_CACHE[name]
    f = state.FOLDERS.get_folder(name=name)
    info = {"parent": f.parent, "display_name": f.display_name}
    with state.LOCK:
        state.FOLDER_CACHE[name] = info
    return info


def collect_ancestors(projects):
    """Semua folder/organisasi di atas project-project itu (tanpa duplikat): {resource: display_name}.

    Nama organisasi dibiarkan kosong di sini; diambil saat membaca IAM-nya di hierarchy_iam().
    """
    found = {}
    for p in projects:
        cur = p.get("parent", "")
        # Naik terus ke atas sampai organisasi, atau sampai bertemu resource yang sudah tercatat.
        while cur and cur not in found:
            found[cur] = ""
            if cur.startswith("folders/"):
                try:
                    info = _folder_info(cur)
                    found[cur] = info["display_name"]
                    cur = info["parent"]
                except Exception as e:
                    err("-", f"hierarchy:get_folder:{cur}", e)
                    break
            else:
                break  # sudah sampai organisasi
    return found


def enrich_hierarchy(projects):
    """Tambahkan org_id, org_name dan folder_path (nama folder, bukan ID) ke tiap project. Hasil di-cache."""
    org_cache = {}
    for p in projects:
        names, cur, org_id, org_name = [], p.get("parent", ""), "", ""
        while cur:
            if cur.startswith("folders/"):
                try:
                    info = _folder_info(cur)
                except Exception as e:
                    err("-", f"hierarchy:get_folder:{cur}", e)
                    break
                names.append(info["display_name"])
                cur = info["parent"]
            elif cur.startswith("organizations/"):
                org_id = cur
                if cur not in org_cache:
                    try:
                        org_cache[cur] = state.ORGS.get_organization(name=cur).display_name
                    except Exception as e:
                        err("-", f"hierarchy:get_org:{cur}", e)
                        org_cache[cur] = ""
                org_name = org_cache[cur]
                break
            else:
                break
        # names dikumpulkan dari bawah ke atas, jadi dibalik supaya terbaca "Folder Atas / Folder Bawah".
        p["org_id"], p["org_name"], p["folder_path"] = org_id, org_name, " / ".join(reversed(names))


def hierarchy_iam(projects):
    """IAM di level folder dan organisasi (diwarisi semua project di bawahnya). Satu baris per binding per member."""
    rows = []
    for res, disp in collect_ancestors(projects).items():
        rtype = "folder" if res.startswith("folders/") else "organization"

        # Ambil IAM policy sesuai jenis resource.
        try:
            if rtype == "folder":
                policy = state.FOLDERS.get_iam_policy(request={"resource": res})
            else:
                policy = state.ORGS.get_iam_policy(request={"resource": res})
                try:
                    disp = state.ORGS.get_organization(name=res).display_name
                except Exception:
                    pass  # nama org hanya pelengkap; kalau gagal tetap lanjut
        except Exception as e:
            err("-", f"hierarchy_iam:{res}", e)
            continue

        # Pecah binding menjadi satu baris per member, dengan aturan flag yang sama seperti IAM project.
        for b in policy.bindings:
            has_cond = bool(b.condition and b.condition.expression)
            for m in b.members:
                mtype, flags = base_flags(b.role, m)
                rows.append({"resource": res, "resource_type": rtype, "display_name": disp, "role": b.role,
                             "member": m, "member_type": mtype, "has_condition": has_cond,
                             "flags": ";".join(flags)})
    return rows
