"""Daftar project yang akan di-scan, plus info billing per project."""
import json

from .. import state
from ..util import err, iso


def project_row(p):
    """Ubah objek Project dari API menjadi dict baris output.

    billing_* dikosongkan dulu; diisi belakangan oleh get_billing() di tahap per-project.
    org_id/org_name/folder_path diisi oleh collectors.hierarchy.enrich_hierarchy().
    """
    return {
        "project_id": p.project_id,
        "project_number": p.name.split("/")[-1],   # name berformat "projects/<nomor>"
        "display_name": p.display_name,
        "state": p.state.name,
        "parent": p.parent,                         # "folders/<id>" atau "organizations/<id>"
        "billing_account": "",
        "billing_enabled": "",
        "create_time": iso(p.create_time),
        "labels": json.dumps(dict(p.labels)),       # disimpan sebagai string JSON
    }


def _walk_scope(root, rows, seen):
    """Telusuri folder secara rekursif (BFS) di bawah organizations/ID atau folders/ID, kumpulkan project ACTIVE.

    root: titik awal penelusuran.
    rows: list hasil (diisi di tempat).
    seen: set parent yang sudah dikunjungi, mencegah dobel saat beberapa scope saling tumpang tindih.
    """
    queue = [root]
    while queue:
        parent = queue.pop(0)
        if parent in seen:
            continue
        seen.add(parent)

        # Project yang langsung berada di bawah parent ini.
        try:
            for p in state.RM.list_projects(parent=parent):
                if p.state.name == "ACTIVE":
                    rows.append(project_row(p))
        except Exception as e:
            err("-", f"scope:list_projects:{parent}", e)

        # Subfolder di bawah parent ini masuk antrean untuk ditelusuri berikutnya.
        try:
            for f in state.FOLDERS.list_folders(parent=parent):
                if f.state.name == "ACTIVE":
                    queue.append(f.name)
        except Exception as e:
            err("-", f"scope:list_folders:{parent}", e)


def list_projects(scope=""):
    """Kumpulkan project yang akan di-scan.

    Tanpa scope: semua project ACTIVE yang bisa dilihat identitas yang menjalankan script.
    Dengan scope: hanya di bawah org/folder/project yang disebut (pisah koma).
    """
    rows = []
    scopes = [s.strip() for s in scope.split(",") if s.strip()]

    # --- Tanpa scope: satu pencarian ke semua project yang terlihat ---
    if not scopes:
        for p in state.RM.search_projects(request={"query": "state:ACTIVE"}):
            rows.append(project_row(p))
        return rows

    # --- Dengan scope: proses tiap scope sesuai jenisnya ---
    seen = set()
    for s in scopes:
        if s.startswith("projects/"):
            try:
                p = state.RM.get_project(name=s)
                if p.state.name == "ACTIVE":
                    rows.append(project_row(p))
            except Exception as e:
                err("-", f"scope:get_project:{s}", e)
        elif s.startswith(("organizations/", "folders/")):
            _walk_scope(s, rows, seen)
        else:
            err("-", "scope", ValueError(f"scope tidak dikenal: {s} (pakai organizations/ID, folders/ID atau projects/ID)"))

    # Buang duplikat berdasarkan project_id (project yang sama bisa muncul dari dua scope).
    uniq = {r["project_id"]: r for r in rows}
    return list(uniq.values())


def get_billing(pid):
    """Kembalikan (billing_account_name, billing_enabled) sebuah project. Gagal -> ("", "") dan dicatat."""
    try:
        info = state.BILLING.get_project_billing_info(name=f"projects/{pid}")
        return info.billing_account_name, info.billing_enabled
    except Exception as e:
        err(pid, "billing", e)
        return "", ""
