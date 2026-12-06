"""Aturan flag untuk binding IAM (siapa punya role apa).

Fungsi di sini murni (tidak memanggil API), sehingga mudah diuji dengan unit test.
Flag berbasis isi permission role (RISKY_PERMISSIONS) ditambahkan terpisah di collectors/roles.py.
"""
from common.flags import INVENTORY_INFO_FLAGS

from . import config


def is_admin_role(role):
    """True jika role termasuk daftar ADMIN_ROLES, atau namanya berakhiran admin / admin.vN."""
    return role in config.ADMIN_ROLES or bool(config.ADMIN_NAME_RE.search(role.rsplit("/", 1)[-1]))


def is_custom_role(role):
    """True jika role adalah custom role (dibuat sendiri di project atau organisasi)."""
    return role.startswith(("projects/", "organizations/"))


def base_flags(role, member):
    """Flag dasar sebuah binding berdasarkan member dan NAMA role.

    Mengembalikan (member_type, daftar_flag). Contoh member: "user:a@b.com", "serviceAccount:x@y",
    "group:g@b.com", "allUsers", "deleted:user:...".
    """
    mtype, _, ident = member.partition(":")
    flags = []

    # Akses publik: siapa pun di internet / siapa pun yang punya akun Google.
    if member in ("allUsers", "allAuthenticatedUsers"):
        flags.append("PUBLIC")

    # Member yang sudah dihapus tapi binding-nya masih tertinggal.
    if mtype == "deleted":
        flags.append("DELETED_MEMBER")

    # User/group dari domain di luar ALLOWED_DOMAINS (mis. @gmail.com).
    if mtype in ("user", "group") and "@" in ident:
        if ident.split("@")[-1].lower() not in config.ALLOWED_DOMAINS:
            flags.append("EXTERNAL_DOMAIN")

    # Role dasar (Owner/Editor/Writer); kalau dipegang service account, flag tambahan.
    # Role admin hanya dicek kalau BUKAN role dasar (elif), sama seperti versi lama.
    if role in config.PRIMITIVE_ROLES:
        flags.append("PRIMITIVE_ROLE")
        if mtype == "serviceAccount":
            flags.append("SA_WITH_PRIMITIVE_ROLE")
    elif is_admin_role(role):
        flags.append("ADMIN_ROLE")

    # Custom role ditandai sebagai informasi (isinya dinilai di collectors/roles.py).
    if is_custom_role(role):
        flags.append("CUSTOM_ROLE")

    return mtype, flags


def has_risk(flags):
    """True jika string flag ("A;B;C") mengandung minimal satu flag risiko (bukan sekadar informasi)."""
    return bool(set(f for f in flags.split(";") if f) - INVENTORY_INFO_FLAGS)
