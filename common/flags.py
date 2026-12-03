"""Katalog flag: SATU-SATUNYA tempat yang mendefinisikan arti dan tingkat keparahan (severity) tiap flag.

Dipakai oleh dua sisi:
- inventory (pengumpul data) memakai INVENTORY_INFO_FLAGS untuk menghitung angka "flagged_*" di ringkasan.
- report (pembuat laporan) memakai FLAG_INFO dan REPORT_INFO_FLAGS untuk severity dan teks temuan.

PENTING: kalau inventory mengeluarkan flag baru, daftarkan juga di FLAG_INFO di bawah.
Flag yang tidak terdaftar tetap muncul di laporan, tetapi otomatis dianggap severity "Low".

Catatan: flag KEY_OLDER_THAN_<N>D tidak ada di FLAG_INFO karena namanya dinamis
(N = KEY_MAX_AGE_DAYS); flag itu ditangani khusus di report/findings.py sebagai "High".
"""

# flag -> (severity, deskripsi singkat yang tampil di laporan).
# Ubah severity di sini kalau ingin menaikkan/menurunkan tingkat risiko sebuah flag.
FLAG_INFO = {
    # --- IAM (binding role ke member) ---
    "PUBLIC": ("High", "Exposed to the public (allUsers/allAuthenticatedUsers)"),
    "SA_WITH_PRIMITIVE_ROLE": ("High", "Service account holds a primitive role"),
    "RISKY_PERMISSIONS": ("High", "Role contains privilege-escalation permissions"),
    "PRIMITIVE_ROLE": ("Medium", "Primitive role (Owner/Editor/Writer)"),
    "ADMIN_ROLE": ("Medium", "Admin-equivalent role"),
    "EXTERNAL_DOMAIN": ("Medium", "Member from a domain outside the allowed list"),
    "DELETED_MEMBER": ("Low", "Deleted member still has a binding"),
    # --- Service account key ---
    "USER_MANAGED_KEY": ("Low", "Service account uses a user-managed key"),
    "NO_EXPIRY": ("Medium", "Key has no expiration date"),
    # --- API key ---
    "UNRESTRICTED_API": ("High", "API key has no API restriction"),
    "NO_APP_RESTRICTION": ("High", "API key has no application/IP/referrer restriction"),
    "EMPTY_APP_RESTRICTION": ("High", "API key application restriction exists but is empty"),
    # --- Organization policy ---
    "NOT_ENFORCED": ("Medium", "Organization policy not enforced"),
    # --- Trafik API AI ---
    "HAS_429": ("Medium", "429 responses (quota/limit exceeded) on AI API"),
    "SPIKE_200": ("High", "AI API traffic spike (successful)"),
    "SPIKE_429": ("High", "AI API traffic spike (429)"),
}

# Flag yang sifatnya INFORMASI, bukan temuan risiko.
# Dua daftar ini sengaja berbeda (sama seperti di versi lama sebelum refactor):
# - Di inventory, hanya CUSTOM_ROLE yang dikecualikan saat menghitung "flagged_iam_bindings".
# - Di report, AI_API_ALLOWED juga dikecualikan supaya API key yang sudah dibatasi ke API AI
#   tidak muncul sebagai temuan.
INVENTORY_INFO_FLAGS = {"CUSTOM_ROLE"}
REPORT_INFO_FLAGS = {"CUSTOM_ROLE", "AI_API_ALLOWED"}
