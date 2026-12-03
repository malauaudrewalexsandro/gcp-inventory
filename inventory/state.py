"""State bersama selama SATU run.

Modul lain mengakses nilai di sini lewat `state.NAMA` (bukan `from state import NAMA`),
supaya perubahan saat runtime (mis. client dibuat di init_clients, CHECKS dikurangi
karena library tidak ada) langsung terlihat oleh semua modul.
"""
import threading

from . import config

# --- Pengaturan yang bisa diubah lewat argumen CLI (--checks, --scope, --bq-dataset) ---
CHECKS = set(config.DEFAULT_CHECKS)      # pengecekan tambahan yang aktif
SCOPE = config.DEFAULT_SCOPE             # batas cakupan scan
BQ_DATASET = config.DEFAULT_BQ_DATASET   # tujuan BigQuery (kosong = tidak ditulis)

# --- Daftar error per langkah; ikut disimpan di output bagian "errors" ---
ERRORS = []

# --- Client Google Cloud; diisi oleh clients.init_clients() ---
RM = None          # Resource Manager: projects (list, IAM policy)
FOLDERS = None     # Resource Manager: folders
ORGS = None        # Resource Manager: organizations
BILLING = None     # Cloud Billing
RUN_SVC = None     # Cloud Run services
RUN_JOB = None     # Cloud Run jobs
IAM = None         # IAM Admin (service account, key, role)
STORAGE = None     # Cloud Storage (hanya jika tidak --local)
APIKEYS = None     # API Keys (opsional, CHECKS "apikeys")
ORGPOLICY = None   # Organization Policy (opsional, CHECKS "orgpolicy")
ADC = None         # credentials ADC mentah untuk query PromQL (opsional, CHECKS "traffic")

# --- Cache folder (dipakai bersama oleh banyak thread, jadi dijaga lock) ---
LOCK = threading.Lock()
FOLDER_CACHE = {}
