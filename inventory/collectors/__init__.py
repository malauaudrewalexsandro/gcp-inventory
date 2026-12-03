"""Pengumpul data. Satu file per jenis data, dipetakan ke Panduan Audit:

    projects.py   daftar project (sesuai SCOPE) + info billing
    hierarchy.py  nama org/folder tiap project + IAM yang diwarisi dari folder/org
    cloudrun.py   Cloud Run services & jobs
    iam.py        service account, user-managed key (Step 2B), IAM binding project (Bagian 2 poin 3)
    roles.py      isi permission tiap role -> deteksi role berbahaya walau namanya tidak "admin"
    apikeys.py    API key & restriksinya (Step 2A)
    orgpolicy.py  status organization policy (Bagian 2 poin 2)
    traffic.py    trafik API AI per credential & response code (Step 1)
"""
