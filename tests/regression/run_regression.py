"""Uji regresi: jalankan versi LAMA (inventory.py + to_csv.py) dan versi BARU (paket modular)
dengan API Google palsu yang sama, lalu pastikan output keduanya identik.

Cara pakai (dari folder root repo):
    python tests/regression/run_regression.py <folder_berisi_inventory.py_dan_to_csv.py_lama>

Yang dibandingkan per skenario:
- semua file output (inventory.json, mode --split, upload bucket palsu, data BigQuery palsu),
  setelah membuang nilai yang memang berbeda tiap run (run_id, waktu run) dan mengurutkan daftar errors
  (urutan error bisa berbeda karena ditulis dari banyak thread);
- exit code dan keberadaan file;
- laporan: findings.csv, projects.csv, runs.csv, run_errors.csv dan isi sel inventory_report.xlsx.
"""
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))

# Environment dasar untuk semua skenario: ambang spike diturunkan supaya flag SPIKE ikut teruji.
BASE_ENV = {"SPIKE_FACTOR": "2", "SPIKE_MIN_REQ_HOUR": "10", "WORKERS": "4"}

# (nama, argumen CLI, env tambahan, apakah laporan juga diuji)
SCENARIOS = [
    ("default+bigquery", ["--local", "--force"], {"BQ_DATASET": "proj.ds"}, True),
    ("scope", ["--local", "--force", "--scope", "folders/100,projects/p-gamma,projects/nope,bogus/1"], {}, True),
    ("split+checks", ["--local", "--force", "--split", "--checks", "apikeys,traffic"], {}, False),
    ("bucket+no-audit", ["--force", "--no-audit"], {"BUCKET": "bkt"}, False),
    ("bucket+split", ["--force", "--split", "--limit", "2"], {"BUCKET": "bkt", "CHECKS": "orgpolicy,roles"}, False),
    ("no-apikeys-lib", ["--local", "--force"], {"FAKE_NO_APIKEYS": "1"}, True),
    ("skip-week", ["--local"], {"RUN_WEEKS": "9"}, False),
    ("no-bucket", ["--force"], {}, False),
    ("force-env+extras", ["--local"], {"FORCE": "1", "ORG_CONSTRAINTS_EXTRA": "x.custom:list,y.other:",
                                       "ADMIN_ROLES_EXTRA": "roles/viewer",
                                       "RISKY_PERMISSIONS_EXTRA": "compute.disks.get"}, True),
    # Faktor rendah: series 2 jam aktif lolos syarat rasio, sehingga hanya syarat "minimal 3 jam" yang mencegah SPIKE.
    ("low-spike-factor", ["--local", "--force"], {"SPIKE_FACTOR": "1.5"}, True),
]

# Program kecil yang memasang API palsu lalu menjalankan versi lama atau baru.
LAUNCHER = r"""
import runpy, sys
sys.path.insert(0, {here!r})
import fake_google; fake_google.install()
mode, target = sys.argv[1], sys.argv[2]
if mode == "old":
    sys.argv = [target] + sys.argv[3:]
    runpy.run_path(target, run_name="__main__")
else:
    sys.path.insert(0, {repo!r})
    sys.argv = [target] + sys.argv[3:]
    runpy.run_module(target, run_name="__main__", alter_sys=True)
"""

# Nilai yang memang berbeda di setiap run (waktu & ID run), dibuang sebelum dibandingkan.
VOLATILE_KEYS = {"run_id", "run_date_wib", "run_at"}
DATE_DIR = re.compile(r"\d{4}/\d{2}/\d{2}")


def normalize(obj):
    """Buang nilai volatile dan urutkan daftar errors supaya perbandingan adil."""
    if isinstance(obj, dict):
        out = {k: normalize(v) for k, v in obj.items() if k not in VOLATILE_KEYS}
        if isinstance(out.get("errors"), list):
            out["errors"] = sorted(out["errors"], key=lambda e: json.dumps(e, sort_keys=True))
        return out
    if isinstance(obj, list):
        return [normalize(x) for x in obj]
    return obj


def read_tree(root):
    """Baca semua file output di bawah root -> {path_relatif: isi_ternormalisasi}."""
    files = {}
    for dp, _, fns in os.walk(root):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = DATE_DIR.sub("DATE", os.path.relpath(full, root))
            with open(full, encoding="utf-8") as f:
                text = f.read()
            if fn.endswith(".json"):
                data = normalize(json.loads(text))
                if fn == "errors.json":       # mode --split: errors berupa list di file sendiri
                    data = sorted(data, key=lambda e: json.dumps(e, sort_keys=True))
                files[rel] = data
            elif fn == "errors.csv":
                lines = text.splitlines()
                files[rel] = lines[:1] + sorted(lines[1:])
            else:
                files[rel] = text
    return files


def run(mode, target, workdir, args, env_extra):
    """Jalankan satu versi di folder kerja terpisah. Kembalikan (exit_code, stdout+stderr)."""
    env = dict(os.environ)
    env.update(BASE_ENV)
    env.update(env_extra)   # env skenario boleh menimpa BASE_ENV
    env.update(FAKE_GCS_DIR=os.path.join(workdir, "gcs"), FAKE_BQ_DUMP=os.path.join(workdir, "bq", "loads.json"))
    env.pop("PYTHONPATH", None)
    os.makedirs(os.path.join(workdir, "bq"), exist_ok=True)
    launcher = os.path.join(workdir, "_launch.py")
    with open(launcher, "w") as f:
        f.write(LAUNCHER.format(here=HERE, repo=REPO))
    p = subprocess.run([sys.executable, launcher, mode, target] + args, cwd=workdir, env=env,
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def bq_normalized(workdir):
    """Data BigQuery palsu: buang kolom volatile, urutkan baris tabel errors."""
    path = os.path.join(workdir, "bq", "loads.json")
    if not os.path.exists(path):
        return None
    loads = json.load(open(path))
    for ld in loads:
        ld["rows"] = normalize(ld["rows"])
        if ld["table"].endswith(".runs"):
            for r in ld["rows"]:
                s = json.loads(r["summary_json"])
                r["summary_json"] = normalize(s)
        if ld["table"].endswith(".errors"):
            ld["rows"] = sorted(ld["rows"], key=lambda e: json.dumps(e, sort_keys=True))
    return loads


def xlsx_snapshot(path):
    """Isi sel, sel gabungan, tinggi baris dan level outline dari sheet laporan."""
    from openpyxl import load_workbook
    ws = load_workbook(path).active
    cells = [[c.value for c in row] for row in ws.iter_rows()]
    heights = {k: (v.height, v.outlineLevel) for k, v in ws.row_dimensions.items()}
    return cells, sorted(map(str, ws.merged_cells.ranges)), heights, ws.freeze_panes


def run_report(mode, old_dir, src_json, workdir, inherited=False):
    """Jalankan pembuat laporan (lama: to_csv.py, baru: python -m report) pada salinan inventory.json.

    inherited=True menguji mode INCLUDE_INHERITED = True (IAM warisan folder/org ikut dilaporkan).
    """
    os.makedirs(workdir, exist_ok=True)
    dst = os.path.join(workdir, "inventory.json")
    shutil.copy(src_json, dst)
    if mode == "old":
        script = os.path.join(old_dir, "to_csv.py")
        if inherited:   # salin script lama dan ubah konstantanya
            text = open(script, encoding="utf-8").read().replace("INCLUDE_INHERITED = False", "INCLUDE_INHERITED = True")
            script = os.path.join(workdir, "_to_csv_inherited.py")
            open(script, "w", encoding="utf-8").write(text)
        cmd = [sys.executable, script, dst]
        cwd = workdir
    else:
        code = ("import sys, report.config as c; c.INCLUDE_INHERITED = %r; sys.argv = ['report', %r]; "
                "from report.__main__ import main; main()" % (inherited, dst))
        cmd = [sys.executable, "-c", code]
        cwd = REPO
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    out = {"exit": p.returncode, "stdout": p.stdout}
    for fn in ("findings.csv", "projects.csv", "runs.csv", "run_errors.csv"):
        with open(os.path.join(workdir, fn), encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        for r in rows:
            for k in ("run_id", "run_ts", "run_date", "source_sha256", "findings_csv_sha256", "projects_csv_sha256"):
                r.pop(k, None)
        if fn in ("run_errors.csv",):
            rows.sort(key=lambda r: json.dumps(r, sort_keys=True))
        out[fn] = rows
    out["xlsx"] = xlsx_snapshot(os.path.join(workdir, "inventory_report.xlsx"))
    return out


def strip_dates_xlsx(snap):
    """Buang teks tanggal 'generated ... WIB' (berbeda tiap run) dari banner Excel."""
    cells, merged, heights, freeze = snap
    cells = [[re.sub(r"generated .*? WIB", "generated X WIB", v) if isinstance(v, str) else v for v in row] for row in cells]
    return cells, merged, heights, freeze


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    old_dir = os.path.abspath(sys.argv[1])
    failures = 0
    tmp = tempfile.mkdtemp(prefix="regress_")
    for name, args, env_extra, with_report in SCENARIOS:
        wd_old, wd_new = os.path.join(tmp, name, "old"), os.path.join(tmp, name, "new")
        os.makedirs(wd_old)
        os.makedirs(wd_new)
        rc_old, log_old = run("old", os.path.join(old_dir, "inventory.py"), wd_old, args, env_extra)
        rc_new, log_new = run("new", "inventory", wd_new, args, env_extra)

        problems = []
        if rc_old != rc_new:
            problems.append(f"exit code berbeda: lama={rc_old} baru={rc_new}")
        for sub in ("out", "gcs"):
            a, b = read_tree(os.path.join(wd_old, sub)), read_tree(os.path.join(wd_new, sub))
            if a != b:
                problems.append(f"isi {sub}/ berbeda: file lama={sorted(a)} baru={sorted(b)}")
                for k in sorted(set(a) | set(b)):
                    if a.get(k) != b.get(k):
                        problems.append(f"  -> {k}")
        if bq_normalized(wd_old) != bq_normalized(wd_new):
            problems.append("data BigQuery berbeda")

        # Laporan: jalankan to_csv lama dan report baru pada inventory.json hasil versi LAMA.
        if with_report and not problems:
            src = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(wd_old, "out")) for f in fs
                   if f == "inventory.json"][0]
            for inherited in (False, True):
                tag = "inherited" if inherited else "default"
                r_old = run_report("old", old_dir, src, os.path.join(tmp, name, f"rep_old_{tag}"), inherited)
                r_new = run_report("new", old_dir, src, os.path.join(tmp, name, f"rep_new_{tag}"), inherited)
                r_old["xlsx"], r_new["xlsx"] = strip_dates_xlsx(r_old["xlsx"]), strip_dates_xlsx(r_new["xlsx"])
                for k in r_old:
                    if r_old[k] != r_new[k]:
                        problems.append(f"laporan ({tag}) berbeda di {k}")

        status = "OK  " if not problems else "FAIL"
        n_err = log_old.count("gagal:")
        print(f"[{status}] {name:20s} exit={rc_old} warning_gagal={n_err}")
        for p in problems:
            print("       ", p)
        if problems:
            failures += 1
            print("------ log lama ------\n", log_old[-1500:])
            print("------ log baru ------\n", log_new[-1500:])
    print(f"\n{len(SCENARIOS) - failures}/{len(SCENARIOS)} skenario identik. Folder kerja: {tmp}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
