"""Tes lokal (tanpa GCP) untuk bug: 403 LOCATION_POLICY_VIOLATED di me-central2 menghentikan loop region.

Jalankan:  python -m unittest tests.test_cloudrun_regions -v
"""
import sys
import types
import unittest
from types import SimpleNamespace as NS

# Stub modul google supaya paket inventory bisa di-import tanpa library GCP terpasang/terautentikasi
for name in ["google", "google.cloud", "google.auth", "google.api_core", "google.api_core.exceptions"]:
    sys.modules.setdefault(name, types.ModuleType(name))

from inventory import config, state                 # noqa: E402
from inventory.collectors import cloudrun          # noqa: E402


class PermissionDenied(Exception):
    """Tiruan google.api_core.exceptions.PermissionDenied (yang dicek kode hanya NAMA kelasnya)."""


def fake_job(region):
    """Satu objek job palsu dengan field yang dibaca list_run()."""
    return NS(
        name=f"projects/p/locations/{region}/jobs/qa-dummy-job",
        template=NS(template=NS(containers=[NS(image="us-docker.pkg.dev/cloudrun/container/job")],
                                service_account="sa@p.iam.gserviceaccount.com")),
        creator="qa@lab", create_time=None, update_time=None, labels={},
    )


class FakeRunJob:
    """Meniru perilaku GCP asli: me-central2 ditolak 403, job ada di asia-southeast2 dan us-central1."""
    JOBS = {"asia-southeast2", "us-central1"}

    def list_jobs(self, parent):
        region = parent.split("/")[3]
        if region == "me-central2":
            raise PermissionDenied("403 Permission denied on 'locations/me-central2' (or it may not exist). "
                                   "[reason: \"LOCATION_POLICY_VIOLATED\"]")
        return [fake_job(region)] if region in self.JOBS else []


class FakeRunSvc:
    def list_services(self, parent):
        return []   # tidak ada service; fokus ke jobs


class TestRegionLoop(unittest.TestCase):
    def setUp(self):
        state.RUN_JOB, state.RUN_SVC = FakeRunJob(), FakeRunSvc()
        state.ERRORS.clear()

    def test_job_after_me_central2_is_found(self):
        rows = cloudrun.list_run("p")
        found = sorted(r["location"] for r in rows)
        print("\nRUN_REGIONS urutan me-central2:", config.RUN_REGIONS.index("me-central2"),
              "| us-central1:", config.RUN_REGIONS.index("us-central1"))
        print("Job terdeteksi di:", found)
        print("Error tercatat   :", [e.get("step") for e in state.ERRORS])
        # Harapan QA: dua job ditemukan. Dengan kode sekarang (break), us-central1 hilang -> tes GAGAL.
        self.assertEqual(found, ["asia-southeast2", "us-central1"])


if __name__ == "__main__":
    unittest.main()