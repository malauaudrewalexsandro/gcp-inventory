"""Unit test untuk logika murni (tidak butuh akses GCP maupun library google-cloud).

Jalankan dari folder root repo:
    python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from inventory.collectors.traffic import detect_flags, summarize, to_hourly  # noqa: E402
from inventory.flags import base_flags, has_risk, is_admin_role, is_custom_role  # noqa: E402
from report.findings import describe  # noqa: E402


class TestIamFlags(unittest.TestCase):
    """Aturan flag binding IAM (inventory/flags.py)."""

    def test_public_member(self):
        self.assertIn("PUBLIC", base_flags("roles/viewer", "allUsers")[1])

    def test_external_domain_user(self):
        self.assertIn("EXTERNAL_DOMAIN", base_flags("roles/viewer", "user:x@gmail.com")[1])

    def test_internal_domain_not_flagged(self):
        self.assertEqual(base_flags("roles/viewer", "user:a@mii.co.id")[1], [])

    def test_service_account_with_primitive_role(self):
        mtype, flags = base_flags("roles/editor", "serviceAccount:sa@p.iam.gserviceaccount.com")
        self.assertEqual(mtype, "serviceAccount")
        self.assertEqual(flags, ["PRIMITIVE_ROLE", "SA_WITH_PRIMITIVE_ROLE"])

    def test_admin_by_name_pattern(self):
        for role in ("roles/compute.admin", "roles/storage.admin", "roles/compute.instanceAdmin.v1",
                     "projects/p/roles/myAdmin"):
            self.assertTrue(is_admin_role(role), role)
        self.assertFalse(is_admin_role("roles/viewer"))

    def test_primitive_role_is_not_also_admin(self):
        # Role dasar hanya diberi PRIMITIVE_ROLE (aturan elif di versi asli).
        self.assertNotIn("ADMIN_ROLE", base_flags("roles/owner", "user:a@mii.co.id")[1])

    def test_custom_role_is_info_only(self):
        self.assertTrue(is_custom_role("organizations/1/roles/x"))
        flags = base_flags("projects/p/roles/readerCustom", "user:a@mii.co.id")[1]
        self.assertEqual(flags, ["CUSTOM_ROLE"])
        self.assertFalse(has_risk(";".join(flags)))   # CUSTOM_ROLE saja bukan temuan risiko

    def test_deleted_member(self):
        self.assertIn("DELETED_MEMBER", base_flags("roles/viewer", "deleted:user:x@mii.co.id?uid=1")[1])


class TestTrafficSpike(unittest.TestCase):
    """Deteksi spike trafik AI (inventory/collectors/traffic.py). factor/min_req diisi eksplisit."""

    def flags(self, rates, code="200", factor=2, min_req=10):
        hourly = to_hourly([(i * 3600, r) for i, r in enumerate(rates)])
        _, _, peak, avg = summarize(hourly)
        return detect_flags(code, len(hourly), peak, avg, factor, min_req)

    def test_rate_converted_to_requests_per_hour(self):
        # 0.00778 req/detik x 3600 = ~28 request/jam (cocok dengan uji lab di Metrics Explorer)
        self.assertEqual(round(to_hourly([(0, "0.00778")])[0][1]), 28)

    def test_nan_and_zero_hours_ignored(self):
        self.assertEqual(len(to_hourly([(0, "NaN"), (1, "0"), (2, "+Inf"), (3, "0.01")])), 1)

    def test_spike_detected(self):
        # 3 jam aktif: 3.6, 3.6, 288 request -> puncak jauh di atas 2x rata-rata
        self.assertEqual(self.flags(["0.001", "0.001", "0.08"]), ["SPIKE_200"])

    def test_burst_in_one_or_two_hours_not_detected(self):
        # Perilaku yang DIKETAHUI (temuan QA): burst yang hanya 1-2 jam tidak memicu SPIKE.
        self.assertEqual(self.flags(["0.5"]), [])
        self.assertEqual(self.flags(["0.001", "0.5"], factor=1.5), [])

    def test_constant_high_traffic_not_detected(self):
        # Perilaku yang DIKETAHUI (temuan QA): trafik tinggi tapi konstan tidak dianggap lonjakan.
        self.assertEqual(self.flags(["1", "1", "1", "1"]), [])

    def test_429_always_flagged(self):
        self.assertIn("HAS_429", self.flags(["0.001"], code="429"))

    def test_min_requests_threshold(self):
        # Rasio terpenuhi tapi puncak < min_req -> tidak SPIKE
        self.assertEqual(self.flags(["0.0001", "0.0001", "0.002"], min_req=1000), [])


class TestReportSeverity(unittest.TestCase):
    """Penentuan severity temuan (report/findings.py + common/flags.py)."""

    def test_highest_severity_wins(self):
        sev, _, raw = describe(["PRIMITIVE_ROLE", "PUBLIC"])
        self.assertEqual(sev, "High")
        self.assertEqual(raw, "PRIMITIVE_ROLE;PUBLIC")

    def test_info_flags_are_not_findings(self):
        self.assertIsNone(describe(["CUSTOM_ROLE", "AI_API_ALLOWED"]))

    def test_external_domain_with_other_flag_becomes_high(self):
        self.assertEqual(describe(["EXTERNAL_DOMAIN", "PRIMITIVE_ROLE"])[0], "High")
        self.assertEqual(describe(["EXTERNAL_DOMAIN"])[0], "Medium")

    def test_old_key_is_high(self):
        sev, text, _ = describe(["USER_MANAGED_KEY", "KEY_OLDER_THAN_90D"])
        self.assertEqual(sev, "High")
        self.assertIn("90D", text)

    def test_unknown_flag_defaults_to_low(self):
        self.assertEqual(describe(["ROLE_UNREADABLE"])[0], "Low")


if __name__ == "__main__":
    unittest.main()
