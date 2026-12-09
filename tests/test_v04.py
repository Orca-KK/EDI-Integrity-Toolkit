"""Version 0.4 tests: role import from Dynamics 365 and Entra ID exports, and stale purchase orders."""
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scirm"))

import access
import roles_import as ri
import trace
from decode import Dictionary
from findings import load_docs

EX = ROOT / "scirm" / "examples"
GEN = ROOT / "generator" / "edi_synth.py"


def write(path: Path, text: str) -> Path:
    path.write_text(text.strip() + "\n", encoding="utf-8")
    return path


class RoleImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model, cls.findings = ri.import_access(EX / "d365_user_roles.csv", EX / "entra_users.csv",
                                                   EX / "role_map.json")
        cls.users = {u["id"]: u for u in cls.model["users"]}
        cls.keys = [(f.key, f.partner) for f in cls.findings]

    def test_users_matched_across_exports(self):
        self.assertEqual(self.users["vendor.admin1"]["roles"], ["vendor_admin", "ap_clerk"])
        self.assertEqual(self.users["vendor.admin1"]["last_sign_in"], "2026-11-30")

    def test_entra_group_maps_to_duty(self):
        self.assertIn("edi_analyst", self.users["edi.analyst1"]["roles"])
        self.assertEqual(self.users["edi.analyst1"]["roles"].count("edi_analyst"), 1)

    def test_sod_conflict_found_from_product_roles(self):
        found = access.review(self.model, date(2026, 12, 1))
        self.assertIn(("iam:sod_conflict", "vendor.admin1"), [(f.key, f.partner) for f in found])

    def test_dormant_uses_entra_last_sign_in(self):
        found = access.review(self.model, date(2026, 12, 1))
        self.assertIn(("iam:dormant_privileged", "old.admin"), [(f.key, f.partner) for f in found])

    def test_disabled_account_with_roles(self):
        self.assertIn(("iam:disabled_with_roles", "leaver.one"), self.keys)

    def test_unmapped_role_is_reported_not_dropped(self):
        self.assertIn(("iam:unmapped_role", "temp.one"), self.keys)

    def test_erp_user_without_identity(self):
        self.assertIn(("iam:no_identity_record", "ghost.one"), self.keys)

    def test_new_keys_are_in_dictionary(self):
        d = Dictionary()
        for key in ("iam:disabled_with_roles", "iam:unmapped_role", "iam:no_identity_record", "lag:stale_order"):
            self.assertIn(key, d)

    def test_alternate_headers_and_block_sign_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            d365 = write(t / "d.csv", "USERID,SECURITYROLENAME\nJDoe,Vendor account manager")
            entra = write(t / "e.csv", "User principal name,Block sign in,Last sign-in\n"
                                       "jdoe@example.test,Yes,7/6/2026 3:00 PM")
            model, findings = ri.import_access(d365, entra, EX / "role_map.json")
            u = model["users"][0]
            self.assertEqual((u["id"], u["enabled"], u["last_sign_in"]), ("jdoe", False, "2026-07-06"))
            self.assertEqual([f.key for f in findings], ["iam:disabled_with_roles"])

    def test_missing_column_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = write(Path(tmp) / "d.csv", "Name,Something\nx,y")
            with self.assertRaises(ValueError):
                ri.load_d365(bad)


class StaleOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name) / "s"
        subprocess.run([sys.executable, str(GEN), "--out", str(out), "--seed", "7"], check=True, capture_output=True)
        cls.docs = load_docs(out / "edi")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_business_days(self):
        fri, mon = date(2026, 12, 4), date(2026, 12, 7)
        self.assertEqual(trace.business_days_between(fri, mon), 1)
        self.assertEqual(trace.business_days_between(mon, date(2026, 12, 14)), 5)
        self.assertEqual(trace.business_days_between(mon, mon), 0)

    def test_answered_orders_not_flagged(self):
        self.assertEqual(trace.stale_orders(self.docs), [])

    def _answers(self, number):
        return [d for d in self.docs if (d.st == "855" and trace.el(d.first("BAK"), 3) == number)
                or (d.st == "856" and number in {trace.el(s, 1) for s in d.all("PRF")})]

    def test_order_without_855_or_856_is_flagged(self):
        po = next(d for d in self.docs if d.st == "850")
        number = trace.doc_number(po)
        rest = [d for d in self.docs if d not in self._answers(number)]
        a_year_later = po.ts.replace(year=po.ts.year + 1)
        found = trace.stale_orders(rest, 5, a_year_later)
        self.assertIn(number, [f.doc_no for f in found])
        self.assertTrue(all(f.key == "lag:stale_order" for f in found))

    def test_ship_notice_alone_counts_as_answered(self):
        po = next(d for d in self.docs if d.st == "850"
                  and any(x.st == "856" for x in self._answers(trace.doc_number(d))))
        number = trace.doc_number(po)
        rest = [d for d in self.docs if not (d.st == "855" and trace.el(d.first("BAK"), 3) == number)]
        found = trace.stale_orders(rest, 5, po.ts.replace(year=po.ts.year + 1))
        self.assertNotIn(number, [f.doc_no for f in found])


class RunWithImportTests(unittest.TestCase):
    def test_run_accepts_exports(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            subprocess.run([sys.executable, str(GEN), "--out", str(t / "s"), "--seed", "7"], check=True,
                           capture_output=True)
            subprocess.run([sys.executable, str(ROOT / "scirm" / "run.py"), "--edi", str(t / "s" / "edi"),
                            "--master", str(t / "s" / "master_data.json"), "--out", str(t / "r"),
                            "--d365-roles", str(EX / "d365_user_roles.csv"),
                            "--entra-users", str(EX / "entra_users.csv"),
                            "--role-map", str(EX / "role_map.json")], check=True, capture_output=True)
            model = json.loads((t / "r" / "access_imported.json").read_text())
            self.assertEqual(len(model["users"]), 8)
            rows = (t / "r" / "findings.csv").read_text()
            self.assertIn("iam:sod_conflict", rows)
            self.assertIn("iam:disabled_with_roles", rows)


if __name__ == "__main__":
    unittest.main()
