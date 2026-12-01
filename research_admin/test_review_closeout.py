"""Fictional records only; no target or security analysis."""
import unittest

from review_closeout import SECTIONS, evaluate

REV = "a" * 40
HASH = "b" * 64
NOW = "2026-01-02T00:00:00Z"


class CloseoutTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {
            "schema_version": 1, "scope_ref": "approved fictional scope",
            "inventory_basis": "fictional inventory",
            "components": [{"id": "sample", "checkout_revision": REV,
                            "deployed_revision": REV, "evidence_ref": "release record",
                            "observed_at": NOW, "inventory": "complete"}],
            "units": [{"component": "sample", "path": "example.txt", "sha256": HASH,
                       "scope": "included", "scope_ref": "approved fictional scope"}],
        }
        self.reviews = [
            {"component": "sample", "path": "example.txt", "sha256": HASH,
             "revision": REV, "status": "reviewed", "reviewer": "reviewer",
             "review_ref": "fictional review record"},
        ]
        self.closeout = {
            "schema_version": 1, "scope_ref": self.manifest["scope_ref"],
            "revisions": {"sample": REV},
            "sections": {key: {"status": "documented", "note": "Recorded",
                               "reference": "fictional document"} for key in SECTIONS},
        }

    def check(self):
        return evaluate(self.manifest, self.reviews, self.closeout, NOW)

    def test_documented_is_not_verified(self):
        result = self.check()
        self.assertEqual(result["documentation_status"], "DOCUMENTED")
        self.assertEqual(result["technical_validity"], "not_assessed")
        self.assertEqual(result["file_documented_fraction"], 1)

    def test_no_file_credit_blocks_documentation(self):
        self.reviews = []
        result = self.check()
        self.assertEqual(result["documentation_status"], "PARTIAL")
        self.assertFalse(result["dimensions"]["file_review_records"])

    def test_full_file_coverage_does_not_override_missing_release(self):
        self.manifest["components"][0]["deployed_revision"] = None
        result = self.check()
        self.assertEqual(result["file_documented_fraction"], 1)
        self.assertEqual(result["documentation_status"], "PARTIAL")
        self.assertFalse(result["dimensions"]["release_identity_records"])

    def test_scope_and_revision_are_bound(self):
        for key, value in (("scope_ref", "another scope"),
                           ("revisions", {"sample": "c" * 40})):
            with self.subTest(key=key):
                original = self.closeout[key]
                self.closeout[key] = value
                result = self.check()
                self.assertEqual(result["documentation_status"], "PARTIAL")
                self.assertEqual(set(result["sections"].values()), {"stale"})
                self.closeout[key] = original

    def test_incomplete_section_stays_visible(self):
        for status in ("unknown", "partial", "blocked"):
            with self.subTest(status=status):
                self.closeout["sections"]["independent_review_record"] = {
                    "status": status, "note": "Not available", "reference": None,
                }
                result = self.check()
                self.assertEqual(result["incomplete_sections"], ["independent_review_record"])
                self.assertEqual(result["documentation_status"], "PARTIAL")

    def test_missing_section_cannot_be_ignored(self):
        del self.closeout["sections"]["limitations"]
        with self.assertRaises(ValueError):
            self.check()

    def test_documented_without_reference_invalid(self):
        self.closeout["sections"]["evidence_inventory"]["reference"] = None
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
