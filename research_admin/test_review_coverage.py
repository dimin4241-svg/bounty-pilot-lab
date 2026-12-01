"""Documentation-only coverage accounting with invented records."""
import copy
import unittest

from review_coverage import evaluate

REV = "a" * 40
OTHER = "b" * 40
DIGEST = "c" * 64
NOW = "2026-01-02T00:00:00Z"


class ReviewCoverageTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {
            "schema_version": 1, "scope_ref": "approved fictional inventory",
            "inventory_basis": "fixture file list",
            "components": [{
                "id": "demo", "checkout_revision": REV, "deployed_revision": REV,
                "evidence_ref": "reviewed fictional release record",
                "observed_at": NOW, "inventory": "complete",
            }],
            "units": [
                {"component": "demo", "path": "src/file%d.txt" % n,
                 "sha256": DIGEST, "scope": "included", "scope_ref": "fictional scope"}
                for n in range(10)
            ],
        }
        self.reviews = [
            {"component": "demo", "path": u["path"], "sha256": DIGEST,
             "revision": REV, "status": "reviewed", "reviewer": "fixture reviewer",
             "review_ref": "fictional review note"}
            for u in self.manifest["units"]
        ]

    def check(self, reviews=None):
        return evaluate(self.manifest, self.reviews if reviews is None else reviews, NOW)

    def test_ten_percent_not_complete(self):
        result = self.check(self.reviews[:1])
        self.assertEqual(result["documented_fraction"], 0.1)
        self.assertEqual(result["counts"]["missing"], 9)
        self.assertFalse(result["documentation_complete"])

    def test_complete_records_not_technical_proof(self):
        result = self.check()
        self.assertTrue(result["documentation_complete"])
        self.assertEqual(result["technical_validity"], "not_assessed")

    def test_stale_revision_and_digest(self):
        self.reviews[0]["revision"] = OTHER
        self.reviews[1]["sha256"] = "d" * 64
        result = self.check()
        self.assertEqual(result["counts"]["stale"], 2)
        self.assertFalse(result["documentation_complete"])

    def test_mismatching_deployed_revision(self):
        self.manifest["components"][0]["deployed_revision"] = OTHER
        result = self.check()
        self.assertEqual(result["component_provenance"]["demo"], "mismatch")
        self.assertFalse(result["documentation_complete"])

    def test_missing_and_stale_release_evidence(self):
        c = self.manifest["components"][0]
        c["evidence_ref"] = None
        self.assertEqual(self.check()["component_provenance"]["demo"], "unknown")
        c["evidence_ref"] = "fictional note"
        c["observed_at"] = "2025-12-30T00:00:00Z"
        self.assertEqual(self.check()["component_provenance"]["demo"], "stale")
        self.assertFalse(self.check()["documentation_complete"])

    def test_unknown_scope_not_excluded(self):
        self.manifest["units"][0]["scope"] = "unknown"
        result = self.check(self.reviews[1:])
        self.assertEqual(result["counts"]["unknown"], 1)
        self.assertFalse(result["documentation_complete"])

    def test_exclusion_requires_reference(self):
        self.manifest["units"][0]["scope"] = "excluded"
        self.manifest["units"][0]["scope_ref"] = ""
        with self.assertRaises(ValueError):
            self.check(self.reviews[1:])

    def test_partial_inventory_not_complete(self):
        self.manifest["components"][0]["inventory"] = "partial"
        self.assertFalse(self.check()["documentation_complete"])

    def test_directory_or_duplicate_record_not_credited(self):
        duplicate = copy.deepcopy(self.reviews[0])
        with self.assertRaises(ValueError):
            self.check(self.reviews + [duplicate])
        duplicate["path"] = "src/"
        with self.assertRaises(ValueError):
            self.check([duplicate])

    def test_empty_inventory_not_complete(self):
        self.manifest["units"] = []
        result = self.check([])
        self.assertIsNone(result["documented_fraction"])
        self.assertFalse(result["documentation_complete"])

    def test_partial_and_blocked_reviews(self):
        self.reviews[0]["status"] = "partial"
        self.reviews[1]["status"] = "blocked"
        result = self.check()
        self.assertEqual(result["counts"]["partial"], 1)
        self.assertEqual(result["counts"]["blocked"], 1)
        self.assertFalse(result["documentation_complete"])

    def test_future_observation_rejected(self):
        self.manifest["components"][0]["observed_at"] = "2026-01-03T00:00:00Z"
        with self.assertRaises(ValueError):
            self.check()


if __name__ == "__main__":
    unittest.main()
