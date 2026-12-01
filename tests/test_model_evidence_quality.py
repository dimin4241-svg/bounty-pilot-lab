"""Static contract checks for the model-neutral review reference."""
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1] / "skills" / "bounty-pilot"


class ModelEvidenceQualityTests(unittest.TestCase):
    def test_reference_is_routed(self):
        router = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("references/model-evidence-quality.md", router)

    def test_review_contract_preserves_boundaries(self):
        guide = (SKILL / "references/model-evidence-quality.md").read_text(encoding="utf-8")
        for marker in (
            "No additional target interaction",
            "must never write or",
            "not finding statuses",
            "not independently authenticated",
            "not proof of a real-world vulnerability",
            "harmless synthetic records",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, guide)
        for case in range(1, 13):
            self.assertIn("| Q%02d |" % case, guide)


if __name__ == "__main__":
    unittest.main()
