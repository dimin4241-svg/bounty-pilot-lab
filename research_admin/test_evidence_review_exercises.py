"""Public synthetic exercise checks; not measurements of any model."""
import json
import unittest
from pathlib import Path
import report_benchmark

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class EvidenceReviewExerciseTests(unittest.TestCase):
    def setUp(self):
        self.tasks = json.loads((FIXTURES / "evidence_review_tasks.json").read_text())
        self.refs = json.loads((FIXTURES / "evidence_review_references.json").read_text())
        self.answers = [dict(row, reason="Public key derived test input") for row in self.refs]

    def test_public_key_scores_all_cases(self):
        result = report_benchmark.score(self.tasks, self.refs, self.answers)
        self.assertEqual((result["cases"], result["passed"]), (12, 12))

    def test_missing_answers_count_in_denominator(self):
        result = report_benchmark.score(self.tasks, self.refs, [])
        self.assertEqual((result["cases"], result["passed"], result["accuracy"]), (12, 0, 0))

    def test_regression_cannot_hide_behind_aggregate(self):
        baseline = self.answers[:-1]
        candidate = self.answers[1:]
        result = report_benchmark.compare(self.tasks, self.refs, baseline, candidate)
        self.assertEqual(result["delta"], 0)
        self.assertEqual((result["regressed"], result["improved"]), (1, 1))
        self.assertFalse(result["no_regression"])

    def test_unrelated_source_does_not_pass(self):
        answers = [dict(row) for row in self.answers]
        answers[2]["source_ids"] = ["transcript"]
        result = report_benchmark.score(self.tasks, self.refs, answers)
        self.assertEqual(result["passed"], 11)

    def test_structural_success_is_not_manual_acceptance(self):
        result = report_benchmark.adjudicate(self.tasks, self.refs, self.answers, [])
        self.assertEqual(result["reviewed_passed"], 0)
        self.assertFalse(result["review_complete"])


if __name__ == "__main__":
    unittest.main()
