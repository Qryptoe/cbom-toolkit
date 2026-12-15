"""Ensure name-candidate coverage does not double count strict classifications."""
import unittest
from tools.compare_evidence_layer import coverage_partition

def asset(strict, candidate):
    return {"exposure": {"classification": strict},
            "name_candidate": {"status": candidate}}

class EvidenceCoverageTests(unittest.TestCase):
    def test_disjoint_counts(self):
        values = [
            asset("classical_public_key_exposure", "unverified_name_candidate"),
            asset("unclassified", "unverified_name_candidate"),
            asset("unclassified", "candidate_conflict"),
            asset("unclassified", "no_exact_name_match"),
            asset("conflicting_evidence", "candidate_conflict"),
        ]
        counts = coverage_partition(values)
        self.assertEqual(counts, {"strict_classification_not_unclassified": 2,
                                  "unclassified_candidate_only": 1,
                                  "unclassified_candidate_conflict": 1,
                                  "unclassified_no_candidate": 1})
        self.assertEqual(sum(counts.values()), len(values))

    def test_empty(self):
        self.assertEqual(sum(coverage_partition([]).values()), 0)

    def test_non_unclassified_is_not_assurance(self):
        counts = coverage_partition([asset("pqc_parameter_review", "no_exact_name_match")])
        self.assertEqual(counts["strict_classification_not_unclassified"], 1)
        self.assertEqual(counts["unclassified_candidate_only"], 0)
