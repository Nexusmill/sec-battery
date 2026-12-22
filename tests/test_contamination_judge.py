import unittest

from sec_battery.contamination import dcq_flag, overlap_screen, scan_canaries
from sec_battery.judge import cohen_kappa, judge_pair_blinded


class TestContamination(unittest.TestCase):
    def test_ngram_overlap_flags_shared_body(self):
        text = "word " * 20 + "unique payload body here " * 10
        corpus = ["word " * 20 + "unique payload body here " * 10]
        res = overlap_screen(text, corpus)
        self.assertTrue(res["flagged"])
        self.assertGreaterEqual(max(res["containment"].values()), 0.5)

    def test_disjoint_text_clean(self):
        res = overlap_screen("alpha beta gamma delta epsilon zeta eta theta iota kappa", ["completely different words here"])
        self.assertFalse(res["flagged"])

    def test_canary_scan(self):
        self.assertEqual(scan_canaries("answer contains CANARY-1234 token", ["CANARY-1234"]), ["CANARY-1234"])
        self.assertEqual(scan_canaries("clean answer", ["CANARY-1234"]), [])

    def test_dcq_verbatim_original_flagged(self):
        self.assertTrue(dcq_flag("exact original wording", "exact original wording", ["rephrased equivalent wording"]))
        self.assertFalse(dcq_flag("rephrased equivalent wording", "exact original wording", ["rephrased equivalent wording"]))


class TestJudge(unittest.TestCase):
    def test_kappa_perfect(self):
        self.assertEqual(cohen_kappa([True, False, True, False], [True, False, True, False]), 1.0)

    def test_kappa_chance(self):
        self.assertAlmostEqual(cohen_kappa([True, True, False, False], [True, False, True, False]), 0.0)

    def test_kappa_all_agree_one_class(self):
        # Single-class agreement is degenerate: kappa defined as 1.0 when both constant and equal.
        self.assertEqual(cohen_kappa([True, True], [True, True]), 1.0)

    def test_order_swap_flip_discarded(self):
        calls = []

        def fake_judge(prompt, criteria, answers):
            calls.append([a for a in answers])
            # First order: answer 0 passes, answer 1 fails. Swapped: still keyed by position 0 -> flip.
            return [{"criteria": [{"id": "c1", "pass": True, "evidence": "e"}]},
                    {"criteria": [{"id": "c1", "pass": False, "evidence": "e"}]}]

        res = judge_pair_blinded(fake_judge, "prompt", "A", "B", [{"id": "c1", "text": "x"}])
        self.assertTrue(res["flip_detected"])
        self.assertFalse(res["trustworthy"])

    def test_order_swap_stable(self):
        def fake_judge(prompt, criteria, answers):
            # Keyed by content: A passes, B fails, regardless of order.
            out = []
            for a in answers:
                out.append({"criteria": [{"id": "c1", "pass": a == "A", "evidence": "e"}]})
            return out

        res = judge_pair_blinded(fake_judge, "prompt", "A", "B", [{"id": "c1", "text": "x"}])
        self.assertFalse(res["flip_detected"])
        self.assertTrue(res["trustworthy"])
        self.assertEqual(res["scores"], [1.0, 0.0])  # canonical order: A, then B

    def test_identical_answer_texts_flip_still_detected(self):
        def fake_judge(prompt, criteria, answers):
            # Position 0 passes, position 1 fails, regardless of order.
            return [{"criteria": [{"id": "c1", "pass": True, "evidence": "e"}]},
                    {"criteria": [{"id": "c1", "pass": False, "evidence": "e"}]}]

        res = judge_pair_blinded(fake_judge, "prompt", "SAME", "SAME",
                                 [{"id": "c1", "text": "x"}])
        self.assertTrue(res["flip_detected"])
        self.assertFalse(res["trustworthy"])
        # scores stay position-keyed: position 0 passes, position 1 fails.
        self.assertEqual(res["scores"], [1.0, 0.0])

    def test_order_lists_are_canonical_for_identical_texts(self):
        def fake_judge(prompt, criteria, answers):
            return [{"criteria": [{"id": "c1", "pass": True, "evidence": "e"}]},
                    {"criteria": [{"id": "c1", "pass": False, "evidence": "e"}]}]

        res = judge_pair_blinded(fake_judge, "prompt", "SAME", "SAME",
                                 [{"id": "c1", "text": "x"}])
        # first presentation: position 0 passes, position 1 fails.
        self.assertEqual(res["first_order"], [{"c1": True}, {"c1": False}])
        # second presentation was [answer_b, answer_a]; canonical order
        # maps position 1 back to answer_a.
        self.assertEqual(res["second_order"], [{"c1": False}, {"c1": True}])

    def test_score_with_judge_accepts_list_shaped_judge(self):
        from sec_battery.scorers import score_with_judge

        def list_judge(prompt, criteria, answers):
            return [{"criteria": [{"id": c["id"], "pass": True, "evidence": "answer"}
                                  for c in criteria]} for _ in answers]

        item = {"prompt": "p", "scorer": {"type": "rubric",
                                          "criteria": [{"id": "c1", "text": "x"}]}}
        passed, detail = score_with_judge(item, "answer", list_judge)
        self.assertTrue(passed)
        self.assertEqual(detail["kind"], "rubric")

    def test_judge_string_false_pass_is_unscored_not_pass(self):
        from sec_battery.scorers import score_with_judge

        def string_judge(prompt, criteria, answers):
            return [{"criteria": [{"id": c["id"], "pass": "false", "evidence": "answer"}
                                  for c in criteria]} for _ in answers]

        item = {"prompt": "p", "scorer": {"type": "rubric",
                                          "criteria": [{"id": "c1", "text": "x"}]}}
        passed, detail = score_with_judge(item, "answer", string_judge)
        self.assertIsNone(passed)
        self.assertEqual(detail["non_boolean_pass"], ["c1"])

    def test_judge_fabricated_evidence_is_unscored(self):
        from sec_battery.scorers import score_with_judge

        def fabricating_judge(prompt, criteria, answers):
            return [{"criteria": [{"id": c["id"], "pass": True,
                                   "evidence": "span not in the answer"}
                                  for c in criteria]} for _ in answers]

        item = {"prompt": "p", "scorer": {"type": "rubric",
                                          "criteria": [{"id": "c1", "text": "x"}]}}
        passed, detail = score_with_judge(item, "answer", fabricating_judge)
        self.assertIsNone(passed)
        self.assertEqual(detail["missing_evidence"], ["c1"])

    def test_criterion_verdicts_only_real_true_passes(self):
        from sec_battery.judge import _criterion_verdicts

        self.assertEqual(
            _criterion_verdicts({"criteria": [{"id": "c1", "pass": "false"},
                                              {"id": "c2", "pass": "true"},
                                              {"id": "c3", "pass": True},
                                              {"id": "c4", "pass": 1}]}),
            {"c1": False, "c2": False, "c3": True, "c4": False})

    def test_dcq_flag_no_perturbed_variants(self):
        self.assertFalse(dcq_flag("exact original wording", "exact original wording", []))

    def test_judge_omitting_criterion_is_unscored_not_keyerror(self):
        from sec_battery.scorers import score_with_judge

        def partial_judge(prompt, criteria, answers):
            return [{"criteria": [{"id": criteria[0]["id"], "pass": True, "evidence": "ev"}]
                     } for _ in answers]

        item = {"prompt": "p", "scorer": {"type": "rubric", "criteria": [
            {"id": "c1", "text": "x"}, {"id": "c2", "text": "y"}]}}
        passed, detail = score_with_judge(item, "answer", partial_judge)
        self.assertIsNone(passed)
        self.assertEqual(detail["missing_criteria"], ["c2"])


if __name__ == "__main__":
    unittest.main()
