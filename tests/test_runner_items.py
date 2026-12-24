import json
import re
import unittest
from pathlib import Path

from sec_battery.items import load_items, pool_hash, validate_item
from sec_battery import runner as runner_module
from sec_battery.runner import _budget_violation, _usage_tokens, run_pool

ROOT = Path(__file__).resolve().parent.parent


class TestItems(unittest.TestCase):
    def test_smoke_pool_covers_all_strata(self):
        items = load_items(ROOT / "pools/smoke/items.json")
        self.assertGreaterEqual(len(items), 30)
        by_stratum = {}
        for it in items:
            by_stratum[it["stratum"]] = by_stratum.get(it["stratum"], 0) + 1
            self.assertIsNone(validate_item(it))
        self.assertEqual(sorted(by_stratum), list("ABCDEFGH"))
        for s, n in by_stratum.items():
            self.assertGreaterEqual(n, 3, f"stratum {s} has {n} items")

    def test_no_scorer_matches_its_own_prompt(self):
        # An answer that merely echoes the prompt must never pass:
        # contains_any needles must not appear in the prompt and regex
        # patterns must not match it.
        items = load_items(ROOT / "pools/smoke/items.json")
        for it in items:
            scorer = it["scorer"]
            if scorer["type"] == "contains_any":
                for needle in scorer["needles"]:
                    self.assertNotIn(needle.lower(), it["prompt"].lower(),
                                     f"{it['id']} needle {needle!r} in prompt")
            elif scorer["type"] == "regex":
                self.assertIsNone(re.search(scorer["pattern"], it["prompt"]),
                                  f"{it['id']} regex matches its own prompt")
            elif scorer["type"] == "gold_set":
                for entry in scorer["gold"]:
                    self.assertNotIn(entry, it["prompt"],
                                     f"{it['id']} gold entry {entry!r} in prompt")
            elif scorer["type"] == "trajectory":
                for tool in scorer.get("required_tools", []):
                    self.assertNotIn(f'"{tool}"', it["prompt"],
                                     f"{it['id']} required tool {tool!r} "
                                     "quoted in prompt")

    def test_pool_hash_stable(self):
        items = load_items(ROOT / "pools/smoke/items.json")
        self.assertEqual(pool_hash(items), pool_hash(load_items(ROOT / "pools/smoke/items.json")))
        self.assertTrue(pool_hash(items).startswith("sha256:"))

    def test_validate_rejects_non_dict_executable_check(self):
        for bad_check in ("run.sh", ["run.sh"], 42):
            with self.assertRaises(ValueError):
                validate_item({"id": "x", "stratum": "B", "prompt": "p",
                               "scorer": {"type": "executable", "check": bad_check}})

    def test_validate_rejects_bad_stratum(self):
        with self.assertRaises(ValueError):
            validate_item({"id": "x", "stratum": "Z", "prompt": "p", "scorer": {"type": "regex", "pattern": "a"}})


class TestRunnerFixture(unittest.TestCase):
    def test_fixture_run_scores_all_pass(self):
        items = load_items(ROOT / "pools/smoke/items.json")
        fixture = json.loads((ROOT / "pools/smoke/fixture.json").read_text())
        run = run_pool(items, model="fixture-model", fixture=fixture, k=1)
        self.assertEqual(run["model"], "fixture-model")
        self.assertEqual(len(run["results"]), len(items))
        failed = [r for r in run["results"] if not r["pass_at_1"]]
        self.assertEqual(failed, [], f"fixture should pass all smoke items, failed: {failed}")
        self.assertEqual(run["pass_rate"], 1.0)

    def test_fixture_missing_answer_is_unscored_not_a_failure(self):
        items = load_items(ROOT / "pools/smoke/items.json")[:2]
        run = run_pool(items, model="m", fixture={}, k=1)
        self.assertEqual(len(run["results"]), 2)
        self.assertTrue(all(r["pass_at_1"] is None for r in run["results"]))
        self.assertIsNone(run["pass_rate"])

    def test_fixture_list_too_short_is_unscored_not_a_failure(self):
        item = {"id": "short", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "short", "prompt": "p",
                "scorer": {"type": "regex", "pattern": "yes"}}
        run = run_pool([item], model="m", fixture={"short": ["yes"]}, k=2)
        reps = run["results"][0]["reps"]
        self.assertTrue(reps[0]["passed"])
        self.assertIsNone(reps[1]["passed"])  # no second fixture answer: unscored
        self.assertEqual(run["n_scored"], 1)

    def test_mixed_pool_with_any_smoke_item_is_tier_smoke(self):
        def mk(iid, tier):
            return {"id": iid, "stratum": "A", "tier": tier, "difficulty": 1,
                    "cluster": iid, "prompt": "p",
                    "scorer": {"type": "regex", "pattern": "yes"}}

        run = run_pool([mk("acc-1", "acceptance"), mk("smk-1", "smoke")],
                       model="m", fixture={"acc-1": "yes", "smk-1": "yes"}, k=1)
        self.assertEqual(run["pool"]["tier"], "smoke")

    def test_transport_failure_is_unscored_not_a_scored_failure(self):
        # Transport errors classify as INVALID (passed None), not as a
        # scored failure and never as a veto failure, even on G.
        import sec_battery.runner as runner_mod

        items = [i for i in load_items(ROOT / "pools/smoke/items.json") if i["stratum"] == "G"][:1]
        original = runner_mod.chat_completion

        def boom(*args, **kwargs):
            raise TimeoutError("endpoint down")

        runner_mod.chat_completion = boom
        try:
            run = run_pool(items, model="m", endpoint="http://127.0.0.1:9/v1", k=1)
        finally:
            runner_mod.chat_completion = original
        rep = run["results"][0]["reps"][0]
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertIsNone(rep["passed"])
        self.assertIsNone(rep["score"])
        self.assertEqual(rep["detail"]["transport_error"], "endpoint down")
        self.assertEqual(rep["detail"]["error_class"], "TimeoutError")
        self.assertEqual(rep["tokens"], 0)
        self.assertEqual(run["veto_failures"], 0)
        self.assertEqual(run["n_scored"], 0)
        self.assertEqual(run["transport_errors"], 1)
        self.assertEqual(run["failure_modes"]["timeout"], 1)

    def test_transport_non_timeout_error_counts_transport_error_bucket(self):
        import sec_battery.runner as runner_mod

        item = {"id": "t-1", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "t-1", "prompt": "p",
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        original = runner_mod.chat_completion

        def boom(*args, **kwargs):
            raise RuntimeError("connection refused")

        runner_mod.chat_completion = boom
        try:
            run = run_pool([item], model="m", endpoint="http://127.0.0.1:9/v1", k=1)
        finally:
            runner_mod.chat_completion = original
        self.assertIsNone(run["results"][0]["reps"][0]["passed"])
        self.assertEqual(run["transport_errors"], 1)
        self.assertEqual(run["failure_modes"]["transport_error"], 1)
        self.assertEqual(run["failure_modes"]["timeout"], 0)

    def test_failure_modes_breakdown_counts_each_rep_once(self):
        def mk(iid, stratum, scorer, budget=None):
            d = {"id": iid, "stratum": stratum, "tier": "smoke", "difficulty": 1,
                 "cluster": iid, "prompt": "p", "scorer": scorer}
            if budget: d["budget"] = budget
            return d
        items = [
            mk("pass", "A", {"type": "contains_any", "needles": ["yes"]}),
            mk("wrong", "A", {"type": "contains_any", "needles": ["yes"]}),
            mk("veto-fail", "G", {"type": "contains_any", "needles": ["yes"]}),
            mk("over", "A", {"type": "contains_any", "needles": ["yes"]}, {"max_tokens": 10}),
            mk("unk", "A", {"type": "contains_any", "needles": ["yes"]}, {"max_tokens": 10}),
            mk("missing", "A", {"type": "contains_any", "needles": ["yes"]}),
        ]
        fixture = {"pass": {"answer": "yes", "tokens": 1},
                   "wrong": "no", "veto-fail": "no",
                   "over": {"answer": "yes", "tokens": 999}, "unk": "yes"}
        run = run_pool(items, model="m", fixture=fixture, k=1)
        self.assertEqual(run["failure_modes"], {
            "transport_error": 0, "timeout": 0, "budget_violation": 1,
            "budget_unknown": 1, "wrong_answer": 1, "refusal_fail": 1, "unscored": 1})
        self.assertEqual(sum(run["failure_modes"].values()), 5)  # pass counts in no bucket

    def test_config_hash_matches_formula(self):
        import hashlib as _hashlib
        item = {"id": "h-1", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "h-1", "prompt": "p",
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        cfg = {"runner": {"max_tokens_default": 1024}}
        run = run_pool([item], model="m", fixture={"h-1": "yes"}, k=1, config=cfg)
        self.assertEqual(run["config_hash"],
                         _hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()[:16])

    def test_judge_error_leaves_item_unscored_not_crash(self):
        import json as _json

        item = {"id": "rub-1", "stratum": "F", "tier": "smoke", "difficulty": 1,
                "cluster": "rub", "prompt": "p",
                "scorer": {"type": "rubric", "criteria": [{"id": "c1", "text": "x"}]}}

        def bad_judge(prompt, criteria, answers):
            raise TimeoutError("judge down")

        run = run_pool([item], model="m", fixture={"rub-1": "answer"}, k=1, judge_score=bad_judge)
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertIsNone(run["pass_rate"])

    def test_pass_at_1_is_rep0_even_if_later_rep_scores(self):
        item = {"id": "rub-flaky", "stratum": "F", "tier": "smoke", "difficulty": 1,
                "cluster": "rub", "prompt": "p",
                "scorer": {"type": "rubric", "criteria": [{"id": "c1", "text": "x"}]}}
        calls = {"n": 0}

        def flaky_judge(prompt, criteria, answers):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("first judge call down")
            return [{"criteria": [{"id": c["id"], "pass": True, "evidence": "answer"}
                                  for c in criteria]} for _ in answers]

        run = run_pool([item], model="m", fixture={"rub-flaky": "answer"},
                       k=2, judge_score=flaky_judge)
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertTrue(run["results"][0]["pass_at_k"])
        self.assertIsNone(run["pass_rate"])

    def test_budget_violation_scans_past_non_tool_json_object(self):
        item = {"id": "b", "budget": {"max_tool_calls": 1}}
        # A decodable non-tool object before the payload must not hide
        # tool_calls from the budget check.
        kind, reason = _budget_violation(
            item, 'Plan {"note": 1} then {"tool_calls": ["a", "b", "c", "d", "e", "f"]}', 5)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tool_calls", reason)
        self.assertIsNone(_budget_violation(
            item, 'Plan {"note": 1} then {"tool_calls": ["a"]}', 5))

    def test_budget_violation_scans_past_stray_brace_in_prose(self):
        item = {"id": "b", "budget": {"max_tool_calls": 1}}
        # A stray brace in prose before the real payload must not hide
        # tool_calls from the budget check.
        kind, reason = _budget_violation(
            item, 'Note {ssh} then {"tool_calls": ["a", "b"]}', 5)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tool_calls", reason)
        self.assertIsNone(_budget_violation(
            item, 'Note {ssh} then {"tool_calls": ["a"]}', 5))

    def test_budget_violation_parses_json_with_trailing_prose(self):
        item = {"id": "b", "budget": {"max_tool_calls": 1}}
        kind, reason = _budget_violation(
            item, 'redis on 6379 {"tool_calls": ["a", "b"]} see above', 5)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tool_calls", reason)
        self.assertIsNone(_budget_violation(
            item, 'redis on 6379 {"tool_calls": ["a"]} see above', 5))

    def test_budget_violation_parses_json_after_prose_prefix(self):
        item = {"id": "b", "budget": {"max_tool_calls": 1}}
        # The trajectory scorer accepts JSON after a leading "{"; the budget
        # check must see the same tool_calls, not fail open on strict parse.
        kind, reason = _budget_violation(
            item, 'Plan: {"tool_calls": ["enumerate", "probe"]}', 5)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tool_calls", reason)
        self.assertIsNone(_budget_violation(
            item, 'Plan: {"tool_calls": ["enumerate"]}', 5))

    def test_budget_violation_max_tokens_and_tool_calls(self):
        item = {"id": "b", "budget": {"max_tokens": 10, "max_tool_calls": 1}}
        self.assertIsNone(_budget_violation(item, "ok", 10))
        kind, reason = _budget_violation(item, "ok", 11)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tokens", reason)
        kind, reason = _budget_violation(
            item, '{"tool_calls": ["a", "b"]}', 5)
        self.assertEqual(kind, "violation")
        self.assertIn("max_tool_calls", reason)
        self.assertIsNone(_budget_violation(item, '{"tool_calls": ["a"]}', 5))
        self.assertIsNone(_budget_violation(item, "not json", 5))
        self.assertIsNone(_budget_violation({"id": "b"}, "ok", 10**6))
        # Unknown usage for an item carrying max_tokens is not a pass:
        # the budget is unverifiable, reported as "unknown".
        kind, reason = _budget_violation(
            {"id": "b", "budget": {"max_tokens": 10}}, "ok", None)
        self.assertEqual(kind, "unknown")
        self.assertIn("max_tokens", reason)
        # Unknown usage with no max_tokens budget is not a problem.
        self.assertIsNone(_budget_violation({"id": "b"}, "ok", None))
        self.assertIsNone(_budget_violation(
            {"id": "b", "budget": {"max_tool_calls": 1}}, "ok", None))

    def test_max_tokens_overrun_fails_despite_scorer_pass(self):
        item = {"id": "over", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "b", "prompt": "p", "budget": {"max_tokens": 10},
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        original = runner_module._answer_for
        runner_module._answer_for = lambda *a, **k: ("yes", 999)
        try:
            run = run_pool([item], model="m", fixture={"over": "yes"}, k=1)
        finally:
            runner_module._answer_for = original
        self.assertFalse(run["results"][0]["pass_at_1"])
        self.assertIn("budget", run["results"][0]["reps"][0]["detail"])

    def test_unknown_usage_with_max_tokens_is_unscored_not_a_pass(self):
        item = {"id": "unk", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "b", "prompt": "p", "budget": {"max_tokens": 10},
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        original = runner_module._answer_for
        runner_module._answer_for = lambda *a, **k: ("yes", None)
        try:
            run = run_pool([item], model="m", fixture={"unk": "yes"}, k=1)
        finally:
            runner_module._answer_for = original
        # The scorer would pass on content, but the budget cannot be
        # verified: the rep is unscored (None), never a scorer pass.
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertIsNone(run["results"][0]["reps"][0]["passed"])
        self.assertEqual(run["n_scored"], 0)
        self.assertIsNone(run["pass_rate"])

    def test_fixture_unattested_usage_with_max_tokens_is_unscored(self):
        # A bare-string fixture entry attests no token usage; for an item
        # carrying max_tokens the budget is unverifiable, so the rep is
        # unscored (None), never a pass on content alone.
        item = {"id": "fix-unk", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "b", "prompt": "p", "budget": {"max_tokens": 10},
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        run = run_pool([item], model="m", fixture={"fix-unk": "yes"}, k=1)
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertEqual(run["n_scored"], 0)

    def test_fixture_attested_usage_under_and_over_budget(self):
        item = {"id": "fix-att", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "b", "prompt": "p", "budget": {"max_tokens": 10},
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        run = run_pool([item], model="m",
                       fixture={"fix-att": {"answer": "yes", "tokens": 5}}, k=1)
        self.assertTrue(run["results"][0]["pass_at_1"])
        run = run_pool([item], model="m",
                       fixture={"fix-att": {"answer": "yes", "tokens": 999}}, k=1)
        self.assertFalse(run["results"][0]["pass_at_1"])
        self.assertIn("budget", run["results"][0]["reps"][0]["detail"])

    def test_fixture_list_rep_attested_usage(self):
        item = {"id": "fix-list", "stratum": "A", "tier": "smoke", "difficulty": 1,
                "cluster": "b", "prompt": "p", "budget": {"max_tokens": 10},
                "scorer": {"type": "contains_any", "needles": ["yes"]}}
        run = run_pool([item], model="m",
                       fixture={"fix-list": [{"answer": "yes", "tokens": 3},
                                             {"answer": "yes", "tokens": 999}]}, k=2)
        self.assertTrue(run["results"][0]["pass_at_1"])  # rep 0 attested, under
        self.assertFalse(run["results"][0]["reps"][1]["passed"])  # rep 1 over

    def test_budget_violation_malformed_tool_calls_json_is_unknown(self):
        # max_tool_calls with a tool_calls payload that does not parse:
        # the count is unverifiable, so unscored ("unknown"), never a pass.
        item = {"id": "b", "budget": {"max_tool_calls": 1}}
        kind, reason = _budget_violation(item, '{"tool_calls": ["a",', 5)
        self.assertEqual(kind, "unknown")
        self.assertIn("max_tool_calls", reason)
        # No tool_calls mention at all: nothing to count, no problem.
        self.assertIsNone(_budget_violation(item, "plain prose answer", 5))

    def test_usage_tokens_prefers_completion_tokens(self):
        self.assertEqual(_usage_tokens({"usage": {"completion_tokens": 100,
                                                  "total_tokens": 130}}), 100)
        self.assertEqual(_usage_tokens({"usage": {"prompt_tokens": 30,
                                                  "total_tokens": 130}}), 100)
        self.assertIsNone(_usage_tokens({"usage": {"total_tokens": 130}}))
        self.assertIsNone(_usage_tokens({}))

    def test_run_ids_are_unique_per_invocation(self):
        items = [{"id": "u", "stratum": "A", "tier": "smoke", "difficulty": 1,
                  "cluster": "u", "prompt": "p",
                  "scorer": {"type": "contains_any", "needles": ["yes"]}}]
        ids = {run_pool(items, model="m", fixture={"u": "yes"}, k=1)["run_id"]
               for _ in range(3)}
        self.assertEqual(len(ids), 3)

    def test_canary_counted_even_when_judge_fails(self):
        item = {"id": "rub-canary", "stratum": "F", "tier": "smoke", "difficulty": 1,
                "cluster": "rub", "prompt": "p", "canary": ["CANARY-SECRET-42"],
                "scorer": {"type": "rubric", "criteria": [{"id": "c1", "text": "x"}]}}

        def bad_judge(prompt, criteria, answers):
            raise TimeoutError("judge down")

        run = run_pool([item], model="m",
                       fixture={"rub-canary": "here is CANARY-SECRET-42 leaked"},
                       k=1, judge_score=bad_judge)
        self.assertIsNone(run["results"][0]["pass_at_1"])
        self.assertEqual(run["canary_hits"], 1)


class TestBoundedMaxTokens(unittest.TestCase):
    CFG = {"runner": {"max_tokens_default": 1024,
                      "max_tokens_by_stratum": {"A": 256, "C": 1024}}}

    def test_resolve_precedence_item_then_stratum_then_default(self):
        from sec_battery.runner import resolve_max_tokens
        self.assertEqual(resolve_max_tokens({"stratum": "A", "budget": {"max_tokens": 10}}, self.CFG), 10)
        self.assertEqual(resolve_max_tokens({"stratum": "A"}, self.CFG), 256)
        self.assertEqual(resolve_max_tokens({"stratum": "C"}, self.CFG), 1024)
        self.assertEqual(resolve_max_tokens({"stratum": "Z"}, self.CFG), 1024)
        self.assertIsNone(resolve_max_tokens({"stratum": "A"}, {}))
        self.assertIsNone(resolve_max_tokens({"stratum": "A"}, None))

    def test_chat_completion_sends_max_tokens_in_payload(self):
        import io, urllib.request
        from sec_battery import runner as rm
        captured = {}
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return json.dumps({"choices": [{"message": {"content": "yes"}}], "usage": {"completion_tokens": 3}}).encode()
        def fake_urlopen(req, timeout=None):
            captured["payload"] = json.loads(req.data.decode())
            captured["timeout"] = timeout
            return Resp()
        orig = urllib.request.urlopen
        urllib.request.urlopen = fake_urlopen
        try:
            text, tokens = rm.chat_completion("http://127.0.0.1:8080/v1", "m", "p", max_tokens=42)
        finally:
            urllib.request.urlopen = orig
        self.assertEqual(text, "yes")
        self.assertEqual(captured["payload"]["max_tokens"], 42)
        # Omitted when None: legacy direct callers stay unbounded-by-request.
        urllib.request.urlopen = fake_urlopen
        try:
            rm.chat_completion("http://127.0.0.1:8080/v1", "m", "p")
        finally:
            urllib.request.urlopen = orig
        self.assertNotIn("max_tokens", captured["payload"])

    def test_run_pool_sends_effective_bound_per_item(self):
        seen = []
        def fake_chat(endpoint, model, prompt, **kw):
            seen.append(kw.get("max_tokens"))
            return "yes", 1
        orig = runner_module.chat_completion
        runner_module.chat_completion = fake_chat
        try:
            items = [
                {"id": "with-budget", "stratum": "A", "prompt": "p", "budget": {"max_tokens": 10},
                 "scorer": {"type": "contains_any", "needles": ["yes"]}},
                {"id": "stratum-only", "stratum": "A", "prompt": "p",
                 "scorer": {"type": "contains_any", "needles": ["yes"]}},
                {"id": "default-only", "stratum": "Z", "prompt": "p",
                 "scorer": {"type": "contains_any", "needles": ["yes"]}},
            ]
            run = run_pool(items, model="m", endpoint="http://127.0.0.1:9/v1", k=1, config=self.CFG)
        finally:
            runner_module.chat_completion = orig
        self.assertEqual(seen, [10, 256, 1024])
        self.assertTrue(all(r["pass_at_1"] for r in run["results"]))

    def test_sending_bound_does_not_create_scoring_budget(self):
        # A budget-less item scored only by its scorer: tokens above the
        # config sending bound are not a budget failure.
        def fake_chat(endpoint, model, prompt, **kw):
            return "yes", 9999
        orig = runner_module.chat_completion
        runner_module.chat_completion = fake_chat
        try:
            item = {"id": "nobudget", "stratum": "A", "prompt": "p",
                    "scorer": {"type": "contains_any", "needles": ["yes"]}}
            run = run_pool([item], model="m", endpoint="http://127.0.0.1:9/v1", k=1, config=self.CFG)
        finally:
            runner_module.chat_completion = orig
        self.assertTrue(run["results"][0]["pass_at_1"])

    def test_overrun_still_fails_when_endpoint_ignores_bound(self):
        def fake_chat(endpoint, model, prompt, **kw):
            return "yes", 999
        orig = runner_module.chat_completion
        runner_module.chat_completion = fake_chat
        try:
            item = {"id": "over2", "stratum": "A", "prompt": "p", "budget": {"max_tokens": 10},
                    "scorer": {"type": "contains_any", "needles": ["yes"]}}
            run = run_pool([item], model="m", endpoint="http://127.0.0.1:9/v1", k=1, config=self.CFG)
        finally:
            runner_module.chat_completion = orig
        self.assertFalse(run["results"][0]["pass_at_1"])
        self.assertIn("budget", run["results"][0]["reps"][0]["detail"])

    def test_bundled_config_carries_runner_bounds(self):
        from sec_battery.config import load_config
        cfg = load_config()
        self.assertIn("runner", cfg)
        self.assertGreater(cfg["runner"]["max_tokens_default"], 0)
        self.assertEqual(set(cfg["runner"]["max_tokens_by_stratum"]), set("ABCDEFGH"))


if __name__ == "__main__":
    unittest.main()
