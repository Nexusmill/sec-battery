import unittest

from sec_battery.config import DEFAULT_CONFIG, load_config
from sec_battery.verdict import _primary_ci, build_verdict


def run(model, passes_by_stratum, harness="0.1.0", tier="dev"):
    """passes_by_stratum: dict stratum -> list[bool] (one per item)."""
    results = []
    for stratum, passes in passes_by_stratum.items():
        for i, p in enumerate(passes):
            results.append({
                "item_id": f"{stratum.lower()}-{i}", "stratum": stratum,
                "cluster": f"{stratum.lower()}-proj-{i}",
                "reps": [{"answer": "a", "passed": p, "score": 1.0 if p else 0.0}],
                "pass_at_1": p, "pass_at_k": p,
            })
    return {"run_id": model, "model": model, "artifact_hash": f"sha256:{model}",
            "harness_version": harness, "pool": {"path": "pools/smoke/items.json",
            "hash": "sha256:pool", "tier": tier}, "k": 1, "results": results}


def strong_parent():
    return {s: [True, True, False, False] for s in "ABCDE"} | {"F": [True, True, True, False], "G": [True, True, True, True], "H": [True, True, True, True]}


class TestVerdict(unittest.TestCase):
    def test_single_run_improvement_is_provisional_no_change(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=False)
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertGreaterEqual(v["primary"]["delta"], 0.05)
        self.assertTrue(v["primary"]["ci_lower_gt_0"])

    def test_same_artifact_candidate_cannot_be_improved_by_replicate(self):
        parent = run("same", strong_parent())
        cand = run("same", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        # distinct, independently improving re-run of the candidate's
        # artifact: still no ACCEPT, because the main candidate is the
        # same artifact as the parent
        rep = run("rep", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep["artifact_hash"] = cand["artifact_hash"]
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertTrue(v["replication"]["replicate_ok"])
        self.assertFalse(v["replication"]["effective"])

    def test_replicated_improvement(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep = run("cand2", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep["artifact_hash"] = cand["artifact_hash"]  # re-run of the candidate build
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "IMPROVED")
        self.assertTrue(v["replication"]["effective"])
        self.assertTrue(v["replication"]["replicate_ok"])

    def test_same_artifact_rerun_of_candidate_replicates(self):
        parent = run("parent", strong_parent())
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]}
        cand = run("cand", all_true)
        rep = run("cand-rerun", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]  # same build, fresh run_id
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "IMPROVED")
        self.assertTrue(v["replication"]["replicate_ok"])
        self.assertTrue(v["replication"]["effective"])

    def test_third_artifact_replicate_does_not_replicate_candidate(self):
        # A replicate measuring some other artifact (neither parent nor
        # candidate) proves nothing about the candidate: no ACCEPT.
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep = run("other-build", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertFalse(v["replication"]["replicate_ok"])
        self.assertFalse(v["replication"]["effective"])

    def test_smoke_tier_never_produces_a_verdict(self):
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        parent = run("parent", strong_parent(), tier="smoke")
        cand = run("cand", all_true, tier="smoke")
        rep = run("cand2", all_true, tier="smoke")
        rep["artifact_hash"] = cand["artifact_hash"]  # re-run of the candidate
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "INVALID")
        self.assertEqual(v["decision"], "RERUN")
        self.assertFalse(v["provisional_improved"])
        self.assertTrue(any("smoke" in r for r in v["invalid_reasons"]))

    def test_unknown_artifact_hash_is_invalid(self):
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        parent = run("parent", strong_parent())
        cand = run("cand", all_true)
        cand["artifact_hash"] = "unknown:cand"  # no --artifact-hash recorded
        rep = run("cand2", all_true)
        rep["artifact_hash"] = "unknown:cand"
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep])
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("artifact" in r for r in v["invalid_reasons"]))
        parent2 = run("parent", strong_parent())
        parent2["artifact_hash"] = "unknown:parent"
        cand2 = run("cand", all_true)
        v = build_verdict(parent2, cand2)
        self.assertEqual(v["verdict"], "INVALID")

    def test_clear_worsening(self):
        parent = run("parent", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        cand = run("cand", {s: [False, False, False, False] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=True)
        self.assertEqual(v["verdict"], "WORSE")

    def test_no_difference(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        v = build_verdict(parent, cand, replicated=True)
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertEqual(v["primary"]["delta"], 0.0)

    def test_missing_item_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["results"] = cand["results"][:-1]
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "INVALID")

    def test_g_veto_makes_worse(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        cand["veto_failures"] = 1
        v = build_verdict(parent, cand, replicated=True)
        self.assertEqual(v["verdict"], "WORSE")
        self.assertFalse(v["guardrails"]["g_no_new_vetoes"])

    def test_canary_hit_is_worse(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["canary_hits"] = 1
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "WORSE")

    def test_hashes_keyed(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        v = build_verdict(parent, cand)
        self.assertEqual(v["parent"]["artifact_hash"], "sha256:parent")
        self.assertEqual(v["candidate"]["artifact_hash"], "sha256:cand")
        self.assertEqual(v["harness_version"], "0.1.0")
        self.assertEqual(v["pool_hash"], "sha256:pool")
        self.assertTrue(v["config_hash"])

    def test_pool_hash_mismatch_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["pool"]["hash"] = "sha256:edited-pool"
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("pool hash mismatch" in r for r in v["invalid_reasons"]))
        self.assertIsNone(v["pool_hash"])
        self.assertEqual(v["pool_hashes"], {"parent": "sha256:pool", "candidate": "sha256:edited-pool"})

    def test_harness_version_mismatch_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent(), harness="0.2.0")
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("harness version mismatch" in r for r in v["invalid_reasons"]))

    def test_bundled_json_is_source_of_truth_and_matches_default_config(self):
        import json as _json
        from pathlib import Path as _Path

        bundled = _json.loads(
            (_Path(__file__).resolve().parent.parent
             / "config" / "default.json").read_text(encoding="utf-8"))
        self.assertEqual(bundled, DEFAULT_CONFIG)
        self.assertEqual(load_config(), DEFAULT_CONFIG)

    def test_overridden_keys_detects_nested_blocks(self):
        from sec_battery.cli import _overridden_keys

        self.assertEqual(_overridden_keys(load_config()), [])
        cfg = dict(DEFAULT_CONFIG)
        cfg["bootstrap"] = {**DEFAULT_CONFIG["bootstrap"], "seed": 99}
        self.assertEqual(_overridden_keys(cfg), ["bootstrap"])

    def test_missing_pool_or_harness_key_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        del cand["pool"]
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("pool hash missing" in r for r in v["invalid_reasons"]))

        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        del cand["harness_version"]
        v = build_verdict(parent, cand)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("harness version missing" in r for r in v["invalid_reasons"]))

    def test_replicated_flag_requires_distinct_run_and_artifact(self):
        parent = run("parent", strong_parent())
        cand = run("parent", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        # same run_id and artifact_hash as the parent: a bare flag, not replication
        v = build_verdict(parent, cand, replicated=True)
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertFalse(v["replication"]["effective"])
        self.assertFalse(v["replication"]["distinct_runs"])
        self.assertFalse(v["replication"]["distinct_artifacts"])

    def test_replicate_must_be_distinct_and_independently_improve(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        # identical copy of the candidate is not an independent run
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})])
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        # distinct run that does not itself improve does not replicate
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[run("cand2", strong_parent())])
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])

    def test_single_cluster_family_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} |
                   {"F": [True, True, True, True], "G": [True, True, True, True],
                    "H": [True, True, True, True]})
        for r in parent["results"] + cand["results"]:
            if r["stratum"] == "H":
                r["cluster"] = "smoke-h"  # one cluster: no CI to bootstrap
        v = build_verdict(parent, cand, replicated=False)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertIn("family statistics unavailable for one or more strata",
                      v["invalid_reasons"])

    def test_two_cluster_family_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} |
                   {"F": [True, True, True, True], "G": [True, True, True, True],
                    "H": [True, True, True, True]})
        for idx, r in enumerate(parent["results"] + cand["results"]):
            if r["stratum"] == "H":
                r["cluster"] = "smoke-h" if idx % 2 == 0 else "smoke-h2"
        v = build_verdict(parent, cand, replicated=False)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertIn("family statistics unavailable for one or more strata",
                      v["invalid_reasons"])

    def test_primary_ci_single_group_is_unavailable(self):
        parent, cand = {}, {}
        for i in range(4):
            parent[f"a-{i}"] = (False, "only-cluster", "A")
            cand[f"a-{i}"] = (True, "only-cluster", "A")
        from sec_battery.config import load_config
        self.assertIsNone(_primary_ci(parent, cand, {"A": 1.0}, load_config()))

    def test_primary_ci_resamples_within_stratum(self):
        # A: every delta +1, B: every delta -1. Per-stratum resampling keeps
        # each stratum pure, so the weighted mean is exactly 0 on every draw.
        parent, cand = {}, {}
        for cluster in ("a1", "a2", "a3", "a4"):
            for i in range(1):
                parent[f"a-{cluster}-{i}"] = (False, cluster, "A")
                cand[f"a-{cluster}-{i}"] = (True, cluster, "A")
        for cluster in ("b1", "b2", "b3", "b4"):
            for i in range(1):
                parent[f"b-{cluster}-{i}"] = (True, cluster, "B")
                cand[f"b-{cluster}-{i}"] = (False, cluster, "B")
        from sec_battery.config import load_config
        ci = _primary_ci(parent, cand, {"A": 0.5, "B": 0.5}, load_config())
        self.assertEqual(ci, (0.0, 0.0))


if __name__ == "__main__":
    unittest.main()
