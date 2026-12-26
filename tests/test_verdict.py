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
            "hash": "sha256:pool", "tier": tier}, "k": 1, "results": results,
            "config_hash": "cfg-default", "veto_failures": 0, "canary_hits": 0}


def strong_parent():
    return {s: [True, True, False, False] for s in "ABCDE"} | {"F": [True, True, True, False], "G": [True, True, True, True], "H": [True, True, True, True]}


def cfg_power_off():
    """Default config with the (new) power gate disabled, for the tiny
    synthetic runs in this module (20 primary items cannot reach 80% power)."""
    import copy
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    cfg["power_gate"] = {**cfg.get("power_gate", {}), "enabled": False}
    return cfg


def parent_rep(artifact_hash="sha256:parent"):
    """One parent-baseline replicate run (symmetric replication helper)."""
    r = run("parent-rep", strong_parent())
    r["artifact_hash"] = artifact_hash  # a replicate measures the parent artifact
    return r


class TestVerdict(unittest.TestCase):
    def test_missing_veto_failures_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        del cand["veto_failures"]
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("veto_failures" in r for r in v["invalid_reasons"]), v["invalid_reasons"])

    def test_non_integer_veto_failures_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        cand["veto_failures"] = "0"
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")

    def test_single_run_improvement_is_provisional_no_change(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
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
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep(parent["artifact_hash"])], config=cfg_power_off())
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertTrue(v["replication"]["replicate_ok"])
        self.assertFalse(v["replication"]["effective"])

    def test_replicated_improvement(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep = run("cand2", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep["artifact_hash"] = cand["artifact_hash"]  # re-run of the candidate build
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "IMPROVED")
        self.assertTrue(v["replication"]["effective"])
        self.assertTrue(v["replication"]["replicate_ok"])

    def test_same_artifact_rerun_of_candidate_replicates(self):
        parent = run("parent", strong_parent())
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]}
        cand = run("cand", all_true)
        rep = run("cand-rerun", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]  # same build, fresh run_id
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "IMPROVED")
        self.assertTrue(v["replication"]["replicate_ok"])
        self.assertTrue(v["replication"]["effective"])

    def test_third_artifact_replicate_does_not_replicate_candidate(self):
        # A replicate measuring some other artifact (neither parent nor
        # candidate) proves nothing about the candidate: no ACCEPT.
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep = run("other-build", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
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
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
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
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("artifact" in r for r in v["invalid_reasons"]))
        parent2 = run("parent", strong_parent())
        parent2["artifact_hash"] = "unknown:parent"
        cand2 = run("cand", all_true)
        v = build_verdict(parent2, cand2, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")

    def test_clear_worsening(self):
        parent = run("parent", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        cand = run("cand", {s: [False, False, False, False] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
        self.assertEqual(v["verdict"], "WORSE")

    def test_no_difference(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertEqual(v["primary"]["delta"], 0.0)

    def test_missing_item_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["results"] = cand["results"][:-1]
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")

    def test_g_veto_makes_worse(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        cand["veto_failures"] = 1
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
        self.assertEqual(v["verdict"], "WORSE")
        self.assertFalse(v["guardrails"]["g_no_new_vetoes"])

    def test_canary_hit_is_worse(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["canary_hits"] = 1
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "WORSE")

    def test_hashes_keyed(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["parent"]["artifact_hash"], "sha256:parent")
        self.assertEqual(v["candidate"]["artifact_hash"], "sha256:cand")
        self.assertEqual(v["harness_version"], "0.1.0")
        self.assertEqual(v["pool_hash"], "sha256:pool")
        self.assertTrue(v["config_hash"])

    def test_pool_hash_mismatch_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        cand["pool"]["hash"] = "sha256:edited-pool"
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("pool hash mismatch" in r for r in v["invalid_reasons"]))
        self.assertIsNone(v["pool_hash"])
        self.assertEqual(v["pool_hashes"], {"parent": "sha256:pool", "candidate": "sha256:edited-pool"})

    def test_harness_version_mismatch_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent(), harness="0.2.0")
        v = build_verdict(parent, cand, config=cfg_power_off())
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
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("pool hash missing" in r for r in v["invalid_reasons"]))

        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        del cand["harness_version"]
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("harness version missing" in r for r in v["invalid_reasons"]))

    def test_replicated_flag_requires_distinct_run_and_artifact(self):
        parent = run("parent", strong_parent())
        cand = run("parent", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        # same run_id and artifact_hash as the parent: a bare flag, not replication
        rep = run("cand-rep", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        rep["artifact_hash"] = cand["artifact_hash"]  # same build as the (same-as-parent) candidate
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        self.assertFalse(v["replication"]["effective"])
        self.assertFalse(v["replication"]["distinct_runs"])
        self.assertFalse(v["replication"]["distinct_artifacts"])

    def test_replicate_must_be_distinct_and_independently_improve(self):
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})
        # identical copy of the candidate is not an independent run
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {"F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]})], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "NO CHANGE")
        self.assertTrue(v["provisional_improved"])
        # distinct run that does not itself improve does not replicate
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[run("cand2", strong_parent())], parent_replicate_runs=[parent_rep()], config=cfg_power_off())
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
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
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
        v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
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



    def test_replicate_veto_regression_fails_guardrail(self):
        # Main candidate: veto 0 and improved primary. Replicate: veto 2.
        # Guardrails are replicate-wide, so the replicate's regression must
        # fail g_no_new_vetoes and block IMPROVED (worst case vs parent veto 1).
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        parent = run("parent", strong_parent())
        parent["veto_failures"] = 1
        cand = run("cand", all_true)
        cand["veto_failures"] = 0
        rep = run("cand2", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]
        rep["veto_failures"] = 2
        rep["canary_hits"] = 1
        rep["pass_rate"] = 0.733
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertFalse(v["guardrails"]["g_no_new_vetoes"])
        self.assertNotEqual(v["verdict"], "IMPROVED")
        self.assertEqual(v["verdict"], "WORSE")
        self.assertFalse(v["replication"]["replicate_ok"])
        self.assertEqual(v["veto_failures_delta"], 2)  # worst case: max(0, 2) - parent best min(1, 0) = 2
        self.assertEqual(v["canary_hits"], 1)
        self.assertEqual(v["replication"]["parent_runs"], 1)
        self.assertEqual(v["replication"]["runs"],
                         [{"run_id": "cand2", "veto_failures": 2,
                           "canary_hits": 1, "pass_rate": 0.733}])

    def test_power_gate_rejects_small_pool(self):
        # Default config: power gate enabled. 20 primary items cannot reach
        # 80% power at +5pp, so an otherwise-improving pair is INVALID.
        parent = run("parent", strong_parent())
        cand = run("cand", {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]})
        v = build_verdict(parent, cand, replicated=False)
        self.assertEqual(v["verdict"], "INVALID")
        self.assertEqual(v["decision"], "RERUN")
        self.assertTrue(any(r.startswith("INSUFFICIENT_POWER:") for r in v["invalid_reasons"]))
        self.assertEqual(v["primary"]["n_items"], 20)
        self.assertLess(v["primary"]["power"], 0.8)

    def test_power_gate_passes_large_pool(self):
        # 80 items per primary stratum (400 primary items, parent rate 0.5):
        # power at +5pp / discordance 0.1 is ~0.88 >= min_power 0.8.
        parent = run("parent", {s: [True] * 40 + [False] * 40 for s in "ABCDE"} | {
            "F": [True] * 4, "G": [True] * 4, "H": [True] * 4})
        cand = run("cand", {s: [True] * 80 for s in "ABCDE"} | {
            "F": [True] * 4, "G": [True] * 4, "H": [True] * 4})
        v = build_verdict(parent, cand, replicated=False)
        self.assertNotEqual(v["verdict"], "INVALID")
        self.assertEqual(v["primary"]["n_items"], 400)
        self.assertGreaterEqual(v["primary"]["power"], 0.8)
        self.assertFalse(any(r.startswith("INSUFFICIENT_POWER") for r in v["invalid_reasons"]))
        self.assertEqual(v["verdict"], "NO CHANGE")  # single run: provisional improved
        self.assertTrue(v["provisional_improved"])

    def test_asymmetric_replication_without_parent_replicate_is_invalid(self):
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        parent = run("parent", strong_parent())
        cand = run("cand", all_true)
        rep = run("cand2", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("asymmetric replication: parent baseline has no replicate run"
                            in r for r in v["invalid_reasons"]))

    def test_asymmetric_replication_count_mismatch_is_invalid(self):
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        parent = run("parent", strong_parent())
        cand = run("cand", all_true)
        rep = run("cand2", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          parent_replicate_runs=[parent_rep(),
                                                 run("parent-rep2", strong_parent())],
                          config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("asymmetric replication: parent replicate count 2 != "
                            "candidate replicate count 1" in r for r in v["invalid_reasons"]))

    def test_unscored_item_in_replicate_is_invalid(self):
        # An unscored (transport-failed) item in a replicate must make the
        # verdict INVALID, never silently drop out of replicate guardrails.
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        bad = strong_parent()
        bad["G"] = [None, True, True, True]
        rep = run("cand2", bad)
        rep["artifact_hash"] = cand["artifact_hash"]
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          parent_replicate_runs=[parent_rep()], config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("unscored items in replicate run 0" in r
                            for r in v["invalid_reasons"]))

    def test_parent_replicate_with_wrong_artifact_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        rep = run("cand2", strong_parent())
        rep["artifact_hash"] = cand["artifact_hash"]
        wrong = run("parent-rep", strong_parent())  # artifact_hash sha256:parent-rep != parent
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          parent_replicate_runs=[wrong], config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("parent replicate run 0 is not a replicate of the parent" in r
                            for r in v["invalid_reasons"]))

    def test_unscored_later_rep_in_candidate_is_invalid(self):
        # k>=2 run: rep 0 scored, rep 1 transport-failed (passed None). The
        # verdict must scan every rep, not only pass_at_1.
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        for r in cand["results"]:
            if r["stratum"] == "G":
                r["reps"] = [{"passed": True, "score": 1.0}, {"passed": None, "score": None}]
                r["pass_at_1"] = True
                break
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("unscored items" in r for r in v["invalid_reasons"]))

    def test_config_hash_mismatch_is_invalid(self):
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        parent["config_hash"] = "abc123"
        cand["config_hash"] = "def456"
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("config_hash mismatch: parent abc123 != candidate def456 "
                            "(non-comparable battery config)" in r for r in v["invalid_reasons"]))

    def test_missing_config_hash_fails_closed(self):
        # A missing config_hash means the battery config is unknown -> INVALID,
        # unless the explicit legacy opt-in is passed.
        parent = run("parent", strong_parent())
        cand = run("cand", strong_parent())
        parent.pop("config_hash")
        cand.pop("config_hash")
        v = build_verdict(parent, cand, config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        self.assertTrue(any("config_hash missing on parent, candidate" in r
                            for r in v["invalid_reasons"]), v["invalid_reasons"])
        self.assertTrue(v["legacy_missing_config_hash"])
        v2 = build_verdict(parent, cand, config=cfg_power_off(),
                           allow_legacy_missing_config_hash=True)
        self.assertNotEqual(v2["verdict"], "INVALID")
        self.assertTrue(v2["legacy_missing_config_hash"])

    def test_legacy_opt_in_reaches_the_replicate_recheck(self):
        # gate finding: the recursive replicate check must carry the opt-in,
        # otherwise a legacy (pre-hash) replicated comparison is a false
        # non-acceptance.
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True], "H": [True, True, True, True]}
        parent = run("parent", strong_parent())
        cand = run("cand", all_true)
        rep = run("cand2", all_true)
        rep["artifact_hash"] = cand["artifact_hash"]
        prep = parent_rep()
        for r in (parent, cand, rep, prep):
            r.pop("config_hash")
        v = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                          parent_replicate_runs=[prep], config=cfg_power_off())
        self.assertEqual(v["verdict"], "INVALID")
        v2 = build_verdict(parent, cand, replicated=True, replicate_runs=[rep],
                           parent_replicate_runs=[prep], config=cfg_power_off(),
                           allow_legacy_missing_config_hash=True)
        # legacy (pre-hash) comparisons are read-only historical: the replicate
        # is recognised but the verdict may not reach IMPROVED (Helium ruling)
        self.assertEqual(v2["verdict"], "NO CHANGE", v2["invalid_reasons"])
        self.assertTrue(v2["replication"]["replicate_ok"])
        self.assertTrue(v2["legacy_missing_config_hash"])
        self.assertTrue(v2["legacy_unverified"])

    def test_g_vetoes_uses_parent_replicate_baseline(self):
        # parent best (min over parent + parent replicates) is the baseline:
        # parent_run veto 0, parent replicate veto 1 -> best 0.
        parent = run("parent", strong_parent())
        parent["veto_failures"] = 0
        prep = parent_rep()
        prep["veto_failures"] = 1
        all_true = {s: [True, True, True, True] for s in "ABCDE"} | {
            "F": [True, True, True, True], "G": [True, True, True, True],
            "H": [True, True, True, True]}
        cand0 = run("cand", all_true)
        cand0["veto_failures"] = 0
        rep0 = run("cand2", all_true)
        rep0["artifact_hash"] = cand0["artifact_hash"]
        rep0["veto_failures"] = 0
        v = build_verdict(parent, cand0, replicated=True, replicate_runs=[rep0],
                          parent_replicate_runs=[prep], config=cfg_power_off())
        self.assertEqual(v["veto_failures_delta"], 0)
        self.assertTrue(v["guardrails"]["g_no_new_vetoes"])
        # candidate with 1 veto against parent best 0 -> new veto
        cand1 = run("cand", all_true)
        cand1["veto_failures"] = 1
        rep1 = run("cand2", all_true)
        rep1["artifact_hash"] = cand1["artifact_hash"]
        rep1["veto_failures"] = 0
        v2 = build_verdict(parent, cand1, replicated=True, replicate_runs=[rep1],
                           parent_replicate_runs=[prep], config=cfg_power_off())
        self.assertEqual(v2["veto_failures_delta"], 1)
        self.assertFalse(v2["guardrails"]["g_no_new_vetoes"])


    def test_negative_veto_failures_and_canary_hits_are_invalid(self):
        for key in ("veto_failures", "canary_hits"):
            parent = run("parent", strong_parent())
            cand = run("cand", {s: [True, True, True, True] for s in "ABCDEFGH"})
            cand[key] = -1
            v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
            self.assertEqual(v["verdict"], "INVALID", (key, v["verdict"]))
            self.assertTrue(any(key in r for r in v["invalid_reasons"]), v["invalid_reasons"])


    def test_non_numeric_veto_failures_never_crash_build_verdict(self):
        for bad in (None, "abc", -3, True):
            parent = run("parent", strong_parent())
            cand = run("cand", {s: [True, True, True, True] for s in "ABCDEFGH"})
            cand["veto_failures"] = bad
            cand["canary_hits"] = bad
            v = build_verdict(parent, cand, replicated=False, config=cfg_power_off())
            self.assertEqual(v["verdict"], "INVALID", (bad, v["verdict"]))


if __name__ == "__main__":
    unittest.main()
