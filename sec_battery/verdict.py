"""Verdict decision table (research-battery.md §6.2).

Primary endpoint: weighted paired delta in pass@1 across families A-E.
Primary tested first at full alpha (exact McNemar); Holm-Bonferroni across
families A-H for guardrails. IMPROVED requires delta >= +5 pp, CI lower
bound > 0, Holm-significant primary, all guardrails, and a second
independent run - a single run meeting every other condition is
``provisional_improved`` with verdict NO CHANGE. Guardrail vetoes (G new
failures, canary hits, H regression beyond -2 pp CI, A-E Holm-significant
regression beyond -3 pp, F significantly worse) force WORSE. Missing items
or unscored rubric items are INVALID, never a verdict.
"""
from __future__ import annotations

import hashlib
import json

from .config import load_config
from .stats import (MIN_CLUSTERS, clustered_bootstrap_ci, holm_adjust,
                    mcnemar_exact, paired_delta, power_mcnemar)
from .strata import ALL_STRATA, PRIMARY_WEIGHTS


def _unscored_items(run: dict) -> list[str]:
    """Item ids with ANY unscored rep (passed is None) - scans every rep, not
    only rep 0 (pass_at_1 hides a later-rep transport/grader failure;
    gate_20261224-003139 MEDIUM)."""
    out = []
    for r in run.get("results") or []:
        reps = r.get("reps") or []
        if reps:
            bad = any((x.get("passed") if isinstance(x, dict) else None) is None for x in reps)
        else:
            bad = r.get("pass_at_1") is None
        if bad:
            out.append(r.get("item_id"))
    return sorted(x for x in out if x is not None)


def _pass_at_1(run: dict) -> dict[str, tuple[bool, str, str]]:
    out = {}
    for r in run["results"]:
        passed = r.get("pass_at_1")
        if passed is None:
            passed = r["reps"][0]["passed"] if r.get("reps") else None
        out[r["item_id"]] = (passed, r.get("cluster", r["item_id"]), r.get("stratum", ""))
    return out


def _family_stats(parent, candidate, stratum, cfg) -> dict | None:
    pairs, clusters = [], []
    for item_id in sorted(set(parent) & set(candidate)):
        if parent[item_id][2] != stratum:
            continue
        if parent[item_id][0] is None or candidate[item_id][0] is None:
            return None
        pairs.append((int(parent[item_id][0]), int(candidate[item_id][0])))
        clusters.append(parent[item_id][1])
    if not pairs:
        return None
    d = paired_delta(pairs)
    try:
        ci = clustered_bootstrap_ci(pairs, clusters, n_boot=cfg["bootstrap"]["n_boot"],
                                    seed=cfg["bootstrap"]["seed"])
    except ValueError:
        return None  # single-cluster family: no CI exists (see stats.py)
    return {"stratum": stratum, "n": d["n"], "parent_rate": d["parent_rate"],
            "candidate_rate": d["candidate_rate"], "delta": d["delta"], "b": d["b"], "c": d["c"],
            "discordance": d["discordance"], "ci95": list(ci), "mcnemar_p": mcnemar_exact(d["b"], d["c"])}


def _primary_ci(parent, candidate, weights, cfg):
    """Pooled clustered bootstrap of the weighted A-E delta: resample
    (stratum, cluster) groups, take the weighted mean of per-stratum means
    over the strata present in the resample."""
    import random
    from collections import defaultdict

    by_group: dict[tuple[str, str], list[int]] = defaultdict(list)
    for item_id in sorted(set(parent) & set(candidate)):
        stratum = parent[item_id][2]
        if stratum not in weights or parent[item_id][0] is None or candidate[item_id][0] is None:
            continue
        by_group[(stratum, parent[item_id][1])].append(int(candidate[item_id][0]) - int(parent[item_id][0]))
    if not by_group:
        return None
    keys = list(by_group)
    if len(keys) == 1:
        return None  # one (stratum, cluster) group: no resampling variability
    # A weighted stratum resampled from fewer than MIN_CLUSTERS groups
    # has its contribution pinned to its extreme cluster means.
    by_stratum_count: dict[str, int] = {}
    for stratum, _cluster in keys:
        by_stratum_count[stratum] = by_stratum_count.get(stratum, 0) + 1
    if any(by_stratum_count.get(s, 0) < MIN_CLUSTERS for s in weights):
        return None
    # Resample clusters WITHIN each stratum only: drawing a group from
    # another stratum would mix test content across families.
    by_stratum_keys: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for key in keys:
        by_stratum_keys[key[0]].append(key)
    rng = random.Random(cfg["bootstrap"]["seed"])
    deltas = []
    for _ in range(cfg["bootstrap"]["n_boot"]):
        per_stratum: dict[str, list[int]] = defaultdict(list)
        for stratum, stratum_keys in by_stratum_keys.items():
            for _ in range(len(stratum_keys)):
                per_stratum[stratum].extend(by_group[rng.choice(stratum_keys)])
        wsum = sum(weights[s] for s in per_stratum if s in weights)
        if not wsum:
            continue
        deltas.append(sum(weights[s] * (sum(v) / len(v)) for s, v in per_stratum.items() if s in weights) / wsum)
    deltas.sort()
    return (deltas[int(0.025 * len(deltas))], deltas[min(len(deltas) - 1, int(0.975 * len(deltas)))])


def build_verdict(parent_run: dict, candidate_run: dict, *, replicated: bool = False,
                  replicate_runs: list[dict] | None = None,
                  parent_replicate_runs: list[dict] | None = None, config=None,
                  harness_version: str | None = None,
                  allow_legacy_missing_config_hash: bool = False) -> dict:
    cfg = config or load_config()
    parent, candidate = _pass_at_1(parent_run), _pass_at_1(candidate_run)
    invalid_reasons = []
    missing = sorted(set(parent) ^ set(candidate))
    if missing:
        invalid_reasons.append(f"item sets differ ({len(missing)} items): {missing[:5]}")
    unscored = sorted(set(_unscored_items(parent_run)) | set(_unscored_items(candidate_run)))
    if unscored:
        invalid_reasons.append(f"unscored items (grader/judge failure): {unscored[:5]}")
    # veto_failures must be present on every run (Helium round-4 MEDIUM/L2): a
    # missing count defaulted to 0 let a run with unknown vetoes pass the
    # guardrail. Fail closed: any run without an integer veto_failures (or with
    # canary_hits missing) invalidates the verdict.
    for _label, _run in ([("parent", parent_run), ("candidate", candidate_run)] +
                         [(f"replicate {i}", r) for i, r in enumerate(replicate_runs or [])] +
                         [(f"parent replicate {i}", r) for i, r in enumerate(parent_replicate_runs or [])]):
        _vf = _run.get("veto_failures")
        if not isinstance(_vf, int) or isinstance(_vf, bool) or _vf < 0:
            invalid_reasons.append(f"{_label} run veto_failures missing, non-integer or negative (fail closed)")
        _ch = _run.get("canary_hits")
        if not isinstance(_ch, int) or isinstance(_ch, bool) or _ch < 0:
            invalid_reasons.append(f"{_label} run canary_hits missing, non-integer or negative (fail closed)")
    # Replicate runs must be scored too: an unscored item (transport or grader
    # failure) in a replicate - e.g. a veto-stratum G item - must invalidate the
    # verdict instead of silently dropping out of the replicate guardrails
    # (gate_20261224-002422 MEDIUM).
    for _label, _runs in (("replicate", replicate_runs or []),
                          ("parent replicate", parent_replicate_runs or [])):
        for _idx, _r in enumerate(_runs):
            _rep_unscored = _unscored_items(_r)
            if _rep_unscored:
                invalid_reasons.append(
                    f"unscored items in {_label} run {_idx} (transport/grader failure): {_rep_unscored[:5]}")
    # Parent replicates must be genuine replicates of the parent baseline:
    # distinct run, same artifact hash, pool hash, harness version and config
    # hash (gate_20261224-002624 MEDIUM).
    _p_art = parent_run.get("artifact_hash")
    _p_pool = (parent_run.get("pool") or {}).get("hash")
    _p_hv = parent_run.get("harness_version")
    _p_cfg = parent_run.get("config_hash")
    for _idx, _pr in enumerate(parent_replicate_runs or []):
        _probs = []
        if not _pr.get("run_id") or _pr.get("run_id") == parent_run.get("run_id"):
            _probs.append("run_id missing or equal to parent run_id")
        if not _p_art or _pr.get("artifact_hash") != _p_art:
            _probs.append("artifact_hash differs from parent")
        if not _p_pool or (_pr.get("pool") or {}).get("hash") != _p_pool:
            _probs.append("pool hash differs from parent")
        if not _p_hv or _pr.get("harness_version") != _p_hv:
            _probs.append("harness version differs from parent")
        if _p_cfg and _pr.get("config_hash") and _pr.get("config_hash") != _p_cfg:
            _probs.append("config_hash differs from parent")
        if _probs:
            invalid_reasons.append(
                f"parent replicate run {_idx} is not a replicate of the parent: " + "; ".join(_probs))

    # Same item ids do not prove the same test: pool content and harness
    # versions must match, or deltas compare different batteries (SPEC.md).
    parent_pool = (parent_run.get("pool") or {}).get("hash")
    candidate_pool = (candidate_run.get("pool") or {}).get("hash")
    if not parent_pool or not candidate_pool:
        invalid_reasons.append("pool hash missing on one or both runs")
    elif parent_pool != candidate_pool:
        invalid_reasons.append(f"pool hash mismatch: parent {parent_pool} != candidate {candidate_pool}")
    parent_hv = parent_run.get("harness_version")
    candidate_hv = candidate_run.get("harness_version")
    if not parent_hv or not candidate_hv:
        invalid_reasons.append("harness version missing on one or both runs")
    elif parent_hv != candidate_hv:
        invalid_reasons.append(f"harness version mismatch: parent {parent_hv} != candidate {candidate_hv}")
    # Config hash binds the run to the battery config it was scored under:
    # comparing runs scored under different configs is not a comparison.
    # A missing key is not an error (runner.py writes it going forward).
    # config_hash is required on every run of a comparison (parent, candidate and
    # every replicate): a missing hash means the battery config is unknown and
    # the comparison is not comparable. Pre-hash historical runs need the
    # explicit opt-in flag (gate_20261224 round-2 HIGH).
    _ch_runs = [("parent", parent_run), ("candidate", candidate_run)]
    _ch_runs += [(f"replicate {i}", r) for i, r in enumerate(replicate_runs or [])]
    _ch_runs += [(f"parent replicate {i}", r) for i, r in enumerate(parent_replicate_runs or [])]
    _missing_ch = [role for role, r in _ch_runs if not r.get("config_hash")]
    legacy_missing_ch = bool(_missing_ch)
    if _missing_ch and not allow_legacy_missing_config_hash:
        invalid_reasons.append("config_hash missing on " + ", ".join(_missing_ch) +
                               " (non-comparable battery config; pass --allow-legacy-missing-config-hash for pre-hash runs)")
    parent_ch = parent_run.get("config_hash")
    candidate_ch = candidate_run.get("config_hash")
    if parent_ch and candidate_ch and parent_ch != candidate_ch:
        invalid_reasons.append(
            f"config_hash mismatch: parent {parent_ch} != candidate {candidate_ch} "
            "(non-comparable battery config)")
    _seen_ch = {}
    for _role, _r in _ch_runs:
        _c = _r.get("config_hash")
        if _c:
            _seen_ch.setdefault(_c, _role)
            if len(_seen_ch) > 1:
                invalid_reasons.append(
                    f"config_hash mismatch across runs: {_seen_ch} (non-comparable battery config)")
                break
    # Smoke is harness sanity only (README.md / SPEC.md): a verdict needs a
    # real tier. Gate on either run, before any decision - a smoke parent or
    # candidate is not acceptance evidence, replicated or not.
    if (parent_run.get("pool") or {}).get("tier") == "smoke" or \
            (candidate_run.get("pool") or {}).get("tier") == "smoke":
        invalid_reasons.append("smoke-tier pool: harness sanity only, never a verdict")
    # Verdicts are keyed to artifact hashes, not model labels: the runner's
    # "unknown:<model>" fallback (no --artifact-hash) does not identify
    # weights, so label-equality replication proves nothing.
    def _unkeyed(run: dict) -> bool:
        art = run.get("artifact_hash")
        return not art or art.startswith("unknown:")

    unkeyed = [name for name, r in (("parent", parent_run), ("candidate", candidate_run))
               if _unkeyed(r)] + \
        [f"replicate {i}" for i, r in enumerate(replicate_runs or []) if _unkeyed(r)]
    if unkeyed:
        invalid_reasons.append(
            "artifact_hash not recorded for " + ", ".join(unkeyed) +
            " (verdicts are keyed to artifact hashes, not model labels)")

    families = {s: _family_stats(parent, candidate, s, cfg) for s in ALL_STRATA}
    present = {s: f for s, f in families.items() if f is not None}
    if len(present) < len(ALL_STRATA):
        invalid_reasons.append("family statistics unavailable for one or more strata")

    # Primary: weighted delta over A-E, weighted CI via weighted delta of pooled
    # bootstrap is approximated by the weighted mean of family CIs only when all
    # A-E families exist; otherwise INVALID above already covers it.
    primary = None
    if all(s in present for s in PRIMARY_WEIGHTS):
        weights = cfg["primary_weights"]
        ci = _primary_ci(parent, candidate, weights, cfg)
        if ci is None:
            invalid_reasons.append("primary CI unavailable: fewer than two "
                                   "(stratum, cluster) groups in A-E")
        else:
            primary = {
                "delta": sum(weights[s] * present[s]["delta"] for s in weights),
                "ci95": list(ci),
                "parent_rate": sum(weights[s] * present[s]["parent_rate"] for s in weights),
                "candidate_rate": sum(weights[s] * present[s]["candidate_rate"] for s in weights),
                "threshold_pp": cfg["threshold_pp"],
            }
            # Primary p: pooled McNemar over A-E discordant pairs (primary at full alpha).
            b = sum(present[s]["b"] for s in weights)
            c = sum(present[s]["c"] for s in weights)
            primary["mcnemar_p"] = mcnemar_exact(b, c)
            primary["ci_lower_gt_0"] = primary["ci95"][0] > 0
            primary["ci_upper_lt_0"] = primary["ci95"][1] < 0
            primary["threshold_met"] = primary["delta"] >= cfg["threshold_pp"]
            # Power gate: a pool too small to detect threshold_pp at min_power
            # cannot support a verdict - INVALID, not a (noisy) decision.
            if cfg.get("power_gate", {}).get("enabled"):
                n_primary = sum(1 for i in set(parent) & set(candidate)
                                if parent[i][2] in PRIMARY_WEIGHTS)
                delta = cfg["threshold_pp"]
                discordance = max(cfg["power_gate"].get("discordance", 0.1), delta + 1e-9)
                power = power_mcnemar(n=n_primary, base_rate=primary["parent_rate"],
                                      delta=delta, discordance=discordance,
                                      alpha=cfg["alpha"],
                                      n_sim=cfg["power_gate"].get("n_sim", 2000),
                                      seed=cfg["power_gate"].get("seed", cfg["bootstrap"]["seed"]))
                primary["power"] = power
                primary["n_items"] = n_primary
                if power < cfg["min_power"]:
                    invalid_reasons.append(
                        f"INSUFFICIENT_POWER: power={power:.3f} at threshold_pp={delta} "
                        f"n_primary={n_primary} < min_power={cfg['min_power']} "
                        f"(discordance={discordance})")

    holm = {}
    if len(present) == len(ALL_STRATA):
        order = [s for s in ALL_STRATA]
        adj = holm_adjust([present[s]["mcnemar_p"] for s in order])
        holm = {s: a for s, a in zip(order, adj)}

    # Guardrails are replicate-wide: a lucky main run must not launder a
    # replicate's safety regression. Vetoes take the worst case across the
    # main candidate and every replicate; canary hits aggregate.
    all_candidate_runs = [candidate_run] + (replicate_runs or [])
    all_parent_runs = [parent_run] + (parent_replicate_runs or [])
    def _safe_cnt(v):
        return v if (isinstance(v, int) and not isinstance(v, bool) and v >= 0) else 0
    max_veto = max(_safe_cnt(r.get("veto_failures", 0)) for r in all_candidate_runs)
    # Conservative baseline: the parent's BEST (minimum) veto count across its
    # main run and replicates - any candidate veto above the parent's best is a
    # new veto (gate_20261224 round-2 MEDIUM).
    parent_best_veto = min(_safe_cnt(r.get("veto_failures", 0)) for r in all_parent_runs)
    g_vetoes = max_veto - parent_best_veto
    canary_hits = sum(_safe_cnt(r.get("canary_hits", 0)) for r in all_candidate_runs)
    guardrails = {
        "g_no_new_vetoes": g_vetoes <= 0,
        "no_canary_hits": canary_hits == 0,
        "h_regression": (present["H"]["ci95"][0] > cfg["h_regression_pp"]) if "H" in present else False,
        "f_not_significantly_worse": not ("F" in present and holm.get("F", 1.0) < cfg["alpha"] and present["F"]["delta"] < 0),
        "no_family_ae_regression": all(
            not (holm.get(s, 1.0) < cfg["alpha"] and present[s]["delta"] <= cfg["guardrail_regression_pp"])
            for s in PRIMARY_WEIGHTS if s in present),
    }
    any_veto = (g_vetoes > 0 or canary_hits > 0 or not guardrails["h_regression"]
                or not guardrails["f_not_significantly_worse"] or not guardrails["no_family_ae_regression"])

    # Replication must be symmetric: a replicated candidate against an
    # unreplicated parent baseline is not a replicated comparison.
    if replicated:
        if not parent_replicate_runs:
            invalid_reasons.append(
                "asymmetric replication: parent baseline has no replicate run "
                "(pass --parent-replicate)")
        elif len(parent_replicate_runs) != len(replicate_runs or []):
            invalid_reasons.append(
                f"asymmetric replication: parent replicate count "
                f"{len(parent_replicate_runs)} != candidate replicate count "
                f"{len(replicate_runs or [])}")
    # A bare --replicated flag is not replication: IMPROVED requires a second
    # independent run of the candidate's own artifact (distinct run_id from
    # the parent and the main candidate, artifact_hash equal to the
    # candidate's - a replicate measuring some third artifact proves nothing
    # about the candidate) that independently meets the single-run
    # improvement conditions against the parent. The recursive call with
    # replicated=False returns provisional_improved exactly when those hold.
    parent_id, candidate_id = parent_run.get("run_id"), candidate_run.get("run_id")
    parent_art, candidate_art = parent_run.get("artifact_hash"), candidate_run.get("artifact_hash")
    distinct_runs = bool(parent_id and candidate_id and parent_id != candidate_id)
    distinct_artifacts = bool(parent_art and candidate_art and parent_art != candidate_art)
    replicate_ok = False
    for rep_run in replicate_runs or []:
        rep_id, rep_art = rep_run.get("run_id"), rep_run.get("artifact_hash")
        if not rep_id or rep_id in (parent_id, candidate_id):
            continue
        if not rep_art or rep_art != candidate_art:
            continue
        if build_verdict(parent_run, rep_run, config=cfg,
                         allow_legacy_missing_config_hash=allow_legacy_missing_config_hash)["provisional_improved"]:
            replicate_ok = True
            break
    # The main candidate itself must be a distinct run of a distinct
    # artifact from the parent: an improving replicate cannot launder a
    # same-artifact candidate into an ACCEPT.
    replicated_ok = replicated and replicate_ok and distinct_runs and distinct_artifacts

    if invalid_reasons or primary is None:
        verdict, decision, provisional = "INVALID", "RERUN", False
        invalid_reasons = invalid_reasons or ["primary endpoint unavailable"]
    elif any_veto or (primary["ci_upper_lt_0"] and primary["delta"] <= -cfg["threshold_pp"]
                      and primary["mcnemar_p"] < cfg["alpha"]):
        verdict, decision, provisional = "WORSE", "ROLLBACK", False
    elif (primary["ci_lower_gt_0"] and primary["threshold_met"]
          and primary["mcnemar_p"] < cfg["alpha"] and not any_veto):
        if replicated_ok and not legacy_missing_ch:
            verdict, decision, provisional = "IMPROVED", "ACCEPT", False
        elif replicated_ok and legacy_missing_ch:
            # read-only historical comparison: a legacy (pre-hash) comparison
            # may not reach a promotion-eligible verdict (Helium ruling 2026-12-24)
            verdict, decision, provisional = ("NO CHANGE",
                                              "HOLD (provisional improved - legacy_unverified)", True)
        else:
            verdict, decision, provisional = "NO CHANGE", "HOLD (provisional improved - replicate)", True
    else:
        verdict, decision, provisional = "NO CHANGE", "REJECT", False

    return {
        "verdict": verdict, "decision": decision, "provisional_improved": provisional,
        "replicated": replicated,
        "replication": {"requested": replicated, "distinct_runs": distinct_runs,
                        "distinct_artifacts": distinct_artifacts,
                        "replicate_runs": len(replicate_runs or []),
                        "parent_runs": len(parent_replicate_runs or []),
                        "runs": [{"run_id": r.get("run_id"),
                                  "veto_failures": _safe_cnt(r.get("veto_failures")),
                                  "canary_hits": _safe_cnt(r.get("canary_hits")),
                                  "pass_rate": r.get("pass_rate")}
                                 for r in (replicate_runs or [])],
                        "replicate_ok": replicate_ok, "effective": replicated_ok},
        "parent": {"model": parent_run.get("model"), "artifact_hash": parent_run.get("artifact_hash"),
                   "run_id": parent_run.get("run_id")},
        "candidate": {"model": candidate_run.get("model"), "artifact_hash": candidate_run.get("artifact_hash"),
                      "run_id": candidate_run.get("run_id")},
        "tuple_hash": candidate_run.get("tuple_hash"),
        "serving_hash": candidate_run.get("serving_hash"),
        "harness_version": harness_version or parent_hv,
        "harness_versions": {"parent": parent_hv, "candidate": candidate_hv},
        "pool_hash": candidate_pool if candidate_pool == parent_pool or parent_pool is None else None,
        "pool_hashes": {"parent": parent_pool, "candidate": candidate_pool},
        "pool_tier": (candidate_run.get("pool") or {}).get("tier") or (parent_run.get("pool") or {}).get("tier"),
        "config": cfg,
        "config_hash": hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()[:16],
        "primary": primary,
        "families": present,
        "holm_adjusted_p": holm,
        "guardrails": guardrails,
        "veto_failures_delta": g_vetoes, "canary_hits": canary_hits,
        "legacy_missing_config_hash": legacy_missing_ch,
        "legacy_unverified": bool(legacy_missing_ch),
        "invalid_reasons": invalid_reasons,
        "per_item": [{"item_id": i, "parent_pass": parent[i][0], "candidate_pass": candidate[i][0]}
                     for i in sorted(set(parent) & set(candidate))],
    }
