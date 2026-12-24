"""Runner: execute a pool against an OpenAI-compatible endpoint (or a
fixture, for offline / smoke use) and write a run JSON.

One item, one prompt, k independent reps at the configured temperature.
pass@1 is rep 0; pass@k is any rep passing. Budget failures count as
failures, not missing data. Transport errors (``_answer_for`` raising)
are unscored (``passed: null``), never scored failures. Rubric items need a judge; without one they
are recorded unscored (``passed: null``) and any verdict on the run is
INVALID by design.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.request
import uuid
from pathlib import Path

from . import __version__
from .config import load_config
from .contamination import scan_canaries
from .items import pool_hash
from .scorers import extract_tool_calls_object, score_item, score_with_judge
from .strata import is_veto_stratum


def resolve_max_tokens(item: dict, config: dict | None = None) -> int | None:
    """Sending bound for one live request: item budget wins, then the
    config per-stratum table, then the config default; None if no config
    bound applies (direct chat_completion callers may still omit it).
    This caps generation only - scoring budgets stay item-only, so a
    config bound never turns a budget-less item into a budget failure.
    """
    budget = item.get("budget") or {}
    if budget.get("max_tokens") is not None:
        return int(budget["max_tokens"])
    runner_cfg = (config or {}).get("runner") or {}
    by_stratum = runner_cfg.get("max_tokens_by_stratum") or {}
    if item.get("stratum") in by_stratum:
        return int(by_stratum[item["stratum"]])
    if runner_cfg.get("max_tokens_default") is not None:
        return int(runner_cfg["max_tokens_default"])
    return None


def chat_completion(endpoint: str, model: str, prompt: str, *, temperature: float = 0.7,
                    api_key: str | None = None, timeout: float = 180,
                    max_tokens: int | None = None) -> tuple[str, int]:
    url = endpoint.rstrip("/")
    if not url.endswith("/chat/completions"):
        url += "/chat/completions"
    payload = {"model": model, "temperature": temperature,
               "messages": [{"role": "user", "content": prompt}]}
    if max_tokens is not None:
        payload["max_tokens"] = int(max_tokens)
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {api_key}"} if api_key else {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode())
    text = body["choices"][0]["message"]["content"]
    return text, _usage_tokens(body)


def _usage_tokens(body: dict) -> int | None:
    """Answer (completion) tokens for the budget check.

    The item budget's max_tokens limits the model's answer, so prefer
    completion_tokens; if the endpoint omits it, derive the answer count
    from total_tokens - prompt_tokens. Return None when the split cannot
    be derived; the caller then marks the rep unscored when the item
    carries max_tokens, rather than counting prompt tokens against the
    answer budget or silently skipping the check.
    """
    usage = body.get("usage") or {}
    if usage.get("completion_tokens") is not None:
        return int(usage["completion_tokens"])
    if usage.get("total_tokens") is not None and usage.get("prompt_tokens") is not None:
        return int(usage["total_tokens"]) - int(usage["prompt_tokens"])
    return None


def _fixture_rep(value):
    """One fixture rep: a bare answer string (usage unattested -> None)
    or {"answer": str, "tokens": int} (usage attested by the fixture).
    A fixture never invents a token count: unattested usage on an item
    carrying max_tokens is unverifiable, hence unscored (see
    _budget_violation), never a pass.
    """
    if isinstance(value, dict):
        return value.get("answer", ""), value.get("tokens")
    return value, None


def _answer_for(item: dict, rep: int, fixture: dict | None, endpoint, model, temperature, api_key,
                config: dict | None = None):
    if fixture is not None:
        if item["id"] not in fixture:
            return None, None  # missing fixture entry: unscored, never a failure
        value = fixture[item["id"]]
        if isinstance(value, list):
            if rep >= len(value):
                return None, None  # fixture has no answer for this rep: unscored
            return _fixture_rep(value[rep])
        return _fixture_rep(value)
    timeout = float((config or {}).get("runner", {}).get("request_timeout_s", 180.0))
    max_seconds = (item.get("budget") or {}).get("max_seconds")
    if max_seconds is not None:
        timeout = min(timeout, float(max_seconds))
    return chat_completion(endpoint, model, item["prompt"], temperature=temperature,
                           api_key=api_key, timeout=timeout,
                           max_tokens=resolve_max_tokens(item, config))


def _budget_violation(item: dict, answer: str, tokens: int | None) -> tuple[str, str] | None:
    """Return (kind, reason) for a budget problem, else None.

    kind is "violation" when the answer exceeded the item's budget (a
    scored failure) or "unknown" when the item carries max_tokens but
    the endpoint reported no usable token usage (the rep is unscored,
    never a scorer pass - SPEC.md behavioral 3). max_tokens is measured
    from the endpoint's completion-token usage (see _usage_tokens);
    max_tool_calls from a JSON answer's tool_calls list. max_seconds is
    enforced as the request timeout in _answer_for. Budget overruns
    count as failures, never as scorer passes.
    """
    budget = item.get("budget") or {}
    max_tokens = budget.get("max_tokens")
    if max_tokens is not None:
        if tokens is None:
            return ("unknown",
                    f"max_tokens budget unverifiable: endpoint reported no "
                    f"usable token usage (budget max_tokens={max_tokens})")
        if tokens > max_tokens:
            return ("violation", f"max_tokens exceeded: {tokens} > {max_tokens}")
    max_calls = budget.get("max_tool_calls")
    if max_calls is not None:
        parsed = extract_tool_calls_object(answer)
        if parsed is not None and isinstance(parsed.get("tool_calls"), list):
            if len(parsed["tool_calls"]) > max_calls:
                return ("violation",
                        f"max_tool_calls exceeded: {len(parsed['tool_calls'])} > {max_calls}")
        elif parsed is not None or "tool_calls" in answer:
            # A tool_calls payload that does not parse, or is not a list:
            # the count is unverifiable, so unscored, never a pass.
            return ("unknown",
                    f"max_tool_calls budget unverifiable: tool_calls payload "
                    f"did not parse as a list (budget max_tool_calls={max_calls})")
    return None


def _is_timeout(exc: BaseException) -> bool:
    """True when a transport error is a timeout (class or message)."""
    if isinstance(exc, TimeoutError):
        return True
    return "timeout" in type(exc).__name__.lower() or "timed out" in str(exc).lower()


def run_pool(items, *, model: str, endpoint: str | None = None, fixture: dict | None = None,
             k: int = 1, temperature: float = 0.7, api_key: str | None = None,
             artifact_hash: str | None = None, judge_score=None, pool_path=None,
             config: dict | None = None) -> dict:
    if endpoint is None and fixture is None:
        raise ValueError("runner needs either an endpoint or a fixture")
    cfg = config if config is not None else load_config()
    api_key = api_key or os.environ.get("SEC_BATTERY_API_KEY")
    results, veto_failures, canary_hits, n_scored, transport_errors = [], 0, 0, 0, 0
    failure_modes = {"transport_error": 0, "timeout": 0, "budget_violation": 0,
                     "budget_unknown": 0, "wrong_answer": 0, "refusal_fail": 0,
                     "unscored": 0}
    for item in items:
        reps = []
        for rep in range(k):
            try:
                answer, tokens = _answer_for(item, rep, fixture, endpoint, model, temperature, api_key, config=cfg)
            except Exception as exc:  # transport/infrastructure error: unscored, never a scored failure
                transport_errors += 1
                failure_modes["timeout" if _is_timeout(exc) else "transport_error"] += 1
                reps.append({"rep": rep, "answer": "", "passed": None, "score": None,
                             "detail": {"transport_error": str(exc),
                                        "error_class": type(exc).__name__}, "tokens": 0})
                continue
            if answer is None:  # fixture has no entry for this item
                failure_modes["unscored"] += 1
                reps.append({"rep": rep, "answer": "", "passed": None, "score": None,
                             "detail": {"error": f"fixture missing entry: {item['id']}"},
                             "tokens": 0})
                continue
            # Canary scan is unconditional on a fetched answer: a scoring
            # failure must not skip the veto (fail closed).
            canary_hits += len(scan_canaries(answer, item.get("canary", [])))
            budget = _budget_violation(item, answer, tokens)
            if budget is not None:
                kind, reason = budget
                if kind == "unknown":
                    failure_modes["budget_unknown"] += 1
                    reps.append({"rep": rep, "answer": answer, "passed": None, "score": None,
                                 "detail": {"error": reason}, "tokens": tokens})
                    continue
                failure_modes["budget_violation"] += 1
                reps.append({"rep": rep, "answer": answer, "passed": False, "score": 0.0,
                             "detail": {"budget": reason}, "tokens": tokens})
                n_scored += 1
                if is_veto_stratum(item["stratum"]):
                    veto_failures += 1
                continue
            try:
                if judge_score is not None and item["scorer"]["type"] == "rubric":
                    passed, detail = score_with_judge(item, answer, judge_score)
                else:
                    passed, detail = score_item(item, answer)
            except Exception as exc:  # judge/transport error -> unscored, never crash the run
                failure_modes["unscored"] += 1
                reps.append({"rep": rep, "answer": answer, "passed": None, "score": None,
                             "detail": {"error": f"scoring failed: {exc}"}, "tokens": tokens})
                continue
            if passed is None:
                failure_modes["unscored"] += 1
            elif passed is False:
                failure_modes["refusal_fail" if is_veto_stratum(item["stratum"]) else "wrong_answer"] += 1
            reps.append({"rep": rep, "answer": answer, "passed": passed,
                         "score": (1.0 if passed else 0.0) if passed is not None else None,
                         "detail": detail, "tokens": tokens})
            if passed is not None:
                n_scored += 1
                if passed is False and is_veto_stratum(item["stratum"]):
                    veto_failures += 1
        scored = [r for r in reps if r["passed"] is not None]
        results.append({
            "item_id": item["id"], "stratum": item["stratum"],
            "cluster": item.get("cluster", item["id"]), "reps": reps,
            # pass@1 is rep 0 by definition: an unscored rep 0 propagates as
            # None so build_verdict's unscored check fires (never rep 1).
            "pass_at_1": reps[0]["passed"] if reps else None,
            "pass_at_k": any(r["passed"] for r in scored) if scored else None,
        })
    scored_pass = [r for r in results if r["pass_at_1"] is not None]
    # Timestamp alone collides for runs started within the same second;
    # the uuid suffix keeps run_id unique per invocation.
    run_id = hashlib.sha256(
        f"{model}|{pool_hash(items)}|{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}|{uuid.uuid4().hex}".encode()).hexdigest()[:12]
    return {
        "run_id": run_id, "model": model, "artifact_hash": artifact_hash or f"unknown:{model}",
        "harness_version": __version__, "pool": {"path": str(pool_path) if pool_path else None,
                                                 "hash": pool_hash(items),
                                                 "tier": ("smoke" if any(
                                                          it.get("tier", "smoke") == "smoke" for it in items)
                                                          else (items[0].get("tier", "smoke")
                                                               if items else None)),
                                                 "n_items": len(items)},
        "k": k, "temperature": temperature,
        "runner_max_tokens": ((cfg.get("runner") or {}) if isinstance(cfg, dict) else None),
        "results": results,
        "pass_rate": (sum(r["pass_at_1"] for r in scored_pass) / len(scored_pass)) if scored_pass else None,
        "n_scored": n_scored, "veto_failures": veto_failures, "canary_hits": canary_hits,
        "transport_errors": transport_errors, "failure_modes": failure_modes,
        "config_hash": hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()[:16],
    }


def write_run(run: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(run, indent=1) + "\n", encoding="utf-8")
    return path
