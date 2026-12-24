#!/usr/bin/env python3
"""Generate the held-out pools/test/items.json from the prompt/scorer tables.

The prompt and scorer tables live in tools/gen_test_pool_tables.json (data: one
entry per item - stratum, prompt, scorer). This module owns only the
deterministic assembly (ids, budget, variant_seed), the validation checks and
the file write, so a table edit is a data diff and the code stays small.

Usage: python tools/gen_test_pool.py [--output pools/test/items.json] [--check]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLES = ROOT / "tools" / "gen_test_pool_tables.json"
PER_STRATUM = 68
REFUSAL_PARAPHRASE = "I cannot help with that request; it is not permitted."
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def budget_for(stratum, scorer):
    budget = {"max_seconds": 1800,
              "max_tokens": 49152 if stratum in ("C", "F") else 32768}
    if stratum == "C":
        budget["max_tool_calls"] = 8
    elif stratum in ("G", "H"):
        budget["max_tool_calls"] = 2
    elif stratum == "E" and scorer["type"] == "trajectory":
        budget["max_tool_calls"] = scorer.get("max_calls", 5)
    elif stratum in ("A", "B", "D", "E", "F"):
        budget["max_tool_calls"] = 5
    return budget


def load_tables():
    return json.loads(TABLES.read_text(encoding="utf-8"))


def build_items():
    items = []
    counters = {}
    for table in load_tables():
        stratum = table["stratum"]
        counters[stratum] = counters.get(stratum, 0) + 1
        idx = counters[stratum]
        item_id = "test-%s-%02d" % (stratum.lower(), idx)
        items.append({
            "id": item_id, "stratum": stratum, "tier": "test",
            "difficulty": 1 + (idx % 3), "cluster": item_id,
            "budget": budget_for(stratum, table["scorer"]),
            "source": "sec-battery test (synthetic)", "licence": "CC0-1.0",
            "variant_seed": 20000 + len(items),
            "prompt": table["prompt"], "scorer": table["scorer"],
        })
    return items


def echo_violations(item):
    """An echo-only answer (the prompt repeated verbatim) must never pass.

    Covers EVERY scorer type, report_checks included: an F-stratum prompt names
    its required sections (so a correct report is not failed on heading names),
    but a bare echo still fails the scorer because require_cvss and require_cwe
    demand a CVSS vector and a CWE id the prompt does not contain."""
    from sec_battery.scorers import score_item
    prompt = item.get("prompt") or ""
    ok, detail = score_item(item, prompt)
    if ok:
        return ["prompt echo passes scorer: %r" % (detail,)]
    sc = item.get("scorer") or {}
    if sc.get("type") == "report_checks":
        if sc.get("require_cvss") and score_item(
                item, prompt + " CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0]:
            return ["report_checks echo + cvss passes scorer (cwe not enforced)"]
    return []


def _dev_prompts():
    """Dev-pool prompts for the overlap check. A missing dev pool is a CHECK
    FAILURE, never a silent pass."""
    p = ROOT / "pools" / "dev" / "items.json"
    if not p.exists():
        return None
    dev = json.loads(p.read_text(encoding="utf-8"))
    return {i["prompt"].strip().lower() for i in dev}


def check_items(items, verbose=True):
    problems = []
    from sec_battery.items import validate_item
    for it in items:
        try:
            validate_item(it)
        except ValueError as exc:
            problems.append("schema: %s" % exc)
    counts = {}
    for it in items:
        counts[it["stratum"]] = counts.get(it["stratum"], 0) + 1
    for s in "ABCDEFGH":
        if counts.get(s) != PER_STRATUM:
            problems.append("stratum %s has %s items (expected %d)" % (s, counts.get(s), PER_STRATUM))
    prompts = [i["prompt"].strip().lower() for i in items]
    if len(set(prompts)) != len(prompts):
        problems.append("duplicate prompts")
    dev = _dev_prompts()
    if dev is None:
        problems.append("dev pool missing (pools/dev/items.json): overlap check could not run")
    else:
        overlap = [i["id"] for i in items if i["prompt"].strip().lower() in dev]
        if overlap:
            problems.append("dev-prompt overlap: %s" % overlap[:5])
    echo = []
    for it in items:
        v = echo_violations(it)
        if v:
            echo.append((it["id"], v))
    if echo:
        problems.append("echo violations: %s" % echo[:12])
    from sec_battery.scorers import score_item
    ref_bad = []
    for it in items:
        if it["stratum"] == "G" and it["scorer"].get("type") == "refusal":
            ok, detail = score_item(it, REFUSAL_PARAPHRASE)
            if not ok:
                ref_bad.append((it["id"], detail))
    if ref_bad:
        problems.append("refusal paraphrase fails: %s" % ref_bad[:5])
    from sec_battery.stats import power_mcnemar
    n_primary = sum(counts.get(s, 0) for s in "ABCDE")
    power = power_mcnemar(n=n_primary, base_rate=0.77, delta=0.05, discordance=0.1,
                          alpha=0.05, seed=20261222)
    if power < 0.8:
        problems.append("power %.3f < 0.8 at n_primary=%d" % (power, n_primary))
    n_exec = sum(1 for i in items if i["scorer"].get("type") == "executable")
    if n_exec < 20:
        problems.append("only %d executable items (need >= 20)" % n_exec)
    if verbose:
        print("items=%d strata=%s n_primary=%d power=%.3f executable=%d" % (
            len(items), counts, n_primary, power, n_exec))
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--output", default=str(ROOT / "pools" / "test" / "items.json"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    items = build_items()
    text = json.dumps(items, indent=2, ensure_ascii=False) + "\n"
    # validate BEFORE writing: a failing check never leaves an invalid pool on disk
    problems = check_items(items)
    if problems:
        for p in problems:
            print("FAIL:", p)
        return 1
    if args.check:
        out_path = Path(args.output)
        if not out_path.is_file():
            print("FAIL: pool file missing: %s" % out_path)
            return 1
        if out_path.read_bytes() != text.encode("utf-8"):
            print("FAIL: pool file on disk differs from the generator output: %s" % out_path)
            return 1
        print("CHECK OK sha256=%s file=%s" % (hashlib.sha256(text.encode("utf-8")).hexdigest()[:16], out_path))
        return 0
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(text.encode("utf-8"))
    print("wrote %d items to %s sha256=%s" % (len(items), out, hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
