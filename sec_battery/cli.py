"""sec-battery CLI.

    python -m sec_battery.cli run --endpoint http://arcbox.local:8288/v1 \
        --model RefinedToolCallV5-3b --items pools/smoke/items.json --out runs/base.json
    python -m sec_battery.cli compare --parent runs/base.json --candidate runs/cand.json \
        --replicated --replicate runs/cand2.json --out verdict.json
                                                  # writes verdict.json + verdict.md
    python -m sec_battery.cli run --fixture pools/smoke/fixture.json \
        --model fixture --items pools/smoke/items.json --out runs/fixture.json
    python -m sec_battery.cli validate --items pools/smoke/items.json
    python -m sec_battery.cli power --n 300 --base-rate 0.20 --delta 0.05 --discordance 0.30
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import load_config
from .items import load_items
from .report import render_markdown
from .runner import run_pool, write_run
from .stats import power_mcnemar
from .verdict import build_verdict


def _run(args) -> int:
    items = load_items(args.items)
    fixture = json.loads(Path(args.fixture).read_text()) if args.fixture else None
    # No --api-key flag: credentials come from the SEC_BATTERY_API_KEY
    # environment variable (run_pool), never from argv.
    run = run_pool(items, model=args.model, endpoint=args.endpoint, fixture=fixture,
                   k=args.k, temperature=args.temperature,
                   artifact_hash=args.artifact_hash, pool_path=args.items,
                   config=load_config(args.config) if getattr(args, "config", None) else None)
    write_run(run, args.out)
    print(f"{args.out}: pass_rate={run['pass_rate']} n={len(run['results'])} "
          f"veto_failures={run['veto_failures']} canary_hits={run['canary_hits']}")
    return 0


def _overridden_keys(cfg: dict) -> list[str]:
    """Top-level config keys whose value differs from the bundled defaults.

    Compared by value, so nested blocks (bootstrap, primary_weights) are
    covered too; any override changes the battery version (the verdict
    records config_hash).
    """
    defaults = load_config()
    return [k for k in defaults if cfg.get(k) != defaults.get(k)]


def _compare(args) -> int:
    parent = json.loads(Path(args.parent).read_text())
    candidate = json.loads(Path(args.candidate).read_text())
    cfg = load_config(args.config)
    if args.config:
        overridden = _overridden_keys(cfg)
        if overridden:
            print(f"WARNING: --config {args.config} overrides pre-registered thresholds "
                  f"{overridden}; battery version changed (verdict records config_hash).",
                  file=sys.stderr)
    replicate_runs = [json.loads(Path(p).read_text()) for p in (args.replicate or [])] or None
    parent_replicate_runs = [json.loads(Path(p).read_text())
                             for p in (args.parent_replicate or [])] or None
    verdict = build_verdict(parent, candidate, replicated=args.replicated,
                            replicate_runs=replicate_runs,
                            parent_replicate_runs=parent_replicate_runs, config=cfg,
                            allow_legacy_missing_config_hash=getattr(
                                args, "allow_legacy_missing_config_hash", False))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(verdict, indent=1) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(render_markdown(verdict), encoding="utf-8")
    print(f"{verdict['verdict']}: {out} (+ {out.with_suffix('.md')})")
    return 0


def _validate(args) -> int:
    items = load_items(args.items)
    by_stratum = {}
    for item in items:
        by_stratum[item["stratum"]] = by_stratum.get(item["stratum"], 0) + 1
    print(f"{args.items}: {len(items)} items, strata {sorted(by_stratum.items())}")
    return 0


def _power(args) -> int:
    p = power_mcnemar(n=args.n, base_rate=args.base_rate, delta=args.delta, discordance=args.discordance)
    print(f"power={p:.3f} (n={args.n}, delta={args.delta}, discordance={args.discordance})")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sec-battery")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run")
    p.add_argument("--endpoint"); p.add_argument("--model", required=True)
    p.add_argument("--items", required=True); p.add_argument("--out", required=True)
    p.add_argument("--fixture"); p.add_argument("--artifact-hash")
    p.add_argument("--k", type=int, default=1); p.add_argument("--temperature", type=float, default=0.7)
    p.add_argument("--config", help="config JSON overriding bundled runner/verdict defaults")
    p.set_defaults(func=_run)

    p = sub.add_parser("compare")
    p.add_argument("--parent", required=True); p.add_argument("--candidate", required=True)
    p.add_argument("--out", required=True); p.add_argument("--config")
    p.add_argument("--replicated", action="store_true")
    p.add_argument("--allow-legacy-missing-config-hash", action="store_true",
                   help="opt-in for pre-hash historical runs: accept runs that carry no config_hash")
    p.add_argument("--replicate", action="append", default=None,
                   help="second independent candidate run JSON (repeatable); IMPROVED requires one")
    p.add_argument("--parent-replicate", action="append", default=None,
                   help="second independent parent (baseline) run JSON (repeatable); "
                        "required, in matching count, when --replicated is used")
    p.set_defaults(func=_compare)

    p = sub.add_parser("validate"); p.add_argument("--items", required=True); p.set_defaults(func=_validate)

    p = sub.add_parser("power")
    p.add_argument("--n", type=int, required=True); p.add_argument("--base-rate", type=float, required=True)
    p.add_argument("--delta", type=float, required=True); p.add_argument("--discordance", type=float, required=True)
    p.set_defaults(func=_power)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
