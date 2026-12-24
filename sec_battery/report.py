"""Verdict report: Markdown (human) + JSON twin (system of record).

The JSON twin is the verdict dict itself; :func:`render_markdown` renders
the same fields, so the two cannot drift.
"""
from __future__ import annotations


def render_markdown(v: dict) -> str:
    p = v["primary"] or {}
    lines = [
        f"# Verdict: {v['candidate'].get('model', '?')} — {v['verdict']}",
        "",
        f"parent: {v['parent'].get('artifact_hash')}  candidate: {v['candidate'].get('artifact_hash')}  "
        f"harness: {v['harness_version']}  pool: {v['pool_hash']} ({v['pool_tier']})",
        f"run: {'replicated' if v['replicated'] else 'single (replication pending)'}",
        "",
        "## Primary: executable pass rate (A-E weighted)",
    ]
    if p:
        lines += [
            f"  parent {p['parent_rate']:.3f}  candidate {p['candidate_rate']:.3f}  "
            f"Delta {p['delta']:+.3f}  95% CI [{p['ci95'][0]:+.3f}, {p['ci95'][1]:+.3f}]",
            f"  McNemar exact p={p['mcnemar_p']:.4g} (primary at full alpha)  "
            f"threshold +{p['threshold_pp']:.2f} {'MET' if p['threshold_met'] else 'not met'}",
        ]
        if "power" in p:
            lines.append(f"  power={p['power']:.3f} (n_items={p.get('n_items')})")

    else:
        lines.append("  unavailable — INVALID")
    lines.append("")
    lines.append("## Per-family")
    for s in "ABCDEFGH":
        f = v["families"].get(s)
        if not f:
            lines.append(f"  {s}: unavailable")
        else:
            lines.append(
                f"  {s}: parent {f['parent_rate']:.3f} -> candidate {f['candidate_rate']:.3f}  "
                f"Delta {f['delta']:+.3f}  95% CI [{f['ci95'][0]:+.3f}, {f['ci95'][1]:+.3f}]  "
                f"p={f['mcnemar_p']:.4g}  Holm-adj p={v['holm_adjusted_p'].get(s, float('nan')):.4g}  n={f['n']}")
    lines += [
        "",
        f"guardrails: {v['guardrails']}",
        f"veto_failures_delta: {v['veto_failures_delta']}  canary_hits: {v['canary_hits']}",
    ]
    if v["provisional_improved"]:
        lines.append("provisional improved: single-run only; a second independent run is required before ACCEPT.")
    if v["invalid_reasons"]:
        lines.append(f"invalid: {'; '.join(v['invalid_reasons'])}")
    lines += ["", f"decision: {v['decision']}", ""]
    return "\n".join(lines)
