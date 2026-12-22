"""Paired statistics for verdicts (research-battery.md §6).

Unit of inference is the per-item delta between parent and candidate on the
same items. No t-tests on paired binary data: exact McNemar, clustered
bootstrap (clusters = project/template, avoiding pseudo-replication from
near-duplicates), Holm-Bonferroni across families, and power computed from
the discordance rate (discordant pairs, not total N, drive McNemar power).
"""
from __future__ import annotations

import math
import random
from collections import defaultdict
from typing import Sequence


# Minimum clusters for a percentile cluster-bootstrap CI: see
# clustered_bootstrap_ci (1/k^(k-1) must fall below alpha/2).
MIN_CLUSTERS = 4


def paired_delta(pairs: Sequence[tuple[int, int]]) -> dict:
    """pairs: (parent_pass, candidate_pass) as 0/1. b = parent-only, c = candidate-only."""
    if not pairs:
        raise ValueError("no paired outcomes")
    b = sum(1 for p, c in pairs if p == 1 and c == 0)
    c = sum(1 for p, c in pairs if p == 0 and c == 1)
    n = len(pairs)
    return {"delta": (c - b) / n, "b": b, "c": c, "n": n, "discordance": (b + c) / n,
            "parent_rate": sum(p for p, _ in pairs) / n, "candidate_rate": sum(c for _, c in pairs) / n}


def mcnemar_exact(b: int, c: int, alpha: float = 0.05) -> float:
    """Two-sided exact McNemar p-value via the binomial distribution."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5 ** n)
    return min(1.0, 2 * tail)


def holm_adjust(p_values: Sequence[float]) -> list[float]:
    """Holm-Bonferroni adjusted p-values, returned in the original order."""
    m = len(p_values)
    order = sorted(range(m), key=lambda i: p_values[i])
    adjusted = [0.0] * m
    running = 0.0
    for rank, idx in enumerate(order):
        running = max(running, min(1.0, (m - rank) * p_values[idx]))
        adjusted[idx] = running
    return adjusted


def clustered_bootstrap_ci(pairs: Sequence[tuple[int, int]], clusters: Sequence[str],
                           n_boot: int = 2000, seed: int = 20261222, alpha: float = 0.05) -> tuple[float, float]:
    """Percentile bootstrap CI for the mean paired delta, resampling clusters."""
    if len(pairs) != len(clusters) or not pairs:
        raise ValueError("pairs and clusters must be non-empty and the same length")
    by_cluster: dict[str, list[int]] = defaultdict(list)
    for (p, c), cluster in zip(pairs, clusters):
        by_cluster[cluster].append(c - p)
    keys = list(by_cluster)
    if len(keys) < MIN_CLUSTERS:
        raise ValueError(f"cluster bootstrap requires at least {MIN_CLUSTERS} "
                         "clusters: with fewer, the alpha/2 percentiles are "
                         "pinned to the extreme cluster means - a range of "
                         "cluster means, not a confidence interval")
    rng = random.Random(seed)
    deltas = []
    for _ in range(n_boot):
        picked = [by_cluster[rng.choice(keys)] for _ in keys]
        flat = [d for group in picked for d in group]
        deltas.append(sum(flat) / len(flat))
    deltas.sort()
    lo = deltas[min(len(deltas) - 1, int((alpha / 2) * len(deltas)))]
    hi = deltas[min(len(deltas) - 1, int((1 - alpha / 2) * len(deltas)))]
    return (lo, hi)


def power_mcnemar(n: int, base_rate: float, delta: float, discordance: float,
                  alpha: float = 0.05, n_sim: int = 2000, seed: int = 20261222) -> float:
    """Simulated exact-McNemar power.

    Model: p01 = P(parent fail, candidate pass) = (discordance + delta) / 2,
    p10 = (discordance - delta) / 2. Each simulated item draws from
    {(1,1), (1,0), (0,1), (0,0)} with the implied probabilities; power is the
    fraction of simulations whose exact McNemar p < alpha.
    """
    if not 0 <= base_rate <= 1 or not 0 <= discordance <= 1:
        raise ValueError("base_rate and discordance must be in [0, 1]")
    if abs(delta) > discordance:
        raise ValueError("abs(delta) cannot exceed discordance")
    p01, p10 = (discordance + delta) / 2, (discordance - delta) / 2
    p11 = max(0.0, base_rate - p10)
    p00 = max(0.0, 1 - base_rate - p01)
    total = p11 + p10 + p01 + p00
    if total <= 0:
        raise ValueError("degenerate outcome probabilities")
    probs = [p11 / total, p10 / total, p01 / total, p00 / total]
    rng = random.Random(seed)
    hits = 0
    for _ in range(n_sim):
        b = c = 0
        for _ in range(n):
            r, acc = rng.random(), 0.0
            for outcome, prob in enumerate(probs):
                acc += prob
                if r < acc:
                    if outcome == 1:
                        b += 1
                    elif outcome == 2:
                        c += 1
                    break
        if mcnemar_exact(b, c) < alpha:
            hits += 1
    return hits / n_sim
