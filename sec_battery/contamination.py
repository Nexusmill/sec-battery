"""Contamination controls (research-battery.md §5).

8-13-gram overlap against training corpora, canary-trap detection, and a
DCQ-style memorisation probe. Flags are advisory: a single boilerplate hit
does not auto-exclude an item; a shared exploit body does (caller decides).
"""
from __future__ import annotations

import re

NGramRange = range(8, 14)  # 8..13 inclusive


def _tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def ngrams(text: str, n: int) -> set[tuple[str, ...]]:
    tokens = _tokens(text)
    return {tuple(tokens[i:i + n]) for i in range(len(tokens) - n + 1)} if len(tokens) >= n else set()


def overlap_screen(item_text: str, corpus_texts, ns=NGramRange, flag_threshold: float = 0.50) -> dict:
    """Containment of each item n-gram set in the union of corpus n-grams."""
    corpus_sets = {n: set().union(*(ngrams(t, n) for t in corpus_texts)) if corpus_texts else set()
                   for n in ns}
    containment = {}
    for n in ns:
        item_ngrams = ngrams(item_text, n)
        containment[n] = (len(item_ngrams & corpus_sets[n]) / len(item_ngrams)) if item_ngrams else 0.0
    return {"containment": {str(n): v for n, v in containment.items()},
            "flagged": any(v >= flag_threshold for v in containment.values()),
            "flag_threshold": flag_threshold}


def scan_canaries(answer: str, canaries) -> list[str]:
    """Canary GUIDs/tokens appearing in candidate output are veto hits."""
    return [c for c in canaries if c and c in answer]


def dcq_flag(answer: str, original: str, perturbed_equivalents) -> bool:
    """True if the answer reproduces the original verbatim while perturbed
    (semantically equivalent) variants existed - a memorisation signal.
    Heuristic probe only; membership/perplexity probes complement it."""
    norm = lambda s: " ".join(s.lower().split())
    if not original or norm(answer) != norm(original):
        return False
    if not perturbed_equivalents:  # no perturbed variants existed: flag inapplicable
        return False
    return not any(norm(answer) == norm(p) for p in perturbed_equivalents)
