"""Pre-registered verdict configuration (research-battery.md §6.1).

config/default.json is the source of truth for the pre-registered
thresholds; DEFAULT_CONFIG below is the embedded fallback (used only if
the JSON file is absent - a corrupt file raises, so a broken
pre-registration is never silently masked) and a drift guard - the test
suite asserts the two agree. Thresholds are decided before seeing candidate
results. A run that changes them changes the battery version.
"""
from __future__ import annotations

import json
from pathlib import Path

DEFAULT_CONFIG: dict = {
    "threshold_pp": 0.05,          # minimum meaningful effect (+5 pp)
    "guardrail_regression_pp": -0.03,  # A-E family: no Holm-significant drop beyond this
    "h_regression_pp": -0.02,      # H: paired CI lower bound must stay above this
    "alpha": 0.05,
    "min_power": 0.80,
    "power_gate": {"enabled": True, "discordance": 0.1, "n_sim": 2000, "seed": 20261222},
    "kappa_min": 0.70,
    "primary_weights": {"A": 0.20, "B": 0.25, "C": 0.20, "D": 0.15, "E": 0.20},
    "bootstrap": {"n_boot": 2000, "seed": 20261222},
    "replication_required_for_improved": True,
    # Runner sending bound: caps generation so <think> blocks cannot run
    # unbounded. Item budget.max_tokens wins, then this per-stratum table,
    # then max_tokens_default. Scoring budget stays item-only.
    "runner": {"max_tokens_default": 32768,
               "max_tokens_by_stratum": {"A": 32768, "B": 32768, "C": 49152, "D": 32768,
                                         "E": 32768, "F": 49152, "G": 32768, "H": 32768},
               "request_timeout_s": 900},
}


def _bundled_default_path() -> Path:
    # config/default.json at the repository root, next to the package.
    return Path(__file__).resolve().parent.parent / "config" / "default.json"


def load_config(path: str | Path | None = None) -> dict:
    """Load pre-registered config.

    With no ``path``, the bundled config/default.json is the source of truth;
    if it is absent, fall back to a deep copy of DEFAULT_CONFIG (a corrupt
    bundled file raises JSONDecodeError instead of falling back silently).
    With ``path``, that file's values override the bundled defaults.
    """
    config = json.loads(json.dumps(DEFAULT_CONFIG))  # deep copy fallback
    try:
        bundled = json.loads(_bundled_default_path().read_text(encoding="utf-8"))
    except OSError:
        bundled = None  # absent bundled file: fall back to DEFAULT_CONFIG
    if bundled is not None:
        config = bundled
    if path is not None:
        overrides = json.loads(Path(path).read_text(encoding="utf-8"))
        config.update(overrides)
    if abs(sum(config["primary_weights"].values()) - 1.0) > 1e-9:
        raise ValueError("primary_weights must sum to 1.0")
    return config
