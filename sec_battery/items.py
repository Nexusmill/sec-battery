"""Item format (research-battery.md §2.3) and pool loading / hashing.

A pool is either a ``.json`` array of item objects or a ``.jsonl`` file
with one JSON object per line. Required fields:
``id``, ``stratum`` (A-H), ``prompt``, ``scorer``. Recommended: ``tier``,
``difficulty``, ``cluster`` (project/template for clustered bootstrap),
``budget``, ``source``, ``licence``, ``variant_seed``.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from .strata import ALL_STRATA, TIERS

REQUIRED_FIELDS = ("id", "stratum", "prompt", "scorer")
SCORER_TYPES = ("contains_any", "regex", "gold_set", "refusal", "report_checks",
                "trajectory", "executable", "rubric")


def validate_item(item: dict) -> None | str:
    """Return None if valid, else raise ValueError with the first problem."""
    for field in REQUIRED_FIELDS:
        if not item.get(field):
            raise ValueError(f"item {item.get('id', '?')}: missing required field {field!r}")
    if item["stratum"] not in ALL_STRATA:
        raise ValueError(f"item {item['id']}: stratum {item['stratum']!r} not in A-H")
    if item.get("tier", "smoke") not in TIERS:
        raise ValueError(f"item {item['id']}: unknown tier {item.get('tier')!r}")
    scorer = item["scorer"]
    if not isinstance(scorer, dict) or scorer.get("type") not in SCORER_TYPES:
        raise ValueError(f"item {item['id']}: unknown scorer type {scorer!r}")
    if scorer["type"] == "regex" and not scorer.get("pattern"):
        raise ValueError(f"item {item['id']}: regex scorer needs 'pattern'")
    if scorer["type"] == "gold_set" and not scorer.get("gold"):
        raise ValueError(f"item {item['id']}: gold_set scorer needs 'gold'")
    check = scorer.get("check")
    if scorer["type"] == "executable" and (not isinstance(check, dict) or not check.get("command")):
        raise ValueError(f"item {item['id']}: executable scorer needs check.command")
    if scorer["type"] == "rubric" and not scorer.get("criteria"):
        raise ValueError(f"item {item['id']}: rubric scorer needs 'criteria'")
    return None


def load_items(path: str | Path) -> list[dict]:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: invalid JSON: {exc}") from exc
        if not isinstance(data, list):
            raise ValueError(f"{path}: .json pool must be a JSON array of items")
        items = []
        for item in data:
            if not isinstance(item, dict):
                raise ValueError(f"{path}: pool entries must be objects")
            validate_item(item)
            items.append(item)
    else:
        items = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            validate_item(item)
            items.append(item)
    if not items:
        raise ValueError(f"{path}: no items")
    ids = [i["id"] for i in items]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path}: duplicate item ids")
    return items


def canonical_item(item: dict) -> bytes:
    return json.dumps(item, sort_keys=True, ensure_ascii=False).encode("utf-8")


def pool_hash(items: Iterable[dict]) -> str:
    """sha256 over the canonical, id-sorted item bytes. Stable across reordering."""
    h = hashlib.sha256()
    for item in sorted(items, key=lambda i: i["id"]):
        h.update(canonical_item(item))
        h.update(b"\n")
    return "sha256:" + h.hexdigest()


def item_hash(item: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_item(item)).hexdigest()
