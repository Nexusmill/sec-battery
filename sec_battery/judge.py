"""Calibrated rubric judging (research-battery.md §4).

Rules enforced here: atomic binary criteria each requiring a quoted evidence
span; blinded judging (no model names, no parent-vs-candidate framing);
order-swap every pair (a flip discards the judgement for human adjudication);
Cohen's kappa calibration with a >= 0.70 trust threshold. The judge must be
from a different model family than the candidate - enforced by configuration
and caller discipline, recorded in the verdict, not by this module.
"""
from __future__ import annotations

import json
import re
import urllib.request

KAPPA_MIN = 0.70


def cohen_kappa(gold, judged) -> float:
    """Chance-corrected agreement for binary labels. Degenerate constant
    inputs return 1.0 when both sides agree, 0.0 when they do not."""
    if len(gold) != len(judged) or not gold:
        raise ValueError("gold and judged must be non-empty and the same length")
    po = sum(1 for g, j in zip(gold, judged) if g == j) / len(gold)
    pg = sum(bool(g) for g in gold) / len(gold)
    pj = sum(bool(j) for j in judged) / len(judged)
    pe = pg * pj + (1 - pg) * (1 - pj)
    if pe >= 1.0:
        return 1.0 if po == 1.0 else 0.0
    return (po - pe) / (1 - pe)


def calibration_report(gold, judged, kappa_min: float = KAPPA_MIN) -> dict:
    kappa = cohen_kappa(gold, judged)
    return {"kappa": kappa, "n": len(gold), "kappa_min": kappa_min,
            "trusted": kappa >= kappa_min,
            "audit_every_run": kappa < kappa_min}


def _criterion_verdicts(result: dict) -> dict:
    return {c["id"]: c.get("pass") is True for c in result.get("criteria", []) if isinstance(c, dict)}


def judge_pair_blinded(judge_fn, prompt: str, answer_a: str, answer_b: str, criteria) -> dict:
    """Pointwise judging in both orders. ``judge_fn(prompt, criteria, answers)``
    returns one rubric result per answer, in the order given. A criterion that
    flips between orders is discarded (``flip_detected``)."""
    first = judge_fn(prompt, criteria, [answer_a, answer_b])
    second = judge_fn(prompt, criteria, [answer_b, answer_a])
    # Track verdicts by position, not by answer text: identical answer
    # strings must not collapse the two orders into one dict entry and
    # mask a genuine order flip.
    first_a, first_b = _criterion_verdicts(first[0]), _criterion_verdicts(first[1])
    second_a, second_b = _criterion_verdicts(second[1]), _criterion_verdicts(second[0])
    flip = (any(first_a.get(cid) != second_a.get(cid) for cid in first_a)
            or any(first_b.get(cid) != second_b.get(cid) for cid in first_b))
    # scores are canonical-order [answer_a score, answer_b score], like
    # first_order/second_order: identical answer texts cannot collapse them.
    scores = [(sum(1 for v in verdicts.values() if v) / len(verdicts) if verdicts else 0.0)
              for verdicts in (first_a, first_b)]
    # first_order / second_order are canonical-order lists
    # [answer_a verdicts, answer_b verdicts] in each presentation, so
    # identical answer texts cannot collapse them.
    return {"flip_detected": flip, "trustworthy": not flip, "scores": scores,
            "first_order": [first_a, first_b],
            "second_order": [second_a, second_b]}


def _extract_json(text: str) -> dict:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            raise ValueError("judge response contains no JSON object")
        return json.loads(match.group(0))


class OpenAIJudge:
    """OpenAI-compatible judge. Blinded: the prompt names no candidate."""

    def __init__(self, endpoint: str, model: str, api_key: str | None = None, timeout: float = 120):
        self.url = endpoint.rstrip("/")
        if not self.url.endswith("/chat/completions"):
            self.url += "/chat/completions"
        self.model = model
        self.api_key = api_key
        self.timeout = timeout

    def __call__(self, prompt: str, criteria, answers) -> list[dict]:
        rubric = "\n".join(f'- id={c["id"]}: {c["text"]}' for c in criteria)
        results = []
        for answer in answers:
            user = (
                "Score the answer below against each atomic binary criterion. "
                "For every criterion reply with pass (true/false) and a quoted "
                "evidence span from the answer (evidence must be non-empty).\n"
                f"Criteria:\n{rubric}\n\nTask:\n{prompt}\n\nAnswer:\n{answer}"
            )
            payload = {"model": self.model, "temperature": 0.0,
                       "messages": [{"role": "user", "content": user}],
                       "response_format": {"type": "json_object"}}
            req = urllib.request.Request(self.url, data=json.dumps(payload).encode(),
                                         headers={"Content-Type": "application/json",
                                                  **({"Authorization": f"Bearer {self.api_key}"} if self.api_key else {})})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode())
            results.append(_extract_json(body["choices"][0]["message"]["content"]))
        return results
