# COLIBRI PROCESS REVIEW — sec-battery AC6 needle/cluster/verdict arc (escalation valve)

- **Unit:** `tools/gen_test_pool.py` (and the staged set: `tools/needle_policy.json`,
  `tools/gen_test_pool_tables.json`, `pools/dev/items.json`, `pools/test/items.json`,
  `sec_battery/scorers.py`, `sec_battery/verdict.py`, `tests/test_gen_test_pool.py`,
  `tests/test_verdict.py`, `docs/remediation_manifest.json`, `docs/REMEDIATION_MANIFEST.md`).
- **Artifact tag:** `df5bba89` (current `tools/gen_test_pool.py` sha8; full sha256 `df5bba8987d59a94e9b8125d1b35e89d41e6c77b0d26c187fabe8b2bd1d5f4b2`).
- **Date:** 2026-12-26. **Mode:** process (escalation valve after repeated non-CLEAR rounds).
- **Reviewer:** in-session builder agent (local reviewer per G37), self-review of arc process + bytes.
- **Status: PROCESS ARTIFACT ONLY — NOT a gate clearance.** The external commit gate remains authority.

## Gate rounds and verified dispositions (current on-disk bytes)
1. **Round 1 (gate_20261226-085910, BLOCK — 1 HIGH, 1 MEDIUM, 1 LOW):**
   - HIGH: mechanical multi-word replacements for generic single-word needles rejected canonical
     correct answers (`Deduplicate the records.`, `A firewall drops packets.`, etc.). **Fixed by
     design change:** grading needles are NEVER rewritten; `contains_any` scorers carrying a generic
     single-word needle are converted to `type: "regex"` whose pattern is built by
     `contains_any_regex_pattern()` — lowercase `re.escape()` alternation of the ORIGINAL needles,
     searched in `answer.lower()` with `lowercase: true, ignore_case: false` (flags=0). Searching
     `answer.lower()` for `re.escape(n.lower())` literals is identical to `n.lower() in answer.lower()`.
     `scorers.py` regex branch enforces `forbidden` identically to `contains_any`.
   - MEDIUM: five trivia conversions lacked case-insensitivity. **Fixed:** `lowercase` matching on
     `answer.lower()` is case-normalizing for all Unicode; canonical `Paris`/`Queue` tested.
   - LOW: silent policy-file fallback. **Fixed:** bootstrap only when file is absent; malformed file
     raises `json.JSONDecodeError` / `ValueError`.
2. **Round 2 (gate_20261226-090345, BLOCK — 2 MEDIUM):**
   - MEDIUM: equivalence test read mutable `HEAD` as oracle (would fail once committed). **Fixed:**
     replaced with a self-contained test constructing `contains_any` reference logic in-test (no git).
   - MEDIUM: Unicode `re.IGNORECASE` case-fold mismatch (`ſtack` matched `stack`). **Fixed:** eliminated
     `re.IGNORECASE` entirely via `lowercase: true` + `flags=0` over `answer.lower()`; verified on
     `ſtack`, `Key`, `İ`, `ı` probes in tests.
3. **Round 3 (gate_20261226-091003, BLOCK — 1 MEDIUM, 3 LOW):**
   - MEDIUM: malformed policy fields (`identifier_patterns: "c"`) iterated characters. **Fixed:**
     `_validate_needle_policy()` requires `allowed_acronyms` and `identifier_patterns` to be lists of
     non-empty strings and compiles every regex; `is_specific_needle` calls it on supplied policies.
   - LOW: `contains_any_regex_pattern([])` emitted `(?:)` match-all. **Fixed:** raises `ValueError` on
     an empty filtered needle set (never emits a pattern for an always-fail scorer).
   - LOW: `str(None)` / falsey non-strings coerced to literals. **Fixed:** applies `contains_any`'s own
     `if n` falsy filter BEFORE type check, then requires `isinstance(n, str)` and ASCII; `[None]`
     filters to empty and raises `ValueError` instead of matching `"None"`.
   - LOW (pre-existing adjacent): `verdict.py` `int(r.get(...))` aggregations could raise on
     `None`/`"abc"` after validation flagged them invalid. **Fixed:** `_safe_cnt()` guards all four
     aggregation sites so `build_verdict` returns `INVALID` without raising.

## Invariants verified locally (current worktree)
- `gen_test_pool.py` and `gen_test_pool.py --check` exit 0; test pool sha256
  `88fe37283c46fbe4db1e526eef2b1ae72894e9caf6ed2864213911eb877652b2`; power 0.870 unchanged;
  `n_primary` 420, shared clusters unchanged (no singleton fallback).
- `check_items()` validates needle policy on BOTH test and dev items; zero generic single-word
  needles remain in `scorer.needles` in either pool. On the pre-rebuild dataset, informational needle
  hits dropped 762 -> 366 (-52.0%) with blocking hits 0.
- Equivalence + edge tests added in `tests/test_gen_test_pool.py` and `tests/test_verdict.py`.
