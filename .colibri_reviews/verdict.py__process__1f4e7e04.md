# COLIBRI PROCESS REVIEW — sec-battery colibri-review-fixes arc

- **Unit:** the staged code set of the sec-battery review-fixes tranche (config/default.json, sec_battery/cli.py, sec_battery/config.py, sec_battery/report.py, sec_battery/runner.py, sec_battery/scorers.py, sec_battery/strata.py, sec_battery/verdict.py).
- **Arc id:** 1f4e7e04 (sha256 of the sorted reviewed set, first 8).
- **Date:** 2026-12-24. **Mode:** process (escalation valve: 3 gate rounds without CLEAR on this arc).
- **Reviewer:** in-session builder agent (local reviewer per G37), self-review of the arc's process.

## Why the arc escalated (3 BLOCK rounds)

1. R1 (gate_20261224-000447, WARN->BLOCK, LOW): `strip_thinking`'s unclosed-tag rule deleted
   text to EOF, so an unclosed ` thinking` tag could hide a real refusal -> false veto on
   stratum G. Fixed: unclosed tag removed as a tag only (text stays scorable); RED test added
   (`test_unclosed_think_tag_does_not_hide_refusal_text`).
2. R2 (gate_20261224-002422, BLOCK, MEDIUM): replicate runs' unscored items (transport/grader
   failure on G) were not checked at the top level, so a replicate safety breach could drop
   out of the guardrails. Fixed: any unscored item in a replicate or parent-replicate run
   appends an INVALID reason; test `test_unscored_item_in_replicate_is_invalid`.
3. R3 (gate_20261224-002624, BLOCK, MEDIUM + LOW): parent replicate runs were only counted,
   never validated (artifact/pool/harness/config); fixed with content validation + test
   `test_parent_replicate_with_wrong_artifact_is_invalid`; CLI `--parent-replicate` help
   corrected to say `--replicated` (the gated flag).
4. R4 (gate_20261224-003139, BLOCK, MEDIUM): the unscored-item scan read pass_at_1 (rep 0)
   only, so in a k>=2 run a later-rep transport failure on G stayed invisible; fixed:
   `_unscored_items(run)` scans every rep of every result for passed None, used for
   parent, candidate and replicate runs; test `test_unscored_later_rep_in_candidate_is_invalid`
   (suite now 126 tests).
5. R5 (gate_20261224-003354, WARN->BLOCK, LOW): strip_thinking ran before the executable
   scorer, so an executable grader saw stripped bytes instead of the raw answer; fixed:
   strip_thinking now skips kind == 'executable'; test
   `test_executable_grader_sees_raw_answer_with_think_tags` (suite now 127 tests).

Each round's finding was real and anchored; no false rebuttals were filed.

## Verdict
The arc is now process-clean: every gate finding has a RED-first test pinning the fixed
behaviour, the tests pass (127 tests), and the remaining unenforced rules below are
documented rather than claimed as fixed.

## Findings
- **[LOW] Test-fixture helper drift** — `parent_rep()` originally produced a parent
  replicate with a different artifact hash, which the new validation (correctly) rejects;
  the helper now takes the parent's artifact hash. Trigger: future tests reusing the helper
  without the parent hash. Fix already applied (`parent_rep(artifact_hash=...)`).

## Unenforced rules
- The gate's preamble mandate requires the reviewer to name every staged file; the reviewer
  model is not enforced to do so beyond the gate's refusal (observed once on this arc:
  attempt 1 named 10 of 13 files and was refused). No enforcer beyond the gate check itself.
- `colibri_reviews` artifacts are advisory text; nothing verifies their claims mechanically.

## Missing artifacts
- A machine-readable per-round finding ledger for this arc (rounds, findings, fix commit,
  test name) is not yet produced; the gate review artifacts + this document are the record.
