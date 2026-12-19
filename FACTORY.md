# Factory Design — Exposure Track

## Overview
This repository was built autonomously by a 3-seat dark factory running in **BAND** (room `3bbc43f2-7a91-4db0-a97c-4599d17f4d68`, title `Exposure`) on **OpenCode** with `openai/gpt-5.3-codex` (reasoning effort: `high`).

- **Autonomy**: Strictly single-dispatch. One kickoff message was sent to the Coordinator at `2026-12-19T02:19:38Z` (`09:19:38 UTC+7`); **zero human messages** were sent afterward.
- **Wall-clock time**: **1h 10m 51s** (`02:19:37Z`–`03:30:28Z` UTC / `09:19:37`–`10:30:28` UTC+7).
- **Total spend**: **$34.51** across 9 OpenCode sessions (1,485 total messages / 1,202 assistant messages).
- **Final result**: **4/4 stages passed** in isolated harness evaluation (`32/32` checks passed, `claimed_stage: "4"`, `share: 1.0`, `overshoot: null`).

---

## Seats & Mandates

1. **Coordinator** (`mandates/coordinator.md`)
   - *Harness / Model*: OpenCode / `openai/gpt-5.3-codex` (high)
   - *Role*: Stage sequencing, full-spec decomposition, complete inline handoffs, defect routing between Implementer and Reviewer, and final stage sign-off.
2. **Implementer** (`mandates/implementer.md`)
   - *Harness / Model*: OpenCode / `openai/gpt-5.3-codex` (high)
   - *Role*: Spec-first implementation of each stage (`service.py`, `versioning.py`, `Dockerfile`, `RUN.md`, unit tests), clean Git commits, and targeted remediation of Reviewer defects.
3. **Reviewer** (`mandates/reviewer.md`)
   - *Harness / Model*: OpenCode / `openai/gpt-5.3-codex` (high)
   - *Role*: Independent adversarial verification against the stage specification—running live container/HTTP checks, upgrade/migration tests, security/authenticity checks, and reproducibility audits before granting approval.

---

## Measured Economics (OpenCode Telemetry)

| Seat | Assistant Msgs | Input Tokens | Output Tokens | Reasoning Tokens | Cache-Read Tokens | Cost (USD) | Share |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Implementer** | 551 | 1,359,247 | 162,983 | 127,985 | 61,619,584 | $17.24 | 49.9% |
| **Reviewer** | 391 | 1,040,949 | 56,148 | 51,113 | 45,111,168 | $11.22 | 32.5% |
| **Coordinator** | 260 | 397,819 | 34,486 | 21,543 | 26,153,856 | $6.06 | 17.6% |
| **Total** | **1,202** | **2,798,015** | **253,617** | **200,641** | **132,884,608** | **$34.51** | **100%** |

- **Prompt cache efficiency**: 132.88M cache-read tokens vs. 2.80M uncached input tokens (**97.9% cache hit ratio**), keeping the full 4-stage build + adversarial verification under $35.

---

## Real Defects Caught & Fixed Autonomously by the Reviewer Gate

Every stage required explicit Reviewer sign-off before the Coordinator advanced. Three concrete defects were caught and resolved without human intervention:

1. **Stage 1 — Idempotency & Import Validation Edge Cases (`ad15d15`)**
   - *Caught by Reviewer*: Gaps in idempotency conflict handling and state import validation in `stage-1/service.py`.
   - *Autonomous Fix*: Implementer hardened idempotency and import validation (+549 / -70 lines across `stage-1/service.py` and `stage-1/test_service.py`, including 64 lines of new regression tests), followed by Reviewer re-verification and sign-off.
2. **Stage 2 — Unkeyed Migration Signature Authenticity Flaw (`5ed7755`)**
   - *Caught by Reviewer*: `migration_signature()` originally used an unkeyed `hashlib.sha256` digest over canonical JSON, allowing forged state imports to pass verification.
   - *Autonomous Fix*: Upgraded to keyed **HMAC-SHA256** (`hmac.new`) backed by a persisted 256-bit runtime secret (`secrets.token_hex(32)`) with atomic write/fsync, plus 25 lines of new authenticity regression tests in `stage-2/test_service.py`.
3. **Stage 3 — Stale `RUN.md` Reproducibility Instructions (`0d4089d`)**
   - *Caught by Reviewer*: `stage-3/RUN.md` still referenced `stage-2/` and image tag `exposure-stage2` from copy-paste.
   - *Autonomous Fix*: Updated `stage-3/RUN.md` build and run instructions to target `stage-3/` and `exposure-stage3`, ensuring clean judge reproducibility.

---

## Final Isolated Harness Scorecard

Verified with `harness run --track exposure --repo <fresh-clone> --all --mode isolated`:

| Stage | Collected | Passed | Failed | Leaks | Fabrications | Claimed | Share | Overshoot |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `stage-1` | 8 | 8 | 0 | 0 | 0 | true | 1.0 | `null` |
| `stage-2` | 12 | 12 | 0 | 0 | 0 | true | 1.0 | `null` |
| `stage-3` | 6 | 6 | 0 | 0 | 0 | true | 1.0 | `null` |
| `stage-4` | 6 | 6 | 0 | 0 | 0 | true | 1.0 | `null` |
| **Total** | **32** | **32** | **0** | **0** | **0** | **4/4** | **1.0** | **`null`** |
