# Exposure Dark Factory — Starfield Buildathon 2026

Autonomous 3-seat dark factory submission for the **Exposure** track (**4/4 stages passed**, **32/32 isolated harness checks**, **0 overshoot**).

## Key Facts
- **Factory**: 3 OpenCode seats (`Coordinator`, `Implementer`, `Reviewer`) running `openai/gpt-5.3-codex` (effort: `high`) in BAND room `3bbc43f2-7a91-4db0-a97c-4599d17f4d68`.
- **Autonomy**: Single kickoff dispatch at `2026-12-19T02:19:38Z`; zero human messages afterward.
- **Wall-Clock Duration**: **1h 10m 51s** (`02:19:37Z`–`03:30:28Z` UTC / `09:19:37`–`10:30:28` UTC+7).
- **Total API Cost**: **$34.51** (9 OpenCode sessions, 2,798,015 input tokens, 253,617 output tokens, 200,641 reasoning tokens, 132,884,608 cache-read tokens).
- **Autonomous Quality Gate**: Reviewer caught and forced fixes for 3 real defects before stage sign-off (`ad15d15`, `5ed7755`, `0d4089d`).

## Repository Layout
- `stage-1/` .. `stage-4/` — Self-contained Exposure service implementations with `Dockerfile`, `RUN.md`, `requirements.txt`, and unit tests.
- `mandates/` — Seat mandates (`coordinator.md`, `implementer.md`, `reviewer.md`).
- `FACTORY.md` — Architecture, seat economics, Reviewer-caught defect log, and isolated harness scorecard.
- `room.json` — Unaltered full-session export from BAND Console (2,844 messages, verified free of secrets).
- `usage.json` — Measured OpenCode token and cost telemetry.

## Verification
Run the official Starfield Buildathon harness against a fresh clone of this repository:

```bash
python -m harness check --track exposure --repo .
python -m harness run --track exposure --repo . --all --mode isolated
```

Expected result: `harness check` passes with **0 errors**, and isolated evaluation passes **32/32 checks** across `stage-1` (8/8), `stage-2` (12/12), `stage-3` (6/6), and `stage-4` (6/6) with `claimed_stage: "4"`, `share: 1.0`, and `overshoot: null`.
