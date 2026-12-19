# Factory Design

> Draft template prepared before the dark-factory run. Update with measured wall-clock time, token usage/spend, and concrete defects caught during the submitted Band Desktop run.

## Seats
1. **Coordinator** (`mandates/coordinator.md`): Stage sequencing, full-spec decomposition, complete inline handoffs, and defect routing.
2. **Implementer** (`mandates/implementer.md`): Spec-first architecture, clean implementation, Dockerfile + `RUN.md`, and Git commits.
3. **Reviewer** (`mandates/reviewer.md`): Independent line-by-line spec audit, edge-case inspection, and official harness verification without editing source code.

## Design Choices
- Strict separation of concerns across 3 distinct seats so no single seat both writes and approves code.
- Generic mandates with zero track-specific vocabulary, reusable for any multi-stage HTTP service build.
- Spec-first verification discipline to address the 91%–97% held-back test surface and held-back simulation quarters.

## Failure Handling & Recovery
- Reviewer rejects any revision missing uncovered spec clauses, failing isolated container startup, or regressing prior stages, returning exact file paths and spec clauses to Implementer via Coordinator.

## Measured Time & Cost
- *To be populated from `room.json` and `usage.json` after the submitted dark-factory run.*
