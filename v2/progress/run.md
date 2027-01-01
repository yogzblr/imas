# Coordinator run state (build prompt 10)

Integration branch: v2-agent2 (from origin/main ceb73bea). Plan: v2/BUILD-2.md.

## Setup
- v2-agent2 created and pushed; plan added; v2-agent.yml now triggers on v2-agent2 (only v2 workflow file). CI run confirmed started (run 53108307818).

## Waves
| Wave | Streams | Status |
|---|---|---|
| 1 | H, W | running (both subagents started in worktrees) |
| 2 | C | waiting |
| 3 | E, J, U, F | waiting (needs contract approval) |
| 4 | D | waiting |
| 5 | I2 | waiting |
| 6 | R | waiting |

## Streams
| Stream | Branch | PR | CI | Review | Notes |
|---|---|---|---|---|---|
| H | v2/H | #363 (draft) | green (all checks, incl. Windows, arm64, licences) | round 1 of 3: no code blockers, but unmasked child stderr/output, exit-note issues sent back; encryption scope awaits user (H3) | not merged; 3 open questions to user |
| W | v2/W | #362 (draft, FLAG FOR SECURITY REVIEW) | green (17 pass) | in progress (independent subagent, security focus) | not merged; 3 questions + licence question to user |

## Open questions for the user
H1. https proxy `ca_file` must be added to the transport roots (Go uses one pool), widening the sync client's pinned CA. Accept?
H2. Per-job memory field in job.v1 would be a wire-format change; H currently takes executor limits from agent settings. Want it? (Not done without your yes.)
H3. Do goss spec file and Helm OCI cache count as "external tool" files that may stay clear?
W1. Is a LocalSystem agent acceptable as the requirement for run_as on Windows (S4U needs SeTcbPrivilege)? No stored password was used.
W2. Should goss `mount` and `kernel-param` stay refused on Windows?
W3. Do you want a stored-account run_as mode for a non-LocalSystem agent? It would need a stored password, so not built.
W4. CI-only test servers: MySQL Community (GPLv2, via choco on Windows) and SQL Server (Microsoft container/Express terms). Not product dependencies. Acceptable?
