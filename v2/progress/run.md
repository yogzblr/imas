# Coordinator run state (build prompt 10)

Integration branch: v2-agent2 (from origin/main ceb73bea). Plan: v2/BUILD-2.md.

## Setup
- v2-agent2 created and pushed; plan added; v2-agent.yml now triggers on v2-agent2 (only v2 workflow file). CI run confirmed started (run 53108307818).

## Waves
| Wave | Streams | Status |
|---|---|---|
| 1 | H, W | W merged; H (#364) in review round 2 of 3, waiting on user answers H1-H3 |
| 2 | C | waiting |
| 3 | E, J, U, F | waiting (needs contract approval) |
| 4 | D | waiting |
| 5 | I2 | waiting |
| 6 | R | waiting |

## Streams
| Stream | Branch | PR | CI | Review | Notes |
|---|---|---|---|---|---|
| H | v2/H-clean (squashed from v2/H; v2/H kept) | #364 (draft; #363 closed) | green (all checks, incl. Windows, arm64, licences) | round 1 fixes done; clean squash (identical tree to c6fe6717) removes fake-literal gitleaks hit; CI green (22 pass) on 9058e62e; review round 2 of 3: blocker B1 (exit-note overwrites update note on systemd 219) + nits sent back; H1-H3 + bundle-dir decision (accept clear inside protected job dir) answered by user; tightening done; CI green (19 pass) on 25c6b15c; FINAL review round 3 of 3 running | not merged; 3 open questions to user |
| W | v2/W | #362 MERGED (adf2f6d5) | green (16 pass) on c5da4a4d | 2 review rounds, final clean | run_as unsupported on Windows by user decision; Linux+Windows goss missing-service fails |

## Open questions for the user
H1 (answered: accept only when https proxy set). https proxy `ca_file` must be added to the transport roots (Go uses one pool), widening the sync client's pinned CA. Accept?
H2 (answered: no, job.v1 unchanged). Per-job memory field in job.v1 would be a wire-format change; H currently takes executor limits from agent settings. Want it? (Not done without your yes.)
H3 (answered: tighten where a library is in-process; table in contract-H.md). Do goss spec file and Helm OCI cache count as "external tool" files that may stay clear?
W1-W4 answered by the user 1 Jan 2027: no run_as on Windows (refused, no stored-password or LocalSystem mode); goss mount/kernel-param stay refused on Windows; CI-only MySQL Community and SQL Server test servers accepted.
