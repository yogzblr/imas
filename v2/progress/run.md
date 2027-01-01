# Coordinator run state (build prompt 10)

Integration branch: v2-agent2 (from origin/main ceb73bea). Plan: v2/BUILD-2.md.

## Setup
- v2-agent2 created and pushed; plan added; v2-agent.yml now triggers on v2-agent2 (only v2 workflow file). CI run confirmed started (run 53108307818).

## Waves
| Wave | Streams | Status |
|---|---|---|
| 1 | H, W | merged; CI on v2-agent2 green at 2f63f0d3 |
| 2 | C | PR #366 in review round 2 of 3; NOT merged until user approves proposed list (P1-P36) |
| 3 | E, J, U, F | waiting (needs contract approval) |
| 4 | D | waiting |
| 5 | I2 | waiting |
| 6 | R | waiting |

## Streams
| Stream | Branch | PR | CI | Review | Notes |
|---|---|---|---|---|---|
| H | v2/H-clean (squashed from v2/H; v2/H kept) | #364 MERGED (58de4923; #363 closed) | green (19 pass, 1 skipped) on 25c6b15c | 3 review rounds, final clean (read-only, tests not run by reviewer) | user decisions: https proxy CA accepted, job.v1 unchanged, encryption tightened; extracted appdeploy bundle dir stays clear inside protected job dir (accepted). Nits left: maskwriter 64KiB no-newline line, jobdir lock-file inode race, table omits logs/core dumps |
| W | v2/W | #362 MERGED (adf2f6d5) | green (16 pass) on c5da4a4d | 2 review rounds, final clean | run_as unsupported on Windows by user decision; Linux+Windows goss missing-service fails |
| C | v2/C | #366 (draft) | green (35 pass, 2 skipped) on 74765b33 | round 1 fixed (contract-C.md restored, 0 deleted lines, 44 proposed items P1-P44, Q1-Q7); CI 35 pass on 35e1eeb4; round 2 of 3 running | 36 proposed items P1-P36 + questions Q1-Q6 await user; Windows flake TestJobDeadlineStopsEverything (appdeploy, untouched by C) passed on re-run, cause not investigated |

## Open questions for the user
H1 (answered: accept only when https proxy set). https proxy `ca_file` must be added to the transport roots (Go uses one pool), widening the sync client's pinned CA. Accept?
H2 (answered: no, job.v1 unchanged). Per-job memory field in job.v1 would be a wire-format change; H currently takes executor limits from agent settings. Want it? (Not done without your yes.)
H3 (answered: tighten where a library is in-process; table in contract-H.md). Do goss spec file and Helm OCI cache count as "external tool" files that may stay clear?
W1-W4 answered by the user 1 Jan 2027: no run_as on Windows (refused, no stored-password or LocalSystem mode); goss mount/kernel-param stay refused on Windows; CI-only MySQL Community and SQL Server test servers accepted.
