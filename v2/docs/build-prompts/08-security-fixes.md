# Build prompt 08: fix the v2 security review findings

Attach to the session: `v2-security-review.md` and `security-review-proofs.tar.gz`
(not kept in this folder). Already run against `main` at 03c5b4a.

```
Fix the findings in the attached v2 security review. Read the report, v2/CLAUDE.md
and v2/CONTRACT.md first. The proofs archive holds a test for most findings; if it
is missing, write the tests from the report. If main has moved, check each finding
still holds before fixing it.

Rules
- Work in v2/ only, plus its CI workflows and a status fragment.
- For each finding, add a regression test that FAILS before the fix and passes
  after. Many proofs only log and pass either way: turn them into assertions.
- Fix the cause, not just the input the proof uses.
- No CGO. Flag any new dependency and its licence before adding it.
- Where a fix changes behaviour or the wire contract, update CONTRACT.md in the
  same commit.
- Do not weaken or skip an existing test. If you cannot fix a finding, say so.

Order: two draft PRs into main. PR 1: High. PR 2: Medium and Low, after PR 1.
One commit per finding.

Do not change without asking me: goss being able to run commands, the job signer
choosing run_as (including root), and a run_as job reading its own secrets.

Testing
- go test ./... , go test -race ./... on Linux, go vet for linux and windows.
- Run the new tests in Windows CI too, and report what each shows.

PR description: a table of every finding (fixed / not fixed / needs my decision),
the test that covers it, and any contract change. Flag for security review and do
not call it safe to merge.
```

The per-finding fix instructions of the original prompt are left out of this copy;
their outcome is in `../../CONTRACT.md` and decision 165.
