# Stream C: agent-to-hub contract and test hub

Branch v2/C, draft pull request into v2-agent2. Choices in `docs/contract-C-hub.md` (wave-0 stream C is `progress/C.md`, untouched).

## Done
- `docs/agent-hub-api.md`: every route and field marked fixed or proposed; closing list of 44 proposed items (after review round 1; was 36); six questions.
- `schemas/hub/*.json` (23) and package `hubschema`; tests in `schemas/hub`.
- `jobctl serve-hub`, `enrol-token`, `hub-keys`; tests in `cmd/jobctl/hub_test.go` run a real client against the hub over mTLS: enrolment, idempotence, token reuse, bad proof, manual decision, verified binding, renewal, expiry by hub clock and grace renewal, decommission, jobs, lease, result retry after a lost response, faults, health, key-set rollover. Two tests check that every route and every proposed tag is in the document.

## Not verified / faked
See the document, "What the test hub fakes or does not do". Main points: no Centrifuge; cloud binding not verified; jobctl-init certificates use the agent's separate signing key; no agent code has used these routes; CI result in the pull request.
