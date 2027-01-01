# Stream C: choices

Choices made where `BUILD-2.md` says nothing. The wave-0 stream C contract notes (bundle rules) are in `contract-C.md`, unchanged. This file is for the hub work (stream C of `BUILD-2.md`). The contract itself, with every route
and field marked fixed or proposed, is `agent-hub-api.md`.

- Hub schemas are in `v2/schemas/hub/` with their own package (`hubschema`), not in
  `v2/schemas/`, so the payload schemas the agent embeds and enforces are unchanged
  and the agent binary does not grow.
- `jobctl init` writes two more keys to `backend.json` (`enrol_seed`, `offline_seed`).
  Older backend files still work for every other command; `serve-hub`,
  `enrol-token` and `hub-keys` say so and stop.
- The hub needs no new module. Centrifuge was tried in a scratch module: its server
  library adds about 17 modules (Prometheus, rueidis, otter and others). Not added;
  stream J decides (see the document, questions Q4).
- The hub validates every request body against its schema and answers 400, so a
  schema and a client that disagree are found at once.
- The admin API is on loopback, plain HTTP, unauthenticated, and only in the test tool.
