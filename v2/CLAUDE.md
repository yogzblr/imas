# v2: single-binary agent

These rules add to the repository's CLAUDE.md and are stricter where they differ.

- Dependencies: Apache-2.0, MIT, BSD (2 and 3 clause), ISC and MPL-2.0. MPL-2.0
  only unmodified, or with changes shared. Check transitive dependencies too.
  Ask before adding any other licence. `LICENSES.md` lists what is linked;
  `scripts/licenses.sh check` enforces it.
- No CGO.
- Do not import `github.com/yogzblr/imas/internal/...`. The old code will be
  removed; copy and trim what is needed.
- Every job goes through the same verification whatever its source. Never add a
  switch that skips signature, identity, validity or allowlist checks.
- The agent never runs anything with more rights than the job asked for: if a
  requirement cannot be met (for example `run_as`), the job fails.
