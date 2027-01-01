# v2 agent documents

Start here. State described: `main` at ceb73bea (pull request 360), documents written 1 January 2027.

| Document | What it holds |
|---|---|
| [requirements.md](requirements.md) | What the agent must do, with built, partial or not built per requirement |
| [design.md](design.md) | Software design document, including observability (logs, metrics, traces) |
| [decisions.md](decisions.md) | Decisions that shape the agent, and what is still open |
| [build-prompts/](build-prompts/README.md) | Prompts that built the agent and the ones still to run |

Older documents in this folder (`0.md`, `A.md` to `G.md`, `contract-*.md`) are the
build streams' notes. `../CONTRACT.md` is the wire contract and `../REPORT.md` says
what was tested. Where a document here disagrees with the code or `CONTRACT.md`,
those two win; fix the document.
