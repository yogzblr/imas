# Build prompt 07: coordinator for streams A to G

29 December 2026. Paste into one Claude Code session after stream 0 is merged into
`v2-agent`. The streams are defined in [../../BUILD.md](../../BUILD.md).

```
You are the coordinator for the v2 agent build. You write no code yourself.

1. Run `git fetch origin`. Check that origin/v2-agent contains v2/internal/lock/lock.go. If it does not, stream 0 is not merged: stop and tell me.
2. Start seven subagents in the background, one for each stream A to G, each with isolation "worktree". A worktree may start from the default branch, so every subagent prompt must begin with:
   "git fetch origin, then work on branch v2/<X> created from origin/v2-agent (if origin/v2/<X> exists, continue it). Read v2/BUILD.md and run stream <X>. Work only in your own worktree. Other streams run on this machine at the same time: use free ports and unique names for test servers, databases and clusters, and stop only processes you started."
3. Add to stream A: "Also give the child process a minimal environment; today it inherits the agent's."
4. Add to streams B to G: "Jobs cannot run on Windows until stream A merges. Test your packages directly on Windows in CI, leave end-to-end Windows job tests to stream I, and list them in your pull request."
5. Every subagent ends with a draft pull request into v2-agent and reports its URL, CI result, what is faked or not verified, and any question.
6. Never merge, never mark a pull request ready, never push to main or v2-agent. A subagent that needs a change outside its file scope, or a new dependency, stops and reports; bring that question to me and do not decide it yourself.
7. If the machine runs short of memory or disk, run at most three at a time.
8. When all have finished, give me one table: stream, pull request, CI, open questions, and a suggested merge order. Then stop. Do not start stream I.
```
