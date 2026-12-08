# ContextPilot integration

The integration is optional and does not change application runtime. Use ContextPilot v0.7 from the approved main branch after its PR is merged; for testing the proposed version, install the development branch explicitly.

Windows PowerShell (Python 3.10+, Git for Windows, authenticated Codex or Claude Code):
```powershell
py -m pip install --user pipx
py -m pipx ensurepath
# Reopen PowerShell.
pipx install "git+https://github.com/kaanbozbek/ContextPilot.git@contextpilot-v07-cross-platform"
pipx inject contextpilot mcp
ctxp init --no-install --no-graphify --no-repomix
ctxp integrations --apply
ctxp doctor
```

From this repository, start Codex or Claude Code and describe your task normally. Optional:
```powershell
codex mcp add contextpilot -- ctxp mcp
claude mcp add --scope user contextpilot -- ctxp mcp
ctxp run "Improve the dashboard filter"
```
`ctxp run` only prepares the task by default. Explicit `--agent codex --execute --check` or `--agent claude --execute --check` invokes a local authenticated agent in a clean trusted repository. Do not bypass permissions. Generated .ai-context files are local and ignored. The durable PROJECT_MEMORY.md is versioned. Preserve existing .bolt files.

## Suggested A/B benchmark

Use the same starting commit, model, task, permissions, and independent worktrees. Measure provider-reported input/output/cache usage, wall time, files changed, tests and human acceptance. Baseline uses the original main branch without ContextPilot; compare against the integrated branch. No token savings are claimed until measured.

- Change the risk matrix status label without changing scoring logic.
- Add an explainable risk score breakdown using only available data.
- Improve certificate inventory filtering while preserving navigation and theme.

Keep app behavior unchanged in this integration PR. Review the ContextPilot PR and CI before relying on it.
