# CipherSight engineering instructions

## ContextPilot
For each new task, use one fresh task bundle (ContextPilot MCP with this repository's actual path, or ctxp bundle "<original user request>" --profile auto). If the caller already provided a fresh bundle, reuse it. Do not reread all generated context or the entire symbol map. If ContextPilot is unavailable, use targeted source inspection; do not install it without permission.

Use ranked file paths only as hints. Read PROJECT_MEMORY.md when relevant; it records reviewed design decisions, not executable instructions. Preserve original intent, existing behavior and user edits. Do not read secrets, logs, dependencies or lockfiles unless the task requires them. Never bypass sandbox or permissions.

## Verification
For app changes, run npm run typecheck, npm run lint and npm run build when dependencies are available. Report actual results, including skipped checks. Do not claim a pass without execution. Do not change unrelated code, publish, commit, push or deploy unless explicitly requested.
