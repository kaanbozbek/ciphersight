# CipherSight project memory

Source: existing .bolt/memory.md and repository structure. These are current design decisions, not proof of implemented backend capabilities.

- Enterprise cryptographic security posture and migration-risk workspace for SRE/platform engineers.
- Preserve the shared light enterprise theme, navigation, responsiveness and domain-specific workflow: Overview, Repositories, Findings, Inventory, Timeline, Migration Planner, Risk Matrix, Policies, Reports, Settings.
- Planner has classical and PQC remediation tracks; work items need clear owner/status/notes and save feedback. Risk Matrix ranks repositories; Policies expose constraints and exceptions; Settings are read-only.
- Stack: React/TypeScript, Vite, Tailwind, lucide-react. Existing application entry: src/App.tsx; styles: src/index.css. Avoid new UI dependencies unless justified.
- Do not present simulated/static findings as real scans, or invent scanner, certificate issuance, PQC compatibility, role-based access or backend capabilities. Verify actual code.
- Unconfirmed: exact design tokens, access model, and future scanner integration. Ask only when consequential.
- Quality commands: npm run typecheck; npm run lint; npm run build. Re-run for actual changes; historical test claims are not current evidence.
