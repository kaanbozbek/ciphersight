# Project memory

## Product intent & audience

- Enterprise security/posture management app, redesigned end-to-end for a cohesive theme and SRE-friendly usability.
- Audience: SREs / platform engineers managing migration and risk across repositories and systems.
- Core workflow modules: Overview, Repositories, Findings, Inventory, Timeline, Migration Planner, Risk Matrix, Policies, Reports, Settings — all wired into one continuous workflow.
- Complex features (e.g. tech insights filters) are simplified; enterprise features prioritized over flash.

## Brand personality & voice

- Professional, calm, trustworthy enterprise tooling; clarity over decoration.
- UI copy is functional and specific (statuses, owners, constraints, evidence) — concise operator language.

## Visual design & UX direction

- Single cohesive light enterprise theme applied across all pages (redesigned from scratch, "0 to 100").
- Shared navigation system unifying all screens.
- Pattern: reference-driven, domain-specific layouts per screen rather than generic cards:
  - Planner: two remediation tracks (classical vs PQC migration); expandable work items with owner, status, notes, and save feedback.
  - Risk Matrix: repositories ranked by risk.
  - Policies: real constraint details plus exceptions (policy evidence surfaced).
  - Reports: mirrors the export workflow.
  - Settings: clearly presented as read-only scanner/system configuration.
- Fully responsive; production-quality, non-cookie-cutter layouts per global design instructions in `.bolt/prompt`.

## Decisions, constraints & rationale

- Stack: Vite + React (JSX), Tailwind, lucide-react icons; no extra UI/icon packages unless necessary (per `.bolt/prompt`); `@/` alias for module imports.
- Kept existing screens (overview, repositories, findings, inventory, timeline) connected to the same redesigned workflow rather than replacing them.
- Settings made explicitly read-only to reflect scanner configuration reality.
- Quality gates: build, type check, and lint all pass; unused icon imports cleaned up during final checks.

## Open questions & assumptions

- Assumed references define the authoritative information architecture for each screen; confirm if new pages/modules are added.
- Exact theming tokens (palette, typography scale) not yet explicitly specified — inferred as cohesive light enterprise theme.
- Role-based access or edit permissions beyond read-only settings not yet clarified.