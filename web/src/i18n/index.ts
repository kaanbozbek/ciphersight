// i18n-ready message catalogue. English is the only shipped locale; add a locale by providing a
// dictionary with the same keys and selecting it in `messages` (see docs/development.md).
const en = {
  "app.name": "CipherSight",
  "app.tagline": "Cryptographic discovery & PQC readiness",
  "nav.overview": "Overview",
  "nav.repositories": "Repositories",
  "nav.findings": "Findings",
  "nav.inventory": "Crypto Inventory",
  "nav.timeline": "Git Timeline",
  "nav.migration": "Migration Planner",
  "nav.policies": "Policies",
  "nav.reports": "Reports",
  "nav.settings": "Settings",
  "nav.risk_matrix": "Risk Matrix",
  "repo.all": "All repositories",
  "repo.lastScan": "Last scan",
  "repo.never": "never scanned",
  "state.loading": "Loading…",
  "state.error": "Something went wrong",
  "state.retry": "Retry",
  "state.empty": "Nothing here yet",
  "scan.inProgress": "scan(s) in progress",
  "theme.system": "System",
  "theme.light": "Light",
  "theme.dark": "Dark",
  "axis.classical": "Classical severity",
  "axis.pqc": "PQC status",
  "axis.confidence": "Confidence",
} as const;

export type MessageKey = keyof typeof en;

const messages: Record<string, Record<MessageKey, string>> = { en };
let locale = "en";

export function setLocale(l: string) {
  if (messages[l]) locale = l;
}

export function t(key: MessageKey, vars?: Record<string, string | number>): string {
  let s = messages[locale]?.[key] ?? en[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replace(`{${k}}`, String(v));
  return s;
}
