import type { ReactNode, SVGProps } from "react";

type P = SVGProps<SVGSVGElement> & { size?: number };

function Ic({ size = 16, children, ...rest }: P & { children: ReactNode }) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden={true}
      {...rest}
    >
      {children}
    </svg>
  );
}

export function OverviewIcon(p: P) {
  return (
    <Ic {...p}>
      <rect x="3" y="3" width="8" height="8" rx="1.5" />
      <rect x="13" y="3" width="8" height="8" rx="1.5" />
      <rect x="3" y="13" width="8" height="8" rx="1.5" />
      <rect x="13" y="13" width="8" height="8" rx="1.5" />
    </Ic>
  );
}

export function RepoIcon(p: P) {
  return (
    <Ic {...p}>
      <circle cx="6" cy="6" r="2.5" />
      <circle cx="18" cy="6" r="2.5" />
      <circle cx="6" cy="18" r="2.5" />
      <path d="M6 8.5v7M8.5 6h7M6 15.5a4 4 0 004 4h2" />
    </Ic>
  );
}

export function FindingsIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M4 6h16M4 10h12M4 14h8M4 18h6" />
    </Ic>
  );
}

export function InventoryIcon(p: P) {
  return (
    <Ic {...p}>
      <ellipse cx="12" cy="7" rx="8" ry="2.5" />
      <path d="M4 7v4c0 1.38 3.58 2.5 8 2.5s8-1.12 8-2.5V7M4 11v4c0 1.38 3.58 2.5 8 2.5s8-1.12 8-2.5v-4" />
    </Ic>
  );
}

export function TimelineIcon(p: P) {
  return (
    <Ic {...p}>
      <circle cx="12" cy="12" r="3" />
      <path d="M3 12h6m6 0h6M12 3v3m0 12v3" />
    </Ic>
  );
}

export function MigrationIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M5 12h14m-4-4l4 4-4 4" />
    </Ic>
  );
}

export function RiskIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M4 20v-6M9 20V9M14 20V5M19 20v-7" />
    </Ic>
  );
}

export function PolicyIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M12 2l8.5 3.5v5c0 5-3.5 9.5-8.5 11.5-5-2-8.5-6.5-8.5-11.5V5.5L12 2z" />
    </Ic>
  );
}

export function ReportsIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" />
      <polyline points="14 2 14 8 20 8" />
      <path d="M12 11v5M9.5 13.5l2.5 2.5 2.5-2.5" />
    </Ic>
  );
}

export function SettingsIcon(p: P) {
  return (
    <Ic {...p}>
      <line x1="4" y1="21" x2="4" y2="14" />
      <line x1="4" y1="10" x2="4" y2="3" />
      <line x1="12" y1="21" x2="12" y2="12" />
      <line x1="12" y1="8" x2="12" y2="3" />
      <line x1="20" y1="21" x2="20" y2="16" />
      <line x1="20" y1="12" x2="20" y2="3" />
      <line x1="1" y1="14" x2="7" y2="14" />
      <line x1="9" y1="8" x2="15" y2="8" />
      <line x1="17" y1="16" x2="23" y2="16" />
    </Ic>
  );
}

export function MenuIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M3 12h18M3 6h18M3 18h18" />
    </Ic>
  );
}

export function XIcon(p: P) {
  return (
    <Ic {...p} strokeWidth={2}>
      <path d="M18 6L6 18M6 6l12 12" />
    </Ic>
  );
}

export function ChangesIcon(p: P) {
  return (
    <Ic {...p}>
      <path d="M4 4v5h5M20 20v-5h-5" />
      <path d="M4 9a9 9 0 0115.4 0M20 15a9 9 0 01-15.4 0" />
    </Ic>
  );
}

export function ChevronDownIcon(p: P) {
  return (
    <Ic {...p} strokeWidth={2}>
      <path d="M6 9l6 6 6-6" />
    </Ic>
  );
}

export function EmptyIcon(p: P) {
  return (
    <Ic {...p} strokeWidth={1.5} strokeDasharray="6 3">
      <circle cx="12" cy="12" r="9" />
    </Ic>
  );
}

export function SortAscIcon(p: P) {
  return (
    <Ic {...p} strokeWidth={2}>
      <path d="M12 20V4M5 11l7-7 7 7" />
    </Ic>
  );
}

export function SortDescIcon(p: P) {
  return (
    <Ic {...p} strokeWidth={2}>
      <path d="M12 4v16M5 13l7 7 7-7" />
    </Ic>
  );
}
