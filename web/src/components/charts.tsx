import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { useApp } from "../context/AppContext";
import { useCssVar } from "../hooks/useApi";
import { fmtDay, humanize } from "../lib/format";

function useColors() {
  const { resolvedTheme } = useApp();
  return {
    critical: useCssVar("--sev-critical", resolvedTheme),
    high: useCssVar("--sev-high", resolvedTheme),
    medium: useCssVar("--sev-medium", resolvedTheme),
    low: useCssVar("--sev-low", resolvedTheme),
    info: useCssVar("--sev-info", resolvedTheme),
    unknown: useCssVar("--sev-unknown", resolvedTheme),
    ok: useCssVar("--ok", resolvedTheme),
    accent: useCssVar("--accent", resolvedTheme),
    muted: useCssVar("--muted", resolvedTheme),
    border: useCssVar("--border", resolvedTheme),
    surface: useCssVar("--surface", resolvedTheme),
    fg: useCssVar("--fg", resolvedTheme),
  };
}

/** Accessible table alternative rendered for screen readers alongside every chart. */
function DataTable({ caption, rows }: { caption: string; rows: [string, number | string][] }) {
  return (
    <table className="sr-only">
      <caption>{caption}</caption>
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k}>
            <th scope="row">{k}</th>
            <td>{v}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function DistributionBar({ data, order, caption, kind, onSelect }: { data: Record<string, number>; order: string[]; caption: string; kind: "severity" | "pqc" | "plain"; onSelect?: (k: string) => void }) {
  const c = useColors();
  const colorOf = (k: string): string => {
    if (kind === "severity") return (c as Record<string, string>)[k] || c.muted;
    if (kind === "pqc") return ({ vulnerable: c.high, resistant_candidate: c.ok, unknown: c.unknown, not_applicable: c.info } as Record<string, string>)[k] || c.muted;
    return c.accent;
  };
  const short: Record<string, string> = { resistant_candidate: "resistant", not_applicable: "n/a" };
  const rows = order.map((k) => ({ name: short[k] ?? humanize(k), key: k, value: data[k] ?? 0 }));
  return (
    <figure>
      <div aria-hidden className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke={c.border} vertical={false} />
            <XAxis dataKey="name" tick={{ fill: c.muted, fontSize: 11 }} axisLine={{ stroke: c.border }} tickLine={false} interval={0} />
            <YAxis allowDecimals={false} tick={{ fill: c.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
            <Tooltip cursor={{ fill: c.border, opacity: 0.3 }} contentStyle={{ background: c.surface, border: `1px solid ${c.border}`, color: c.fg, borderRadius: 6, fontSize: 12 }} />
            <Bar dataKey="value" radius={[4, 4, 0, 0]} onClick={(d) => onSelect?.((d as unknown as { key: string }).key)} cursor={onSelect ? "pointer" : undefined}>
              {rows.map((r) => (
                <Cell key={r.key} fill={colorOf(r.key)} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
      <DataTable caption={caption} rows={rows.map((r) => [r.name, r.value])} />
      <figcaption className="sr-only">{caption}</figcaption>
    </figure>
  );
}

export function TopAlgorithms({ data, onSelect }: { data: Record<string, number>; onSelect?: (alg: string) => void }) {
  const c = useColors();
  const rows = Object.entries(data)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, value]) => ({ name, value }));
  return (
    <figure>
      <div aria-hidden style={{ height: Math.max(120, rows.length * 26 + 20) }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 16, left: 8, bottom: 0 }}>
            <XAxis type="number" allowDecimals={false} hide />
            <YAxis type="category" dataKey="name" width={110} tick={{ fill: c.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
            <Tooltip cursor={{ fill: c.border, opacity: 0.3 }} contentStyle={{ background: c.surface, border: `1px solid ${c.border}`, color: c.fg, borderRadius: 6, fontSize: 12 }} />
            <Bar dataKey="value" fill={c.accent} radius={[0, 4, 4, 0]} onClick={(d) => onSelect?.((d as unknown as { name: string }).name)} cursor={onSelect ? "pointer" : undefined} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <DataTable caption="Top algorithms by active findings" rows={rows.map((r) => [r.name, r.value])} />
    </figure>
  );
}

export function TrendChart({ points }: { points: { at: string; active: number; resolved: number }[] }) {
  const c = useColors();
  const rows = points.map((p) => ({ ...p, day: fmtDay(p.at) }));
  return (
    <figure>
      <div aria-hidden className="h-52">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={rows} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
            <CartesianGrid strokeDasharray="3 3" stroke={c.border} vertical={false} />
            <XAxis dataKey="day" tick={{ fill: c.muted, fontSize: 11 }} axisLine={{ stroke: c.border }} tickLine={false} />
            <YAxis allowDecimals={false} tick={{ fill: c.muted, fontSize: 11 }} axisLine={false} tickLine={false} />
            <Tooltip contentStyle={{ background: c.surface, border: `1px solid ${c.border}`, color: c.fg, borderRadius: 6, fontSize: 12 }} />
            <Legend wrapperStyle={{ fontSize: 12, color: c.muted }} />
            <Line type="monotone" dataKey="active" name="Active" stroke={c.accent} strokeWidth={2} dot={{ r: 3 }} />
            <Line type="monotone" dataKey="resolved" name="Resolved in scan" stroke={c.ok} strokeWidth={2} dot={{ r: 3 }} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <DataTable caption="Active and resolved findings per completed scan" rows={rows.map((r) => [`${r.day}`, `active ${r.active}, resolved ${r.resolved}`])} />
    </figure>
  );
}
