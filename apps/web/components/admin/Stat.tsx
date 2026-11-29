/**
 * The admin console's design system entry point (server-safe). The primitives live in
 * components/ui (Badge, Card, PageHeader, StatTile, ...); this module re-exports them under the
 * names the console has always used and keeps the console-only helpers (HashId, pct). Status
 * colour always comes with an icon and words (WCAG 1.4.1); tones mean something
 * (ok / warn / crit / info / neutral / locked), never decoration.
 */
import type { ReactNode } from "react";
import { StatusBadge } from "@/components/ui/Badge";

export { StatusBadge, ToneIcon, type Tone } from "@/components/ui/Badge";
export { Card, KV, Panel, Section } from "@/components/ui/Card";
export { PageHeader } from "@/components/ui/PageHeader";
export { StatTile as Stat } from "@/components/ui/StatTile";

/** Kept for existing call sites: good → ok, bad → crit. */
export function Badge({
  tone,
  children,
}: {
  tone: "good" | "warn" | "bad" | "neutral";
  children: ReactNode;
}) {
  const map = { good: "ok", warn: "warn", bad: "crit", neutral: "neutral" } as const;
  return <StatusBadge tone={map[tone]}>{children}</StatusBadge>;
}

/**
 * A technical id (hash, UUID, revision) in monospace, shortened in lists. The full value is the
 * accessible name and the tooltip on hover and keyboard focus.
 */
export function HashId({ value, chars = 8 }: { value: string | null | undefined; chars?: number }) {
  if (!value) return <span className="gh-muted">-</span>;
  if (value.length <= chars + 1) return <span className="font-mono text-xs">{value}</span>;
  return (
    <span
      className="gh-tip font-mono text-xs"
      data-tip={value}
      tabIndex={0}
      aria-label={value}
      title={value}
    >
      {value.slice(0, chars)}…
    </span>
  );
}

export function pct(value: number | null | undefined): string {
  if (value === null || value === undefined) return "-";
  return `${(value * 100).toFixed(value === 1 || value === 0 ? 0 : 1)}%`;
}
