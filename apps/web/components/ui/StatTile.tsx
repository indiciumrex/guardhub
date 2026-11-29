/**
 * A stat tile (server- and client-safe): label, a large number, an optional hint. The label can
 * carry a tone icon or any icon (e.g. a severity shape), never colour alone. Use inside a <dl>.
 */
import type { ReactNode } from "react";
import { ToneIcon, type Tone } from "./Badge";

export function StatTile({
  label,
  value,
  hint,
  tone,
  icon,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: Tone;
  icon?: ReactNode;
}) {
  return (
    <div className="gh-panel min-w-0 px-4 py-3">
      <dt className="gh-eyebrow flex items-center gap-1.5">
        {icon ?? (tone ? <ToneIcon tone={tone} /> : null)}
        <span className="truncate">{label}</span>
      </dt>
      <dd className="mt-1 text-2xl font-semibold tabular-nums">{value}</dd>
      {hint ? <dd className="gh-muted mt-0.5 text-xs">{hint}</dd> : null}
    </div>
  );
}
