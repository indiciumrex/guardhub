/**
 * Surfaces (server- and client-safe): Card (a titled panel; `emphasis` draws a coloured edge for
 * safety-critical panels), Section (a titled group of cards) and KV (key-value rows).
 */
import type { ReactNode } from "react";
import type { Tone } from "./Badge";

const edge: Record<Tone, string> = {
  ok: "border-l-4 border-l-emerald-600",
  warn: "border-l-4 border-l-amber-500",
  crit: "border-l-4 border-l-red-600",
  info: "border-l-4 border-l-sky-600",
  neutral: "border-l-4 border-l-slate-400",
  locked: "border-l-4 border-l-navy-700 dark:border-l-navy-300",
};

export function Card({
  id,
  title,
  intro,
  actions,
  emphasis,
  children,
  bodyClassName = "gh-panel-body",
  className = "",
}: {
  id?: string;
  title?: ReactNode;
  intro?: string;
  actions?: ReactNode;
  emphasis?: Tone;
  children: ReactNode;
  bodyClassName?: string;
  className?: string;
}) {
  return (
    <section
      aria-labelledby={title && id ? id : undefined}
      className={`gh-panel min-w-0 ${emphasis ? edge[emphasis] : ""} ${className}`}
    >
      {title ? (
        <div className="gh-panel-head">
          <div className="min-w-0">
            <h3 id={id} className="gh-h3">
              {title}
            </h3>
            {intro ? <p className="gh-muted gh-measure mt-0.5 text-xs">{intro}</p> : null}
          </div>
          {actions}
        </div>
      ) : null}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

/** The console's historical name for Card. */
export const Panel = Card;

export function Section({
  id,
  title,
  intro,
  actions,
  children,
}: {
  id: string;
  title: string;
  intro?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="min-w-0 space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id={id} className="gh-h2">
            {title}
          </h2>
          {intro ? <p className="gh-muted gh-measure mt-1 text-sm">{intro}</p> : null}
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

/** Key-value rows: label left, value right. */
export function KV({ rows }: { rows: { label: ReactNode; value: ReactNode; key?: string }[] }) {
  return (
    <dl className="text-sm">
      {rows.map((r, i) => (
        <div key={r.key ?? i} className="gh-kv">
          <dt className="gh-muted min-w-0 wrap-anywhere">{r.label}</dt>
          <dd className="text-right font-medium">{r.value}</dd>
        </div>
      ))}
    </dl>
  );
}
