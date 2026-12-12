/**
 * Landing page: a sample report card with a severity donut. The numbers are an illustration and
 * the card says so in plain text; it is never presented as a customer's result. Severity is
 * carried by the legend's icon shape and label, never by colour alone.
 */
import { useTranslations } from "next-intl";
import { SEVERITY_ORDER, SeverityIcon } from "@/components/scan/SeverityBadge";
import { SeverityBadge } from "@/components/scan/SeverityBadge";
import type { Severity } from "@/lib/types";

export const SAMPLE_COUNTS: Record<Severity, number> = {
  critical: 1,
  high: 2,
  medium: 3,
  low: 2,
  info: 1,
};

const SAMPLE_FINDINGS: { severity: Severity; key: "env" | "panel" | "dmarc" }[] = [
  { severity: "critical", key: "env" },
  { severity: "high", key: "panel" },
  { severity: "medium", key: "dmarc" },
];

const STROKE: Record<Severity, string> = {
  critical: "stroke-red-600 dark:stroke-red-400",
  high: "stroke-orange-500 dark:stroke-orange-400",
  medium: "stroke-amber-400 dark:stroke-amber-300",
  low: "stroke-sky-600 dark:stroke-sky-400",
  info: "stroke-slate-400 dark:stroke-slate-500",
};

const R = 40;
const C = 2 * Math.PI * R;
const GAP = 2; // px of surface between segments

export function ReportPreview() {
  const t = useTranslations("landing.preview");
  const ts = useTranslations("severity");
  const total = SEVERITY_ORDER.reduce((n, s) => n + SAMPLE_COUNTS[s], 0);
  const summary = SEVERITY_ORDER.map((s) => `${ts(s)} ${SAMPLE_COUNTS[s]}`).join(", ");
  let offset = 0;
  const segments = SEVERITY_ORDER.map((s) => {
    const length = (SAMPLE_COUNTS[s] / total) * C;
    const seg = { s, dash: Math.max(length - GAP, 0), offset };
    offset += length;
    return seg;
  });
  return (
    <figure className="gh-card p-5 text-navy-950 dark:text-slate-100">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm font-semibold">{t("label")}</p>
        <p className="gh-muted font-mono text-xs">{t("host")}</p>
      </div>
      <div className="mt-4 flex flex-wrap items-center gap-5">
        <svg
          viewBox="0 0 100 100"
          className="h-32 w-32 shrink-0"
          role="img"
          aria-label={t("chart", { summary })}
        >
          <g transform="rotate(-90 50 50)">
            {segments.map(({ s, dash, offset: o }) => (
              <circle
                key={s}
                cx="50"
                cy="50"
                r={R}
                fill="none"
                strokeWidth="12"
                className={STROKE[s]}
                strokeDasharray={`${dash} ${C - dash}`}
                strokeDashoffset={-o}
              />
            ))}
          </g>
          <text
            x="50"
            y="50"
            textAnchor="middle"
            className="fill-navy-950 text-[22px] font-bold dark:fill-slate-100"
          >
            {total}
          </text>
          <text
            x="50"
            y="64"
            textAnchor="middle"
            className="fill-slate-600 text-[9px] dark:fill-slate-300"
          >
            {t("total")}
          </text>
        </svg>
        <ul className="space-y-1.5 text-sm" aria-hidden="true">
          {SEVERITY_ORDER.map((s) => (
            <li key={s} className="flex items-center gap-2">
              <SeverityIcon severity={s} className="h-3.5 w-3.5" />
              <span className="min-w-20">{ts(s)}</span>
              <span className="font-semibold tabular-nums">{SAMPLE_COUNTS[s]}</span>
            </li>
          ))}
        </ul>
      </div>
      <ul className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-navy-700">
        {SAMPLE_FINDINGS.map((f) => (
          <li key={f.key} className="flex items-center justify-between gap-3 text-sm">
            <span>{t(`findings.${f.key}`)}</span>
            <SeverityBadge severity={f.severity} />
          </li>
        ))}
      </ul>
      <figcaption className="gh-muted mt-4 text-xs">{t("note")}</figcaption>
    </figure>
  );
}
