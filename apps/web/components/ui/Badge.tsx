/**
 * Badges (server- and client-safe). A badge always shows an icon AND words; colour is only a
 * secondary cue (WCAG 1.4.1). Two families:
 * - status tones: ok / warn / crit / info / neutral / locked, each with its own icon shape;
 * - severity: critical / high / medium / low / info, each with its own icon shape.
 */
import type { ReactNode } from "react";
import { useTranslations } from "next-intl";
import type { Severity } from "@/lib/types";

export type Tone = "ok" | "warn" | "crit" | "info" | "neutral" | "locked";

export const TONES: readonly Tone[] = ["ok", "warn", "crit", "info", "neutral", "locked"];

const toneClass: Record<Tone, string> = {
  ok: "gh-tone-ok",
  warn: "gh-tone-warn",
  crit: "gh-tone-crit",
  info: "gh-tone-info",
  neutral: "gh-tone-neutral",
  locked: "gh-tone-locked",
};

// One shape per tone: check, triangle, octagon-x, "i", dot, padlock.
const toneIcon: Record<Tone, string> = {
  ok: "M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16Zm3.7 5.3 1.4 1.4L9 14.8 5.3 11.1l1.4-1.4L9 12l4.7-4.7Z",
  warn: "M10 2 19 18H1L10 2Zm-1 6v4h2V8H9Zm0 5v2h2v-2H9Z",
  crit: "M7 2h6l5 5v6l-5 5H7l-5-5V7l5-5Zm.5 4.1L6.1 7.5 8.6 10l-2.5 2.5 1.4 1.4 2.5-2.5 2.5 2.5 1.4-1.4-2.5-2.5 2.5-2.5-1.4-1.4L10 8.6 7.5 6.1Z",
  info: "M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16Zm-1 3.5h2v2H9v-2Zm0 3.5h2v6H9V9Z",
  neutral: "M10 6a4 4 0 1 0 0 8 4 4 0 0 0 0-8Z",
  locked:
    "M6 8V6a4 4 0 1 1 8 0v2h1a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V9a1 1 0 0 1 1-1h1Zm2 0h4V6a2 2 0 1 0-4 0v2Zm1 4v3h2v-3H9Z",
};

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

const severityClass: Record<Severity, string> = {
  critical:
    "border-red-300 bg-red-50 text-red-800 dark:border-red-700 dark:bg-red-950 dark:text-red-200",
  high: "border-orange-300 bg-orange-50 text-orange-900 dark:border-orange-700 dark:bg-orange-950 dark:text-orange-200",
  medium:
    "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200",
  low: "border-sky-300 bg-sky-50 text-sky-900 dark:border-sky-700 dark:bg-sky-950 dark:text-sky-200",
  info: "border-slate-300 bg-slate-50 text-slate-800 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-200",
};

// Different shapes per level: octagon, triangle, diamond, circle, "i".
const severityIcon: Record<Severity, string> = {
  critical: "M7 2h6l5 5v6l-5 5H7l-5-5V7l5-5Zm2 4v5h2V6H9Zm0 6v2h2v-2H9Z",
  high: "M10 2 19 18H1L10 2Zm-1 6v4h2V8H9Zm0 5v2h2v-2H9Z",
  medium: "M10 1.5 18.5 10 10 18.5 1.5 10 10 1.5Zm-1 5v4h2v-4H9Zm0 5v2h2v-2H9Z",
  low: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14Zm0 4a3 3 0 1 1 0 6 3 3 0 0 1 0-6Z",
  info: "M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16Zm-1 3.5h2v2H9v-2Zm0 3.5h2v6H9V9Z",
};

export function severityClasses(severity: Severity): string {
  return severityClass[severity];
}

function Icon({ d, className }: { d: string; className: string }) {
  return (
    <svg viewBox="0 0 20 20" className={className} aria-hidden="true" focusable="false">
      <path fill="currentColor" fillRule="evenodd" d={d} />
    </svg>
  );
}

export function ToneIcon({ tone, className = "h-3.5 w-3.5" }: { tone: Tone; className?: string }) {
  return <Icon d={toneIcon[tone]} className={`shrink-0 ${className}`} />;
}

export function SeverityIcon({
  severity,
  className = "h-4 w-4",
}: {
  severity: Severity;
  className?: string;
}) {
  return <Icon d={severityIcon[severity]} className={className} />;
}

const shape = "inline-flex items-center rounded-full border font-semibold whitespace-nowrap";
const sizes = {
  sm: { box: "gap-1.5 px-2.5 py-0.5 text-xs", icon: "h-3.5 w-3.5" },
  lg: { box: "gap-2 px-3 py-1 text-sm", icon: "h-4 w-4" },
} as const;

type BadgeProps =
  | { tone: Tone; severity?: never; children: ReactNode; size?: "sm" | "lg" }
  | { severity: Severity; tone?: never; children?: ReactNode; size?: "sm" | "lg" };

/**
 * A status badge (`tone`) or a severity badge (`severity`; the words default to the translated
 * severity name). Icon + text every time.
 */
export function Badge(props: BadgeProps) {
  const size = sizes[props.size ?? "sm"];
  if (props.severity) {
    return <SeverityBadgeInner severity={props.severity} size={size} label={props.children} />;
  }
  const tone = props.tone as Tone;
  return (
    <span className={`${shape} ${size.box} ${toneClass[tone]}`} data-tone={tone}>
      <ToneIcon tone={tone} className={size.icon} />
      <span>{props.children}</span>
    </span>
  );
}

function SeverityBadgeInner({
  severity,
  size,
  label,
}: {
  severity: Severity;
  size: (typeof sizes)[keyof typeof sizes];
  label?: ReactNode;
}) {
  const t = useTranslations("severity");
  return (
    <span className={`${shape} ${size.box} ${severityClass[severity]}`} data-severity={severity}>
      <SeverityIcon severity={severity} className={size.icon} />
      <span>{label ?? t(severity)}</span>
    </span>
  );
}

/** Kept for existing call sites: `<StatusBadge tone=…>` is `<Badge tone=…>`. */
export function StatusBadge({
  tone,
  children,
  size = "sm",
}: {
  tone: Tone;
  children: ReactNode;
  size?: "sm" | "lg";
}) {
  return (
    <Badge tone={tone} size={size}>
      {children}
    </Badge>
  );
}
