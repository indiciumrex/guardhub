/**
 * Landing page hero: a sample scan result. It is an illustration and says so in plain text; it is
 * never presented as a customer's result. Severity is written out next to each dot, never carried
 * by colour alone.
 */
import { useTranslations } from "next-intl";
import type { CheckId } from "@/lib/contract.gen";
import type { Severity } from "@/lib/types";

const SAMPLE: { check: CheckId; severity: Severity; key: "env" | "headers" | "library" }[] = [
  { check: "exposed_files", severity: "critical", key: "env" },
  { check: "security_headers", severity: "medium", key: "headers" },
  { check: "js_libraries", severity: "medium", key: "library" },
];

const DOT: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-slate-400",
};

export function ReportPreview() {
  const t = useTranslations("landing.preview");
  const ts = useTranslations("severity");
  return (
    <figure className="min-w-0 rounded-2xl border border-[#223050] bg-[#0f1a30] p-5 text-slate-200 shadow-2xl shadow-black/40">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm font-bold">{t("label", { host: "example.com" })}</p>
        <p className="rounded-full bg-green-400/10 px-2.5 py-1 text-xs font-semibold text-green-400">
          {t("done")}
        </p>
      </div>
      <ul className="mt-4 space-y-2.5">
        {SAMPLE.map((f) => (
          <li
            key={f.key}
            className="flex items-center gap-3 rounded-[10px] border border-[#1e2a44] bg-[#0b1424] px-3.5 py-3"
          >
            <span
              aria-hidden="true"
              className={`h-2.5 w-2.5 shrink-0 rounded-full ${DOT[f.severity]}`}
            />
            <span className="min-w-0 flex-1">
              <span className="block text-[13px] font-semibold">{t(`findings.${f.key}`)}</span>
              <span className="block text-xs text-slate-400">
                <span className="font-mono">{f.check}</span> · {ts(f.severity)}
              </span>
            </span>
            <span className="text-right text-xs font-semibold text-[#93b4ff] sm:whitespace-nowrap">
              {t("fixIncluded")}
            </span>
          </li>
        ))}
      </ul>
      <figcaption className="mt-4 text-xs text-slate-400">{t("note")}</figcaption>
    </figure>
  );
}
