/**
 * "Scan coverage" for an active scan: how much of the site the crawl reached (pages, parameters,
 * requests) and which active tests ran. Presentation only — never a security signal. Shown only
 * when the scan carries coverage (active scans; passive and repository scans do not crawl).
 */
import { useTranslations } from "next-intl";
import type { ActiveCoverage, ProgressItem } from "@/lib/types";

export function CoverageSummary({
  coverage,
  progress,
}: {
  coverage: ActiveCoverage;
  progress: ProgressItem[];
}) {
  const t = useTranslations("report.coverage");
  const nameOf = (id: string) => progress.find((p) => p.check_id === id)?.name ?? id;
  const stats = [
    { key: "pages", label: t("pages"), value: coverage.pages_crawled },
    { key: "points", label: t("points"), value: coverage.points_tested },
    { key: "requests", label: t("requests"), value: coverage.requests },
  ];
  return (
    <section aria-labelledby="coverage-heading" className="gh-card p-5 sm:p-6">
      <h3 id="coverage-heading" className="text-sm font-semibold">
        {t("heading")}
      </h3>
      <p className="gh-muted mt-1 text-sm">{t("intro")}</p>
      <dl className="mt-4 grid grid-cols-3 gap-4">
        {stats.map((s) => (
          <div key={s.key}>
            <dt className="gh-muted text-xs">{s.label}</dt>
            <dd className="text-2xl font-bold tabular-nums">{s.value}</dd>
          </div>
        ))}
      </dl>
      {coverage.active_checks.length > 0 ? (
        <p className="mt-4 text-sm">
          <span className="gh-muted">{t("tests")}: </span>
          <span className="font-medium">{coverage.active_checks.map(nameOf).join(", ")}</span>
        </p>
      ) : null}
    </section>
  );
}
