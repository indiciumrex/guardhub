/**
 * Threat intel on CVE findings (§18): a "Known exploited (KEV)" badge (icon + words, never colour
 * alone) and the EPSS score with its percentile. The scanner downloads the public CISA KEV and
 * FIRST EPSS feeds into Redis; the air-gapped API only reads them (docs/admin/threat-intel.md).
 */
import { useFormatter, useTranslations } from "next-intl";
import type { ThreatView } from "@/lib/admin-types";
import { StatusBadge } from "./Stat";

/** Whole percentile rank 0-100 (0.999 → 99): "99th", never "100th" unless it is exactly 1. */
export function percentileRank(p: number): number {
  return Math.min(100, Math.max(0, Math.floor(p * 100 + 1e-9)));
}

export function ThreatBadges({ threat }: { threat: ThreatView | null | undefined }) {
  const t = useTranslations("adminCenter.intel");
  const format = useFormatter();
  if (!threat || (!threat.kev && threat.epss === null)) return null;
  return (
    <span className="mt-1 block space-y-1">
      {threat.kev ? (
        <span className="block" title={t("kevTitle")}>
          <StatusBadge tone="crit">{t("kev")}</StatusBadge>
          {threat.kev_date_added ? (
            <span className="gh-muted block">
              {t("kevAdded", {
                date: format.dateTime(new Date(`${threat.kev_date_added}T00:00:00Z`), {
                  dateStyle: "medium",
                  timeZone: "UTC",
                }),
              })}
            </span>
          ) : null}
          {threat.ransomware ? <span className="block font-medium">{t("ransomware")}</span> : null}
        </span>
      ) : null}
      {threat.epss !== null ? (
        <span className="block tabular-nums" title={t("epssTitle")}>
          {t("epss", {
            score: format.number(threat.epss, {
              minimumFractionDigits: 2,
              maximumFractionDigits: 2,
            }),
            percentile: percentileRank(threat.epss_percentile ?? 0),
          })}
        </span>
      ) : null}
    </span>
  );
}
