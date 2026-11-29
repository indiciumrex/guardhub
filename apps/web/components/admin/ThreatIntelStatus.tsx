/**
 * Threat-intel feed status (server component, §18): when CISA KEV and FIRST EPSS were last
 * fetched by the scanner, "stale" after 48 h, "not fetched yet" when the keys are missing.
 */
import { getFormatter, getTranslations } from "next-intl/server";
import { serverApiFetch } from "@/lib/api-server";
import type { IntelFeedStatus, IntelStatus } from "@/lib/admin-types";
import { StatusBadge } from "./Stat";

/** One status line: when each feed was last fetched (or that it is stale / never fetched). */
export async function ThreatIntelStatus() {
  const t = await getTranslations("adminCenter.intel");
  const format = await getFormatter();
  let status: IntelStatus;
  try {
    status = await serverApiFetch<IntelStatus>("/admin/intel/status");
  } catch {
    return <p className="gh-muted text-sm">{t("unavailable")}</p>;
  }
  const feed = (f: IntelFeedStatus) => {
    if (f.state === "never" || !f.fetched_at) return t("never");
    const when = format.dateTime(new Date(f.fetched_at), {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: "UTC",
    });
    return f.state === "stale" ? t("stale", { when }) : t("updated", { when });
  };
  const worst = [status.kev.state, status.epss.state];
  const tone = worst.includes("never") ? "neutral" : worst.includes("stale") ? "warn" : "ok";
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm">
      <StatusBadge tone={tone}>KEV / EPSS</StatusBadge>
      <span>
        {t("statusLine", {
          kev: feed(status.kev),
          epss: feed(status.epss),
          tracked: status.tracked_cves ?? 0,
        })}
      </span>
    </p>
  );
}
