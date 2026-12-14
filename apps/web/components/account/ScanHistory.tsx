"use client";
/**
 * A project's scan history, newest first, built only from the scans the API already returns.
 * Each row shows:
 * - the date and time in the viewer's own time zone (named in the column header);
 * - the trigger, score, issue counts by severity, status and duration.
 * The whole row opens the report; the "View report" link stays the keyboard and screen-reader
 * path. With no scans yet it shows an empty state with a "Scan site" button.
 */
import { useSyncExternalStore, type MouseEvent } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useFormatter, useTranslations } from "next-intl";
import { RescanButton } from "@/components/account/ProjectActions";
import { ScanStatusBadge } from "@/components/account/ScanStatusBadge";
import { SeverityCounts } from "@/components/scan/SeverityCounts";
import type { ScanSummary } from "@/lib/types";

const noop = () => () => {};
const browserZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
// The server does not know the viewer's zone, so it renders UTC; the browser re-renders in its own.
const serverZone = () => "UTC";

/** The viewer's IANA time zone ("UTC" while server rendering). */
export function useViewerTimeZone(): string {
  return useSyncExternalStore(noop, browserZone, serverZone);
}

/** Whole seconds between start and finish, or null while a scan has not finished. */
export function scanDurationSeconds(scan: Pick<ScanSummary, "started_at" | "finished_at">) {
  if (!scan.started_at || !scan.finished_at) return null;
  const ms = new Date(scan.finished_at).getTime() - new Date(scan.started_at).getTime();
  return Number.isFinite(ms) && ms >= 0 ? Math.round(ms / 1000) : null;
}

export function ScanHistory({
  projectId,
  scans,
  canScan,
  timeZone,
}: {
  projectId: string;
  scans: ScanSummary[];
  /** The project is verified and no scan is running. */
  canScan: boolean;
  /** Tests only: overrides the viewer's time zone. */
  timeZone?: string;
}) {
  const t = useTranslations("project");
  const tTrend = useTranslations("trend");
  const tCompare = useTranslations("compare");
  const format = useFormatter();
  const router = useRouter();
  const viewerZone = useViewerTimeZone();
  const zone = timeZone ?? viewerZone;

  if (scans.length === 0) {
    return (
      <div className="gh-card flex flex-col items-start gap-3 p-6">
        <p className="font-semibold">{t("noScansTitle")}</p>
        <p className="gh-muted text-sm">{t("noScansBody")}</p>
        <RescanButton projectId={projectId} disabled={!canScan} label={t("scanSite")} />
      </div>
    );
  }

  const formatDate = (value: string) =>
    format.dateTime(new Date(value), { dateStyle: "medium", timeStyle: "short", timeZone: zone });
  const formatDuration = (scan: ScanSummary) => {
    const total = scanDurationSeconds(scan);
    if (total === null) return t("noDuration");
    const minutes = Math.floor(total / 60);
    const seconds = total % 60;
    return minutes === 0
      ? t("durationSeconds", { seconds })
      : t("durationMinutes", { minutes, seconds });
  };
  // The oldest finished scan has nothing before it, so it gets no "Compare" link.
  const oldestDoneId = scans.filter((scan) => scan.status === "done").at(-1)?.id ?? null;
  const openReport = (event: MouseEvent<HTMLTableRowElement>, href: string) => {
    // Links and buttons inside the row keep their own behaviour.
    if ((event.target as HTMLElement).closest("a, button")) return;
    router.push(href);
  };

  return (
    <div className="gh-card overflow-x-auto">
      <table className="gh-table">
        <caption className="sr-only">{t("historyCaption")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("colDateZone", { zone })}</th>
            <th scope="col">{tTrend("colTrigger")}</th>
            <th scope="col">{t("colScore")}</th>
            <th scope="col">{t("colFindings")}</th>
            <th scope="col">{t("colStatus")}</th>
            <th scope="col">{t("colDuration")}</th>
            <th scope="col">
              <span className="sr-only">{t("colReport")}</span>
            </th>
            <th scope="col">
              <span className="sr-only">{tCompare("colCompare")}</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => {
            const href = `/account/scans/${encodeURIComponent(scan.id)}`;
            return (
              <tr
                key={scan.id}
                onClick={(event) => openReport(event, href)}
                className="cursor-pointer hover:bg-slate-50 dark:hover:bg-navy-900"
              >
                <td className="whitespace-nowrap">
                  <time dateTime={scan.created_at}>{formatDate(scan.created_at)}</time>
                </td>
                <td className="whitespace-nowrap">{tTrend(`trigger.${scan.trigger}`)}</td>
                <td className="tabular-nums">{scan.score ?? t("noScore")}</td>
                <td>
                  <SeverityCounts counts={scan.finding_counts} compact />
                </td>
                <td>
                  <ScanStatusBadge status={scan.status} />
                </td>
                <td className="whitespace-nowrap tabular-nums">{formatDuration(scan)}</td>
                <td>
                  <Link href={href} className="gh-link whitespace-nowrap">
                    {t("viewReport")}
                    <span className="sr-only"> {formatDate(scan.created_at)}</span>
                  </Link>
                </td>
                <td>
                  {scan.status === "done" && scan.id !== oldestDoneId ? (
                    <Link
                      href={`/account/projects/${encodeURIComponent(projectId)}/compare/${encodeURIComponent(scan.id)}`}
                      className="gh-link whitespace-nowrap"
                      aria-label={tCompare("historyLinkLabel", {
                        date: formatDate(scan.created_at),
                      })}
                    >
                      {tCompare("historyLink")}
                    </Link>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
