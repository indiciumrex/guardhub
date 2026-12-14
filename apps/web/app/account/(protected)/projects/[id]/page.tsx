/**
 * Project page: ownership verification (instructions + "Verify"), the automatic scan schedule
 * (§8.2), the score trend (§8.3), "Rescan", and the scan history (ScanHistory: local date and
 * time, trigger, score, counts, status, duration, report and compare links).
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { RescanButton, VerifyProjectButton } from "@/components/account/ProjectActions";
import { RemoveSite } from "@/components/account/RemoveSite";
import { ScheduleControl } from "@/components/account/ScheduleControl";
import {
  CustomerActiveTesting,
  type ActiveReadiness,
} from "@/components/customer/CustomerActiveTesting";
import { ScanHistory } from "@/components/account/ScanHistory";
import { ScoreTrendChart } from "@/components/account/ScoreTrendChart";
import { OwnershipInstructions } from "@/components/scan/OwnershipInstructions";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import { isScanActive, type Project, type ScanSummary, type TrendPoint } from "@/lib/types";

const TREND_LIMIT = 30;

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("project");
  return { title: t("metaTitle") };
}

export default async function ProjectPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const projectPath = `/projects/${encodeURIComponent(id)}`;
  const [project, scans, trend, active] = await loadProtected(() =>
    Promise.all([
      serverApiFetch<Project>(projectPath),
      serverApiFetch<ScanSummary[]>(`${projectPath}/scans`),
      serverApiFetch<TrendPoint[]>(`${projectPath}/trend`, { query: { limit: TREND_LIMIT } }),
      serverApiFetch<ActiveReadiness>(`${projectPath}/active`).catch(() => null),
    ]),
  );
  const tActive = await getTranslations("customerActive");
  const t = await getTranslations("project");
  const tGitHub = await getTranslations("github");
  const tSchedule = await getTranslations("schedule");
  const tTrend = await getTranslations("trend");
  const tRemove = await getTranslations("removeSite");
  const format = await getFormatter();
  const scanInProgress = scans.some((scan) => isScanActive(scan.status));
  const formatDate = (value: string) =>
    format.dateTime(new Date(value), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

  return (
    <div className="space-y-6">
      <header className="gh-area-band">
        <Link href="/account" className="gh-link text-sm">
          {t("back")}
        </Link>
        <h1 className="gh-h1 mt-2">{project.name}</h1>
        <p className="gh-muted mt-1 break-all">{project.target_url}</p>
      </header>

      <section aria-labelledby="ownership-heading" className="space-y-4">
        <h2 id="ownership-heading" className="text-xl font-semibold">
          {t("ownershipHeading")}
        </h2>
        {project.kind === "repo" ? (
          project.verified ? (
            <p className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-100">
              {project.ownership_verified_at
                ? tGitHub("repoConnectedOn", { date: formatDate(project.ownership_verified_at) })
                : tGitHub("repoConnected")}
            </p>
          ) : (
            <p className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-100">
              {tGitHub("repoAccessLost")}{" "}
              <Link href="/account#github" className="gh-link">
                {tGitHub("backToAccount")}
              </Link>
            </p>
          )
        ) : project.verified ? (
          <p className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-100">
            {project.ownership_verified_at
              ? t("verifiedOn", { date: formatDate(project.ownership_verified_at) })
              : t("verifiedPlain")}
          </p>
        ) : (
          <>
            <OwnershipInstructions
              token={project.verification.token}
              instructions={project.verification}
            />
            <VerifyProjectButton projectId={project.id} />
          </>
        )}
      </section>

      {active && project.kind !== "repo" ? (
        <section aria-labelledby="active-heading" className="gh-panel">
          <div className="gh-panel-head">
            <div>
              <h2 id="active-heading" className="text-base font-semibold">
                {tActive("title")}
              </h2>
              <p className="gh-muted mt-0.5 text-xs">{tActive("intro")}</p>
            </div>
          </div>
          <div className="gh-panel-body">
            <CustomerActiveTesting projectId={project.id} readiness={active} />
          </div>
        </section>
      ) : null}

      <section aria-labelledby="schedule-heading" className="space-y-4">
        <div>
          <h2 id="schedule-heading" className="text-xl font-semibold">
            {tSchedule("heading")}
          </h2>
          <p className="gh-muted mt-1 text-sm">{tSchedule("intro")}</p>
        </div>
        <ScheduleControl
          projectId={project.id}
          verified={project.verified}
          initial={{
            scan_frequency: project.scan_frequency,
            next_scan_at: project.next_scan_at,
            schedule_paused_reason: project.schedule_paused_reason,
          }}
        />
      </section>

      <section aria-labelledby="trend-heading" className="space-y-4">
        <div>
          <h2 id="trend-heading" className="text-xl font-semibold">
            {tTrend("heading")}
          </h2>
          <p className="gh-muted mt-1 text-sm">{tTrend("intro")}</p>
        </div>
        <ScoreTrendChart points={trend} />
      </section>

      <section aria-labelledby="history-heading" className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="history-heading" className="text-xl font-semibold">
            {t("historyHeading")}
          </h2>
          {scans.length > 0 ? (
            <RescanButton projectId={project.id} disabled={!project.verified || scanInProgress} />
          ) : null}
        </div>
        {!project.verified ? (
          <p className="gh-muted text-sm">
            {project.kind === "repo" ? tGitHub("repoAccessLost") : t("rescanNeedsVerification")}
          </p>
        ) : null}
        {scanInProgress ? <p className="gh-muted text-sm">{t("scanInProgress")}</p> : null}
        <ScanHistory
          projectId={project.id}
          scans={scans}
          canScan={project.verified && !scanInProgress}
        />
      </section>

      <section aria-labelledby="remove-heading" className="space-y-4">
        <h2 id="remove-heading" className="text-xl font-semibold">
          {tRemove("heading")}
        </h2>
        <RemoveSite
          projectId={project.id}
          siteName={project.name}
          scanInProgress={scanInProgress}
        />
      </section>
    </div>
  );
}
