/**
 * Scan orchestration (§8.3): the scan lifecycle (queued, running, completed, failed, timed out,
 * cancelled) with cancel / run again, each scan's ownership proof (§9.2), the active-testing
 * state (Phase 4B: founder approval, scanner switch, kill switch, modules), the kill switch, the
 * rate limits the scanners run with, and the queue backlog (backpressure).
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { KillSwitch } from "@/components/admin/KillSwitch";
import { OwnerActiveScan } from "@/components/admin/OwnerActiveScan";
import { ScanActions } from "@/components/admin/ScanActions";
import {
  Card,
  HashId,
  KV,
  PageHeader,
  Panel,
  Section,
  Stat,
  StatusBadge,
  type Tone,
} from "@/components/admin/Stat";
import { ButtonLink } from "@/components/ui/Button";
import { DataTable } from "@/components/ui/DataTable";
import { Tabs } from "@/components/ui/Tabs";
import { ADMIN_NEW_SCAN_HREF } from "@/lib/admin-links";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import {
  LIFECYCLES,
  type AdminScan,
  type Lifecycle,
  type Orchestration,
  type OwnerScanReadiness,
} from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.nav");
  return { title: t("scans") };
}

const lifecycleTone: Record<Lifecycle, Tone> = {
  queued: "neutral",
  running: "info",
  completed: "ok",
  failed: "crit",
  timed_out: "crit",
  cancelled: "warn",
};

export default async function ScanOrchestrationPage({
  searchParams,
}: {
  searchParams: Promise<{ stage?: string; page?: string }>;
}) {
  const sp = await searchParams;
  const stage = LIFECYCLES.includes(sp.stage as Lifecycle) ? (sp.stage as Lifecycle) : undefined;
  const page = Math.max(0, Number.parseInt(sp.page ?? "0", 10) || 0);
  const [orch, scans, owner] = await loadProtected(() =>
    Promise.all([
      serverApiFetch<Orchestration>("/admin/orchestration"),
      serverApiFetch<AdminScan[]>("/admin/scans/detailed", {
        query: { stage, limit: 50, offset: page * 50 },
      }),
      serverApiFetch<OwnerScanReadiness>("/admin/active/owner-scan"),
    ]),
  );
  const t = await getTranslations("adminCenter.scans");
  const tc = await getTranslations("adminCenter.common");
  const tl = await getTranslations("adminCenter.lists.scans");
  const tq = await getTranslations("adminCenter.consoleBar");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "short", timeZone: "UTC" })
      : "-";
  const a = orch.active;
  const tConsole = await getTranslations("adminCenter.console");
  const tSafety = await getTranslations("adminCenter.safety");
  const lock = (on: boolean) => (
    <StatusBadge tone={on ? "warn" : "locked"}>{on ? tc("on") : tc("off")}</StatusBadge>
  );

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Section id="active-h" title={t("activeHeading")} intro={t("activeIntro")}>
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            id="effective-h"
            emphasis={a.effective === "on" ? "warn" : "locked"}
            title={t("effective")}
            intro={t("effectiveIntro")}
            actions={
              <StatusBadge size="lg" tone={a.effective === "on" ? "warn" : "ok"}>
                {a.effective === "on" ? tc("on") : tc("off")}
              </StatusBadge>
            }
          >
            <KV
              rows={[
                { label: t("approved"), value: lock(a.approved) },
                {
                  label: t("scannerSwitch"),
                  value:
                    a.scanner_switch === "unknown" ? (
                      <StatusBadge tone="neutral">{tc("unknown")}</StatusBadge>
                    ) : (
                      lock(a.scanner_switch === "on")
                    ),
                },
                {
                  label: t("modulesOn"),
                  value: a.modules_on.length ? (
                    <span className="font-mono text-xs">{a.modules_on.join(", ")}</span>
                  ) : (
                    <StatusBadge tone="locked">{tSafety("modulesOn", { count: 0 })}</StatusBadge>
                  ),
                },
                { label: t("oob"), value: lock(a.oob_configured) },
                {
                  label: t("globalKill"),
                  value: (
                    <StatusBadge tone={a.global_kill ? "locked" : "neutral"}>
                      {a.global_kill ? t("killEngaged") : t("killReleased")}
                    </StatusBadge>
                  ),
                },
              ]}
            />
            <p className="gh-muted mt-3 text-xs">{t("effectiveRule")}</p>
          </Panel>
          <Panel id="kill-h" emphasis="crit" title={t("killHeading")} intro={t("killIntro")}>
            <KillSwitch engaged={a.global_kill} />
          </Panel>
        </div>
        <div id="owner-scan">
          <Panel id="owner-h" emphasis="locked" title={t("ownerHeading")} intro={t("ownerIntro")}>
            <OwnerActiveScan readiness={owner} />
          </Panel>
        </div>
      </Section>

      <Section id="limits-h" title={t("limitsHeading")} intro={t("limitsIntro")}>
        <div className="grid gap-4 md:grid-cols-3">
          <Card id="passive-limits-h" title={t("passiveLimits")} intro={t("passiveLimitsIntro")}>
            {orch.passive_limits ? (
              <KV
                rows={Object.entries(orch.passive_limits).map(([k, v]) => ({
                  key: k,
                  label: tc.has(`limit.${k}`) ? tc(`limit.${k}`) : k,
                  value: <span className="tabular-nums">{v}</span>,
                }))}
              />
            ) : (
              <p className="gh-muted text-sm">{t("noScannerReport")}</p>
            )}
          </Card>
          <Card id="active-limits-h" title={t("activeLimits")} intro={t("activeLimitsIntro")}>
            <KV
              rows={Object.entries(orch.active_limits).map(([k, v]) => ({
                key: k,
                label: tc.has(`limit.${k}`) ? tc(`limit.${k}`) : k,
                value: <span className="tabular-nums">{v}</span>,
              }))}
            />
          </Card>
          <Card id="backpressure-h" title={t("backpressure")} intro={t("backpressureIntro")}>
            {orch.queue.available ? (
              <KV
                rows={[
                  { label: tc("queue.lag"), value: orch.queue.lag ?? "-" },
                  { label: tc("queue.pending"), value: orch.queue.pending ?? "-" },
                  { label: tc("queue.consumers"), value: orch.queue.consumers ?? "-" },
                  { label: tc("queue.scanners"), value: orch.scanners.length },
                ]}
              />
            ) : (
              <p className="gh-muted text-sm">{tc("unavailable")}</p>
            )}
          </Card>
        </div>
      </Section>

      <Section id="lifecycle-h" title={t("lifecycleHeading")}>
        <dl className="grid grid-cols-3 gap-3 sm:grid-cols-6">
          {LIFECYCLES.map((l) => (
            <Stat
              key={l}
              label={tc(`lifecycle.${l}`)}
              value={orch.counts[l === "completed" ? "completed" : l]}
            />
          ))}
        </dl>
        <Tabs
          label={t("filterLabel")}
          current={stage ?? "all"}
          items={[undefined, ...LIFECYCLES].map((l) => ({
            key: l ?? "all",
            href: l ? `/admin/scans?stage=${l}` : "/admin/scans",
            label: l ? tc(`lifecycle.${l}`) : tc("all"),
          }))}
        />
        <DataTable
          caption={t("lifecycleHeading")}
          tableClassName="min-w-[56rem]"
          search={{ label: tl("search"), placeholder: tl("placeholder") }}
          filters={[
            {
              key: "proof",
              label: tl("filterProof"),
              options: [
                { value: "verified", label: tl("proofVerified") },
                { value: "unverified", label: tl("proofUnverified") },
                { value: "none", label: t("proof.none") },
              ],
            },
            {
              key: "trigger",
              label: tl("filterTrigger"),
              options: [...new Set(scans.map((s) => s.trigger))].map((tr) => ({
                value: tr,
                label: t.has(`trigger.${tr}`) ? t(`trigger.${tr}`) : tr,
              })),
            },
          ]}
          columns={[
            { key: "target", header: t("colTarget"), sortable: true },
            { key: "lifecycle", header: t("colLifecycle"), sortable: true },
            { key: "proof", header: t("colProof") },
            { key: "times", header: t("colTimes"), sortable: true },
            { key: "checks", header: t("colChecks"), sortable: true },
            { key: "actions", header: t("colActions") },
          ]}
          rows={scans.map((s) => ({
            id: s.id,
            search: [s.target_url, s.project_name, s.owner_email, s.id].filter(Boolean).join(" "),
            filter: {
              proof:
                s.ownership.kind === "none"
                  ? "none"
                  : s.ownership.verified_at
                    ? "verified"
                    : "unverified",
              trigger: s.trigger,
            },
            sort: {
              target: s.target_url,
              lifecycle: tc(`lifecycle.${s.lifecycle}`),
              times: s.created_at,
              checks: s.checks,
            },
            cells: {
              target: (
                <>
                  <span className="font-medium break-all">{s.target_url}</span>
                  <span className="gh-muted block text-xs">
                    {s.project_name ?? t("anonymous")}
                    {s.owner_email ? ` · ${s.owner_email}` : ""} · {t(`trigger.${s.trigger}`)}
                  </span>
                  <span className="mt-1 flex items-center gap-2 text-xs">
                    <HashId value={s.id} />
                    <Link href={`/admin/scans/${s.id}`} className="gh-link">
                      {t("details")}
                    </Link>
                  </span>
                </>
              ),
              lifecycle: (
                <>
                  <StatusBadge tone={lifecycleTone[s.lifecycle]}>
                    {tc(`lifecycle.${s.lifecycle}`)}
                  </StatusBadge>
                  {s.error && s.lifecycle === "failed" ? (
                    <span className="gh-muted block font-mono text-xs">{s.error}</span>
                  ) : null}
                  {s.score !== null ? (
                    <span className="gh-muted block text-xs">{t("score", { score: s.score })}</span>
                  ) : null}
                </>
              ),
              proof: (
                <span className="text-xs">
                  {s.ownership.kind === "none" ? (
                    <StatusBadge tone="crit">{t("proof.none")}</StatusBadge>
                  ) : (
                    <>
                      <StatusBadge tone={s.ownership.verified_at ? "ok" : "crit"}>
                        {t(`proof.${s.ownership.kind}`)}
                      </StatusBadge>
                      <span className="gh-muted block">
                        {s.ownership.method ? t(`method.${s.ownership.method}`) : "-"} ·{" "}
                        {when(s.ownership.verified_at)}
                      </span>
                    </>
                  )}
                </span>
              ),
              times: (
                <span className="text-xs whitespace-nowrap">
                  {when(s.created_at)}
                  <span className="gh-muted block">
                    {s.duration_seconds !== null
                      ? t("duration", { seconds: s.duration_seconds })
                      : "-"}
                  </span>
                </span>
              ),
              checks: (
                <span className="text-xs tabular-nums">
                  {s.checks}
                  {s.failed_checks.length ? (
                    <span className="block text-red-800 dark:text-red-200">
                      {t("checksFailed", { count: s.failed_checks.length })}
                    </span>
                  ) : null}
                </span>
              ),
              actions: <ScanActions scan={s} />,
            },
          }))}
          empty={{
            title: tl("emptyTitle"),
            body: tl("emptyBody"),
            action: (
              <ButtonLink href={ADMIN_NEW_SCAN_HREF} variant="primary" size="sm">
                {tq("newScan")}
              </ButtonLink>
            ),
          }}
        />
        <nav aria-label={t("pagination")} className="flex gap-4 text-sm">
          {page > 0 ? (
            <Link
              className="gh-link"
              href={`/admin/scans?${new URLSearchParams({ ...(stage ? { stage } : {}), page: String(page - 1) })}`}
            >
              {tc("previous")}
            </Link>
          ) : null}
          {scans.length === 50 ? (
            <Link
              className="gh-link"
              href={`/admin/scans?${new URLSearchParams({ ...(stage ? { stage } : {}), page: String(page + 1) })}`}
            >
              {tc("next")}
            </Link>
          ) : null}
        </nav>
      </Section>
    </>
  );
}
