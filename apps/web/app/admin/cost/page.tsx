/**
 * Cost & resources (docs/admin/cost.md, GUARDHUB_STANDARDS §19): scans, scan time, requests,
 * findings and failures per customer, per module and in total over 7, 30 or 90 days, from what
 * GuardHub already records. A figure that is not recorded says so; it is never estimated. Money
 * appears only when an admin has set unit prices, and it is an internal resource estimate, never
 * customer billing. Customer e-mail addresses and sites are masked, as in the reports.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { CostPricesEditor } from "@/components/admin/CostPrices";
import { HashId, PageHeader, Panel, Section, Stat } from "@/components/admin/Stat";
import { Alert } from "@/components/ui/Alert";
import { DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { ConsoleMe } from "@/lib/admin-types";
import {
  COST_DAYS,
  durationParts,
  type CostEstimate,
  type CostTenant,
  type CostView,
} from "@/lib/cost-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.cost");
  return { title: t("title") };
}

type Search = Promise<{ days?: string }>;

export default async function AdminCostPage({ searchParams }: { searchParams: Search }) {
  const sp = await searchParams;
  const days = (COST_DAYS as readonly number[]).includes(Number(sp.days)) ? Number(sp.days) : 30;
  const [viewR, meR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<CostView>("/admin/cost", { query: { days } }),
      serverApiFetch<ConsoleMe>("/admin/me"),
    ]),
  );
  const view = viewR.status === "fulfilled" ? viewR.value : null;
  const perms = new Set(meR.status === "fulfilled" ? meR.value.permissions : []);
  const t = await getTranslations("adminCenter.cost");
  const tc = await getTranslations("adminCenter.common");
  const tConsole = await getTranslations("adminCenter.console");
  const format = await getFormatter();

  const num = (n: number) => format.number(n);
  const dur = (s: number | null | undefined) => {
    if (s === null || s === undefined) return "-";
    const [value, unit] = durationParts(s);
    return format.number(value, { style: "unit", unit, unitDisplay: "short" });
  };
  const when = (v: string) =>
    format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
  const requests = (n: number | null) =>
    n === null ? <span className="gh-muted">{t("notRecorded")}</span> : num(n);
  const money = (e: CostEstimate | null) =>
    e === null ? (
      <span className="gh-muted">-</span>
    ) : (
      <span title={t("estimateTitle")}>
        ≈ {e.total} {e.currency}
      </span>
    );
  const account = (kind: CostTenant["kind"], userId: string | null, label: string) =>
    kind === "customer" && userId ? (
      <Link href={`/admin/customers/${encodeURIComponent(userId)}`} className="gh-link">
        {label || t("kind.customer")}
      </Link>
    ) : kind === "admin" ? (
      <span>
        {label} <span className="gh-muted text-xs">({t("kind.admin")})</span>
      </span>
    ) : (
      <span className="gh-muted">{t("kind.anonymous")}</span>
    );
  const pill = (active: boolean) =>
    `inline-flex min-h-9 items-center rounded-full border px-3 text-sm font-semibold ${
      active
        ? "border-navy-900 bg-navy-900 text-white dark:border-teal-300 dark:bg-teal-300 dark:text-navy-950"
        : "border-slate-300 hover:bg-slate-100 dark:border-navy-700 dark:hover:bg-navy-800"
    }`;

  const totals = view?.totals;
  const empty = view !== null && view.totals.scans === 0;

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Alert tone="info" label={t("notBillingLabel")}>
        {t("notBilling")}
      </Alert>

      <nav aria-label={t("daysLabel")}>
        <ul className="flex flex-wrap gap-2">
          {COST_DAYS.map((d) => (
            <li key={d}>
              <Link
                href={`/admin/cost?days=${d}`}
                aria-current={d === days ? "page" : undefined}
                className={pill(d === days)}
              >
                {t("days", { days: d })}
              </Link>
            </li>
          ))}
        </ul>
      </nav>

      {view === null || totals === undefined ? (
        <p className="gh-muted text-sm">{tc("unavailable")}</p>
      ) : (
        <>
          <Section id="cost-totals-h" title={t("totalsHeading")} intro={t("totalsIntro", { days })}>
            <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Stat label={t("tile.scans")} value={num(totals.scans)} />
              <Stat
                label={t("tile.scanTime")}
                value={dur(totals.duration_total_seconds)}
                hint={t("tile.scanTimeHint", { timed: totals.timed_scans })}
              />
              <Stat
                label={t("tile.p50p95")}
                value={`${dur(totals.duration_p50_seconds)} / ${dur(totals.duration_p95_seconds)}`}
                hint={t("tile.queueWait", {
                  p50: dur(totals.queue_wait_p50_seconds),
                  p95: dur(totals.queue_wait_p95_seconds),
                })}
              />
              <Stat
                label={t("tile.failures")}
                tone={totals.failed + totals.timed_out > 0 ? "warn" : undefined}
                value={num(totals.failed + totals.timed_out)}
                hint={t("tile.failuresHint", {
                  failed: totals.failed,
                  timedOut: totals.timed_out,
                  cancelled: totals.cancelled,
                })}
              />
              <Stat
                label={t("tile.requests")}
                value={requests(totals.requests_sent)}
                hint={t("tile.requestsHint", {
                  logged: totals.request_logged_scans,
                  active: totals.active_scans,
                })}
              />
              <Stat label={t("tile.findings")} value={num(totals.findings)} />
              <Stat
                label={t("tile.estimate")}
                value={
                  totals.estimate ? (
                    money(totals.estimate)
                  ) : (
                    <span className="text-base">{t("noPrices")}</span>
                  )
                }
                hint={totals.estimate ? t("estimateTitle") : t("noPricesHint")}
              />
            </dl>
            <ul className="gh-muted list-disc space-y-1 ps-5 text-xs">
              <li>{t("noteRequests", { days: view.request_log_retention_days })}</li>
              <li>{t("noteDuration")}</li>
              {view.truncated ? <li>{t("truncated")}</li> : null}
            </ul>
          </Section>

          {empty ? (
            <EmptyState title={t("emptyTitle")} body={t("emptyBody")} />
          ) : (
            <>
              <Section id="cost-tenants-h" title={t("tenantsHeading")} intro={t("tenantsIntro")}>
                <DataTable
                  caption={t("tenantsHeading")}
                  tableClassName="min-w-[56rem]"
                  columns={[
                    { key: "account", header: t("col.account"), rowHeader: true },
                    {
                      key: "scans",
                      header: t("col.scans"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "failures",
                      header: t("col.failures"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "time",
                      header: t("col.scanTime"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    { key: "p50", header: t("col.p50"), className: "tabular-nums" },
                    { key: "p95", header: t("col.p95"), className: "tabular-nums" },
                    {
                      key: "requests",
                      header: t("col.requests"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "findings",
                      header: t("col.findings"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    { key: "estimate", header: t("col.estimate"), className: "tabular-nums" },
                  ]}
                  rows={view.tenants.map((row) => ({
                    id: row.user_id ?? "anonymous",
                    search: row.label,
                    sort: {
                      scans: row.usage.scans,
                      failures: row.usage.failed + row.usage.timed_out,
                      time: row.usage.duration_total_seconds,
                      requests: row.usage.requests_sent,
                      findings: row.usage.findings,
                    },
                    cells: {
                      account: account(row.kind, row.user_id, row.label),
                      scans: num(row.usage.scans),
                      failures: `${num(row.usage.failed)} / ${num(row.usage.timed_out)}`,
                      time: dur(row.usage.duration_total_seconds),
                      p50: dur(row.usage.duration_p50_seconds),
                      p95: dur(row.usage.duration_p95_seconds),
                      requests: requests(row.usage.requests_sent),
                      findings: num(row.usage.findings),
                      estimate: money(row.usage.estimate),
                    },
                  }))}
                  empty={{ title: t("emptyTitle"), body: "" }}
                />
                {view.tenants_truncated ? (
                  <p className="gh-muted text-xs">{t("tenantsTruncated")}</p>
                ) : null}
              </Section>

              <Section id="cost-modules-h" title={t("modulesHeading")} intro={t("modulesIntro")}>
                <DataTable
                  caption={t("modulesHeading")}
                  columns={[
                    { key: "check", header: t("col.check"), rowHeader: true, sortable: true },
                    {
                      key: "runs",
                      header: t("col.runs"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "cnr",
                      header: t("col.couldNotRun"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "findings",
                      header: t("col.findings"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                    {
                      key: "requests",
                      header: t("col.requests"),
                      sortable: true,
                      className: "tabular-nums",
                    },
                  ]}
                  rows={view.modules.map((m) => ({
                    id: m.check_id,
                    search: m.check_id,
                    sort: {
                      check: m.check_id,
                      runs: m.runs,
                      cnr: m.could_not_run,
                      findings: m.findings,
                      requests: m.requests_sent,
                    },
                    cells: {
                      check: (
                        <>
                          <span className="font-mono text-xs">{m.check_id}</span>
                          {m.active ? (
                            <span className="gh-muted block text-xs">{t("activeCheck")}</span>
                          ) : null}
                        </>
                      ),
                      runs: num(m.runs),
                      cnr: num(m.could_not_run),
                      findings: num(m.findings),
                      requests: requests(m.requests_sent),
                    },
                  }))}
                  empty={{ title: t("emptyTitle"), body: "" }}
                />
                <p className="gh-muted text-xs">{t("modulesTiming")}</p>
              </Section>

              <Section id="cost-top-h" title={t("topHeading")} intro={t("topIntro")}>
                <DataTable
                  caption={t("topHeading")}
                  tableClassName="min-w-[56rem]"
                  columns={[
                    { key: "scan", header: t("col.scan"), rowHeader: true },
                    { key: "account", header: t("col.account") },
                    { key: "target", header: t("col.target") },
                    { key: "outcome", header: t("col.outcome") },
                    { key: "duration", header: t("col.duration"), className: "tabular-nums" },
                    { key: "checks", header: t("col.checks"), className: "tabular-nums" },
                    { key: "findings", header: t("col.findings"), className: "tabular-nums" },
                    { key: "requests", header: t("col.requests"), className: "tabular-nums" },
                  ]}
                  rows={view.top_scans.map((s) => ({
                    id: s.scan_id,
                    cells: {
                      scan: (
                        <>
                          <Link
                            href={`/admin/scans/${encodeURIComponent(s.scan_id)}`}
                            className="gh-link"
                          >
                            <HashId value={s.scan_id} />
                          </Link>
                          <span className="gh-muted block text-xs">{when(s.created_at)}</span>
                        </>
                      ),
                      account: account(s.tenant_kind, s.user_id, s.tenant_label),
                      target: <span className="font-mono text-xs">{s.target}</span>,
                      outcome: t(`outcome.${s.outcome}`),
                      duration: dur(s.duration_seconds),
                      checks: num(s.checks),
                      findings: num(s.findings),
                      requests: requests(s.requests_sent),
                    },
                  }))}
                  empty={{ title: t("topEmpty"), body: "" }}
                />
              </Section>
            </>
          )}

          <Panel id="cost-prices-h" title={t("prices.heading")} intro={t("prices.intro")}>
            <p className="gh-muted mb-3 text-xs">
              {view.prices.any_set && view.prices.updated_at
                ? t("prices.lastChanged", {
                    when: when(view.prices.updated_at),
                    who: view.prices.updated_by ?? "-",
                  })
                : t("noPrices")}
            </p>
            <CostPricesEditor prices={view.prices} canEdit={perms.has("config.manage")} />
          </Panel>
        </>
      )}
    </>
  );
}
