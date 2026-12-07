/**
 * Audit & monitoring (§8.3, §9.1): the append-only audit log (actor, time, keyed IP hash,
 * action, target, before/after) with filters, next to system health (components, module error
 * rates, queue, scanners) and recent errors (GuardHub's own records, plus Sentry when a read-only
 * token is configured).
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { AnomalyStatusCard } from "@/components/admin/AnomalyStatusCard";
import { ErrorList } from "@/components/admin/ErrorList";
import { Card, HashId, KV, PageHeader, Section, StatusBadge, pct } from "@/components/admin/Stat";
import { ButtonLink } from "@/components/ui/Button";
import { DataTable } from "@/components/ui/DataTable";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { AuditDetail, Monitoring } from "@/lib/admin-types";
import type { AnomalyStatus } from "@/lib/anomaly-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.nav");
  return { title: t("audit") };
}

const SAFE = /^[\w.:@-]{1,128}$/;

export default async function AdminAuditPage({
  searchParams,
}: {
  searchParams: Promise<{ action?: string; actor?: string; target?: string; page?: string }>;
}) {
  const sp = await searchParams;
  const pick = (v?: string) => (v && SAFE.test(v) ? v : undefined);
  const action = pick(sp.action);
  const actor = pick(sp.actor);
  const target = pick(sp.target);
  const page = Math.max(0, Number.parseInt(sp.page ?? "0", 10) || 0);
  const [rows, mon, anomaly] = await loadProtected(() =>
    Promise.all([
      serverApiFetch<AuditDetail[]>("/admin/audit", {
        query: { action, actor, target, limit: 100, offset: page * 100 },
      }),
      serverApiFetch<Monitoring>("/admin/monitoring").catch(() => null),
      serverApiFetch<AnomalyStatus>("/admin/anomaly/status").catch(() => null),
    ]),
  );
  const t = await getTranslations("adminCenter.audit");
  const tc = await getTranslations("adminCenter.common");
  const tl = await getTranslations("adminCenter.lists.audit");
  const tHealth = await getTranslations("health");
  const tConsole = await getTranslations("adminCenter.console");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" })
      : "-";
  const healthLabel = (s: string) => (tHealth.has(s) ? tHealth(s) : s);
  const query = (extra: Record<string, string>) =>
    `/admin/audit?${new URLSearchParams({
      ...(action ? { action } : {}),
      ...(actor ? { actor } : {}),
      ...(target ? { target } : {}),
      ...extra,
    })}`;

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      {mon ? (
        <Section id="mon-h" title={t("monitoringHeading")}>
          <div className="grid gap-4 lg:grid-cols-3">
            <Card id="system-h" title={t("system")} intro={t("systemIntro")}>
              <KV
                rows={[
                  { key: "overall", label: t("overall"), value: healthLabel(mon.health.status) },
                  ...Object.entries(mon.health.components).map(([k, v]) => ({
                    key: k,
                    label: tc.has(`component.${k}`) ? tc(`component.${k}`) : k,
                    value: healthLabel(v),
                  })),
                  { key: "lag", label: tc("queue.lag"), value: mon.queue.lag ?? "-" },
                  { key: "pending", label: tc("queue.pending"), value: mon.queue.pending ?? "-" },
                ]}
              />
              <h4 className="mt-4 text-sm font-semibold">{t("scanners")}</h4>
              <ul className="mt-1 space-y-1 text-xs">
                {mon.scanners.length === 0 ? (
                  <li className="gh-muted">{t("noScanners")}</li>
                ) : (
                  mon.scanners.map((s) => (
                    <li key={s.consumer}>
                      <span className="font-mono">{s.consumer}</span> ·{" "}
                      <HashId value={s.version} chars={12} /> ·{" "}
                      {t("scannerLimits", {
                        rps: s.host_rps,
                        budget: s.max_requests_per_scan,
                        workers: s.workers,
                      })}{" "}
                      ·{" "}
                      {s.active_enabled ? (
                        <StatusBadge tone="warn">{t("activeOn")}</StatusBadge>
                      ) : (
                        <StatusBadge tone="locked">{t("activeOff")}</StatusBadge>
                      )}
                    </li>
                  ))
                )}
              </ul>
            </Card>
            <Card
              id="module-health-h"
              title={t("moduleHealth")}
              intro={t("moduleHealthIntro")}
              bodyClassName="overflow-x-auto"
            >
              <table className="gh-table-admin">
                <caption className="sr-only">{t("moduleHealth")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{tc("module")}</th>
                    <th scope="col">{t("status")}</th>
                    <th scope="col">{t("errorRate")}</th>
                  </tr>
                </thead>
                <tbody>
                  {mon.components.map((c) => (
                    <tr key={c.module_key}>
                      <th scope="row" className="font-mono text-xs font-normal">
                        {c.module_key}
                      </th>
                      <td>{healthLabel(c.status)}</td>
                      <td className="tabular-nums">{pct(c.error_rate)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
            <div className="min-w-0 space-y-2">
              <h3 className="gh-h3">{t("errors")}</h3>
              <ErrorList
                items={[...mon.sentry.issues, ...mon.recent_errors].slice(0, 20)}
                when={when}
                none={tc("none")}
              />
              <p className="gh-muted text-xs">
                {mon.sentry.configured
                  ? mon.sentry.error
                    ? t("sentryUnavailable")
                    : t("sentryOn")
                  : t("sentryOff")}
              </p>
            </div>
          </div>
        </Section>
      ) : null}

      {anomaly ? <AnomalyStatusCard status={anomaly} /> : null}

      <Section id="audit-h" title={t("logHeading")} intro={t("logIntro")}>
        <form method="get" className="gh-panel flex flex-wrap items-end gap-3 px-4 py-3 text-sm">
          <div>
            <label htmlFor="a-action" className="gh-label">
              {t("actionFilter")}
            </label>
            <input
              id="a-action"
              name="action"
              defaultValue={action ?? ""}
              placeholder="module."
              className="gh-input font-mono"
            />
          </div>
          <div>
            <label htmlFor="a-actor" className="gh-label">
              {t("actorFilter")}
            </label>
            <input
              id="a-actor"
              name="actor"
              defaultValue={actor ?? ""}
              className="gh-input font-mono"
            />
          </div>
          <div>
            <label htmlFor="a-target" className="gh-label">
              {t("targetFilter")}
            </label>
            <input
              id="a-target"
              name="target"
              defaultValue={target ?? ""}
              className="gh-input font-mono"
            />
          </div>
          <button type="submit" className="gh-btn gh-btn-secondary">
            {t("apply")}
          </button>
          <Link href="/admin/audit" className="gh-link self-center">
            {t("clear")}
          </Link>
        </form>
        <DataTable
          caption={t("logHeading")}
          tableClassName="min-w-[56rem]"
          search={{ label: tl("search"), placeholder: tl("placeholder") }}
          columns={[
            {
              key: "time",
              header: t("colTime"),
              sortable: true,
              className: "text-xs whitespace-nowrap",
            },
            { key: "actor", header: t("colActor"), sortable: true, className: "text-xs break-all" },
            {
              key: "action",
              header: t("colAction"),
              sortable: true,
              className: "font-mono text-xs",
            },
            { key: "target", header: t("colTarget"), className: "text-xs" },
            { key: "changes", header: t("colChanges"), className: "text-xs" },
            { key: "ip", header: t("colIp"), className: "text-xs" },
          ]}
          rows={rows.map((r) => ({
            id: String(r.id),
            search: [r.action, r.actor, r.actor_email, r.target, ...Object.keys(r.changes)]
              .filter(Boolean)
              .join(" "),
            sort: { time: r.at, actor: r.actor_email ?? r.actor, action: r.action },
            cells: {
              time: when(r.at),
              actor: (
                <>
                  {r.actor_email ?? r.actor}
                  {r.actor_email ? (
                    <span className="gh-muted block">
                      <HashId value={r.actor} chars={14} />
                    </span>
                  ) : null}
                </>
              ),
              action: r.action,
              target: r.target ? <HashId value={r.target} chars={12} /> : "-",
              changes:
                Object.keys(r.changes).length === 0 ? (
                  "-"
                ) : (
                  <dl>
                    {Object.entries(r.changes).map(([k, v]) => (
                      <div key={k}>
                        <dt className="gh-muted inline">{k}: </dt>
                        <dd className="inline font-mono break-all">{v}</dd>
                      </div>
                    ))}
                  </dl>
                ),
              ip: <HashId value={r.ip_hash} />,
            },
          }))}
          empty={{
            title: tl("emptyTitle"),
            body: tl("emptyBody"),
            action:
              action || actor || target ? (
                <ButtonLink href="/admin/audit" variant="primary" size="sm">
                  {t("clear")}
                </ButtonLink>
              ) : undefined,
          }}
        />
        <p className="gh-muted text-xs">{t("ipNote")}</p>
        <nav aria-label={t("pagination")} className="flex gap-4 text-sm">
          {page > 0 ? (
            <Link className="gh-link" href={query({ page: String(page - 1) })}>
              {tc("previous")}
            </Link>
          ) : null}
          {rows.length === 100 ? (
            <Link className="gh-link" href={query({ page: String(page + 1) })}>
              {tc("next")}
            </Link>
          ) : null}
        </nav>
      </Section>
    </>
  );
}
