/**
 * The top of the admin dashboard (read-only): four key figures, the latest scans, open findings by
 * severity and the system's state. Everything comes from the existing admin endpoints; a source
 * that fails, or that this admin may not read, shows "unavailable" instead of a zero.
 */
import type { ReactNode } from "react";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { gateSummary } from "@/components/admin/SafetyStatus";
import { KV, Section, StatusBadge, type Tone } from "@/components/admin/Stat";
import { SeverityIcon } from "@/components/scan/SeverityBadge";
import type {
  AdminScan,
  CenterModule,
  CustomerRow,
  Lifecycle,
  ModuleStatusView,
  Overview,
  SiteRow,
} from "@/lib/admin-types";
import type { Severity } from "@/lib/types";

const TINT = {
  blue: "border-[#dbe6ff] bg-brand-soft dark:border-blue-900 dark:bg-blue-950/50",
  red: "border-red-200 bg-red-50 dark:border-red-900 dark:bg-red-950/50",
  green: "border-green-200 bg-green-50 dark:border-green-900 dark:bg-green-950/50",
  slate: "border-slate-200 bg-slate-100 dark:border-navy-700 dark:bg-navy-900",
} as const;

export function KpiTile({
  tint,
  label,
  value,
  hint,
  href,
}: {
  tint: keyof typeof TINT;
  label: string;
  value: number | null;
  hint: string;
  href: string;
}) {
  return (
    <li
      className={`relative rounded-2xl border p-5 transition-shadow hover:shadow-md ${TINT[tint]}`}
    >
      <Link href={href} className="text-sm font-medium after:absolute after:inset-0">
        {label}
      </Link>
      <p className="mt-1 text-3xl font-extrabold tracking-tight tabular-nums">{value ?? "-"}</p>
      <p className="mt-1 text-xs text-slate-700 dark:text-slate-300">{hint}</p>
    </li>
  );
}

const HEAD = {
  blue: "bg-brand-soft dark:bg-blue-950/50",
  orange: "bg-orange-50 dark:bg-orange-950/40",
  green: "bg-green-50 dark:bg-green-950/50",
} as const;

function TintedCard({
  id,
  title,
  tint,
  href,
  link,
  children,
}: {
  id: string;
  title: string;
  tint: keyof typeof HEAD;
  href: string;
  link: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="gh-panel min-w-0 overflow-hidden">
      <div
        className={`flex items-center justify-between gap-3 border-b border-slate-200 px-5 py-3.5 dark:border-navy-800 ${HEAD[tint]}`}
      >
        <h2 id={id} className="gh-h3">
          {title}
        </h2>
        <Link href={href} className="gh-link shrink-0 text-sm">
          {link}
        </Link>
      </div>
      {children}
    </section>
  );
}

const lifecycleTone: Record<Lifecycle, Tone> = {
  queued: "neutral",
  running: "info",
  completed: "ok",
  failed: "crit",
  timed_out: "warn",
  cancelled: "neutral",
};

const BARS: [Severity, string][] = [
  ["critical", "bg-sev-critical"],
  ["high", "bg-sev-high"],
  ["medium", "bg-sev-medium"],
  ["low", "bg-sev-low"],
  ["info", "bg-slate-400"],
];

export async function Dashboard({
  overview,
  scans,
  customers,
  sites,
  modules,
  moduleStatus,
}: {
  overview: Overview | null;
  scans: AdminScan[] | null;
  customers: CustomerRow[] | null;
  sites: SiteRow[] | null;
  modules: CenterModule[] | null;
  moduleStatus: ModuleStatusView | null;
}) {
  const t = await getTranslations("adminShell.dashboard");
  const tc = await getTranslations("adminCenter.common");
  const tSev = await getTranslations("severity");
  const tp = await getTranslations("billing.plan");
  const tHealth = await getTranslations("health");
  const format = await getFormatter();
  const none = (
    <p role="status" className="gh-muted px-5 py-4 text-sm">
      {tc("unavailable")}
    </p>
  );
  const f = overview?.findings;
  const plans = new Map(customers?.map((c) => [c.email, c.plan]));
  const top = f ? Math.max(1, ...BARS.map(([s]) => f[s])) : 1;
  const migration = moduleStatus?.changelog.find((c) => c.source === "migration");
  const checks = modules?.filter((m) => m.is_check) ?? null;
  const health = overview?.health.status;

  return (
    <Section id="glance-h" title={t("title")}>
      <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile
          tint="blue"
          label={t("scans24h")}
          value={overview?.scans.last_24h ?? null}
          hint={
            overview
              ? t("scansHint", { running: overview.scans.running, queued: overview.scans.queued })
              : tc("unavailable")
          }
          href="/admin/scans#lifecycle-h"
        />
        <KpiTile
          tint="red"
          label={t("urgent")}
          value={f ? f.critical + f.high : null}
          hint={f ? t("urgentHint", { critical: f.critical, high: f.high }) : tc("unavailable")}
          href="/admin/findings?severity=critical"
        />
        <KpiTile
          tint="green"
          label={t("verifiedSites")}
          value={sites ? sites.filter((s) => s.status === "verified").length : null}
          hint={sites ? t("sitesHint", { total: sites.length }) : tc("unavailable")}
          href="/admin/sites"
        />
        <KpiTile
          tint="slate"
          label={t("accounts")}
          value={customers?.length ?? null}
          hint={
            customers
              ? t("accountsHint", { count: customers.filter((c) => c.plan !== "free").length })
              : tc("unavailable")
          }
          href="/admin/customers"
        />
      </ul>

      <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <TintedCard
          id="recent-scans-h"
          title={t("recentScans")}
          tint="blue"
          href="/admin/scans#lifecycle-h"
          link={t("seeAll")}
        >
          {!scans ? (
            none
          ) : scans.length === 0 ? (
            <p className="gh-muted px-5 py-4 text-sm">{tc("none")}</p>
          ) : (
            <div
              role="region"
              aria-labelledby="recent-scans-h"
              tabIndex={0}
              className="overflow-x-auto"
            >
              <table className="gh-table-admin min-w-[40rem]">
                <thead>
                  <tr>
                    <th scope="col">{t("colSite")}</th>
                    <th scope="col">{t("colPlan")}</th>
                    <th scope="col">{t("colStatus")}</th>
                    <th scope="col">{t("colScore")}</th>
                    <th scope="col">{t("colTime")}</th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((s) => {
                    const plan = s.owner_email ? plans.get(s.owner_email) : undefined;
                    return (
                      <tr key={s.id}>
                        <th scope="row" className="font-medium">
                          <Link href={`/admin/scans/${s.id}`} className="gh-link break-all">
                            {s.target_url.replace(/^https?:\/\//, "")}
                          </Link>
                          {s.owner_email ? (
                            <span className="gh-muted block text-xs font-normal break-all">
                              {s.owner_email}
                            </span>
                          ) : null}
                        </th>
                        <td>{plan ? (tp.has(plan) ? tp(plan) : plan) : "-"}</td>
                        <td>
                          <StatusBadge tone={lifecycleTone[s.lifecycle]}>
                            {tc(`lifecycle.${s.lifecycle}`)}
                          </StatusBadge>
                        </td>
                        <td className="tabular-nums">{s.score ?? "-"}</td>
                        <td className="whitespace-nowrap tabular-nums">
                          {format.dateTime(new Date(s.created_at), {
                            dateStyle: "short",
                            timeStyle: "short",
                            timeZone: "UTC",
                          })}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </TintedCard>

        <div className="space-y-6">
          <TintedCard
            id="by-severity-h"
            title={t("bySeverity")}
            tint="orange"
            href="/admin/findings"
            link={t("seeAll")}
          >
            {f ? (
              <ul className="space-y-3 px-5 py-4 text-sm">
                {BARS.map(([s, colour]) => (
                  <li key={s}>
                    <div className="flex items-center justify-between gap-2">
                      <Link
                        href={`/admin/findings?severity=${s}`}
                        className="inline-flex items-center gap-1.5 hover:underline"
                      >
                        <SeverityIcon severity={s} className="h-3.5 w-3.5 shrink-0" />
                        {tSev(s)}
                      </Link>
                      <span className="font-semibold tabular-nums">{f[s]}</span>
                    </div>
                    <div
                      aria-hidden="true"
                      className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-navy-800"
                    >
                      <div
                        className={`h-full rounded-full ${colour}`}
                        style={{ width: `${(f[s] / top) * 100}%` }}
                      />
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              none
            )}
          </TintedCard>

          <TintedCard
            id="system-state-h"
            title={t("system")}
            tint="green"
            href="/admin/system"
            link={t("details")}
          >
            <div className="px-5 py-3">
              <KV
                rows={[
                  {
                    label: t("health"),
                    value: health ? (
                      <StatusBadge tone={health === "ok" ? "ok" : "warn"}>
                        {tHealth.has(health) ? tHealth(health) : health}
                      </StatusBadge>
                    ) : (
                      tc("unknown")
                    ),
                  },
                  {
                    label: t("checksLive"),
                    value: checks
                      ? t("ofTotal", {
                          count: checks.filter((m) => m.enabled_global).length,
                          total: checks.length,
                        })
                      : tc("unknown"),
                  },
                  ...(["L", "M"] as const).map((gate) => {
                    const g = modules ? gateSummary(modules, gate) : null;
                    return {
                      label: t(`lab${gate}`),
                      value: g ? (
                        <StatusBadge tone={g.failed ? "crit" : g.unmeasured ? "warn" : "ok"}>
                          {t("ofTotal", { count: g.met, total: g.total })}
                        </StatusBadge>
                      ) : (
                        tc("unknown")
                      ),
                    };
                  }),
                  {
                    label: t("migration"),
                    value: migration ? (
                      <span className="font-mono text-xs">{migration.ref}</span>
                    ) : (
                      tc("unknown")
                    ),
                  },
                ]}
              />
              <p className="gh-muted mt-2 text-xs">{t("gatesNote")}</p>
            </div>
          </TintedCard>
        </div>
      </div>
    </Section>
  );
}
