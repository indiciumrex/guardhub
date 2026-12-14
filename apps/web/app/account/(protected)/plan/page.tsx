/**
 * The customer's plan (Phase 5C): the current plan and its limits with today's usage, the
 * public plans and a one-time trial. A checkout link appears only for plans the API offers one
 * for (charging live and a provider price set); otherwise nothing can be bought here.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { PageHeader, Panel, Stat, StatusBadge } from "@/components/admin/Stat";
import { StartTrial } from "@/components/customer/BillingControls";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { BillingView, ModuleCoverage } from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("billing");
  return { title: t("title") };
}

export default async function PlanPage({
  searchParams,
}: {
  searchParams: Promise<{ checkout?: string; test?: string }>;
}) {
  const { checkout, test } = await searchParams;
  const billing = await loadProtected(() => serverApiFetch<BillingView>("/billing"));
  const t = await getTranslations("billing");
  const tp = await getTranslations("billing.plan");
  const tc = await getTranslations("customer");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v ? format.dateTime(new Date(v), { dateStyle: "medium", timeZone: "UTC" }) : "-";
  const current = billing.limits;
  const tf = await getTranslations("billing.frequency");
  const tChecks = await getTranslations("checks");
  const checkName = (key: string, fallback: string) =>
    tChecks.has(`${key}.name`) ? tChecks(`${key}.name`) : fallback;
  const coverage = billing.coverage ?? [];
  const included = coverage.filter((m) => m.included);
  const excluded = coverage.filter((m) => !m.included);
  // active checks need at least Pro, whatever their own tier says (billing/entitlements.py)
  const needs = (m: ModuleCoverage) =>
    m.active && (m.min_plan === "free" || m.min_plan === "starter") ? "pro" : m.min_plan;
  return (
    <>
      <PageHeader eyebrow={tc("eyebrow")} title={t("title")} intro={t("intro")} />
      {checkout === "done" || checkout === "cancelled" ? (
        <p role="status" className="gh-panel px-5 py-3 text-sm">
          {checkout === "done" ? t("checkoutDone") : t("checkoutCancelled")}
          {test === "1" ? ` ${t("checkoutTest")}` : null}
        </p>
      ) : null}
      <Panel
        id="current-h"
        title={t("current", { plan: tp(billing.plan) })}
        intro={t("currentIntro")}
        actions={
          billing.status === "trialing" ? (
            <StatusBadge tone="info">
              {t("trialUntil", { when: when(billing.trial_ends_at) })}
            </StatusBadge>
          ) : (
            <StatusBadge tone="ok">{t("active")}</StatusBadge>
          )
        }
      >
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
          <Stat label={t("sites")} value={`${billing.usage.sites} / ${current.max_sites}`} />
          <Stat
            label={t("scansToday")}
            value={`${billing.usage.scans_today} / ${current.scans_per_day}`}
          />
          <Stat label={t("concurrent")} value={current.concurrent_scans} />
        </dl>
      </Panel>
      <Panel
        id="plans-h"
        title={t("plansTitle")}
        intro={t("plansIntro")}
        bodyClassName="overflow-x-auto"
      >
        <table className="gh-table-admin">
          <caption className="sr-only">{t("plansTitle")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("colPlan")}</th>
              <th scope="col">{t("sites")}</th>
              <th scope="col">{t("scansPerDay")}</th>
              <th scope="col">{t("concurrent")}</th>
              <th scope="col">
                <span className="sr-only">{t("colAction")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {billing.plans.map((p) => (
              <tr key={p.key}>
                <th scope="row" className="text-sm font-semibold">
                  {tp(p.key)}
                  {p.key === billing.plan ? (
                    <span className="ml-2">
                      <StatusBadge tone="ok">{t("yourPlan")}</StatusBadge>
                    </span>
                  ) : null}
                </th>
                <td className="tabular-nums">{p.max_sites}</td>
                <td className="tabular-nums">{p.scans_per_day}</td>
                <td className="tabular-nums">{p.concurrent_scans}</td>
                <td>
                  {billing.trial_available && p.trial_days > 0 && p.rank > current.rank ? (
                    <StartTrial plan={p.key} days={p.trial_days} label={tp(p.key)} />
                  ) : null}
                  {billing.checkout_plans.includes(p.key) ? (
                    <Link
                      href={`/account/plan/checkout?plan=${p.key}`}
                      className="gh-btn-secondary mt-1 min-h-9 px-3 py-1.5 text-sm"
                      aria-label={t("upgradeNamed", { plan: tp(p.key) })}
                    >
                      {t("upgrade")}
                    </Link>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="gh-muted px-5 py-3 text-xs">
          {billing.charging_live ? t("chargingLive") : t("chargingOff")}
        </p>
      </Panel>
      <Panel id="coverage-h" title={t("coverage.title")} intro={t("coverage.intro")}>
        <p className="text-sm">
          {t("coverage.schedules", {
            list: current.scan_frequencies.map((f) => tf(f)).join(", "),
          })}
        </p>
        <div className="mt-4 grid gap-6 md:grid-cols-2">
          <section aria-labelledby="coverage-in-h">
            <h3 id="coverage-in-h" className="text-sm font-semibold">
              {t("coverage.included", { count: included.length })}
            </h3>
            <ul className="mt-2 space-y-1 text-sm">
              {included.map((m) => (
                <li key={m.key} className="flex flex-wrap items-center gap-2">
                  <StatusBadge tone="ok">{t("coverage.yes")}</StatusBadge>
                  <span>{checkName(m.key, m.name)}</span>
                  {m.active ? (
                    <span className="gh-muted text-xs">{t("coverage.activeNote")}</span>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>
          <section aria-labelledby="coverage-out-h">
            <h3 id="coverage-out-h" className="text-sm font-semibold">
              {t("coverage.notIncluded", { count: excluded.length })}
            </h3>
            {excluded.length === 0 ? (
              <p className="gh-muted mt-2 text-sm">{t("coverage.everything")}</p>
            ) : (
              <ul className="mt-2 space-y-1 text-sm">
                {excluded.map((m) => (
                  <li key={m.key} className="flex flex-wrap items-center gap-2">
                    <StatusBadge tone="neutral">
                      {t("coverage.needs", { plan: tp(needs(m)) })}
                    </StatusBadge>
                    <span>{checkName(m.key, m.name)}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
        <p className="gh-muted mt-4 text-xs">{t("coverage.gatesNote")}</p>
      </Panel>
    </>
  );
}
