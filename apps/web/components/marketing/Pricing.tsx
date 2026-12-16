/**
 * Landing page: plan cards and a comparison table, all from GET /public/plans. A paid plan gets a
 * "Buy" link only when the API says a checkout for it would really open (charging switched on
 * and the plan sellable); until then the card says "Coming soon" and offers nothing to click,
 * so the page never pretends a payment works. The checkout page itself checks again.
 */
import Link from "next/link";
import type { ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { LandingIcon } from "./LandingIcon";
import { canBuy, type PublicPlan, type PublicPlans } from "@/lib/public-plans";

function usePrice() {
  const format = useFormatter();
  return (plan: PublicPlan, currency: string) =>
    format.number(Number(plan.price ?? 0), {
      style: "currency",
      currency,
      currencyDisplay: "narrowSymbol",
      maximumFractionDigits: 0,
    });
}

function PlanCard({ plan, list }: { plan: PublicPlan; list: PublicPlans }) {
  const t = useTranslations("landing.pricing");
  const tp = useTranslations("billing.plan");
  const tl = useTranslations("landing");
  const price = usePrice();
  const featured = plan.key === "pro";
  const buyable = canBuy(list, plan.key);
  const features = [
    t("sites", { count: plan.max_sites }),
    t("scans", { count: plan.scans_per_day }),
    t("schedules"),
    t("modules", { count: plan.modules }),
    plan.active_modules > 0 ? t("active", { count: plan.active_modules }) : t("noActive"),
  ];
  const headingId = `plan-${plan.key}-h`;
  return (
    <li
      aria-labelledby={headingId}
      className={`gh-card flex flex-col p-6 ${
        featured ? "ring-2 ring-teal-600 dark:ring-teal-300" : ""
      }`}
    >
      <h3 id={headingId} className="text-lg font-semibold">
        {tp(plan.key)}
      </h3>
      <p className="mt-3 flex items-baseline gap-1">
        <span className="text-3xl font-bold tabular-nums">{price(plan, list.currency)}</span>
        {plan.price ? <span className="gh-muted text-sm">{t("perMonth")}</span> : null}
      </p>
      {plan.price ? null : <p className="gh-muted mt-1 text-sm">{t("free")}</p>}
      <ul className="mt-5 flex-1 space-y-2 text-sm">
        {features.map((f) => (
          <li key={f} className="flex gap-2">
            <LandingIcon
              name="check"
              className="mt-0.5 h-4 w-4 shrink-0 text-teal-700 dark:text-teal-300"
            />
            <span>{f}</span>
          </li>
        ))}
      </ul>
      <div className="mt-6">
        {plan.price === null ? (
          <Link href="/scan" className="gh-btn-secondary w-full">
            {tl("cta")}
          </Link>
        ) : buyable ? (
          <>
            <Link
              href={`/account/plan/checkout?plan=${plan.key}`}
              className="gh-btn-primary w-full"
              aria-label={t("buyNamed", { plan: tp(plan.key) })}
            >
              {t("buy")}
            </Link>
            <p className="gh-muted mt-2 text-xs">{t("liveNote")}</p>
          </>
        ) : (
          <>
            <p className="flex min-h-11 w-full items-center justify-center gap-2 rounded-lg border border-dashed border-slate-400 px-4 text-sm font-semibold text-slate-700 dark:border-navy-600 dark:text-slate-200">
              <LandingIcon name="lock" className="h-4 w-4" />
              {t("soon")}
            </p>
            <p className="gh-muted mt-2 text-xs">{t("soonNote")}</p>
          </>
        )}
      </div>
    </li>
  );
}

export function Pricing({
  list,
  headingLevel = 2,
}: {
  list: PublicPlans | null;
  /** 1 on the standalone /pricing page, where this section is the page itself. */
  headingLevel?: 1 | 2;
}) {
  const t = useTranslations("landing.pricing");
  const tp = useTranslations("billing.plan");
  const Title = headingLevel === 1 ? "h1" : "h2";
  const Sub = headingLevel === 1 ? "h2" : "h3";
  return (
    <section
      id="pricing"
      aria-labelledby="pricing-heading"
      className="scroll-mt-6 border-y border-slate-200 bg-white py-16 dark:border-navy-800 dark:bg-navy-900"
    >
      <div className="gh-container">
        <Title id="pricing-heading" className="text-2xl font-bold sm:text-3xl">
          {t("title")}
        </Title>
        <p className="gh-muted mt-3 max-w-2xl">{t("intro")}</p>
        {list && list.plans.length > 0 ? (
          <>
            <ul className="mt-8 grid gap-6 md:grid-cols-3">
              {list.plans.map((p) => (
                <PlanCard key={p.key} plan={p} list={list} />
              ))}
            </ul>
            <Sub className="mt-12 text-lg font-semibold">{t("matrixTitle")}</Sub>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[36rem] border-collapse text-left text-sm">
                <caption className="sr-only">{t("matrixTitle")}</caption>
                <thead>
                  <tr className="border-b border-slate-300 dark:border-navy-700">
                    <th scope="col" className="py-2 pr-4 font-semibold">
                      {t("feature")}
                    </th>
                    {list.plans.map((p) => (
                      <th key={p.key} scope="col" className="px-4 py-2 font-semibold">
                        {tp(p.key)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="tabular-nums">
                  <MatrixRows list={list} />
                </tbody>
              </table>
            </div>
            <p className="gh-muted mt-4 text-xs">{t("priceNote")}</p>
          </>
        ) : (
          <p role="status" className="gh-card mt-8 px-5 py-4 text-sm">
            {t("unavailable")}
          </p>
        )}
      </div>
    </section>
  );
}

function MatrixRows({ list }: { list: PublicPlans }) {
  const t = useTranslations("landing.pricing");
  const price = usePrice();
  const rows: { label: string; cell: (p: PublicPlan) => ReactNode }[] = [
    {
      label: t("price"),
      cell: (p) => (p.price ? `${price(p, list.currency)} ${t("perMonth")}` : t("free")),
    },
    { label: t("matrix.sites"), cell: (p) => p.max_sites },
    { label: t("matrix.scans"), cell: (p) => p.scans_per_day },
    { label: t("matrix.concurrent"), cell: (p) => p.concurrent_scans },
    { label: t("matrix.modules"), cell: (p) => p.modules },
    {
      label: t("matrix.active"),
      cell: (p) => (p.active_modules > 0 ? p.active_modules : <Mark ok={false} />),
    },
    { label: t("schedules"), cell: () => <Mark ok /> },
  ];
  return rows.map((r) => (
    <tr key={r.label} className="border-b border-slate-200 dark:border-navy-800">
      <th scope="row" className="py-2 pr-4 font-normal">
        {r.label}
      </th>
      {list.plans.map((p) => (
        <td key={p.key} className="px-4 py-2">
          {r.cell(p)}
        </td>
      ))}
    </tr>
  ));
}

function Mark({ ok }: { ok: boolean }) {
  const t = useTranslations("landing.pricing");
  return ok ? (
    <span className="inline-flex items-center gap-1">
      <LandingIcon name="check" className="h-4 w-4 text-teal-700 dark:text-teal-300" />
      <span className="sr-only">{t("yes")}</span>
    </span>
  ) : (
    <span className="gh-muted">
      <span aria-hidden="true">–</span>
      <span className="sr-only">{t("no")}</span>
    </span>
  );
}
