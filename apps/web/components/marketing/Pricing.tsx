/**
 * Landing and /pricing: three plan cards and the enterprise band. Limits, module counts and
 * monthly prices come from GET /public/plans, so the page follows the plan definitions and cannot
 * promise more than they hold. What is not built or not open to customers yet carries a "Coming
 * soon" label (NOT_YET). Billing is closed: every button leads to sign-up, never to a checkout.
 */
import Link from "next/link";
import type { ReactNode } from "react";
import { useFormatter, useTranslations } from "next-intl";
import { LandingIcon } from "./LandingIcon";
import { SectionHeading } from "./SectionHeading";
import { CONTACT_HREF, SIGN_UP_HREF } from "@/lib/marketing-links";
import { offeredSites, yearlyPrice, type PublicPlan, type PublicPlans } from "@/lib/public-plans";

/** Shown on a card but not available today. Remove a key once customers can really use it. */
const NOT_YET = new Set(["active", "hourly", "team", "monthlyPdf"]);

type Feature = { key: string; text: string };

function useMoney(currency: string) {
  const format = useFormatter();
  return (amount: number) =>
    format.number(amount, {
      style: "currency",
      currency,
      currencyDisplay: "narrowSymbol",
      maximumFractionDigits: 0,
    });
}

function useFeatures() {
  const t = useTranslations("landing.pricing.features");
  return (plan: PublicPlan): Feature[] => {
    const sites = { key: "sites", text: t("sites", { count: offeredSites(plan) }) };
    const schedule = {
      key: "schedule",
      text: t(plan.scan_frequencies.includes("daily") ? "daily" : "weekly"),
    };
    // Active tests appear on a card only when the plan really includes them.
    const active =
      plan.active_modules > 0
        ? [{ key: "active", text: t("active", { count: plan.active_modules }) }]
        : [];
    const list = (...keys: string[]) => keys.map((key) => ({ key, text: t(key) }));
    if (plan.key === "free")
      return [
        sites,
        { key: "passive", text: t("passiveBasic", { count: plan.modules }) },
        schedule,
        ...active,
        ...list("panel", "email"),
      ];
    if (plan.key === "starter")
      return [
        sites,
        { key: "passive", text: t("passiveAll", { count: plan.modules - plan.active_modules }) },
        schedule,
        ...active,
        ...list("guide", "alerts", "history"),
      ];
    return [
      sites,
      ...list("everything"),
      ...active,
      ...list("hourly", "support", "team", "slack", "monthlyPdf"),
    ];
  };
}

function PlanCard({
  plan,
  currency,
  heading: Heading,
}: {
  plan: PublicPlan;
  currency: string;
  heading: "h2" | "h3";
}) {
  const t = useTranslations("landing.pricing");
  const money = useMoney(currency);
  const features = useFeatures()(plan);
  const featured = plan.key === "starter";
  const yearly = yearlyPrice(plan);
  const name = t(`plans.${plan.key}.name`);
  const headingId = `plan-${plan.key}-h`;
  const quiet = featured ? "text-slate-300" : "gh-muted";
  return (
    <li
      aria-labelledby={headingId}
      className={`relative flex flex-col rounded-[18px] border p-8 ${
        featured
          ? "border-ink bg-ink text-white shadow-2xl shadow-slate-900/25 dark:border-brand"
          : "border-slate-200 bg-white transition-shadow hover:shadow-xl hover:shadow-slate-900/10 dark:border-navy-800 dark:bg-navy-900"
      }`}
    >
      {featured ? (
        <p className="absolute -top-3.5 left-1/2 -translate-x-1/2 rounded-full bg-brand px-3.5 py-1.5 text-xs font-bold whitespace-nowrap text-white uppercase">
          {t("popular")}
        </p>
      ) : null}
      <Heading id={headingId} className="text-[17px] font-bold">
        {name}
      </Heading>
      <p className={`mt-1.5 text-sm leading-normal lg:min-h-[2lh] ${quiet}`}>
        {t(`plans.${plan.key}.tagline`)}
      </p>
      <p className="mt-5 flex items-baseline gap-1">
        <span className="text-[2.625rem] leading-none font-extrabold tracking-tight tabular-nums">
          {money(Number(plan.price ?? 0))}
        </span>
        <span className={quiet}>{t("perMonth")}</span>
      </p>
      <p className={`mt-2 min-h-5 text-[13px] ${quiet}`}>
        {plan.price === null
          ? t("freeForever")
          : yearly !== null
            ? t("yearly", { price: money(yearly) })
            : null}
      </p>
      <Link
        href={SIGN_UP_HREF}
        className={`mt-5 ${featured ? "gh-btn-brand" : "gh-btn-outline"} w-full`}
      >
        {plan.price === null ? t("startFree") : t("choose", { plan: name })}
      </Link>
      <ul className="mt-6 space-y-3 text-sm">
        {features.map((f) => (
          <li key={f.key} className="flex items-start gap-2.5">
            <LandingIcon
              name="check"
              className={`mt-px h-[18px] w-[18px] shrink-0 ${
                featured ? "text-green-400" : "text-green-600 dark:text-green-400"
              }`}
            />
            <span>
              {f.text}
              {NOT_YET.has(f.key) ? (
                <span
                  className={`ml-2 inline-block rounded-full border px-2 py-px text-[11px] font-semibold whitespace-nowrap ${
                    featured
                      ? "border-slate-500 text-slate-200"
                      : "border-slate-300 text-slate-600 dark:border-navy-600 dark:text-slate-300"
                  }`}
                >
                  {t("soon")}
                </span>
              ) : null}
            </span>
          </li>
        ))}
      </ul>
    </li>
  );
}

export function Pricing({
  list,
  page = false,
}: {
  list: PublicPlans | null;
  /** The standalone /pricing page: its title is the h1, and it adds the full comparison. */
  page?: boolean;
}) {
  const t = useTranslations("landing.pricing");
  const Sub = page ? "h2" : "h3";
  return (
    <section
      id="pricing"
      aria-labelledby="pricing-heading"
      className="scroll-mt-20 bg-white py-20 sm:py-[88px] dark:bg-navy-950"
    >
      <div className="gh-container">
        <SectionHeading
          id="pricing-heading"
          level={page ? 1 : 2}
          eyebrow={t("eyebrow")}
          title={t("title")}
          intro={t("intro")}
        />
        {list && list.plans.length > 0 ? (
          <>
            <ul className="mt-14 grid gap-6 lg:grid-cols-3">
              {list.plans.map((p) => (
                <PlanCard key={p.key} plan={p} currency={list.currency} heading={Sub} />
              ))}
            </ul>
            {page ? <Comparison list={list} /> : null}
          </>
        ) : (
          <p role="status" className="gh-card mt-12 px-5 py-4 text-sm">
            {t("unavailable")}
          </p>
        )}
        <div className="mt-6 flex flex-wrap items-center justify-between gap-5 rounded-[18px] border border-slate-200 bg-paper px-8 py-7 dark:border-navy-800 dark:bg-navy-900">
          <div className="max-w-2xl min-w-0">
            <Sub className="text-lg font-bold">{t("enterprise.name")}</Sub>
            <p className="gh-muted mt-1.5 text-[15px] leading-normal">{t("enterprise.body")}</p>
          </div>
          <a href={CONTACT_HREF} className="gh-btn-outline px-6">
            {t("enterprise.cta")}
          </a>
        </div>
        <p className="gh-muted mt-6 text-center text-[13px]">
          {t.rich("footnote", {
            refunds: (chunks) => (
              <Link href="/refunds" className="underline underline-offset-2">
                {chunks}
              </Link>
            ),
          })}
        </p>
        <p className="gh-muted mt-1 text-center text-[13px]">{t("billingClosed")}</p>
      </div>
    </section>
  );
}

/** Every limit of every plan (the Terms point to this page for them). */
function Comparison({ list }: { list: PublicPlans }) {
  const t = useTranslations("landing.pricing");
  const money = useMoney(list.currency);
  const none = <span className="gh-muted">{t("compare.none")}</span>;
  const rows: { label: string; cell: (p: PublicPlan) => ReactNode }[] = [
    { label: t("compare.price"), cell: (p) => money(Number(p.price ?? 0)) },
    { label: t("compare.sites"), cell: (p) => offeredSites(p) },
    { label: t("compare.scans"), cell: (p) => p.scans_per_day },
    { label: t("compare.concurrent"), cell: (p) => p.concurrent_scans },
    { label: t("compare.passive"), cell: (p) => p.modules - p.active_modules },
    {
      label: t("compare.active"),
      cell: (p) => (p.active_modules > 0 ? `${p.active_modules} (${t("soon")})` : none),
    },
  ];
  return (
    <div
      className="mt-12 overflow-x-auto"
      role="region"
      aria-labelledby="compare-heading"
      tabIndex={0}
    >
      <h2 id="compare-heading" className="text-lg font-bold">
        {t("compare.title")}
      </h2>
      <table className="gh-table mt-4 min-w-[36rem] tabular-nums" aria-labelledby="compare-heading">
        <thead>
          <tr>
            <th scope="col">{t("compare.feature")}</th>
            {list.plans.map((p) => (
              <th key={p.key} scope="col">
                {t(`plans.${p.key}.name`)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.label}>
              <th scope="row" className="font-normal">
                {r.label}
              </th>
              {list.plans.map((p) => (
                <td key={p.key}>{r.cell(p)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
