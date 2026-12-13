/**
 * Landing page: the value proposition with two calls to action (free scan, plans) beside a
 * sample report, a strip of real figures, what GuardHub scans for, how it works, plans with a
 * "Buy" that opens a checkout only when charging is really switched on, and the promise.
 *
 * Honesty: every count comes from the API's public price list (what runs today) or the check
 * contract; the sample report says it is an illustration. No customer numbers, logos or quotes.
 */
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { LandingIcon } from "@/components/marketing/LandingIcon";
import { Pricing } from "@/components/marketing/Pricing";
import { ReportPreview } from "@/components/marketing/ReportPreview";
import { serverApiFetch } from "@/lib/api-server";
import {
  ACTIVE_CATEGORIES,
  PASSIVE_CATEGORIES,
  isRunning,
  type Category,
  type PublicPlans,
} from "@/lib/public-plans";

const STEPS = ["verify", "scan", "report", "fix"] as const;
const PROMISES = ["permission", "passive", "privacy"] as const;

async function loadPlans(): Promise<PublicPlans | null> {
  try {
    return await serverApiFetch<PublicPlans>("/public/plans");
  } catch {
    return null; // the page still renders; nothing is claimed that the API did not confirm
  }
}

export default async function LandingPage() {
  const t = await getTranslations("landing");
  const list = await loadPlans();
  const enabled = list?.enabled_checks ?? null;
  const stats: { key: string; value: string }[] = [
    ...(enabled
      ? [{ key: "checks", value: t("stats.checks.value", { count: enabled.length }) }]
      : []),
    { key: "monitoring", value: t("stats.monitoring.value") },
    { key: "precision", value: t("stats.precision.value") },
    { key: "oracles", value: t("stats.oracles.value") },
  ];
  return (
    <>
      <section className="bg-navy-950 text-white">
        <div className="gh-container grid items-center gap-12 py-16 sm:py-20 lg:grid-cols-[1.25fr_1fr]">
          <div>
            <p className="text-sm font-semibold uppercase tracking-wide text-teal-300">
              {t("eyebrow")}
            </p>
            <h1 className="mt-3 text-4xl font-bold tracking-tight sm:text-5xl">{t("title")}</h1>
            <p className="mt-5 max-w-2xl text-lg leading-relaxed text-navy-100">{t("subtitle")}</p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link
                href="/scan"
                className="gh-btn bg-teal-300 px-6 text-base text-navy-950 hover:bg-teal-200"
              >
                {t("cta")}
              </Link>
              <a
                href="#pricing"
                className="gh-btn border border-navy-300 px-6 text-base text-white hover:bg-navy-800"
              >
                {t("plansCta")}
              </a>
            </div>
            <p className="mt-4 text-sm text-navy-200">{t("ctaNote")}</p>
          </div>
          <div>
            <p className="mb-3 text-sm text-navy-100">{t("preview.intro")}</p>
            <ReportPreview />
          </div>
        </div>
        <div className="border-t border-navy-800 bg-navy-900">
          <dl
            aria-label={t("stats.label")}
            className="gh-container grid gap-6 py-8 sm:grid-cols-2 lg:grid-cols-4"
          >
            {stats.map((s) => (
              <div key={s.key} className="flex flex-col border-l-2 border-teal-300 pl-4">
                <dt className="text-sm text-navy-100">{t(`stats.${s.key}.label`)}</dt>
                <dd className="order-first text-2xl font-bold tabular-nums text-white">
                  {s.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      <section aria-labelledby="scan-heading" className="gh-container py-16">
        <h2 id="scan-heading" className="text-2xl font-bold sm:text-3xl">
          {t("scan.title")}
        </h2>
        <p className="gh-muted mt-3 max-w-2xl">{t("scan.intro")}</p>
        <CategoryGrid
          title={t("scan.passiveTitle")}
          headingId="passive-h"
          items={PASSIVE_CATEGORIES.map((c) => ({
            key: c.key,
            running: isRunning(c.checks, enabled),
          }))}
          known={enabled !== null}
        />
        <CategoryGrid
          title={t("scan.activeTitle")}
          headingId="active-h"
          active
          items={ACTIVE_CATEGORIES.map((c) => ({
            key: c.key,
            running: isRunning(c.checks, enabled),
          }))}
          known
        />
      </section>

      <section
        aria-labelledby="how-heading"
        className="border-y border-slate-200 bg-white py-16 dark:border-navy-800 dark:bg-navy-900"
      >
        <div className="gh-container">
          <h2 id="how-heading" className="text-2xl font-bold sm:text-3xl">
            {t("how.title")}
          </h2>
          <ol className="mt-8 grid gap-8 sm:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((step, index) => (
              <li key={step}>
                <div className="flex items-center gap-3">
                  <span
                    aria-hidden="true"
                    className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full bg-navy-900 text-white dark:bg-teal-300 dark:text-navy-950"
                  >
                    <LandingIcon name={step} className="h-5 w-5" />
                  </span>
                  <span aria-hidden="true" className="gh-muted text-sm font-semibold tabular-nums">
                    {index + 1}
                  </span>
                  {index < STEPS.length - 1 ? (
                    <span
                      aria-hidden="true"
                      className="hidden h-px flex-1 bg-slate-300 lg:block dark:bg-navy-700"
                    />
                  ) : null}
                </div>
                <h3 className="mt-4 text-lg font-semibold">{t(`how.${step}.title`)}</h3>
                <p className="gh-muted mt-2 text-sm leading-relaxed">{t(`how.${step}.body`)}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <Pricing list={list} />

      <section aria-labelledby="promise-heading" className="gh-container py-16">
        <h2 id="promise-heading" className="text-2xl font-bold sm:text-3xl">
          {t("promise.title")}
        </h2>
        <p className="gh-muted mt-3 max-w-2xl">{t("promise.intro")}</p>
        <ul className="mt-8 grid gap-6 md:grid-cols-3">
          {PROMISES.map((item) => (
            <li key={item} className="border-l-4 border-teal-600 pl-4 dark:border-teal-400">
              <h3 className="font-semibold">{t(`promise.${item}.title`)}</h3>
              <p className="gh-muted mt-2 text-sm leading-relaxed">{t(`promise.${item}.body`)}</p>
            </li>
          ))}
        </ul>
      </section>

      <section className="gh-container pb-4">
        <div className="rounded-2xl bg-navy-900 px-6 py-12 text-center text-white sm:px-12 dark:bg-navy-800">
          <h2 className="text-2xl font-bold sm:text-3xl">{t("final.title")}</h2>
          <p className="mx-auto mt-3 max-w-xl text-navy-100">{t("final.body")}</p>
          <Link
            href="/scan"
            className="gh-btn mt-8 bg-teal-300 px-6 text-base text-navy-950 hover:bg-teal-200"
          >
            {t("cta")}
          </Link>
        </div>
      </section>
    </>
  );
}

/** Running categories first; those not switched on yet sit apart under "Coming soon", in a
 * dashed, muted card. `known`: whether that can be decided (false when the price list could not
 * be read: passive cards then all stay in the main grid rather than be wrongly set apart).
 * Active cards always pass known, so an active test is never advertised while it is off. */
async function CategoryGrid({
  title,
  headingId,
  items,
  known,
  active = false,
}: {
  title: string;
  headingId: string;
  items: { key: Category; running: boolean }[];
  known: boolean;
  active?: boolean;
}) {
  const t = await getTranslations("landing.scan");
  const now = items.filter((i) => !known || i.running);
  const later = items.filter((i) => known && !i.running);
  return (
    <section aria-labelledby={headingId} className="mt-10">
      <h3 id={headingId} className="text-lg font-semibold">
        {title}
      </h3>
      <ul className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {now.map(({ key }) => (
          <li key={key} className="gh-card flex gap-4 p-5">
            <span
              aria-hidden="true"
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-teal-50 text-teal-800 dark:bg-navy-800 dark:text-teal-300"
            >
              <LandingIcon name={key} />
            </span>
            <div>
              <h4 className="font-semibold">{t(`items.${key}.title`)}</h4>
              <p className="gh-muted mt-1 text-sm leading-relaxed">{t(`items.${key}.body`)}</p>
              {active ? (
                <p className="mt-2 text-xs font-semibold">
                  <span className="rounded border border-teal-700 px-1.5 py-0.5 text-teal-800 dark:border-teal-300 dark:text-teal-200">
                    {t("consent")}
                  </span>
                </p>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
      {later.length > 0 ? (
        <section aria-labelledby={`${headingId}-soon`} className="mt-6">
          <h4
            id={`${headingId}-soon`}
            className="flex items-center gap-2 text-sm font-semibold text-slate-700 dark:text-slate-200"
          >
            <LandingIcon name="lock" className="h-4 w-4" />
            {t("soonTitle")}
          </h4>
          <ul className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {later.map(({ key }) => (
              <li
                key={key}
                className="flex gap-4 rounded-xl border border-dashed border-slate-400 p-5 dark:border-navy-600"
              >
                <span
                  aria-hidden="true"
                  className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg bg-slate-100 text-slate-600 dark:bg-navy-900 dark:text-slate-300"
                >
                  <LandingIcon name={key} />
                </span>
                <div>
                  <h5 className="font-semibold text-slate-800 dark:text-slate-200">
                    {t(`items.${key}.title`)}
                  </h5>
                  <p className="gh-muted mt-1 text-sm leading-relaxed">{t(`items.${key}.body`)}</p>
                  <p className="mt-2 text-xs font-semibold">
                    <span className="rounded border border-slate-400 px-1.5 py-0.5 text-slate-700 dark:border-slate-500 dark:text-slate-200">
                      {t("soon")}
                    </span>
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </section>
  );
}
