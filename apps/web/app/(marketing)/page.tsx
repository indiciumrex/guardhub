/**
 * Landing page: hero with a sample result, trust strip, features, how it works (with the data
 * note), plans and the closing call to action.
 *
 * Honesty: check counts come from the API's public price list (what runs today), "0 false alarms"
 * is worded as what is measured (our test lab), active tests are marked "Coming soon" while they
 * are closed to customers, and the sample says it is an illustration. No customer numbers, logos
 * or quotes.
 */
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { LandingIcon, type LandingIconName } from "@/components/marketing/LandingIcon";
import { Pricing } from "@/components/marketing/Pricing";
import { ReportPreview } from "@/components/marketing/ReportPreview";
import { SectionHeading } from "@/components/marketing/SectionHeading";
import { serverApiFetch } from "@/lib/api-server";
import { START_HREF } from "@/lib/marketing-links";
import { runningChecks, type PublicPlans } from "@/lib/public-plans";

const TRUST = ["ownership", "privacy", "refund", "currency"] as const;
const FEATURES: { key: string; icon: LandingIconName; soon?: boolean }[] = [
  { key: "passive", icon: "search" },
  { key: "active", icon: "bolt", soon: true },
  { key: "ownership", icon: "shield" },
  { key: "monitoring", icon: "refresh" },
  { key: "guide", icon: "guide" },
  { key: "precision", icon: "target" },
];
const STEPS = ["verify", "scan", "fix"] as const;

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
  const running = runningChecks(list);
  const chips = [
    running ? t("chips.checks", { count: running.all }) : t("chips.checksUnknown"),
    t("chips.precision"),
    t("chips.monitoring"),
  ];
  return (
    <>
      <section className="bg-ink text-white">
        <div className="gh-container grid items-center gap-14 py-16 sm:py-20 lg:grid-cols-[1.3fr_1fr]">
          <div className="min-w-0">
            <p className="inline-flex rounded-full border border-brand/40 bg-brand/15 px-3.5 py-1.5 text-[13px] font-semibold text-[#9cbbff]">
              {t("eyebrow")}
            </p>
            <h1 className="mt-6 text-4xl leading-[1.05] font-extrabold tracking-tight sm:text-[3.25rem]">
              {t("title")}
            </h1>
            <p className="mt-5 max-w-xl text-lg leading-relaxed text-slate-300 sm:text-[19px]">
              {t("subtitle")}
            </p>
            <div className="mt-8 flex flex-wrap gap-3.5">
              <Link href={START_HREF} className="gh-btn-brand min-h-12 px-6 text-base">
                {t("cta")}
              </Link>
              <a
                href="#how"
                className="gh-btn min-h-12 border border-slate-600 px-6 text-base text-white hover:border-slate-400"
              >
                {t("howCta")}
              </a>
            </div>
            <ul className="mt-8 flex flex-wrap gap-x-6 gap-y-3 text-sm font-medium text-slate-300">
              {chips.map((chip) => (
                <li key={chip} className="inline-flex items-center gap-2">
                  <LandingIcon name="check" className="h-4 w-4 text-green-400" />
                  {chip}
                </li>
              ))}
            </ul>
          </div>
          <ReportPreview />
        </div>
      </section>

      <section
        aria-label={t("trust.label")}
        className="border-b border-slate-200 bg-paper dark:border-navy-800 dark:bg-navy-900"
      >
        <ul className="gh-container flex flex-wrap justify-center gap-x-10 gap-y-2 py-5 text-sm font-semibold text-slate-600 dark:text-slate-300">
          {TRUST.map((key) => (
            <li key={key}>{t(`trust.${key}`)}</li>
          ))}
        </ul>
      </section>

      <section
        id="features"
        aria-labelledby="features-heading"
        className="scroll-mt-20 bg-white py-20 sm:py-[88px] dark:bg-navy-950"
      >
        <div className="gh-container">
          <SectionHeading
            id="features-heading"
            eyebrow={t("features.eyebrow")}
            title={t("features.title")}
            intro={t("features.intro")}
          />
          <ul className="mt-13 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map(({ key, icon, soon }) => (
              <li
                key={key}
                className="rounded-2xl border border-slate-200 bg-white p-7 transition-shadow hover:shadow-xl hover:shadow-slate-900/10 dark:border-navy-800 dark:bg-navy-900"
              >
                <span className="flex h-[46px] w-[46px] items-center justify-center rounded-xl bg-brand-soft text-brand dark:bg-navy-800 dark:text-brand-light">
                  <LandingIcon name={icon} />
                </span>
                <h3 className="mt-4.5 flex flex-wrap items-center gap-2 text-[19px] font-bold">
                  {t(`features.${key}.title`)}
                  {soon ? (
                    <span className="rounded-full border border-slate-300 px-2 py-px text-[11px] font-semibold text-slate-600 dark:border-navy-600 dark:text-slate-300">
                      {t("pricing.soon")}
                    </span>
                  ) : null}
                </h3>
                <p className="gh-muted mt-2.5 text-[15px] leading-relaxed">
                  {key === "passive" && running
                    ? t("features.passive.bodyCount", { count: running.passive })
                    : t(`features.${key}.body`)}
                </p>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section
        id="how"
        aria-labelledby="how-heading"
        className="scroll-mt-20 border-y border-slate-200 bg-paper py-20 sm:py-[88px] dark:border-navy-800 dark:bg-navy-900"
      >
        <div className="gh-container">
          <SectionHeading id="how-heading" eyebrow={t("how.eyebrow")} title={t("how.title")} />
          <ol className="mt-13 grid gap-5 md:grid-cols-3">
            {STEPS.map((step, index) => (
              <li
                key={step}
                className="rounded-2xl border border-slate-200 bg-white p-7 dark:border-navy-800 dark:bg-navy-950"
              >
                <span
                  aria-hidden="true"
                  className="flex h-[38px] w-[38px] items-center justify-center rounded-[10px] bg-ink text-[17px] font-extrabold text-white dark:bg-brand"
                >
                  {index + 1}
                </span>
                <h3 className="mt-4.5 text-[19px] font-bold">{t(`how.${step}.title`)}</h3>
                <p className="gh-muted mt-2.5 text-[15px] leading-relaxed">
                  {t(`how.${step}.body`)}
                </p>
              </li>
            ))}
          </ol>
          {/* The public disclosure of the outside services a scan uses (ADR-0005): keep it. */}
          <div className="mt-10 rounded-2xl border border-slate-200 bg-white px-7 py-5 dark:border-navy-800 dark:bg-navy-950">
            <h3 className="text-sm font-bold">{t("dataNote.title")}</h3>
            <p className="gh-muted mt-1.5 text-[13px] leading-relaxed">{t("dataNote.body")}</p>
          </div>
        </div>
      </section>

      <Pricing list={list} />

      <section aria-labelledby="final-heading" className="bg-ink text-white">
        <div className="gh-container py-16 text-center sm:py-[72px]">
          <h2
            id="final-heading"
            className="text-3xl font-extrabold tracking-tight sm:text-[2.125rem]"
          >
            {t("final.title")}
          </h2>
          <p className="mt-3.5 text-lg text-slate-300">{t("final.body")}</p>
          <Link href={START_HREF} className="gh-btn-brand mt-7 min-h-12 px-7 text-base">
            {t("cta")}
          </Link>
        </div>
      </section>
    </>
  );
}
