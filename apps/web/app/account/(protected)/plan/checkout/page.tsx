/**
 * Checkout: the plan's limits, then the checkout flow (KVKK notice -> buyer details -> iyzico's
 * Subscription Checkout Form). It is offered only when the API offers a checkout for this plan
 * (charging live, or the sandbox rehearsal for listed test users) and the KVKK notice is
 * published; otherwise the page explains that payments are not switched on. The API refuses
 * anyway. This page alone has a CSP that admits iyzico's hosts (lib/csp.ts).
 */
import type { Metadata } from "next";
import Link from "next/link";
import { headers } from "next/headers";
import { getLocale, getTranslations } from "next-intl/server";
import { PageHeader, Panel, Stat, StatusBadge } from "@/components/admin/Stat";
import { CheckoutFlow, type KvkkNotice, type SavedBuyer } from "@/components/customer/CheckoutFlow";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { BillingView } from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("checkout");
  return { title: t("title") };
}

export default async function CheckoutPage({
  searchParams,
}: {
  searchParams: Promise<{ plan?: string }>;
}) {
  const { plan: wanted } = await searchParams;
  const locale = (await getLocale()) === "tr" ? "tr" : "en";
  const [billing, notice, saved] = await loadProtected(() =>
    Promise.all([
      serverApiFetch<BillingView>("/billing"),
      serverApiFetch<KvkkNotice>("/legal/kvkk", { query: { locale } }).catch(() => null),
      serverApiFetch<SavedBuyer | null>("/billing/buyer").catch(() => null),
    ]),
  );
  const nonce = (await headers()).get("x-nonce") ?? "";
  const t = await getTranslations("checkout");
  const tb = await getTranslations("billing");
  const tp = await getTranslations("billing.plan");
  const plan = billing.plans.find((p) => p.key === wanted);
  const open = plan !== undefined && notice !== null && billing.checkout_plans.includes(plan.key);
  return (
    <>
      <PageHeader eyebrow={tb("title")} title={t("title")} intro={t("intro")} />
      {plan ? (
        <Panel id="plan-h" title={t("planTitle", { plan: tp(plan.key) })} intro={t("planIntro")}>
          <dl className="grid grid-cols-2 gap-3 sm:grid-cols-3">
            <Stat label={tb("sites")} value={plan.max_sites} />
            <Stat label={tb("scansPerDay")} value={plan.scans_per_day} />
            <Stat label={tb("concurrent")} value={plan.concurrent_scans} />
          </dl>
        </Panel>
      ) : null}
      <Panel
        id="pay-h"
        title={t("payTitle")}
        intro={t("payIntro")}
        emphasis={open ? undefined : "warn"}
      >
        {open && plan && notice ? (
          <CheckoutFlow
            plan={plan.key}
            planLabel={tp(plan.key)}
            notice={notice}
            saved={saved}
            test={billing.checkout_test ?? false}
            nonce={nonce}
          />
        ) : (
          <div className="space-y-3 text-sm">
            <StatusBadge tone="locked">{t("off")}</StatusBadge>
            <p>{t("offHelp")}</p>
          </div>
        )}
        <p className="mt-4 text-sm">
          <Link href="/account/plan" className="gh-link">
            {t("back")}
          </Link>
        </p>
      </Panel>
    </>
  );
}
