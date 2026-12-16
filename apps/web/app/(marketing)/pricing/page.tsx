/**
 * The public pricing page: the landing page's plan cards and comparison table on their own URL,
 * from the same GET /public/plans (nothing hand-written, so the page cannot drift from the API).
 */
import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { Pricing } from "@/components/marketing/Pricing";
import { serverApiFetch } from "@/lib/api-server";
import type { PublicPlans } from "@/lib/public-plans";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("pricingPage");
  return { title: t("title") };
}

async function loadPlans(): Promise<PublicPlans | null> {
  try {
    return await serverApiFetch<PublicPlans>("/public/plans");
  } catch {
    return null; // the page still renders and says the plans could not be loaded
  }
}

export default async function PricingPage() {
  return <Pricing list={await loadPlans()} headingLevel={1} />;
}
