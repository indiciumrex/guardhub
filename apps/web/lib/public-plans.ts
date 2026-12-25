/**
 * The public price list (GET /public/plans, no session) and what the marketing pages derive from
 * it. Every count shown there comes from here: no hand-written numbers, so a page cannot claim
 * more than GuardHub runs today.
 */

export interface PublicPlan {
  key: "free" | "starter" | "pro";
  max_sites: number;
  scans_per_day: number;
  concurrent_scans: number;
  trial_days: number;
  scan_frequencies: string[];
  price: string | null;
  modules: number;
  active_modules: number;
}

export interface PublicPlans {
  currency: string;
  charging_live: boolean;
  purchasable: string[];
  enabled_checks: string[];
  plans: PublicPlan[];
}

/**
 * Target price per month when paid yearly (founder's pricing, 2026-12). The API has monthly prices
 * only, so each one names the monthly price it belongs to: if that changes, the yearly line
 * disappears instead of going stale.
 */
const YEARLY: Partial<Record<PublicPlan["key"], { monthly: number; perMonth: number }>> = {
  starter: { monthly: 499, perMonth: 399 },
  pro: { monthly: 1499, perMonth: 1199 },
};

export function yearlyPrice(plan: PublicPlan): number | null {
  const yearly = YEARLY[plan.key];
  return yearly && plan.price !== null && Number(plan.price) === yearly.monthly
    ? yearly.perMonth
    : null;
}

/** Checks switched on today; null when the price list could not be read. */
export function runningChecks(list: PublicPlans | null): { all: number; passive: number } | null {
  if (!list) return null;
  const passive = list.enabled_checks.filter((id) => !id.startsWith("active_"));
  return { all: list.enabled_checks.length, passive: passive.length };
}
