/**
 * The landing page's price list (GET /public/plans, no session) and what the page derives from
 * it. Every number shown on the landing page comes from here or from the check contract: no
 * hand-written counts, so the page cannot claim more than GuardHub runs today.
 */
import type { CheckId } from "./contract.gen";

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

export type Category =
  | "tls"
  | "headers"
  | "secrets"
  | "panels"
  | "email"
  | "files"
  | "leaks"
  | "xss"
  | "sqli"
  | "redirect"
  | "traversal"
  | "ssrf"
  | "graphql";

/** The landing page's categories and the checks behind each one. */
export const PASSIVE_CATEGORIES: readonly { key: Category; checks: readonly CheckId[] }[] = [
  { key: "tls", checks: ["tls_cert", "tls_config", "tls_depth"] },
  { key: "headers", checks: ["security_headers", "header_quality", "http_hardening"] },
  { key: "secrets", checks: ["exposed_env"] },
  { key: "panels", checks: ["open_admin"] },
  { key: "email", checks: ["dns_email", "dns_depth"] },
  { key: "files", checks: ["exposed_files"] },
  { key: "leaks", checks: ["info_leak"] },
];

export const ACTIVE_CATEGORIES: readonly { key: Category; checks: readonly CheckId[] }[] = [
  { key: "xss", checks: ["active_xss"] },
  { key: "sqli", checks: ["active_sqli"] },
  { key: "redirect", checks: ["active_redirect"] },
  { key: "traversal", checks: ["active_path_traversal"] },
  { key: "ssrf", checks: ["active_ssrf"] },
  { key: "graphql", checks: ["active_graphql"] },
];

/**
 * Whether a category runs today: one of its checks is switched on. Unknown (the price list could
 * not be read) counts as not running, so the page never advertises a check that is off.
 */
export function isRunning(checks: readonly string[], enabled: readonly string[] | null): boolean {
  if (!enabled) return false;
  return checks.some((c) => enabled.includes(c));
}

/** A paid plan can be bought only when the API says a checkout for it would really open. */
export function canBuy(plans: PublicPlans | null, key: string): boolean {
  return Boolean(plans?.charging_live && plans.purchasable.includes(key));
}
