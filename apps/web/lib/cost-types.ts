/**
 * Cost & resource visibility (docs/admin/cost.md, apps/api/guardhub_api/cost/service.py).
 * Every figure is one GuardHub already records; `null` means "not recorded", never zero. Money
 * is an internal resource estimate shown only when an admin has set unit prices: never billing.
 */

export const COST_DAYS = [7, 30, 90] as const;

/** An internal resource estimate in `currency`; a part is null when it cannot be computed. */
export interface CostEstimate {
  currency: string;
  scan_time: string | null;
  requests: string | null;
  total: string;
}

export interface CostUsage {
  scans: number;
  completed: number;
  failed: number;
  timed_out: number;
  cancelled: number;
  unfinished: number;
  timed_scans: number;
  duration_total_seconds: number;
  duration_p50_seconds: number | null;
  duration_p95_seconds: number | null;
  queue_wait_p50_seconds: number | null;
  queue_wait_p95_seconds: number | null;
  active_scans: number;
  request_logged_scans: number;
  /** null = not recorded (passive scans keep no request count; the active log is kept 30 days). */
  requests_sent: number | null;
  requests_not_sent: number | null;
  findings: number;
  /** null = no unit prices set: no money figure is shown. */
  estimate: CostEstimate | null;
}

export type CostTenantKind = "customer" | "admin" | "anonymous";

export interface CostTenant {
  kind: CostTenantKind;
  user_id: string | null;
  /** Masked e-mail address (as in the reports); "" for scans without an account. */
  label: string;
  usage: CostUsage;
}

export interface CostModule {
  check_id: string;
  active: boolean;
  runs: number;
  could_not_run: number;
  findings: number;
  requests_sent: number | null;
  requests_not_sent: number | null;
  request_logged_scans: number;
}

export type CostOutcome = "completed" | "failed" | "timed_out" | "cancelled" | "unfinished";

export interface CostTopScan {
  scan_id: string;
  tenant_kind: CostTenantKind;
  user_id: string | null;
  tenant_label: string;
  target: string;
  trigger: string;
  outcome: CostOutcome;
  created_at: string;
  duration_seconds: number;
  checks: number;
  findings: number;
  requests_sent: number | null;
}

export interface CostPrices {
  currency: string;
  per_scan_minute: string | null;
  per_1k_requests: string | null;
  any_set: boolean;
  updated_at: string | null;
  updated_by: string | null;
}

export interface CostView {
  days: number;
  since: string;
  generated_at: string;
  truncated: boolean;
  per_check_timing_recorded: boolean;
  request_log_retention_days: number;
  prices: CostPrices;
  totals: CostUsage;
  tenants: CostTenant[];
  tenants_truncated: boolean;
  modules: CostModule[];
  top_scans: CostTopScan[];
}

/** A duration in the largest sensible unit: [value, unit] for Intl unit formatting. */
export function durationParts(seconds: number): [number, "second" | "minute" | "hour"] {
  const s = Math.max(0, seconds);
  if (s < 60) return [Math.round(s), "second"];
  if (s < 3600) return [Math.round((s / 60) * 10) / 10, "minute"];
  return [Math.round((s / 3600) * 10) / 10, "hour"];
}

/** Mirrors the API's price check (cost/prices.py) so the admin sees a problem before saving. */
export function validPrice(raw: string): boolean {
  const text = raw.trim();
  if (text === "") return true; // empty = not set
  if (!/^\d{1,7}(\.\d{1,6})?$/.test(text)) return false;
  return Number(text) <= 1_000_000;
}
