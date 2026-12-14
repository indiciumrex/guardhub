/**
 * Admin control centre payloads (apps/api/guardhub_api/admin/center.py, GUARDHUB_STANDARDS §8.3).
 * Admin-only: the API answers 404 to everyone else.
 */
import type { HealthCheck, HealthResponse, ScanSummary, Severity } from "./types";

export type Lifecycle = "queued" | "running" | "completed" | "failed" | "timed_out" | "cancelled";
export const LIFECYCLES: Lifecycle[] = [
  "queued",
  "running",
  "completed",
  "failed",
  "timed_out",
  "cancelled",
];

export type TriageStatus = "new" | "verified" | "accepted" | "false_positive" | "resolved";
export const TRIAGE_STATUSES: TriageStatus[] = [
  "new",
  "verified",
  "accepted",
  "false_positive",
  "resolved",
];

export type ModuleStatus = "active" | "maintenance" | "disabled";
export type Plan = "free" | "starter" | "pro" | "internal_full";
export const PLANS: Plan[] = ["free", "starter", "pro", "internal_full"];

export interface ScanCounts {
  total: number;
  queued: number;
  running: number;
  completed: number;
  failed: number;
  timed_out: number;
  cancelled: number;
  last_24h: number;
}

export type SeverityTotals = Record<Severity, number> & { total: number };

export interface ModuleRate {
  check_id: string;
  runs: number;
  failed: number;
  safe_stopped: number;
  success_rate: number | null;
}

export interface QueueView {
  available: boolean;
  stream_length: number | null;
  lag: number | null;
  pending: number | null;
  consumers: number | null;
  busiest_idle_ms: number | null;
}

export interface ScannerInfo {
  consumer: string;
  version: string;
  started_at: string;
  workers: number;
  check_concurrency: number;
  host_rps: number;
  host_burst: number;
  max_requests_per_scan: number;
  request_timeout_ms: number;
  active_enabled: boolean;
  active_oob: boolean;
  repo_scans: boolean;
}

export interface AuditDetail {
  id: number;
  actor: string;
  actor_email: string | null;
  action: string;
  target: string;
  at: string;
  changes: Record<string, string>;
  ip_hash: string | null;
}

export interface ErrorItem {
  source: "scan" | "module" | "sentry";
  at: string | null;
  title: string;
  detail: string;
  count: number | null;
  link: string | null;
}

export interface SentryView {
  configured: boolean;
  issues: ErrorItem[];
  error: string | null;
}

export interface Overview {
  scans: ScanCounts;
  findings: SeverityTotals;
  modules: ModuleRate[];
  health: HealthResponse;
  queue: QueueView;
  scanners: ScannerInfo[];
  recent_audit: AuditDetail[];
  recent_errors: ErrorItem[];
  sentry: SentryView;
}

export interface GateView {
  gate: "L" | "M";
  measured: boolean;
  meets_gate: boolean;
  source: string;
  precision: number | null;
  recall: number | null;
  false_positive_rate: number | null;
  tp: number;
  fp: number;
  fn: number;
  targets: number;
}

export interface CenterModule {
  key: string;
  name: string;
  category: string;
  enabled_global: boolean;
  min_plan: Plan;
  maintenance: boolean;
  status: ModuleStatus;
  stage: "ga" | "beta";
  is_check: boolean;
  gate: GateView | null;
  enable_blocked: string | null;
}

export interface ModuleHandover {
  key: string;
  check: string;
}

export type ModuleLifecycle = "live" | "maintenance" | "off" | "planned";

export interface ModuleStatusRow {
  key: string;
  name: string;
  category: string;
  status: ModuleLifecycle;
  plan: Plan;
  scope: "passive" | "active" | "repo" | "feature";
  gate: GateView | null;
  owns: string[];
  takes_over: ModuleHandover[];
  hands_over: ModuleHandover[];
  last_change: string | null;
}

export interface ModuleChangelogEntry {
  at: string;
  source: "migration" | "admin";
  kind: string;
  ref: string;
  title: string;
  modules: string[];
  changes: Record<string, string>;
}

export interface ModuleStatusView {
  summary: {
    live_checks: number;
    plans: { key: string; modules: number; active_modules: number }[];
  };
  modules: ModuleStatusRow[];
  changelog: ModuleChangelogEntry[];
}

export interface TriageStats {
  groups: number;
  verified: number;
  accepted: number;
  false_positive: number;
  resolved: number;
  false_positive_rate: number | null;
}

export interface ModuleStats {
  check_id: string;
  runs_7d: number;
  failed_7d: number;
  safe_stopped_7d: number;
  success_rate_7d: number | null;
  triage: TriageStats;
}

export interface OwnershipProof {
  kind: "project" | "one_time" | "none";
  method: string | null;
  verified_at: string | null;
}

export interface AdminScan {
  id: string;
  target_url: string;
  lifecycle: Lifecycle;
  status: string;
  error: string | null;
  trigger: string;
  kind: "site" | "repo";
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number | null;
  checks: number;
  failed_checks: string[];
  score: number | null;
  project_id: string | null;
  project_name: string | null;
  owner_email: string | null;
  ownership: OwnershipProof;
  can_cancel: boolean;
  can_rerun: boolean;
}

export interface ActiveTestingState {
  approved: boolean;
  scanner_switch: "on" | "off" | "unknown";
  global_kill: boolean;
  modules_on: string[];
  oob_configured: boolean;
  effective: "on" | "off";
}

export interface Orchestration {
  counts: ScanCounts;
  queue: QueueView;
  scanners: ScannerInfo[];
  passive_limits: Record<string, number> | null;
  active_limits: Record<string, number>;
  active: ActiveTestingState;
}

export interface Classification {
  cwe: string[];
  cvss_vector: string | null;
  cvss_score: number | null;
  cves: string[];
  advisories: string[];
}

export interface FindingGroup {
  fingerprint: string;
  check_id: string;
  finding_key: string;
  severity: Severity;
  title: string;
  target_url: string;
  location: string | null;
  occurrences: number;
  first_seen: string;
  last_seen: string;
  latest_scan_id: string;
  latest_status: string;
  triage: TriageStatus;
  triage_note: string;
  triage_updated_at: string | null;
  classification: Classification;
  score_points: number;
  /** CISA KEV / FIRST EPSS over classification.cves (§18); null when there are no CVE ids. */
  threat?: ThreatView | null;
  /** Priority, fired policy rules, duplicates and SLA (docs/admin/risk-policy-sla.md). */
  risk?: RiskAssessment | null;
}

// ---- risk, policy and SLA (apps/api/guardhub_api/risk, docs/admin/risk-policy-sla.md) ----

export type Band = "P1" | "P2" | "P3" | "P4";
export const BANDS: Band[] = ["P1", "P2", "P3", "P4"];
export type SlaStatus = "on_track" | "due_soon" | "breached" | "met" | "not_applicable";
export const SLA_STATUSES: SlaStatus[] = [
  "breached",
  "due_soon",
  "on_track",
  "met",
  "not_applicable",
];
export type Criticality = "low" | "medium" | "high" | "critical";
export const CRITICALITIES: Criticality[] = ["low", "medium", "high", "critical"];
export type RiskFactorName =
  "cvss" | "asset_criticality" | "verification" | "exposure" | "threat" | "triage";

export interface RiskFactor {
  name: RiskFactorName;
  /** A machine code the UI translates (e.g. "kev", "active_proof"); `reason` is the English text. */
  value: string;
  points: number;
  reason: string;
  params: Record<string, string>;
}

export interface PolicyCondition {
  kind: string;
  value: string | null;
}

export interface PolicyEffect {
  min_band: Band | null;
  sla_days: number | null;
  flag: "escalate" | "reopen" | null;
}

export interface FiredPolicy extends PolicyEffect {
  id: string;
  conditions: PolicyCondition[];
  reasons: string[];
}

export interface DuplicateRef {
  fingerprint: string;
  check_id: string;
  finding_key: string;
  reason: string;
  params: Record<string, string>;
}

export interface SlaView {
  status: SlaStatus;
  band: Band | null;
  days: number | null;
  started_at: string;
  due_at: string | null;
  resolved_at: string | null;
  override_days: number | null;
  reason: string;
}

export interface RiskAssessment {
  score: number;
  band: Band | null;
  engine_band: Band | null;
  excluded: boolean;
  factors: RiskFactor[];
  policies: FiredPolicy[];
  flags: string[];
  reopened: boolean;
  effective_triage: TriageStatus;
  verification: "active_proof" | "evidence" | "indicative";
  exposure: "internet" | "repository";
  sla: SlaView;
  duplicates: DuplicateRef[];
  duplicate_of: DuplicateRef | null;
}

export interface PrioritisedFinding {
  fingerprint: string;
  check_id: string;
  finding_key: string;
  severity: Severity;
  title: string;
  target_url: string;
  location: string | null;
  project_id: string | null;
  project_name: string | null;
  asset_criticality: Criticality;
  triage: TriageStatus;
  occurrences: number;
  first_seen: string;
  last_seen: string;
  latest_scan_id: string;
  risk: RiskAssessment;
}

export interface SlaSummary {
  counts: Record<SlaStatus, Record<Band, number>>;
  by_band: Record<Band, number>;
  duplicates: number;
  excluded: number;
  assessed: number;
  capped: boolean;
  items: PrioritisedFinding[];
  generated_at: string;
}

export interface PolicyRule {
  id: string;
  conditions: PolicyCondition[];
  effect: PolicyEffect;
  enabled: boolean;
}

export interface PolicyConfig {
  rules: PolicyRule[];
  accepted_risk_requires_reason: boolean;
}

export type SlaTargets = Record<Band, number>;

export interface ConditionSpec {
  kind: string;
  value_type: "none" | "number" | "choice";
  choices: string[];
  minimum: number | null;
  maximum: number | null;
}

export interface WeightRow {
  factor: string;
  value: string;
  points: string;
}

export interface RiskSettings {
  policy: PolicyConfig;
  sla: SlaTargets;
  default_policy: PolicyConfig;
  default_sla: SlaTargets;
  policy_updated_at: string | null;
  policy_updated_by: string | null;
  sla_updated_at: string | null;
  sla_updated_by: string | null;
  weights: WeightRow[];
  band_thresholds: Record<string, number>;
  due_soon_percent: number;
  vocabulary: ConditionSpec[];
  flags: string[];
}

export interface AssetView {
  project_id: string;
  name: string;
  kind: string;
  target: string;
  owner_email: string | null;
  asset_criticality: Criticality;
}

/** Threat context of one finding: the worst over its CVEs (apps/api/guardhub_api/intel). */
export interface ThreatView {
  kev: boolean;
  kev_cves: string[];
  kev_date_added: string | null;
  ransomware: boolean;
  epss: number | null;
  epss_percentile: number | null;
  epss_cve: string | null;
  intel_fetched_at: string | null;
}

export interface IntelFeedStatus {
  state: "fresh" | "stale" | "never";
  fetched_at: string | null;
  count: number | null;
  catalog_version?: string | null;
  date_released?: string | null;
}

export interface IntelStatus {
  kev: IntelFeedStatus;
  epss: IntelFeedStatus;
  tracked_cves: number | null;
  stale_after_hours: number;
}

export interface RiskContribution {
  severity: Severity;
  count: number;
  weight: number;
  points: number;
}

export interface RiskView {
  scan_id: string;
  target_url: string;
  score: number | null;
  recomputed: number;
  formula: string;
  weights: Record<string, number>;
  contributions: RiskContribution[];
  findings: {
    check_id: string;
    finding_key: string;
    severity: Severity;
    title: string;
    points: number;
    cwe: string[];
  }[];
  capped_at_zero: boolean;
}

export interface Monitoring {
  health: HealthResponse;
  components: HealthCheck[];
  queue: QueueView;
  scanners: ScannerInfo[];
  recent_errors: ErrorItem[];
  sentry: SentryView;
}

export interface KillState {
  scope: string;
  engaged: boolean;
}

/** GET /admin/active/owner-scan: what still blocks an owner-target active scan (ADR-0008 §8). */
export type OwnerScanLock =
  "approval" | "modules" | "kill_switch" | "scanner_switch" | "target" | "origin_busy";

export interface OwnerScanReadiness {
  approved: boolean;
  modules_on: string[];
  oob_configured: boolean;
  kill_engaged: boolean;
  scanner_switch: "on" | "off" | "unknown";
  targets: { id: string; host: string; origin: string }[];
  blocked_by: OwnerScanLock[];
}

export interface OwnerScanStarted {
  scan_id: string;
  consent_id: string;
  origin: string;
  checks: string[];
  exclude: string[];
  idor_accounts: boolean;
}

// ---- configuration & feature flags (GET /admin/config, Prompt 2 §1) ----

export type SettingValue = number | boolean | string;

export interface ConfigSetting {
  key: string;
  group: "maintenance" | "flags" | "scans" | "concurrency" | "rate_limits";
  kind: "int" | "bool" | "text";
  value: SettingValue;
  default: SettingValue;
  overridden: boolean;
  minimum: number | null;
  maximum: number | null;
  max_length: number | null;
  updated_at: string | null;
  updated_by: string | null;
}

export interface ConfigEnv {
  name: string;
  kind: "value" | "secret" | "hidden";
  configured: boolean;
  value: string | null;
}

export interface ConfigChange {
  id: number;
  at: string;
  action: "config.changed" | "config.reset" | "config.reverted";
  actor: string;
  actor_email: string | null;
  key: string;
  old: string;
  new: string;
  reason: string;
  revertible: boolean;
}

export interface ConfigView {
  settings: ConfigSetting[];
  environment: ConfigEnv[];
  history: ConfigChange[];
  cache_seconds: number;
}

// ---- operational alerts (GET /admin/alerts, Prompt 2 §2) ----

export type OpsAlertRuleKind =
  "critical_finding" | "scan_failures" | "worker_offline" | "api_errors";
/** Event alerts have no rule (nothing to measure): raised by CD gate E-oob, resolved by an admin. */
export type OpsAlertEventKind = "oob_unreachable";
export type OpsAlertKind = OpsAlertRuleKind | OpsAlertEventKind;
export const OPS_ALERT_EVENT_KINDS: readonly OpsAlertEventKind[] = ["oob_unreachable"];
export const isOpsAlertEvent = (kind: OpsAlertKind): kind is OpsAlertEventKind =>
  (OPS_ALERT_EVENT_KINDS as readonly string[]).includes(kind);

export interface OpsAlertRule {
  kind: OpsAlertRuleKind;
  enabled: boolean;
  threshold: number;
  window_minutes: number;
  email: boolean;
  muted_until: string | null;
  escalate_after_minutes: number | null;
  updated_at: string;
}

export interface OpsAlert {
  id: string;
  kind: OpsAlertKind;
  status: "open" | "acknowledged" | "resolved";
  value: number;
  threshold: number;
  opened_at: string;
  last_seen_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  resolved_automatically: boolean;
  emailed_at: string | null;
  escalated_at: string | null;
  email_error: string | null;
}

export interface OpsAlertsView {
  open: OpsAlert[];
  recent: OpsAlert[];
  rules: OpsAlertRule[];
  email_configured: boolean;
  admin_recipients: number;
}

// ---- reports (GET /admin/reports/{kind}, Prompt 2 §3) ----

export const REPORT_KINDS = [
  "platform",
  "modules",
  "scans",
  "findings",
  "customers",
  "risk_trend",
] as const;
export type ReportKind = (typeof REPORT_KINDS)[number];
export const REPORT_DAYS = [7, 30, 90] as const;

export interface ReportView {
  kind: ReportKind;
  days: number;
  columns: string[];
  rows: (string | number | null)[][];
  total_rows: number;
  truncated: boolean;
  masked: boolean;
  generated_at: string;
}

export interface ReportSchedule {
  frequency: "weekly" | "monthly";
  enabled: boolean;
  last_sent_at: string | null;
  updated_at: string;
}

// ---- integrations (Prompt 2 §4) ----

export const API_KEY_SCOPES = ["projects:read", "scans:read", "scans:trigger"] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];
export const API_KEY_DAYS = [30, 90, 180, 365] as const;

export interface ApiKeyView {
  id: string;
  name: string;
  prefix: string;
  owner_email: string | null;
  scopes: ApiKeyScope[];
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  status: "active" | "expired" | "revoked";
}

export interface CreatedApiKey {
  key: ApiKeyView;
  secret: string;
}

export interface EndpointTraffic {
  endpoint: string;
  requests: number;
  client_errors: number;
  server_errors: number;
  rate_limited: number;
  error_rate: number;
  avg_ms: number;
  p95_ms: number | null;
}

export const WEBHOOK_EVENTS = ["scan.completed", "ops_alert.opened", "ping"] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];

export interface WebhookDeliveryView {
  id: string;
  event: string;
  status: "pending" | "sent" | "failed";
  attempts: number;
  http_status: number | null;
  error: string | null;
  created_at: string;
  delivered_at: string | null;
}

export interface WebhookView {
  id: string;
  name: string;
  url: string;
  events: WebhookEvent[];
  enabled: boolean;
  created_at: string;
  deliveries: WebhookDeliveryView[];
}

export interface CreatedWebhook {
  webhook: WebhookView;
  secret: string;
}

// ---- users & sessions (Prompt 2 §5) ----

export interface AdminAccount {
  id: string;
  email: string;
  role: "user" | "admin";
  /** The console role (RBAC, docs/admin/rbac.md); admins only. */
  admin_role?: AdminRole | null;
  locale: string;
  totp_enabled: boolean;
  created_at: string;
  disabled_at: string | null;
  last_login_at: string | null;
  sessions: number;
}

// ---- console roles and approvals (RBAC, docs/admin/rbac.md) ----

export const ADMIN_ROLES = [
  "super_admin",
  "system_admin",
  "security_admin",
  "module_manager",
  "scan_operator",
  "support",
  "finance",
  "analyst",
] as const;
export type AdminRole = (typeof ADMIN_ROLES)[number];

/** GET /admin/me: the signed-in admin's console role and permissions. */
export interface ConsoleMe {
  id: string;
  email: string;
  admin_role: AdminRole | null;
  permissions: string[];
  /** Wired critical action -> the permission it needs. */
  critical: Record<string, string>;
}

export interface ApprovalView {
  id: string;
  action: string;
  target: string;
  payload: Record<string, string>;
  reason: string;
  requested_by: string | null;
  requested_by_email: string | null;
  requested_at: string;
  status: "pending" | "approved" | "rejected" | "expired" | "executed";
  decided_by: string | null;
  decided_at: string | null;
  expires_at: string;
}

/** The 202 answer of a critical action that waits for a second admin. */
export interface PendingApproval {
  pending: true;
  approval: ApprovalView;
}

export function isPendingApproval(value: unknown): value is PendingApproval {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { pending?: unknown }).pending === true &&
    typeof (value as { approval?: unknown }).approval === "object"
  );
}

export interface AccountSession {
  jti: string;
  issued_at: number;
  expires_at: number;
  ip_hash: string;
  client: string;
}

export interface AdminInviteView {
  id: string;
  email: string;
  created_at: string;
  expires_at: string;
  status: "pending" | "accepted" | "expired" | "revoked";
}

export interface FailedSignIns {
  hours: number;
  total: number;
  by_account: Record<string, number>;
  recent: {
    at: string;
    kind: "password" | "two_factor";
    account: string | null;
    ip_hash: string;
  }[];
}

// ---- billing (Phase 5C; charging off) ----

export interface PlanLimits {
  key: Plan;
  rank: number;
  max_sites: number;
  scans_per_day: number;
  concurrent_scans: number;
  trial_days: number;
  public: boolean;
  /** Monitoring schedules the plan allows. */
  scan_frequencies: ("weekly" | "daily")[];
}

/** One switched-on module and whether the account's plan covers it. */
export interface ModuleCoverage {
  key: string;
  name: string;
  category: string;
  included: boolean;
  /** An active test: also needs ownership proof and the active-testing locks. */
  active: boolean;
  min_plan: Plan;
}

export interface BillingView {
  plan: PlanLimits["key"];
  status: string;
  trial_ends_at: string | null;
  trial_available: boolean;
  limits: PlanLimits;
  usage: { sites: number; scans_today: number };
  plans: PlanLimits[];
  charging_live: boolean;
  /** Paid plans a checkout can start for; empty while none can open. */
  checkout_plans: PlanLimits["key"][];
  /** The checkout is the sandbox rehearsal: no real money, the plan does not change. */
  checkout_test?: boolean;
  coverage: ModuleCoverage[];
}

export interface AdminBillingView {
  plans: PlanLimits[];
  subscriptions: {
    user_id: string;
    email: string;
    plan: string;
    effective_plan: string;
    status: string;
    trial_ends_at: string | null;
    provider: string | null;
    updated_at: string;
  }[];
  charging_enabled: boolean;
  provider: string;
  iyzico_configured: boolean;
  iyzico_live_host: boolean;
  kvkk_published: boolean;
  sandbox_rehearsal_users: number;
  charging_live: boolean;
}

// Verified sites (profile prompt, item 2)
export type SiteStatus = "verified" | "expired" | "failed" | "pending";

export interface SiteRow {
  source: "trusted_domain" | "project";
  id: string;
  origin: string;
  host: string;
  name: string | null;
  status: SiteStatus;
  method: string | null;
  last_verified_at: string | null;
  last_checked_at: string | null;
  last_error: string | null;
  project_ids: string[];
  trusted_domain_status: string | null;
}

// Observe-only scans without an ownership proof (profile prompt item 3)
export interface ObserveReadiness {
  enabled: boolean;
  checks: string[];
  needs_verified_site: string[];
  statement: string;
  statement_version: string;
  statement_sha256: string;
}

// ---- customers (tenants), docs/admin/tenants.md: metadata and counts only ----

export const CUSTOMER_STATUSES = ["active", "suspended", "archived", "disabled"] as const;
export type CustomerStatus = (typeof CUSTOMER_STATUSES)[number];

export interface CustomerRow {
  id: string;
  email: string;
  display_name: string | null;
  company: string | null;
  created_at: string;
  last_login_at: string | null;
  last_activity_at: string | null;
  plan: string;
  sites: number;
  scans_30d: number;
  open_findings: number;
  status: CustomerStatus;
}

export const LIMIT_KEYS = ["max_sites", "scans_per_day", "concurrent_scans"] as const;
export type LimitKey = (typeof LIMIT_KEYS)[number];
export type LimitSet = Record<LimitKey, number>;
export type CustomLimitSet = Record<LimitKey, number | null>;

export interface CustomerUsage {
  plan: string;
  plan_limits: LimitSet;
  custom: CustomLimitSet;
  effective: LimitSet;
  used: LimitSet;
  remaining: LimitSet;
}

export interface CustomerInviteView {
  id: string;
  email: string;
  mode: "invite" | "direct";
  user_id: string | null;
  created_at: string;
  expires_at: string;
  status: "pending" | "accepted" | "expired" | "revoked";
}

export interface CreatedCustomer {
  customer_id: string | null;
  invite: CustomerInviteView;
  /** Shown once: only its keyed hash is stored. */
  link: string;
}

export interface CustomerDetail {
  id: string;
  email: string;
  display_name: string | null;
  company: string | null;
  /** Internal: never shown to the customer. */
  admin_note: string | null;
  locale: string;
  created_at: string;
  last_login_at: string | null;
  last_activity_at: string | null;
  status: CustomerStatus;
  suspended_at: string | null;
  suspended_reason: string | null;
  archived_at: string | null;
  archived_reason: string | null;
  two_factor: boolean;
  password_set: boolean;
  plan: string;
  subscription_status: string;
  trial_ends_at: string | null;
  sites: number;
  scans_total: number;
  scans_30d: number;
  open_findings: number;
  findings_by_severity: Record<Severity, number>;
  usage: CustomerUsage;
  invite: CustomerInviteView | null;
}

export interface CustomerModule {
  key: string;
  name: string;
  category: string;
  is_check: boolean;
  is_active: boolean;
  enabled_global: boolean;
  maintenance: boolean;
  min_plan: string;
  override: boolean | null;
  override_set_at: string | null;
  can_enable: boolean;
  effective: boolean;
}

export interface CustomerKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  created_at: string;
  expires_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  status: "active" | "expired" | "revoked";
}

export interface CustomerAccess {
  api_keys: CustomerKey[];
  sessions: AccountSession[];
}

export interface ExportView {
  id: string;
  status: "pending" | "ready" | "failed" | "expired";
  requested_by: "self" | "admin";
  created_at: string;
  finished_at: string | null;
  expires_at: string;
  size_bytes: number | null;
  error: string | null;
}

export interface ActivityRow {
  at: string;
  actor: string;
  action: string;
  metadata: Record<string, string>;
}

/** Support access (docs/admin/support-access.md, apps/api/guardhub_api/admin/support.py). */
export type SupportGrantStatus =
  "pending" | "active" | "expired" | "revoked" | "rejected" | "failed";
export const SUPPORT_DURATIONS = [15, 30, 60, 120, 240] as const;
export const SUPPORT_REASON_MIN = 10;
export const SUPPORT_REASON_MAX = 500;

export interface SupportGrant {
  id: string;
  tenant_id: string;
  tenant_email: string | null;
  requested_by: string | null;
  requested_by_email: string | null;
  reason: string;
  scope: "read";
  duration_minutes: number;
  approval_id: string | null;
  approval_status: string | null;
  approved_by: string | null;
  approved_by_email: string | null;
  approved_at: string | null;
  starts_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  created_at: string;
  status: SupportGrantStatus;
  seconds_left: number;
  /** Requested by the signed-in admin: only then can the customer view be opened. */
  mine: boolean;
}

export interface SupportProject {
  id: string;
  name: string;
  kind: "site" | "repo";
  target_url: string;
  verified: boolean;
  scan_frequency: string;
  created_at: string;
  last_scan: ScanSummary | null;
}

/** What the customer sees about support access to their account (never who). */
export interface CustomerSupportGrant {
  id: string;
  by: "support";
  reason: string;
  scope: "read";
  duration_minutes: number;
  requested_at: string;
  starts_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  status: SupportGrantStatus;
}

export function supportTone(
  status: SupportGrantStatus,
): "ok" | "warn" | "crit" | "info" | "neutral" | "locked" {
  if (status === "active") return "warn";
  if (status === "pending") return "info";
  if (status === "failed") return "crit";
  return "neutral";
}

/** mm:ss of the time left (minutes may exceed 59: a grant lasts at most 240 minutes). */
export function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const mm = Math.floor(s / 60);
  const ss = s % 60;
  return `${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
}

/** iyzico subscriptions (admin): catalogue reference codes and each tenant's re-fetched state. */
export interface IyzicoAdminView {
  configured: boolean;
  environment: "sandbox" | "live" | null;
  merchant_id_configured: boolean;
  webhook_url: string;
  last_webhook: { at: string; event_type: string | null; outcome: string } | null;
  catalog: {
    environment: string;
    kind: "product" | "plan";
    key: string;
    name: string;
    reference_code: string;
    price: string | null;
    currency: string | null;
    payment_interval: string | null;
    guardhub_plan: string | null;
  }[];
  subscriptions: {
    id: string;
    user_id: string;
    email: string;
    environment: string;
    plan_key: string;
    subscription_reference_code: string | null;
    iyzico_status: string;
    billing_status:
      | "checkout"
      | "active"
      | "pending"
      | "past_due"
      | "upgraded"
      | "canceled"
      | "expired"
      | "failed";
    test: boolean;
    last_synced_at: string | null;
    last_error_code: string | null;
    created_at: string;
  }[];
}
