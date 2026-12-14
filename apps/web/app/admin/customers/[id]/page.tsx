/**
 * One customer (tenant), docs/admin/tenants.md: overview, modules & limits, access, data export,
 * activity and support. Metadata and counts only: no finding content, evidence or request data
 * is fetched or shown here, except on the Support tab while the signed-in admin holds an active,
 * approved support grant (docs/admin/support-access.md): that read-only view comes from the API's
 * support context, which the database limits to this customer and the grant's time window.
 * The API enforces tenants.view / tenants.manage; this page only hides controls a role lacks.
 */
import type { ReactNode } from "react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { getFormatter, getTranslations } from "next-intl/server";
import {
  CustomerAction,
  EditCustomer,
  HoldControl,
  LimitsForm,
  ModuleOverride,
  NewSetPasswordLink,
  SendPasswordReset,
} from "@/components/admin/CustomerControls";
import { CustomerPlan } from "@/components/admin/CustomerPlan";
import { CustomerStatusBadge } from "@/components/admin/CustomerStatus";
import { SupportTab } from "@/components/admin/SupportViews";
import { KV, PageHeader, Panel, Stat, StatusBadge } from "@/components/admin/Stat";
import { SeverityBadge } from "@/components/scan/SeverityBadge";
import { DataTable } from "@/components/ui/DataTable";
import { Tabs } from "@/components/ui/Tabs";
import { ApiError } from "@/lib/api";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import {
  LIMIT_KEYS,
  type ActivityRow,
  type ConsoleMe,
  type CustomerAccess,
  type CustomerDetail,
  type CustomerModule,
  type ExportView,
} from "@/lib/admin-types";
import type { Severity } from "@/lib/types";

const TABS = ["overview", "modules", "access", "export", "activity", "support"] as const;
type Tab = (typeof TABS)[number];
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.customers");
  return { title: t("detailTitle") };
}

/** null when the API refuses (e.g. a role without the permission) or is unavailable; signed-out
 * and missing-customer answers go through loadProtected (sign-in redirect, 404). */
async function load<T>(path: string): Promise<T | null> {
  return loadProtected(async () => {
    try {
      return await serverApiFetch<T>(path);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 404)) throw err;
      if (err instanceof ApiError && err.status === 403 && err.code.startsWith("mfa")) throw err;
      return null;
    }
  });
}

export default async function CustomerPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{
    tab?: string | string[];
    grant?: string | string[];
    project?: string | string[];
    scan?: string | string[];
  }>;
}) {
  const { id } = await params;
  const { tab: rawTab, grant, project, scan } = await searchParams;
  const one = (v: string | string[] | undefined) => (typeof v === "string" && v ? v : null);
  const tab: Tab = TABS.includes(rawTab as Tab) ? (rawTab as Tab) : "overview";
  const base = `/admin/customers/${encodeURIComponent(id)}`;
  const [customer, me] = await Promise.all([
    load<CustomerDetail>(base),
    load<ConsoleMe>("/admin/me"),
  ]);
  if (!customer) notFound();
  const permissions = new Set(me?.permissions ?? []);
  const canManage = permissions.has("tenants.manage");

  const t = await getTranslations("adminCenter.customers");
  const tConsole = await getTranslations("adminCenter.console");
  const tAdmin = await getTranslations("admin");
  const tp = await getTranslations("billing.plan");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  const plan = (key: string) => (tp.has(key) ? tp(key) : key);

  const header = (
    <PageHeader
      eyebrow={tConsole("eyebrow")}
      title={customer.display_name || customer.email}
      intro={[customer.email, customer.company].filter(Boolean).join(" · ")}
      actions={<CustomerStatusBadge status={customer.status} />}
    />
  );
  const tabs = (
    <Tabs
      label={t("tabsLabel")}
      current={tab}
      items={TABS.map((k) => ({ key: k, href: `${base}?tab=${k}`, label: t(`tabs.${k}`) }))}
    />
  );
  const back = (
    <p className="text-sm">
      <Link href="/admin/customers" className="gh-link">
        {t("back")}
      </Link>
    </p>
  );

  let body: ReactNode = null;

  if (tab === "overview") {
    const u = customer.usage;
    body = (
      <>
        {customer.status === "suspended" || customer.status === "archived" ? (
          <Panel
            id="hold-h"
            title={t(`status.${customer.status}`)}
            intro={t("overview.holdIntro")}
            emphasis={customer.status === "suspended" ? "crit" : "neutral"}
          >
            <KV
              rows={[
                {
                  label: t("overview.since"),
                  value: when(
                    customer.status === "suspended" ? customer.suspended_at : customer.archived_at,
                  ),
                },
                {
                  label: t("overview.reason"),
                  value:
                    (customer.status === "suspended"
                      ? customer.suspended_reason
                      : customer.archived_reason) ?? "-",
                },
              ]}
            />
          </Panel>
        ) : null}
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Stat label={t("overview.sites")} value={customer.sites} />
          <Stat
            label={t("overview.scans")}
            value={customer.scans_total}
            hint={t("overview.scans30d", { count: customer.scans_30d })}
          />
          <Stat label={t("overview.openFindings")} value={customer.open_findings} />
          <Stat label={t("overview.plan")} value={plan(customer.plan)} />
        </dl>
        {permissions.has("plans.assign") ? (
          <Panel id="plan-h" title={t("plan.title")} intro={t("plan.intro")}>
            <CustomerPlan customerId={customer.id} current={customer.plan} />
          </Panel>
        ) : null}
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel
            id="account-h"
            title={t("overview.accountTitle")}
            intro={t("overview.accountIntro")}
          >
            <KV
              rows={[
                { label: t("cols.created"), value: when(customer.created_at) },
                { label: t("cols.lastSignIn"), value: when(customer.last_login_at) },
                { label: t("cols.lastActivity"), value: when(customer.last_activity_at) },
                {
                  label: t("overview.subscription"),
                  value: `${plan(customer.plan)} · ${t.has(`subscription.${customer.subscription_status}`) ? t(`subscription.${customer.subscription_status}`) : customer.subscription_status}`,
                },
                ...(customer.trial_ends_at
                  ? [{ label: t("overview.trialEnds"), value: when(customer.trial_ends_at) }]
                  : []),
                {
                  label: t("overview.twoFactor"),
                  value: (
                    <StatusBadge tone={customer.two_factor ? "ok" : "warn"}>
                      {customer.two_factor ? t("overview.on") : t("overview.notYet")}
                    </StatusBadge>
                  ),
                },
                {
                  label: t("overview.password"),
                  value: (
                    <StatusBadge tone={customer.password_set ? "ok" : "warn"}>
                      {customer.password_set
                        ? t("overview.passwordSet")
                        : t("overview.passwordNotSet")}
                    </StatusBadge>
                  ),
                },
              ]}
            />
            {!customer.password_set && canManage ? (
              <div className="mt-3">
                <NewSetPasswordLink userId={customer.id} />
              </div>
            ) : null}
            {customer.password_set && canManage && customer.status === "active" ? (
              <div className="mt-3">
                <SendPasswordReset userId={customer.id} email={customer.email} />
              </div>
            ) : null}
          </Panel>
          <Panel
            id="severity-h"
            title={t("overview.findingsTitle")}
            intro={t("overview.findingsIntro")}
          >
            <ul className="space-y-2 text-sm">
              {SEVERITIES.map((s) => (
                <li key={s} className="flex items-center justify-between gap-3">
                  <SeverityBadge severity={s} />
                  <span className="tabular-nums">{customer.findings_by_severity[s] ?? 0}</span>
                </li>
              ))}
            </ul>
          </Panel>
        </div>
        <Panel id="usage-h" title={t("overview.usageTitle")} intro={t("overview.usageIntro")}>
          <div className="overflow-x-auto">
            <table className="gh-table-admin">
              <caption className="sr-only">{t("overview.usageTitle")}</caption>
              <thead>
                <tr>
                  <th scope="col">{t("limits.limit")}</th>
                  <th scope="col">{t("limits.used")}</th>
                  <th scope="col">{t("limits.effective")}</th>
                  <th scope="col">{t("limits.remaining")}</th>
                  <th scope="col">{t("limits.source")}</th>
                </tr>
              </thead>
              <tbody>
                {LIMIT_KEYS.map((k) => (
                  <tr key={k}>
                    <th scope="row" className="text-sm font-normal">
                      {t(`limits.fields.${k}`)}
                    </th>
                    <td className="tabular-nums">{u.used[k]}</td>
                    <td className="tabular-nums">{u.effective[k]}</td>
                    <td className="tabular-nums">
                      <StatusBadge tone={u.remaining[k] > 0 ? "ok" : "warn"}>
                        {u.remaining[k]}
                      </StatusBadge>
                    </td>
                    <td className="text-xs">
                      {u.custom[k] === null ? t("limits.fromPlan") : t("limits.custom")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        {canManage ? (
          <>
            <Panel id="edit-h" title={t("edit.title")} intro={t("edit.intro")}>
              <EditCustomer
                userId={customer.id}
                displayName={customer.display_name}
                company={customer.company}
                adminNote={customer.admin_note}
              />
            </Panel>
            <Panel id="state-h" title={t("hold.title")} intro={t("hold.intro")} emphasis="locked">
              <div className="flex flex-wrap gap-4">
                <HoldControl
                  userId={customer.id}
                  email={customer.email}
                  verb={customer.suspended_at ? "unsuspend" : "suspend"}
                />
                <HoldControl
                  userId={customer.id}
                  email={customer.email}
                  verb={customer.archived_at ? "unarchive" : "archive"}
                />
              </div>
            </Panel>
          </>
        ) : customer.admin_note ? (
          <Panel id="note-h" title={t("edit.note")} intro={t("edit.noteIntro")}>
            <p className="text-sm whitespace-pre-line">{customer.admin_note}</p>
          </Panel>
        ) : null}
      </>
    );
  }

  if (tab === "modules") {
    const modules = await load<CustomerModule[]>(`${base}/modules`);
    body = (
      <>
        <Panel id="limits-h" title={t("limits.title")} intro={t("limits.intro")}>
          {canManage ? (
            <LimitsForm
              userId={customer.id}
              custom={customer.usage.custom}
              planLimits={customer.usage.plan_limits}
            />
          ) : (
            <KV
              rows={LIMIT_KEYS.map((k) => ({
                key: k,
                label: t(`limits.fields.${k}`),
                value: customer.usage.effective[k],
              }))}
            />
          )}
        </Panel>
        <Panel id="modules-h" title={t("modules.title")} intro={t("modules.intro")}>
          {!modules ? (
            <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
          ) : (
            <DataTable
              framed={false}
              caption={t("modules.title")}
              tableClassName="min-w-[48rem]"
              search={{ label: t("modules.search"), placeholder: t("modules.searchPlaceholder") }}
              filters={[
                {
                  key: "effective",
                  label: t("modules.colEffective"),
                  options: [
                    { value: "on", label: t("modules.runs") },
                    { value: "off", label: t("modules.notRun") },
                  ],
                },
                {
                  key: "override",
                  label: t("modules.colOverride"),
                  options: [
                    { value: "default", label: t("modules.choice.default") },
                    { value: "on", label: t("modules.choice.on") },
                    { value: "off", label: t("modules.choice.off") },
                  ],
                },
              ]}
              columns={[
                { key: "module", header: t("modules.colModule"), rowHeader: true, sortable: true },
                { key: "global", header: t("modules.colGlobal") },
                { key: "override", header: t("modules.colOverride") },
                { key: "effective", header: t("modules.colEffective"), sortable: true },
              ]}
              defaultSort={{ key: "module", dir: "ascending" }}
              rows={modules.map((m) => ({
                id: m.key,
                search: `${m.name} ${m.key} ${m.category}`,
                filter: {
                  effective: m.effective ? "on" : "off",
                  override: m.override === null ? "default" : m.override ? "on" : "off",
                },
                sort: { module: m.name, effective: m.effective ? 0 : 1 },
                cells: {
                  module: (
                    <span className="text-sm font-medium">
                      {m.name}
                      <span className="gh-muted block font-mono text-xs font-normal">{m.key}</span>
                    </span>
                  ),
                  global: (
                    <span className="space-y-1 text-xs">
                      <StatusBadge tone={m.enabled_global ? "ok" : "neutral"}>
                        {m.enabled_global ? t("modules.globalOn") : t("modules.globalOff")}
                      </StatusBadge>
                      {m.maintenance ? (
                        <span className="block">
                          <StatusBadge tone="warn">{t("modules.maintenance")}</StatusBadge>
                        </span>
                      ) : null}
                      {m.is_active ? (
                        <span className="block">
                          <StatusBadge tone="locked">{t("modules.activeGate")}</StatusBadge>
                        </span>
                      ) : null}
                    </span>
                  ),
                  override: canManage ? (
                    <ModuleOverride userId={customer.id} module={m} />
                  ) : (
                    <span className="text-xs">
                      {t(
                        `modules.choice.${m.override === null ? "default" : m.override ? "on" : "off"}`,
                      )}
                    </span>
                  ),
                  effective: (
                    <StatusBadge tone={m.effective ? "ok" : "neutral"}>
                      {m.effective ? t("modules.runs") : t("modules.notRun")}
                    </StatusBadge>
                  ),
                },
              }))}
              empty={{ title: t("modules.emptyTitle"), body: t("modules.emptyBody") }}
            />
          )}
        </Panel>
      </>
    );
  }

  if (tab === "access") {
    const access = await load<CustomerAccess>(`${base}/access`);
    const at = (s: number) =>
      format.dateTime(new Date(s * 1000), {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: "UTC",
      });
    body = !access ? (
      <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
    ) : (
      <>
        <Panel
          id="keys-h"
          title={t("access.keysTitle")}
          intro={t("access.keysIntro")}
          actions={
            canManage && access.api_keys.some((k) => k.status === "active") ? (
              <CustomerAction
                path={`${base}/api-keys/revoke-all`}
                label={t("access.revokeAll")}
                confirm={t("access.revokeAllConfirm")}
                done={t("access.revoked")}
                variant="danger"
              />
            ) : null
          }
        >
          <DataTable
            framed={false}
            caption={t("access.keysTitle")}
            columns={[
              { key: "name", header: t("access.colName"), rowHeader: true, sortable: true },
              { key: "status", header: t("cols.status") },
              { key: "used", header: t("access.colLastUsed"), sortable: true },
              { key: "expires", header: t("access.colExpires"), sortable: true },
              { key: "revoke", header: t("access.revoke"), hideHeader: true },
            ]}
            rows={access.api_keys.map((k) => ({
              id: k.id,
              sort: { name: k.name, used: k.last_used_at, expires: k.expires_at },
              cells: {
                name: (
                  <span className="text-sm">
                    {k.name}
                    <span className="gh-muted block font-mono text-xs">
                      {k.prefix}… · {k.scopes.join(", ")}
                    </span>
                  </span>
                ),
                status: (
                  <StatusBadge tone={k.status === "active" ? "ok" : "neutral"}>
                    {t(`access.keyStatus.${k.status}`)}
                  </StatusBadge>
                ),
                used: <span className="text-xs">{when(k.last_used_at)}</span>,
                expires: <span className="text-xs">{when(k.expires_at)}</span>,
                revoke:
                  canManage && k.status === "active" ? (
                    <CustomerAction
                      path={`${base}/api-keys/${encodeURIComponent(k.id)}/revoke`}
                      label={t("access.revoke")}
                      ariaLabel={t("access.revokeNamed", { name: k.name })}
                      done={t("access.revoked")}
                    />
                  ) : null,
              },
            }))}
            empty={{ title: t("access.noKeysTitle"), body: t("access.noKeysBody") }}
          />
        </Panel>
        <Panel
          id="sessions-h"
          title={t("access.sessionsTitle")}
          intro={t("access.sessionsIntro")}
          actions={
            canManage && access.sessions.length ? (
              <CustomerAction
                path={`${base}/sessions/end`}
                label={t("access.endAll")}
                confirm={t("access.endAllConfirm")}
                done={t("access.ended")}
                variant="danger"
              />
            ) : null
          }
        >
          {access.sessions.length === 0 ? (
            <p className="gh-muted text-sm">{t("access.noSessions")}</p>
          ) : (
            <ul className="space-y-1 text-sm">
              {access.sessions.map((s) => (
                <li key={s.jti} className="flex flex-wrap justify-between gap-2">
                  <span>{s.client || t("access.unknownClient")}</span>
                  <span className="gh-muted text-xs">
                    {t("access.sessionTimes", {
                      issued: at(s.issued_at),
                      expires: at(s.expires_at),
                    })}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </>
    );
  }

  if (tab === "export") {
    const list = (await load<ExportView[]>(`${base}/exports`)) ?? [];
    body = (
      <Panel
        id="export-h"
        title={t("export.title")}
        intro={t("export.intro")}
        actions={
          canManage ? (
            <CustomerAction
              path={`${base}/exports`}
              label={t("export.request")}
              done={t("export.requested")}
              variant="primary"
            />
          ) : null
        }
      >
        <DataTable
          framed={false}
          caption={t("export.title")}
          columns={[
            { key: "created", header: t("export.colRequested"), rowHeader: true, sortable: true },
            { key: "by", header: t("export.colBy") },
            { key: "status", header: t("cols.status") },
            { key: "size", header: t("export.colSize"), className: "tabular-nums" },
            { key: "expires", header: t("export.colExpires") },
          ]}
          defaultSort={{ key: "created", dir: "descending" }}
          rows={list.map((e) => ({
            id: e.id,
            sort: { created: e.created_at },
            cells: {
              created: <span className="text-xs whitespace-nowrap">{when(e.created_at)}</span>,
              by: t(`export.by.${e.requested_by}`),
              status: (
                <StatusBadge
                  tone={
                    e.status === "ready"
                      ? "ok"
                      : e.status === "failed"
                        ? "crit"
                        : e.status === "pending"
                          ? "info"
                          : "neutral"
                  }
                >
                  {t(`export.status.${e.status}`)}
                </StatusBadge>
              ),
              size:
                e.size_bytes === null
                  ? "-"
                  : format.number(e.size_bytes / 1024, { maximumFractionDigits: 1 }) + " KB",
              expires: <span className="text-xs whitespace-nowrap">{when(e.expires_at)}</span>,
            },
          }))}
          empty={{ title: t("export.emptyTitle"), body: t("export.emptyBody") }}
        />
      </Panel>
    );
  }

  if (tab === "activity") {
    const rows = (await load<ActivityRow[]>(`${base}/activity`)) ?? [];
    body = (
      <Panel id="activity-h" title={t("activity.title")} intro={t("activity.intro")}>
        <DataTable
          framed={false}
          caption={t("activity.title")}
          search={{ label: t("activity.search"), placeholder: t("activity.searchPlaceholder") }}
          columns={[
            { key: "at", header: t("activity.colWhen"), sortable: true },
            { key: "action", header: t("activity.colAction"), rowHeader: true, sortable: true },
            { key: "actor", header: t("activity.colActor") },
            { key: "details", header: t("activity.colDetails") },
          ]}
          defaultSort={{ key: "at", dir: "descending" }}
          rows={rows.map((r, i) => ({
            id: `${r.at}-${i}`,
            search: `${r.action} ${r.actor}`,
            sort: { at: r.at, action: r.action },
            cells: {
              at: <span className="text-xs whitespace-nowrap">{when(r.at)}</span>,
              action: <span className="font-mono text-xs">{r.action}</span>,
              actor: <span className="font-mono text-xs break-all">{r.actor}</span>,
              details: (
                <span className="gh-muted text-xs break-all">
                  {Object.entries(r.metadata)
                    .map(([k, v]) => `${k}: ${v}`)
                    .join(" · ") || "-"}
                </span>
              ),
            },
          }))}
          empty={{ title: t("activity.emptyTitle"), body: t("activity.emptyBody") }}
        />
      </Panel>
    );
  }

  if (tab === "support") {
    body = (
      <SupportTab
        userId={customer.id}
        permissions={permissions}
        grantId={one(grant)}
        projectId={one(project)}
        scanId={one(scan)}
      />
    );
  }

  return (
    <>
      {back}
      {header}
      {tabs}
      {body}
    </>
  );
}
