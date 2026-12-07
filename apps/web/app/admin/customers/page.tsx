/**
 * Customers (tenants), docs/admin/tenants.md. A tenant is one customer account. The list shows
 * metadata and counts only (never finding content); the API enforces tenants.view and the data
 * boundary, this page only hides the create form from roles without tenants.manage.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { CreateCustomer, RevokeCustomerInvite } from "@/components/admin/CustomerControls";
import { CustomerStatusBadge } from "@/components/admin/CustomerStatus";
import { PageHeader, Panel } from "@/components/admin/Stat";
import { ButtonLink } from "@/components/ui/Button";
import { DataTable } from "@/components/ui/DataTable";
import { Tabs } from "@/components/ui/Tabs";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import {
  CUSTOMER_STATUSES,
  PLANS,
  type ConsoleMe,
  type CustomerInviteView,
  type CustomerRow,
} from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.customers");
  return { title: t("title") };
}

export default async function CustomersPage({
  searchParams,
}: {
  searchParams: Promise<{ view?: string | string[] }>;
}) {
  const { view } = await searchParams;
  const archived = view === "archived";
  const [rowsR, invitesR, meR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<CustomerRow[]>("/admin/customers", {
        query: archived ? { archived: "true" } : {},
      }),
      serverApiFetch<CustomerInviteView[]>("/admin/customers/invites"),
      serverApiFetch<ConsoleMe>("/admin/me"),
    ]),
  );
  const rows = rowsR.status === "fulfilled" ? rowsR.value : null;
  const invites = invitesR.status === "fulfilled" ? invitesR.value : [];
  const perms = new Set(meR.status === "fulfilled" ? meR.value.permissions : []);
  const canManage = perms.has("tenants.manage");
  const t = await getTranslations("adminCenter.customers");
  const tConsole = await getTranslations("adminCenter.console");
  const tAdmin = await getTranslations("admin");
  const tp = await getTranslations("billing.plan");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v ? format.dateTime(new Date(v), { dateStyle: "medium", timeZone: "UTC" }) : "-";
  const pending = invites.filter((i) => i.status === "pending");
  const statuses = CUSTOMER_STATUSES.filter((s) =>
    archived ? s === "archived" : s !== "archived",
  );

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Panel
        id="boundary-h"
        title={t("boundaryTitle")}
        intro={t("boundaryIntro")}
        emphasis="locked"
      >
        <p className="text-sm">{t("boundary")}</p>
      </Panel>

      {canManage ? (
        <Panel id="create-h" title={t("create.title")} intro={t("create.intro")}>
          <CreateCustomer />
        </Panel>
      ) : null}

      {pending.length ? (
        <Panel id="invites-h" title={t("invites.title")} intro={t("invites.intro")}>
          <DataTable
            framed={false}
            caption={t("invites.title")}
            columns={[
              { key: "email", header: t("cols.email"), rowHeader: true, sortable: true },
              { key: "mode", header: t("invites.mode") },
              { key: "expires", header: t("invites.expires"), sortable: true },
              { key: "revoke", header: t("invites.revoke"), hideHeader: true },
            ]}
            rows={pending.map((i) => ({
              id: i.id,
              sort: { email: i.email, expires: i.expires_at },
              cells: {
                email: <span className="text-sm">{i.email}</span>,
                mode: t(`create.modes.${i.mode}`),
                expires: <span className="text-xs whitespace-nowrap">{when(i.expires_at)}</span>,
                revoke: canManage ? <RevokeCustomerInvite inviteId={i.id} email={i.email} /> : null,
              },
            }))}
            empty={{ title: t("invites.title"), body: t("invites.intro") }}
          />
        </Panel>
      ) : null}

      <Tabs
        label={t("viewsLabel")}
        current={archived ? "archived" : "current"}
        items={[
          { key: "current", href: "/admin/customers", label: t("views.current") },
          { key: "archived", href: "/admin/customers?view=archived", label: t("views.archived") },
        ]}
      />

      {!rows ? (
        <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
      ) : (
        <DataTable
          caption={archived ? t("views.archived") : t("views.current")}
          tableClassName="min-w-[64rem]"
          search={{ label: t("search"), placeholder: t("searchPlaceholder") }}
          filters={[
            {
              key: "status",
              label: t("cols.status"),
              options: statuses.map((s) => ({ value: s, label: t(`status.${s}`) })),
            },
            {
              key: "plan",
              label: t("cols.plan"),
              options: PLANS.map((p) => ({ value: p, label: tp(p) })),
            },
          ]}
          columns={[
            { key: "customer", header: t("cols.customer"), rowHeader: true, sortable: true },
            { key: "status", header: t("cols.status"), sortable: true },
            { key: "plan", header: t("cols.plan"), sortable: true },
            { key: "created", header: t("cols.created"), sortable: true },
            { key: "signin", header: t("cols.lastSignIn"), sortable: true },
            { key: "activity", header: t("cols.lastActivity"), sortable: true },
            { key: "sites", header: t("cols.sites"), sortable: true, className: "tabular-nums" },
            { key: "scans", header: t("cols.scans30d"), sortable: true, className: "tabular-nums" },
            {
              key: "findings",
              header: t("cols.openFindings"),
              sortable: true,
              className: "tabular-nums",
            },
          ]}
          defaultSort={{ key: "created", dir: "descending" }}
          rows={rows.map((c) => ({
            id: c.id,
            search: [c.email, c.display_name ?? "", c.company ?? ""].join(" "),
            filter: { status: c.status, plan: c.plan },
            sort: {
              customer: c.email,
              status: t(`status.${c.status}`),
              plan: c.plan,
              created: c.created_at,
              signin: c.last_login_at,
              activity: c.last_activity_at,
              sites: c.sites,
              scans: c.scans_30d,
              findings: c.open_findings,
            },
            cells: {
              customer: (
                <span className="text-sm font-medium">
                  <Link href={`/admin/customers/${c.id}`} className="gh-link">
                    {c.email}
                  </Link>
                  {c.display_name || c.company ? (
                    <span className="gh-muted block text-xs font-normal">
                      {[c.display_name, c.company].filter(Boolean).join(" · ")}
                    </span>
                  ) : null}
                </span>
              ),
              status: <CustomerStatusBadge status={c.status} />,
              plan: tp.has(c.plan) ? tp(c.plan) : c.plan,
              created: <span className="text-xs whitespace-nowrap">{when(c.created_at)}</span>,
              signin: <span className="text-xs whitespace-nowrap">{when(c.last_login_at)}</span>,
              activity: (
                <span className="text-xs whitespace-nowrap">{when(c.last_activity_at)}</span>
              ),
              sites: c.sites,
              scans: c.scans_30d,
              findings: c.open_findings,
            },
          }))}
          empty={
            archived
              ? { title: t("empty.archivedTitle"), body: t("empty.archivedBody") }
              : {
                  title: t("empty.title"),
                  body: canManage ? t("empty.body") : t("empty.bodyReadOnly"),
                  action: canManage ? (
                    <ButtonLink href="#create-h" variant="primary" size="sm">
                      {t("empty.action")}
                    </ButtonLink>
                  ) : undefined,
                }
          }
        />
      )}
    </>
  );
}
