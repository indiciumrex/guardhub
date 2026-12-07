/**
 * Users & sessions (Admin Panel, Prompt 2 §5) and console roles (RBAC, docs/admin/rbac.md). The
 * permissions, the approvals and the data boundary are enforced by the API (RLS + console role
 * re-read per request), never by this page: it only hides controls the admin's role lacks. The
 * security policy comes first, then approvals, invitations, accounts and failed sign-ins.
 */
import type { Metadata } from "next";
import { getFormatter, getTranslations } from "next-intl/server";
import { AdminRoleControl, ApprovalsList } from "@/components/admin/AdminRbac";
import { AccountActions, InviteAdmin, RevokeInvite } from "@/components/admin/PeopleControls";
import { PageHeader, Panel, Section, StatusBadge, type Tone } from "@/components/admin/Stat";
import { ButtonLink } from "@/components/ui/Button";
import { DataTable } from "@/components/ui/DataTable";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type {
  AdminAccount,
  AdminInviteView,
  ApprovalView,
  ConsoleMe,
  FailedSignIns,
} from "@/lib/admin-types";
import { listItems, type ListPayload } from "@/lib/types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.people");
  return { title: t("title") };
}

const INVITE_TONE: Record<AdminInviteView["status"], Tone> = {
  pending: "info",
  accepted: "ok",
  expired: "neutral",
  revoked: "locked",
};

export default async function AdminUsersPage() {
  const [usersR, invitesR, failedR, meR, consoleR, approvalsR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<ListPayload<AdminAccount>>("/admin/users", {
        query: { limit: 200, offset: 0 },
      }),
      serverApiFetch<AdminInviteView[]>("/admin/people/invites"),
      serverApiFetch<FailedSignIns>("/admin/people/security/failed-sign-ins", {
        query: { hours: 24 },
      }),
      serverApiFetch<{ id: string }>("/auth/me"),
      serverApiFetch<ConsoleMe>("/admin/me"),
      serverApiFetch<ApprovalView[]>("/admin/approvals", { query: { limit: 50 } }),
    ]),
  );
  const users = usersR.status === "fulfilled" ? listItems(usersR.value) : null;
  const invites = invitesR.status === "fulfilled" ? invitesR.value : null;
  const failed = failedR.status === "fulfilled" ? failedR.value : null;
  const meId = meR.status === "fulfilled" ? meR.value.id : null;
  const perms = new Set(consoleR.status === "fulfilled" ? consoleR.value.permissions : []);
  const approvals = approvalsR.status === "fulfilled" ? approvalsR.value : null;
  const tRbac = await getTranslations("adminCenter.rbac");
  const t = await getTranslations("adminCenter.people");
  const tConsole = await getTranslations("adminCenter.console");
  const tAdmin = await getTranslations("admin");
  const tl = await getTranslations("adminCenter.lists");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Panel
        id="policy-h"
        title={t("policyTitle")}
        intro={t("policyIntro")}
        emphasis="locked"
        actions={<StatusBadge tone="locked">{t("enforced")}</StatusBadge>}
      >
        <ul className="space-y-2 text-sm">
          {(["mfa", "adminMfa", "disabled", "invites", "rbac"] as const).map((k) => (
            <li key={k} className="flex gap-2">
              <span aria-hidden="true">•</span>
              <span>{t(`policy.${k}`)}</span>
            </li>
          ))}
        </ul>
      </Panel>

      {perms.has("approvals.view") ? (
        <Panel
          id="approvals-h"
          title={tRbac("approvals.title")}
          intro={tRbac("approvals.intro")}
          actions={
            approvals ? (
              <StatusBadge
                tone={approvals.some((a) => a.status === "pending") ? "warn" : "neutral"}
              >
                {tRbac("approvals.pendingCount", {
                  count: approvals.filter((a) => a.status === "pending").length,
                })}
              </StatusBadge>
            ) : null
          }
        >
          {approvals ? (
            <ApprovalsList approvals={approvals} meId={meId} />
          ) : (
            <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
          )}
        </Panel>
      ) : null}

      <Panel id="invites-h" title={t("invitesTitle")} intro={t("invitesIntro")}>
        {perms.has("roles.assign") ? <InviteAdmin /> : null}
        {invites && invites.length ? (
          <div className="mt-4">
            <DataTable
              framed={false}
              caption={t("invitesTitle")}
              columns={[
                { key: "email", header: t("colEmail"), rowHeader: true, sortable: true },
                { key: "status", header: t("colStatus") },
                { key: "expires", header: t("colExpires"), sortable: true },
                { key: "revoke", header: t("revokeInvite"), hideHeader: true },
              ]}
              rows={invites.map((i) => ({
                id: i.id,
                sort: { email: i.email, expires: i.expires_at },
                cells: {
                  email: <span className="text-sm font-normal">{i.email}</span>,
                  status: (
                    <StatusBadge tone={INVITE_TONE[i.status]}>
                      {t(`invite.${i.status}`)}
                    </StatusBadge>
                  ),
                  expires: <span className="text-xs whitespace-nowrap">{when(i.expires_at)}</span>,
                  revoke:
                    i.status === "pending" && perms.has("users.manage") ? (
                      <RevokeInvite inviteId={i.id} email={i.email} />
                    ) : null,
                },
              }))}
              empty={{ title: tl("invites.emptyTitle"), body: tl("invites.emptyBody") }}
            />
          </div>
        ) : null}
      </Panel>

      <Section id="accounts-h" title={t("accountsTitle")}>
        {!users ? (
          <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
        ) : (
          <DataTable
            caption={t("accountsTitle")}
            tableClassName="min-w-[60rem]"
            search={{ label: tl("users.search"), placeholder: tl("users.placeholder") }}
            filters={[
              {
                key: "role",
                label: t("colRole"),
                options: (["admin", "user"] as const).map((r) => ({
                  value: r,
                  label: t(`role.${r}`),
                })),
              },
              {
                key: "status",
                label: t("colStatus"),
                options: [
                  { value: "active", label: t("active") },
                  { value: "disabled", label: t("disabled") },
                ],
              },
              {
                key: "mfa",
                label: t("colTwoFactor"),
                options: [
                  { value: "on", label: t("mfaOn") },
                  { value: "pending", label: t("mfaPending") },
                ],
              },
            ]}
            columns={[
              { key: "email", header: t("colEmail"), rowHeader: true, sortable: true },
              { key: "role", header: t("colRole") },
              { key: "status", header: t("colStatus") },
              { key: "mfa", header: t("colTwoFactor") },
              { key: "last", header: t("colLastSignIn"), sortable: true },
              { key: "sessions", header: t("colSessions"), sortable: true },
              { key: "actions", header: t("colActions") },
            ]}
            defaultSort={{ key: "email", dir: "ascending" }}
            rows={users.map((u) => ({
              id: u.id,
              search: u.email,
              filter: {
                role: u.role,
                status: u.disabled_at ? "disabled" : "active",
                mfa: u.totp_enabled ? "on" : "pending",
              },
              sort: { email: u.email, last: u.last_login_at, sessions: u.sessions },
              cells: {
                email: (
                  <span className="text-sm font-medium">
                    {u.email}
                    <span className="gh-muted block text-xs font-normal">
                      {t("joined", { when: when(u.created_at) })}
                    </span>
                  </span>
                ),
                role: (
                  <>
                    <StatusBadge tone={u.role === "admin" ? "info" : "neutral"}>
                      {t(`role.${u.role}`)}
                    </StatusBadge>
                    {u.role === "admin" ? (
                      <span className="mt-1 block text-xs">
                        {u.admin_role ? tRbac(`roles.${u.admin_role}`) : tRbac("noRole")}
                      </span>
                    ) : null}
                    {u.role === "admin" && u.id !== meId && perms.has("roles.assign") ? (
                      <AdminRoleControl
                        userId={u.id}
                        email={u.email}
                        current={u.admin_role ?? null}
                      />
                    ) : null}
                  </>
                ),
                status: u.disabled_at ? (
                  <StatusBadge tone="locked">{t("disabled")}</StatusBadge>
                ) : (
                  <StatusBadge tone="ok">{t("active")}</StatusBadge>
                ),
                mfa: (
                  <StatusBadge tone={u.totp_enabled ? "ok" : "warn"}>
                    {u.totp_enabled ? t("mfaOn") : t("mfaPending")}
                  </StatusBadge>
                ),
                last: <span className="text-xs whitespace-nowrap">{when(u.last_login_at)}</span>,
                sessions: <span className="text-xs tabular-nums">{u.sessions}</span>,
                actions: (
                  <AccountActions
                    userId={u.id}
                    email={u.email}
                    disabled={Boolean(u.disabled_at)}
                    isSelf={u.id === meId}
                    isAdmin={u.role === "admin"}
                    canManage={perms.has("users.manage")}
                  />
                ),
              },
            }))}
            empty={{
              title: tl("users.emptyTitle"),
              body: tl("users.emptyBody"),
              action: (
                <ButtonLink href="#invites-h" variant="primary" size="sm">
                  {tl("users.emptyAction")}
                </ButtonLink>
              ),
            }}
          />
        )}
      </Section>

      <Panel
        id="failed-h"
        title={t("failedTitle")}
        intro={t("failedIntro")}
        emphasis={failed && failed.total >= 20 ? "warn" : undefined}
        actions={
          failed ? (
            <StatusBadge tone={failed.total ? "warn" : "ok"}>
              {t("failedTotal", { count: failed.total })}
            </StatusBadge>
          ) : null
        }
      >
        {!failed ? (
          <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
        ) : failed.total === 0 ? (
          <p className="gh-muted text-sm">{t("noFailed")}</p>
        ) : (
          <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
            <div>
              <h3 className="text-sm font-semibold">{t("byAccount")}</h3>
              <ul className="mt-2 space-y-1 text-sm">
                {Object.entries(failed.by_account).map(([account, n]) => (
                  <li key={account} className="flex justify-between gap-3">
                    <span className="truncate">
                      {account === "unknown" ? t("unknownAccount") : account}
                    </span>
                    <span className="tabular-nums">{n}</span>
                  </li>
                ))}
              </ul>
            </div>
            <div className="overflow-x-auto">
              <table className="gh-table-admin">
                <caption className="sr-only">{t("failedTitle")}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t("colWhen")}</th>
                    <th scope="col">{t("colAccount")}</th>
                    <th scope="col">{t("colKind")}</th>
                    <th scope="col">{t("colIp")}</th>
                  </tr>
                </thead>
                <tbody>
                  {failed.recent.map((f, i) => (
                    <tr key={i}>
                      <td className="text-xs whitespace-nowrap">{when(f.at)}</td>
                      <td className="text-xs">{f.account ?? t("unknownAccount")}</td>
                      <td className="text-xs">{t(`kind.${f.kind}`)}</td>
                      <td className="font-mono text-xs">{f.ip_hash || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}
