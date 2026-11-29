/**
 * Support access to the customer's own account (docs/admin/support-access.md): the in-app notice
 * while GuardHub support has read-only access, and the list on Account → Security. Always
 * attributed to "GuardHub support", never to a named admin (the API never sends who).
 */
import Link from "next/link";
import { getFormatter, getTranslations } from "next-intl/server";
import { Alert } from "@/components/ui/Alert";
import { StatusBadge } from "@/components/ui/Badge";
import { DataTable } from "@/components/ui/DataTable";
import { supportTone, type CustomerSupportGrant } from "@/lib/admin-types";

export async function SupportAccessNotice({ grants }: { grants: CustomerSupportGrant[] }) {
  const active = grants.filter((g) => g.status === "active" && g.expires_at);
  if (active.length === 0) return null;
  const t = await getTranslations("customer.supportAccess");
  const format = await getFormatter();
  return (
    <div className="space-y-2">
      {active.map((g) => (
        <Alert key={g.id} tone="info" label={t("noticeLabel")}>
          {t("notice", {
            until: format.dateTime(new Date(g.expires_at as string), {
              dateStyle: "medium",
              timeStyle: "short",
              timeZone: "UTC",
            }),
            reason: g.reason,
          })}{" "}
          <Link href="/account/security#support-h" className="gh-link">
            {t("details")}
          </Link>
        </Alert>
      ))}
    </div>
  );
}

export async function SupportAccessList({ grants }: { grants: CustomerSupportGrant[] }) {
  const t = await getTranslations("customer.supportAccess");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  return (
    <DataTable
      framed={false}
      caption={t("title")}
      columns={[
        { key: "when", header: t("cols.when"), rowHeader: true, sortable: true },
        { key: "who", header: t("cols.who") },
        { key: "reason", header: t("cols.reason") },
        { key: "duration", header: t("cols.duration"), className: "tabular-nums" },
        { key: "until", header: t("cols.until") },
        { key: "status", header: t("cols.status") },
      ]}
      defaultSort={{ key: "when", dir: "descending" }}
      rows={grants.map((g) => ({
        id: g.id,
        sort: { when: g.requested_at },
        cells: {
          when: <span className="text-xs whitespace-nowrap">{when(g.requested_at)}</span>,
          who: <span className="text-sm">{t("who")}</span>,
          reason: <span className="block max-w-sm text-sm break-words">{g.reason}</span>,
          duration: t("minutes", { count: g.duration_minutes }),
          until: (
            <span className="text-xs whitespace-nowrap">{when(g.revoked_at ?? g.expires_at)}</span>
          ),
          status: <StatusBadge tone={supportTone(g.status)}>{t(`status.${g.status}`)}</StatusBadge>,
        },
      }))}
      empty={{ title: t("emptyTitle"), body: t("emptyBody") }}
    />
  );
}
