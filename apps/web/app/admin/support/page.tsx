/**
 * Support access across all customers (docs/admin/support-access.md): active grants first, then
 * pending requests, then the history. Metadata only (who, which customer, why, how long, state);
 * the read-only customer view itself opens from the customer's Support tab. The API enforces
 * tenants.view to list and the revoke rules; this page only hides controls a role lacks.
 */
import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { PageHeader, Panel } from "@/components/admin/Stat";
import { SupportGrantTable } from "@/components/admin/SupportViews";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { ConsoleMe, SupportGrant } from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.support");
  return { title: t("pageTitle") };
}

export default async function SupportAccessPage() {
  const [grantsR, meR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<SupportGrant[]>("/admin/support/grants"),
      serverApiFetch<ConsoleMe>("/admin/me"),
    ]),
  );
  const grants = grantsR.status === "fulfilled" ? grantsR.value : null;
  const permissions = new Set(meR.status === "fulfilled" ? meR.value.permissions : []);
  const t = await getTranslations("adminCenter.support");
  const tConsole = await getTranslations("adminCenter.console");
  const tAdmin = await getTranslations("admin");
  const active = grants?.filter((g) => g.status === "active") ?? [];
  const pending = grants?.filter((g) => g.status === "pending") ?? [];
  const rest = grants?.filter((g) => g.status !== "active" && g.status !== "pending") ?? [];

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("pageTitle")} intro={t("pageIntro")} />
      {!grants ? (
        <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
      ) : (
        <>
          <Panel id="support-live-h" title={t("liveTitle")} intro={t("liveIntro")} emphasis="warn">
            <SupportGrantTable
              grants={[...active, ...pending]}
              permissions={permissions}
              showCustomer
            />
          </Panel>
          <Panel id="support-history-h" title={t("historyTitle")} intro={t("historyIntro")}>
            <SupportGrantTable grants={rest} permissions={permissions} showCustomer />
          </Panel>
        </>
      )}
    </>
  );
}
