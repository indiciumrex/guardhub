/**
 * The signed-in app frame (profile prompt item 4), shared by the customer panel and the admin
 * console so there is one navigation: the sidebar (AppNav) with "New scan" on top, and the page.
 * For admins it also loads the safety state (kill switch, active testing, the active-test locks,
 * OOB) and whether this admin is a super-admin (the observe-only page answers 404 otherwise).
 * Both lookups fail closed: an unreadable kill switch shows as "unknown", never as fine.
 *
 * Both use the full viewport width (gh-console) with the same sidebar grid. The page column
 * (AppArea) carries the sticky top bar with the one primary action, "Scan a site", and the page's
 * area accent. The console also carries a header bar with the safety strip and the quick actions
 * (ConsoleBar), so the sidebar does not repeat the safety block there.
 */
import type { ReactNode } from "react";
import { getTranslations } from "next-intl/server";
import { LogoutButton } from "@/components/account/LogoutButton";
import { SupportAccessNotice } from "@/components/account/SupportAccess";
import { ConsoleBar } from "@/components/admin/ConsoleBar";
import { PoweredBy } from "@/components/brand/PoweredBy";
import { ShieldMark } from "@/components/brand/ShieldMark";
import { AppArea } from "@/components/layout/AppArea";
import { AppNav, type Safety } from "@/components/layout/AppNav";
import { serverApiFetch } from "@/lib/api-server";
import type { CustomerSupportGrant, Orchestration } from "@/lib/admin-types";
import type { User } from "@/lib/types";

async function adminState(): Promise<{ safety: Safety; superAdmin: boolean }> {
  const [orch, observe] = await Promise.allSettled([
    serverApiFetch<Orchestration>("/admin/orchestration"),
    serverApiFetch<unknown>("/admin/observe-scans"),
  ]);
  const active = orch.status === "fulfilled" ? orch.value.active : null;
  return {
    safety: {
      killEngaged: active ? active.global_kill : null,
      activeOn: active ? active.effective === "on" : null,
      approved: active ? active.approved : null,
      scannerSwitch: active ? active.scanner_switch : null,
      modulesOn: active ? active.modules_on.length : null,
      oobConfigured: active ? active.oob_configured : null,
    },
    superAdmin: observe.status === "fulfilled",
  };
}

export async function AppShell({
  user,
  console: inConsole,
  children,
}: {
  user: User;
  console: boolean;
  children: ReactNode;
}) {
  const t = await getTranslations("appNav");
  const ta = await getTranslations("account");
  const isAdmin = user.role === "admin";
  const state = isAdmin ? await adminState() : null;
  // A customer is told in-app while GuardHub support has read-only access to their account
  // (docs/admin/support-access.md). Fails quiet: the list on Account -> Security stays the record.
  const support = isAdmin
    ? null
    : await serverApiFetch<CustomerSupportGrant[]>("/account/support-access").catch(() => null);
  return (
    <div className="gh-console py-6 lg:grid lg:grid-cols-[15rem_minmax(0,1fr)] lg:gap-6 2xl:grid-cols-[16rem_minmax(0,1fr)] 2xl:gap-6">
      <aside className="gh-panel mb-6 min-w-0 space-y-4 p-4 lg:sticky lg:top-4 lg:mb-0 lg:self-start">
        <p className="flex items-center gap-2 text-sm font-semibold">
          <ShieldMark className="h-6 w-6 shrink-0" />
          <span>{inConsole ? t("consoleTitle") : t("panelTitle")}</span>
        </p>
        <AppNav
          isAdmin={isAdmin}
          isSuperAdmin={state?.superAdmin ?? false}
          safety={inConsole ? null : (state?.safety ?? null)}
        />
        <div className="space-y-2 border-t border-slate-200 pt-4 text-xs dark:border-navy-800">
          {user.display_name ? <p className="font-semibold">{user.display_name}</p> : null}
          <p className="gh-muted break-all">{ta("signedInAs", { email: user.email })}</p>
          <LogoutButton />
          {inConsole ? <PoweredBy className="block pt-2 text-xs" /> : null}
        </div>
      </aside>
      <AppArea>
        {inConsole ? <ConsoleBar safety={state?.safety ?? null} /> : null}
        {support ? <SupportAccessNotice grants={support} /> : null}
        {children}
      </AppArea>
    </div>
  );
}
