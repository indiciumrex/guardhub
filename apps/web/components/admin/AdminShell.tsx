/**
 * Loads what the console's frame shows on every page: the safety state (ConsoleBar), this admin's
 * permissions, and whether payments run in the provider's sandbox. Each lookup is independent and
 * fails closed: an unreadable kill switch shows "unknown", an unreadable permission hides its link.
 */
import type { ReactNode } from "react";
import { getLocale, getTranslations } from "next-intl/server";
import { LogoutButton } from "@/components/account/LogoutButton";
import { AdminFrame } from "@/components/admin/AdminFrame";
import { ConsoleBar } from "@/components/admin/ConsoleBar";
import { COMPANY_NAME } from "@/components/brand/Logo";
import { adminState } from "@/components/layout/AppShell";
import { LanguageSwitcher } from "@/components/layout/LanguageSwitcher";
import { serverApiFetch } from "@/lib/api-server";
import type { AdminBillingView, ConsoleMe } from "@/lib/admin-types";
import type { Locale } from "@/lib/i18n/config";
import type { User } from "@/lib/types";

export async function AdminShell({ user, children }: { user: User; children: ReactNode }) {
  const [state, me, billing] = await Promise.all([
    adminState(),
    serverApiFetch<ConsoleMe>("/admin/me").catch(() => null),
    serverApiFetch<AdminBillingView>("/admin/billing").catch(() => null),
  ]);
  const locale = (await getLocale()) as Locale;
  const t = await getTranslations("account");
  const tb = await getTranslations("brand");
  return (
    <AdminFrame
      name={user.display_name || user.email}
      permissions={me?.permissions ?? []}
      superAdmin={state.superAdmin}
      paymentMode={billing ? (billing.iyzico_live_host ? "live" : "sandbox") : null}
      language={<LanguageSwitcher currentLocale={locale} />}
      sidebarFooter={
        <>
          <p className="break-all text-slate-300">{t("signedInAs", { email: user.email })}</p>
          <LogoutButton className="inline-flex min-h-10 items-center rounded-lg border border-slate-600 px-4 text-sm font-semibold text-white hover:bg-slate-800" />
          <p className="text-slate-300">
            {tb.rich("poweredBy", {
              company: COMPANY_NAME,
              strong: (chunks) => <strong className="font-semibold text-white">{chunks}</strong>,
            })}
          </p>
        </>
      }
    >
      <ConsoleBar safety={state.safety} />
      {children}
    </AdminFrame>
  );
}
