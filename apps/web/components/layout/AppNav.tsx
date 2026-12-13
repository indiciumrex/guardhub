"use client";
/**
 * The one navigation of the signed-in app (profile prompt item 4): customers and admins see the
 * same sidebar: the scan → result → report flow, then the account, and (for admins) the console
 * in three groups: operations, monitoring, platform. "Scan a site", the primary action, sits in
 * the top bar of every page (AppArea). Safety-critical state (kill switch, active testing) stays
 * visible for admins: here in the customer panel, and in the console header strip (ConsoleBar).
 * Every item carries its area's icon and accent (lib/areas.ts), the same accent as the page it
 * opens. The current page carries aria-current="page", a tinted background, a 3 px bar and bold
 * text (not colour alone). Below lg the groups fold into a "Menu" disclosure.
 */
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTranslations } from "next-intl";
import { StatusBadge } from "@/components/admin/Stat";
import { AreaIcon } from "@/components/layout/AreaIcon";
import { areaOf } from "@/lib/areas";

export interface Safety {
  killEngaged: boolean | null; // null: unknown (treated as a warning, never as "fine")
  activeOn: boolean | null;
  // The four active-test locks and the OOB collaborator (console safety strip); null: unknown.
  approved?: boolean | null;
  scannerSwitch?: "on" | "off" | "unknown" | null;
  modulesOn?: number | null;
  oobConfigured?: boolean | null;
}

interface Item {
  href: string;
  label: string;
  match?: (p: string) => boolean;
}

function NavGroup({ title, items, pathname }: { title: string; items: Item[]; pathname: string }) {
  return (
    <div>
      <p className="gh-eyebrow px-3 pb-1">{title}</p>
      <ul className="space-y-0.5">
        {items.map((item) => {
          const current = item.match
            ? item.match(pathname)
            : pathname === item.href || pathname.startsWith(`${item.href}/`);
          const area = areaOf(item.href);
          return (
            <li key={item.href} data-area={area}>
              <Link
                href={item.href}
                aria-current={current ? "page" : undefined}
                className={`flex min-h-10 items-center gap-2 rounded-lg border-l-[3px] px-3 text-sm transition-colors ${
                  current
                    ? "border-l-[var(--area-accent)] bg-[var(--area-tint)] font-bold text-navy-950 dark:text-white"
                    : "border-l-transparent font-medium text-slate-700 hover:border-l-[var(--area-accent)] hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-navy-800"
                }`}
              >
                <AreaIcon area={area} />
                <span className="min-w-0 truncate">{item.label}</span>
              </Link>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function SafetyBlock({ safety }: { safety: Safety }) {
  const t = useTranslations("appNav");
  return (
    <Link
      href="/admin/scans#kill-h"
      className="block space-y-1.5 rounded-lg border border-slate-200 p-3 text-xs hover:bg-slate-50 dark:border-navy-800 dark:hover:bg-navy-800"
      aria-label={t("safetyLabel")}
    >
      <span className="gh-eyebrow block">{t("safety")}</span>
      <span className="flex items-center justify-between gap-2">
        <span>{t("killSwitch")}</span>
        {safety.killEngaged === null ? (
          <StatusBadge tone="warn">{t("unknown")}</StatusBadge>
        ) : safety.killEngaged ? (
          <StatusBadge tone="crit">{t("engaged")}</StatusBadge>
        ) : (
          <StatusBadge tone="ok">{t("armed")}</StatusBadge>
        )}
      </span>
      <span className="flex items-center justify-between gap-2">
        <span>{t("activeTesting")}</span>
        {safety.activeOn === null ? (
          <StatusBadge tone="warn">{t("unknown")}</StatusBadge>
        ) : safety.activeOn ? (
          <StatusBadge tone="warn">{t("on")}</StatusBadge>
        ) : (
          <StatusBadge tone="locked">{t("off")}</StatusBadge>
        )}
      </span>
    </Link>
  );
}

export function AppNav({
  isAdmin,
  isSuperAdmin,
  safety,
}: {
  isAdmin: boolean;
  isSuperAdmin: boolean;
  safety: Safety | null;
}) {
  const t = useTranslations("appNav");
  const tc = useTranslations("customer.nav");
  const ta = useTranslations("account");
  const tn = useTranslations("adminCenter.nav");
  const pathname = usePathname();

  const scanning: Item[] = [
    {
      href: "/account",
      label: tc("overview"),
      match: (p) =>
        p === "/account" || p.startsWith("/account/projects") || p.startsWith("/account/scans"),
    },
  ];
  const account: Item[] = [
    { href: "/account/notifications", label: ta("alertsNav") },
    { href: "/account/plan", label: tc("plan") },
    { href: "/account/security", label: tc("security") },
  ];
  const operations: Item[] = [
    { href: "/admin", label: tn("overview"), match: (p) => p === "/admin" },
    { href: "/admin/scans", label: tn("scans") },
    { href: "/admin/findings", label: tn("findings") },
    { href: "/admin/risk", label: tn("risk") },
    { href: "/admin/customers", label: tn("customers") },
    { href: "/admin/support", label: tn("support") },
    { href: "/admin/sites", label: tn("sites") },
    { href: "/admin/trusted-domains", label: tn("trustedDomains") },
    ...(isSuperAdmin ? [{ href: "/admin/observe", label: tn("observe") }] : []),
  ];
  const monitoring: Item[] = [
    { href: "/admin/alerts", label: tn("alerts") },
    { href: "/admin/reports", label: tn("reports") },
    { href: "/admin/cost", label: tn("cost") },
    { href: "/admin/audit", label: tn("audit") },
  ];
  const platform: Item[] = [
    {
      href: "/admin/modules",
      label: tn("modules"),
      match: (p) =>
        p === "/admin/modules" ||
        (p.startsWith("/admin/modules/") && p !== "/admin/modules/status"),
    },
    { href: "/admin/modules/status", label: tn("moduleStatus") },
    { href: "/admin/config", label: tn("config") },
    { href: "/admin/integrations", label: tn("integrations") },
    { href: "/admin/billing", label: tn("billing") },
    { href: "/admin/users", label: tn("users") },
  ];

  const groups = (
    <div className="space-y-6">
      <NavGroup title={t("scanning")} items={scanning} pathname={pathname} />
      <NavGroup title={t("account")} items={account} pathname={pathname} />
      {isAdmin ? (
        <>
          <NavGroup title={t("operations")} items={operations} pathname={pathname} />
          <NavGroup title={t("monitoring")} items={monitoring} pathname={pathname} />
          <NavGroup title={t("platform")} items={platform} pathname={pathname} />
        </>
      ) : null}
    </div>
  );

  return (
    <nav aria-label={t("label")} className="space-y-4 print:hidden">
      {isAdmin && safety ? <SafetyBlock safety={safety} /> : null}
      <div className="hidden lg:block">{groups}</div>
      <details className="rounded-lg border border-slate-200 lg:hidden dark:border-navy-800">
        <summary className="flex min-h-11 cursor-pointer items-center px-4 text-sm font-semibold">
          {t("menu")}
        </summary>
        <div className="border-t border-slate-200 p-3 dark:border-navy-800">{groups}</div>
      </details>
    </nav>
  );
}
