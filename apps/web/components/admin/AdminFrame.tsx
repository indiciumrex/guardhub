"use client";
/**
 * The admin console's frame (presentation only): a dark grouped sidebar and a sticky top bar with
 * the page's name, a "go to page" search, the payment-mode badge and the signed-in admin. Below
 * lg the sidebar is a drawer: it takes the focus when opened and gives it back when closed.
 */
import Link from "next/link";
import { usePathname, useSearchParams } from "next/navigation";
import { useTranslations } from "next-intl";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { AdminIcon } from "@/components/admin/AdminIcon";
import { ShieldMark } from "@/components/brand/ShieldMark";
import { NEW_SCAN_HREF } from "@/components/layout/AppArea";
import { LandingIcon } from "@/components/marketing/LandingIcon";
import { currentItem, visibleNav, type AdminNavItem } from "@/lib/admin-nav";
import { areaOf } from "@/lib/areas";

export interface AdminFrameProps {
  name: string;
  permissions: string[];
  superAdmin: boolean;
  /** Payment provider mode; null when this admin may not read billing. */
  paymentMode: "sandbox" | "live" | null;
  language: ReactNode;
  sidebarFooter: ReactNode;
  children: ReactNode;
}

/** The URL's #section. Client navigation fires no hashchange, so link clicks report theirs. */
function useHash(pathname: string): [string, (href: string) => void] {
  const [hash, setHash] = useState("");
  useEffect(() => {
    const read = () => setHash(window.location.hash);
    read();
    window.addEventListener("hashchange", read);
    window.addEventListener("popstate", read);
    return () => {
      window.removeEventListener("hashchange", read);
      window.removeEventListener("popstate", read);
    };
  }, [pathname]);
  return [hash, (href) => setHash(href.includes("#") ? `#${href.split("#")[1]}` : "")];
}

function PageSearch({
  items,
  onNavigate,
}: {
  items: AdminNavItem[];
  onNavigate: (href: string) => void;
}) {
  const t = useTranslations("adminShell");
  const [query, setQuery] = useState("");
  const id = useId();
  const wrapper = useRef<HTMLDivElement>(null);
  const needle = query.trim().toLocaleLowerCase();
  const hits = needle
    ? items.filter((i) => t(`items.${i.key}`).toLocaleLowerCase().includes(needle)).slice(0, 8)
    : [];
  return (
    <div
      ref={wrapper}
      role="search"
      className="relative hidden w-64 md:block"
      onKeyDown={(e) => {
        if (e.key === "Escape") setQuery("");
      }}
      onBlur={(e) => {
        if (!wrapper.current?.contains(e.relatedTarget)) setQuery("");
      }}
    >
      <label htmlFor={id} className="sr-only">
        {t("search")}
      </label>
      <LandingIcon
        name="search"
        className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500 dark:text-slate-400"
      />
      <input
        id={id}
        type="search"
        autoComplete="off"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter") wrapper.current?.querySelector<HTMLElement>("ul a")?.click();
        }}
        placeholder={t("search")}
        className="h-10 w-full rounded-[10px] border border-slate-300 bg-paper pr-3 pl-9 text-sm placeholder:text-slate-500 dark:border-navy-600 dark:bg-navy-950 dark:placeholder:text-slate-400"
      />
      <p role="status" className="sr-only">
        {needle ? t("searchCount", { count: hits.length }) : ""}
      </p>
      {needle ? (
        <div className="absolute inset-x-0 top-full z-40 mt-1 rounded-[10px] border border-slate-200 bg-white p-1 text-sm shadow-lg dark:border-navy-700 dark:bg-navy-900">
          {hits.length ? (
            <ul aria-label={t("searchResults")}>
              {hits.map((i) => (
                <li key={i.key}>
                  <Link
                    href={i.href}
                    onClick={() => {
                      setQuery("");
                      onNavigate(i.href);
                    }}
                    className="flex min-h-10 items-center gap-2 rounded-lg px-3 hover:bg-slate-100 focus:bg-slate-100 dark:hover:bg-navy-800 dark:focus:bg-navy-800"
                  >
                    <AdminIcon name={i.icon} />
                    {t(`items.${i.key}`)}
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="gh-muted px-3 py-2">{t("searchNone")}</p>
          )}
        </div>
      ) : null}
    </div>
  );
}

export function AdminFrame({
  name,
  permissions,
  superAdmin,
  paymentMode,
  language,
  sidebarFooter,
  children,
}: AdminFrameProps) {
  const t = useTranslations("adminShell");
  const tn = useTranslations("appNav");
  const pathname = usePathname();
  const search = useSearchParams().toString();
  const [hash, onNavigate] = useHash(pathname);
  const [open, setOpen] = useState(false);
  const sidebarId = useId();
  const sidebar = useRef<HTMLElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);

  const groups = visibleNav(permissions, superAdmin);
  const items = groups.flatMap((g) => g.items);
  const current = currentItem(items, pathname, search, hash);
  const group = groups.find((g) => g.items.some((i) => i.key === current?.key));

  useEffect(() => {
    if (open) sidebar.current?.querySelector<HTMLElement>("a, button")?.focus();
  }, [open]);
  const close = () => {
    setOpen(false);
    menuButton.current?.focus();
  };

  return (
    <div
      data-console=""
      data-area={areaOf(pathname)}
      className="flex-1 bg-paper lg:grid lg:grid-cols-[16.5rem_minmax(0,1fr)] dark:bg-navy-950"
    >
      {open ? (
        <div
          aria-hidden="true"
          onClick={close}
          className="fixed inset-0 z-40 bg-ink/60 lg:hidden"
        />
      ) : null}
      <aside
        ref={sidebar}
        id={sidebarId}
        onKeyDown={(e) => {
          if (e.key === "Escape" && open) close();
        }}
        className={`flex-col overflow-y-auto bg-slate-900 text-slate-200 max-lg:fixed max-lg:inset-y-0 max-lg:left-0 max-lg:z-50 max-lg:w-72 lg:sticky lg:top-0 lg:flex lg:h-screen print:hidden dark:border-r dark:border-navy-800 ${
          open ? "flex" : "hidden"
        }`}
      >
        <div className="flex items-center justify-between gap-2 px-5 pt-5 pb-3">
          <Link href="/admin" className="flex items-center gap-2.5 text-white">
            <ShieldMark className="h-7 w-7 shrink-0" />
            <span className="leading-tight">
              <span className="block text-base font-bold">GuardHub</span>
              <span className="block text-xs text-slate-300">{t("subtitle")}</span>
            </span>
          </Link>
          <button
            type="button"
            onClick={close}
            aria-label={t("closeMenu")}
            className="flex h-11 w-11 items-center justify-center rounded-lg hover:bg-slate-800 lg:hidden"
          >
            <LandingIcon name="close" className="h-5 w-5" />
          </button>
        </div>
        <nav aria-label={tn("label")} className="flex-1 space-y-5 px-3 py-3">
          {groups.map((g) => (
            <div key={g.key}>
              <p
                id={`${sidebarId}-${g.key}`}
                className="px-3 pb-1.5 text-[11px] font-semibold tracking-wider text-slate-400 uppercase"
              >
                {t(`groups.${g.key}`)}
              </p>
              <ul aria-labelledby={`${sidebarId}-${g.key}`} className="space-y-0.5">
                {g.items.map((item) => {
                  const on = item.key === current?.key;
                  return (
                    <li key={item.key}>
                      <Link
                        href={item.href}
                        aria-current={on ? "page" : undefined}
                        onClick={() => {
                          onNavigate(item.href);
                          setOpen(false);
                        }}
                        className={`flex min-h-10 items-center gap-2.5 rounded-lg border-l-[3px] px-2.5 text-sm transition-colors max-lg:min-h-11 ${
                          on
                            ? "border-l-brand bg-brand/25 font-semibold text-white"
                            : "border-l-transparent font-medium text-slate-300 hover:bg-slate-800 hover:text-white"
                        }`}
                      >
                        <AdminIcon name={item.icon} />
                        <span className="min-w-0">{t(`items.${item.key}`)}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
        <div className="space-y-3 border-t border-slate-700 px-5 py-4 text-xs">{sidebarFooter}</div>
      </aside>

      <div className="min-w-0">
        <div className="sticky top-0 z-30 flex min-h-16 items-center gap-2 border-b sm:gap-3 border-slate-200 bg-white px-4 py-2 sm:px-6 print:hidden dark:border-navy-800 dark:bg-navy-900">
          <button
            ref={menuButton}
            type="button"
            aria-label={t("openMenu")}
            aria-expanded={open}
            aria-controls={sidebarId}
            onClick={() => setOpen(true)}
            className="-ml-2 flex h-11 w-11 shrink-0 items-center justify-center rounded-lg hover:bg-slate-100 lg:hidden dark:hover:bg-navy-800"
          >
            <LandingIcon name="menu" />
          </button>
          <p className="mr-auto min-w-0 truncate text-lg font-bold">
            {group && group.key !== "general" ? (
              <span className="hidden font-medium text-slate-600 xl:inline dark:text-slate-300">
                {t(`groups.${group.key}`)} /{" "}
              </span>
            ) : null}
            {current ? t(`items.${current.key}`) : t("subtitle")}
          </p>
          <PageSearch items={items} onNavigate={onNavigate} />
          {paymentMode ? (
            <span
              title={t(`payment.${paymentMode}Help`)}
              className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs font-semibold text-amber-900 max-sm:hidden dark:border-amber-700 dark:bg-amber-950 dark:text-amber-200"
            >
              {t(`payment.${paymentMode}`)}
            </span>
          ) : null}
          <div className="max-sm:hidden">{language}</div>
          <Link
            href={NEW_SCAN_HREF}
            aria-label={tn("scanSite")}
            className="gh-btn-brand shrink-0 whitespace-nowrap max-xl:px-3"
          >
            <LandingIcon name="search" className="h-4 w-4" />
            <span className="max-xl:hidden">{tn("scanSite")}</span>
          </Link>
          <Link
            href="/account/security"
            aria-label={t("myAccount", { name })}
            title={name}
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-slate-900 text-sm font-semibold text-white hover:bg-slate-700 dark:bg-navy-700"
          >
            {name.slice(0, 1).toLocaleUpperCase()}
          </Link>
        </div>
        <main
          id="main"
          tabIndex={-1}
          className="space-y-6 px-4 py-6 focus:outline-none sm:px-6 2xl:px-10"
        >
          {children}
        </main>
      </div>
    </div>
  );
}
