"use client";
/**
 * The page column of the signed-in app (presentation only). It sets the page's area
 * (lib/areas.ts) as data-area, so the header band, panel heads and icons below take that area's
 * accent, and it carries the sticky top bar: where you are (area icon + name) and the one primary
 * action, "Scan a site", always in reach on every page of the panel and the console.
 */
import type { ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useTranslations } from "next-intl";
import { AreaIcon } from "@/components/layout/AreaIcon";
import { areaOf } from "@/lib/areas";

export const NEW_SCAN_HREF = "/account/new-scan";

export function AppArea({ children }: { children: ReactNode }) {
  const t = useTranslations("appNav");
  const pathname = usePathname();
  const area = areaOf(pathname);
  const onNewScan = pathname === NEW_SCAN_HREF || pathname.startsWith(`${NEW_SCAN_HREF}/`);
  return (
    <div data-area={area} className="min-w-0 space-y-6">
      <div className="sticky top-0 z-30 -mx-1 flex min-h-14 items-center justify-between gap-3 bg-canvas/90 px-1 py-2 backdrop-blur print:hidden dark:bg-navy-950/90">
        <p className="flex min-w-0 items-center gap-2 text-sm font-semibold">
          <AreaIcon area={area} className="h-5 w-5" />
          <span className="truncate">{t(`areas.${area}`)}</span>
        </p>
        <Link
          href={NEW_SCAN_HREF}
          aria-current={onNewScan ? "page" : undefined}
          className="gh-btn-scan shrink-0"
        >
          <svg viewBox="0 0 20 20" className="h-5 w-5" aria-hidden="true" focusable="false">
            <path
              fill="currentColor"
              d="M8.5 2a6.5 6.5 0 0 1 5.2 10.4l4 4-1.4 1.4-4-4A6.5 6.5 0 1 1 8.5 2Zm0 2a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z"
            />
          </svg>
          {t("scanSite")}
        </Link>
      </div>
      {children}
    </div>
  );
}
