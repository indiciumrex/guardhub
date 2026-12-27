/**
 * The public frame: site header, <main> and footer. Each area's layout chooses it (marketing,
 * scan, account, legal, and the root not-found and error pages), so an area can bring its own.
 */
import type { ReactNode } from "react";
import { SiteFooter } from "./SiteFooter";
import { SiteHeader } from "./SiteHeader";

export function SiteChrome({
  children,
  sticky = false,
}: {
  children: ReactNode;
  /** Keep the header in view while scrolling (marketing pages; the app has its own top bar). */
  sticky?: boolean;
}) {
  return (
    <>
      <SiteHeader sticky={sticky} />
      <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
        {children}
      </main>
      <SiteFooter />
    </>
  );
}
