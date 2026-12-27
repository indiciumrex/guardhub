/** Marketing and policy pages: the public frame with a header that stays in view. */
import type { ReactNode } from "react";
import { SiteChrome } from "@/components/layout/SiteChrome";

export default function MarketingLayout({ children }: { children: ReactNode }) {
  return <SiteChrome sticky>{children}</SiteChrome>;
}
