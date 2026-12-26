/** Sign-in pages and the customer panel: the public frame. */
import type { ReactNode } from "react";
import { SiteChrome } from "@/components/layout/SiteChrome";

export default function AccountLayout({ children }: { children: ReactNode }) {
  return <SiteChrome>{children}</SiteChrome>;
}
