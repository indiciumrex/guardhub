/** Published terms: the public frame. */
import type { ReactNode } from "react";
import { SiteChrome } from "@/components/layout/SiteChrome";

export default function LegalLayout({ children }: { children: ReactNode }) {
  return <SiteChrome>{children}</SiteChrome>;
}
