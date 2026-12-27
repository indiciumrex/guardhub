/** The free scan: the public frame. */
import type { ReactNode } from "react";
import { SiteChrome } from "@/components/layout/SiteChrome";

export default function ScanLayout({ children }: { children: ReactNode }) {
  return <SiteChrome>{children}</SiteChrome>;
}
