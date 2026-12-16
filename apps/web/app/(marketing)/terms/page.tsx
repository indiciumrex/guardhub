/** The public Terms page (footer link): the published text from LEGAL_DIR, see components/legal/SitePolicy. */
import type { Metadata } from "next";
import { policyTitle, SitePolicy } from "@/components/legal/SitePolicy";

export async function generateMetadata(): Promise<Metadata> {
  return { title: await policyTitle("terms") };
}

export default function TermsPage() {
  return <SitePolicy kind="terms" />;
}
