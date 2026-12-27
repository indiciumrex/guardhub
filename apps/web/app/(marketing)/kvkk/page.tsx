/** The public KVKK notice (footer link): the published text from LEGAL_DIR, see components/legal/SitePolicy. */
import type { Metadata } from "next";
import { policyTitle, SitePolicy } from "@/components/legal/SitePolicy";

export async function generateMetadata(): Promise<Metadata> {
  return { title: await policyTitle("kvkk") };
}

export default function KvkkPage() {
  return <SitePolicy kind="kvkk" />;
}
