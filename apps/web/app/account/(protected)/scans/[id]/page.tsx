/**
 * Full report of a saved scan: the same report component as the free scan; polls while
 * the scan is still running. A finished scan offers its PDF report (ScanPdfButton); when a
 * running scan finishes, ScanLive refreshes this page, so the button appears then.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getLocale, getTranslations } from "next-intl/server";
import { ScanLive } from "@/components/scan/ScanLive";
import { ScanPdfButton } from "@/components/scan/ScanPdfButton";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { ScanView } from "@/lib/types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("scanLive");
  return { title: t("metaTitle") };
}

export default async function AccountScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const locale = await getLocale();
  const scan = await loadProtected(() =>
    serverApiFetch<ScanView>(`/scans/${encodeURIComponent(id)}`, { query: { locale } }),
  );
  const t = await getTranslations("project");
  const done = scan.status === "done";
  return (
    <div className="min-w-0 space-y-6">
      {scan.project_id || done ? (
        <div className="flex flex-wrap items-start justify-between gap-3">
          {scan.project_id ? (
            <Link href={`/account/projects/${scan.project_id}`} className="gh-link text-sm">
              {t("backToProject")}
            </Link>
          ) : (
            <span />
          )}
          {done ? <ScanPdfButton scanId={scan.id} /> : null}
        </div>
      ) : null}
      <ScanLive key={`${scan.id}-${locale}`} scanId={scan.id} source="account" initial={scan} />
    </div>
  );
}
