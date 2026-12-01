/**
 * "Download PDF report": one click, a real PDF rendered by the API (GET /scans/{id}/report.pdf,
 * owner only, audited). A plain link, not client navigation, so the browser downloads the
 * attachment with the session cookie. The report is in the viewer's language (English or
 * Turkish; any other language gets English).
 */
import { useLocale, useTranslations } from "next-intl";
import { buttonClass } from "@/components/ui/Button";
import { buildApiPath } from "@/lib/api";

export function scanPdfHref(scanId: string, locale: string): string {
  return buildApiPath(`/scans/${encodeURIComponent(scanId)}/report.pdf`, {
    locale: locale === "tr" ? "tr" : "en",
  });
}

export function ScanPdfButton({ scanId }: { scanId: string }) {
  const t = useTranslations("report");
  const locale = useLocale();
  const hintId = `pdf-hint-${scanId}`;
  return (
    <div className="flex flex-col items-start gap-1 sm:items-end print:hidden">
      <a
        href={scanPdfHref(scanId, locale)}
        download
        aria-describedby={hintId}
        className={buttonClass({ variant: "primary", size: "sm" })}
      >
        <svg
          aria-hidden="true"
          focusable="false"
          viewBox="0 0 20 20"
          className="h-4 w-4"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M10 3v9m0 0-3.5-3.5M10 12l3.5-3.5M4 14.5V16a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1v-1.5" />
        </svg>
        {t("downloadPdf")}
      </a>
      <p id={hintId} className="gh-muted text-xs">
        {t("downloadPdfHint")}
      </p>
    </div>
  );
}
