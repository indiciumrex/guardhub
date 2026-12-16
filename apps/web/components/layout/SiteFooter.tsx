/**
 * Site footer with the mark, the pricing and policy links (Terms, Privacy, Refunds: the payment
 * provider's site review looks for them on every page) and "Powered by HKSolutions" (§8.1).
 */
import Link from "next/link";
import { useTranslations } from "next-intl";
import { Logo } from "@/components/brand/Logo";
import { PoweredBy } from "@/components/brand/PoweredBy";

const LINKS = ["pricing", "terms", "privacy", "refunds"] as const;

export function SiteFooter() {
  const t = useTranslations("footer");
  const year = new Date().getUTCFullYear();
  return (
    <footer className="mt-16 border-t border-slate-200 bg-white dark:border-navy-800 dark:bg-navy-950">
      <div className="gh-container flex flex-col gap-4 py-8 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <Logo markOnly className="h-7 w-7" />
          <p className="text-sm text-slate-600 dark:text-slate-300">{t("tagline")}</p>
        </div>
        <nav aria-label={t("nav")}>
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {LINKS.map((key) => (
              <li key={key}>
                <Link
                  href={`/${key}`}
                  className="text-slate-700 underline-offset-2 hover:underline dark:text-slate-200"
                >
                  {t(key)}
                </Link>
              </li>
            ))}
          </ul>
        </nav>
        <div className="flex flex-col gap-1 sm:items-end">
          <PoweredBy />
          <p className="text-xs text-slate-600 dark:text-slate-400">{t("copyright", { year })}</p>
        </div>
      </div>
    </footer>
  );
}
