/**
 * Site footer: product, company and legal columns, and "Powered by HKSolutions" (§8.1). The
 * pricing and policy links are on every page: the payment provider's site review looks for them.
 */
import Link from "next/link";
import { useTranslations } from "next-intl";
import { COMPANY_NAME, Logo } from "@/components/brand/Logo";
import { PoweredBy } from "@/components/brand/PoweredBy";
import { CONTACT_EMAIL, CONTACT_HREF, START_HREF } from "@/lib/marketing-links";

const COLUMNS = [
  {
    key: "product",
    links: [
      ["features", "/#features"],
      ["pricing", "/pricing"],
      ["scan", START_HREF],
    ],
  },
  { key: "company", links: [] },
  {
    key: "legal",
    links: [
      ["terms", "/terms"],
      ["privacy", "/privacy"],
      ["refunds", "/refunds"],
      ["kvkk", "/kvkk"],
    ],
  },
] as const;

export function SiteFooter() {
  const t = useTranslations("footer");
  const year = new Date().getUTCFullYear();
  return (
    <footer className="border-t border-slate-200 bg-paper dark:border-navy-800 dark:bg-navy-950">
      <div className="gh-container flex flex-wrap justify-between gap-10 py-12">
        <div className="max-w-72">
          <Logo />
          <p className="gh-muted mt-3.5 text-sm leading-relaxed">{t("tagline")}</p>
        </div>
        <nav aria-label={t("nav")} className="flex flex-wrap gap-x-14 gap-y-8">
          {COLUMNS.map((column) => (
            <div key={column.key}>
              <h2 id={`footer-${column.key}`} className="text-[13px] font-bold">
                {t(`columns.${column.key}`)}
              </h2>
              <ul aria-labelledby={`footer-${column.key}`} className="mt-3 text-sm">
                {column.key === "company" ? (
                  <>
                    <li className="gh-muted py-1">{COMPANY_NAME}</li>
                    <li className="gh-muted py-1">
                      {t("contact")}:{" "}
                      <a
                        href={CONTACT_HREF}
                        className="break-all text-slate-700 underline underline-offset-2 dark:text-slate-200"
                      >
                        {CONTACT_EMAIL}
                      </a>
                    </li>
                  </>
                ) : null}
                {column.links.map(([key, href]) => (
                  <li key={key}>
                    <Link
                      href={href}
                      className="inline-block py-1 text-slate-700 underline-offset-2 hover:underline dark:text-slate-200"
                    >
                      {t(key)}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
      </div>
      <div className="border-t border-slate-200 dark:border-navy-800">
        <div className="gh-container flex flex-wrap items-center justify-between gap-2 py-5">
          <p className="gh-muted text-[13px]">{t("copyright", { year })}</p>
          <PoweredBy className="text-[13px]" />
        </div>
      </div>
    </footer>
  );
}
