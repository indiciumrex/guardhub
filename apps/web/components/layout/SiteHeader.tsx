/**
 * Site header: logo, the marketing sections, the language selector, sign in and "Start free".
 * Below lg the links fold into a menu button. Rendered through SiteChrome.
 */
import Link from "next/link";
import { useLocale, useTranslations } from "next-intl";
import { Logo } from "@/components/brand/Logo";
import { isLocale, DEFAULT_LOCALE } from "@/lib/i18n/config";
import { SIGN_IN_HREF, START_HREF } from "@/lib/marketing-links";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { MobileMenu } from "./MobileMenu";

const LINKS = [
  { key: "features", href: "/#features" },
  { key: "how", href: "/#how" },
  { key: "pricing", href: "/pricing" },
] as const;

const link =
  "flex min-h-11 items-center rounded-md text-[15px] font-medium text-slate-700 hover:text-slate-950 dark:text-slate-200 dark:hover:text-white";

export function SiteHeader({ sticky = false }: { sticky?: boolean }) {
  const t = useTranslations("nav");
  const rawLocale = useLocale();
  const locale = isLocale(rawLocale) ? rawLocale : DEFAULT_LOCALE;
  const sections = LINKS.map(({ key, href }) => (
    <li key={key}>
      <Link href={href} className={link}>
        {t(key)}
      </Link>
    </li>
  ));
  return (
    <header
      className={`z-40 border-b border-slate-200 bg-white dark:border-navy-800 dark:bg-navy-950 print:static ${
        sticky ? "sticky top-0" : "relative"
      }`}
    >
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:rounded focus:bg-white focus:px-3 focus:py-2 focus:text-navy-900"
      >
        {t("skipToContent")}
      </a>
      <div className="gh-container flex items-center gap-3 py-3 sm:gap-4">
        <Link href="/" aria-label={t("home")} className="mr-auto rounded-md lg:mr-4">
          <Logo />
        </Link>
        <nav aria-label={t("primary")} className="mr-auto hidden lg:block">
          <ul className="flex gap-7">{sections}</ul>
        </nav>
        <div className="hidden lg:block">
          <LanguageSwitcher currentLocale={locale} />
        </div>
        <Link href={SIGN_IN_HREF} className={`max-lg:hidden ${link}`}>
          {t("signIn")}
        </Link>
        <Link href={START_HREF} className="gh-btn-brand whitespace-nowrap max-[359px]:hidden">
          {t("start")}
        </Link>
        <MobileMenu>
          <nav aria-label={t("primary")}>
            <ul>
              {sections}
              <li className="min-[360px]:hidden">
                <Link href={START_HREF} className={link}>
                  {t("start")}
                </Link>
              </li>
              <li>
                <Link href={SIGN_IN_HREF} className={link}>
                  {t("signIn")}
                </Link>
              </li>
            </ul>
          </nav>
          <div className="mt-2 flex justify-start">
            <LanguageSwitcher currentLocale={locale} />
          </div>
        </MobileMenu>
      </div>
    </header>
  );
}
