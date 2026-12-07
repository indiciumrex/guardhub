/**
 * Admin trusted domains (ADR-0003): the admin's own proven hosts. The admin layout already
 * requires role `admin` + full MFA; the API re-checks both and scopes rows to this admin.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { AddTrustedDomainForm, TrustedDomainList } from "@/components/admin/TrustedDomains";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import type { TrustedDomain } from "@/lib/types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("trustedDomains");
  return { title: t("title") };
}

export default async function TrustedDomainsPage() {
  const domains = await loadProtected(() =>
    serverApiFetch<TrustedDomain[]>("/admin/trusted-domains"),
  );
  const t = await getTranslations("trustedDomains");

  return (
    <div className="space-y-6">
      <header className="gh-area-band">
        <Link href="/admin" className="gh-link text-sm">
          {t("back")}
        </Link>
        <h1 className="gh-h1 mt-2">{t("title")}</h1>
        <p className="gh-muted gh-measure mt-2">{t("intro")}</p>
      </header>

      <section
        aria-labelledby="rules-heading"
        className="gh-panel gh-measure border-l-4 border-l-navy-800 px-5 py-4 dark:border-l-teal-300"
      >
        <h2 id="rules-heading" className="text-lg font-semibold">
          {t("rulesHeading")}
        </h2>
        <ul className="mt-3 list-disc space-y-2 pl-5 text-sm">
          <li>{t("ruleOnce")}</li>
          <li>{t("ruleKeep")}</li>
          <li>{t("ruleExact")}</li>
          <li>{t("ruleOthers")}</li>
        </ul>
      </section>

      <section aria-labelledby="add-heading" className="gh-measure space-y-4">
        <h2 id="add-heading" className="text-xl font-semibold">
          {t("addHeading")}
        </h2>
        <AddTrustedDomainForm />
      </section>

      <section aria-labelledby="list-heading" className="space-y-4">
        <h2 id="list-heading" className="text-xl font-semibold">
          {t("listHeading")}
        </h2>
        <TrustedDomainList domains={domains} />
      </section>
    </div>
  );
}
