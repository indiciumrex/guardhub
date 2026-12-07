import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { ClaimScan } from "@/components/account/ClaimScan";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("claim");
  return { title: t("title") };
}

export default async function ClaimPage() {
  const t = await getTranslations("claim");
  return (
    <div className="gh-measure">
      <header className="gh-area-band">
        <h1 className="gh-h1">{t("title")}</h1>
      </header>
      <div className="mt-6">
        <ClaimScan />
      </div>
    </div>
  );
}
