/**
 * A public site policy (Terms of Service, Privacy Policy, Refund Policy, KVKK notice) exactly as published: the
 * API serves the text only while its SHA-256 matches the pinned one (apps/api/guardhub_api/legal.py).
 * The texts are never in this repository; until one is published, its page says so.
 */
import { getLocale, getTranslations } from "next-intl/server";
import { ApiError } from "@/lib/api";
import { serverApiFetch } from "@/lib/api-server";

export type PolicyKind = "terms" | "privacy" | "refunds" | "kvkk";

interface PublishedText {
  version: string;
  sha256: string;
  locale: "en" | "tr";
  text: string;
}

export async function loadPolicy(kind: PolicyKind, locale: string): Promise<PublishedText | null> {
  try {
    return await serverApiFetch<PublishedText>(`/legal/${kind}`, {
      query: { locale: locale === "tr" ? "tr" : "en" },
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
}

export async function policyTitle(kind: PolicyKind): Promise<string> {
  const t = await getTranslations("sitePolicy");
  return t(`${kind}.title`);
}

export async function SitePolicy({ kind }: { kind: PolicyKind }) {
  const locale = await getLocale();
  const doc = await loadPolicy(kind, locale);
  const t = await getTranslations("sitePolicy");
  return (
    <div className="gh-container max-w-3xl py-12">
      <h1 className="text-3xl font-bold">{t(`${kind}.title`)}</h1>
      {doc ? (
        <>
          <dl className="gh-muted mt-3 space-y-1 text-sm">
            <div>
              <dt className="inline">{t("version")}: </dt>
              <dd className="inline font-mono">{doc.version}</dd>
            </div>
            <div>
              <dt className="inline">{t("fingerprint")}: </dt>
              <dd className="inline break-all font-mono text-xs">{doc.sha256}</dd>
            </div>
          </dl>
          {doc.locale !== locale && locale === "tr" ? (
            <p className="mt-3 text-sm">{t("englishOnly")}</p>
          ) : null}
          {doc.locale === "tr" ? <p className="mt-3 text-sm">{t("translationNote")}</p> : null}
          <div
            lang={doc.locale}
            className="gh-panel mt-6 whitespace-pre-wrap break-words p-6 text-sm leading-relaxed"
          >
            {doc.text}
          </div>
        </>
      ) : (
        <p className="mt-4">{t("notPublished")}</p>
      )}
    </div>
  );
}
