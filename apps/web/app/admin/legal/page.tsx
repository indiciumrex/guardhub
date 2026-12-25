/** Legal texts (read-only): which version of each public policy is live, and its fingerprint. */
import type { Metadata } from "next";
import Link from "next/link";
import { getTranslations } from "next-intl/server";
import { HashId, PageHeader, Panel, StatusBadge } from "@/components/admin/Stat";
import { loadPolicy, type PolicyKind } from "@/components/legal/SitePolicy";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminShell.items");
  return { title: t("legal") };
}

const KINDS: PolicyKind[] = ["terms", "privacy", "refunds", "kvkk"];

export default async function AdminLegalPage() {
  const docs = await Promise.allSettled(KINDS.map((kind) => loadPolicy(kind, "tr")));
  const t = await getTranslations("adminShell.legal");
  const ts = await getTranslations("adminShell");
  const tp = await getTranslations("sitePolicy");
  const tc = await getTranslations("adminCenter.common");
  const tConsole = await getTranslations("adminCenter.console");
  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={ts("items.legal")} intro={t("intro")} />
      <Panel id="legal-list-h" title={t("listTitle")} bodyClassName="overflow-x-auto">
        <table className="gh-table-admin min-w-[36rem]" aria-labelledby="legal-list-h">
          <thead>
            <tr>
              <th scope="col">{t("colText")}</th>
              <th scope="col">{t("colStatus")}</th>
              <th scope="col">{tp("version")}</th>
              <th scope="col">{tp("fingerprint")}</th>
            </tr>
          </thead>
          <tbody>
            {KINDS.map((kind, i) => {
              const r = docs[i];
              const doc = r?.status === "fulfilled" ? r.value : null;
              return (
                <tr key={kind}>
                  <th scope="row" className="font-medium">
                    <Link href={`/${kind}`} className="gh-link">
                      {tp(`${kind}.title`)}
                    </Link>
                  </th>
                  <td>
                    <StatusBadge tone={doc ? "ok" : r?.status === "rejected" ? "warn" : "neutral"}>
                      {doc
                        ? t("published")
                        : r?.status === "rejected"
                          ? tc("unknown")
                          : t("notPublished")}
                    </StatusBadge>
                  </td>
                  <td className="font-mono text-xs">{doc?.version ?? "-"}</td>
                  <td>
                    <HashId value={doc?.sha256} chars={12} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Panel>
    </>
  );
}
