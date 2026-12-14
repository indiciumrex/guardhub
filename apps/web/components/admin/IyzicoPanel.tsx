/**
 * iyzico subscriptions (admin): the environment (sandbox until go-live), the catalogue's
 * reference codes and each tenant's subscription state. Read-only: state is written only by
 * the server-to-server re-fetch (callback, webhook trigger, reconcile), never from this page.
 */
import { getFormatter, getTranslations } from "next-intl/server";
import { Panel, StatusBadge } from "@/components/admin/Stat";
import type { Tone } from "@/components/ui/Badge";
import type { IyzicoAdminView } from "@/lib/admin-types";

type BillingStatus = IyzicoAdminView["subscriptions"][number]["billing_status"];

const STATUS_TONE: Record<BillingStatus, Tone> = {
  checkout: "info",
  active: "ok",
  pending: "warn",
  past_due: "crit",
  upgraded: "neutral",
  canceled: "neutral",
  expired: "neutral",
  failed: "crit",
};

function webhookTone(outcome: string): Tone {
  if (outcome.startsWith("synced")) return "ok";
  if (outcome === "duplicate" || outcome === "deferred") return "info";
  if (outcome === "signature_invalid" || outcome === "error") return "crit";
  return "warn";
}

export async function IyzicoPanel({ view, result }: { view: IyzicoAdminView; result?: string }) {
  const t = await getTranslations("billing.admin.iyzico");
  const tp = await getTranslations("billing.plan");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  const status = (s: BillingStatus) => (
    <StatusBadge tone={STATUS_TONE[s] ?? "neutral"}>
      {t.has(`status.${s}`) ? t(`status.${s}`) : s}
    </StatusBadge>
  );
  // "ignored:<reason>" → the "ignored" label; reasons stay in the server log, not here.
  const webhookOutcome = (o: string) => {
    const key = o.split(":")[0];
    return t.has(`webhook.${key}`) ? t(`webhook.${key}`) : key;
  };
  const env = view.environment
    ? t(view.environment === "sandbox" ? "envSandbox" : "envLive")
    : t("envNone");
  return (
    <>
      <Panel
        id="iyzico-h"
        title={t("title")}
        intro={t("intro")}
        emphasis="locked"
        actions={
          <StatusBadge tone={view.environment === "live" ? "warn" : "locked"}>{env}</StatusBadge>
        }
      >
        {result ? (
          <p role="status" className="gh-callout mb-3 text-sm">
            {t("result", { status: t.has(`status.${result}`) ? t(`status.${result}`) : result })}
          </p>
        ) : null}
        <dl className="grid gap-2 text-sm sm:grid-cols-2">
          <div className="gh-kv">
            <dt>{t("merchantId")}</dt>
            <dd>
              <StatusBadge tone={view.merchant_id_configured ? "ok" : "neutral"}>
                {view.merchant_id_configured ? t("signatureOn") : t("signatureOff")}
              </StatusBadge>
            </dd>
          </div>
          <div className="gh-kv sm:col-span-2">
            <dt>{t("webhookUrl")}</dt>
            <dd>
              <code className="break-all text-xs">{view.webhook_url}</code>
            </dd>
          </div>
          <div className="gh-kv sm:col-span-2">
            <dt>{t("lastWebhook")}</dt>
            <dd>
              {view.last_webhook ? (
                <span>
                  <StatusBadge tone={webhookTone(view.last_webhook.outcome)}>
                    {webhookOutcome(view.last_webhook.outcome)}
                  </StatusBadge>{" "}
                  <span className="tabular-nums">{when(view.last_webhook.at)}</span>
                  {view.last_webhook.event_type ? (
                    <span className="gh-muted"> · {view.last_webhook.event_type}</span>
                  ) : null}
                </span>
              ) : (
                t("lastWebhookNone")
              )}
            </dd>
          </div>
          <div className="gh-kv">
            <dt>{t("purchase")}</dt>
            <dd>
              <StatusBadge tone="locked">{t("purchaseOff")}</StatusBadge>
            </dd>
          </div>
        </dl>
        <p className="gh-muted mt-3 text-xs">{t("trust")}</p>
      </Panel>
      <Panel
        id="iyzico-catalog-h"
        title={t("catalogTitle")}
        intro={t("catalogIntro")}
        bodyClassName="overflow-x-auto"
      >
        {view.catalog.length === 0 ? (
          <p className="gh-muted px-5 py-4 text-sm">{t("noCatalog")}</p>
        ) : (
          <table className="gh-table-admin">
            <caption className="sr-only">{t("catalogTitle")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("item")}</th>
                <th scope="col">{t("price")}</th>
                <th scope="col">{t("referenceCode")}</th>
                <th scope="col">{t("givesPlan")}</th>
                <th scope="col">{t("environment")}</th>
              </tr>
            </thead>
            <tbody>
              {view.catalog.map((c) => (
                <tr key={`${c.environment}-${c.kind}-${c.key}`}>
                  <th scope="row" className="text-sm font-normal">
                    {c.kind === "product" ? t("product", { name: c.name }) : c.name}
                  </th>
                  <td className="text-sm">
                    {c.price && c.currency
                      ? `${format.number(Number(c.price), { style: "currency", currency: c.currency })} / ${t("monthly")}`
                      : "-"}
                  </td>
                  <td className="font-mono text-xs break-all">{c.reference_code}</td>
                  <td className="text-sm">
                    {c.guardhub_plan && tp.has(c.guardhub_plan) ? tp(c.guardhub_plan) : "-"}
                  </td>
                  <td className="text-xs">{c.environment}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
      <Panel
        id="iyzico-subs-h"
        title={t("subsTitle")}
        intro={t("subsIntro")}
        bodyClassName="overflow-x-auto"
      >
        {view.subscriptions.length === 0 ? (
          <p className="gh-muted px-5 py-4 text-sm">{t("noSubs")}</p>
        ) : (
          <table className="gh-table-admin">
            <caption className="sr-only">{t("subsTitle")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("tenant")}</th>
                <th scope="col">{t("plan")}</th>
                <th scope="col">{t("billingStatus")}</th>
                <th scope="col">{t("iyzicoStatus")}</th>
                <th scope="col">{t("lastSynced")}</th>
              </tr>
            </thead>
            <tbody>
              {view.subscriptions.map((s) => (
                <tr key={s.id}>
                  <th scope="row" className="text-sm font-normal">
                    {s.email}
                    {s.test ? (
                      <span className="ml-2">
                        <StatusBadge tone="info">{t("testRow")}</StatusBadge>
                      </span>
                    ) : null}
                  </th>
                  <td className="text-sm">
                    {t.has(`plans.${s.plan_key}`) ? t(`plans.${s.plan_key}`) : s.plan_key}
                  </td>
                  <td className="text-sm">{status(s.billing_status)}</td>
                  <td className="text-xs">
                    {s.iyzico_status}
                    {s.last_error_code ? ` (${s.last_error_code})` : ""}
                  </td>
                  <td className="text-xs">{when(s.last_synced_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </>
  );
}
