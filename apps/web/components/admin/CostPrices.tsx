"use client";
/**
 * Unit prices for the internal resource estimate on /admin/cost (docs/admin/cost.md):
 * PUT /admin/cost/prices, `config.manage`, audited cost.prices_changed. An empty price means "not
 * set"; with no price set the page shows no money at all. This never charges or bills anyone.
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { Button } from "@/components/ui/Button";
import { apiFetch } from "@/lib/api";
import { validPrice, type CostPrices } from "@/lib/cost-types";
import { useErrorMessage } from "@/lib/use-error-message";

const CURRENCY = /^[A-Z]{3}$/;

export function CostPricesEditor({ prices, canEdit }: { prices: CostPrices; canEdit: boolean }) {
  const t = useTranslations("adminCenter.cost.prices");
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [currency, setCurrency] = useState(prices.currency);
  const [perMinute, setPerMinute] = useState(prices.per_scan_minute ?? "");
  const [per1k, setPer1k] = useState(prices.per_1k_requests ?? "");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const valid = CURRENCY.test(currency) && validPrice(perMinute) && validPrice(per1k);
  const disabled = busy || !canEdit;

  async function save(body: object) {
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      await apiFetch<CostPrices>("/admin/cost/prices", { method: "PUT", body });
      setSaved(true);
      router.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="cost-currency" className="block text-sm font-medium">
            {t("currency")}
          </label>
          <input
            id="cost-currency"
            className="gh-input min-h-9 w-24 py-1 uppercase"
            value={currency}
            maxLength={3}
            disabled={disabled}
            onChange={(e) => setCurrency(e.target.value.toUpperCase())}
          />
        </div>
        <div>
          <label htmlFor="cost-per-minute" className="block text-sm font-medium">
            {t("perScanMinute")}
          </label>
          <input
            id="cost-per-minute"
            inputMode="decimal"
            className="gh-input min-h-9 w-36 py-1"
            placeholder={t("notSet")}
            value={perMinute}
            disabled={disabled}
            onChange={(e) => setPerMinute(e.target.value)}
          />
        </div>
        <div>
          <label htmlFor="cost-per-1k" className="block text-sm font-medium">
            {t("per1kRequests")}
          </label>
          <input
            id="cost-per-1k"
            inputMode="decimal"
            className="gh-input min-h-9 w-36 py-1"
            placeholder={t("notSet")}
            value={per1k}
            disabled={disabled}
            onChange={(e) => setPer1k(e.target.value)}
          />
        </div>
        <div className="min-w-48 flex-1">
          <label htmlFor="cost-reason" className="block text-sm font-medium">
            {t("reason")}
          </label>
          <input
            id="cost-reason"
            className="gh-input min-h-9 w-full py-1"
            value={reason}
            maxLength={200}
            disabled={disabled}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
      </div>
      <p className={valid ? "gh-muted text-xs" : "text-xs text-red-800 dark:text-red-200"}>
        {t("format")}
      </p>
      {canEdit ? (
        <div className="flex flex-wrap gap-2">
          <Button
            variant="primary"
            size="sm"
            disabled={disabled || !valid}
            onClick={() =>
              void save({
                currency,
                per_scan_minute: perMinute.trim() || null,
                per_1k_requests: per1k.trim() || null,
                reason,
              })
            }
          >
            {t("save")}
          </Button>
          {prices.any_set ? (
            <Button
              variant="secondary"
              size="sm"
              disabled={disabled}
              onClick={() => {
                setPerMinute("");
                setPer1k("");
                void save({ per_scan_minute: null, per_1k_requests: null, reason });
              }}
            >
              {t("clear")}
            </Button>
          ) : null}
        </div>
      ) : (
        <p className="gh-muted text-xs">{t("readOnly")}</p>
      )}
      {saved ? <p role="status">{t("saved")}</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </div>
  );
}
