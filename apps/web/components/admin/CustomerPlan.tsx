"use client";
/**
 * Assign or change a customer's plan (super admin only: plans.assign). The API audits every
 * change (who, when, from -> to) and works with charging off. A plan decides which modules and
 * schedules the customer gets; it never opens a safety gate (ownership proof, active-testing
 * locks, customer go-live, consent).
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { PLANS, type Plan } from "@/lib/admin-types";
import { useErrorMessage } from "@/lib/use-error-message";

export function CustomerPlan({ customerId, current }: { customerId: string; current: string }) {
  const t = useTranslations("adminCenter.customers.plan");
  const tp = useTranslations("billing.plan");
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [plan, setPlan] = useState<Plan>(
    (PLANS as string[]).includes(current) ? (current as Plan) : "free",
  );
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const unchanged = plan === current;
  return (
    <form
      aria-label={t("formLabel")}
      className="flex flex-wrap items-end gap-3 text-sm"
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        setDone(false);
        try {
          await apiFetch(`/admin/customers/${encodeURIComponent(customerId)}/plan`, {
            method: "PUT",
            body: { plan, reason: reason.trim() },
          });
          setReason("");
          setDone(true);
          router.refresh();
        } catch (err) {
          setError(errorMessage(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      <div>
        <label htmlFor="customer-plan" className="block">
          {t("planLabel")}
        </label>
        <select
          id="customer-plan"
          value={plan}
          disabled={busy}
          onChange={(e) => setPlan(e.target.value as Plan)}
          className="gh-input mt-1 w-auto min-w-36 py-1.5"
        >
          {PLANS.map((k) => (
            <option key={k} value={k}>
              {tp(k)}
            </option>
          ))}
        </select>
      </div>
      <div>
        <label htmlFor="customer-plan-reason" className="block">
          {t("reason")}
        </label>
        <input
          id="customer-plan-reason"
          value={reason}
          maxLength={200}
          disabled={busy}
          onChange={(e) => setReason(e.target.value)}
          className="gh-input mt-1 w-64 py-1.5"
        />
      </div>
      <button
        type="submit"
        className="gh-btn-primary min-h-9 px-3 py-1.5"
        disabled={busy || unchanged || reason.trim().length < 3}
      >
        {t("assign")}
      </button>
      {done ? (
        <p role="status" className="text-xs">
          {t("saved")}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-xs text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </form>
  );
}
