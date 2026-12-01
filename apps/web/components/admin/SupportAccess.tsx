"use client";
/**
 * Support access controls (docs/admin/support-access.md): request read-only access to one
 * customer (reason, duration, the admin's own current code), revoke it, and the live countdown /
 * banner of an active grant. The API enforces every rule (support.request, the approval by a
 * second admin with support.approve, the grant's time window, read-only access by RLS) and audits
 * each step; these controls only send the request and show the state.
 */
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import {
  SUPPORT_DURATIONS,
  SUPPORT_REASON_MAX,
  SUPPORT_REASON_MIN,
  formatCountdown,
  isPendingApproval,
} from "@/lib/admin-types";
import { useErrorMessage } from "@/lib/use-error-message";
import { Button } from "@/components/ui/Button";
import { StepUpFields } from "./AdminRbac";

export function supportRequestReady(reason: string, code: string): boolean {
  const r = reason.trim();
  return r.length >= SUPPORT_REASON_MIN && r.length <= SUPPORT_REASON_MAX && /^\d{6}$/.test(code);
}

export function SupportRequestForm({ userId }: { userId: string }) {
  const t = useTranslations("adminCenter.support.request");
  const tRbac = useTranslations("adminCenter.rbac");
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState<number>(30);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  return (
    <form
      className="space-y-3 text-sm"
      aria-label={t("title")}
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        setError(null);
        setNote(null);
        try {
          const r = await apiFetch<unknown>(
            `/admin/customers/${encodeURIComponent(userId)}/support-access`,
            { method: "POST", body: { reason: reason.trim(), duration_minutes: minutes, code } },
          );
          setNote(isPendingApproval(r) ? t("pending") : t("granted"));
          setReason("");
          setCode("");
          router.refresh();
        } catch (err) {
          setError(errorMessage(err));
        } finally {
          setBusy(false);
        }
      }}
    >
      <div>
        <label htmlFor={`support-reason-${userId}`} className="block font-medium">
          {t("reason")}
        </label>
        <textarea
          id={`support-reason-${userId}`}
          value={reason}
          rows={3}
          maxLength={SUPPORT_REASON_MAX}
          disabled={busy}
          aria-describedby={`support-reason-help-${userId}`}
          onChange={(e) => setReason(e.target.value)}
          className="gh-input w-full max-w-xl text-sm"
        />
        <p id={`support-reason-help-${userId}`} className="gh-muted text-xs">
          {t("reasonHelp", { min: SUPPORT_REASON_MIN, max: SUPPORT_REASON_MAX })}
        </p>
      </div>
      <div className="flex flex-wrap items-end gap-3 text-xs">
        <div>
          <label htmlFor={`support-minutes-${userId}`} className="block">
            {t("duration")}
          </label>
          <select
            id={`support-minutes-${userId}`}
            value={minutes}
            disabled={busy}
            onChange={(e) => setMinutes(Number(e.target.value))}
            className="gh-input py-1 text-xs"
          >
            {SUPPORT_DURATIONS.map((m) => (
              <option key={m} value={m}>
                {t("minutes", { count: m })}
              </option>
            ))}
          </select>
        </div>
        <StepUpFields
          idPrefix={`support-${userId}`}
          code={code}
          onCode={setCode}
          disabled={busy}
          withReason={false}
        />
        <Button
          type="submit"
          size="sm"
          variant="primary"
          disabled={busy || !supportRequestReady(reason, code)}
        >
          {t("submit")}
        </Button>
      </div>
      <p className="gh-muted text-xs">
        {t("help")} {tRbac("stepUp.help")}
      </p>
      {note ? <p role="status">{note}</p> : null}
      {error ? (
        <p role="alert" className="text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </form>
  );
}

export function RevokeGrant({ grantId, pending }: { grantId: string; pending: boolean }) {
  const t = useTranslations("adminCenter.support");
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const label = pending ? t("withdraw") : t("revoke");
  return (
    <span className="inline-flex flex-col gap-1">
      <Button
        size="sm"
        variant="danger"
        disabled={busy}
        onClick={async () => {
          if (!window.confirm(pending ? t("withdrawConfirm") : t("revokeConfirm"))) return;
          setBusy(true);
          setError(null);
          try {
            await apiFetch(`/admin/support/grants/${encodeURIComponent(grantId)}/revoke`, {
              method: "POST",
            });
            router.refresh();
          } catch (err) {
            setError(errorMessage(err));
          } finally {
            setBusy(false);
          }
        }}
      >
        {label}
      </Button>
      {error ? (
        <span role="alert" className="text-xs text-red-800 dark:text-red-200">
          {error}
        </span>
      ) : null}
    </span>
  );
}

function secondsUntil(iso: string): number {
  return Math.max(0, Math.floor((new Date(iso).getTime() - Date.now()) / 1000));
}

/** Seconds left until `expiresAt`, ticking; refreshes the page once when it reaches zero. */
function useSecondsLeft(expiresAt: string): number {
  const router = useRouter();
  const [left, setLeft] = useState(() => secondsUntil(expiresAt));
  useEffect(() => {
    const id = window.setInterval(() => {
      const next = secondsUntil(expiresAt);
      setLeft(next);
      if (next === 0) {
        window.clearInterval(id);
        router.refresh();
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [expiresAt, router]);
  return left;
}

export function Countdown({ expiresAt }: { expiresAt: string }) {
  const t = useTranslations("adminCenter.support");
  const left = useSecondsLeft(expiresAt);
  return (
    <span className="font-mono text-xs tabular-nums">
      {left > 0 ? t("expiresIn", { time: formatCountdown(left) }) : t("status.expired")}
    </span>
  );
}

/** The prominent banner above the read-only customer view. */
export function SupportBanner({
  expiresAt,
  reason,
  customer,
}: {
  expiresAt: string;
  reason: string;
  customer: string;
}) {
  const t = useTranslations("adminCenter.support.banner");
  const left = useSecondsLeft(expiresAt);
  return (
    <div
      role="status"
      className="sticky top-0 z-10 rounded-lg border-2 border-amber-500 bg-amber-50 px-4 py-3 text-sm text-amber-950 shadow-sm dark:border-amber-400 dark:bg-amber-950 dark:text-amber-50"
    >
      <p className="font-semibold">
        {t("title")} · {t("readOnly")} ·{" "}
        <span className="font-mono tabular-nums">
          {left > 0 ? t("expiresIn", { time: formatCountdown(left) }) : t("ended")}
        </span>
      </p>
      <p className="mt-1">{t("customer", { customer })}</p>
      <p className="mt-1 break-words">{t("reason", { reason })}</p>
    </div>
  );
}
