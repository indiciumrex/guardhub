"use client";
/**
 * Console roles and approvals (RBAC, docs/admin/rbac.md). Critical actions ask for a reason and
 * the admin's own current authenticator code (step-up); when another admin can approve, the API
 * answers 202 and the request waits in the approvals list. The API enforces every rule
 * (permissions, two-person rule, expiry) and audits; this file only shows what is allowed.
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useFormatter, useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import {
  ADMIN_ROLES,
  isPendingApproval,
  type AdminRole,
  type ApprovalView,
} from "@/lib/admin-types";
import { useErrorMessage } from "@/lib/use-error-message";

/** A reason (audit log) and the acting admin's own six-digit code. */
export function StepUpFields({
  idPrefix,
  reason,
  code,
  onReason,
  onCode,
  disabled,
  withReason = true,
}: {
  idPrefix: string;
  reason?: string;
  code: string;
  onReason?: (v: string) => void;
  onCode: (v: string) => void;
  disabled?: boolean;
  withReason?: boolean;
}) {
  const t = useTranslations("adminCenter.rbac.stepUp");
  return (
    <>
      {withReason ? (
        <div>
          <label htmlFor={`${idPrefix}-reason`} className="block">
            {t("reason")}
          </label>
          <input
            id={`${idPrefix}-reason`}
            value={reason ?? ""}
            maxLength={200}
            disabled={disabled}
            onChange={(e) => onReason?.(e.target.value)}
            className="gh-input w-40 py-1 text-xs"
          />
        </div>
      ) : null}
      <div>
        <label htmlFor={`${idPrefix}-code`} className="block">
          {t("code")}
        </label>
        <input
          id={`${idPrefix}-code`}
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          value={code}
          disabled={disabled}
          onChange={(e) => onCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
          className="gh-input w-24 py-1 font-mono text-xs"
        />
      </div>
    </>
  );
}

/** True when the step-up fields are complete enough to send. */
export function stepUpReady(reason: string, code: string): boolean {
  return reason.trim().length >= 3 && code.length === 6;
}

export function AdminRoleControl({
  userId,
  email,
  current,
}: {
  userId: string;
  email: string;
  current: AdminRole | null;
}) {
  const t = useTranslations("adminCenter.rbac");
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [role, setRole] = useState<AdminRole>(current ?? "analyst");
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      const r = await apiFetch<unknown>(`/admin/people/${encodeURIComponent(userId)}/admin-role`, {
        method: "PATCH",
        body: { admin_role: role, reason: reason.trim(), code },
      });
      setNote(isPendingApproval(r) ? t("pending") : t("roleChanged"));
      setOpen(false);
      setReason("");
      setCode("");
      router.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2 text-xs">
      <button
        type="button"
        className="gh-btn-secondary min-h-9 px-3 py-1"
        aria-expanded={open}
        aria-label={t("changeRoleNamed", { email })}
        disabled={busy}
        onClick={() => setOpen((v) => !v)}
      >
        {t("changeRole")}
      </button>
      {open ? (
        <form
          aria-label={t("changeRoleNamed", { email })}
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <div>
            <label htmlFor={`role-${userId}`} className="block">
              {t("roleLabel")}
            </label>
            <select
              id={`role-${userId}`}
              value={role}
              disabled={busy}
              onChange={(e) => setRole(e.target.value as AdminRole)}
              className="gh-input py-1 text-xs"
            >
              {ADMIN_ROLES.map((r) => (
                <option key={r} value={r}>
                  {t(`roles.${r}`)}
                </option>
              ))}
            </select>
          </div>
          <StepUpFields
            idPrefix={`role-${userId}`}
            reason={reason}
            code={code}
            onReason={setReason}
            onCode={setCode}
            disabled={busy}
          />
          <button
            type="submit"
            className="gh-btn-primary min-h-9 px-3 py-1"
            disabled={busy || role === current || !stepUpReady(reason, code)}
          >
            {t("saveRole")}
          </button>
          <p className="gh-muted w-full">{t("stepUp.help")}</p>
        </form>
      ) : null}
      {note ? <p role="status">{note}</p> : null}
      {error ? (
        <p role="alert" className="text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </div>
  );
}

function ApprovalRow({ approval, meId }: { approval: ApprovalView; meId: string | null }) {
  const t = useTranslations("adminCenter.rbac");
  const format = useFormatter();
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const actionKey = approval.action.replace(".", "_");
  const label = t.has(`actions.${actionKey}`) ? t(`actions.${actionKey}`) : approval.action;
  const role = approval.payload.admin_role;
  const when = (v: string) =>
    format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

  async function decide(verdict: "approve" | "reject") {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/admin/approvals/${encodeURIComponent(approval.id)}/${verdict}`, {
        method: "POST",
        body: { code },
      });
      setCode("");
      router.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <tr>
      <th scope="row" className="text-sm font-normal">
        {label}
        {role ? (
          <span className="gh-muted block text-xs">
            {t.has(`roles.${role}`) ? t(`roles.${role}`) : role}
          </span>
        ) : null}
      </th>
      <td className="font-mono text-xs break-all">{approval.target}</td>
      <td className="text-xs">
        {approval.requested_by_email ?? "-"}
        {approval.requested_by === meId ? (
          <span className="gh-muted block">{t("approvals.yours")}</span>
        ) : null}
      </td>
      <td className="text-xs">{approval.reason}</td>
      <td className="text-xs">{t(`approvals.status.${approval.status}`)}</td>
      <td className="text-xs whitespace-nowrap">{when(approval.expires_at)}</td>
      <td>
        {approval.status === "pending" ? (
          <div className="flex flex-wrap items-end gap-2 text-xs">
            <StepUpFields
              idPrefix={`approval-${approval.id}`}
              code={code}
              onCode={setCode}
              disabled={busy}
              withReason={false}
            />
            <button
              type="button"
              className="gh-btn-primary min-h-9 px-3 py-1"
              aria-label={t("approvals.approveNamed", { action: label })}
              disabled={busy || code.length !== 6}
              onClick={() => void decide("approve")}
            >
              {t("approvals.approve")}
            </button>
            <button
              type="button"
              className="gh-btn-secondary min-h-9 px-3 py-1"
              aria-label={t("approvals.rejectNamed", { action: label })}
              disabled={busy || code.length !== 6}
              onClick={() => void decide("reject")}
            >
              {t("approvals.reject")}
            </button>
            {error ? (
              <p role="alert" className="w-full text-red-800 dark:text-red-200">
                {error}
              </p>
            ) : null}
          </div>
        ) : null}
      </td>
    </tr>
  );
}

export function ApprovalsList({
  approvals,
  meId,
}: {
  approvals: ApprovalView[];
  meId: string | null;
}) {
  const t = useTranslations("adminCenter.rbac.approvals");
  if (!approvals.length) return <p className="gh-muted text-sm">{t("empty")}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="gh-table-admin min-w-[56rem]">
        <caption className="sr-only">{t("title")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("colAction")}</th>
            <th scope="col">{t("colTarget")}</th>
            <th scope="col">{t("colRequestedBy")}</th>
            <th scope="col">{t("colReason")}</th>
            <th scope="col">{t("colStatus")}</th>
            <th scope="col">{t("colExpires")}</th>
            <th scope="col">{t("colDecide")}</th>
          </tr>
        </thead>
        <tbody>
          {approvals.map((a) => (
            <ApprovalRow key={a.id} approval={a} meId={meId} />
          ))}
        </tbody>
      </table>
    </div>
  );
}
