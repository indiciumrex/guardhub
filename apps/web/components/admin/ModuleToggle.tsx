"use client";
/**
 * Accessible on/off switch for a module's global flag (PATCH /admin/modules/{key}).
 * role="switch" + aria-checked, keyboard-operable (Space/Enter on a button), visible "On/Off".
 * Switching an active_* module ON is a critical action (docs/admin/rbac.md): it asks for a reason
 * and your own authenticator code, and may wait for a second admin. Switching off never does.
 */
import { useState } from "react";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { isPendingApproval, type PendingApproval } from "@/lib/admin-types";
import type { AdminModule } from "@/lib/types";
import { useErrorMessage } from "@/lib/use-error-message";
import { StepUpFields, stepUpReady } from "./AdminRbac";

export function ModuleToggle({ module }: { module: AdminModule }) {
  const t = useTranslations("admin");
  const tRbac = useTranslations("adminCenter.rbac");
  const errorMessage = useErrorMessage();
  const [enabled, setEnabled] = useState(module.enabled_global);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [stepUp, setStepUp] = useState(false);
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const isActive = module.key.startsWith("active_");

  async function toggle(confirmed = false) {
    const nextValue = !enabled;
    if (nextValue && isActive && !confirmed) {
      setStepUp(true); // ask for a reason and the code first
      return;
    }
    setBusy(true);
    setError(null);
    setNote(null);
    setEnabled(nextValue); // optimistic
    try {
      const updated = await apiFetch<AdminModule | PendingApproval>(
        `/admin/modules/${encodeURIComponent(module.key)}`,
        {
          method: "PATCH",
          body: confirmed
            ? { enabled_global: nextValue, reason: reason.trim(), code }
            : { enabled_global: nextValue },
        },
      );
      if (isPendingApproval(updated)) {
        setEnabled(!nextValue);
        setNote(tRbac("pending"));
      } else {
        setEnabled(updated.enabled_global);
      }
      setStepUp(false);
      setReason("");
      setCode("");
    } catch (err) {
      setEnabled(!nextValue);
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col items-start gap-1">
      <button
        type="button"
        role="switch"
        aria-checked={enabled}
        aria-label={t("toggleLabel", { name: module.name })}
        disabled={busy}
        onClick={() => void toggle()}
        className="inline-flex min-h-11 items-center gap-2 rounded-full disabled:opacity-60"
      >
        <span
          aria-hidden="true"
          className={`relative inline-flex h-6 w-11 items-center rounded-full border transition-colors ${
            enabled
              ? "border-teal-700 bg-teal-700 dark:border-teal-300 dark:bg-teal-300"
              : "border-slate-400 bg-slate-200 dark:border-navy-600 dark:bg-navy-800"
          }`}
        >
          <span
            className={`inline-block h-4 w-4 rounded-full bg-white shadow transition-transform dark:bg-navy-950 ${
              enabled ? "translate-x-6" : "translate-x-1"
            }`}
          />
        </span>
        <span className="text-sm font-semibold">{enabled ? t("on") : t("off")}</span>
      </button>
      {stepUp ? (
        <form
          aria-label={t("toggleLabel", { name: module.name })}
          className="flex flex-wrap items-end gap-2 text-xs"
          onSubmit={(e) => {
            e.preventDefault();
            void toggle(true);
          }}
        >
          <StepUpFields
            idPrefix={`module-${module.key}`}
            reason={reason}
            code={code}
            onReason={setReason}
            onCode={setCode}
            disabled={busy}
          />
          <button
            type="submit"
            className="gh-btn-primary min-h-9 px-3 py-1"
            disabled={busy || !stepUpReady(reason, code)}
          >
            {tRbac("confirm")}
          </button>
          <button
            type="button"
            className="gh-btn-secondary min-h-9 px-3 py-1"
            disabled={busy}
            onClick={() => setStepUp(false)}
          >
            {tRbac("cancel")}
          </button>
        </form>
      ) : null}
      {note ? (
        <p role="status" className="text-xs">
          {note}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-xs text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </div>
  );
}
