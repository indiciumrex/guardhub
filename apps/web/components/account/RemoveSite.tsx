"use client";
/**
 * Remove a site from the customer's account, for good. An in-page confirmation (no browser
 * dialog) lists exactly what is deleted. The API only removes the caller's own sites, and it
 * refuses while a scan is running.
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { useErrorMessage } from "@/lib/use-error-message";
import { Alert } from "@/components/ui/Alert";

export function RemoveSite({
  projectId,
  siteName,
  scanInProgress,
}: {
  projectId: string;
  siteName: string;
  scanInProgress: boolean;
}) {
  const t = useTranslations("removeSite");
  const tCommon = useTranslations("common");
  const router = useRouter();
  const errorMessage = useErrorMessage();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function remove() {
    setBusy(true);
    setError(null);
    try {
      await apiFetch<void>(`/projects/${encodeURIComponent(projectId)}`, { method: "DELETE" });
    } catch (err) {
      setError(err);
      setBusy(false);
      return;
    }
    router.push("/account");
    router.refresh();
  }

  return (
    <div className="space-y-3">
      <p className="gh-muted text-sm">{t("intro")}</p>
      {scanInProgress ? <p className="gh-muted text-sm">{t("waitForScan")}</p> : null}
      {!confirming ? (
        <button
          type="button"
          onClick={() => setConfirming(true)}
          disabled={scanInProgress}
          className="gh-btn-secondary text-red-800 dark:text-red-200"
        >
          {t("remove")}
        </button>
      ) : (
        <div
          role="group"
          aria-label={t("confirmLabel")}
          className="space-y-3 rounded-lg border border-red-300 p-4 dark:border-red-800"
        >
          <p className="text-sm font-semibold">{t("confirmTitle", { name: siteName })}</p>
          <p className="text-sm">{t("confirmDeletes")}</p>
          <ul className="list-disc space-y-1 ps-5 text-sm">
            <li>{t("deletesSite")}</li>
            <li>{t("deletesScans")}</li>
            <li>{t("deletesVerification")}</li>
            <li>{t("deletesSchedule")}</li>
          </ul>
          <p className="text-sm">{t("confirmKept")}</p>
          <p className="text-sm font-semibold text-red-800 dark:text-red-200">
            {t("irreversible")}
          </p>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={remove} disabled={busy} className="gh-btn-danger">
              {busy ? tCommon("working") : t("confirmYes")}
            </button>
            <button
              type="button"
              onClick={() => {
                setConfirming(false);
                setError(null);
              }}
              disabled={busy}
              className="gh-btn-secondary"
            >
              {t("cancel")}
            </button>
          </div>
        </div>
      )}
      {error ? (
        <Alert tone="error" label={tCommon("errorLabel")}>
          {errorMessage(error)}
        </Alert>
      ) : null}
    </div>
  );
}
