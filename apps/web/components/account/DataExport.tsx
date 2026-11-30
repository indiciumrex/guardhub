"use client";
/**
 * Your data (docs/admin/tenants.md): a JSON export of your own account, projects, scans and
 * findings. It is prepared in the background and downloadable only by you for 7 days. An admin
 * may prepare one for you (for example when you ask support); it still arrives only here.
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useFormatter, useTranslations } from "next-intl";
import { apiFetch, buildApiPath } from "@/lib/api";
import type { ExportView } from "@/lib/admin-types";
import { useErrorMessage } from "@/lib/use-error-message";
import { Button } from "@/components/ui/Button";
import { StatusBadge } from "@/components/ui/Badge";

export function DataExport({ exports }: { exports: ExportView[] }) {
  const t = useTranslations("customer.dataExport");
  const format = useFormatter();
  const router = useRouter();
  const errorMessage = useErrorMessage();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [requested, setRequested] = useState(false);
  const when = (v: string) =>
    format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });

  async function request() {
    setBusy(true);
    setError(null);
    try {
      await apiFetch<ExportView>("/exports", { method: "POST" });
      setRequested(true);
      router.refresh();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" size="sm" disabled={busy} onClick={() => void request()}>
          {t("request")}
        </Button>
        {requested ? (
          <p role="status" className="text-sm">
            {t("requested")}
          </p>
        ) : null}
      </div>
      {error ? (
        <p role="alert" className="text-sm text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
      {exports.length === 0 ? (
        <p className="gh-muted text-sm">{t("none")}</p>
      ) : (
        <ul className="divide-y divide-slate-200 text-sm dark:divide-navy-800">
          {exports.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <span>
                {when(e.created_at)}
                <span className="gh-muted block text-xs">
                  {e.requested_by === "admin" ? t("byAdmin") : t("bySelf")}
                  {" · "}
                  {t("expires", { when: when(e.expires_at) })}
                </span>
              </span>
              {e.status === "ready" ? (
                <a
                  href={buildApiPath(`/exports/${encodeURIComponent(e.id)}/download`)}
                  className="gh-link"
                  download
                >
                  {t("download")}
                </a>
              ) : (
                <StatusBadge
                  tone={
                    e.status === "failed" ? "crit" : e.status === "pending" ? "info" : "neutral"
                  }
                >
                  {t(`status.${e.status}`)}
                </StatusBadge>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
