/**
 * Anomaly detection status (docs/admin/anomaly.md), server- and client-safe: "Off — needs real
 * traffic" with the data-sufficiency numbers, the registered detectors (none running by
 * default) and any signal when it is on. Read-only; the switch is on the configuration screen.
 */
import { useFormatter, useTranslations } from "next-intl";
import { Card, KV, StatusBadge } from "@/components/admin/Stat";
import type { AnomalyStatus } from "@/lib/anomaly-types";

export function AnomalyStatusCard({ status }: { status: AnomalyStatus }) {
  const t = useTranslations("adminCenter.anomaly");
  const format = useFormatter();
  const { data, requirements: req } = status;
  const tone = status.state === "on" ? "ok" : status.state === "off" ? "neutral" : "warn";
  const pct = (v: number | undefined) =>
    v === undefined ? "-" : format.number(v, { style: "percent", maximumFractionDigits: 1 });
  return (
    <Card id="anomaly-h" title={t("title")} intro={t("intro")}>
      <p className="mb-3">
        <StatusBadge tone={tone}>{t(`state.${status.state}`)}</StatusBadge>
      </p>
      <KV
        rows={[
          {
            key: "history",
            label: t("history"),
            value: t("ofRequired", {
              have: data.history_days,
              need: req.min_history_days,
            }),
          },
          {
            key: "scans",
            label: t("scans30d"),
            value: t("ofRequired", {
              have: data.real_scans_30d,
              need: req.min_scans_30d,
            }),
          },
          {
            key: "setting",
            label: t("setting"),
            value: status.setting_enabled ? t("on") : t("off"),
          },
          {
            key: "detectors",
            label: t("detectors"),
            value: status.detectors
              .map(
                (d) =>
                  `${t.has(`detector.${d.name}`) ? t(`detector.${d.name}`) : d.name} (${
                    d.running ? t("running") : t("notRunning")
                  })`,
              )
              .join(", "),
          },
        ]}
      />
      {status.signals.length > 0 ? (
        <ul className="mt-3 space-y-1 text-sm">
          {status.signals.map((s) => (
            <li key={`${s.detector}-${s.day}`}>
              <StatusBadge tone="warn">{t("signal")}</StatusBadge>{" "}
              {t("spike", {
                day: s.day,
                rate: pct(s.metrics.rate),
                baseline: pct(s.metrics.baseline),
              })}
            </li>
          ))}
        </ul>
      ) : null}
      <p className="gh-muted mt-3 text-xs">{t("realTrafficNote")}</p>
    </Card>
  );
}
