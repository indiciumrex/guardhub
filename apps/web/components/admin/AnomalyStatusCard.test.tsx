import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type { AnomalyStatus } from "@/lib/anomaly-types";
import { AnomalyStatusCard } from "./AnomalyStatusCard";

const off: AnomalyStatus = {
  state: "off",
  setting_enabled: false,
  requirements: { min_history_days: 30, min_scans_30d: 300 },
  data: { first_real_scan_at: null, history_days: 3, real_scans_30d: 12, sufficient: false },
  detectors: [{ name: "scan_failure_spike", inputs: ["scans.daily_finished"], running: false }],
  signals: [],
  evaluated_at: null,
};

describe("AnomalyStatusCard", () => {
  it("says off, needs real traffic, with the sufficiency numbers", () => {
    renderWithIntl(<AnomalyStatusCard status={off} />);
    expect(screen.getByText("Off — needs real traffic")).toBeInTheDocument();
    expect(screen.getByText("3 of 30 needed")).toBeInTheDocument();
    expect(screen.getByText("12 of 300 needed")).toBeInTheDocument();
    expect(screen.getByText("Scan failure-rate spike (not running)")).toBeInTheDocument();
  });

  it("is localised (Turkish)", () => {
    renderWithIntl(<AnomalyStatusCard status={off} />, "tr");
    expect(screen.getByText("Kapalı — gerçek trafik gerektirir")).toBeInTheDocument();
    expect(screen.getByText("Gereken 30, mevcut 3")).toBeInTheDocument();
  });

  it("shows a signal when on", () => {
    renderWithIntl(
      <AnomalyStatusCard
        status={{
          ...off,
          state: "on",
          setting_enabled: true,
          data: { ...off.data, history_days: 40, real_scans_30d: 500, sufficient: true },
          detectors: [{ ...off.detectors[0]!, running: true }],
          signals: [
            {
              detector: "scan_failure_spike",
              kind: "scan_failure_spike",
              severity: "warn",
              day: "2026-11-29",
              metrics: { rate: 0.3, baseline: 0.04 },
            },
          ],
        }}
      />,
    );
    expect(screen.getByText("On")).toBeInTheDocument();
    expect(screen.getByText(/2026-11-29: 30% of scans failed/)).toBeInTheDocument();
  });
});
