/** Anomaly detection status (docs/admin/anomaly.md, apps/api/guardhub_api/anomaly/service.py). */

export type AnomalyState = "off" | "insufficient_data" | "on";

export interface AnomalyStatus {
  state: AnomalyState;
  setting_enabled: boolean;
  requirements: { min_history_days: number; min_scans_30d: number };
  data: {
    first_real_scan_at: string | null;
    history_days: number;
    real_scans_30d: number;
    sufficient: boolean;
  };
  detectors: { name: string; inputs: string[]; running: boolean }[];
  signals: {
    detector: string;
    kind: string;
    severity: "info" | "warn";
    day: string;
    metrics: Record<string, number>;
  }[];
  evaluated_at: string | null;
}
