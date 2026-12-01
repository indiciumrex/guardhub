import { describe, expect, it } from "vitest";
import en from "@shared/i18n/en/ui.json";
import tr from "@shared/i18n/tr/ui.json";
import { isOpsAlertEvent, OPS_ALERT_EVENT_KINDS } from "./admin-types";

describe("ops alert kinds", () => {
  it("tells event alerts (no rule, no count) from measured ones", () => {
    expect(isOpsAlertEvent("oob_unreachable")).toBe(true);
    expect(isOpsAlertEvent("worker_offline")).toBe(false);
  });

  it("every event kind has a label and an explanation in en and tr", () => {
    for (const messages of [en, tr]) {
      const alerts = messages.adminCenter.alerts;
      for (const kind of OPS_ALERT_EVENT_KINDS) {
        expect(alerts.kind[kind]).toBeTruthy();
        expect(alerts.eventDetail[kind]).toBeTruthy();
      }
    }
  });
});
