import { describe, expect, it } from "vitest";
import { runningChecks, yearlyPrice, type PublicPlan } from "./public-plans";

const plan = (over: Partial<PublicPlan>): PublicPlan => ({
  key: "starter",
  max_sites: 10,
  scans_per_day: 10,
  concurrent_scans: 10,
  trial_days: 14,
  scan_frequencies: ["weekly", "daily"],
  price: "499.00",
  modules: 22,
  active_modules: 0,
  ...over,
});

describe("public price list", () => {
  it("shows a yearly price only beside the monthly price it belongs to", () => {
    expect(yearlyPrice(plan({}))).toBe(399);
    expect(yearlyPrice(plan({ key: "pro", price: "1499.00" }))).toBe(1199);
    expect(yearlyPrice(plan({ price: "549.00" }))).toBeNull();
    expect(yearlyPrice(plan({ key: "free", price: null }))).toBeNull();
  });

  it("counts running checks, active tests apart, and claims nothing when unknown", () => {
    const list = {
      currency: "TRY",
      charging_live: false,
      purchasable: [],
      enabled_checks: ["tls_cert", "dns_email", "active_xss"],
      plans: [],
    };
    expect(runningChecks(list)).toEqual({ all: 3, passive: 2 });
    expect(runningChecks(null)).toBeNull();
  });
});
