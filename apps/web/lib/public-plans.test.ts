import { describe, expect, it } from "vitest";
import { offeredSites, runningChecks, yearlyPrice, type PublicPlan } from "./public-plans";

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

  it("shows the offered number of sites, never more than the plan allows", () => {
    expect(offeredSites(plan({ key: "free", max_sites: 1 }))).toBe(1);
    expect(offeredSites(plan({ max_sites: 10 }))).toBe(3);
    expect(offeredSites(plan({ key: "pro", max_sites: 25 }))).toBe(10);
    expect(offeredSites(plan({ key: "pro", max_sites: 5 }))).toBe(5);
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
