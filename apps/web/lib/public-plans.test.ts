import { describe, expect, it } from "vitest";
import { CHECK_IDS } from "./contract.gen";
import {
  ACTIVE_CATEGORIES,
  PASSIVE_CATEGORIES,
  canBuy,
  isRunning,
  type PublicPlans,
} from "./public-plans";

const plans = (over: Partial<PublicPlans> = {}): PublicPlans => ({
  currency: "TRY",
  charging_live: false,
  purchasable: [],
  enabled_checks: ["tls_cert", "active_xss"],
  plans: [],
  ...over,
});

describe("public price list", () => {
  it("maps every category to real checks", () => {
    for (const c of [...PASSIVE_CATEGORIES, ...ACTIVE_CATEGORIES]) {
      expect(c.checks.length).toBeGreaterThan(0);
      for (const id of c.checks) expect(CHECK_IDS).toContain(id);
    }
  });

  it("marks a category running only when one of its checks is switched on", () => {
    expect(isRunning(["tls_cert", "tls_config"], ["tls_config"])).toBe(true);
    expect(isRunning(["active_graphql"], ["active_xss"])).toBe(false);
    expect(isRunning(["active_xss"], null)).toBe(false); // unknown never advertises a check
  });

  it("never offers a purchase while charging is off", () => {
    expect(canBuy(plans({ purchasable: ["pro"] }), "pro")).toBe(false);
    expect(canBuy(null, "pro")).toBe(false);
    expect(canBuy(plans({ charging_live: true, purchasable: ["pro"] }), "pro")).toBe(true);
    expect(canBuy(plans({ charging_live: true, purchasable: ["pro"] }), "starter")).toBe(false);
  });
});
