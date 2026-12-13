import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWithIntl } from "@/test/render-with-intl";
import type { PublicPlans } from "@/lib/public-plans";
import { Pricing } from "./Pricing";
import { ReportPreview } from "./ReportPreview";

const LIST: PublicPlans = {
  currency: "TRY",
  charging_live: false,
  purchasable: [],
  enabled_checks: ["tls_cert"],
  plans: [
    {
      key: "free",
      max_sites: 1,
      scans_per_day: 1,
      concurrent_scans: 1,
      trial_days: 0,
      scan_frequencies: ["weekly", "daily"],
      price: null,
      modules: 9,
      active_modules: 0,
    },
    {
      key: "starter",
      max_sites: 10,
      scans_per_day: 10,
      concurrent_scans: 10,
      trial_days: 14,
      scan_frequencies: ["weekly", "daily"],
      price: "499.00",
      modules: 22,
      active_modules: 0,
    },
    {
      key: "pro",
      max_sites: 25,
      scans_per_day: 50,
      concurrent_scans: 25,
      trial_days: 14,
      scan_frequencies: ["weekly", "daily"],
      price: "1499.00",
      modules: 28,
      active_modules: 6,
    },
  ],
};

describe("landing pricing", () => {
  it("offers nothing to buy while charging is off", () => {
    renderWithIntl(<Pricing list={LIST} />);
    expect(screen.queryByRole("link", { name: /Buy/ })).toBeNull();
    expect(screen.getAllByText("Coming soon")).toHaveLength(2);
    const pro = screen.getByRole("listitem", { name: "Pro" });
    expect(within(pro).getByText(/1,499/)).toBeTruthy();
    expect(within(pro).getByText("6 active tests, with consent")).toBeTruthy();
    expect(screen.getByRole("table", { name: "Compare plans" })).toBeTruthy();
  });

  it("links a plan to the checkout only when the API says it can really be bought", () => {
    renderWithIntl(<Pricing list={{ ...LIST, charging_live: true, purchasable: ["pro"] }} />);
    const buy = screen.getByRole("link", { name: "Buy Pro" });
    expect(buy.getAttribute("href")).toBe("/account/plan/checkout?plan=pro");
    expect(screen.queryByRole("link", { name: "Buy Starter" })).toBeNull();
    expect(screen.getAllByText("Coming soon")).toHaveLength(1);
  });

  it("says so when the plans cannot be loaded, without inventing any", () => {
    renderWithIntl(<Pricing list={null} />);
    expect(screen.getByRole("status").textContent).toMatch(/could not be loaded/);
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("renders in Turkish", () => {
    renderWithIntl(<Pricing list={LIST} />, "tr");
    expect(screen.getAllByText("Yakında")).toHaveLength(2);
    expect(screen.queryByRole("link", { name: /satın al/i })).toBeNull();
  });
});

describe("sample report", () => {
  it("is labelled as an illustration and names every severity in text", () => {
    renderWithIntl(<ReportPreview />);
    expect(screen.getByText(/not a real customer's report/)).toBeTruthy();
    expect(screen.getByRole("img").getAttribute("aria-label")).toMatch(/Critical 1/);
  });
});
