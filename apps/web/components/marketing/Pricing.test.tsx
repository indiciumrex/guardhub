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
  it("shows the API's prices and limits, and marks what is not available yet", () => {
    renderWithIntl(<Pricing list={LIST} />);
    expect(screen.getAllByRole("listitem", { name: /^(Free|Pro|Business)$/ })).toHaveLength(3);
    const pro = screen.getByRole("listitem", { name: "Pro" });
    expect(within(pro).getByText("₺499")).toBeTruthy();
    expect(within(pro).getByText("₺399/month when paid yearly")).toBeTruthy();
    expect(within(pro).getByText("3 websites")).toBeTruthy();
    expect(within(pro).queryByText(/active test/)).toBeNull(); // the plan includes none
    const business = screen.getByRole("listitem", { name: "Business" });
    expect(within(business).getByText(/6 active tests, with your consent/)).toHaveTextContent(
      "Coming soon",
    );
    expect(within(business).getByText("10 websites")).toBeTruthy();
    expect(within(business).getByText(/hourly/)).toHaveTextContent("Coming soon");
  });

  it("never links to a checkout, even if charging were switched on", () => {
    renderWithIntl(<Pricing list={{ ...LIST, charging_live: true, purchasable: ["pro"] }} />);
    for (const name of ["Start free", "Choose Pro", "Choose Business"]) {
      expect(screen.getByRole("link", { name })).toHaveAttribute("href", "/account/register");
    }
    const hrefs = screen.getAllByRole("link").map((a) => a.getAttribute("href"));
    expect(hrefs.filter((h) => h?.includes("checkout"))).toEqual([]);
    expect(screen.getByText(/Online payment is not open yet/)).toBeTruthy();
  });

  it("adds the full comparison on the pricing page only", () => {
    const { unmount } = renderWithIntl(<Pricing list={LIST} />);
    expect(screen.queryByRole("table")).toBeNull();
    unmount();
    renderWithIntl(<Pricing list={LIST} page />);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("transparent pricing");
    const table = screen.getByRole("table", { name: "Compare plans" });
    expect(within(table).getByRole("row", { name: "Websites 1 3 10" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Contact us" })).toHaveAttribute(
      "href",
      "mailto:kocakayahasan@hotmail.com",
    );
  });

  it("says so when the plans cannot be loaded, without inventing any", () => {
    renderWithIntl(<Pricing list={null} />);
    expect(screen.getByRole("status").textContent).toMatch(/could not be loaded/);
    expect(screen.queryByText(/₺/)).toBeNull();
  });

  it("renders in Turkish", () => {
    renderWithIntl(<Pricing list={LIST} />, "tr");
    const business = screen.getByRole("listitem", { name: "İşletme" });
    expect(within(business).getByText("₺1.499")).toBeTruthy();
    expect(within(business).getAllByText("Yakında").length).toBeGreaterThan(0);
  });
});

describe("sample report", () => {
  it("is labelled as an illustration and names every severity in text", () => {
    renderWithIntl(<ReportPreview />);
    expect(screen.getByText(/not a real customer's report/)).toBeTruthy();
    expect(screen.getByText(/Critical/)).toBeTruthy();
    expect(screen.getAllByText(/Medium/)).toHaveLength(2);
  });
});
