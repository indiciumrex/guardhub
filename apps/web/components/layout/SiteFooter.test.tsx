import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWithIntl } from "@/test/render-with-intl";
import { SiteFooter } from "./SiteFooter";

describe("SiteFooter", () => {
  it("links pricing and the three policies on every page", () => {
    renderWithIntl(<SiteFooter />);
    const nav = screen.getByRole("navigation", { name: "Policies and pricing" });
    const hrefs = within(nav)
      .getAllByRole("link")
      .map((a) => [a.textContent, a.getAttribute("href")]);
    expect(hrefs).toEqual([
      ["Pricing", "/pricing"],
      ["Terms of Service", "/terms"],
      ["Privacy Policy", "/privacy"],
      ["Refund Policy", "/refunds"],
    ]);
  });

  it("is translated", () => {
    renderWithIntl(<SiteFooter />, "tr");
    const nav = screen.getByRole("navigation", { name: "Politikalar ve fiyatlar" });
    expect(within(nav).getByRole("link", { name: "İade Politikası" })).toHaveAttribute(
      "href",
      "/refunds",
    );
  });
});
