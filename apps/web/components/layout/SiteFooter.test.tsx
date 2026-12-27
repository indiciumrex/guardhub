import { screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWithIntl } from "@/test/render-with-intl";
import { SiteFooter } from "./SiteFooter";

describe("SiteFooter", () => {
  it("links pricing and every policy", () => {
    renderWithIntl(<SiteFooter />);
    const nav = screen.getByRole("navigation", { name: "Site and policies" });
    expect(within(nav).getByRole("link", { name: "Pricing" })).toHaveAttribute("href", "/pricing");
    const legal = within(nav).getByRole("list", { name: "Legal" });
    const hrefs = within(legal)
      .getAllByRole("link")
      .map((a) => [a.textContent, a.getAttribute("href")]);
    expect(hrefs).toEqual([
      ["Terms of Service", "/terms"],
      ["Privacy Policy", "/privacy"],
      ["Refund Policy", "/refunds"],
      ["KVKK Notice", "/kvkk"],
    ]);
  });

  it("shows the public contact address", () => {
    renderWithIntl(<SiteFooter />);
    expect(screen.getByRole("link", { name: "kocakayahasan@hotmail.com" })).toHaveAttribute(
      "href",
      "mailto:kocakayahasan@hotmail.com",
    );
  });

  it("is translated", () => {
    renderWithIntl(<SiteFooter />, "tr");
    const nav = screen.getByRole("navigation", { name: "Site ve politikalar" });
    expect(within(nav).getByRole("link", { name: "İade Politikası" })).toHaveAttribute(
      "href",
      "/refunds",
    );
  });
});
