import { fireEvent, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { renderWithIntl } from "@/test/render-with-intl";
import { SiteHeader } from "./SiteHeader";

vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
vi.mock("@/app/actions/locale", () => ({ setLocaleAction: vi.fn() }));

describe("SiteHeader", () => {
  it("opens the small-screen menu and closes it on Escape and when a link is used", () => {
    renderWithIntl(<SiteHeader />);
    const button = screen.getByRole("button", { name: "Open menu" });
    const panel = document.getElementById(button.getAttribute("aria-controls") ?? "");
    expect(panel).not.toBeVisible();
    fireEvent.click(button);
    expect(button).toHaveAttribute("aria-expanded", "true");
    expect(button).toHaveAccessibleName("Close menu");
    expect(panel).toBeVisible();
    fireEvent.keyDown(button, { key: "Escape" });
    expect(panel).not.toBeVisible();
    fireEvent.click(button);
    const link = within(panel as HTMLElement).getByRole("link", { name: "Pricing" });
    link.addEventListener("click", (e) => e.preventDefault());
    fireEvent.click(link);
    expect(panel).not.toBeVisible();
  });
});
