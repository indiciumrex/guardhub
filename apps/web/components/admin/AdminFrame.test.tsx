import { fireEvent, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { renderWithIntl } from "@/test/render-with-intl";
import { AdminFrame, type AdminFrameProps } from "./AdminFrame";

let pathname = "/admin/billing";
vi.mock("next/navigation", () => ({
  usePathname: () => pathname,
  useSearchParams: () => new URLSearchParams(),
}));

const frame = (props: Partial<AdminFrameProps> = {}) => (
  <AdminFrame
    name="Demo"
    permissions={["plans.assign"]}
    superAdmin={false}
    paymentMode="sandbox"
    language={null}
    sidebarFooter={null}
    {...props}
  >
    <h1>Page</h1>
  </AdminFrame>
);

describe("AdminFrame", () => {
  beforeEach(() => {
    pathname = "/admin/billing";
    window.location.hash = "";
  });

  it("groups the menu and marks exactly one current item", () => {
    window.location.hash = "#plans-h";
    renderWithIntl(frame(), "tr");
    const nav = screen.getByRole("navigation", { name: "Ana menü" });
    const customers = within(nav).getByRole("list", { name: "Müşteriler" });
    expect(within(customers).getByRole("link", { name: "Plan Atama" })).toHaveAttribute(
      "href",
      "/admin/billing#assign-h",
    );
    const current = within(nav)
      .getAllByRole("link")
      .filter((a) => a.getAttribute("aria-current"));
    expect(current.map((a) => a.textContent)).toEqual(["Planlar"]);
  });

  it("shows the payment mode only when it is known", () => {
    const { unmount } = renderWithIntl(frame());
    expect(screen.getByText("Sandbox")).toBeTruthy();
    unmount();
    renderWithIntl(frame({ paymentMode: null }));
    expect(screen.queryByText("Sandbox")).toBeNull();
  });

  it("finds a page by name, and says when there is none", () => {
    renderWithIntl(frame());
    const search = screen.getByRole("searchbox", { name: "Go to a page" });
    fireEvent.change(search, { target: { value: "audit" } });
    const results = screen.getByRole("list", { name: "Matching pages" });
    expect(within(results).getByRole("link", { name: "Audit log" })).toHaveAttribute(
      "href",
      "/admin/audit",
    );
    fireEvent.change(search, { target: { value: "zzz" } });
    expect(screen.getByRole("status")).toHaveTextContent("No page found");
    fireEvent.keyDown(search, { key: "Escape" });
    expect(search).toHaveValue("");
  });

  it("opens as a drawer that takes the focus and gives it back on Escape", () => {
    renderWithIntl(frame());
    const button = screen.getByRole("button", { name: "Open menu" });
    fireEvent.click(button);
    expect(button).toHaveAttribute("aria-expanded", "true");
    const drawer = document.getElementById(button.getAttribute("aria-controls") ?? "");
    expect(drawer).toContainElement(document.activeElement as HTMLElement);
    fireEvent.keyDown(document.activeElement as HTMLElement, { key: "Escape" });
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(button).toHaveFocus();
  });
});
