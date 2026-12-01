import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { durationParts, validPrice, type CostPrices } from "@/lib/cost-types";
import { CostPricesEditor } from "./CostPrices";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/admin/cost",
}));

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  router.refresh.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

const unset: CostPrices = {
  currency: "EUR",
  per_scan_minute: null,
  per_1k_requests: null,
  any_set: false,
  updated_at: null,
  updated_by: null,
};

describe("cost helpers", () => {
  it("picks a readable duration unit", () => {
    expect(durationParts(42)).toEqual([42, "second"]);
    expect(durationParts(90)).toEqual([1.5, "minute"]);
    expect(durationParts(7200)).toEqual([2, "hour"]);
  });

  it("checks prices like the API", () => {
    expect(validPrice("")).toBe(true);
    expect(validPrice("0.05")).toBe(true);
    expect(validPrice("10")).toBe(true);
    expect(validPrice("-1")).toBe(false);
    expect(validPrice("abc")).toBe(false);
    expect(validPrice("0.0000001")).toBe(false);
    expect(validPrice("2000000")).toBe(false);
  });
});

describe("CostPricesEditor", () => {
  it("saves unit prices with PUT /admin/cost/prices", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ ...unset, per_scan_minute: "0.02", any_set: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    renderWithIntl(<CostPricesEditor prices={unset} canEdit />);
    fireEvent.change(screen.getByLabelText("Price per scan minute"), {
      target: { value: "0.02" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save unit prices" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/v1/admin/cost/prices");
    expect(init.method).toBe("PUT");
    expect(JSON.parse(String(init.body))).toEqual({
      currency: "EUR",
      per_scan_minute: "0.02",
      per_1k_requests: null,
      reason: "",
    });
  });

  it("blocks an invalid price and is read-only without config.manage", () => {
    renderWithIntl(<CostPricesEditor prices={unset} canEdit />);
    fireEvent.change(screen.getByLabelText("Price per scan minute"), {
      target: { value: "-1" },
    });
    expect(screen.getByRole("button", { name: "Save unit prices" })).toBeDisabled();
    renderWithIntl(<CostPricesEditor prices={unset} canEdit={false} />, "tr");
    expect(
      screen.getByText("Birim fiyatları değiştirmek için yapılandırma yetkisi gerekir."),
    ).toBeInTheDocument();
  });
});
