import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { RemoveSite } from "./RemoveSite";

const push = vi.fn();
const refresh = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push, refresh }),
}));

afterEach(() => {
  vi.unstubAllGlobals();
  push.mockReset();
  refresh.mockReset();
});

describe("RemoveSite", () => {
  it("asks first, says exactly what is deleted, and can be cancelled", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    renderWithIntl(<RemoveSite projectId="p1" siteName="My shop" scanInProgress={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Remove site" }));
    const confirm = screen.getByRole("group", { name: "Confirm removing this site" });
    expect(confirm).toHaveTextContent("Remove My shop?");
    expect(confirm).toHaveTextContent("all of its past scans and reports");
    expect(confirm).toHaveTextContent("its ownership verification");
    expect(confirm).toHaveTextContent("its scheduled scans and alerts");
    expect(confirm).toHaveTextContent("This can't be undone.");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("group")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("deletes the site and returns to the site list", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    renderWithIntl(<RemoveSite projectId="p1" siteName="My shop" scanInProgress={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Remove site" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove this site" }));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/account"));
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(String(url)).toMatch(/\/projects\/p1$/);
    expect(init.method).toBe("DELETE");
  });

  it("can't start while a scan is running", () => {
    renderWithIntl(<RemoveSite projectId="p1" siteName="My shop" scanInProgress />);
    expect(screen.getByRole("button", { name: "Remove site" })).toBeDisabled();
    expect(screen.getByText(/A scan is running/)).toBeVisible();
  });

  it("speaks Turkish", () => {
    renderWithIntl(<RemoveSite projectId="p1" siteName="Dükkan" scanInProgress={false} />, "tr");
    fireEvent.click(screen.getByRole("button", { name: "Kaldır" }));
    expect(screen.getByRole("group")).toHaveTextContent("Dükkan kaldırılsın mı?");
    expect(screen.getByRole("button", { name: "Evet, siteyi kaldır" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Vazgeç" })).toBeEnabled();
  });
});
