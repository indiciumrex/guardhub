import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { formatCountdown, supportTone } from "@/lib/admin-types";
import {
  Countdown,
  RevokeGrant,
  SupportBanner,
  SupportRequestForm,
  supportRequestReady,
} from "./SupportAccess";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/admin/customers/c1",
}));

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  router.refresh.mockReset();
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("support access helpers", () => {
  it("formats mm:ss, also past an hour", () => {
    expect(formatCountdown(0)).toBe("00:00");
    expect(formatCountdown(65)).toBe("01:05");
    expect(formatCountdown(240 * 60 - 1)).toBe("239:59");
    expect(formatCountdown(-5)).toBe("00:00");
  });

  it("needs a 10-500 character reason and a six-digit code", () => {
    expect(supportRequestReady("too short", "123456")).toBe(false);
    expect(supportRequestReady("customer asked about a finding", "12345")).toBe(false);
    expect(supportRequestReady("customer asked about a finding", "123456")).toBe(true);
    expect(supportRequestReady("x".repeat(501), "123456")).toBe(false);
  });

  it("shows an active grant as a warning", () => {
    expect(supportTone("active")).toBe("warn");
    expect(supportTone("pending")).toBe("info");
    expect(supportTone("revoked")).toBe("neutral");
  });
});

describe("SupportRequestForm", () => {
  it("sends reason, duration and code, and reports a pending approval", async () => {
    fetchMock.mockImplementation(async () =>
      jsonResponse(202, { pending: true, approval: { id: "a1" }, grant: { id: "g1" } }),
    );
    renderWithIntl(<SupportRequestForm userId="c1" />);
    const submit = screen.getByRole("button", { name: "Request access" });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason (shown to the customer)"), {
      target: { value: "customer asked about a finding" },
    });
    fireEvent.change(screen.getByLabelText("Duration"), { target: { value: "60" } });
    fireEvent.change(screen.getByLabelText("Your authenticator code"), {
      target: { value: "123456" },
    });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(/second admin/));
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/admin/customers/c1/support-access");
    expect(JSON.parse(String(init.body))).toEqual({
      reason: "customer asked about a finding",
      duration_minutes: 60,
      code: "123456",
    });
    expect(router.refresh).toHaveBeenCalled();
  });
});

describe("RevokeGrant", () => {
  it("asks first, then revokes", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(200, { id: "g1", status: "revoked" }));
    const confirm = vi
      .spyOn(window, "confirm")
      .mockReturnValueOnce(false)
      .mockReturnValueOnce(true);
    renderWithIntl(<RevokeGrant grantId="g1" pending={false} />);
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(fetchMock).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/admin/support/grants/g1/revoke");
    expect(init.method).toBe("POST");
    confirm.mockRestore();
  });
});

describe("Countdown and SupportBanner", () => {
  it("count down and refresh the page when the grant ends", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-11-30T10:00:00Z"));
    renderWithIntl(
      <>
        <Countdown expiresAt="2026-11-30T10:01:05Z" />
        <SupportBanner
          expiresAt="2026-11-30T10:01:05Z"
          reason="customer asked about a finding"
          customer="c@example.com"
        />
      </>,
    );
    expect(screen.getAllByText(/expires in 01:05/)).toHaveLength(2);
    expect(screen.getByRole("status")).toHaveTextContent(/read-only/);
    expect(screen.getByRole("status")).toHaveTextContent(/customer asked about a finding/);
    act(() => {
      vi.advanceTimersByTime(66_000);
    });
    expect(screen.getByRole("status")).toHaveTextContent(/ended/);
    expect(router.refresh).toHaveBeenCalled();
  });
});
