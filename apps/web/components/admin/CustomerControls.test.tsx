import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { CustomerStatusBadge } from "./CustomerStatus";
import { CreateCustomer, HoldControl, LimitsForm, ModuleOverride } from "./CustomerControls";
import type { CustomerModule } from "@/lib/admin-types";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/admin/customers",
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
afterEach(() => vi.unstubAllGlobals());

const call = (i: number) => {
  const [url, init] = fetchMock.mock.calls[i] as [string, RequestInit];
  return {
    url,
    method: init.method ?? "GET",
    body: init.body ? JSON.parse(String(init.body)) : null,
  };
};

const mod = (over: Partial<CustomerModule> = {}): CustomerModule => ({
  key: "tls_cert",
  name: "TLS certificate",
  category: "transport",
  is_check: true,
  is_active: false,
  enabled_global: true,
  maintenance: false,
  min_plan: "free",
  override: null,
  override_set_at: null,
  can_enable: true,
  effective: true,
  ...over,
});

describe("CreateCustomer", () => {
  it("creates an invitation and shows the one-time link once, never a password field", async () => {
    fetchMock.mockImplementation(async () =>
      jsonResponse(201, {
        customer_id: null,
        invite: {},
        link: "https://guardhub.example/account/customer-invite?token=ghc_abc",
      }),
    );
    renderWithIntl(<CreateCustomer />);
    expect(document.querySelector('input[type="password"]')).toBeNull();
    fireEvent.change(screen.getByLabelText("E-mail address"), {
      target: { value: " new@example.com " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create link" }));
    expect(await screen.findByDisplayValue(/ghc_abc/)).toBeInTheDocument();
    expect(call(0)).toEqual({
      url: "/api/v1/admin/customers",
      method: "POST",
      body: { email: "new@example.com", mode: "invite" },
    });
  });

  it("asks for name and company only when the account is created now", () => {
    renderWithIntl(<CreateCustomer />);
    expect(screen.queryByLabelText("Company (optional)")).toBeNull();
    fireEvent.click(screen.getByLabelText(/Create the account now/));
    expect(screen.getByLabelText("Company (optional)")).toBeInTheDocument();
  });
});

describe("HoldControl", () => {
  it("suspends only with a reason and the admin's own code, and reports a pending approval", async () => {
    fetchMock.mockImplementation(async () =>
      jsonResponse(202, { pending: true, approval: { id: "a1" } }),
    );
    renderWithIntl(<HoldControl userId="u1" email="c@example.com" verb="suspend" />);
    fireEvent.click(screen.getByRole("button", { name: "Suspend c@example.com" }));
    const submit = screen.getByRole("button", { name: "Suspend" });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason (audit log)"), { target: { value: "abuse" } });
    fireEvent.change(screen.getByLabelText("Your authenticator code"), {
      target: { value: "123456" },
    });
    fireEvent.click(submit);
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(call(0)).toEqual({
      url: "/api/v1/admin/customers/u1/suspend",
      method: "POST",
      body: { reason: "abuse", code: "123456" },
    });
    expect(await screen.findByText(/Sent for approval/)).toBeInTheDocument();
  });
});

describe("ModuleOverride", () => {
  it("is locked for an active module", () => {
    renderWithIntl(
      <ModuleOverride userId="u1" module={mod({ key: "active_xss", is_active: true })} />,
    );
    expect(screen.queryByRole("combobox")).toBeNull();
    expect(screen.getByText("Locked: active testing")).toBeInTheDocument();
  });

  it("cannot pick On when the accuracy gate is not met, and sends Off", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(200, []));
    renderWithIntl(<ModuleOverride userId="u1" module={mod({ can_enable: false })} />);
    expect(screen.getByRole("option", { name: "On (accuracy gate not met)" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("TLS certificate for this customer"), {
      target: { value: "off" },
    });
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(call(0)).toEqual({
      url: "/api/v1/admin/customers/u1/modules/tls_cert",
      method: "PUT",
      body: { enabled: false },
    });
  });
});

describe("LimitsForm", () => {
  it("sends empty fields as the plan's value (null)", async () => {
    fetchMock.mockImplementation(async () => jsonResponse(200, {}));
    renderWithIntl(
      <LimitsForm
        userId="u1"
        custom={{ max_sites: 3, scans_per_day: null, concurrent_scans: null }}
        planLimits={{ max_sites: 25, scans_per_day: 1000, concurrent_scans: 25 }}
      />,
    );
    fireEvent.change(screen.getByLabelText("Manual scans per day"), { target: { value: "0" } });
    fireEvent.click(screen.getByRole("button", { name: "Save limits" }));
    expect(await screen.findByText("Limits saved.")).toBeInTheDocument();
    expect(call(0)).toEqual({
      url: "/api/v1/admin/customers/u1/limits",
      method: "PUT",
      body: { max_sites: 3, scans_per_day: 0, concurrent_scans: null },
    });
  });
});

describe("CustomerStatusBadge", () => {
  it("names the state in words", () => {
    renderWithIntl(<CustomerStatusBadge status="suspended" />);
    expect(screen.getByText("Suspended")).toBeInTheDocument();
  });
});
