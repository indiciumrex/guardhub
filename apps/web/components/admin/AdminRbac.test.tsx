import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type { ApprovalView } from "@/lib/admin-types";
import { AdminRoleControl, ApprovalsList } from "./AdminRbac";
import { AccountActions } from "./PeopleControls";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/admin/users",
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

const pending: ApprovalView = {
  id: "ap1",
  action: "admin.role_assign",
  target: "u2",
  payload: { admin_role: "analyst" },
  reason: "least privilege",
  requested_by: "u1",
  requested_by_email: "lead@example.com",
  requested_at: "2026-11-29T08:00:00Z",
  status: "pending",
  decided_by: null,
  decided_at: null,
  expires_at: "2026-11-30T08:00:00Z",
};

describe("AdminRoleControl", () => {
  it("changes a role only with a reason and your code, and says when it waits", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(202, { pending: true, approval: { ...pending, id: "ap2" } }),
    );
    renderWithIntl(<AdminRoleControl userId="u2" email="b@example.com" current="super_admin" />);
    fireEvent.click(
      screen.getByRole("button", { name: "Change the console role of b@example.com" }),
    );
    fireEvent.change(screen.getByLabelText("Console role"), { target: { value: "analyst" } });
    const save = screen.getByRole("button", { name: "Change role" });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason (audit log)"), {
      target: { value: "least privilege" },
    });
    fireEvent.change(screen.getByLabelText("Your authenticator code"), {
      target: { value: "12a3456" },
    });
    fireEvent.click(save);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(call(0)).toEqual({
      url: "/api/v1/admin/people/u2/admin-role",
      method: "PATCH",
      body: { admin_role: "analyst", reason: "least privilege", code: "123456" },
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Sent for approval");
  });
});

describe("ApprovalsList", () => {
  it("approves with your code", async () => {
    fetchMock.mockResolvedValue(jsonResponse(200, { ...pending, status: "executed" }));
    renderWithIntl(<ApprovalsList approvals={[pending]} meId="u9" />);
    expect(screen.getByText("Change a console role")).toBeInTheDocument();
    expect(screen.getByText("Analyst")).toBeInTheDocument();
    const approve = screen.getByRole("button", { name: "Approve: Change a console role" });
    expect(approve).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Your authenticator code"), {
      target: { value: "654321" },
    });
    fireEvent.click(approve);
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(call(0)).toEqual({
      url: "/api/v1/admin/approvals/ap1/approve",
      method: "POST",
      body: { code: "654321" },
    });
  });

  it("shows decided requests without controls", () => {
    renderWithIntl(<ApprovalsList approvals={[{ ...pending, status: "expired" }]} meId="u1" />);
    expect(screen.getByText("Expired")).toBeInTheDocument();
    expect(screen.getByText("Your request")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Approve/ })).toBeNull();
  });

  it("says when there is nothing", () => {
    renderWithIntl(<ApprovalsList approvals={[]} meId={null} />);
    expect(screen.getByText("No approval requests.")).toBeInTheDocument();
  });
});

describe("AccountActions for an admin account", () => {
  it("disabling an admin needs your code", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(202, { pending: true, approval: { ...pending, action: "user.admin_disable" } }),
    );
    renderWithIntl(
      <AccountActions userId="u2" email="b@example.com" disabled={false} isSelf={false} isAdmin />,
    );
    const disable = screen.getByRole("button", { name: "Disable b@example.com" });
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "left the team" } });
    expect(disable).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Your authenticator code"), {
      target: { value: "111222" },
    });
    fireEvent.click(disable);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(call(0)).toEqual({
      url: "/api/v1/admin/people/u2/disable",
      method: "POST",
      body: { reason: "left the team", code: "111222" },
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Sent for approval");
  });

  it("hides changes without users.manage", () => {
    renderWithIntl(
      <AccountActions
        userId="u2"
        email="b@example.com"
        disabled={false}
        isSelf={false}
        canManage={false}
      />,
    );
    expect(screen.queryByRole("button", { name: /^Disable/ })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Reset two-factor/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Sessions of b@example.com" })).toBeInTheDocument();
  });
});
