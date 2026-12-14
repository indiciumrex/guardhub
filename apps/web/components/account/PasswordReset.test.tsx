import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { ForgotPasswordForm } from "./ForgotPasswordForm";
import { LoginForm } from "./LoginForm";
import { ResetPasswordForm } from "./ResetPasswordForm";
import { SendPasswordReset } from "@/components/admin/CustomerControls";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({
  useRouter: () => router,
  usePathname: () => "/account/login",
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

const TOKEN = "ghpw_" + "x".repeat(43);
const NEW_PASSWORD = "another-Long-passphrase-77";

describe("LoginForm", () => {
  it("links to the forgot-password page", () => {
    renderWithIntl(<LoginForm next="/account" />);
    expect(screen.getByRole("link", { name: "Forgot password?" })).toHaveAttribute(
      "href",
      "/account/forgot-password",
    );
  });
});

describe("ForgotPasswordForm", () => {
  it("asks for a link and always says the same thing", async () => {
    fetchMock.mockResolvedValue(jsonResponse(202, { accepted: true }));
    renderWithIntl(<ForgotPasswordForm />);
    fireEvent.change(screen.getByLabelText("Email address"), {
      target: { value: " someone@example.com " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reset link" }));
    expect(await screen.findByText(/If an account exists for this address/)).toBeInTheDocument();
    expect(call(0)).toEqual({
      url: "/api/v1/auth/password/forgot",
      method: "POST",
      body: { email: "someone@example.com" },
    });
  });

  it("shows the rate limit", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(429, { error: { code: "rate_limited", message: "x" } }),
    );
    renderWithIntl(<ForgotPasswordForm />);
    fireEvent.change(screen.getByLabelText("Email address"), {
      target: { value: "someone@example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send reset link" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/Too many attempts/);
  });

  it("is translated", () => {
    renderWithIntl(<ForgotPasswordForm />, "tr");
    expect(screen.getByRole("button", { name: "Sıfırlama bağlantısı gönder" })).toBeInTheDocument();
  });
});

describe("ResetPasswordForm", () => {
  it("checks the link, then sets the new password and points to log in", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { valid: true, email: "a***@example.com" }))
      .mockResolvedValueOnce(jsonResponse(200, { reset: true }));
    renderWithIntl(<ResetPasswordForm token={TOKEN} />);
    expect(await screen.findByText("a***@example.com")).toBeInTheDocument();
    expect(call(0)).toEqual({
      url: "/api/v1/auth/password/reset/check",
      method: "POST",
      body: { token: TOKEN },
    });
    const submit = screen.getByRole("button", { name: "Set new password" });
    expect(submit).toBeDisabled(); // the password rules come first
    expect(screen.getByText(/At least 12 characters/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("New password"), { target: { value: NEW_PASSWORD } });
    fireEvent.click(submit);
    expect(await screen.findByText(/Your password is changed/)).toBeInTheDocument();
    expect(call(1)).toEqual({
      url: "/api/v1/auth/password/reset",
      method: "POST",
      body: { token: TOKEN, password: NEW_PASSWORD },
    });
    expect(screen.getByRole("link", { name: "Log in" })).toHaveAttribute("href", "/account/login");
  });

  it("explains an unknown, used or expired link and offers a new one", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(404, { error: { code: "password_reset_invalid", message: "x" } }),
    );
    renderWithIntl(<ResetPasswordForm token={TOKEN} />);
    expect(await screen.findByRole("alert")).toHaveTextContent(/unknown, used or expired/);
    expect(screen.getByRole("link", { name: "Ask for a new link" })).toHaveAttribute(
      "href",
      "/account/forgot-password",
    );
    expect(screen.queryByLabelText("New password")).toBeNull();
  });

  it("refuses the current password with its own message", async () => {
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { valid: true, email: "a***@example.com" }))
      .mockResolvedValueOnce(
        jsonResponse(422, {
          error: { code: "weak_password", message: "x", details: { reason: "same_as_current" } },
        }),
      );
    renderWithIntl(<ResetPasswordForm token={TOKEN} />);
    fireEvent.change(await screen.findByLabelText("New password"), {
      target: { value: NEW_PASSWORD },
    });
    fireEvent.click(screen.getByRole("button", { name: "Set new password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/different from your current one/);
  });
});

describe("SendPasswordReset (admin)", () => {
  it("needs a reason, sends it and never shows a link", async () => {
    fetchMock.mockResolvedValue(
      jsonResponse(200, { expires_at: "2026-12-14T12:30:00Z", sessions_ended: 2 }),
    );
    renderWithIntl(<SendPasswordReset userId="u-1" email="c@example.com" />);
    fireEvent.click(
      screen.getByRole("button", { name: "Send a password reset link to c@example.com" }),
    );
    const send = screen.getByRole("button", { name: "Send link" });
    expect(send).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason (audit log)"), {
      target: { value: " lost access " },
    });
    fireEvent.click(send);
    expect(await screen.findByText("Link sent. 2 sessions ended.")).toBeInTheDocument();
    expect(call(0)).toEqual({
      url: "/api/v1/admin/customers/u-1/password-reset",
      method: "POST",
      body: { reason: "lost access" },
    });
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(document.body.textContent).not.toContain("ghpw_");
  });
});
