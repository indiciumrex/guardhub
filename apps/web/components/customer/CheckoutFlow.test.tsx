import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { buildCsp, isPaymentPage } from "@/lib/csp";
import { CheckoutFlow, iyzicoScripts, type KvkkNotice } from "./CheckoutFlow";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), refresh: vi.fn() }),
}));

const NOTICE: KvkkNotice = {
  version: "2026-12-14",
  sha256: "a".repeat(64),
  locale: "en",
  text: "Test KVKK notice text",
  text_sha256: "b".repeat(64),
};
const FORM =
  '<script type="text/javascript">window.__iyziTest = (window.__iyziTest || 0) + 1;</script>';

afterEach(() => {
  vi.unstubAllGlobals();
  document.querySelectorAll("script").forEach((s) => s.remove());
});

function fill(label: RegExp, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

describe("CheckoutFlow", () => {
  it("needs the KVKK consent first, then sends the details and the exact notice it showed", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(
        JSON.stringify({
          id: "c1",
          checkout_form_content: FORM,
          token_expire_time: 1800,
          environment: "sandbox",
          test: true,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);
    renderWithIntl(
      <CheckoutFlow plan="pro" planLabel="Pro" notice={NOTICE} saved={null} test nonce="n0nce" />,
    );
    expect(screen.getByRole("note")).toHaveTextContent("No real money is taken");
    expect(screen.getByText("Test KVKK notice text")).toBeVisible();
    const next = screen.getByRole("button", { name: "Continue" });
    expect(next).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(next);

    fill(/First name/, "Test");
    fill(/Last name/, "Buyer");
    fill(/Turkish identity number/, "10000000146");
    fill(/Mobile phone/, "0535 000 00 00");
    fill(/Billing address/, "Test Mah. No: 1");
    fill(/City/, "Istanbul");
    fireEvent.click(screen.getByRole("button", { name: "Continue to payment for Pro" }));

    await waitFor(() => expect(screen.getByLabelText("iyzico payment form")).toBeInTheDocument());
    const [, init] = fetchMock.mock.calls[0]!;
    const body = JSON.parse(String(init.body));
    expect(body.plan).toBe("pro");
    expect(body.kvkk).toEqual({
      version: NOTICE.version,
      sha256: NOTICE.text_sha256,
      locale: "en",
    });
    expect(body.buyer.identity_number).toBe("10000000146");
    // the form's scripts are injected by an effect after the render: wait for it, not for luck
    await waitFor(() => expect(document.body.querySelectorAll("script")).toHaveLength(1));
    const injected = Array.from(document.body.querySelectorAll("script"));
    expect(injected[0]!.nonce).toBe("n0nce");
  });

  it("shows the API's refusal and stays on the details step", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ error: { code: "kvkk_consent_required", message: "x" } }), {
          status: 422,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    renderWithIntl(
      <CheckoutFlow
        plan="pro"
        planLabel="Pro"
        notice={NOTICE}
        saved={{
          first_name: "Test",
          last_name: "Buyer",
          identity_number_last2: "46",
          phone: "+905350000000",
          address: "Test Mah. No: 1",
          city: "Istanbul",
          zip_code: "",
        }}
        test={false}
        nonce="n"
      />,
    );
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(screen.getByText(/saved one ends in 46/)).toBeVisible();
    expect(screen.getByLabelText(/First name/)).toHaveValue("Test");
    fill(/Turkish identity number/, "10000000146");
    fireEvent.click(screen.getByRole("button", { name: "Continue to payment for Pro" }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("KVKK"));
    expect(screen.queryByLabelText("iyzico payment form")).toBeNull();
  });

  it("speaks Turkish", () => {
    renderWithIntl(
      <CheckoutFlow
        plan="pro"
        planLabel="Pro"
        notice={NOTICE}
        saved={null}
        test={false}
        nonce="n"
      />,
      "tr",
    );
    expect(screen.getByText("KVKK aydınlatma metni ve açık rıza")).toBeVisible();
    expect(screen.getByRole("button", { name: "Devam et" })).toBeDisabled();
  });
});

describe("iyzicoScripts", () => {
  it("accepts inline scripts and https scripts from iyzico's hosts only", () => {
    expect(
      iyzicoScripts(
        '<script>var a=1;</script><script src="https://static.iyzipay.com/x.js"></script>',
      ),
    ).toEqual({ inline: ["var a=1;"], src: ["https://static.iyzipay.com/x.js"] });
    expect(() => iyzicoScripts('<script src="https://evil.example/x.js"></script>')).toThrow();
    expect(() => iyzicoScripts('<script src="http://static.iyzipay.com/x.js"></script>')).toThrow();
    expect(() =>
      iyzicoScripts('<script src="https://iyzipay.com.evil.example/x.js"></script>'),
    ).toThrow();
    expect(() => iyzicoScripts("<p>nothing</p>")).toThrow();
  });
});

describe("payment CSP", () => {
  it("admits iyzico's hosts on the checkout page only", () => {
    expect(isPaymentPage("/account/plan/checkout")).toBe(true);
    expect(isPaymentPage("/account/plan")).toBe(false);
    expect(isPaymentPage("/account/plan/checkoutx")).toBe(false);
    const plain = buildCsp("n", false);
    const pay = buildCsp("n", false, true);
    expect(plain).not.toContain("iyzipay");
    expect(pay).toContain("connect-src 'self' https://*.iyzipay.com");
    expect(pay).toContain("form-action 'self' https://*.iyzipay.com");
    expect(pay).toContain("frame-ancestors 'none'");
    expect(pay).toContain("'nonce-n' 'strict-dynamic'");
  });
});
