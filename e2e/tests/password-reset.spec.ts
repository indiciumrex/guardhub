/**
 * Forgotten password through the real UI and real e-mail (captured by the local mailpit sink):
 *   "Forgot password?" on the login page → the same answer for any address → the reset e-mail
 *   (one-time link) → a new password → the old browser session has ended → the used link is
 *   refused → sign-in with the new password still asks for the authenticator code.
 */
import { expect, test } from "@playwright/test";
import { fill, newSignedInUser } from "./flows";
import { mailsTo, nextTotpWindow, resetLocalRateLimits, totp } from "./support";

test.setTimeout(300_000);

const NEW_PASSWORD = "e2e-Another-Horse-Battery-31";

test.beforeAll(() => {
  if (process.env.E2E_LOCAL_STACK !== "0") resetLocalRateLimits();
});

test("a customer resets a forgotten password from the e-mailed link", async ({ page, browser }) => {
  const user = await newSignedInUser(page, "e2e-reset");
  const context = await browser.newContext();
  const anon = await context.newPage();

  await anon.goto("/account/login");
  await anon.getByRole("link", { name: "Forgot password?" }).click();
  await anon.waitForURL(/\/account\/forgot-password/);
  await fill(anon.getByLabel("Email address"), user.email);
  await anon.getByRole("button", { name: "Send reset link" }).click();
  await expect(anon.getByText(/If an account exists for this address/)).toBeVisible();

  let token = "";
  await expect(async () => {
    const found = mailsTo(user.email)
      .map((m) => /token=(ghpw_[A-Za-z0-9_-]+)/.exec(m.text)?.[1])
      .find(Boolean);
    expect(found).toBeTruthy();
    token = found ?? "";
  }).toPass({ timeout: 90_000, intervals: [2_000] });

  await anon.goto(`/account/reset-password?token=${token}`);
  await fill(anon.getByLabel("New password"), NEW_PASSWORD);
  await anon.getByRole("button", { name: "Set new password" }).click();
  await expect(anon.getByText(/Your password is changed/)).toBeVisible();

  // every session of the account ended, this browser's too
  await page.reload();
  await expect(page).toHaveURL(/\/account\/login/);

  // the link works once
  await anon.goto(`/account/reset-password?token=${token}`);
  await expect(
    anon.getByRole("alert").filter({ hasText: "unknown, used or expired" }),
  ).toBeVisible();

  // the new password, and two-factor as before
  await anon.goto("/account/login");
  await fill(anon.getByLabel("Email address"), user.email);
  await fill(anon.getByLabel("Password", { exact: true }), NEW_PASSWORD);
  await anon.getByRole("button", { name: "Log in" }).click();
  await anon.waitForURL(/\/account\/2fa/);
  await nextTotpWindow();
  await fill(anon.getByLabel("6-digit code"), totp(user.secret));
  await anon.getByRole("button", { name: "Verify" }).click();
  await expect(anon.getByText(`Signed in as ${user.email}`)).toBeVisible();
  await context.close();
});
