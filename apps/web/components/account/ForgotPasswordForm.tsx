"use client";
/**
 * "Forgot password?": asks for a reset link by e-mail. The answer is the same whether or not an
 * account exists for the address (the API always says 202), so this form never tells.
 */
import { useState, type FormEvent } from "react";
import Link from "next/link";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { useErrorMessage } from "@/lib/use-error-message";
import { Alert } from "@/components/ui/Alert";

export function ForgotPasswordForm() {
  const t = useTranslations("passwordReset");
  const tAuth = useTranslations("auth");
  const tCommon = useTranslations("common");
  const errorMessage = useErrorMessage();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch("/auth/password/forgot", { method: "POST", body: { email: email.trim() } });
      setSent(true);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (sent) {
    return (
      <div className="space-y-4">
        <Alert tone="success" label={t("sentLabel")}>
          {t("sent")}
        </Alert>
        <Link href="/account/login" className="gh-link text-sm">
          {t("backToLogin")}
        </Link>
      </div>
    );
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <label htmlFor="email" className="gh-label">
          {tAuth("email")}
        </label>
        <input
          id="email"
          type="email"
          autoComplete="email"
          required
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          className="gh-input"
        />
      </div>
      {error ? (
        <Alert tone="error" label={tCommon("errorLabel")}>
          {errorMessage(error)}
        </Alert>
      ) : null}
      <button type="submit" className="gh-btn-primary w-full" disabled={busy}>
        {busy ? tCommon("working") : t("forgotSubmit")}
      </button>
      <p className="gh-muted text-center text-sm">
        <Link href="/account/login" className="gh-link">
          {t("backToLogin")}
        </Link>
      </p>
    </form>
  );
}
