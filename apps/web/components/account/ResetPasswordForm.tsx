"use client";
/**
 * Choose a new password with a one-time reset link (30 minutes, single use). The link is checked
 * first (it shows the masked e-mail it is for); the password follows the registration policy.
 * No session is created: every session ends, and the person logs in again with two-factor.
 */
import { useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import { useTranslations } from "next-intl";
import { ApiError, apiFetch } from "@/lib/api";
import { MIN_PASSWORD_LENGTH } from "@/lib/password";
import { useErrorMessage } from "@/lib/use-error-message";
import { Alert } from "@/components/ui/Alert";

interface ResetCheck {
  valid: boolean;
  email: string;
}

export function ResetPasswordForm({ token }: { token: string }) {
  const t = useTranslations("passwordReset");
  const tAuth = useTranslations("auth");
  const tCommon = useTranslations("common");
  const errorMessage = useErrorMessage();
  const [check, setCheck] = useState<ResetCheck | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    let live = true;
    apiFetch<ResetCheck>("/auth/password/reset/check", { method: "POST", body: { token } })
      .then((r) => live && setCheck(r))
      .catch((err: unknown) => live && setError(err));
    return () => {
      live = false;
    };
  }, [token]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (password.length < MIN_PASSWORD_LENGTH) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch("/auth/password/reset", { method: "POST", body: { token, password } });
      setDone(true);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const message = (err: unknown) =>
    err instanceof ApiError &&
    err.code === "weak_password" &&
    err.details?.reason === "same_as_current"
      ? t("sameAsCurrent")
      : errorMessage(err);

  if (done) {
    return (
      <div className="space-y-4">
        <Alert tone="success" label={t("doneLabel")}>
          {t("done")}
        </Alert>
        <Link href="/account/login" className="gh-btn-primary inline-flex">
          {t("signIn")}
        </Link>
      </div>
    );
  }
  if (!check) {
    return error ? (
      <div className="space-y-4">
        <Alert tone="error" label={tCommon("errorLabel")}>
          {message(error)}
        </Alert>
        <Link href="/account/forgot-password" className="gh-link text-sm">
          {t("requestNew")}
        </Link>
      </div>
    ) : (
      <p className="gh-muted" role="status">
        {tCommon("working")}
      </p>
    );
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <p className="gh-label">{t("account")}</p>
        <p className="font-mono text-sm">{check.email}</p>
      </div>
      <div>
        <label htmlFor="new-password" className="gh-label">
          {t("password")}
        </label>
        <input
          id="new-password"
          type="password"
          autoComplete="new-password"
          required
          minLength={MIN_PASSWORD_LENGTH}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          aria-describedby="new-password-rules"
          className="gh-input"
        />
        <p id="new-password-rules" className="gh-muted mt-1 text-sm">
          {tAuth("passwordRules", { min: MIN_PASSWORD_LENGTH })}
        </p>
      </div>
      {error ? (
        <Alert tone="error" label={tCommon("errorLabel")}>
          {message(error)}
        </Alert>
      ) : null}
      <button
        type="submit"
        className="gh-btn-primary w-full"
        disabled={busy || password.length < MIN_PASSWORD_LENGTH}
      >
        {busy ? tCommon("working") : t("submit")}
      </button>
    </form>
  );
}
