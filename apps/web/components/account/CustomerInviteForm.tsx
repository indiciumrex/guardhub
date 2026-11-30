"use client";
/**
 * Set your password with the one-time link an admin created for you (docs/admin/tenants.md).
 * The link is checked first (it shows the e-mail it is for); the password follows the same
 * policy as registration. Two-factor setup follows at the first sign-in, like every account.
 */
import { useEffect, useState, type FormEvent } from "react";
import Link from "next/link";
import { useLocale, useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { MIN_PASSWORD_LENGTH } from "@/lib/password";
import { useErrorMessage } from "@/lib/use-error-message";
import { Alert } from "@/components/ui/Alert";

interface InviteCheck {
  email: string;
  mode: "invite" | "direct";
}

export function CustomerInviteForm({ token }: { token: string }) {
  const t = useTranslations("customerInvite");
  const tAuth = useTranslations("auth");
  const tCommon = useTranslations("common");
  const locale = useLocale();
  const errorMessage = useErrorMessage();
  const [invite, setInvite] = useState<InviteCheck | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    let live = true;
    apiFetch<InviteCheck>("/auth/customer-invite/check", { method: "POST", body: { token } })
      .then((r) => live && setInvite(r))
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
      await apiFetch<InviteCheck>("/auth/customer-invite/accept", {
        method: "POST",
        body: { token, password, locale },
      });
      setDone(true);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <div className="space-y-4" role="status">
        <p>{t("done")}</p>
        <Link href="/account/login" className="gh-btn-primary inline-flex">
          {t("signIn")}
        </Link>
      </div>
    );
  }
  if (!invite) {
    return error ? (
      <Alert tone="error" label={tCommon("errorLabel")}>
        {errorMessage(error)}
      </Alert>
    ) : (
      <p className="gh-muted" role="status">
        {tCommon("working")}
      </p>
    );
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <p className="gh-label">{tAuth("email")}</p>
        <p className="font-mono text-sm">{invite.email}</p>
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
          {errorMessage(error)}
        </Alert>
      ) : null}
      <button
        type="submit"
        className="gh-btn-primary w-full"
        disabled={busy || password.length < MIN_PASSWORD_LENGTH}
      >
        {busy ? tCommon("working") : t("submit")}
      </button>
      <p className="gh-muted text-xs">{t("next")}</p>
    </form>
  );
}
