"use client";
/**
 * Customer (tenant) management controls (docs/admin/tenants.md). The API enforces every rule
 * (tenants.manage, the accuracy gate and the active-module lock on overrides, step-up and
 * approval for suspend/archive) and audits each change; these controls only send the request.
 * The one-time set-password link is shown once; an admin never chooses or sees a password.
 */
import { useState, type FormEvent, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import {
  LIMIT_KEYS,
  isPendingApproval,
  type CreatedCustomer,
  type CustomLimitSet,
  type CustomerModule,
  type LimitKey,
  type LimitSet,
} from "@/lib/admin-types";
import { useErrorMessage } from "@/lib/use-error-message";
import { Button } from "@/components/ui/Button";
import { CopyField } from "@/components/ui/CopyField";
import { StepUpFields, stepUpReady } from "./AdminRbac";

type Method = "POST" | "PUT" | "PATCH";

function useAction() {
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function run<T>(path: string, method: Method, body?: object): Promise<T | null> {
    setBusy(true);
    setError(null);
    try {
      const r = await apiFetch<T>(path, { method, body });
      router.refresh();
      return r;
    } catch (err) {
      setError(errorMessage(err));
      return null;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, run };
}

function ErrorText({ error }: { error: string | null }) {
  return error ? (
    <p role="alert" className="text-sm text-red-800 dark:text-red-200">
      {error}
    </p>
  ) : null;
}

function Note({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="text-sm">
      {children}
    </p>
  );
}

const base = (userId: string) => `/admin/customers/${encodeURIComponent(userId)}`;

function OnceLink({ link, onDone }: { link: string; onDone: () => void }) {
  const t = useTranslations("adminCenter.customers.create");
  return (
    <div className="space-y-3" role="status">
      <p className="text-sm font-semibold">{t("linkOnce")}</p>
      <CopyField label={t("link")} value={link} />
      <p className="gh-muted text-xs">{t("linkHelp")}</p>
      <Button size="sm" onClick={onDone}>
        {t("done")}
      </Button>
    </div>
  );
}

export function CreateCustomer() {
  const t = useTranslations("adminCenter.customers.create");
  const { busy, error, run } = useAction();
  const [email, setEmail] = useState("");
  const [mode, setMode] = useState<"invite" | "direct">("invite");
  const [name, setName] = useState("");
  const [company, setCompany] = useState("");
  const [created, setCreated] = useState<CreatedCustomer | null>(null);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const r = await run<CreatedCustomer>("/admin/customers", "POST", {
      email: email.trim(),
      mode,
      ...(mode === "direct"
        ? { display_name: name.trim() || null, company: company.trim() || null }
        : {}),
    });
    if (r) {
      setCreated(r);
      setEmail("");
      setName("");
      setCompany("");
    }
  }

  if (created) return <OnceLink link={created.link} onDone={() => setCreated(null)} />;
  return (
    <form onSubmit={submit} className="space-y-3" aria-label={t("title")}>
      <fieldset>
        <legend className="gh-label">{t("mode")}</legend>
        <div className="flex flex-wrap gap-4 text-sm">
          {(["invite", "direct"] as const).map((m) => (
            <label key={m} className="flex items-start gap-2">
              <input
                type="radio"
                name="customer-mode"
                value={m}
                checked={mode === m}
                onChange={() => setMode(m)}
                className="mt-1"
              />
              <span>
                <span className="font-medium">{t(`modes.${m}`)}</span>
                <span className="gh-muted block text-xs">{t(`modesHelp.${m}`)}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[min(100%,16rem)] flex-1">
          <label htmlFor="customer-email" className="gh-label">
            {t("email")}
          </label>
          <input
            id="customer-email"
            type="email"
            required
            maxLength={254}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="gh-input"
          />
        </div>
        {mode === "direct" ? (
          <>
            <div className="min-w-[min(100%,12rem)] flex-1">
              <label htmlFor="customer-name" className="gh-label">
                {t("displayName")}
              </label>
              <input
                id="customer-name"
                maxLength={80}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="gh-input"
              />
            </div>
            <div className="min-w-[min(100%,12rem)] flex-1">
              <label htmlFor="customer-company" className="gh-label">
                {t("company")}
              </label>
              <input
                id="customer-company"
                maxLength={120}
                value={company}
                onChange={(e) => setCompany(e.target.value)}
                className="gh-input"
              />
            </div>
          </>
        ) : null}
        <Button type="submit" variant="primary" disabled={busy || !email.trim()}>
          {t("submit")}
        </Button>
      </div>
      <p className="gh-muted text-xs">{t("noPassword")}</p>
      <ErrorText error={error} />
    </form>
  );
}

export function NewSetPasswordLink({ userId }: { userId: string }) {
  const t = useTranslations("adminCenter.customers.create");
  const { busy, error, run } = useAction();
  const [link, setLink] = useState<string | null>(null);
  if (link) return <OnceLink link={link} onDone={() => setLink(null)} />;
  return (
    <div className="space-y-2">
      <Button
        size="sm"
        disabled={busy}
        onClick={async () => {
          const r = await run<CreatedCustomer>(`${base(userId)}/set-password-link`, "POST");
          if (r) setLink(r.link);
        }}
      >
        {t("newLink")}
      </Button>
      <ErrorText error={error} />
    </div>
  );
}

/** E-mails the customer a one-time password reset link (30 minutes). The admin never sees the
 * link; a reason is required (audit log) and the customer's sessions end at once. */
export function SendPasswordReset({ userId, email }: { userId: string; email: string }) {
  const t = useTranslations("adminCenter.customers.passwordReset");
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const ready = reason.trim().length >= 3;
  if (!open) {
    return (
      <div className="space-y-1">
        <Button
          size="sm"
          aria-expanded={false}
          aria-label={t("buttonNamed", { email })}
          onClick={() => {
            setNote(null);
            setOpen(true);
          }}
        >
          {t("button")}
        </Button>
        {note ? <Note>{note}</Note> : null}
      </div>
    );
  }
  return (
    <form
      className="space-y-2 text-xs"
      aria-label={t("buttonNamed", { email })}
      onSubmit={async (e) => {
        e.preventDefault();
        const r = await run<{ sessions_ended: number }>(`${base(userId)}/password-reset`, "POST", {
          reason: reason.trim(),
        });
        if (r) {
          setNote(t("sent", { count: r.sessions_ended }));
          setOpen(false);
          setReason("");
        }
      }}
    >
      <p className="text-sm">{t("help")}</p>
      <div className="flex flex-wrap items-end gap-2">
        <div>
          <label htmlFor={`reset-reason-${userId}`} className="gh-label">
            {t("reason")}
          </label>
          <input
            id={`reset-reason-${userId}`}
            className="gh-input"
            value={reason}
            maxLength={200}
            required
            minLength={3}
            disabled={busy}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
        <Button type="submit" size="sm" variant="primary" disabled={busy || !ready}>
          {t("submit")}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => setOpen(false)} disabled={busy}>
          {t("cancel")}
        </Button>
      </div>
      <ErrorText error={error} />
    </form>
  );
}

export function RevokeCustomerInvite({ inviteId, email }: { inviteId: string; email: string }) {
  const t = useTranslations("adminCenter.customers.invites");
  const { busy, error, run } = useAction();
  return (
    <div className="space-y-1">
      <Button
        size="sm"
        disabled={busy}
        aria-label={t("revokeNamed", { email })}
        onClick={() =>
          void run(`/admin/customers/invites/${encodeURIComponent(inviteId)}/revoke`, "POST")
        }
      >
        {t("revoke")}
      </Button>
      <ErrorText error={error} />
    </div>
  );
}

export function EditCustomer({
  userId,
  displayName,
  company,
  adminNote,
}: {
  userId: string;
  displayName: string | null;
  company: string | null;
  adminNote: string | null;
}) {
  const t = useTranslations("adminCenter.customers.edit");
  const { busy, error, run } = useAction();
  const [name, setName] = useState(displayName ?? "");
  const [org, setOrg] = useState(company ?? "");
  const [note, setNote] = useState(adminNote ?? "");
  const [saved, setSaved] = useState(false);
  return (
    <form
      className="space-y-3"
      aria-label={t("title")}
      onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        const r = await run(base(userId), "PATCH", {
          display_name: name.trim() || null,
          company: org.trim() || null,
          admin_note: note.trim() || null,
        });
        if (r) setSaved(true);
      }}
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="edit-name" className="gh-label">
            {t("displayName")}
          </label>
          <input
            id="edit-name"
            maxLength={80}
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="gh-input"
          />
        </div>
        <div>
          <label htmlFor="edit-company" className="gh-label">
            {t("company")}
          </label>
          <input
            id="edit-company"
            maxLength={120}
            value={org}
            onChange={(e) => setOrg(e.target.value)}
            className="gh-input"
          />
        </div>
      </div>
      <div>
        <label htmlFor="edit-note" className="gh-label">
          {t("note")}
        </label>
        <textarea
          id="edit-note"
          maxLength={2000}
          rows={3}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          aria-describedby="edit-note-help"
          className="gh-input"
        />
        <p id="edit-note-help" className="gh-muted mt-1 text-xs">
          {t("noteHelp")}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" size="sm" disabled={busy}>
          {t("save")}
        </Button>
        {saved ? <Note>{t("saved")}</Note> : null}
      </div>
      <ErrorText error={error} />
    </form>
  );
}

export type HoldVerb = "suspend" | "unsuspend" | "archive" | "unarchive";

/** Suspend / archive and lifting them: critical actions (reason + your code + approval). */
export function HoldControl({
  userId,
  email,
  verb,
}: {
  userId: string;
  email: string;
  verb: HoldVerb;
}) {
  const t = useTranslations("adminCenter.customers.hold");
  const tRbac = useTranslations("adminCenter.rbac");
  const { busy, error, run } = useAction();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const danger = verb === "suspend" || verb === "archive";
  if (!open) {
    return (
      <div className="space-y-1">
        <Button
          size="sm"
          variant={danger ? "danger" : "secondary"}
          aria-expanded={false}
          aria-label={t(`${verb}Named`, { email })}
          onClick={() => setOpen(true)}
        >
          {t(verb)}
        </Button>
        {note ? <Note>{note}</Note> : null}
      </div>
    );
  }
  return (
    <form
      className="space-y-2 text-xs"
      aria-label={t(`${verb}Named`, { email })}
      onSubmit={async (e) => {
        e.preventDefault();
        setNote(null);
        const r = await run<unknown>(`${base(userId)}/${verb}`, "POST", {
          reason: reason.trim(),
          code,
        });
        if (r) {
          setNote(isPendingApproval(r) ? tRbac("pending") : t("done"));
          setOpen(false);
          setReason("");
          setCode("");
        }
      }}
    >
      <p className="text-sm">{t(`${verb}Help`)}</p>
      <div className="flex flex-wrap items-end gap-2">
        <StepUpFields
          idPrefix={`${verb}-${userId}`}
          reason={reason}
          code={code}
          onReason={setReason}
          onCode={setCode}
          disabled={busy}
        />
        <Button
          type="submit"
          size="sm"
          variant={danger ? "danger" : "primary"}
          disabled={busy || !stepUpReady(reason, code)}
        >
          {t(verb)}
        </Button>
        <Button size="sm" variant="ghost" onClick={() => setOpen(false)} disabled={busy}>
          {tRbac("cancel")}
        </Button>
      </div>
      <p className="gh-muted">{tRbac("stepUp.help")}</p>
      <ErrorText error={error} />
    </form>
  );
}

type OverrideChoice = "default" | "on" | "off";

export function ModuleOverride({ userId, module }: { userId: string; module: CustomerModule }) {
  const t = useTranslations("adminCenter.customers.modules");
  const { busy, error, run } = useAction();
  const current: OverrideChoice =
    module.override === null ? "default" : module.override ? "on" : "off";
  if (module.is_active) {
    return <span className="gh-muted text-xs">{t("activeLocked")}</span>;
  }
  return (
    <div className="space-y-1">
      <label htmlFor={`override-${module.key}`} className="sr-only">
        {t("overrideNamed", { module: module.name })}
      </label>
      <select
        id={`override-${module.key}`}
        value={current}
        disabled={busy}
        className="gh-input py-1 text-sm"
        onChange={(e) => {
          const v = e.target.value as OverrideChoice;
          void run(`${base(userId)}/modules/${encodeURIComponent(module.key)}`, "PUT", {
            enabled: v === "default" ? null : v === "on",
          });
        }}
      >
        <option value="default">{t("choice.default")}</option>
        <option value="off">{t("choice.off")}</option>
        <option value="on" disabled={!module.can_enable && module.override !== true}>
          {module.can_enable ? t("choice.on") : t("choice.onBlocked")}
        </option>
      </select>
      <ErrorText error={error} />
    </div>
  );
}

export function LimitsForm({
  userId,
  custom,
  planLimits,
}: {
  userId: string;
  custom: CustomLimitSet;
  planLimits: LimitSet;
}) {
  const t = useTranslations("adminCenter.customers.limits");
  const { busy, error, run } = useAction();
  const [values, setValues] = useState<Record<LimitKey, string>>(() => ({
    max_sites: custom.max_sites?.toString() ?? "",
    scans_per_day: custom.scans_per_day?.toString() ?? "",
    concurrent_scans: custom.concurrent_scans?.toString() ?? "",
  }));
  const [saved, setSaved] = useState(false);
  return (
    <form
      className="space-y-3"
      aria-label={t("title")}
      onSubmit={async (e) => {
        e.preventDefault();
        setSaved(false);
        const body = Object.fromEntries(
          LIMIT_KEYS.map((k) => [k, values[k].trim() === "" ? null : Number(values[k])]),
        );
        const r = await run(`${base(userId)}/limits`, "PUT", body);
        if (r) setSaved(true);
      }}
    >
      <div className="grid gap-3 sm:grid-cols-3">
        {LIMIT_KEYS.map((k) => (
          <div key={k}>
            <label htmlFor={`limit-${k}`} className="gh-label">
              {t(`fields.${k}`)}
            </label>
            <input
              id={`limit-${k}`}
              type="number"
              inputMode="numeric"
              min={0}
              max={k === "max_sites" ? 1000 : k === "scans_per_day" ? 10000 : 100}
              placeholder={t("planValue", { value: planLimits[k] })}
              value={values[k]}
              onChange={(e) => setValues((v) => ({ ...v, [k]: e.target.value }))}
              aria-describedby="limits-help"
              className="gh-input"
            />
          </div>
        ))}
      </div>
      <p id="limits-help" className="gh-muted text-xs">
        {t("help")}
      </p>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" size="sm" disabled={busy}>
          {t("save")}
        </Button>
        {saved ? <Note>{t("saved")}</Note> : null}
      </div>
      <ErrorText error={error} />
    </form>
  );
}

/** A one-click change with a confirmation line (revoke a key, revoke all, end sessions, export). */
export function CustomerAction({
  path,
  label,
  ariaLabel,
  confirm,
  done,
  variant = "secondary",
}: {
  path: string;
  label: string;
  ariaLabel?: string;
  confirm?: string;
  done: string;
  variant?: "secondary" | "danger" | "primary";
}) {
  const tRbac = useTranslations("adminCenter.rbac");
  const { busy, error, run } = useAction();
  const [asking, setAsking] = useState(false);
  const [ok, setOk] = useState(false);
  const go = async () => {
    setAsking(false);
    setOk(false);
    const r = await run(path, "POST");
    if (r) setOk(true);
  };
  return (
    <div className="space-y-1">
      {asking && confirm ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span>{confirm}</span>
          <Button size="sm" variant={variant} disabled={busy} onClick={() => void go()}>
            {tRbac("confirm")}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => setAsking(false)}>
            {tRbac("cancel")}
          </Button>
        </div>
      ) : (
        <Button
          size="sm"
          variant={variant}
          disabled={busy}
          aria-label={ariaLabel}
          onClick={() => (confirm ? setAsking(true) : void go())}
        >
          {label}
        </Button>
      )}
      {ok ? <Note>{done}</Note> : null}
      <ErrorText error={error} />
    </div>
  );
}
