"use client";
/**
 * The customer's checkout: 1) read and accept the KVKK notice, 2) the buyer details iyzico
 * requires (name, Turkish identity number, mobile phone, billing address), 3) iyzico's own
 * Subscription Checkout Form, rendered in this page. GuardHub never sees card data. The server
 * checks every step again (billing/checkout.py); this page only guides.
 */
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useTranslations } from "next-intl";
import { apiFetch } from "@/lib/api";
import { useErrorMessage } from "@/lib/use-error-message";

export interface KvkkNotice {
  version: string;
  sha256: string;
  locale: "en" | "tr";
  text: string;
  /** SHA-256 of `text` exactly as shown: the consent records this text. */
  text_sha256: string;
}

export interface SavedBuyer {
  first_name: string;
  last_name: string;
  identity_number_last2: string;
  phone: string;
  address: string;
  city: string;
  zip_code: string;
}

interface CheckoutForm {
  id: string;
  checkout_form_content: string;
  token_expire_time: number | null;
  environment: "live" | "sandbox";
  test: boolean;
}

const PAYMENT_HOST = /(^|\.)iyzipay\.com$/;

/** iyzico's form content, split into its scripts. Only inline scripts and https scripts from
 * iyzico's own hosts are accepted; anything else refuses the whole form. */
export function iyzicoScripts(content: string): { inline: string[]; src: string[] } {
  const doc = new DOMParser().parseFromString(content, "text/html");
  const inline: string[] = [];
  const src: string[] = [];
  for (const el of Array.from(doc.querySelectorAll("script"))) {
    const at = el.getAttribute("src");
    if (at) {
      const url = new URL(at);
      if (url.protocol !== "https:" || !PAYMENT_HOST.test(url.hostname)) {
        throw new Error("unexpected script host in the payment form");
      }
      src.push(url.href);
    } else if (el.textContent?.trim()) {
      inline.push(el.textContent);
    }
  }
  if (inline.length === 0 && src.length === 0) throw new Error("empty payment form");
  return { inline, src };
}

function IyzicoForm({ content, nonce }: { content: string; nonce: string }) {
  const t = useTranslations("checkout");
  const mounted = useRef(false);
  const [broken, setBroken] = useState(false);
  useEffect(() => {
    if (mounted.current) return;
    mounted.current = true;
    try {
      const { inline, src } = iyzicoScripts(content);
      for (const code of inline) {
        const el = document.createElement("script");
        el.nonce = nonce;
        el.textContent = code;
        document.body.appendChild(el);
      }
      for (const href of src) {
        const el = document.createElement("script");
        el.nonce = nonce;
        el.src = href;
        document.body.appendChild(el);
      }
    } catch {
      setBroken(true);
    }
  }, [content, nonce]);
  return broken ? (
    <p role="alert" className="text-sm text-red-800 dark:text-red-200">
      {t("formBroken")}
    </p>
  ) : (
    <div id="iyzipay-checkout-form" className="responsive" aria-label={t("formLabel")} />
  );
}

function Field({
  name,
  label,
  hint,
  defaultValue,
  autoComplete,
  inputMode,
  maxLength,
  required = true,
}: {
  name: string;
  label: string;
  hint?: string;
  defaultValue?: string;
  autoComplete?: string;
  inputMode?: "numeric" | "tel" | "text";
  maxLength: number;
  required?: boolean;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        name={name}
        defaultValue={defaultValue}
        autoComplete={autoComplete}
        inputMode={inputMode}
        maxLength={maxLength}
        required={required}
        aria-describedby={hint ? `${id}-hint` : undefined}
        className="gh-input mt-1 w-full"
      />
      {hint ? (
        <p id={`${id}-hint`} className="gh-muted mt-1 text-xs">
          {hint}
        </p>
      ) : null}
    </div>
  );
}

export function CheckoutFlow({
  plan,
  planLabel,
  notice,
  saved,
  test,
  nonce,
}: {
  plan: string;
  planLabel: string;
  notice: KvkkNotice;
  saved: SavedBuyer | null;
  test: boolean;
  nonce: string;
}) {
  const t = useTranslations("checkout");
  const errorMessage = useErrorMessage();
  const [accepted, setAccepted] = useState(false);
  const [step, setStep] = useState<"consent" | "details" | "pay">("consent");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<CheckoutForm | null>(null);
  const consentId = useId();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const value = (k: string) => String(data.get(k) ?? "").trim();
    setBusy(true);
    setError(null);
    try {
      const started = await apiFetch<CheckoutForm>("/billing/checkout", {
        method: "POST",
        body: {
          plan,
          kvkk: { version: notice.version, sha256: notice.text_sha256, locale: notice.locale },
          buyer: {
            first_name: value("first_name"),
            last_name: value("last_name"),
            identity_number: value("identity_number"),
            phone: value("phone"),
            address: value("address"),
            city: value("city"),
            zip_code: value("zip_code"),
          },
        },
      });
      setForm(started);
      setStep("pay");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4 text-sm">
      {test ? (
        <p
          role="note"
          className="rounded-lg border border-amber-300 px-4 py-3 dark:border-amber-800"
        >
          {t("sandboxNote")}
        </p>
      ) : null}
      <ol className="flex flex-wrap gap-3 text-xs font-semibold" aria-label={t("stepsLabel")}>
        {(["consent", "details", "pay"] as const).map((s, i) => (
          <li
            key={s}
            aria-current={step === s ? "step" : undefined}
            className={step === s ? "" : "gh-muted"}
          >
            {i + 1}. {t(`step.${s}`)}
          </li>
        ))}
      </ol>

      {step === "consent" ? (
        <section aria-labelledby={`${consentId}-h`} className="space-y-3">
          <h3 id={`${consentId}-h`} className="font-semibold">
            {t("kvkkTitle")}
          </h3>
          <div
            tabIndex={0}
            className="max-h-72 overflow-y-auto rounded-lg border border-slate-200 p-4 whitespace-pre-wrap dark:border-navy-700"
          >
            {notice.text}
          </div>
          <p className="gh-muted text-xs">{t("kvkkVersion", { version: notice.version })}</p>
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={accepted}
              onChange={(e) => setAccepted(e.target.checked)}
              className="mt-0.5"
            />
            <span>{t("kvkkAccept")}</span>
          </label>
          <button
            type="button"
            className="gh-btn-primary"
            disabled={!accepted}
            onClick={() => setStep("details")}
          >
            {t("next")}
          </button>
        </section>
      ) : null}

      {step === "details" ? (
        <form onSubmit={(e) => void submit(e)} className="space-y-3" aria-label={t("detailsTitle")}>
          <h3 className="font-semibold">{t("detailsTitle")}</h3>
          <p className="gh-muted text-xs">{t("detailsIntro")}</p>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field
              name="first_name"
              label={t("field.firstName")}
              defaultValue={saved?.first_name}
              autoComplete="given-name"
              maxLength={50}
            />
            <Field
              name="last_name"
              label={t("field.lastName")}
              defaultValue={saved?.last_name}
              autoComplete="family-name"
              maxLength={50}
            />
            <Field
              name="identity_number"
              label={t("field.identityNumber")}
              hint={
                saved
                  ? t("field.identityNumberSaved", { last2: saved.identity_number_last2 })
                  : t("field.identityNumberHint")
              }
              inputMode="numeric"
              autoComplete="off"
              maxLength={11}
            />
            <Field
              name="phone"
              label={t("field.phone")}
              hint={t("field.phoneHint")}
              defaultValue={saved?.phone}
              inputMode="tel"
              autoComplete="tel"
              maxLength={20}
            />
            <div className="sm:col-span-2">
              <Field
                name="address"
                label={t("field.address")}
                defaultValue={saved?.address}
                autoComplete="street-address"
                maxLength={200}
              />
            </div>
            <Field
              name="city"
              label={t("field.city")}
              defaultValue={saved?.city}
              autoComplete="address-level1"
              maxLength={50}
            />
            <Field
              name="zip_code"
              label={t("field.zipCode")}
              defaultValue={saved?.zip_code}
              inputMode="numeric"
              autoComplete="postal-code"
              maxLength={5}
              required={false}
            />
          </div>
          <p className="gh-muted text-xs">{t("detailsPrivacy")}</p>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className="gh-btn-primary" disabled={busy}>
              {busy ? t("opening") : t("continueNamed", { plan: planLabel })}
            </button>
            <button
              type="button"
              className="gh-btn-secondary"
              disabled={busy}
              onClick={() => setStep("consent")}
            >
              {t("previous")}
            </button>
          </div>
        </form>
      ) : null}

      {step === "pay" && form ? (
        <section className="space-y-3">
          <p>{t("providerNote")}</p>
          <IyzicoForm content={form.checkout_form_content} nonce={nonce} />
        </section>
      ) : null}

      {error ? (
        <p role="alert" className="text-sm text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </div>
  );
}
