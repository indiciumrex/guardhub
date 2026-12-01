"use client";
/**
 * Editors on /admin/risk (docs/admin/risk-policy-sla.md):
 * - PolicyEditor: the policy rules (PUT /admin/risk/policy, `config.manage`). Conditions and
 *   effects are picked from the fixed vocabulary the API sends (`vocabulary`): a kind from a list,
 *   and a value from a closed list or a bounded number. Nothing typed here is ever run as code; the
 *   API validates every field again and audits the change (policy.updated).
 * - SlaEditor: days per band (PUT /admin/risk/sla, `config.manage`; audited sla.updated).
 * - CriticalitySelect: one project's asset criticality (PUT /admin/projects/{id}/criticality,
 *   `findings.triage`; audited project.criticality).
 */
import { useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslations } from "next-intl";
import { Button } from "@/components/ui/Button";
import { apiFetch } from "@/lib/api";
import {
  BANDS,
  CRITICALITIES,
  type AssetView,
  type Band,
  type ConditionSpec,
  type Criticality,
  type PolicyCondition,
  type PolicyConfig,
  type PolicyRule,
  type RiskSettings,
  type SlaTargets,
} from "@/lib/admin-types";
import type { Severity } from "@/lib/types";
import { useErrorMessage } from "@/lib/use-error-message";
import { useConditionText, useEffectText } from "./Risk";

const RULE_ID = /^[a-z][a-z0-9_]{1,47}$/;
const MAX_RULES = 32;
const MAX_CONDITIONS = 5;

function specOf(vocabulary: ConditionSpec[], kind: string): ConditionSpec | undefined {
  return vocabulary.find((v) => v.kind === kind);
}

/** The default value when a kind is picked: the first choice, or the lower bound. */
function defaultValue(spec: ConditionSpec | undefined): string | null {
  if (!spec || spec.value_type === "none") return null;
  if (spec.value_type === "choice") return spec.choices[0] ?? null;
  if (spec.kind === "epss_percentile_at_least") return "0.90";
  return String(spec.kind === "accepted_risk_older_than_days" ? 90 : (spec.minimum ?? 0));
}

export function conditionValid(c: PolicyCondition, vocabulary: ConditionSpec[]): boolean {
  const spec = specOf(vocabulary, c.kind);
  if (!spec) return false;
  if (spec.value_type === "none") return c.value === null || c.value === "";
  if (spec.value_type === "choice") return c.value !== null && spec.choices.includes(c.value);
  const n = Number(c.value);
  if (c.value === null || c.value.trim() === "" || !Number.isFinite(n)) return false;
  if (spec.kind === "accepted_risk_older_than_days" && !Number.isInteger(n)) return false;
  return (
    (spec.minimum === null || n >= spec.minimum) && (spec.maximum === null || n <= spec.maximum)
  );
}

/** Mirrors the API's checks so the admin sees a problem before saving (the API decides). */
export function ruleValid(rule: PolicyRule, vocabulary: ConditionSpec[]): boolean {
  const e = rule.effect;
  const reopen = e.flag === "reopen";
  const ages = rule.conditions.filter((c) => c.kind === "accepted_risk_older_than_days").length;
  if (!RULE_ID.test(rule.id)) return false;
  if (rule.conditions.length < 1 || rule.conditions.length > MAX_CONDITIONS) return false;
  if (!rule.conditions.every((c) => conditionValid(c, vocabulary))) return false;
  if (!e.min_band && !e.sla_days && !e.flag) return false;
  if (
    e.sla_days !== null &&
    (!Number.isInteger(e.sla_days) || e.sla_days < 1 || e.sla_days > 730)
  ) {
    return false;
  }
  if (reopen) return ages === 1 && rule.conditions.length === 1 && !e.min_band && !e.sla_days;
  return ages === 0;
}

function useSave<T>() {
  const errorMessage = useErrorMessage();
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  async function send(path: string, body: object): Promise<T | null> {
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      const out = await apiFetch<T>(path, { method: "PUT", body });
      setSaved(true);
      router.refresh();
      return out;
    } catch (err) {
      setError(errorMessage(err));
      return null;
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, saved, send };
}

function Status({ saved, error }: { saved: boolean; error: string | null }) {
  const t = useTranslations("adminCenter.risk");
  return (
    <>
      {saved ? <p role="status">{t("saved")}</p> : null}
      {error ? (
        <p role="alert" className="text-sm text-red-800 dark:text-red-200">
          {error}
        </p>
      ) : null}
    </>
  );
}

function ConditionEditor({
  idPrefix,
  condition,
  vocabulary,
  disabled,
  onChange,
  onRemove,
}: {
  idPrefix: string;
  condition: PolicyCondition;
  vocabulary: ConditionSpec[];
  disabled: boolean;
  onChange: (c: PolicyCondition) => void;
  onRemove: (() => void) | null;
}) {
  const t = useTranslations("adminCenter.risk");
  const tSev = useTranslations("severity");
  const spec = specOf(vocabulary, condition.kind);
  const choiceLabel = (v: string) =>
    spec?.kind === "severity_at_least"
      ? tSev(v as Severity)
      : spec?.kind === "asset_criticality_at_least"
        ? t(`criticality.${v as Criticality}`)
        : v;
  return (
    <div className="flex flex-wrap items-end gap-2">
      <div>
        <label htmlFor={`${idPrefix}-kind`} className="gh-label">
          {t("kindLabel")}
        </label>
        <select
          id={`${idPrefix}-kind`}
          className="gh-input min-h-9 py-1"
          value={condition.kind}
          disabled={disabled}
          onChange={(e) =>
            onChange({
              kind: e.target.value,
              value: defaultValue(specOf(vocabulary, e.target.value)),
            })
          }
        >
          {vocabulary.map((v) => (
            <option key={v.kind} value={v.kind}>
              {t.has(`conditionKind.${v.kind}`) ? t(`conditionKind.${v.kind}`) : v.kind}
            </option>
          ))}
        </select>
      </div>
      {spec && spec.value_type !== "none" ? (
        <div>
          <label htmlFor={`${idPrefix}-value`} className="gh-label">
            {t("valueLabel")}
          </label>
          {spec.value_type === "choice" ? (
            <select
              id={`${idPrefix}-value`}
              className="gh-input min-h-9 py-1"
              value={condition.value ?? ""}
              disabled={disabled}
              onChange={(e) => onChange({ ...condition, value: e.target.value })}
            >
              {spec.choices.map((c) => (
                <option key={c} value={c}>
                  {choiceLabel(c)}
                </option>
              ))}
            </select>
          ) : (
            <input
              id={`${idPrefix}-value`}
              type="number"
              inputMode="decimal"
              className="gh-input min-h-9 w-28 py-1"
              min={spec.minimum ?? undefined}
              max={spec.maximum ?? undefined}
              step={spec.kind === "epss_percentile_at_least" ? 0.01 : 1}
              value={condition.value ?? ""}
              disabled={disabled}
              aria-invalid={!conditionValid(condition, vocabulary)}
              onChange={(e) => onChange({ ...condition, value: e.target.value })}
            />
          )}
        </div>
      ) : null}
      {onRemove ? (
        <Button variant="ghost" size="sm" disabled={disabled} onClick={onRemove}>
          {t("removeCondition")}
        </Button>
      ) : null}
    </div>
  );
}

function RuleEditor({
  rule,
  index,
  vocabulary,
  disabled,
  onChange,
  onRemove,
}: {
  rule: PolicyRule;
  index: number;
  vocabulary: ConditionSpec[];
  disabled: boolean;
  onChange: (r: PolicyRule) => void;
  onRemove: () => void;
}) {
  const t = useTranslations("adminCenter.risk");
  const conditionText = useConditionText();
  const effectText = useEffectText();
  const id = `rule-${index}`;
  const valid = ruleValid(rule, vocabulary);
  const setCondition = (i: number, c: PolicyCondition) =>
    onChange({ ...rule, conditions: rule.conditions.map((x, j) => (j === i ? c : x)) });
  return (
    <li className="space-y-3 py-4 first:pt-0 last:pb-0" data-rule={rule.id}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="inline-flex min-h-11 items-center gap-3 text-sm font-medium">
          <input
            type="checkbox"
            role="switch"
            className="h-5 w-5"
            checked={rule.enabled}
            aria-checked={rule.enabled}
            disabled={disabled}
            onChange={(e) => onChange({ ...rule, enabled: e.target.checked })}
          />
          <span>
            {t("ruleEnabled")}: <span className="font-mono">{rule.id || "-"}</span>
          </span>
        </label>
        <Button variant="ghost" size="sm" disabled={disabled} onClick={onRemove}>
          {t("removeRule")}
        </Button>
      </div>
      <p className="gh-muted text-xs">
        {rule.conditions.map(conditionText).join(" + ")} → {effectText(rule.effect)}
      </p>
      <div>
        <label htmlFor={`${id}-id`} className="gh-label">
          {t("ruleId")}
        </label>
        <input
          id={`${id}-id`}
          className="gh-input min-h-9 w-64 py-1 font-mono"
          value={rule.id}
          maxLength={48}
          disabled={disabled}
          aria-invalid={!RULE_ID.test(rule.id)}
          onChange={(e) => onChange({ ...rule, id: e.target.value })}
        />
      </div>
      <fieldset className="space-y-2">
        <legend className="gh-label">{t("conditions")}</legend>
        {rule.conditions.map((c, i) => (
          <ConditionEditor
            key={i}
            idPrefix={`${id}-c${i}`}
            condition={c}
            vocabulary={vocabulary}
            disabled={disabled}
            onChange={(next) => setCondition(i, next)}
            onRemove={
              rule.conditions.length > 1
                ? () => onChange({ ...rule, conditions: rule.conditions.filter((_, j) => j !== i) })
                : null
            }
          />
        ))}
        {rule.conditions.length < MAX_CONDITIONS ? (
          <Button
            variant="secondary"
            size="sm"
            disabled={disabled}
            onClick={() =>
              onChange({
                ...rule,
                conditions: [...rule.conditions, { kind: "kev_listed", value: null }],
              })
            }
          >
            {t("addCondition")}
          </Button>
        ) : null}
      </fieldset>
      <fieldset className="flex flex-wrap items-end gap-3">
        <legend className="gh-label">{t("effectHeading")}</legend>
        <div>
          <label htmlFor={`${id}-band`} className="gh-label">
            {t("minBand")}
          </label>
          <select
            id={`${id}-band`}
            className="gh-input min-h-9 py-1"
            value={rule.effect.min_band ?? ""}
            disabled={disabled}
            onChange={(e) =>
              onChange({
                ...rule,
                effect: { ...rule.effect, min_band: (e.target.value || null) as Band | null },
              })
            }
          >
            <option value="">{t("none")}</option>
            {BANDS.map((b) => (
              <option key={b} value={b}>
                {b}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor={`${id}-sla`} className="gh-label">
            {t("slaDays")}
          </label>
          <input
            id={`${id}-sla`}
            type="number"
            inputMode="numeric"
            min={1}
            max={730}
            className="gh-input min-h-9 w-24 py-1"
            value={rule.effect.sla_days ?? ""}
            disabled={disabled}
            onChange={(e) =>
              onChange({
                ...rule,
                effect: {
                  ...rule.effect,
                  sla_days: e.target.value ? Number(e.target.value) : null,
                },
              })
            }
          />
        </div>
        <div>
          <label htmlFor={`${id}-flag`} className="gh-label">
            {t("flagLabel")}
          </label>
          <select
            id={`${id}-flag`}
            className="gh-input min-h-9 py-1"
            value={rule.effect.flag ?? ""}
            disabled={disabled}
            onChange={(e) =>
              onChange({
                ...rule,
                effect: {
                  ...rule.effect,
                  flag: (e.target.value || null) as PolicyRule["effect"]["flag"],
                },
              })
            }
          >
            <option value="">{t("none")}</option>
            <option value="escalate">{t("flag.escalate")}</option>
            <option value="reopen">{t("flag.reopen")}</option>
          </select>
        </div>
      </fieldset>
      {!valid ? (
        <p role="alert" className="text-xs text-red-800 dark:text-red-200">
          {t("invalidRule")}
        </p>
      ) : null}
    </li>
  );
}

export function PolicyEditor({
  settings,
  canEdit,
}: {
  settings: Pick<RiskSettings, "policy" | "default_policy" | "vocabulary">;
  canEdit: boolean;
}) {
  const t = useTranslations("adminCenter.risk");
  const [draft, setDraft] = useState<PolicyConfig>(settings.policy);
  const { busy, error, saved, send } = useSave<RiskSettings>();
  const disabled = busy || !canEdit;
  const ids = draft.rules.map((r) => r.id);
  const valid =
    draft.rules.every((r) => ruleValid(r, settings.vocabulary)) && new Set(ids).size === ids.length;

  function newRule(): PolicyRule {
    let n = draft.rules.length + 1;
    while (ids.includes(`custom_rule_${n}`)) n += 1;
    return {
      id: `custom_rule_${n}`,
      conditions: [{ kind: "kev_listed", value: null }],
      effect: { min_band: "P2", sla_days: null, flag: null },
      enabled: true,
    };
  }
  async function save() {
    const out = await send("/admin/risk/policy", draft);
    if (out) setDraft(out.policy);
  }

  return (
    <div className="space-y-4">
      {!canEdit ? <p className="gh-muted text-sm">{t("readOnly")}</p> : null}
      <label className="inline-flex min-h-11 items-center gap-3 text-sm font-medium">
        <input
          type="checkbox"
          className="h-5 w-5"
          checked={draft.accepted_risk_requires_reason}
          disabled={disabled}
          onChange={(e) => setDraft({ ...draft, accepted_risk_requires_reason: e.target.checked })}
        />
        {t("requiresReason")}
      </label>
      <ul className="divide-y divide-slate-200 dark:divide-navy-800">
        {draft.rules.map((rule, i) => (
          <RuleEditor
            key={i}
            index={i}
            rule={rule}
            vocabulary={settings.vocabulary}
            disabled={disabled}
            onChange={(r) =>
              setDraft({ ...draft, rules: draft.rules.map((x, j) => (j === i ? r : x)) })
            }
            onRemove={() => setDraft({ ...draft, rules: draft.rules.filter((_, j) => j !== i) })}
          />
        ))}
      </ul>
      <div className="flex flex-wrap gap-2">
        {draft.rules.length < MAX_RULES ? (
          <Button
            variant="secondary"
            size="sm"
            disabled={disabled}
            onClick={() => setDraft({ ...draft, rules: [...draft.rules, newRule()] })}
          >
            {t("addRule")}
          </Button>
        ) : null}
        <Button
          variant="secondary"
          size="sm"
          disabled={disabled}
          onClick={() => setDraft(settings.default_policy)}
        >
          {t("resetDefaults")}
        </Button>
        <Button
          variant="primary"
          size="sm"
          disabled={disabled || !valid}
          onClick={() => void save()}
        >
          {t("savePolicy")}
        </Button>
      </div>
      <Status saved={saved} error={error} />
    </div>
  );
}

export function SlaEditor({
  sla,
  defaults,
  canEdit,
}: {
  sla: SlaTargets;
  defaults: SlaTargets;
  canEdit: boolean;
}) {
  const t = useTranslations("adminCenter.risk");
  const [draft, setDraft] = useState<Record<Band, string>>({
    P1: String(sla.P1),
    P2: String(sla.P2),
    P3: String(sla.P3),
    P4: String(sla.P4),
  });
  const { busy, error, saved, send } = useSave<RiskSettings>();
  const nums = BANDS.map((b) => Number(draft[b]));
  const valid =
    nums.every((n) => Number.isInteger(n) && n >= 1 && n <= 730) &&
    nums.every((n, i) => i === 0 || nums[i - 1]! <= n);
  const disabled = busy || !canEdit;
  return (
    <div className="space-y-3">
      {!canEdit ? <p className="gh-muted text-sm">{t("readOnly")}</p> : null}
      <div className="flex flex-wrap items-end gap-3">
        {BANDS.map((b) => (
          <div key={b}>
            <label htmlFor={`sla-${b}`} className="gh-label">
              {b}
            </label>
            <input
              id={`sla-${b}`}
              type="number"
              inputMode="numeric"
              min={1}
              max={730}
              className="gh-input min-h-9 w-24 py-1"
              value={draft[b]}
              disabled={disabled}
              aria-describedby="sla-order"
              onChange={(e) => setDraft({ ...draft, [b]: e.target.value })}
            />
            <span className="gh-muted block text-xs">{defaults[b]}</span>
          </div>
        ))}
      </div>
      <p
        id="sla-order"
        className={valid ? "gh-muted text-xs" : "text-xs text-red-800 dark:text-red-200"}
      >
        {t("slaOrder")}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={disabled}
          onClick={() =>
            setDraft({
              P1: String(defaults.P1),
              P2: String(defaults.P2),
              P3: String(defaults.P3),
              P4: String(defaults.P4),
            })
          }
        >
          {t("resetDefaults")}
        </Button>
        <Button
          variant="primary"
          size="sm"
          disabled={disabled || !valid}
          onClick={() =>
            void send("/admin/risk/sla", { P1: nums[0], P2: nums[1], P3: nums[2], P4: nums[3] })
          }
        >
          {t("saveSla")}
        </Button>
      </div>
      <Status saved={saved} error={error} />
    </div>
  );
}

export function CriticalitySelect({ asset, canEdit }: { asset: AssetView; canEdit: boolean }) {
  const t = useTranslations("adminCenter.risk");
  const [value, setValue] = useState<Criticality>(asset.asset_criticality);
  const { busy, error, saved, send } = useSave<AssetView>();
  const id = `crit-${asset.project_id.slice(0, 8)}`;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <label htmlFor={id} className="sr-only">
        {t("criticalityLabel", { name: asset.name })}
      </label>
      <select
        id={id}
        className="gh-input min-h-9 py-1"
        value={value}
        disabled={busy || !canEdit}
        onChange={(e) => setValue(e.target.value as Criticality)}
      >
        {CRITICALITIES.map((c) => (
          <option key={c} value={c}>
            {t(`criticality.${c}`)}
          </option>
        ))}
      </select>
      {canEdit ? (
        <Button
          variant="secondary"
          size="sm"
          disabled={busy || value === asset.asset_criticality}
          onClick={() =>
            void send(`/admin/projects/${encodeURIComponent(asset.project_id)}/criticality`, {
              criticality: value,
            })
          }
        >
          {t("saveCriticality")}
        </Button>
      ) : null}
      <Status saved={saved} error={error} />
    </div>
  );
}
