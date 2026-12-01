/**
 * Priority, policy and SLA of one finding group (docs/admin/risk-policy-sla.md), server- and
 * client-safe:
 * - PriorityBadge: the band (P1-P4) and the 0-100 priority score, or "Excluded";
 * - SlaBadge: the SLA status with its due date;
 * - WhyPriority: an expandable "Why this priority" (<details>, works without JS) with every
 *   factor and its points, the policy rules that fired, and the cross-check duplicates.
 * Badges always carry an icon and words (never colour alone). Everything shown comes from the
 * API's deterministic assessment; nothing is computed or guessed here.
 */
import { useFormatter, useTranslations } from "next-intl";
import { Badge, type Tone } from "@/components/ui/Badge";
import type {
  Band,
  DuplicateRef,
  FiredPolicy,
  PolicyCondition,
  PolicyEffect,
  RiskAssessment,
  RiskFactor,
  SlaStatus,
  SlaView,
} from "@/lib/admin-types";
import type { Severity } from "@/lib/types";

export const BAND_TONE: Record<Band, Tone> = { P1: "crit", P2: "warn", P3: "info", P4: "neutral" };

export const SLA_TONE: Record<SlaStatus, Tone> = {
  breached: "crit",
  due_soon: "warn",
  on_track: "ok",
  met: "ok",
  not_applicable: "neutral",
};

/** "+15", "−10", "0": the sign is always shown (a typographic minus for negatives). */
export function signed(points: number): string {
  if (points > 0) return `+${points}`;
  if (points < 0) return `−${Math.abs(points)}`;
  return "0";
}

/** Sort key: P1 first, then the higher score (excluded last). */
export function priorityRank(risk: RiskAssessment | null | undefined): number {
  if (!risk || risk.band === null) return 10_000;
  return (Number(risk.band.slice(1)) - 1) * 1000 + (100 - risk.score);
}

export function PriorityBadge({ risk }: { risk: RiskAssessment | null | undefined }) {
  const t = useTranslations("adminCenter.risk");
  if (!risk) return null;
  if (risk.band === null) return <Badge tone="neutral">{t("excluded")}</Badge>;
  return (
    <span data-band={risk.band}>
      <Badge tone={BAND_TONE[risk.band]}>
        {t("bandScore", { band: risk.band, score: risk.score })}
      </Badge>
    </span>
  );
}

export function SlaBadge({ sla }: { sla: SlaView | null | undefined }) {
  const t = useTranslations("adminCenter.risk.sla");
  const format = useFormatter();
  if (!sla) return null;
  const date = (v: string) =>
    format.dateTime(new Date(v), { dateStyle: "medium", timeZone: "UTC" });
  return (
    <span className="block space-y-0.5" title={sla.reason}>
      <span data-sla={sla.status}>
        <Badge tone={SLA_TONE[sla.status]}>{t(`status.${sla.status}`)}</Badge>
      </span>
      {sla.resolved_at && sla.status !== "not_applicable" ? (
        <span className="gh-muted block text-xs">
          {t("resolved", { date: date(sla.resolved_at) })}
        </span>
      ) : sla.due_at ? (
        <span className="gh-muted block text-xs">{t("due", { date: date(sla.due_at) })}</span>
      ) : null}
    </span>
  );
}

const SEVERITIES: readonly string[] = ["critical", "high", "medium", "low", "info"];
const CRITS: readonly string[] = ["low", "medium", "high", "critical"];

/** One condition in words, translated (the value from the fixed vocabulary). */
export function useConditionText(): (c: PolicyCondition) => string {
  const t = useTranslations("adminCenter.risk");
  const tSev = useTranslations("severity");
  return (c: PolicyCondition) => {
    const key = `condition.${c.kind}`;
    if (!t.has(key)) return c.kind;
    let value = c.value ?? "";
    if (c.kind === "severity_at_least" && SEVERITIES.includes(value))
      value = tSev(value as Severity);
    if (c.kind === "asset_criticality_at_least" && CRITS.includes(value)) {
      value = t(`criticality.${value as "low"}`);
    }
    return t(key, { value });
  };
}

/** The effect of a rule in words: "at least P1 · SLA 3 days · Escalate". */
export function useEffectText(): (e: PolicyEffect) => string {
  const t = useTranslations("adminCenter.risk");
  return (e: PolicyEffect) =>
    [
      e.min_band ? t("effect.min_band", { band: e.min_band }) : null,
      e.sla_days ? t("effect.sla_days", { days: e.sla_days }) : null,
      e.flag ? t(`flag.${e.flag}`) : null,
    ]
      .filter(Boolean)
      .join(" · ");
}

function FactorRow({ factor }: { factor: RiskFactor }) {
  const t = useTranslations("adminCenter.risk");
  const key =
    factor.name === "asset_criticality"
      ? `criticality.${factor.value}`
      : `value.${factor.name}.${factor.value}`;
  const label = t.has(key) ? t(key, factor.params) : factor.reason;
  return (
    <li
      className="flex items-baseline justify-between gap-3"
      data-factor={`${factor.name}:${factor.value}`}
    >
      <span>
        <span className="font-medium">{t(`factor.${factor.name}`)}</span>
        {": "}
        {label}
      </span>
      <span className="shrink-0 font-mono tabular-nums">{signed(factor.points)}</span>
    </li>
  );
}

function PolicyRow({ policy }: { policy: FiredPolicy }) {
  const conditionText = useConditionText();
  const effectText = useEffectText();
  return (
    <li data-policy={policy.id}>
      <span className="font-mono text-xs">{policy.id}</span>
      {": "}
      {policy.conditions.map(conditionText).join(" + ")} → {effectText(policy)}
    </li>
  );
}

function DuplicateRow({ dup }: { dup: DuplicateRef }) {
  const t = useTranslations("adminCenter.risk");
  return (
    <li>
      <span className="font-mono text-xs">
        {dup.check_id}/{dup.finding_key}
      </span>
      <span className="gh-muted block text-xs break-all">
        {t("duplicateReason", { cwe: dup.params.cwe ?? "", location: dup.params.location ?? "" })}
      </span>
    </li>
  );
}

export function DuplicatesNote({ risk }: { risk: RiskAssessment | null | undefined }) {
  const t = useTranslations("adminCenter.risk");
  if (!risk) return null;
  if (risk.duplicate_of) {
    return (
      <span className="gh-muted block text-xs">
        {t("duplicateOf", {
          primary: `${risk.duplicate_of.check_id}/${risk.duplicate_of.finding_key}`,
        })}
      </span>
    );
  }
  if (risk.duplicates.length) {
    return (
      <span className="block text-xs">
        <Badge tone="info">{t("duplicatesCount", { count: risk.duplicates.length })}</Badge>
      </span>
    );
  }
  return null;
}

export function WhyPriority({ risk }: { risk: RiskAssessment | null | undefined }) {
  const t = useTranslations("adminCenter.risk");
  if (!risk) return null;
  return (
    <details className="mt-1 text-xs">
      <summary className="gh-link cursor-pointer">{t("why")}</summary>
      <div className="mt-2 min-w-64 space-y-3">
        <div>
          <p className="gh-eyebrow">{t("factorsHeading")}</p>
          <ul className="mt-1 space-y-1">
            {risk.factors.map((f, i) => (
              <FactorRow key={`${f.name}-${f.value}-${i}`} factor={f} />
            ))}
          </ul>
          <p className="mt-1 font-medium">{t("total", { score: risk.score })}</p>
          {risk.band && risk.engine_band && risk.band !== risk.engine_band ? (
            <p>{t("raised", { engine: risk.engine_band, band: risk.band })}</p>
          ) : null}
        </div>
        <div>
          <p className="gh-eyebrow">{t("policiesHeading")}</p>
          {risk.policies.length ? (
            <ul className="mt-1 space-y-1">
              {risk.policies.map((p) => (
                <PolicyRow key={p.id} policy={p} />
              ))}
            </ul>
          ) : (
            <p className="gh-muted mt-1">{t("noPolicies")}</p>
          )}
        </div>
        {risk.duplicates.length ? (
          <div>
            <p className="gh-eyebrow">{t("duplicatesHeading")}</p>
            <ul className="mt-1 space-y-1">
              {risk.duplicates.map((d) => (
                <DuplicateRow key={d.fingerprint} dup={d} />
              ))}
            </ul>
          </div>
        ) : null}
        {risk.sla.days !== null ? (
          <p className="gh-muted">
            {t("sla.window", { days: risk.sla.days })}
            {risk.sla.override_days !== null ? ` (${t("sla.tightened")})` : null}
          </p>
        ) : null}
      </div>
    </details>
  );
}

/** Priority column content: badge, SLA, duplicates and the expandable explanation. */
export function PriorityCell({ risk }: { risk: RiskAssessment | null | undefined }) {
  if (!risk) return <span className="gh-muted">-</span>;
  return (
    <>
      <PriorityBadge risk={risk} />
      <span className="mt-1 block">
        <SlaBadge sla={risk.sla} />
      </span>
      <DuplicatesNote risk={risk} />
      <WhyPriority risk={risk} />
    </>
  );
}
