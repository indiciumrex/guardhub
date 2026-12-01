/**
 * Risk, policy & SLA (docs/admin/risk-policy-sla.md): the SLA summary per band and status, the
 * open breached and due-soon findings, the policy rules (from a fixed vocabulary) and the SLA days
 * per band, asset criticality per project, and the fixed score weights. Deterministic: everything
 * shown comes from the API's assessment. Admin-only; customers never see it.
 */
import type { Metadata } from "next";
import Link from "next/link";
import { getFormatter, getLocale, getTranslations } from "next-intl/server";
import { HashId, PageHeader, Panel, Section, Stat } from "@/components/admin/Stat";
import { PriorityBadge, SlaBadge, WhyPriority, DuplicatesNote } from "@/components/admin/Risk";
import { CriticalitySelect, PolicyEditor, SlaEditor } from "@/components/admin/RiskEditors";
import { SeverityBadge } from "@/components/scan/SeverityBadge";
import { DataTable } from "@/components/ui/DataTable";
import { serverApiFetch } from "@/lib/api-server";
import { loadProtected } from "@/lib/auth-server";
import {
  BANDS,
  SLA_STATUSES,
  type AssetView,
  type ConsoleMe,
  type RiskSettings,
  type SlaSummary,
} from "@/lib/admin-types";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("adminCenter.risk");
  return { title: t("title") };
}

function settled<T>(result: PromiseSettledResult<T>): T | null {
  return result.status === "fulfilled" ? result.value : null;
}

const MAX_GROUPS = 5000; // apps/api/guardhub_api/risk/service.py MAX_GROUPS

export default async function AdminRiskPage() {
  const locale = await getLocale();
  const [summaryR, settingsR, assetsR, meR] = await loadProtected(() =>
    Promise.allSettled([
      serverApiFetch<SlaSummary>("/admin/risk/summary", { query: { locale } }),
      serverApiFetch<RiskSettings>("/admin/risk/settings"),
      serverApiFetch<AssetView[]>("/admin/risk/assets", { query: { limit: 200 } }),
      serverApiFetch<ConsoleMe>("/admin/me"),
    ]),
  );
  const summary = settled(summaryR);
  const settings = settled(settingsR);
  const assets = settled(assetsR);
  const perms = new Set(settled(meR)?.permissions ?? []);
  const t = await getTranslations("adminCenter.risk");
  const tSla = await getTranslations("adminCenter.risk.sla");
  const tc = await getTranslations("adminCenter.common");
  const tConsole = await getTranslations("adminCenter.console");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  const changed = (at: string | null, by: string | null) =>
    at ? t("lastChanged", { when: when(at), who: by ?? "-" }) : t("usingDefaults");
  const percent = settings?.due_soon_percent ?? 20;

  return (
    <>
      <PageHeader eyebrow={tConsole("eyebrow")} title={t("title")} intro={t("intro")} />

      <Section id="sla-summary-h" title={t("summaryHeading")} intro={t("summaryIntro")}>
        {summary ? (
          <>
            <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <Stat
                label={tSla("status.breached")}
                tone="crit"
                value={BANDS.reduce((n, b) => n + summary.counts.breached[b], 0)}
              />
              <Stat
                label={tSla("status.due_soon")}
                tone="warn"
                value={BANDS.reduce((n, b) => n + summary.counts.due_soon[b], 0)}
              />
              <Stat
                label={tSla("status.on_track")}
                tone="ok"
                value={BANDS.reduce((n, b) => n + summary.counts.on_track[b], 0)}
              />
              <Stat
                label={tSla("status.met")}
                tone="ok"
                value={BANDS.reduce((n, b) => n + summary.counts.met[b], 0)}
              />
            </dl>
            <DataTable
              caption={t("summaryHeading")}
              columns={[
                { key: "band", header: t("colBand"), rowHeader: true },
                { key: "open", header: t("open"), className: "tabular-nums" },
                ...SLA_STATUSES.map((s) => ({
                  key: s,
                  header: tSla(`status.${s}`),
                  className: "tabular-nums",
                })),
              ]}
              rows={BANDS.map((b) => ({
                id: b,
                cells: {
                  band: <span className="font-semibold">{b}</span>,
                  open: summary.by_band[b],
                  ...Object.fromEntries(SLA_STATUSES.map((s) => [s, summary.counts[s][b]])),
                },
              }))}
              empty={{ title: tc("none"), body: "" }}
            />
            <p className="gh-muted text-xs">
              {t("summaryNote", {
                assessed: summary.assessed,
                duplicates: summary.duplicates,
                excluded: summary.excluded,
              })}{" "}
              {summary.capped ? t("capped", { max: MAX_GROUPS }) : null}
            </p>
          </>
        ) : (
          <p className="gh-muted text-sm">{tc("unavailable")}</p>
        )}
      </Section>

      <Section id="urgent-h" title={t("urgentHeading")} intro={t("urgentIntro", { percent })}>
        {summary ? (
          <DataTable
            caption={t("urgentHeading")}
            tableClassName="min-w-[56rem]"
            columns={[
              { key: "priority", header: t("colPriority") },
              { key: "finding", header: t("colFinding"), className: "max-w-md" },
              { key: "sla", header: t("colSla") },
            ]}
            rows={summary.items.map((f) => ({
              id: f.fingerprint,
              cells: {
                priority: (
                  <>
                    <PriorityBadge risk={f.risk} />
                    <DuplicatesNote risk={f.risk} />
                    <WhyPriority risk={f.risk} />
                  </>
                ),
                finding: (
                  <>
                    <SeverityBadge severity={f.severity} />{" "}
                    <span className="font-medium">{f.title}</span>
                    <span className="gh-muted block font-mono text-xs">
                      {f.check_id}/{f.finding_key} · <HashId value={f.fingerprint} />
                    </span>
                    <span className="gh-muted block text-xs break-all">
                      {f.project_name ? `${f.project_name} · ` : ""}
                      {f.location ?? f.target_url}
                    </span>
                    <Link
                      href={`/admin/findings?check_id=${encodeURIComponent(f.check_id)}`}
                      className="gh-link text-xs"
                    >
                      {t("openFindings")}
                    </Link>
                  </>
                ),
                sla: <SlaBadge sla={f.risk.sla} />,
              },
            }))}
            empty={{ title: t("urgentEmpty"), body: "" }}
          />
        ) : (
          <p className="gh-muted text-sm">{tc("unavailable")}</p>
        )}
      </Section>

      {settings ? (
        <>
          <Panel id="policy-h" title={t("policyHeading")} intro={t("policyIntro")}>
            <p className="gh-muted mb-3 text-xs">
              {changed(settings.policy_updated_at, settings.policy_updated_by)}
            </p>
            <PolicyEditor settings={settings} canEdit={perms.has("config.manage")} />
          </Panel>

          <Panel id="sla-h" title={t("slaHeading")} intro={t("slaIntro", { percent })}>
            <p className="gh-muted mb-3 text-xs">
              {changed(settings.sla_updated_at, settings.sla_updated_by)}
            </p>
            <SlaEditor
              sla={settings.sla}
              defaults={settings.default_sla}
              canEdit={perms.has("config.manage")}
            />
          </Panel>
        </>
      ) : (
        <p className="gh-muted text-sm">{tc("unavailable")}</p>
      )}

      <Section id="assets-h" title={t("assetsHeading")} intro={t("assetsIntro")}>
        {assets ? (
          <DataTable
            caption={t("assetsHeading")}
            columns={[
              { key: "project", header: t("colProject"), rowHeader: true, sortable: true },
              { key: "owner", header: t("colOwner"), sortable: true },
              { key: "criticality", header: t("colCriticality"), sortable: true },
            ]}
            rows={assets.map((a) => ({
              id: a.project_id,
              search: [a.name, a.target, a.owner_email ?? ""].join(" "),
              sort: {
                project: a.name,
                owner: a.owner_email ?? "",
                criticality: ["critical", "high", "medium", "low"].indexOf(a.asset_criticality),
              },
              cells: {
                project: (
                  <>
                    <span className="font-medium">{a.name}</span>
                    <span className="gh-muted block text-xs break-all">{a.target}</span>
                  </>
                ),
                owner: <span className="text-xs break-all">{a.owner_email ?? "-"}</span>,
                criticality: <CriticalitySelect asset={a} canEdit={perms.has("findings.triage")} />,
              },
            }))}
            empty={{ title: t("assetsEmpty"), body: "" }}
          />
        ) : (
          <p className="gh-muted text-sm">{tc("unavailable")}</p>
        )}
      </Section>

      {settings ? (
        <Section
          id="weights-h"
          title={t("weightsHeading")}
          intro={t("weightsIntro", {
            p1: settings.band_thresholds.P1 ?? 70,
            p2: settings.band_thresholds.P2 ?? 50,
            p3: settings.band_thresholds.P3 ?? 35,
          })}
        >
          <DataTable
            caption={t("weightsHeading")}
            columns={[
              { key: "factor", header: t("colFactor") },
              { key: "value", header: t("colValue") },
              { key: "points", header: t("colPoints"), className: "tabular-nums" },
            ]}
            rows={settings.weights.map((w, i) => ({
              id: `${w.factor}-${w.value}-${i}`,
              cells: {
                factor: t.has(`factor.${w.factor}`) ? t(`factor.${w.factor}`) : w.factor,
                value: <span className="font-mono text-xs">{w.value}</span>,
                points: <span className="font-mono">{w.points.replace("-", "−")}</span>,
              },
            }))}
            empty={{ title: tc("none"), body: "" }}
          />
        </Section>
      ) : null}
    </>
  );
}
