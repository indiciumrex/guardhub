/**
 * Support access pages (docs/admin/support-access.md), server-rendered: the grant table (one
 * customer's or all), the customer's Support tab (request, grants, and the read-only customer
 * view of an active grant the signed-in admin requested), and nothing else. The customer view
 * only reads what the API returns from its support context: the database itself limits it to
 * the grant's customer, while the grant lasts, read-only. Every view is audited by the API.
 */
import Link from "next/link";
import { getFormatter, getLocale, getTranslations } from "next-intl/server";
import { FindingCard } from "@/components/scan/FindingCard";
import { SeverityCounts } from "@/components/scan/SeverityCounts";
import { DataTable } from "@/components/ui/DataTable";
import { ButtonLink } from "@/components/ui/Button";
import { ApiError } from "@/lib/api";
import { serverApiFetch } from "@/lib/api-server";
import { supportTone, type SupportGrant, type SupportProject } from "@/lib/admin-types";
import type { ScanSummary, ScanView } from "@/lib/types";
import { KV, Panel, StatusBadge } from "./Stat";
import { Countdown, RevokeGrant, SupportBanner, SupportRequestForm } from "./SupportAccess";

/** null when the API refuses or is unavailable (the page shows "unavailable"). */
async function read<T>(path: string, query?: Record<string, string>): Promise<T | null> {
  try {
    return await serverApiFetch<T>(path, query ? { query } : {});
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) throw err;
    return null;
  }
}

export function canRevoke(g: SupportGrant, permissions: Set<string>): boolean {
  if (g.status !== "active" && g.status !== "pending") return false;
  return permissions.has("support.approve") || (g.mine && permissions.has("support.request"));
}

export async function SupportGrantTable({
  grants,
  permissions,
  showCustomer,
}: {
  grants: SupportGrant[];
  permissions: Set<string>;
  showCustomer: boolean;
}) {
  const t = await getTranslations("adminCenter.support");
  const format = await getFormatter();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  return (
    <DataTable
      framed={false}
      caption={t("grantsTitle")}
      tableClassName="min-w-[52rem]"
      columns={[
        ...(showCustomer ? [{ key: "customer", header: t("cols.customer"), rowHeader: true }] : []),
        { key: "requested", header: t("cols.requested"), sortable: true, rowHeader: !showCustomer },
        { key: "by", header: t("cols.by") },
        { key: "reason", header: t("cols.reason") },
        { key: "duration", header: t("cols.duration"), className: "tabular-nums" },
        { key: "status", header: t("cols.status") },
        { key: "approver", header: t("cols.approvedBy") },
        { key: "actions", header: t("cols.actions"), hideHeader: true },
      ]}
      rows={grants.map((g) => ({
        id: g.id,
        sort: { requested: g.created_at },
        cells: {
          customer: (
            <Link
              href={`/admin/customers/${encodeURIComponent(g.tenant_id)}?tab=support`}
              className="gh-link text-sm break-all"
            >
              {g.tenant_email ?? g.tenant_id}
            </Link>
          ),
          requested: <span className="text-xs whitespace-nowrap">{when(g.created_at)}</span>,
          by: (
            <span className="text-xs break-all">
              {g.requested_by_email ?? "-"}
              {g.mine ? <span className="gh-muted block">{t("you")}</span> : null}
            </span>
          ),
          reason: <span className="block max-w-xs text-xs break-words">{g.reason}</span>,
          duration: t("minutes", { count: g.duration_minutes }),
          status: (
            <span className="flex flex-col gap-1">
              <StatusBadge tone={supportTone(g.status)}>{t(`status.${g.status}`)}</StatusBadge>
              {g.status === "active" && g.expires_at ? (
                <Countdown expiresAt={g.expires_at} />
              ) : null}
            </span>
          ),
          approver: <span className="text-xs break-all">{g.approved_by_email ?? "-"}</span>,
          actions: (
            <span className="flex flex-wrap gap-2">
              {g.status === "active" && g.mine ? (
                <ButtonLink
                  size="sm"
                  variant="secondary"
                  href={`/admin/customers/${encodeURIComponent(g.tenant_id)}?tab=support&grant=${encodeURIComponent(g.id)}`}
                >
                  {t("openView")}
                </ButtonLink>
              ) : null}
              {canRevoke(g, permissions) ? (
                <RevokeGrant grantId={g.id} pending={g.status === "pending"} />
              ) : null}
            </span>
          ),
        },
      }))}
      empty={{ title: t("emptyTitle"), body: t("emptyBody") }}
    />
  );
}

async function CustomerView({
  grant,
  base,
  projectId,
  scanId,
}: {
  grant: SupportGrant;
  base: string;
  projectId: string | null;
  scanId: string | null;
}) {
  const t = await getTranslations("adminCenter.support.view");
  const tAdmin = await getTranslations("admin");
  const format = await getFormatter();
  const locale = await getLocale();
  const when = (v: string | null) =>
    v
      ? format.dateTime(new Date(v), { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" })
      : "-";
  const g = encodeURIComponent(grant.id);
  const href = (extra: Record<string, string>) =>
    `${base}?${new URLSearchParams({ tab: "support", grant: grant.id, ...extra }).toString()}`;
  const crumbs = (
    <nav aria-label={t("breadcrumb")} className="text-sm">
      <ol className="flex flex-wrap gap-2">
        <li>
          <Link href={href({})} className="gh-link">
            {t("projects")}
          </Link>
        </li>
        {projectId ? (
          <li>
            /{" "}
            <Link href={href({ project: projectId })} className="gh-link">
              {t("scans")}
            </Link>
          </li>
        ) : null}
        {scanId ? <li>/ {t("scan")}</li> : null}
      </ol>
    </nav>
  );

  let body;
  if (scanId) {
    const scan = await read<ScanView>(
      `/admin/support/grants/${g}/scans/${encodeURIComponent(scanId)}`,
      {
        locale,
      },
    );
    body = !scan ? (
      <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
    ) : (
      <>
        <Panel id="support-scan-h" title={scan.target_url} intro={t("scanIntro")}>
          <KV
            rows={[
              { label: t("status"), value: scan.status },
              { label: t("score"), value: scan.score ?? "-" },
              { label: t("finished"), value: when(scan.finished_at) },
            ]}
          />
          <div className="mt-3">
            <SeverityCounts counts={scan.finding_counts} />
          </div>
        </Panel>
        {scan.findings.length === 0 ? (
          <p className="gh-muted text-sm">{t("noFindings")}</p>
        ) : (
          <div className="space-y-4">
            {scan.findings.map((f) => (
              <FindingCard key={f.id} finding={f} />
            ))}
          </div>
        )}
      </>
    );
  } else if (projectId) {
    const scans = await read<ScanSummary[]>(
      `/admin/support/grants/${g}/projects/${encodeURIComponent(projectId)}/scans`,
    );
    body = !scans ? (
      <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
    ) : (
      <Panel id="support-scans-h" title={t("scans")} intro={t("scansIntro")}>
        <DataTable
          framed={false}
          caption={t("scans")}
          columns={[
            { key: "created", header: t("created"), rowHeader: true, sortable: true },
            { key: "status", header: t("status") },
            { key: "score", header: t("score"), className: "tabular-nums" },
            { key: "open", header: t("open"), hideHeader: true },
          ]}
          defaultSort={{ key: "created", dir: "descending" }}
          rows={scans.map((s) => ({
            id: s.id,
            sort: { created: s.created_at },
            cells: {
              created: <span className="text-xs whitespace-nowrap">{when(s.created_at)}</span>,
              status: <span className="text-xs">{s.status}</span>,
              score: s.score ?? "-",
              open: (
                <Link href={href({ project: projectId, scan: s.id })} className="gh-link text-sm">
                  {t("open")}
                </Link>
              ),
            },
          }))}
          empty={{ title: t("noScans"), body: t("noScansBody") }}
        />
      </Panel>
    );
  } else {
    const projects = await read<SupportProject[]>(`/admin/support/grants/${g}/projects`);
    body = !projects ? (
      <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>
    ) : (
      <Panel id="support-projects-h" title={t("projects")} intro={t("projectsIntro")}>
        <DataTable
          framed={false}
          caption={t("projects")}
          columns={[
            { key: "name", header: t("name"), rowHeader: true, sortable: true },
            { key: "target", header: t("target") },
            { key: "last", header: t("lastScan") },
            { key: "open", header: t("open"), hideHeader: true },
          ]}
          rows={projects.map((p) => ({
            id: p.id,
            sort: { name: p.name },
            cells: {
              name: <span className="text-sm font-medium">{p.name}</span>,
              target: <span className="font-mono text-xs break-all">{p.target_url}</span>,
              last: (
                <span className="text-xs">
                  {p.last_scan ? `${when(p.last_scan.created_at)} · ${p.last_scan.status}` : "-"}
                </span>
              ),
              open: (
                <Link href={href({ project: p.id })} className="gh-link text-sm">
                  {t("open")}
                </Link>
              ),
            },
          }))}
          empty={{ title: t("noProjects"), body: t("noProjectsBody") }}
        />
      </Panel>
    );
  }

  return (
    <section aria-labelledby="support-view-h" className="space-y-4">
      <h3 id="support-view-h" className="gh-h3">
        {t("title")}
      </h3>
      <SupportBanner
        expiresAt={grant.expires_at ?? new Date().toISOString()}
        reason={grant.reason}
        customer={grant.tenant_email ?? grant.tenant_id}
      />
      {crumbs}
      {body}
    </section>
  );
}

export async function SupportTab({
  userId,
  permissions,
  grantId,
  projectId,
  scanId,
}: {
  userId: string;
  permissions: Set<string>;
  grantId: string | null;
  projectId: string | null;
  scanId: string | null;
}) {
  const t = await getTranslations("adminCenter.support");
  const tAdmin = await getTranslations("admin");
  const base = `/admin/customers/${encodeURIComponent(userId)}`;
  const grants = await read<SupportGrant[]>(`${base}/support-access`);
  if (!grants) return <p className="gh-muted text-sm">{tAdmin("unavailable")}</p>;
  const mineActive = grants.find((g) => g.mine && g.status === "active") ?? null;
  const open = grantId && mineActive && mineActive.id === grantId ? mineActive : null;

  return (
    <>
      {open ? (
        <CustomerView grant={open} base={base} projectId={projectId} scanId={scanId} />
      ) : null}
      {permissions.has("support.request") && !mineActive ? (
        <Panel id="support-request-h" title={t("request.title")} intro={t("request.intro")}>
          <SupportRequestForm userId={userId} />
        </Panel>
      ) : null}
      {mineActive && !open ? (
        <Panel
          id="support-active-h"
          title={t("activeTitle")}
          intro={t("activeIntro")}
          emphasis="warn"
          actions={
            <ButtonLink
              size="sm"
              variant="primary"
              href={`${base}?tab=support&grant=${encodeURIComponent(mineActive.id)}`}
            >
              {t("openView")}
            </ButtonLink>
          }
        >
          <p className="text-sm">{t("activeBody")}</p>
          {mineActive.expires_at ? <Countdown expiresAt={mineActive.expires_at} /> : null}
        </Panel>
      ) : null}
      {grantId && !open ? (
        <Panel
          id="support-closed-h"
          title={t("view.closedTitle")}
          intro={t("view.closedIntro")}
          emphasis="neutral"
        >
          <p className="text-sm">{t("view.closedBody")}</p>
        </Panel>
      ) : null}
      <Panel id="support-grants-h" title={t("grantsTitle")} intro={t("grantsIntro")}>
        <SupportGrantTable grants={grants} permissions={permissions} showCustomer={false} />
      </Panel>
    </>
  );
}
