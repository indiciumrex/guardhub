import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type {
  ConditionSpec,
  PolicyRule,
  RiskAssessment,
  RiskSettings,
  AssetView,
} from "@/lib/admin-types";
import { PriorityCell, priorityRank, signed } from "./Risk";
import { CriticalitySelect, PolicyEditor, SlaEditor, ruleValid } from "./RiskEditors";

const router = { push: vi.fn(), refresh: vi.fn() };
vi.mock("next/navigation", () => ({ useRouter: () => router, usePathname: () => "/admin/risk" }));

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  router.refresh.mockReset();
});
afterEach(() => vi.unstubAllGlobals());

function sent(call: number): { url: string; method: string; body: unknown } {
  const [url, init] = fetchMock.mock.calls[call] as [string, RequestInit];
  return {
    url,
    method: init.method ?? "GET",
    body: init.body ? JSON.parse(String(init.body)) : null,
  };
}

const kevRisk: RiskAssessment = {
  score: 72,
  band: "P1",
  engine_band: "P2",
  excluded: false,
  factors: [
    { name: "cvss", value: "indicative", points: 37, reason: "x", params: { cvss: "7.3" } },
    { name: "asset_criticality", value: "medium", points: 0, reason: "x", params: {} },
    { name: "verification", value: "indicative", points: 0, reason: "x", params: {} },
    { name: "exposure", value: "repository", points: 0, reason: "x", params: {} },
    { name: "threat", value: "kev", points: 20, reason: "x", params: {} },
    { name: "threat", value: "epss", points: 10, reason: "x", params: { percentile: "0.97" } },
    { name: "triage", value: "new", points: 0, reason: "x", params: {} },
  ],
  policies: [
    {
      id: "kev_p1",
      conditions: [{ kind: "kev_listed", value: null }],
      min_band: "P1",
      sla_days: null,
      flag: "escalate",
      reasons: ["listed in CISA KEV"],
    },
  ],
  flags: ["escalate"],
  reopened: false,
  effective_triage: "new",
  verification: "indicative",
  exposure: "repository",
  sla: {
    status: "due_soon",
    band: "P1",
    days: 7,
    started_at: "2026-11-24T00:00:00Z",
    due_at: "2026-12-01T00:00:00Z",
    resolved_at: null,
    override_days: null,
    reason: "x",
  },
  duplicates: [
    {
      fingerprint: "dup1",
      check_id: "header_quality",
      finding_key: "k",
      reason: "x",
      params: { cwe: "CWE-693", location: "https://a.example/" },
    },
  ],
  duplicate_of: null,
};

const vocabulary: ConditionSpec[] = [
  { kind: "kev_listed", value_type: "none", choices: [], minimum: null, maximum: null },
  {
    kind: "severity_at_least",
    value_type: "choice",
    choices: ["critical", "high", "medium", "low", "info"],
    minimum: null,
    maximum: null,
  },
  { kind: "epss_percentile_at_least", value_type: "number", choices: [], minimum: 0, maximum: 1 },
  {
    kind: "accepted_risk_older_than_days",
    value_type: "number",
    choices: [],
    minimum: 1,
    maximum: 3650,
  },
];

const kevRule: PolicyRule = {
  id: "kev_p1",
  conditions: [{ kind: "kev_listed", value: null }],
  effect: { min_band: "P1", sla_days: null, flag: "escalate" },
  enabled: true,
};

const settings: Pick<RiskSettings, "policy" | "default_policy" | "vocabulary"> = {
  policy: { rules: [kevRule], accepted_risk_requires_reason: true },
  default_policy: { rules: [kevRule], accepted_risk_requires_reason: true },
  vocabulary,
};

describe("PriorityCell", () => {
  it("shows the band and score, the SLA, duplicates and why, in words", () => {
    renderWithIntl(<PriorityCell risk={kevRisk} />);
    expect(screen.getByText("P1 · 72")).toBeInTheDocument();
    expect(screen.getByText("Due soon")).toBeInTheDocument();
    expect(screen.getByText(/Due Dec 1, 2026/)).toBeInTheDocument();
    expect(screen.getByText("1 duplicate")).toBeInTheDocument();
    expect(screen.getByText("Why this priority")).toBeInTheDocument();
    expect(screen.getByText(/Listed in CISA KEV \(known exploited\)/)).toBeInTheDocument();
    expect(screen.getByText(/EPSS percentile 0.97/)).toBeInTheDocument();
    expect(screen.getByText("+20")).toBeInTheDocument();
    expect(screen.getByText(/at least P1 · Escalate/)).toBeInTheDocument();
    expect(screen.getByText(/a policy rule raised it to P1/)).toBeInTheDocument();
    expect(screen.getByText(/Same weakness \(CWE-693\)/)).toBeInTheDocument();
  });

  it("shows an excluded finding without a band, and is localised", () => {
    renderWithIntl(
      <PriorityCell
        risk={{
          ...kevRisk,
          band: null,
          excluded: true,
          sla: { ...kevRisk.sla, status: "not_applicable", due_at: null },
        }}
      />,
      "tr",
    );
    expect(screen.getByText("Hariç tutuldu")).toBeInTheDocument();
    expect(screen.getByText("SLA yok")).toBeInTheDocument();
    expect(screen.getByText("Bu öncelik neden?")).toBeInTheDocument();
  });

  it("orders P1 first and signs points", () => {
    expect(priorityRank(kevRisk)).toBeLessThan(priorityRank({ ...kevRisk, band: "P2" }));
    expect(priorityRank({ ...kevRisk, score: 90 })).toBeLessThan(priorityRank(kevRisk));
    expect(priorityRank(null)).toBeGreaterThan(priorityRank({ ...kevRisk, band: "P4" }));
    expect([signed(5), signed(-10), signed(0)]).toEqual(["+5", "−10", "0"]);
  });
});

describe("ruleValid", () => {
  it.each([
    [kevRule, true],
    [{ ...kevRule, id: "Bad Id" }, false],
    [{ ...kevRule, conditions: [] }, false],
    [{ ...kevRule, effect: { min_band: null, sla_days: null, flag: null } }, false],
    [{ ...kevRule, effect: { min_band: null, sla_days: 0, flag: null } }, false],
    [{ ...kevRule, conditions: [{ kind: "severity_at_least", value: "huge" }] }, false],
    [{ ...kevRule, conditions: [{ kind: "epss_percentile_at_least", value: "1.5" }] }, false],
    [{ ...kevRule, conditions: [{ kind: "unknown_kind", value: null }] }, false],
    [
      {
        ...kevRule,
        conditions: [{ kind: "accepted_risk_older_than_days", value: "90" }],
        effect: { min_band: null, sla_days: null, flag: "reopen" as const },
      },
      true,
    ],
    [{ ...kevRule, effect: { min_band: null, sla_days: null, flag: "reopen" as const } }, false],
  ])("%#", (rule, ok) => {
    expect(ruleValid(rule as PolicyRule, vocabulary)).toBe(ok);
  });
});

describe("PolicyEditor", () => {
  it("disables a rule and saves the whole policy", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, {
        policy: { rules: [{ ...kevRule, enabled: false }], accepted_risk_requires_reason: true },
      }),
    );
    renderWithIntl(<PolicyEditor settings={settings} canEdit />);
    fireEvent.click(screen.getByRole("switch", { name: /Rule on/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save policy" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(sent(0)).toEqual({
      url: "/api/v1/admin/risk/policy",
      method: "PUT",
      body: { rules: [{ ...kevRule, enabled: false }], accepted_risk_requires_reason: true },
    });
  });

  it("does not offer to save an invalid rule, and is read-only without config.manage", () => {
    const { unmount } = renderWithIntl(<PolicyEditor settings={settings} canEdit />);
    fireEvent.change(screen.getByLabelText("Rule id"), { target: { value: "X" } });
    expect(screen.getByRole("button", { name: "Save policy" })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent("Check this rule");
    unmount();
    renderWithIntl(<PolicyEditor settings={settings} canEdit={false} />);
    expect(screen.getByText("Your console role can view this but not change it.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Save policy" })).toBeDisabled();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("SlaEditor", () => {
  const sla = { P1: 7, P2: 30, P3: 90, P4: 180 };
  it("saves days per band and refuses a decreasing order", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { sla: { ...sla, P1: 3 } }));
    renderWithIntl(<SlaEditor sla={sla} defaults={sla} canEdit />);
    fireEvent.change(screen.getByLabelText("P2"), { target: { value: "5" } });
    expect(screen.getByRole("button", { name: "Save SLA targets" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText("P2"), { target: { value: "30" } });
    fireEvent.change(screen.getByLabelText("P1"), { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: "Save SLA targets" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(sent(0)).toEqual({
      url: "/api/v1/admin/risk/sla",
      method: "PUT",
      body: { P1: 3, P2: 30, P3: 90, P4: 180 },
    });
  });
});

describe("CriticalitySelect", () => {
  const asset: AssetView = {
    project_id: "11111111-2222-3333-4444-555555555555",
    name: "Shop",
    kind: "site",
    target: "https://shop.example",
    owner_email: "o@example.com",
    asset_criticality: "medium",
  };
  it("saves a new criticality", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse(200, { ...asset, asset_criticality: "critical" }));
    renderWithIntl(<CriticalitySelect asset={asset} canEdit />);
    fireEvent.change(screen.getByLabelText("Criticality of Shop"), {
      target: { value: "critical" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(router.refresh).toHaveBeenCalled());
    expect(sent(0)).toEqual({
      url: `/api/v1/admin/projects/${asset.project_id}/criticality`,
      method: "PUT",
      body: { criticality: "critical" },
    });
  });

  it("is read-only without findings.triage", () => {
    renderWithIntl(<CriticalitySelect asset={asset} canEdit={false} />);
    expect(screen.getByLabelText("Criticality of Shop")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });
});
