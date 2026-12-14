import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import type { ScanSummary } from "@/lib/types";
import { ScanHistory, scanDurationSeconds } from "./ScanHistory";

const push = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ push, refresh: vi.fn() }),
}));

afterEach(() => push.mockReset());

function scan(over: Partial<ScanSummary>): ScanSummary {
  return {
    id: "s1",
    project_id: "p1",
    target_url: "https://example.com",
    status: "done",
    score: 82,
    finding_counts: { critical: 0, high: 1, medium: 2, low: 3, info: 4 },
    created_at: "2026-12-13T21:30:00Z",
    started_at: "2026-12-13T21:30:05Z",
    finished_at: "2026-12-13T21:31:28Z",
    error: null,
    trigger: "manual",
    failed_checks: [],
    ...over,
  };
}

describe("ScanHistory", () => {
  it("shows the date in the viewer's time zone, named in the header", () => {
    renderWithIntl(
      <ScanHistory projectId="p1" scans={[scan({})]} canScan timeZone="Europe/Istanbul" />,
    );
    expect(screen.getByRole("columnheader", { name: "Date (Europe/Istanbul)" })).toBeVisible();
    // 21:30 UTC is 00:30 the next day in Istanbul (UTC+3)
    expect(document.querySelector("time")).toHaveTextContent(/Dec 14, 2026.*12:30/);
  });

  it("shows score, severity counts, status and duration per row, newest first as given", () => {
    renderWithIntl(
      <ScanHistory
        projectId="p1"
        canScan
        timeZone="UTC"
        scans={[
          scan({ id: "new" }),
          scan({ id: "old", score: null, status: "running", finished_at: null }),
        ]}
      />,
    );
    const rows = within(screen.getByRole("table")).getAllByRole("row").slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("82");
    expect(rows[0]).toHaveTextContent("1 min 23 s");
    expect(rows[0]).toHaveTextContent("Done");
    expect(
      within(rows[0]!)
        .getAllByRole("listitem")
        .map((li) => li.textContent),
    ).toEqual([
      expect.stringContaining("0"),
      expect.stringContaining("1"),
      expect.stringContaining("2"),
      expect.stringContaining("3"),
      expect.stringContaining("4"),
    ]);
    expect(rows[1]).toHaveTextContent("–");
  });

  it("opens the report when a row is clicked; links keep their own target", () => {
    renderWithIntl(<ScanHistory projectId="p1" scans={[scan({})]} canScan timeZone="UTC" />);
    const row = within(screen.getByRole("table")).getAllByRole("row")[1]!;
    fireEvent.click(within(row).getByText("82"));
    expect(push).toHaveBeenCalledWith("/account/scans/s1");
    push.mockReset();
    fireEvent.click(within(row).getByRole("link", { name: /View report/ }));
    expect(push).not.toHaveBeenCalled();
    expect(within(row).getByRole("link", { name: /View report/ })).toHaveAttribute(
      "href",
      "/account/scans/s1",
    );
  });

  it("shows an empty state with Scan site, disabled until the site can be scanned", () => {
    renderWithIntl(<ScanHistory projectId="p1" scans={[]} canScan={false} timeZone="UTC" />);
    expect(screen.getByText("No scans yet")).toBeVisible();
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByRole("button", { name: "Scan site" })).toBeDisabled();
  });

  it("speaks Turkish", () => {
    renderWithIntl(<ScanHistory projectId="p1" scans={[]} canScan timeZone="UTC" />, "tr");
    expect(screen.getByText("Henüz tarama yok")).toBeVisible();
    expect(screen.getByRole("button", { name: "Site tara" })).toBeEnabled();
  });

  it("computes duration only for finished scans", () => {
    expect(scanDurationSeconds(scan({}))).toBe(83);
    expect(scanDurationSeconds(scan({ finished_at: null }))).toBeNull();
    expect(scanDurationSeconds(scan({ started_at: null }))).toBeNull();
  });
});
