import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, within } from "@testing-library/react";
import { renderWithIntl } from "@/test/render-with-intl";
import { Badge, SEVERITY_ORDER, TONES } from "./Badge";
import { DataTable, type DataRow } from "./DataTable";
import { EMPTY_FILTERS, SearchFilterBar, filterRows } from "./SearchFilterBar";

const columns = [
  { key: "name", header: "Name", sortable: true, rowHeader: true },
  { key: "role", header: "Role" },
];

const rows: DataRow[] = [
  {
    id: "1",
    cells: { name: "alice@example.com", role: "Admin" },
    search: "alice@example.com",
    filter: { role: "admin" },
    sort: { name: "alice@example.com" },
  },
  {
    id: "2",
    cells: { name: "bob@example.com", role: "Customer" },
    search: "bob@example.com",
    filter: { role: "user" },
    sort: { name: "bob@example.com" },
  },
  {
    id: "3",
    cells: { name: "carol@example.org", role: "Customer" },
    search: "carol@example.org",
    filter: { role: "user" },
    sort: { name: "carol@example.org" },
  },
];

const empty = {
  title: "No accounts yet",
  body: "Invite an admin above.",
  action: <a href="#invite">Invite an admin</a>,
};

const roleFilter = [
  {
    key: "role",
    label: "Role",
    options: [
      { value: "admin", label: "Admin" },
      { value: "user", label: "Customer" },
    ],
  },
];

describe("DataTable", () => {
  it("shows a guiding empty state with its action instead of an empty table", () => {
    renderWithIntl(
      <DataTable
        caption="Accounts"
        columns={columns}
        rows={[]}
        empty={empty}
        search={{ label: "Search" }}
      />,
    );
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getByText("No accounts yet")).toBeInTheDocument();
    expect(screen.getByText("Invite an admin above.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Invite an admin" })).toHaveAttribute(
      "href",
      "#invite",
    );
    // No search box over nothing.
    expect(screen.queryByRole("searchbox")).not.toBeInTheDocument();
  });

  it("sorts by a sortable header and reports the direction with aria-sort", () => {
    renderWithIntl(<DataTable caption="Accounts" columns={columns} rows={rows} empty={empty} />);
    const header = screen.getByRole("columnheader", { name: /Name/ });
    expect(header).toHaveAttribute("aria-sort", "none");
    fireEvent.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "ascending");
    fireEvent.click(within(header).getByRole("button"));
    expect(header).toHaveAttribute("aria-sort", "descending");
    const first = screen.getAllByRole("rowheader")[0];
    expect(first).toHaveTextContent("carol@example.org");
  });

  it("narrows rows with search and filters, then offers to clear when nothing matches", () => {
    renderWithIntl(
      <DataTable
        caption="Accounts"
        columns={columns}
        rows={rows}
        empty={empty}
        search={{ label: "Search accounts" }}
        filters={roleFilter}
      />,
    );
    expect(screen.getAllByRole("rowheader")).toHaveLength(3);

    fireEvent.change(screen.getByLabelText("Role"), { target: { value: "user" } });
    expect(screen.getAllByRole("rowheader")).toHaveLength(2);
    expect(screen.getByRole("status")).toHaveTextContent("Showing 2 of 3");

    fireEvent.change(screen.getByLabelText("Search accounts"), {
      target: { value: "example.org" },
    });
    expect(screen.getAllByRole("rowheader").map((r) => r.textContent)).toEqual([
      "carol@example.org",
    ]);

    fireEvent.change(screen.getByLabelText("Search accounts"), { target: { value: "nobody" } });
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
    expect(screen.getByText("Nothing matches")).toBeInTheDocument();
    const [clear] = screen.getAllByRole("button", { name: "Clear filters" });
    fireEvent.click(clear as HTMLElement);
    expect(screen.getAllByRole("rowheader")).toHaveLength(3);
  });
});

describe("SearchFilterBar", () => {
  it("filterRows needs every search word and every set filter", () => {
    expect(filterRows(rows, EMPTY_FILTERS)).toHaveLength(3);
    expect(filterRows(rows, { query: "EXAMPLE.COM", filters: {} }).map((r) => r.id)).toEqual([
      "1",
      "2",
    ]);
    expect(filterRows(rows, { query: "example com", filters: { role: "user" } })).toHaveLength(1);
    expect(filterRows(rows, { query: "", filters: { role: "" } })).toHaveLength(3);
  });

  it("is controlled: typing and choosing a filter report the next state", () => {
    const onChange = vi.fn();
    renderWithIntl(
      <SearchFilterBar
        searchLabel="Search"
        filters={roleFilter}
        value={EMPTY_FILTERS}
        onChange={onChange}
      />,
    );
    fireEvent.change(screen.getByLabelText("Search"), { target: { value: "bob" } });
    expect(onChange).toHaveBeenLastCalledWith({ query: "bob", filters: {} });
    fireEvent.change(screen.getByLabelText("Role"), { target: { value: "admin" } });
    expect(onChange).toHaveBeenLastCalledWith({ query: "", filters: { role: "admin" } });
    // Nothing set yet: no "Clear filters".
    expect(screen.queryByRole("button", { name: "Clear filters" })).not.toBeInTheDocument();
  });
});

describe("Badge", () => {
  it("never relies on colour alone: every tone has an icon and words", () => {
    for (const tone of TONES) {
      const { container, unmount } = renderWithIntl(<Badge tone={tone}>{`state ${tone}`}</Badge>);
      const badge = container.querySelector(`[data-tone="${tone}"]`);
      expect(badge).not.toBeNull();
      expect(badge?.querySelector("svg[aria-hidden='true']")).not.toBeNull();
      expect(badge).toHaveTextContent(`state ${tone}`);
      unmount();
    }
  });

  it("severity badges carry a distinct icon and the translated level", () => {
    const shapes = new Set<string>();
    for (const severity of SEVERITY_ORDER) {
      const { container, unmount } = renderWithIntl(<Badge severity={severity} />);
      const badge = container.querySelector(`[data-severity="${severity}"]`);
      const path = badge?.querySelector("svg path")?.getAttribute("d");
      expect(path).toBeTruthy();
      shapes.add(path as string);
      expect(badge?.textContent?.trim()).not.toBe("");
      unmount();
    }
    expect(shapes.size).toBe(SEVERITY_ORDER.length);
    renderWithIntl(<Badge severity="critical" />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
  });
});
