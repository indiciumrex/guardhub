"use client";
/**
 * The console's data table. Server pages pass already-rendered cells (any ReactNode, including
 * client controls) plus plain values for sorting, searching and filtering, so nothing that
 * matters for data or safety moves into the browser: this only orders and narrows what the page
 * already loaded.
 *
 * - Sortable headers: a button in the header cell, aria-sort on the <th>, an arrow shape.
 * - Empty state: when there are no rows at all, a guiding sentence and the primary action;
 *   when filters hide every row, "Nothing matches" with "Clear filters".
 * - Responsive: the card never widens the page; a wide table scrolls sideways inside the card
 *   (a focusable, labelled region so keyboard users can scroll it).
 */
import { useMemo, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { Button } from "./Button";
import { EmptyState } from "./EmptyState";
import {
  EMPTY_FILTERS,
  SearchFilterBar,
  filterRows,
  type FilterDef,
  type FilterState,
} from "./SearchFilterBar";

export interface Column {
  key: string;
  header: ReactNode;
  /** Sort by `row.sort[key]`. */
  sortable?: boolean;
  /** Render this column as the row header (<th scope="row">). */
  rowHeader?: boolean;
  /** Visually hide the header text (still read by screen readers). */
  hideHeader?: boolean;
  className?: string;
}

export interface DataRow {
  id: string;
  cells: Record<string, ReactNode>;
  sort?: Record<string, string | number | null>;
  search?: string;
  filter?: Record<string, string>;
}

type Dir = "ascending" | "descending";

function compare(a: string | number | null | undefined, b: string | number | null | undefined) {
  const an = a === null || a === undefined || a === "";
  const bn = b === null || b === undefined || b === "";
  if (an || bn) return an === bn ? 0 : an ? 1 : -1; // empty values always last
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

export function sortRows(rows: DataRow[], key: string | null, dir: Dir): DataRow[] {
  if (!key) return rows;
  const sign = dir === "ascending" ? 1 : -1;
  return [...rows].sort((x, y) => {
    const a = x.sort?.[key];
    const b = y.sort?.[key];
    const emptyA = a === null || a === undefined || a === "";
    const emptyB = b === null || b === undefined || b === "";
    if (emptyA || emptyB) return compare(a, b); // empties stay last in both directions
    return sign * compare(a, b);
  });
}

function SortIcon({ dir }: { dir: Dir | null }) {
  const d =
    dir === "ascending"
      ? "M10 5 15 12H5l5-7Z"
      : dir === "descending"
        ? "M10 15 5 8h10l-5 7Z"
        : "M10 3 14 8H6l4-5Zm0 14-4-5h8l-4 5Z";
  return (
    <svg
      viewBox="0 0 20 20"
      className={`h-3.5 w-3.5 shrink-0 ${dir ? "" : "opacity-50"}`}
      aria-hidden="true"
      focusable="false"
    >
      <path fill="currentColor" d={d} />
    </svg>
  );
}

export function DataTable({
  caption,
  columns,
  rows,
  empty,
  search,
  filters,
  defaultSort,
  tableClassName = "",
  framed = true,
}: {
  caption: string;
  columns: Column[];
  rows: DataRow[];
  empty: { title: string; body: string; action?: ReactNode };
  search?: { label: string; placeholder?: string };
  filters?: FilterDef[];
  defaultSort?: { key: string; dir: Dir };
  /** Extra classes for <table>, e.g. a min-width for wide tables ("min-w-[60rem]"). */
  tableClassName?: string;
  /** false inside an existing card: no second border. */
  framed?: boolean;
}) {
  const t = useTranslations("uiKit");
  const [state, setState] = useState<FilterState>(EMPTY_FILTERS);
  const [sort, setSort] = useState<{ key: string | null; dir: Dir }>(
    defaultSort ?? { key: null, dir: "ascending" },
  );
  const visible = useMemo(
    () => sortRows(filterRows(rows, state), sort.key, sort.dir),
    [rows, state, sort],
  );
  const toolbar = Boolean(search || filters?.length) && rows.length > 0;

  function toggleSort(key: string) {
    setSort((s) =>
      s.key === key
        ? { key, dir: s.dir === "ascending" ? "descending" : "ascending" }
        : { key, dir: "ascending" },
    );
  }

  return (
    <div className={framed ? "gh-panel min-w-0" : "min-w-0"}>
      {toolbar ? (
        <div className="border-b border-slate-200 px-4 py-3 dark:border-navy-800">
          <SearchFilterBar
            searchLabel={search?.label ?? t("search")}
            searchPlaceholder={search?.placeholder}
            filters={filters}
            value={state}
            onChange={setState}
            shown={visible.length}
            total={rows.length}
          />
        </div>
      ) : null}
      {rows.length === 0 ? (
        <EmptyState title={empty.title} body={empty.body} action={empty.action} />
      ) : visible.length === 0 ? (
        <EmptyState
          compact
          title={t("noMatchTitle")}
          body={t("noMatchBody")}
          action={
            <Button variant="secondary" size="sm" onClick={() => setState(EMPTY_FILTERS)}>
              {t("clear")}
            </Button>
          }
        />
      ) : (
        <div className="overflow-x-auto" role="region" aria-label={caption} tabIndex={0}>
          <table className={`gh-table-admin ${tableClassName}`}>
            <caption className="sr-only">{caption}</caption>
            <thead>
              <tr>
                {columns.map((c) => {
                  const dir = sort.key === c.key ? sort.dir : null;
                  return (
                    <th
                      key={c.key}
                      scope="col"
                      aria-sort={c.sortable ? (dir ?? "none") : undefined}
                    >
                      {c.sortable ? (
                        <button
                          type="button"
                          onClick={() => toggleSort(c.key)}
                          className="-mx-1 inline-flex items-center gap-1 rounded px-1 uppercase hover:text-navy-950 dark:hover:text-white"
                        >
                          {c.header}
                          <SortIcon dir={dir} />
                        </button>
                      ) : c.hideHeader ? (
                        <span className="sr-only">{c.header}</span>
                      ) : (
                        c.header
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {visible.map((r) => (
                <tr key={r.id}>
                  {columns.map((c) =>
                    c.rowHeader ? (
                      <th key={c.key} scope="row" className={`text-left ${c.className ?? ""}`}>
                        {r.cells[c.key]}
                      </th>
                    ) : (
                      <td key={c.key} className={c.className}>
                        {r.cells[c.key]}
                      </td>
                    ),
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
