"use client";
/**
 * Search + filters in one row (wraps on narrow screens): a search input, one select per filter,
 * "Clear filters" while anything is set, and a polite live count ("Showing 3 of 12"). Controlled:
 * the parent owns the state and filters its rows with `filterRows`. Client-side only: it narrows
 * what the page already loaded and never replaces a server-side query.
 */
import { useId } from "react";
import { useTranslations } from "next-intl";
import { Button } from "./Button";

export interface FilterOption {
  value: string;
  label: string;
}

export interface FilterDef {
  key: string;
  label: string;
  options: FilterOption[];
}

export interface FilterState {
  query: string;
  filters: Record<string, string>;
}

export const EMPTY_FILTERS: FilterState = { query: "", filters: {} };

export interface Filterable {
  /** Lower- or mixed-case text the search matches against. */
  search?: string;
  /** This row's value for each filter key. */
  filter?: Record<string, string>;
}

export function isFiltering(state: FilterState): boolean {
  return state.query.trim() !== "" || Object.values(state.filters).some((v) => v !== "");
}

/** Every search word must appear in the row's text; every set filter must equal the row's value. */
export function filterRows<T extends Filterable>(rows: T[], state: FilterState): T[] {
  const terms = state.query.toLowerCase().split(/\s+/).filter(Boolean);
  const set = Object.entries(state.filters).filter(([, v]) => v !== "");
  return rows.filter((r) => {
    const text = (r.search ?? "").toLowerCase();
    if (!terms.every((term) => text.includes(term))) return false;
    return set.every(([k, v]) => r.filter?.[k] === v);
  });
}

export function SearchFilterBar({
  searchLabel,
  searchPlaceholder,
  filters = [],
  value,
  onChange,
  shown,
  total,
}: {
  searchLabel: string;
  searchPlaceholder?: string;
  filters?: FilterDef[];
  value: FilterState;
  onChange: (next: FilterState) => void;
  shown?: number;
  total?: number;
}) {
  const t = useTranslations("uiKit");
  const id = useId();
  const active = isFiltering(value);
  return (
    <div role="search" className="flex flex-wrap items-end gap-3">
      <div className="min-w-[min(100%,14rem)] flex-1">
        <label htmlFor={`${id}-q`} className="gh-label">
          {searchLabel}
        </label>
        <div className="relative">
          <svg
            viewBox="0 0 20 20"
            className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-500 dark:text-slate-400"
            aria-hidden="true"
            focusable="false"
          >
            <path
              fill="currentColor"
              d="M8.5 2a6.5 6.5 0 0 1 5.2 10.4l4 4-1.4 1.4-4-4A6.5 6.5 0 1 1 8.5 2Zm0 2a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z"
            />
          </svg>
          <input
            id={`${id}-q`}
            type="search"
            value={value.query}
            placeholder={searchPlaceholder}
            onChange={(e) => onChange({ ...value, query: e.target.value })}
            className="gh-input pl-9 text-sm"
            autoComplete="off"
            spellCheck={false}
          />
        </div>
      </div>
      {filters.map((f) => (
        <div key={f.key} className="min-w-[min(100%,10rem)]">
          <label htmlFor={`${id}-${f.key}`} className="gh-label">
            {f.label}
          </label>
          <select
            id={`${id}-${f.key}`}
            value={value.filters[f.key] ?? ""}
            onChange={(e) =>
              onChange({ ...value, filters: { ...value.filters, [f.key]: e.target.value } })
            }
            className="gh-input text-sm"
          >
            <option value="">{t("all")}</option>
            {f.options.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </div>
      ))}
      {active ? (
        <Button variant="ghost" size="md" onClick={() => onChange(EMPTY_FILTERS)}>
          {t("clear")}
        </Button>
      ) : null}
      {shown !== undefined && total !== undefined ? (
        <p role="status" aria-live="polite" className="gh-muted ml-auto self-center text-xs">
          {t("showing", { shown, total })}
        </p>
      ) : null}
    </div>
  );
}
