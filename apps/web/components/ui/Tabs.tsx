/**
 * Link tabs (server- and client-safe): views of the same list (e.g. scan stages), each a real
 * link so the server filter and the browser history keep working. The current tab carries
 * aria-current, a filled background and an underline (not colour alone). On narrow screens the
 * row scrolls sideways inside itself instead of widening the page.
 */
import Link from "next/link";
import type { ReactNode } from "react";

export interface TabItem {
  key: string;
  href: string;
  label: ReactNode;
  count?: number;
}

export function Tabs({
  label,
  items,
  current,
}: {
  label: string;
  items: TabItem[];
  current: string;
}) {
  return (
    <nav aria-label={label} className="-mx-1 overflow-x-auto px-1 py-1">
      <ul className="flex w-max gap-2">
        {items.map((item) => {
          const on = item.key === current;
          return (
            <li key={item.key}>
              <Link
                href={item.href}
                aria-current={on ? "page" : undefined}
                className={on ? "gh-chip gh-chip-current" : "gh-chip"}
              >
                {item.label}
                {item.count !== undefined ? (
                  <span className="text-xs tabular-nums opacity-80">{item.count}</span>
                ) : null}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}
