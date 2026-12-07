/**
 * The page title block (server- and client-safe): eyebrow, one h1, an intro kept to a readable
 * line length, and the page's own actions on the right (they wrap below on narrow screens).
 * It sits on the band of the page's area (gh-area-band: the area tint with a 3 px accent edge,
 * from the nearest [data-area]); the text keeps the ink tokens.
 */
import type { ReactNode } from "react";

export function PageHeader({
  eyebrow,
  title,
  intro,
  actions,
}: {
  eyebrow?: string;
  title: ReactNode;
  intro?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="gh-area-band flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        {eyebrow ? <p className="gh-eyebrow">{eyebrow}</p> : null}
        <h1 className="gh-h1 mt-1">{title}</h1>
        {intro ? <p className="gh-muted gh-measure mt-2 text-sm">{intro}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
    </header>
  );
}
