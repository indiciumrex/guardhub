/**
 * Empty state (server- and client-safe): what is missing, one guiding sentence on what to do,
 * and the primary action that does it.
 */
import type { ReactNode } from "react";

export function EmptyState({
  title,
  body,
  action,
  compact = false,
}: {
  title: string;
  body: string;
  action?: ReactNode;
  compact?: boolean;
}) {
  return (
    <div
      className={`flex flex-col items-center text-center ${compact ? "gap-2 px-4 py-6" : "gap-3 px-6 py-10"}`}
      data-empty-state=""
    >
      <svg
        viewBox="0 0 24 24"
        className="h-8 w-8 text-slate-400 dark:text-slate-500"
        aria-hidden="true"
        focusable="false"
      >
        <path
          fill="currentColor"
          d="M4 5a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5Zm2 0v9h3.4l1 2h3.2l1-2H18V5H6Zm12 11h-2.2l-1 2H9.2l-1-2H6v3h12v-3Z"
        />
      </svg>
      <p className="text-base font-semibold">{title}</p>
      <p className="gh-muted max-w-md text-sm">{body}</p>
      {action ? <div className="mt-1 flex flex-wrap justify-center gap-2">{action}</div> : null}
    </div>
  );
}
