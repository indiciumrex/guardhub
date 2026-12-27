"use client";
/** The header's navigation on small screens: a disclosure button that closes when a link is used. */
import { useId, useState, type ReactNode } from "react";
import { useTranslations } from "next-intl";
import { LandingIcon } from "@/components/marketing/LandingIcon";

export function MobileMenu({ children }: { children: ReactNode }) {
  const t = useTranslations("nav");
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <div
      className="lg:hidden"
      onKeyDown={(e) => {
        if (e.key === "Escape") setOpen(false);
      }}
    >
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        aria-label={t(open ? "closeMenu" : "openMenu")}
        onClick={() => setOpen((v) => !v)}
        className="flex h-11 w-11 items-center justify-center rounded-lg text-slate-700 hover:bg-slate-100 dark:text-slate-100 dark:hover:bg-navy-800"
      >
        <LandingIcon name={open ? "close" : "menu"} />
      </button>
      <div
        id={id}
        hidden={!open}
        onClick={(e) => {
          if ((e.target as HTMLElement).closest("a")) setOpen(false);
        }}
        className="absolute inset-x-0 top-full border-b border-slate-200 bg-white px-4 py-3 shadow-lg dark:border-navy-800 dark:bg-navy-950"
      >
        {children}
      </div>
    </div>
  );
}
