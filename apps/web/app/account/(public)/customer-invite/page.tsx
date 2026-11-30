/**
 * Set a password with the one-time link an admin created (docs/admin/tenants.md). The link
 * works once and for 72 hours; only its keyed hash is stored. No admin ever sees the password.
 */
import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { AuthCard } from "@/components/account/AuthCard";
import { CustomerInviteForm } from "@/components/account/CustomerInviteForm";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("customerInvite");
  return { title: t("title"), robots: { index: false } };
}

export default async function CustomerInvitePage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  const { token } = await searchParams;
  const t = await getTranslations("customerInvite");
  return (
    <AuthCard title={t("title")} intro={t("intro")}>
      {typeof token === "string" && token ? (
        <CustomerInviteForm token={token} />
      ) : (
        <p role="alert">{t("noToken")}</p>
      )}
    </AuthCard>
  );
}
