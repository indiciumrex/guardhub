/**
 * Choose a new password with the one-time link from the reset e-mail (30 minutes, single use;
 * only its keyed hash is stored). The token is in the address, so no referrer is ever sent.
 */
import type { Metadata } from "next";
import { getTranslations } from "next-intl/server";
import { AuthCard } from "@/components/account/AuthCard";
import { ResetPasswordForm } from "@/components/account/ResetPasswordForm";

export async function generateMetadata(): Promise<Metadata> {
  const t = await getTranslations("passwordReset");
  return { title: t("resetTitle"), robots: { index: false }, referrer: "no-referrer" };
}

export default async function ResetPasswordPage({
  searchParams,
}: {
  searchParams: Promise<{ token?: string | string[] }>;
}) {
  const { token } = await searchParams;
  const t = await getTranslations("passwordReset");
  return (
    <AuthCard title={t("resetTitle")} intro={t("resetIntro")}>
      {typeof token === "string" && token ? (
        <ResetPasswordForm token={token} />
      ) : (
        <p role="alert">{t("noToken")}</p>
      )}
    </AuthCard>
  );
}
