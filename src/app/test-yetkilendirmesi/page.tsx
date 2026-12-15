import { AuthorizationText } from "@/components/inquiry-policy-text";
import type { Metadata } from "next";
import { Container } from "@/components/container";
import { ButtonLink } from "@/components/button-link";

export const metadata: Metadata = { title: "Test Yetkilendirmesi ve Koşulları" };

export default function AuthorizationPage() {
  return <div className="page-shell"><Container><article className="support-page">
    <h1>Test Yetkilendirmesi ve Koşulları</h1>
    <AuthorizationText />
    <ButtonLink href="/test-talep-et" variant="text">Test Kapsamını Görüşelim</ButtonLink>
  </article></Container></div>;
}
