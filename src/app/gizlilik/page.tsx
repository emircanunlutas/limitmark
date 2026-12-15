import { PrivacyText } from "@/components/inquiry-policy-text";
import type { Metadata } from "next";
import { Container } from "@/components/container";
import { ButtonLink } from "@/components/button-link";
import { ContactLink } from "@/components/contact-link";

export const metadata: Metadata = { title: "Gizlilik" };

export default function PrivacyPage() {
  return <div className="page-shell"><Container><article className="support-page">
    <h1>Gizlilik</h1>
    <PrivacyText />
    <ContactLink />
    <ButtonLink href="/test-talep-et" variant="text">Talep Formuna Dön</ButtonLink>
  </article></Container></div>;
}
