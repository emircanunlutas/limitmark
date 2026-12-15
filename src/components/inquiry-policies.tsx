import { useEffect, useRef, useState, type MouseEvent } from "react";
import { AuthorizationText, PrivacyText } from "./inquiry-policy-text";
import { PublicLink } from "./public-link";

type Policy = "privacy" | "authorization";

export function InquiryPolicies({ hasDraft, ready }: { hasDraft: boolean; ready: boolean }) {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    if (policy && dialog.current && !dialog.current.open) dialog.current.showModal();
  }, [policy]);

  function linkProps(document: Policy) {
    // Keep ordinary navigation for an untouched form. A separate tab protects native
    // edits before hydration, during submission or where modal dialogs are unavailable.
    if (ready && !hasDraft) return {};
    return {
      target: "_blank", rel: "noopener noreferrer",
      "aria-haspopup": ready ? "dialog" as const : undefined,
      onClick(event: MouseEvent<HTMLAnchorElement>) {
        if (!ready || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey ||
            event.shiftKey || event.altKey || typeof HTMLDialogElement === "undefined" || !HTMLDialogElement.prototype.showModal) return;
        event.preventDefault();
        event.currentTarget.focus({ preventScroll: true });
        setPolicy(document);
      },
    };
  }

  return <div className="form-privacy">
    <p className="helper">Paylaştığınız bilgiler, talebinizi değerlendirmek ve sizinle iletişime geçmek için kullanılır. Ayrıntılar için <PublicLink href="/gizlilik" {...linkProps("privacy")}>Gizlilik sayfasını</PublicLink> inceleyin.</p>
    <p className="helper">Talep göndermek test başlatmaz ve test yürütme yetkisi vermez. Nihai hedefler, kapsam, kapsam dışı alanlar, takvim, sınırlar, durdurma koşulları ve açık yetkilendirme testten önce manuel olarak belgelenir. <PublicLink href="/test-yetkilendirmesi" {...linkProps("authorization")}>Test Yetkilendirmesi ve Koşulları</PublicLink>.</p>
    {policy && <dialog className="inquiry-policy" ref={dialog} aria-labelledby="policy-title" onClose={() => setPolicy(null)}>
      <div className="policy-header">
        <h2 id="policy-title">{policy === "privacy" ? "Gizlilik" : "Test Yetkilendirmesi ve Koşulları"}</h2>
        <button className="button button-secondary" type="button" onClick={() => dialog.current?.close()}>Forma dön</button>
      </div>
      <div className="support-page policy-content" role="region" aria-labelledby="policy-title" tabIndex={0}>
        {policy === "privacy" ? <PrivacyText /> : <AuthorizationText />}
      </div>
    </dialog>}
  </div>;
}
