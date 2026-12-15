"use client";

import { PublicLink } from "./public-link";
import Script from "next/script";
import { useActionState, useCallback, useEffect, useRef, useState, useTransition } from "react";
import { submitTestRequest } from "@/app/test-talep-et/actions";
import { useRouter } from "next/navigation";
import { fieldLabels, fieldLimits, getFieldErrors, getRequestValues, readRequestFormData, requestSchema, type FieldErrors, type RequestField, type RequestState } from "@/lib/request-schema";
import { serviceOptions } from "@/lib/services";
import { FormField } from "./form-field";
import { Disclosure } from "./disclosure";
import { postInquiry } from "@/lib/inquiry-transport";
import { submissionTokenField } from "@/lib/submission-token";

const authorityOptions = [
  { value: "owner", label: "Sistem bana / temsil ettiğim kuruluşa ait." },
  { value: "authorized", label: "Sistem sahibinden test için açık yetkim var." },
  { value: "uncertain", label: "Henüz test yetkim yok / yetkimden emin değilim." },
];
const initialState: RequestState = { errors: {} };
const unconfirmedMessage = "Talebinizin alınıp alınmadığını doğrulayamadık. Bu sayfayı açık tutun ve bilgilerinizi değiştirmeden tekrar gönderin.";

export function RequestForm({ initialService, submissionToken: issuedSubmissionToken, turnstile, staging = false }: {
  initialService: string;
  submissionToken: string;
  turnstile: null | { siteKey: string; action: string };
  staging?: boolean;
}) {
  const router = useRouter();
  const [serverState, formAction, serverPending] = useActionState(submitTestRequest, initialState);
  const [clientState, setClientState] = useState<RequestState | null>(null);
  const state = clientState ?? serverState;
  // The submission identity is fixed for the lifetime of this form, so every retry reuses it.
  const [submissionToken] = useState(serverState.submissionToken ?? issuedSubmissionToken);
  const [persisted, setPersisted] = useState(false);
  const [retryDraft, setRetryDraft] = useState<RequestState["values"]>();
  const [retryChanged, setRetryChanged] = useState(false);
  const [values, setValues] = useState(() => ({ name: "", email: "", company: "", service: initialService, system: "", objective: "", environment: "", authority: "", protection: "unknown", provider: "", notes: "", ...serverState.values }));
  const [clientPending, startTransition] = useTransition();
  const pending = clientPending || serverPending;
  const submittingRef = useRef(false);
  const [clientErrors, setClientErrors] = useState<FieldErrors | null>(null);
  const [validationAttempt, setValidationAttempt] = useState(0);
  const summaryRef = useRef<HTMLDivElement>(null);
  const [formReady, setFormReady] = useState(false);
  const hydrateForm = useCallback((form: HTMLFormElement | null) => {
    if (!form) return;
    // Adopt native edits made before hydration. Otherwise the next controlled
    // render replaces those DOM values with the empty initial React state.
    const draft = getRequestValues(readRequestFormData(new FormData(form)));
    setValues((previous) => ({ ...previous, ...draft }));
    setFormReady(true);
  }, []);
  const errors = clientErrors ?? state.errors;
  const hasErrors = Object.keys(errors).length > 0;

  useEffect(() => {
    if (persisted || retryDraft || hasErrors || state.message) summaryRef.current?.focus();
  }, [state, validationAttempt, hasErrors, persisted, retryDraft]);

  useEffect(() => {
    if (!clientState || !turnstile || persisted) return;
    (window as Window & { turnstile?: { reset(): void } }).turnstile?.reset();
  }, [clientState, persisted, turnstile]);

  const update = (field: RequestField, value: string) => setValues((previous) => ({ ...previous, [field]: value }));
  function inputProps(field: RequestField, hasHelper = false) {
    const descriptions = [hasHelper ? `${field}-help` : "", errors[field] ? `${field}-error` : ""].filter(Boolean).join(" ");
    return { id: field, name: field, value: values[field], disabled: pending, "aria-invalid": errors[field] ? true : undefined, "aria-describedby": descriptions || undefined, onChange: (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) => update(field, event.target.value) };
  }
  function focusField(field: string) {
    const element = document.getElementById(field);
    element?.closest("details")?.setAttribute("open", "");
    if (element instanceof HTMLFieldSetElement) element.querySelector("input")?.focus();
    else element?.focus();
  }

  if (persisted) return (
    <div className="confirmation-page" role="status" tabIndex={-1} ref={summaryRef}>
      <h2>Talebinizi aldık.</h2>
      {staging
        ? <p>Sentetik talep geçici test veritabanına kaydedildi. E-posta gönderilmez.</p>
        : <p>Talebinizi inceleyip belirttiğiniz e-posta adresinden sizinle iletişime geçeceğiz.</p>}
      <div className="confirmation-authorization">
        <p>Başvurunuz test başlatmaz veya test zamanı ayırmaz. Testten önce kapsamı birlikte belirleyip açık yetkilendirmeyi belgeleyeceğiz.</p>
      </div>
    </div>
  );

  return (<>
    {turnstile && <Script src="https://challenges.cloudflare.com/turnstile/v0/api.js" strategy="afterInteractive" async defer />}
    <form ref={hydrateForm} className="request-form" action={formAction} noValidate onSubmit={(event) => {
      // Handle hydrated submissions explicitly: React's automatic form reset also
      // runs for returned validation errors, and transport errors must stay inline.
      event.preventDefault();
      if (pending || submittingRef.current) return;
      const data = new FormData(event.currentTarget);
      const raw = readRequestFormData(data);
      // Keep only the visitor's fields. Each retry needs a fresh challenge response.
      const draft = getRequestValues(raw);
      if (retryDraft && (Object.keys(fieldLabels) as RequestField[]).some(field => draft[field] !== retryDraft[field])) {
        setRetryChanged(true);
        setValidationAttempt(attempt => attempt + 1);
        return;
      }
      setRetryChanged(false);
      const result = requestSchema.safeParse(raw);
      if (!result.success) {
        setClientErrors(getFieldErrors(result.error));
        setValidationAttempt((attempt) => attempt + 1);
        return;
      }
      // Hide errors from the previous response while this corrected request is pending.
      setClientErrors({});
      submittingRef.current = true;
      startTransition(async () => {
        try {
          const body = new URLSearchParams();
          for (const [name, value] of data.entries()) {
            if (name.startsWith("$ACTION_")) continue;
            if (typeof value !== "string") throw new Error("files-not-supported");
            body.append(name, value);
          }
          const { status, result: responseBody } = await postInquiry(body);
          if (status === 200 && responseBody.kind === "persisted") {
            setPersisted(true);
            return;
          }
          if (status === 200 && !turnstile && !staging && responseBody.kind === "redirect" && responseBody.location === "/test-talep-et/tesekkurler") {
            router.push(responseBody.location);
            return;
          }
          if (responseBody.kind !== "state" || !responseBody.state?.errors ||
              typeof responseBody.state.errors !== "object" || Array.isArray(responseBody.state.errors)) {
            throw new Error("unconfirmed-response");
          }
          setClientState(responseBody.state);
          setClientErrors(null);
        } catch {
          // A lost response and an explicit persistence uncertainty have the same retry path.
          // A later rejected attempt cannot resolve the earlier outcome.
          setRetryDraft(previous => previous ?? draft);
          setClientState({ errors: {} });
          setClientErrors(null);
        } finally {
          submittingRef.current = false;
        }
      });
    }}>
      <input type="hidden" name={submissionTokenField} value={submissionToken} />
      {(retryDraft || hasErrors || state.message) && <div className="error-summary" tabIndex={-1} ref={summaryRef} role="alert">
        <h2>{retryDraft ? "Gönderim sonucu belirsiz." : hasErrors ? "Lütfen işaretli alanları kontrol edin." : "Talep gönderilemedi."}</h2>
        {retryDraft ? <p>{unconfirmedMessage}</p> : state.message && <p>{state.message}</p>}
        {retryDraft && retryChanged && <>
          <p>Bilgiler değiştiği için tekrar göndermedik. İlk gönderimdeki bilgileri geri yükleyip kontrol edebilirsiniz.</p>
          <button type="button" className="button button-secondary" onClick={() => {
            setValues(previous => ({ ...previous, ...retryDraft }));
            setRetryChanged(false);
            focusField("name");
          }}>İlk gönderimdeki bilgileri geri yükle</button>
        </>}
        {hasErrors && <ul>{(Object.entries(errors) as [RequestField, string][]).map(([field, message]) => <li key={field}><a href={`#${field}`} onClick={(event) => { event.preventDefault(); focusField(field); }}>{fieldLabels[field]}: {message}</a></li>)}</ul>}
      </div>}

      <div className="form-grid">
        <FormField id="name" label={fieldLabels.name} error={errors.name}>
          <input {...inputProps("name")} type="text" required maxLength={fieldLimits.name} autoComplete="name" />
        </FormField>
        <FormField id="email" label={fieldLabels.email} error={errors.email} helper="Talebinizle ilgili iletişim için bu adresi kullanacağız.">
          <input {...inputProps("email", true)} type="email" required maxLength={fieldLimits.email} autoComplete="email" autoCapitalize="none" spellCheck={false} />
        </FormField>
        <FormField id="company" label={fieldLabels.company} optional error={errors.company} full>
          <input {...inputProps("company")} type="text" maxLength={fieldLimits.company} autoComplete="organization" />
        </FormField>
        <FormField id="service" label={fieldLabels.service} error={errors.service} full>
          <select {...inputProps("service")} required>{serviceOptions.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}</select>
        </FormField>
        <FormField id="system" label={fieldLabels.system} error={errors.system} full helper={<>
          <p>Alan adı, IP adresi veya kısa bir açıklama yeterli. Bu bilgi önerilen hedeftir; nihai yetkilendirilmiş kapsam değildir. En fazla 1000 karakter.</p>
          <p>Parola, API anahtarı, özel anahtar, erişim belirteci, yönetici erişim bilgisi veya özel erişim bağlantısı göndermeyin.</p>
        </>}>
          <textarea {...inputProps("system", true)} required maxLength={fieldLimits.system} rows={3} />
        </FormField>
        <FormField id="objective" label={fieldLabels.objective} error={errors.objective} full helper="Cevap aradığınız soruyu kendi kelimelerinizle anlatabilirsiniz. En fazla 2000 karakter.">
          <textarea {...inputProps("objective", true)} required maxLength={fieldLimits.objective} rows={4} />
        </FormField>
        <FormField id="environment" label={fieldLabels.environment} error={errors.environment} full>
          <select {...inputProps("environment")} required>
            <option value="" disabled>Ortam seçin</option>
            <option value="production">Canlı ortam — kullanıcıların eriştiği sistem</option>
            <option value="staging">Test / hazırlık ortamı</option>
            <option value="multiple">Birden fazla ortam</option>
            <option value="unknown">Bilmiyorum</option>
          </select>
        </FormField>
        <fieldset className="form-field field-full" id="authority" role="radiogroup" aria-invalid={errors.authority ? true : undefined} aria-describedby={`authority-help${errors.authority ? " authority-error" : ""}`}>
          <legend>{fieldLabels.authority}</legend>
          <div className="radio-options">{authorityOptions.map((option) => <label className="radio-option" key={option.value}>
            <input type="radio" name="authority" value={option.value} required disabled={pending} checked={values.authority === option.value} onChange={(event) => update("authority", event.target.value)} aria-describedby={errors.authority ? "authority-error" : undefined} />
            <span>{option.label}</span>
          </label>)}</div>
          <p className="helper" id="authority-help">Bu beyan yalnızca yetki durumunuzu anlamak içindir; test yürütme izni değildir.</p>
          {errors.authority && <p className="field-error" id="authority-error">{errors.authority}</p>}
          {values.authority === "uncertain" && <p className="context-note" role="status">Talebinizi yine de gönderebilirsiniz. Yetki durumunu birlikte netleştirebiliriz. Gerekli izinler sağlanıp açık yetkilendirme belgelenmeden test yapılamaz.</p>}
        </fieldset>
      </div>

      <Disclosure className="form-extras" label="Ek bilgi ekle (isteğe bağlı)">
        <FormField id="protection" label={fieldLabels.protection} optional error={errors.protection}>
          <select {...inputProps("protection")}>
            <option value="unknown">Bilmiyorum</option><option value="none">Bildiğim bir koruma yok</option><option value="using">Koruma kullanıyorum</option>
          </select>
        </FormField>
        {values.protection === "using" && <FormField id="provider" label={fieldLabels.provider} optional error={errors.provider}>
          <input {...inputProps("provider")} type="text" maxLength={fieldLimits.provider} />
        </FormField>}
        {values.protection !== "using" && <noscript>
          <FormField id="provider" label={fieldLabels.provider} optional>
            <input id="provider" name="provider" type="text" maxLength={fieldLimits.provider} defaultValue={values.provider} />
          </FormField>
        </noscript>}
        <FormField id="notes" label={fieldLabels.notes} optional error={errors.notes} helper="En fazla 2000 karakter. Gizli erişim bilgileri paylaşmayın.">
          <textarea {...inputProps("notes", true)} maxLength={fieldLimits.notes} rows={4} />
        </FormField>
      </Disclosure>

      <div className="form-privacy">
        <p className="helper">Paylaştığınız bilgiler, talebinizi değerlendirmek ve sizinle iletişime geçmek için kullanılır. Ayrıntılar için <PublicLink href="/gizlilik">Gizlilik sayfasını</PublicLink> inceleyin.</p>
        <p className="helper">Talep göndermek test başlatmaz ve test yürütme yetkisi vermez. Nihai hedefler, kapsam, kapsam dışı alanlar, takvim, sınırlar, durdurma koşulları ve açık yetkilendirme testten önce manuel olarak belgelenir. <PublicLink href="/test-yetkilendirmesi">Test Yetkilendirmesi ve Koşulları</PublicLink>.</p>
      </div>
      {turnstile && <>
        <div className="cf-turnstile" data-sitekey={turnstile.siteKey} data-action={turnstile.action} data-appearance="interaction-only" />
        <noscript><p className="helper">Güvenlik doğrulaması için JavaScript gereklidir. JavaScript&apos;i etkinleştirip sayfayı yenileyin.</p></noscript>
      </>}
      {staging && <noscript><p className="helper">Bu test ortamında talep göndermek için JavaScript gereklidir.</p></noscript>}
      <button className="button button-primary" type="submit" disabled={pending || (staging && !formReady)}>{pending ? "Gönderiliyor…" : "Talebi Gönder"}</button>
      <span className="sr-only" role="status">{pending ? "Talebiniz işleniyor. Lütfen bekleyin." : ""}</span>
    </form>
  </>
  );
}
