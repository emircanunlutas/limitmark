export function PrivacyText() {
  return <>
    <p>Bu sayfa, talep sürecindeki temel gizlilik yaklaşımını açıklar. Nihai gizlilik ve kişisel veri aydınlatma metninin yerini tutmaz; hizmet kullanıma açılmadan önce tamamlanacaktır.</p>
    <h2>Talep için paylaşılan bilgiler</h2>
    <p>Formda adınız, e-posta adresiniz, ilgilendiğiniz hizmet, önerilen sistem, öğrenmek istediğiniz konu, ortam ve yetki durumunuz istenir. Kuruluş, koruma bilgisi ve ek notlar isteğe bağlıdır.</p>
    <h2>Kullanım amacı</h2>
    <p>Talep sürecinde bu bilgiler ihtiyacınızı değerlendirmek, uygun kapsamı görüşmek ve sizinle iletişim kurmak için kullanılır. Formdaki hedef ve yetki beyanı test yürütme izni sayılmaz.</p>
    <h2>Gizli erişim bilgisi paylaşmayın</h2>
    <p>Parola, API anahtarı, özel anahtar, erişim belirteci, yönetici erişim bilgisi veya özel erişim bağlantısı göndermeyin. Talebinizde yalnızca değerlendirme için gerekli bilgileri paylaşın.</p>
    <h2>Site ve dış kaynaklar</h2>
    <p>Bu sürümde reklam veya ziyaretçi analiz aracı kullanılmaz. Inter yazı tipini yüklemek için tarayıcınız Google Fonts hizmetine bağlanabilir; bu bağlantıda IP adresiniz ve tarayıcıya ilişkin teknik bilgiler ilgili hizmete iletilebilir. Yazı tipi yüklenmezse sistem yazı tipi kullanılır.</p>
    <h2>Tamamlanacak bilgiler</h2>
    <p>Veri sorumlusu ve iletişim bilgileri, hukuki dayanaklar, saklama süreleri, hizmet sağlayıcılar ve ilgili kişi başvuru yöntemi nihai metinde açıklanacaktır. Bu bilgiler belirlenmeden gerçek müşteri talepleri alınmaya başlanmayacaktır.</p>
  </>;
}

export function AuthorizationText() {
  return <>
    <p>Bu sayfa çalışma ilkelerimizi açıklar; nihai sözleşme veya teste özel yetkilendirme belgesi değildir. Uygulanacak koşullar, testten önce taraflarla ayrıca netleştirilir ve belgelenir.</p>
    <h2>Talep, test izni değildir</h2>
    <p>Form göndermek test başlatmaz, test zamanı ayırmaz ve test yürütme izni vermez. Formdaki yetki seçimi yalnızca ilk değerlendirme içindir. Yetkisinden emin olmayan kişiler de kapsam görüşmesi talep edebilir.</p>
    <h2>Testten önce belgelenecek konular</h2>
    <ul>
      <li>Nihai hedefler ve sistem sahibinin açık test yetkilendirmesi.</li>
      <li>Kapsam, kapsam dışı hedefler ve izin verilen test koşulları.</li>
      <li>Takvim, çalışma sınırları, izleme ve sorumlu iletişim kişileri.</li>
      <li>Durdurma koşulları, durdurma prosedürü ve yeniden değerlendirme süreci.</li>
      <li>Gerekli üçüncü taraf veya altyapı sağlayıcısı izinleri.</li>
    </ul>
    <h2>Yetki ve üçüncü taraf sistemler</h2>
    <p>Yalnızca size ait veya test için açıkça yetkilendirildiğiniz sistemlerde çalışırız. Paylaşımlı altyapı, hosting, CDN veya diğer sağlayıcıların koşulları ayrıca değerlendirilir. Gerekli izinler sağlanmadan test yürütülmez.</p>
    <h2>Manuel ve kontrollü uygulama</h2>
    <p>Testler birlikte kapsamlandırılır ve manuel yürütülür. Web sitesinden test başlatılamaz. Koşullar değişirse kapsam ve izinler yeniden değerlendirilir.</p>
    <h2>Sonuçların sınırları</h2>
    <p>Bulgular yalnızca belgelenen test koşulları için geçerlidir. Her saldırıya dayanıklılık, kusursuz koruma veya tüm koşullarda kesintisiz çalışma garantisi verilmez.</p>
  </>;
}
