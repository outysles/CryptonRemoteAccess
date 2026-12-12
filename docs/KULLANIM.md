# Crypton Remote Access – Kullanım ve güvenlik notları

mRemoteNG benzeri, kişisel kullanım için uzak bağlantı yöneticisi (Windows x64, tek EXE).
Bağlantı bilgileri ve parolalar bu bilgisayarda, ana parolanızla şifrelenmiş tek bir dosyada tutulur.
Bağımsız bir güvenlik denetiminden **geçmemiştir**.

## Desteklenen protokoller (sürüm 1.0)

| Protokol | Nasıl çalışır |
|---|---|
| **RDP** | Uygulama içinde sekmede. Windows'un kendi Uzak Masaüstü istemci bileşeni (`mstscax.dll`, mRemoteNG'nin de kullandığı) kullanılır. NLA/CredSSP açıktır; sunucu sertifikası doğrulanamazsa Windows'un kendi uyarısı gösterilir. Pano/sürücü/yazıcı paylaşımı, yönetici oturumu (`/admin`), renk derinliği, tam ekran, pencere boyutuna uyum. |
| **SSH** | Windows'un yerleşik OpenSSH istemcisi (`ssh.exe`) **ayrı bir terminal penceresinde** açılır. Sunucu anahtarı doğrulaması OpenSSH'ın `known_hosts` mekanizmasıyla yapılır. OpenSSH parolayı komut satırından kabul etmediği için kayıtlı parola bağlanırken **güvenli panoya** kopyalanır (20 sn sonra temizlenir); terminalde sağ tıkla yapıştırın. Özel anahtar dosyası (`-i`) desteklenir. |

Henüz yok: VNC, Telnet, gömülü SSH terminali, HTTP; bağlantıları mRemoteNG/.rdp dosyasından içe aktarma; bağlantı ağacında sürükle-bırak.

## İlk kullanım

1. `CryptonRemoteAccess.exe`'yi çalıştırın, en az 10 karakterlik bir ana parola belirleyin. Unutulursa kurtarma yolu yoktur.
2. **+** ile yeni bağlantı ekleyin: protokol, ad, sunucu (alan adı/IP), port (boş = 3389/22), kullanıcı adı, parola.
3. Bağlanmak için ağaçta **çift tıklayın**, sağ tık → **Bağlan** veya düzenleyicide **Bağlan**.
4. Her oturum ayrı sekmede açılır; sekmeler arasında geçiş bağlantıyı koparmaz.

Kısayollar: **Ctrl+L** kilitle, **Ctrl+F** bağlantı ara.

## Klasörler, sürükle-bırak ve kopyalama

- Bağlantıları bir klasörün üzerine sürükleyip bırakarak o klasöre taşıyın; başka bir bağlantının üst/alt kenarına bırakarak sırasını değiştirin.
- Klasörleri sürükleyin: başka bir klasörün **üst kenarına** bırakırsanız önüne, **alt kenarına** bırakırsanız arkasına, **ortasına** bırakırsanız
  içine (alt klasör olarak) taşınır. Bırakma yeri yeşil çizgi/zeminle gösterilir. Bir klasör kendi alt klasörüne taşınamaz. Sıra kalıcıdır.
- Bağlantıya sağ tık → **Kopyala**: kimlik bilgileri ve tüm ayarlar dahil bir kopya, orijinalin hemen altında oluşturulur ve düzenlemek üzere açılır.

## Kimlik bilgilerini klasörden devralma

Her bağlantıya ayrı ayrı kullanıcı adı/parola girmek zorunda değilsiniz:

1. Bir klasörü seçin, kullanıcı adı / parola / etki alanı girin ve **"Kimlik bilgilerini tüm alt klasör ve bağlantılara uygula"**yı işaretleyin.
2. O klasörün altındaki (tüm alt klasörler dahil) bağlantılar bağlanırken bu bilgileri kullanır. Bağlantı düzenleyicisi hangi klasörden
   devralındığını gösterir.
3. İstisnalar:
   - Bir alt klasörde **"Üst klasörün kimlik bilgilerini kullanma"** seçilirse o klasör ve içindeki her şey üstten devralmaz; her bağlantı kendi
     bilgilerini kullanır (o klasör de "uygula" işaretliyse kendi bilgilerini alt öğelerine uygular).
   - Bir bağlantıda **"Kendi kimlik bilgilerimi kullan"** seçilirse yalnızca o bağlantı kendi bilgilerini kullanır.

Kural: bağlantıdan yukarı doğru çıkılır; "uygula" işaretli ilk klasörün bilgileri kullanılır; yolda "kullanma" işaretli bir klasöre gelinirse
arama durur.

## mRemoteNG'den içe aktarma

Sol üstteki içe aktar simgesi veya karşılama ekranındaki **mRemoteNG'den içe aktar** ile `confCons.xml` dosyasını seçin
(varsayılan konum `%APPDATA%\mRemoteNG\confCons.xml`).

- Klasör yapısı, bağlantılar, açıklamalar, portlar ve RDP seçenekleri (sürücü/yazıcı/pano paylaşımı, konsol oturumu, renk derinliği) aktarılır.
- mRemoteNG'nin kimlik bilgisi devralma ayarları karşılığına çevrilir: kimlik bilgisi olan klasörler "alt öğelere uygula" olur, devralan
  bağlantılar klasörden devralır, kendi bilgisi olan bağlantılar "kendi kimlik bilgilerimi kullan" olur.
- Parolalar mRemoteNG'nin şifrelemesinden çözülür (AES-GCM, mRemoteNG 1.76+; eski sürümler için AES-CBC). mRemoteNG'de özel bir ana
  parola belirlediyseniz sorulur; varsayılan ana parola otomatik denenir. Çözme için mRemoteNG'nin de kullandığı BouncyCastle kütüphanesi kullanılır.
- Her şey "mRemoteNG (tarih)" adlı yeni bir klasöre yerleştirilir; mevcut bağlantılarınıza dokunulmaz.
- VNC, Telnet, HTTP vb. desteklenmeyen protokoller aktarılmaz ve önizlemede raporlanır.
- XML'de DTD/harici varlık çözümleme kapalıdır. Kaynak dosya parolaları mRemoteNG'nin şifrelemesiyle içerir; uygulama onu değiştirmez veya silmez.

## Güvenlik

- Kasa: Argon2id (bu bilgisayarda ölçülen parametreler) + AES-256-GCM, sürümlü ve kimliği doğrulanmış dosya biçimi, atomik kayıt.
  Password Manager ile aynı denetlenebilir çekirdek; dosya imzası farklıdır (`CRYPTRA1`), iki uygulamanın dosyaları karışmaz.
- Dosyada sunucu adları, kullanıcı adları, parolalar, klasörler ve notlar açık metin olarak bulunmaz (testle doğrulanır).
- RDP parolası denetime yalnızca bellekte, betiklenemeyen COM arayüzü (`IMsTscNonScriptable`) üzerinden verilir; diske, `.rdp` dosyasına
  veya Windows Kimlik Bilgisi Yöneticisi'ne yazılmaz.
- SSH: komut kabuk üzerinden çalıştırılmaz; argümanlar tek tek verilir ve `--` ile ayrılır. Sunucu adı ve kullanıcı adı sıkı biçimde
  doğrulanır (boşluk, `;`, `&`, `-` ile başlama vb. reddedilir) — komut/seçenek enjeksiyonuna karşı testli.
- Kilit: Ctrl+L, Windows kilidi, uyku ve hareketsizlik (varsayılan 15 dk, **sistem geneli** boşta kalma süresiyle; RDP içinde çalışırken kilitlenmez).
  Kilitlenince veri anahtarı bellekten silinir, bağlantı listesi ve oturum pencereleri gizlenir.
  Varsayılan olarak **açık oturumlar bağlı kalır** (uzun süren işler kesilmesin); Ayarlar'dan "kilitlenince oturumları sonlandır" seçilebilir.
- Güvenlik olayları (kasa açma denemeleri, oturum başlangıç/bitiş/hata, bağlantı ekleme/silme, yedek) Ayarlar ekranında listelenir;
  parola veya kayıt içeriği yazılmaz.

### Sınırlar

- "Daha hızlı/daha stabil" iddiası yoktur: RDP akışını Windows'un kendi istemcisi yürütür; protokol performansı mstsc ile aynıdır.
  Fark, bağlantı yönetimi, şifreli parola saklama ve sade arayüzdedir.
- RDP oturumu açıkken parola, Microsoft RDP bileşeninin belleğindedir (her RDP istemcisinde olduğu gibi).
- Kasa açıkken bağlantı bilgileri .NET belleğindedir; yönetilen bellekte tam temizlik garanti edilemez.
- Bilgisayarda yönetici yetkili zararlı yazılım varsa (tuş kaydı, ekran görüntüsü, bellek okuma) hiçbir yerel istemci tam koruma sağlayamaz.
- Gerçek bir RDP/SSH sunucusuna başarılı bağlantı bu geliştirme ortamında **test edilmedi** (bkz. aşağıdaki test özeti).

## Yedek

Ayarlar (⚙) → **Şifreli yedeği kaydet…** Yedek, alındığı andaki ana parolayla açılır. Veriler: `%APPDATA%\CryptonRemoteAccess\`.

## Test özeti

Otomatik (29 test): kasa doğru/yanlış parola, değiştirilmiş dosyanın reddi, Password Manager dosyasının kabul edilmemesi, dosyada açık metin
olmaması, parola değişikliği, başarısız kayıtta verinin korunması, host/kullanıcı adı doğrulaması, SSH argüman enjeksiyonu, port kontrolü,
**gerçek RDP bileşeninin oluşturulması ve betiklenemeyen arayüzün vtable sırasının doğrulanması**.

Elle (bu makinede): RDP sekmesi açıldı, bileşen bağlantıyı denedi ve Windows'un hata mesajı sekmede gösterildi (yerel makineye RDP Windows
tarafından engellenir); SSH terminali açıldı ve bağlantı reddi sekmede gösterildi; kilitle/aç sonrası oturum sekmeleri korundu.

**Yapılmadı:** Gerçek bir uzak RDP sunucusunda oturum açma, NLA/sertifika uyarısı, pano/sürücü paylaşımı, tam ekran, çözünürlük uyumu;
gerçek bir SSH sunucusunda oturum. Bunları kendi sunucularınızda deneyip sonuçları bildirin.
