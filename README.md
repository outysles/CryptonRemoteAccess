<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton Remote Access" width="100%">
</p>

# Crypton Remote Access

> Şifreli kasalı kişisel uzak bağlantı yöneticisi

Crypton Remote Access, bağlantı bilgilerini ve parolalarını Argon2id + AES-256-GCM şifreli yerel kasada tutar; gömülü RDP sekmeleri ve Windows OpenSSH ile bağlanır. mRemoteNG mantığında, tek EXE.

## Öne çıkanlar

- **Şifreli kasa:** Password Manager ile aynı kripto çekirdeği (Argon2id + AES-256-GCM)
- **Gömülü RDP** (mstscax) oturum sekmeleri; CredSSP/NLA açık, parola betiklenemeyen arayüzle verilir
- **SSH:** Windows OpenSSH ayrı terminal penceresinde, kabuk kullanılmadan; özel anahtar desteği; sunucu / kullanıcı adı doğrulaması
- **Klasör ağacı,** sürükle-bırak, bağlantı kopyalama ve klasörden kimlik bilgisi devralma
- **mRemoteNG** `confCons.xml` içe aktarma; şifreli **.cracon** bağlantı paketi dışa/içe aktarma
- **Port kontrolü,** otomatik kilit (Ctrl+L, Windows kilidi, uyku, boşta kalma), hız sınırı ve pano koruması

## Güvenlik ve sınırlar

- Ağ eşitleme ve telemetri yok
- SSH gömülü değildir, ayrı pencerede açılır; `.rdp` dosyası içe aktarma yoktur
- Varsayılan olarak kilitlenince açık oturumlar bağlı kalır (isteğe bağlı sonlandırma ayarı var)
- Bağımsız güvenlik denetiminden geçmemiştir

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonRemoteAccess.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Not

Kişisel ve kurumsal kullanım içindir. Verileriniz bilgisayarınızda kalır.

---

<sub>.NET 10 · WPF · tek EXE · Crypton araç ailesinin bir parçasıdır.</sub>
