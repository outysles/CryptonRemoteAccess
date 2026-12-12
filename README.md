# Crypton Remote Access

mRemoteNG mantığında, şifreli parola saklayan kişisel uzak bağlantı yöneticisi (C#, WPF, .NET 10 LTS, tek EXE).
Tema ve renkler Crypton Password Manager ile aynıdır. Kullanım ve güvenlik: [docs/KULLANIM.md](docs/KULLANIM.md).

```
src/Crypton.RemoteAccess.Core/   Şifreli kasa (Argon2id + AES-256-GCM, PM ile aynı çekirdek), model, doğrulama, SSH argümanları, port kontrolü
src/CryptonRemoteAccess/         WPF uygulaması
  Sessions/RdpInterop.cs         mstscax ActiveX barındırma ve betiklenemeyen COM arayüzleri
  Sessions/Sessions.cs           RDP (gömülü) ve SSH (OpenSSH terminali) oturumları
  ViewModels/, Views/, Theme/    Arayüz
tests/Crypton.RemoteAccess.Tests xUnit testleri (gerçek RDP bileşeni testi dahil)
assets/                          logo.svg, app.ico, make-icon.ps1
```

Derleme (yalnızca geliştirme makinesinde .NET 10 SDK gerekir):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Çıktı: `dist/CryptonRemoteAccess.exe`. Geliştirme sırasında ayrı veri klasörü: `CRYPTON_RA_DATA_DIR`.
