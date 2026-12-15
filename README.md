# Crypton Remote Access

> Şifreli kasalı kişisel uzak bağlantı yöneticisi — RDP + SSH, mRemoteNG mantığında, tek EXE.

![Crypton Remote Access](docs/hero.jpg)

**Crypton Remote Access**, bağlantı parolalarını Argon2id + AES-256-GCM ile şifreli kasada tutar; gömülü RDP (mstscax) ve OpenSSH terminali sunar. Tema Crypton Password Manager ile uyumludur. Ağ eşitleme / telemetri yoktur.

## Öne çıkanlar

- Şifreli kasa (Crypton Password Manager ile aynı kripto çekirdeği)
- Gömülü RDP oturumları + SSH
- Port kontrolü, oturum sekmeleri, antrasit/yeşil tema
- Tek dosya self-contained EXE (.NET 10)

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonRemoteAccess.exe
```

Geliştirme verisi: `CRYPTON_RA_DATA_DIR`. Kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)
