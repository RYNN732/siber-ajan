# Ağ Servisleri Hızlı Triage ve Güvenlik Doğrulama Akışı

- **Kategori:** `methodology`
- **Kural ID:** `KB-NETWORK-SERVICE-TRIAGE`
- **Kapsam:** Açık ağ portları ve servis envanteri çıktılarının (SMB, FTP, SSH, SNMP, SMTP, Veritabanları) risk değerlendirmesi, yapılandırma doğrulaması ve savunma triage akışı.

## Genel Triage Prensibi
1. **İş Gereksinimi Doğrulaması:** Açık her port için servisin ilgili ağ bölgesinde gerçekten gerekli olup olmadığını kontrol edin.
2. **Sürüm ve Yama Analizi:** Banner/servis sürüm bilgisini üretici CVE ve yaşam sonu (EOL) listeleriyle eşleştirin.
3. **Kimlik Doğrulama ve Şifreleme:** Anonim erişim, varsayılan parolalar ve şifresiz aktarım (cleartext) risklerini öncelikli olarak işaretleyin.

## 1. SMB — TCP 445
- **Risk Odağı:** Eski protokol (SMBv1), imzasız oturumlar (SMB Signing kapalı), anonim/misafir paylaşım erişimi ve aşırı geniş paylaşım ACL izinleri.
- **Doğrulama Akışı:**
  - SMBv1 protokolünün tamamen devre dışı, SMBv3 şifrelemesinin desteklendiğini doğrulayın.
  - SMB Signing (imzalama) politikasının hem istemci hem sunucu tarafında zorunlu olduğunu kontrol edin.
  - Null session / anonim listeleme ve herkesçe okunabilir/yazılabilir paylaşımların kapatıldığını, 445 portunun dış ağa kapalı olduğunu teyit edin.

## 2. FTP — TCP 21
- **Risk Odağı:** Şifresiz kimlik bilgisi iletimi, anonim erişim (`anonymous`), yazılabilir kök dizinler ve eski FTP sunucu sürümleri.
- **Doğrulama Akışı:**
  - Anonim oturumun kapalı olduğunu ve dosya aktarımları için SFTP (SSH) veya FTPS (TLS) kullanıldığını doğrulayın.
  - Kullanıcıların `chroot` ile kendi dizinlerine hapsedildiğini ve pasif port aralığının güvenlik duvarında sınırlandığını kontrol edin.

## 3. SSH — TCP 22
- **Risk Odağı:** Parola tabanlı kaba kuvvet riski, doğrudan root girişi, zayıf şifre/MAC algoritmaları ve gereksiz port yönlendirme.
- **Doğrulama Akışı:**
  - `PermitRootLogin no`, `PasswordAuthentication no` ve `PermitEmptyPasswords no` ayarlarını doğrulayın.
  - Yalnızca SSH Protocol 2, güncel anahtar değişimi/şifreleme algoritmaları, `AllowUsers`/`AllowGroups` kısıtı ve bastion/VPN üzerinden erişim uygulandığını kontrol edin.

## 4. SNMP — UDP 161 (ve Trap 162)
- **Risk Odağı:** SNMPv1/v2c ile şifresiz topluluk dizeleri (`public`/`private`), yazma yetkili topluluklar (`private` RW) ve kapsamlı sistem/ağ bilgisi ifşası.
- **Doğrulama Akışı:**
  - SNMPv1 ve v2c kullanımının kapatıldığını, SNMPv3 (`authPriv` — SHA-256 + AES) yapılandırmasına geçildiğini doğrulayın.
  - SNMP erişiminin yalnızca yetkili izleme (NMS) IP adresleriyle sınırlandığını kontrol edin.

## 5. SMTP — TCP 25 / 587
- **Risk Odağı:** Açık aktarım (Open Relay), kullanıcı doğrulama komutları (`VRFY`/`EXPN`), şifresiz iletim ve eksik alan adı kimlik doğrulaması.
- **Doğrulama Akışı:**
  - Yetkisiz üçüncü taraflar için mail relay'in kapalı olduğunu doğrulayın.
  - `VRFY` ve `EXPN` komutlarının devre dışı bırakıldığını, `STARTTLS` zorunluluğunu ve SPF/DKIM/DMARC kayıtlarının eksiksiz olduğunu kontrol edin.

## 6. Veritabanı Portları — MySQL (3306), PostgreSQL (5432), MSSQL (1433)
- **Risk Odağı:** Veritabanı portlarının genel/geniş ağa açık olması, varsayılan/boş yönetici hesapları (`root`, `postgres`, `sa`), şifresiz bağlantılar ve aşırı yetkili uygulama hesapları.
- **Doğrulama Akışı:**
  - Veritabanı dinleme adresinin (`bind-address` / `listen_addresses`) yalnızca yerel veya izole uygulama alt ağıyla sınırlandığını doğrulayın.
  - Uzaktan yönetici (`root`/`sa`) girişlerinin kapalı, zorunlu TLS şifrelemesinin aktif ve uygulama kullanıcılarının yalnızca gerekli şema/tablo yetkilerine sahip olduğunu kontrol edin.
  - MSSQL üzerinde gereksiz genişletilmiş prosedürlerin (`xp_cmdshell`), MySQL'de `local_infile` ve `secure_file_priv` kısıtlarının sıkılaştırıldığını teyit edin.
