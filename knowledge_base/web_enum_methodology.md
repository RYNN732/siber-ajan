# Web Keşfi, HTTP Başlık Analizi ve Zafiyet Doğrulama Kontrol Listesi

- **Kategori:** `methodology`
- **Kural ID:** `KB-WEB-ENUM-METHODOLOGY`
- **Kapsam:** Yetkili web uygulaması güvenlik değerlendirmesi, pasif yüzey analizi ve OWASP doğrulama kontrol listesi.

## 1. Web Yüzeyi ve Teknoloji Envanteri
- Uygulamanın yanıt başlıkları, hata sayfaları, statik varlıkları ve API şemaları (`OpenAPI`/`Swagger`, `robots.txt`, `sitemap.xml`) üzerinden kullanılan sunucu, framework ve bileşen sürümlerini envanterleyin.
- Bilinen yaşam sonu (EOL) veya yamalanmamış sunucu/kütüphane sürümlerini öncelikli risk olarak işaretleyin.
- Uygulama giriş noktalarını (query parametreleri, JSON/form gövdeleri, HTTP başlıkları, çerezler, dosya yükleme alanları) haritalayın.

## 2. HTTP Güvenlik Başlıkları ve Çerez Analizi
- **Bilgi İfşası:** `Server`, `X-Powered-By`, `X-AspNet-Version` gibi gereksiz sürüm başlıklarının gizlendiğini kontrol edin.
- **Taşıma ve Tarayıcı Korumaları:**
  - `Strict-Transport-Security` (HSTS) — HTTPS zorunluluğu ve `includeSubDomains`.
  - `Content-Security-Policy` (CSP) — `unsafe-inline` / `unsafe-eval` ve geniş wildcard (`*`) kaynaklarının bulunmaması.
  - `X-Content-Type-Options: nosniff` ve `X-Frame-Options: DENY/SAMEORIGIN` (veya CSP `frame-ancestors`).
  - `Referrer-Policy` ve `Permissions-Policy` yapılandırmaları.
- **CORS ve Çerezler:** `Access-Control-Allow-Origin: *` ile birlikte `Access-Control-Allow-Credentials: true` kombinasyonunun bulunmadığını; oturum çerezlerinin `HttpOnly`, `Secure` ve uygun `SameSite` bayraklarını taşıdığını doğrulayın.

## 3. Dizin, Yedek Dosya ve Yapılandırma İfşası Kontrolü
- Üretim ortamında dizin listelemenin (directory listing) kapalı olduğunu doğrulayın.
- Kaynak kod veya gizli anahtar sızdırabilecek dosyaların (`.env`, `.git/`, `.bak`, `.old`, `.swp`, `config.php~`, veritabanı dump dosyaları, geliştirme/debug uç noktaları) web kök dizininden erişilebilir olmadığını kontrol edin.
- Yönetim panelleri ve iç servis uç noktalarının (`/admin`, `/metrics`, `/actuator`, `/graphql`) ağ segmentasyonu ve güçlü kimlik doğrulama arkasında olduğunu doğrulayın.

## 4. Parametrik Zafiyet Doğrulama Kontrol Listesi

### SQL Injection (SQLi — CWE-89)
- Kullanıcı girdisi alan arama, filtreleme, sıralama (`ORDER BY`) ve kimlik parametrelerinin kod/sorgu katmanında parametreli sorgular (prepared statements) ile işlendiğini doğrulayın.
- Veritabanı hata mesajlarının (stack trace, SQL sözdizimi hataları) istemciye yansıtılmadığını ve veritabanı hesabının en az ayrıcalıkla çalıştığını teyit edin.

### Local File Inclusion / Path Traversal (LFI — CWE-22)
- Dosya adı, şablon veya dil parametresi alan uç noktalarda doğrudan dosya yolu birleştirme yapılmadığını inceleyin.
- Sunucu tarafında sabit izin listesi (allowlist) eşlemesi veya kanonik yol (`realpath` / `Path.resolve().relative_to()`) doğrulaması uygulandığını kontrol edin.

### Server-Side Request Forgery (SSRF — CWE-918)
- Webhook, URL önizleme, PDF oluşturucu veya dış kaynak getiren işlevlerde hedef URL'nin yalnızca izinli şema (`https`) ve alan adlarıyla sınırlandığını doğrulayın.
- DNS çözümlemesi sonrasında loopback (`127.0.0.0/8`, `::1`), özel ağ (`RFC1918`) ve bulut metadata (`169.254.169.254`) adreslerine çıkışın engellendiğini kontrol edin.

### Kimlik Doğrulama & Yetkilendirme Atlatma (Auth Bypass / IDOR — CWE-287 / CWE-639)
- Her korumalı API uç noktasında sunucu taraflı oturum/JWT imza ve süre (`exp`) doğrulaması yapıldığını, `alg: none` veya zayıf sır kabul edilmediğini teyit edin.
- Nesne kimliği içeren isteklerde (yatay/dikey IDOR) yetkili test hesapları arasında sahiplik ve rol (RBAC/ABAC) sınırlarının sunucu tarafında zorunlu tutulduğunu doğrulayın.
- Giriş ve parola sıfırlama uç noktalarında hız sınırlama (rate limiting), hesap kilitleme ve tutarlı hata yanıtları bulunduğunu kontrol edin.
