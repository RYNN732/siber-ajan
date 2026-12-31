# Linux ve Windows Yetki Yükseltme (Privilege Escalation) Analiz ve Denetim Kontrol Listesi

- **Kategori:** `methodology`
- **Kural ID:** `KB-PRIVESC-CHECKLIST`
- **Kapsam:** Linux ve Windows sistemlerde yerel yetki yükseltme risk yüzeylerinin salt okunur denetimi ve sertleştirme doğrulaması.

## 1. Linux Yetki Yükseltme Denetim Kontrol Listesi

### SUID / SGID İkili Dosyaları
- Sistemde SUID (`4000`) ve SGID (`2000`) biti taşıyan dosyaları standart dağıtım taban çizgisiyle karşılaştırın.
- Yorumlayıcılar, metin düzenleyiciler, arşivleyiciler veya özel derlenmiş ikililer üzerinde gereksiz SUID/SGID yetkisi bulunmadığını doğrulayın; gereksiz bitleri kaldırın.

### `sudo` Yetkileri (`sudo -l` ve `/etc/sudoers`)
- `NOPASSWD: ALL`, wildcard (`*`) içeren komut kuralları ve ayrıcalıklı yorumlayıcı/editör izinleri açısından `/etc/sudoers` ve `/etc/sudoers.d/` dosyalarını inceleyin.
- `env_keep` (ör. `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PYTHONPATH`) yapılandırmalarının güvenli varsayılan (`env_reset`) ile korunduğunu doğrulayın.

### Zamanlanmış Görevler (`cron` ve `systemd` Timers)
- `/etc/crontab`, `/etc/cron.d/`, `/etc/cron.*` ve `systemd` timer birimlerinin çalıştırdığı betiklerin sahipliğini ve yazma izinlerini denetleyin.
- Root tarafından çalıştırılan görevlerin `/tmp`, `/var/tmp` gibi herkesin yazabileceği dizinlere veya göreceli `PATH` bağımlılıklarına dayanmadığını doğrulayın.

### Linux Capabilities
- `getcap` envanterinde `cap_setuid`, `cap_setgid`, `cap_dac_override`, `cap_sys_admin` veya `cap_net_raw` gibi yüksek etkili yeteneklere sahip ikilileri inceleyin ve en az ayrıcalık ilkesine göre daraltın.

### Çekirdek (Kernel) ve Sistem Sertleştirme Durumu
- Çalışan çekirdek sürümünü dağıtım güvenlik bültenleriyle (CVE yama durumu) karşılaştırın.
- `sysctl` ayarlarında ASLR (`kernel.randomize_va_space = 2`), `kernel.yama.ptrace_scope >= 1` ve `kernel.dmesg_restrict = 1` korumasının etkin olduğunu doğrulayın.

### Yazılabilir Yollar (`PATH`) ve Kritik Dosya İzinleri
- `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/systemd/system/` ve servis yapılandırma dosyalarının ayrıcalıksız kullanıcılara yazılabilir olmadığını kontrol edin.
- Sistem ve kullanıcı `PATH` ortam değişkenlerinde geçerli dizin (`.`) veya herkesin yazabileceği dizinlerin bulunmadığını doğrulayın.

## 2. Windows Yetki Yükseltme Denetim Kontrol Listesi

### Token Ayrıcalıkları (`whoami /priv`)
- Standart kullanıcı ve servis hesaplarının token ayrıcalıklarını inceleyin.
- Özellikle `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege` ve `SeTakeOwnershipPrivilege` ayrıcalıklarının gereksiz hesaplara atanmadığını doğrulayın.

### Tırnaksız Servis Yolları (Unquoted Service Paths)
- Boşluk içeren ancak çift tırnak (`"..."`) içine alınmamış tüm Windows servis `ImagePath` kayıtlarını envanterleyin.
- Servis ikililerinin bulunduğu dizinlerde ve üst dizinlerde standart kullanıcıların yazma/değiştirme ACL izni olmadığını doğrulayın; `ImagePath` değerlerini tırnak içine alın.

### Zamanlanmış Görevler (Scheduled Tasks)
- `SYSTEM` veya yönetici bağlamında çalışan zamanlanmış görevlerin tetiklediği yürütülebilir dosyaların, betiklerin ve klasörlerin NTFS ACL izinlerini denetleyin.
- Görev tanımlarında göreceli yol veya ayrıcalıksız kullanıcıların değiştirebileceği çalışma dizinleri kullanılmadığını teyit edin.

### `AlwaysInstallElevated` Kayıt Defteri Politikası
- Hem `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer` hem de `HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer` altındaki `AlwaysInstallElevated` değerlerini kontrol edin.
- Her iki anahtarın da `0` olduğunu veya hiç tanımlanmadığını doğrulayın (ikisinin birden `1` olması standart kullanıcıların yükseltilmiş MSI çalıştırmasına yol açar).

### Ek Windows Sertleştirme Kontrolleri
- UAC (`EnableLUA = 1`), WDigest (`UseLogonCredential = 0`), `AutoAdminLogon = 0` ve Defender Tamper Protection durumlarını doğrulayın.
- Servis hesapları için Grup Yönetimli Servis Hesapları (gMSA) ve en az ayrıcalık modelini uygulayın.
