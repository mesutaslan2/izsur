# izsur

SSH ve web sunucusu loglarını okuyup saldırı izlerini bulan, bulguları MITRE ATT&CK teknikleriyle
eşleyip raporlayan bir komut satırı aracı. Python 3.12+ ile çalışır, dış bağımlılığı yoktur.

*English: a dependency-free Python CLI that detects brute force, password spraying, post-attack
logins and common web attacks in SSH and Apache/Nginx logs, maps them to MITRE ATT&CK and writes
terminal, JSON and HTML reports.*

![Örnek HTML raporu](docs/rapor.png)

## Kurulum ve kullanım

```bash
pip install .
izsur ornekler/auth.log ornekler/access.log --yil 2026 --html rapor.html --json rapor.json
```

Log türü otomatik tanınır, `.gz` dosyaları doğrudan okunur. Sık kullanılan seçenekler:

| Seçenek | İşlevi |
| --- | --- |
| `--html`, `--json` | Raporu dosyaya yazar |
| `--ayar ornekler/ayar.toml` | Eşikleri ve güvenilir ağları değiştirir |
| `--hata-esigi yuksek` | Bu önemde alarm varsa 1 koduyla çıkar (cron veya CI için) |
| `--yil 2026` | Yıl içermeyen syslog kayıtlarının yılını belirtir |

## Neleri tespit eder?

| Kural | Koşul | ATT&CK |
| --- | --- | --- |
| SSH kaba kuvvet | Bir IP'den 5 dakikada en az 5 hatalı giriş | T1110.001 |
| SSH parola spreyi | Aynı yoğunlukta, çok kullanıcı adı ve kullanıcı başına az deneme | T1110.003 |
| Saldırı sonrası giriş | Saldıran IP'nin 1 saat içinde parola ile girmesi | T1078 |
| Yeni hesap | `useradd` kaydı | T1136.001 |
| Yetkili gruba ekleme | `sudo`, `wheel`, `docker` gibi gruplar | T1098.007 |
| Web istismarı | SQL enjeksiyonu, dizin aşımı, XSS, komut enjeksiyonu, Log4Shell | T1190 |
| Tarama aracı | User-Agent içinde sqlmap, nikto, gobuster vb. | T1595.002 |
| Dizin taraması | 1 dakikada 403/404 dönen en az 20 farklı yol | T1595.003 |

Olaylar birbirine bağlanır: yeni bir hesap tek başına düşük önemdedir, şüpheli bir SSH girişinden
sonra açılmışsa kritik olur.

## Nasıl çalışır?

```
log dosyası -> parsers.py -> olaylar -> detectors.py -> alarmlar -> report.py
                                        signatures.py
```

Öne çıkan tasarım kararları:

- **Log içeriğine güvenilmez.** Kullanıcı adı ve URL'yi saldırgan yazar. Sahte bir
  `from 10.0.0.1 port 1 ssh2` kullanıcı adı kaynak IP'yi değiştiremez, `<script>` içeren bir URL
  HTML raporunda çalışmaz, ANSI kaçış dizileri terminale ulaşmaz.
- **Bir saldırı, bir alarm.** Kayan pencere eşiği aşınca dizi, araya pencere kadar boşluk girene
  dek aynı alarmda toplanır.
- **Yanlış alarm azaltma.** İmzalar ham sorguya değil çözülmüş tekil parametrelere uygulanır.
  `?a=1&id=5` veya `?q=union+select+shoes` alarm üretmez.
- **Atlanan satırlar gizlenmez.** Rapor kaç satırın okunamadığını gösterir.

## Gerçek veriyle deneme

[Loghub](https://github.com/logpai/loghub) OpenSSH örneğindeki 2.000 gerçek satırın tamamı okundu.
24 IP'den gelen 532 hatalı girişten 11 IP için 12 alarm çıktı. Bu alarmlar hatalı girişlerin
506'sını (%95) kapsıyor. Kalan IP'ler eşiğin altında kaldı. Veri etiketli olmadığı için bu sayı
bir doğruluk oranı değildir. Web kuralları yalnızca yapay örneklerle denendi.

`ornekler/` içindeki loglar yapaydır ve `ornekler/uret.py` ile üretilir.

## Sınırlar

- İmza tabanlıdır. Gizlenmiş yükleri ve POST gövdesindeki saldırıları göremez, çünkü erişim
  logları gövdeyi içermez.
- Çok sayıda IP'ye yayılmış veya çok yavaş saldırılar IP bazlı eşiklerin altında kalır.
- Saat dilimi içermeyen syslog kayıtları UTC sayılır.
- Olaylar bellekte tutulur, çok büyük loglar parçalanarak verilmelidir.
- Yalnızca tespit eder, engelleme yapmaz.

## Geliştirme

```bash
pip install -e ".[dev]"
ruff check .
pytest
```

Lisans: [MIT](LICENSE)
