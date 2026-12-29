"""Web saldırısı imzaları.

Kalıplar, URL çözülmüş tekil parametre değerlerine uygulanır. Ham sorguya uygulansaydı
"?a=1&id=5" içindeki "&id" komut enjeksiyonu gibi görünürdü.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote, unquote_plus

from .models import WebEvent


@dataclass(frozen=True)
class Signature:
    rule: str
    title: str
    pattern: re.Pattern[str]
    advice: str


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


SIGNATURES = (
    Signature(
        "WEB-SQLI",
        "SQL enjeksiyonu denemesi",
        _rx(
            # Yalnız "union select" yetmez: "union select shoes" sıradan bir arama olabilir.
            r"\bunion(?:\s|/\*.{0,40}?\*/)+(?:all\s+|distinct\s+)?select\b"
            r".{0,200}?(?:,|\bfrom\b|\bnull\b|\d|\(|@@)"
            r"|['\"]\s*\)?\s*(?:or|and)\s+['\"(]?\w{1,20}['\"]?\s*(?:=|like\b)"
            r"|\b(?:or|and)\s+(\d{1,9})\s*=\s*\1\b"
            r"|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d"
            r"|\bwaitfor\s+delay\b|\binformation_schema\b"
            r"|;\s*(?:drop|truncate)\s+table\b"
        ),
        "Parametreli sorgu kullanın, ilgili uç noktanın veritabanı loglarını inceleyin.",
    ),
    Signature(
        "WEB-TRAVERSAL",
        "Dizin aşımı (path traversal) denemesi",
        _rx(
            r"(?:\.\.[/\\]){2}|^/?\.\.[/\\]|/etc/(?:passwd|shadow)\b"
            r"|\bwin\.ini\b|php://(?:filter|input)"
        ),
        "Dosya yollarını izin listesiyle sınırlayın, yanıt boyutundan sızıntıyı doğrulayın.",
    ),
    Signature(
        "WEB-XSS",
        "Siteler arası betik (XSS) denemesi",
        _rx(r"<\s*script\b|<[^>]{1,200}\bon[a-z]{3,20}\s*=|^\s*javascript:"),
        "Çıktıyı bağlama göre kodlayın ve Content-Security-Policy başlığı ekleyin.",
    ),
    Signature(
        "WEB-CMDI",
        "Komut enjeksiyonu denemesi",
        _rx(
            r"(?:;|\||&|`|\$\()\s*(?:/(?:usr/)?bin/)?"
            r"(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|ping|powershell)(?:\s|$|[;|&`)])"
        ),
        "Kullanıcı girdisini kabuğa vermeyin, sunucuda beklenmeyen süreç arayın.",
    ),
    Signature(
        "WEB-LOG4SHELL",
        "Log4Shell (CVE-2021-44228) denemesi",
        _rx(r"\$\{\s*jndi\s*:|\$\{\s*(?:lower|upper|env|sys|::-)[^}]{0,60}\}"),
        "Log4j sürümünü 2.17.1 veya üstüne çıkarın, dışa giden LDAP/RMI trafiğini kontrol edin.",
    ),
)

SCANNER_UA = _rx(
    r"\b(?:sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|feroxbuster|ffuf|wfuzz"
    r"|nuclei|wpscan|acunetix|nessus|openvas)\b"
)


def _decode(value: str, plus: bool) -> str:
    """İki kez çözer: %252e gibi çift kodlama filtre atlatmak için sık kullanılır."""
    first = unquote_plus(value) if plus else unquote(value)
    return unquote(first)


def decoded_parts(target: str) -> list[str]:
    """İstek hedefini çözülmüş yol ve parametre parçalarına böler."""
    path, _, query = target.partition("?")
    return [_decode(path, plus=False), *(
        _decode(value, plus=True)
        for pair in query.split("&") if pair
        for value in pair.split("=", 1)
    )]  # fmt: skip


def match_signatures(event: WebEvent) -> list[Signature]:
    parts = decoded_parts(event.target)
    headers = [event.user_agent, event.referer]
    hits = []
    for signature in SIGNATURES:
        # Log4Shell yükü çoğunlukla başlıklarda gelir. Diğer imzalar başlıklarda
        # yanlış alarm üretir (User-Agent doğal olarak ";" içerir).
        texts = parts + headers if signature.rule == "WEB-LOG4SHELL" else parts
        if any(signature.pattern.search(text) for text in texts):
            hits.append(signature)
    return hits
