"""Olaylardan alarm üreten kurallar."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Hashable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from .config import Config
from .models import Alert, AuthEvent, Severity, Technique, WebEvent
from .signatures import SCANNER_UA, Signature, match_signatures

GUESSING = Technique("T1110.001", "Password Guessing")
SPRAYING = Technique("T1110.003", "Password Spraying")
VALID_ACCOUNTS = Technique("T1078", "Valid Accounts")
CREATE_ACCOUNT = Technique("T1136.001", "Create Account: Local Account")
GROUP_CHANGE = Technique("T1098.007", "Additional Local or Domain Groups")
EXPLOIT_PUBLIC = Technique("T1190", "Exploit Public-Facing Application")
VULN_SCAN = Technique("T1595.002", "Vulnerability Scanning")
WORDLIST_SCAN = Technique("T1595.003", "Wordlist Scanning")

PRIVILEGED_GROUPS = frozenset({"sudo", "wheel", "root", "admin", "docker", "adm", "shadow"})
PASSWORD_METHODS = frozenset({"password", "keyboard-interactive/pam", "keyboard-interactive"})
MAX_EVIDENCE = 5


@dataclass
class Burst[E: (AuthEvent, WebEvent)]:
    """Eşiği aşan yoğun olay dizisi."""

    events: list[E]
    triggered_at: datetime  # eşiğin aşıldığı an

    @property
    def start(self) -> datetime:
        return self.events[0].time

    @property
    def end(self) -> datetime:
        return self.events[-1].time


def find_bursts[E: (AuthEvent, WebEvent)](
    events: Iterable[E],
    threshold: int,
    window: timedelta,
    distinct: Callable[[E], Hashable] | None = None,
) -> list[Burst[E]]:
    """Kayan pencerede eşiği aşan dizileri bulur.

    Eşik aşıldıktan sonra gelen olaylar, aradaki boşluk pencereyi geçmediği sürece aynı
    diziye eklenir. Böylece bin denemelik tek saldırı bin değil bir alarm üretir.
    `distinct` verilirse olay sayısı yerine farklı değer sayısına bakılır.
    """
    bursts: list[Burst[E]] = []
    recent: deque[E] = deque()
    counts: Counter[Hashable] = Counter()
    active: Burst[E] | None = None

    for event in sorted(events, key=lambda item: item.time):
        if active:
            if event.time - active.end <= window:
                active.events.append(event)
                continue
            active = None
        recent.append(event)
        if distinct:
            counts[distinct(event)] += 1
        while event.time - recent[0].time > window:
            old = recent.popleft()
            if distinct:
                key = distinct(old)
                counts[key] -= 1
                if not counts[key]:
                    del counts[key]
        if (len(counts) if distinct else len(recent)) >= threshold:
            active = Burst(list(recent), event.time)
            bursts.append(active)
            recent.clear()
            counts.clear()
    return bursts


def _evidence(events: Sequence[AuthEvent | WebEvent]) -> list[str]:
    """Tekrarsız ilk birkaç ham satır."""
    return list(dict.fromkeys(event.raw for event in events))[:MAX_EVIDENCE]


def _group_by_ip[E: (AuthEvent, WebEvent)](events: Iterable[E]) -> dict[str, list[E]]:
    groups: dict[str, list[E]] = defaultdict(list)
    for event in events:
        if event.ip:
            groups[event.ip].append(event)
    return groups


def detect_ssh(events: list[AuthEvent], config: Config) -> list[Alert]:
    """Kaba kuvvet, parola spreyi ve saldırı sonrası başarılı giriş."""
    alerts: list[Alert] = []
    compromises: list[AuthEvent] = []
    window = timedelta(seconds=config.ssh_pencere_sn)
    follow_up = timedelta(seconds=config.ele_gecirme_sn)

    for ip, group in _group_by_ip(events).items():
        failures = [event for event in group if event.kind == "failed"]
        logins = sorted(
            (e for e in group if e.kind == "accepted" and e.method in PASSWORD_METHODS),
            key=lambda e: e.time,
        )
        reported: set[int] = set()
        for burst in find_bursts(failures, config.ssh_esik, window):
            total, users = len(burst.events), {event.user for event in burst.events}
            spray = (
                len(users) >= config.sprey_kullanici
                and total / len(users) <= config.sprey_deneme_orani
            )
            alerts.append(
                Alert(
                    rule="SSH-SPREY" if spray else "SSH-KABA-KUVVET",
                    title="SSH parola spreyi" if spray else "SSH kaba kuvvet saldırısı",
                    severity=Severity.YUKSEK if spray or total >= 50 else Severity.ORTA,
                    technique=SPRAYING if spray else GUESSING,
                    first_seen=burst.start,
                    last_seen=burst.end,
                    description=f"{total} hatalı giriş, {len(users)} farklı kullanıcı adı.",
                    advice="Parola ile girişi kapatıp anahtar kullanın, IP'yi güvenlik duvarında "
                    "veya fail2ban ile engelleyin.",
                    count=total,
                    ip=ip,
                    host=burst.events[0].host,
                    evidence=_evidence(burst.events),
                )
            )
            # Eşik aşılmadan önceki girişler sayılmaz: şifresini bir kez yanlış yazıp
            # sonra giren gerçek kullanıcı alarm üretmemeli.
            hits = [
                login
                for login in logins
                if burst.triggered_at <= login.time <= burst.end + follow_up
                and id(login) not in reported
            ]
            if not hits:
                continue
            reported.update(id(login) for login in hits)
            compromises.extend(hits)
            names = ", ".join(sorted({login.user for login in hits}))
            alerts.append(
                Alert(
                    rule="SSH-ELE-GECIRME",
                    title="Saldırı sonrası başarılı SSH girişi",
                    severity=Severity.KRITIK,
                    technique=VALID_ACCOUNTS,
                    first_seen=hits[0].time,
                    last_seen=hits[-1].time,
                    description=f"{total} hatalı denemenin ardından aynı IP şu hesapla "
                    f"giriş yaptı: {names}.",
                    advice="Oturumu sonlandırın, hesabın parolasını sıfırlayın ve sunucuyu "
                    "ele geçirilmiş kabul edip inceleyin.",
                    count=len(hits),
                    ip=ip,
                    host=hits[0].host,
                    evidence=_evidence(hits),
                )
            )
    alerts.extend(_detect_account_changes(events, compromises, follow_up))
    return alerts


def _detect_account_changes(
    events: list[AuthEvent], compromises: list[AuthEvent], follow_up: timedelta
) -> list[Alert]:
    """Yeni hesap ve yetkili gruba ekleme. Ele geçirme sonrasıysa önem kritik olur."""
    alerts = []
    for event in events:
        if event.kind == "user_created":
            rule, title = "HESAP-YENI", "Yeni yerel hesap oluşturuldu"
            severity, technique = Severity.DUSUK, CREATE_ACCOUNT
            text = f"'{event.user}' hesabı oluşturuldu."
        elif event.kind == "group_added" and event.group in PRIVILEGED_GROUPS:
            rule, title = "HESAP-YETKI", "Hesap yetkili gruba eklendi"
            severity, technique = Severity.ORTA, GROUP_CHANGE
            text = f"'{event.user}' hesabı '{event.group}' grubuna eklendi."
        else:
            continue
        source = next(
            (
                login
                for login in compromises
                if login.host == event.host and timedelta(0) <= event.time - login.time <= follow_up
            ),
            None,
        )
        if source:
            severity = Severity.KRITIK
            text += f" Bu işlem, {source.ip} adresinden gelen şüpheli girişin ardından yapıldı."
        alerts.append(
            Alert(
                rule=rule,
                title=title,
                severity=severity,
                technique=technique,
                first_seen=event.time,
                last_seen=event.time,
                description=text,
                advice="Değişikliği yapan yöneticiyi doğrulayın, bilinmiyorsa hesabı kapatın.",
                count=1,
                ip=source.ip if source else None,
                host=event.host,
                evidence=[event.raw],
            )
        )
    return alerts


def detect_web(events: list[WebEvent], config: Config) -> list[Alert]:
    """İmza eşleşmesi, tarayıcı araçları ve dizin taraması."""
    alerts: list[Alert] = []
    window = timedelta(seconds=config.tarama_pencere_sn)

    for ip, group in _group_by_ip(events).items():
        group.sort(key=lambda event: event.time)
        hits: dict[Signature, list[WebEvent]] = defaultdict(list)
        for event in group:
            for signature in match_signatures(event):
                hits[signature].append(event)
        for signature, matched in hits.items():
            served = [event for event in matched if 200 <= event.status < 300]
            text = f"{len(matched)} istek imzayla eşleşti."
            if served:
                text += f" {len(served)} tanesine sunucu 2xx yanıt verdi, başarı ihtimali var."
            alerts.append(
                Alert(
                    rule=signature.rule,
                    title=signature.title,
                    severity=Severity.YUKSEK if served else Severity.ORTA,
                    technique=EXPLOIT_PUBLIC,
                    first_seen=matched[0].time,
                    last_seen=matched[-1].time,
                    description=text,
                    advice=signature.advice,
                    count=len(matched),
                    ip=ip,
                    evidence=_evidence(served + matched),
                )
            )

        scans = [event for event in group if SCANNER_UA.search(event.user_agent)]
        if scans:
            tools = sorted({SCANNER_UA.search(e.user_agent)[0].lower() for e in scans})
            alerts.append(
                Alert(
                    rule="WEB-TARAYICI",
                    title="Zafiyet tarama aracı",
                    severity=Severity.DUSUK,
                    technique=VULN_SCAN,
                    first_seen=scans[0].time,
                    last_seen=scans[-1].time,
                    description=f"{len(scans)} istek şu araçla yapıldı: {', '.join(tools)}.",
                    advice="Yetkili bir sızma testi değilse IP'yi engelleyin.",
                    count=len(scans),
                    ip=ip,
                    evidence=_evidence(scans),
                )
            )

        missing = [event for event in group if event.status in (403, 404)]
        for burst in find_bursts(
            missing, config.tarama_esik, window, distinct=lambda e: e.target.partition("?")[0]
        ):
            paths = {event.target.partition("?")[0] for event in burst.events}
            alerts.append(
                Alert(
                    rule="WEB-DIZIN-TARAMA",
                    title="Dizin/dosya taraması",
                    severity=Severity.ORTA,
                    technique=WORDLIST_SCAN,
                    first_seen=burst.start,
                    last_seen=burst.end,
                    description=f"{len(paths)} farklı yol için 403/404 yanıtı.",
                    advice="İstek hızını sınırlayın, taramada 200 dönen yolları gözden geçirin.",
                    count=len(burst.events),
                    ip=ip,
                    evidence=_evidence(burst.events),
                )
            )
    return alerts


def analyze(events: Iterable[AuthEvent | WebEvent], config: Config) -> list[Alert]:
    """Tüm kuralları çalıştırır, en önemli alarm başta olacak şekilde sıralar."""
    kept = [event for event in events if not config.is_trusted(event.ip)]
    auth = sorted((e for e in kept if isinstance(e, AuthEvent)), key=lambda e: e.time)
    web = [e for e in kept if isinstance(e, WebEvent)]
    alerts = detect_ssh(auth, config) + detect_web(web, config)
    return sorted(alerts, key=lambda alert: (-alert.severity, alert.first_seen, alert.rule))


def risk_scores(alerts: Iterable[Alert]) -> list[tuple[str, int, int]]:
    """IP başına (ip, puan, alarm sayısı). Aynı kural bir kez sayılır, tavan 100'dür."""
    rules: dict[str, dict[str, int]] = defaultdict(dict)
    totals: Counter[str] = Counter()
    for alert in alerts:
        if alert.ip:
            totals[alert.ip] += 1
            best = rules[alert.ip].get(alert.rule, 0)
            rules[alert.ip][alert.rule] = max(best, int(alert.severity))
    scores = [(ip, min(100, sum(found.values())), totals[ip]) for ip, found in rules.items()]
    return sorted(scores, key=lambda row: (-row[1], row[0]))
