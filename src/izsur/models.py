"""Ayrıştırıcı, tespit ve rapor katmanlarının paylaştığı veri yapıları."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    """Önem derecesi. Sayısal değer, IP risk puanında da kullanılır."""

    DUSUK = 10
    ORTA = 25
    YUKSEK = 45
    KRITIK = 80

    @property
    def label(self) -> str:
        return {10: "DÜŞÜK", 25: "ORTA", 45: "YÜKSEK", 80: "KRİTİK"}[self.value]


@dataclass(frozen=True)
class AuthEvent:
    """auth.log içindeki tek bir olay."""

    time: datetime
    host: str
    kind: str  # "failed" | "accepted" | "user_created" | "group_added"
    user: str
    raw: str
    ip: str | None = None
    method: str | None = None
    group: str | None = None


@dataclass(frozen=True)
class WebEvent:
    """Erişim logundaki tek bir HTTP isteği."""

    time: datetime
    ip: str
    method: str
    target: str
    status: int
    referer: str
    user_agent: str
    raw: str


@dataclass(frozen=True)
class Technique:
    """MITRE ATT&CK tekniği."""

    id: str
    name: str

    @property
    def url(self) -> str:
        return f"https://attack.mitre.org/techniques/{self.id.replace('.', '/')}/"


@dataclass
class Alert:
    rule: str
    title: str
    severity: Severity
    technique: Technique
    first_seen: datetime
    last_seen: datetime
    description: str
    advice: str
    count: int
    ip: str | None = None
    host: str | None = None
    evidence: list[str] = field(default_factory=list)


@dataclass
class ParseStats:
    """Okunan satırların dökümü: atlanan satırlar sessizce kaybolmasın diye tutulur."""

    source: str
    kind: str
    lines: int = 0
    events: int = 0
    irrelevant: int = 0
    unparsed: int = 0
