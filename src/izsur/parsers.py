"""Ham log satırlarını olaylara çevirir.

Log içeriği saldırganın kontrolündedir (kullanıcı adı, URL, User-Agent). Bu yüzden
düzenli ifadeler satırın başına ve sonuna sabitlenir ve satır uzunluğu sınırlanır.
"""

from __future__ import annotations

import gzip
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from itertools import islice
from pathlib import Path

from .models import AuthEvent, ParseStats, WebEvent

MAX_LINE = 16_384
MAX_REPEAT = 1_000

_SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"(?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
_REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*?)\]?$")
# Kullanıcı adı ".*" ile açgözlü eşleşir ve kalıp satır sonuna sabittir. Böylece
# "root from 1.2.3.4 port 1 ssh2" gibi bir kullanıcı adı kaynak IP'yi değiştiremez.
_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)
_NEW_USER = re.compile(r"^new user: name=(?P<user>[^,]+), UID=\d+")
_ADD_GROUP = re.compile(r"^add '(?P<user>[^']+)' to group '(?P<group>[^']+)'$")

_ACCESS = re.compile(
    r"^(?P<ip>\S+) \S+ .*?\[(?P<ts>\d\d/[A-Z][a-z]{2}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "
    r'"(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)


def parse_syslog_time(text: str, year: int | None, now: datetime) -> datetime:
    """Syslog zamanını UTC'ye çevirir.

    Klasik syslog biçiminde yıl yoktur. Yıl verilmezse içinde bulunulan yıl denenir,
    sonuç gelecekte kalıyorsa kayıt bir önceki yıla aittir.
    """
    if text[0].isdigit():
        parsed = datetime.fromisoformat(text)
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    def with_year(value: int) -> datetime:
        return datetime.strptime(f"{value} {text}", "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)

    if year is not None:
        return with_year(year)
    try:
        parsed = with_year(now.year)
    except ValueError:  # 29 Şubat, artık olmayan yıl
        return with_year(now.year - 1)
    return parsed if parsed <= now + timedelta(days=1) else with_year(now.year - 1)


def parse_auth_line(line: str, year: int | None, now: datetime) -> list[AuthEvent] | None:
    """Olay listesi döner. Satır geçerli ama ilgisizse liste boş, bozuksa None."""
    match = _SYSLOG.match(line)
    if not match:
        return None
    try:
        time = parse_syslog_time(match["ts"], year, now)
    except ValueError:
        return None

    proc, msg, repeat = match["proc"], match["msg"], 1
    if repeated := _REPEATED.match(msg):
        # Boyutu sınırlı tut: tek satır belleği dolduramasın.
        repeat, msg = min(int(repeated[1][:9]), MAX_REPEAT), repeated[2]

    common = {"time": time, "host": match["host"], "raw": line}
    if proc in ("sshd", "sshd-session"):
        for kind, pattern in (("failed", _FAILED), ("accepted", _ACCEPTED)):
            if found := pattern.match(msg):
                event = AuthEvent(
                    kind=kind, user=found["user"], ip=found["ip"], method=found["method"], **common
                )
                return [event] * repeat
    elif proc == "useradd" and (found := _NEW_USER.match(msg)):
        return [AuthEvent(kind="user_created", user=found["user"], **common)]
    elif proc in ("usermod", "useradd") and (found := _ADD_GROUP.match(msg)):
        return [AuthEvent(kind="group_added", user=found["user"], group=found["group"], **common)]
    return []


def parse_access_line(line: str) -> list[WebEvent] | None:
    """Apache/Nginx "common" ve "combined" biçimlerini okur."""
    match = _ACCESS.match(line)
    if not match:
        return None
    try:
        time = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None
    # Bozuk isteklerde (ör. TLS baytları) metot/yol ayrımı olmaz, tüm metin hedef sayılır.
    parts = match["req"].split(" ")
    if len(parts) >= 3 and parts[-1].startswith("HTTP/"):
        method, target = parts[0], " ".join(parts[1:-1])
    else:
        method, target = "-", match["req"]
    event = WebEvent(
        time=time, ip=match["ip"], method=method, target=target, status=int(match["status"]),
        referer=match["ref"] or "", user_agent=match["ua"] or "", raw=line,
    )  # fmt: skip
    return [event]


def read_lines(path: Path) -> Iterator[str]:
    """Dosyayı satır satır okur, .gz ile döndürülmüş logları da açar."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as handle:
        for line in handle:
            if line.strip():
                yield line.rstrip("\r\n")[:MAX_LINE]


def detect_kind(lines: Iterable[str]) -> str | None:
    """İlk satırlara bakıp log türünü tahmin eder."""
    sample = list(islice(lines, 50))
    web = sum(bool(_ACCESS.match(line)) for line in sample)
    auth = sum(bool(_SYSLOG.match(line)) for line in sample)
    if not web and not auth:
        return None
    return "web" if web > auth else "auth"


def load(
    path: Path, kind: str | None = None, year: int | None = None, now: datetime | None = None
) -> tuple[list[AuthEvent | WebEvent], ParseStats]:
    """Bir log dosyasını okuyup olayları ve okuma istatistiğini döner."""
    now = now or datetime.now(UTC)
    kind = kind or detect_kind(read_lines(path))
    if kind is None:
        raise ValueError(f"{path}: log türü tanınamadı, --tur ile belirtin (auth veya web)")
    stats = ParseStats(source=str(path), kind=kind)
    events: list[AuthEvent | WebEvent] = []
    for line in read_lines(path):
        stats.lines += 1
        found = parse_access_line(line) if kind == "web" else parse_auth_line(line, year, now)
        if found is None:
            stats.unparsed += 1
        elif not found:
            stats.irrelevant += 1
        else:
            stats.events += len(found)
            events.extend(found)
    return events, stats
