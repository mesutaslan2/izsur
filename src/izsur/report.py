"""Alarmları terminal, JSON ve HTML olarak yazar.

Kanıt satırları saldırganın yazdığı metni içerir. HTML çıktısında her değer kaçışlanır,
terminal çıktısında kontrol karakterleri (ANSI kaçış dizileri) temizlenir.
"""

from __future__ import annotations

import json
from collections import Counter
from html import escape
from typing import Any

from .detectors import risk_scores
from .models import Alert, ParseStats, Severity


def clean(text: str) -> str:
    """Yazdırılamayan karakterleri görünür hale getirir."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


def _when(alert: Alert) -> str:
    start = f"{alert.first_seen:%Y-%m-%d %H:%M:%S}"
    if alert.first_seen == alert.last_seen:
        return f"{start} UTC"
    same_day = alert.first_seen.date() == alert.last_seen.date()
    end = f"{alert.last_seen:%H:%M:%S}" if same_day else f"{alert.last_seen:%Y-%m-%d %H:%M:%S}"
    return f"{start} – {end} UTC"


def to_text(alerts: list[Alert], stats: list[ParseStats]) -> str:
    lines = []
    for item in stats:
        lines.append(
            f"{clean(item.source)} ({item.kind}): {item.lines} satır, {item.events} olay, "
            f"{item.irrelevant} ilgisiz, {item.unparsed} okunamayan"
        )
    lines.append("")
    if not alerts:
        return "\n".join([*lines, "Alarm yok."])
    for alert in alerts:
        target = clean(alert.ip or alert.host or "-")
        lines.append(f"[{alert.severity.label}] {alert.title}  ({target})")
        lines.append(f"    {clean(alert.description)}")
        lines.append(f"    {_when(alert)} | {alert.technique.id} {alert.technique.name}")
        lines.append(f"    Öneri: {alert.advice}")
        lines.append("")
    lines.append("IP risk puanları:")
    for ip, score, count in risk_scores(alerts):
        lines.append(f"    {score:>3}/100  {clean(ip)}  ({count} alarm)")
    return "\n".join(lines)


def to_json(alerts: list[Alert], stats: list[ParseStats]) -> str:
    def row(alert: Alert) -> dict[str, Any]:
        return {
            "rule": alert.rule,
            "title": alert.title,
            "severity": alert.severity.name.lower(),
            "technique": {"id": alert.technique.id, "name": alert.technique.name},
            "ip": alert.ip,
            "host": alert.host,
            "first_seen": alert.first_seen.isoformat(),
            "last_seen": alert.last_seen.isoformat(),
            "count": alert.count,
            "description": alert.description,
            "advice": alert.advice,
            "evidence": alert.evidence,
        }

    payload = {
        "sources": [vars(item) for item in stats],
        "alerts": [row(alert) for alert in alerts],
        "ip_scores": [
            {"ip": ip, "score": score, "alerts": count} for ip, score, count in risk_scores(alerts)
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1a2330;--dim:#5b6675;--line:#dfe3e9;
--s80:#b3261e;--s45:#b45309;--s25:#1d5fa8;--s10:#5b6675}
@media(prefers-color-scheme:dark){:root{--bg:#12171f;--card:#1b222d;--ink:#e6eaf0;--dim:#9aa6b6;
--line:#2d3746;--s80:#ff8a80;--s45:#f5b05c;--s25:#7db7f5;--s10:#9aa6b6}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{max-width:980px;margin:auto;padding:32px 20px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.dim{color:var(--dim)}.box{background:var(--card);border:1px solid var(--line);border-radius:8px}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-top:20px}
.tiles .box{padding:14px 16px}.tiles b{display:block;font-size:28px;line-height:1.2}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:8px 14px;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:0}th{color:var(--dim);font-weight:600;font-size:13px}
.num{text-align:right;font-variant-numeric:tabular-nums}
article{padding:16px 18px;margin-bottom:12px}
article h3{margin:0;font-size:16px}article p{margin:6px 0}
.head{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.sev{font-weight:700;font-size:13px}
.s80{color:var(--s80)}.s45{color:var(--s45)}.s25{color:var(--s25)}.s10{color:var(--s10)}
a{color:var(--s25)}code,pre{font:13px/1.5 ui-monospace,monospace}
pre{margin:8px 0 0;padding:10px;background:var(--bg);border-radius:6px;overflow-x:auto}
summary{cursor:pointer;color:var(--dim)}
@media(max-width:600px){.tiles{grid-template-columns:repeat(2,1fr)}}
"""


def _html(text: object) -> str:
    return escape(clean(str(text)), quote=True)


def _alert_html(alert: Alert) -> str:
    level = int(alert.severity)
    evidence = "\n".join(_html(line) for line in alert.evidence)
    return f"""<article class="box">
<div class="head"><span class="sev s{level}">{alert.severity.label}</span>
<h3>{_html(alert.title)}</h3><code>{_html(alert.ip or alert.host or "-")}</code></div>
<p>{_html(alert.description)}</p>
<p class="dim">{_when(alert)} ·
<a href="{_html(alert.technique.url)}">{alert.technique.id} {_html(alert.technique.name)}</a></p>
<p><strong>Öneri:</strong> {_html(alert.advice)}</p>
<details><summary>Kanıt satırları</summary><pre>{evidence}</pre></details></article>"""


def to_html(alerts: list[Alert], stats: list[ParseStats]) -> str:
    levels = Counter(alert.severity for alert in alerts)
    tiles = "".join(
        f'<div class="box"><b class="s{int(level)}">{levels[level]}</b>{level.label}</div>'
        for level in sorted(Severity, reverse=True)
    )
    scores = "".join(
        f'<tr><td><code>{_html(ip)}</code></td><td class="num">{score}</td>'
        f'<td class="num">{count}</td></tr>'
        for ip, score, count in risk_scores(alerts)
    )
    sources = "".join(
        f'<tr><td>{_html(item.source)}</td><td class="num">{item.lines}</td>'
        f'<td class="num">{item.events}</td><td class="num">{item.irrelevant}</td>'
        f'<td class="num">{item.unparsed}</td></tr>'
        for item in stats
    )
    cards = "\n".join(_alert_html(alert) for alert in alerts) or "<p>Alarm yok.</p>"
    # CSP ikinci savunma hattıdır: kaçışlamada bir hata olsa bile betik çalışmaz.
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>izsur raporu</title><style>{_CSS}</style></head><body><main>
<h1>Saldırı tespit raporu</h1>
<p class="dim">{len(alerts)} alarm, {len(stats)} log dosyası</p>
<div class="tiles">{tiles}</div>
<h2>IP risk puanları</h2><div class="box scroll"><table>
<tr><th>IP</th><th class="num">Puan (100)</th><th class="num">Alarm</th></tr>{scores}</table></div>
<h2>Alarmlar</h2>
{cards}
<h2>Okunan dosyalar</h2><div class="box scroll"><table>
<tr><th>Dosya</th><th class="num">Satır</th><th class="num">Olay</th>
<th class="num">İlgisiz</th><th class="num">Okunamayan</th></tr>{sources}</table></div>
</main></body></html>
"""
