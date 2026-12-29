"""Komut satırı arayüzü."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .config import Config
from .detectors import analyze
from .models import Severity
from .parsers import load
from .report import to_html, to_json, to_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="izsur", description="SSH ve web sunucusu loglarında saldırı izi sürer."
    )
    parser.add_argument("loglar", nargs="+", type=Path, help="log dosyaları (.gz olabilir)")
    parser.add_argument("--tur", choices=("auth", "web"), help="log türü (varsayılan: otomatik)")
    parser.add_argument("--yil", type=int, help="yıl içermeyen syslog kayıtlarının yılı")
    parser.add_argument("--ayar", type=Path, help="eşikleri içeren TOML dosyası")
    parser.add_argument("--html", type=Path, help="HTML raporunun yazılacağı dosya")
    parser.add_argument("--json", type=Path, help="JSON raporunun yazılacağı dosya")
    parser.add_argument(
        "--hata-esigi",
        choices=[level.name.lower() for level in Severity],
        help="bu önemde veya üstünde alarm varsa çıkış kodu 1 olur (cron/CI için)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        config = Config.from_file(args.ayar) if args.ayar else Config()
        events, stats = [], []
        for path in args.loglar:
            found, info = load(path, args.tur, args.yil)
            events.extend(found)
            stats.append(info)
        alerts = analyze(events, config)
        if args.html:
            args.html.write_text(to_html(alerts, stats), encoding="utf-8")
        if args.json:
            args.json.write_text(to_json(alerts, stats), encoding="utf-8")
    except (OSError, EOFError, ValueError) as error:
        print(f"izsur: hata: {error}", file=sys.stderr)
        return 2
    print(to_text(alerts, stats))
    if args.hata_esigi:
        limit = Severity[args.hata_esigi.upper()]
        return int(any(alert.severity >= limit for alert in alerts))
    return 0
