import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from izsur.cli import main
from izsur.config import Config
from izsur.detectors import analyze
from izsur.models import WebEvent
from izsur.report import to_html, to_text

SAMPLES = Path(__file__).parent.parent / "ornekler"
LOGS = [str(SAMPLES / "auth.log"), str(SAMPLES / "access.log"), "--yil", "2026"]


def test_samples_end_to_end(tmp_path, capsys):
    out_json, out_html = tmp_path / "r.json", tmp_path / "r.html"
    assert main([*LOGS, "--json", str(out_json), "--html", str(out_html)]) == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    # Yalnızca üç saldırgan alarm üretmeli, normal kullanıcılar üretmemeli.
    assert {row["ip"] for row in data["ip_scores"]} == {
        "203.0.113.66",
        "198.51.100.23",
        "198.51.100.77",
    }
    assert {row["rule"] for row in data["alerts"]} == {
        "SSH-KABA-KUVVET", "SSH-SPREY", "SSH-ELE-GECIRME", "HESAP-YENI", "HESAP-YETKI",
        "WEB-SQLI", "WEB-TRAVERSAL", "WEB-XSS", "WEB-CMDI", "WEB-LOG4SHELL",
        "WEB-TARAYICI", "WEB-DIZIN-TARAMA",
    }  # fmt: skip
    assert "KRİTİK" in capsys.readouterr().out


def test_exit_codes(tmp_path, capsys):
    assert main([*LOGS, "--hata-esigi", "kritik"]) == 1
    quiet = tmp_path / "a.log"
    quiet.write_text("Mar 14 02:30:00 web01 sshd[1]: Connection closed\n")
    assert main([str(quiet), "--hata-esigi", "dusuk"]) == 0
    assert main([str(tmp_path / "yok.log")]) == 2
    assert "hata" in capsys.readouterr().err


def test_report_neutralises_attacker_text():
    payload = "<script>alert(1)</script>\x1b[2J"
    now = datetime(2026, 1, 1, tzinfo=UTC)
    event = WebEvent(now, "1.1.1.1\x1b[31m", "GET", f"/?q={payload}", 200, "", "", payload)
    alerts = analyze([event], Config())
    html = to_html(alerts, [])
    assert "<script" not in html
    assert "&lt;script&gt;" in html
    assert "\x1b" not in html + to_text(alerts, [])


def test_config_file(tmp_path):
    path = tmp_path / "a.toml"
    path.write_text('ssh_esik = 3\nguvenilir_aglar = ["10.0.0.0/8"]\n')
    config = Config.from_file(path)
    assert config.ssh_esik == 3
    assert config.is_trusted("10.1.2.3")
    assert not config.is_trusted("ornek.test")


@pytest.mark.parametrize(
    "text", ["bilinmeyen = 1", "ssh_esik = 0", 'ssh_esik = "5"', 'guvenilir_aglar = ["x"]']
)
def test_invalid_config_is_rejected(tmp_path, text):
    path = tmp_path / "a.toml"
    path.write_text(text)
    with pytest.raises(ValueError):
        Config.from_file(path)
