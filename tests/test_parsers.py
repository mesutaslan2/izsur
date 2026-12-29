import gzip
from datetime import UTC, datetime

import pytest

from izsur.parsers import load, parse_access_line, parse_auth_line, parse_syslog_time

NOW = datetime(2026, 6, 1, tzinfo=UTC)
PREFIX = "Mar 14 02:30:00 web01 sshd[1234]: "


def auth(message, prefix=PREFIX):
    return parse_auth_line(prefix + message, None, NOW)


@pytest.mark.parametrize("proc", ["sshd", "sshd-session"])
def test_failed_password(proc):
    [event] = auth(
        "Failed password for invalid user test from 192.0.2.1 port 22 ssh2",
        f"Mar 14 02:30:00 web01 {proc}[1]: ",
    )
    assert (event.kind, event.user, event.ip) == ("failed", "test", "192.0.2.1")


def test_username_cannot_spoof_source_ip():
    [event] = auth(
        "Failed password for invalid user root from 10.0.0.1 port 1 ssh2 "
        "from 203.0.113.5 port 4242 ssh2"
    )
    assert event.ip == "203.0.113.5"


def test_accepted_publickey_with_fingerprint():
    [event] = auth("Accepted publickey for a from 2001:db8::1 port 5 ssh2: ED25519 SHA256:abc")
    assert (event.method, event.ip) == ("publickey", "2001:db8::1")


def test_repeated_message_is_expanded_and_capped():
    inner = "Failed password for root from 192.0.2.1 port 22 ssh2"
    assert len(auth(f"message repeated 5 times: [ {inner}]")) == 5
    assert len(auth(f"message repeated 99999999999 times: [ {inner}]")) == 1000


def test_irrelevant_and_broken_lines_are_told_apart():
    assert auth("Connection closed by 192.0.2.1 [preauth]") == []
    assert parse_auth_line("bozuk satır", None, NOW) is None


def test_year_is_inferred():
    assert parse_syslog_time("Mar 14 02:30:00", None, NOW).year == 2026
    assert parse_syslog_time("Dec 31 23:59:59", None, NOW).year == 2025
    assert parse_syslog_time("Feb 29 10:00:00", None, datetime(2025, 1, 5, tzinfo=UTC)).year == 2024


def test_iso_timestamp_is_converted_to_utc():
    parsed = parse_syslog_time("2026-03-14T05:30:00.123+03:00", None, NOW)
    assert (parsed.hour, parsed.tzinfo) == (2, UTC)


def test_access_line_common_and_combined():
    base = '192.0.2.1 - - [14/Mar/2026:05:30:00 +0300] "GET /a?b=1 HTTP/1.1" 200 12'
    [common] = parse_access_line(base)
    assert (common.target, common.status, common.time.hour) == ("/a?b=1", 200, 2)
    [combined] = parse_access_line(base + r' "-" "Moz \"x\" y"')
    assert combined.user_agent == r"Moz \"x\" y"


def test_malformed_request_is_kept():
    [event] = parse_access_line(r'192.0.2.1 - - [14/Mar/2026:05:30:00 +0300] "\x16\x03" 400 0')
    assert event.method == "-"


def test_load_gzip_detects_kind_and_counts(tmp_path):
    path = tmp_path / "auth.log.gz"
    with gzip.open(path, "wt") as handle:
        handle.write(PREFIX + "Failed password for a from 192.0.2.1 port 1 ssh2\n")
        handle.write(PREFIX + "Connection closed\nbozuk\n")
    events, stats = load(path, now=NOW)
    assert len(events) == 1
    assert (stats.kind, stats.lines, stats.irrelevant, stats.unparsed) == ("auth", 3, 1, 1)


def test_unknown_format_is_an_error(tmp_path):
    path = tmp_path / "x.log"
    path.write_text("merhaba\n")
    with pytest.raises(ValueError, match="tanınamadı"):
        load(path)
