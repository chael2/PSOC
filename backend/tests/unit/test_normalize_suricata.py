import json

import pytest

from psoc.normalize.suricata import InvalidLine, UnsupportedEvent, normalize_line

KW = {"source_id": "t", "file_sha256": "f" * 64, "line_no": 7}


def _line(**over):
    base = {
        "timestamp": "2026-12-01T09:00:00.000000+0000",
        "event_type": "http",
        "src_ip": "10.10.0.1",
        "dest_ip": "198.51.100.1",
        "src_port": 1234,
        "dest_port": 80,
        "http": {"hostname": "a.example", "url": "/p?x=1&y=2", "http_method": "GET", "status": 200},
    }
    base.update(over)
    return json.dumps(base).encode()


def test_http_url_is_split_and_raw_ref_kept():
    ev = normalize_line(_line(), **KW)
    assert ev.kind == "http"
    assert ev.http.url_path == "/p"
    assert ev.http.url_query == "x=1&y=2"
    assert ev.raw_ref.line_no == 7
    assert ev.client_ip == "10.10.0.1"


def test_timestamp_is_converted_to_utc():
    ev = normalize_line(_line(timestamp="2026-12-01T18:00:00.000000+0900"), **KW)
    assert ev.observed_at.isoformat() == "2026-12-01T09:00:00+00:00"


def test_dns_response_client_is_dest_ip():
    raw = _line(
        event_type="dns",
        src_ip="10.10.0.53",
        dest_ip="10.10.0.22",
        dns={
            "type": "response",
            "rcode": "NOERROR",
            "queries": [{"rrname": "x.example", "rrtype": "A"}],
            "answers": [{"rdata": "203.0.113.9"}],
        },
    )
    ev = normalize_line(raw, **KW)
    assert ev.client_ip == "10.10.0.22"
    assert ev.dns.answers == ("203.0.113.9",)
    assert ev.dns.query == "x.example"


def test_alert_severity_mapping():
    for sev, expected in [(1, "high"), (2, "medium"), (3, "low"), (9, "info")]:
        raw = _line(
            event_type="alert",
            alert={"signature_id": 1, "signature": "s", "severity": sev},
            http=None,
        )
        assert normalize_line(raw, **KW).severity == expected


def test_alert_without_sid_is_invalid():
    raw = _line(event_type="alert", alert={"signature": "s"})
    with pytest.raises(InvalidLine):
        normalize_line(raw, **KW)


def test_unsupported_type():
    with pytest.raises(UnsupportedEvent):
        normalize_line(_line(event_type="flow"), **KW)


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[1,2]",
        _line(timestamp="nope"),
        _line(timestamp=None),
        _line(src_ip="not-an-ip"),
        _line(src_ip=None),
        _line(src_port=70000),
    ],
)
def test_invalid_lines(raw):
    with pytest.raises(InvalidLine):
        normalize_line(raw, **KW)


def test_long_values_are_truncated():
    raw = _line(http={"url": "/p?" + "a" * 20000, "http_user_agent": "u" * 5000})
    ev = normalize_line(raw, **KW)
    assert len(ev.http.url_query) == 8 * 1024
    assert len(ev.http.user_agent) == 1024


def test_fingerprint_is_stable_and_source_dependent():
    a = normalize_line(_line(), source_id="a", file_sha256="f" * 64, line_no=1)
    b = normalize_line(_line(), source_id="a", file_sha256="e" * 64, line_no=9)
    c = normalize_line(_line(), source_id="c", file_sha256="f" * 64, line_no=1)
    assert a.fingerprint == b.fingerprint  # 같은 줄은 파일 위치와 무관하게 같은 지문
    assert a.fingerprint != c.fingerprint
