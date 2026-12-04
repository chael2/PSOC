from pathlib import Path

from psoc.ingest import ingest_eve
from psoc.store import Store
from psoc.web.summary import analyze, detail_fields, fmt_duration

FIX = Path(__file__).parent.parent / "fixtures"


def test_fmt_duration():
    assert fmt_duration("2026-12-01T09:00:00Z", "2026-12-01T09:00:01.5Z") == "1.5초"
    assert fmt_duration("2026-12-01T09:00:00Z", "2026-12-01T09:02:05Z") == "2분 5초"


def test_analyze_demo_host(tmp_path):
    store = Store(tmp_path / "t.sqlite3")
    ingest_eve(FIX / "eve_demo.jsonl", store)
    rows = [r for r in store.events_for_correlation() if r["client_ip"] == "10.10.0.15"]
    info = analyze("10.10.0.15", rows)
    assert info["kinds"] == {"alert": 2, "dns": 2, "http": 2}
    assert info["peers"] == ["203.0.113.66"]  # 리졸버(10.10.0.53)는 접촉 대상이 아니다
    assert info["domains"] == ["update.malicious.example"]
    (rule,) = info["rules"]
    assert (rule["sid"], rule["count"], rule["severity"]) == (9100001, 2, "high")
    assert rule["first"] < rule["last"]
    store.close()


def test_detail_fields_skip_empty(tmp_path):
    store = Store(tmp_path / "t.sqlite3")
    ingest_eve(FIX / "eve_demo.jsonl", store)
    dns = next(r for r in store.events_for_correlation() if r["dns_direction"] == "response")
    labels = dict(detail_fields(dns))
    assert labels["DNS 응답"] and labels["DNS 질의"]
    assert "HTTP 메서드" not in labels and "룰 분류" not in labels
    store.close()
