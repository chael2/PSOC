import json
from pathlib import Path

import pytest

from psoc.correlate import group_events, run_correlation
from psoc.ingest import ingest_eve
from psoc.store import Store
from psoc.ti import load_indicators

FIX = Path(__file__).parent.parent / "fixtures"


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "t.sqlite3")
    yield s
    s.close()


def _alert(ts, ip="10.10.0.9", sev=1, flow=1):
    return {
        "timestamp": ts,
        "flow_id": flow,
        "event_type": "alert",
        "src_ip": ip,
        "dest_ip": "10.10.0.80",
        "alert": {"signature_id": 9100002, "signature": "rule x", "severity": sev},
    }


def _ingest(store, tmp_path, events):
    p = tmp_path / "e.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    ingest_eve(p, store)


def test_demo_scenario_expected_incidents(store):
    ingest_eve(FIX / "eve_demo.jsonl", store)
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    run_correlation(store, indicators)
    by_ip = {i["client_ip"]: i for i in store.list_incidents()}

    assert set(by_ip) == {"10.10.0.15", "198.51.100.7"}  # 정상 호스트 10.10.0.22는 인시던트 없음
    a, c = by_ip["10.10.0.15"], by_ip["198.51.100.7"]
    assert (a["alert_count"], a["event_count"]) == (2, 6)
    assert a["ti_match_count"] > 0
    assert a["severity"] == "critical"  # high 알림 + 위협 정보 일치
    assert (c["alert_count"], c["event_count"], c["ti_match_count"]) == (3, 6, 0)
    assert c["severity"] == "high"
    matched = {m["indicator"] for m in store.incident_matches(a["incident_id"])}
    assert matched == {
        "malicious.example",
        "203.0.113.66",
    }  # 시나리오에 없는 지표는 일치하지 않는다


def test_rerun_is_idempotent(store):
    ingest_eve(FIX / "eve_demo.jsonl", store)
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    first = [i["row"]["incident_id"] for i in run_correlation(store, indicators)]
    second = [i["row"]["incident_id"] for i in run_correlation(store, indicators)]
    assert first == second
    assert len(store.list_incidents()) == 2


def test_window_splits_groups(store, tmp_path):
    _ingest(
        store,
        tmp_path,
        [
            _alert("2026-12-01T09:00:00.000000+0000"),
            _alert("2026-12-01T09:20:00.000000+0000", flow=2),
        ],
    )
    rows = store.events_for_correlation()
    assert len(group_events(rows, 600)) == 2
    assert len(group_events(rows, 3600)) == 1


def test_different_hosts_are_not_merged(store, tmp_path):
    _ingest(
        store,
        tmp_path,
        [
            _alert("2026-12-01T09:00:00.000000+0000", ip="10.10.0.1"),
            _alert("2026-12-01T09:00:01.000000+0000", ip="10.10.0.2", flow=2),
        ],
    )
    assert len(group_events(store.events_for_correlation(), 600)) == 2


def test_ti_only_group_is_medium(store, tmp_path):
    http = {
        "timestamp": "2026-12-01T09:00:00.000000+0000",
        "event_type": "http",
        "src_ip": "10.10.0.7",
        "dest_ip": "198.51.100.1",
        "http": {"hostname": "x.malicious.example", "url": "/", "http_method": "GET"},
    }
    _ingest(store, tmp_path, [http])
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    incidents = run_correlation(store, indicators)
    assert [i["row"]["severity"] for i in incidents] == ["medium"]


def test_benign_only_makes_no_incident(store, tmp_path):
    http = {
        "timestamp": "2026-12-01T09:00:00.000000+0000",
        "event_type": "http",
        "src_ip": "10.10.0.7",
        "dest_ip": "198.51.100.1",
        "http": {"hostname": "www.example.com", "url": "/", "http_method": "GET"},
    }
    _ingest(store, tmp_path, [http])
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    assert run_correlation(store, indicators) == []


def test_invalid_window_rejected(store):
    with pytest.raises(ValueError):
        run_correlation(store, [], 0)
