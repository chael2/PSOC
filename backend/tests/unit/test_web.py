import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from psoc.correlate import run_correlation
from psoc.ingest import ingest_eve
from psoc.store import Store
from psoc.ti import load_indicators
from psoc.web.app import create_app

FIX = Path(__file__).parent.parent / "fixtures"


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "t.sqlite3"
    store = Store(path)
    ingest_eve(FIX / "eve_demo.jsonl", store)
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    run_correlation(store, indicators)
    store.close()
    return path


@pytest.fixture
def client(db):
    return TestClient(create_app(db, allowed_hosts=["testserver"]))


def _ids(db):
    s = Store.open_readonly(db)
    try:
        return {r["client_ip"]: r["incident_id"] for r in s.list_incidents()}
    finally:
        s.close()


def test_list_page(client):
    r = client.get("/incidents")
    assert r.status_code == 200
    assert "인시던트 <span" in r.text and "2건" in r.text
    assert r.text.index("critical") < r.text.index(">high<")
    assert "추론" in r.text


def test_root_redirects(client):
    r = client.get("/", follow_redirects=False)
    assert r.status_code in (302, 307) and r.headers["location"] == "/incidents"


def test_detail_page_separates_observed_and_inferred(client, db):
    r = client.get(f"/incidents/{_ids(db)['10.10.0.15']}")
    assert r.status_code == 200
    assert "관찰된 이벤트" in r.text and "추론 근거" in r.text
    assert "malicious.example" in r.text and "eve.json 줄" in r.text
    assert "6건" in r.text


@pytest.mark.parametrize(
    "path", ["/incidents/nope", "/incidents/inc-000000000000", "/incidents/..%2f..%2fetc"]
)
def test_unknown_incident_is_404(client, path):
    assert client.get(path).status_code == 404


def test_read_only_methods(client):
    for method in ("post", "put", "delete", "patch"):
        assert getattr(client, method)("/incidents").status_code == 405


def test_docs_are_disabled(client):
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_security_headers(client):
    h = client.get("/incidents").headers
    assert "default-src 'none'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert h["cache-control"] == "no-store"


def test_unexpected_host_is_rejected(client):
    assert client.get("/incidents", headers={"host": "evil.example"}).status_code == 400


def test_output_is_escaped(tmp_path):
    evil = {
        "timestamp": "2026-12-01T09:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.10.0.5",
        "dest_ip": "10.10.0.80",
        "alert": {
            "signature_id": 1,
            "signature": "<img src=x onerror=alert(1)>",
            "severity": 1,
        },
        "http": {"hostname": "<script>alert(1)</script>", "url": "/<b>", "http_method": "GET"},
    }
    path = tmp_path / "x.sqlite3"
    eve = tmp_path / "e.jsonl"
    eve.write_text(json.dumps(evil) + "\n", encoding="utf-8")
    store = Store(path)
    ingest_eve(eve, store)
    run_correlation(store, [])
    store.close()
    c = TestClient(create_app(path, allowed_hosts=["testserver"]))
    inc_id = next(iter(_ids(path).values()))
    for url in ("/incidents", f"/incidents/{inc_id}"):
        body = c.get(url).text
        assert "<img src=x" not in body and "<script>alert" not in body
        assert "&lt;img" in body


def test_missing_db_returns_503(tmp_path):
    c = TestClient(create_app(tmp_path / "none.sqlite3", allowed_hosts=["testserver"]))
    r = c.get("/incidents")
    assert r.status_code == 503
    assert str(tmp_path) not in r.text  # 경로를 노출하지 않는다


def test_readonly_store_cannot_write(db):
    s = Store.open_readonly(db)
    with pytest.raises(sqlite3.OperationalError):
        s.conn.execute("DELETE FROM incidents")
    s.close()


def test_detail_shows_summary_rules_and_event_fields(client, db):
    body = client.get(f"/incidents/{_ids(db)['10.10.0.15']}").text
    assert "지속 시간" in body and "1분 1초" in body  # 09:00:00 ~ 09:01:01
    assert "alert 2" in body and "dns 2" in body and "http 2" in body
    assert "발동한 알림 규칙" in body and "9100001" in body
    assert "203.0.113.66" in body  # 접촉한 외부 대상
    assert "<details>" in body and "community_id" in body and "flow_id" in body
    assert "User-Agent" in body and "psoc-demo-agent/1.0" in body
    assert "DNS 응답" in body


def test_list_shows_rules_targets_and_filter(client):
    body = client.get("/incidents").text
    assert "PSOC synthetic canary beacon" in body and "intranet.example" in body
    assert "203.0.113.66" in body and "지속" in body
    only_high = client.get("/incidents?severity=high").text
    assert "198.51.100.7" in only_high and "10.10.0.15" not in only_high
    assert "전체 2건 중 1건 표시" in only_high


def test_unknown_severity_filter_is_ignored(client):
    body = client.get("/incidents?severity=<script>").text
    assert "<script>" not in body and "전체 2건" in body and "10.10.0.15" in body


def test_filter_chips_are_ordered_by_severity_desc(client):
    body = client.get("/incidents").text
    assert body.index("severity=critical") < body.index("severity=high")
