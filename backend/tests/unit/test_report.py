from pathlib import Path

from psoc.correlate import run_correlation
from psoc.ingest import ingest_eve
from psoc.report import render_detail, render_list, safe
from psoc.store import Store
from psoc.ti import load_indicators

FIX = Path(__file__).parent.parent / "fixtures"


def test_safe_strips_control_characters():
    assert safe("a\x1b[31mred\x07\n") == "a?[31mred??"
    assert safe(None) == ""
    assert len(safe("x" * 500)) == 120


def test_render_list_and_detail(tmp_path):
    store = Store(tmp_path / "t.sqlite3")
    ingest_eve(FIX / "eve_demo.jsonl", store)
    indicators, _ = load_indicators(FIX / "ti_demo.csv")
    run_correlation(store, indicators)

    listing = render_list(store.list_incidents())
    assert "인시던트 2건" in listing
    assert listing.index("critical") < listing.index("high")  # 심각도 높은 순

    inc = next(i for i in store.list_incidents() if i["client_ip"] == "10.10.0.15")
    detail = render_detail(
        inc, store.incident_events(inc["incident_id"]), store.incident_matches(inc["incident_id"])
    )
    assert "[추론 근거]" in detail and "[관찰된 이벤트 6건]" in detail
    assert "malicious.example" in detail and "원본 줄" in detail
    store.close()
