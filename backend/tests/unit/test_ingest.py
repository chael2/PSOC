import shutil
from pathlib import Path

import pytest

from psoc.ingest import IngestError, ingest_eve
from psoc.store import Store

FIXTURE = Path(__file__).parent.parent / "fixtures" / "eve_sample.jsonl"


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "t.sqlite3")
    yield s
    s.close()


def test_ingest_counts(store):
    r = ingest_eve(FIXTURE, store)
    # 10줄: 저장 4(dns 2, http 1, alert 1), 미지원 1(flow), 잘못된 줄 4, 중복 1(마지막 http)
    assert r["lines_total"] == 10
    assert r["stored"] == 4
    assert r["unsupported"] == 1
    assert r["invalid"] == 4
    assert r["duplicates"] == 1
    assert store.count_events() == 4


def test_reingest_is_idempotent(store):
    ingest_eve(FIXTURE, store)
    r2 = ingest_eve(FIXTURE, store)
    assert r2["stored"] == 0
    assert r2["duplicates"] == 5
    assert store.count_events() == 4


def test_same_content_other_path_is_deduplicated(store, tmp_path):
    ingest_eve(FIXTURE, store)
    copy = tmp_path / "copy.jsonl"
    shutil.copy(FIXTURE, copy)
    assert ingest_eve(copy, store)["stored"] == 0


def test_raw_ref_points_to_original_line(store):
    r = ingest_eve(FIXTURE, store)
    row = store.conn.execute(
        "SELECT raw_line_no, raw_file_sha256 FROM events WHERE kind='alert'"
    ).fetchone()
    assert row["raw_line_no"] == 4
    assert row["raw_file_sha256"] == r["file_sha256"]


def test_times_are_utc_strings_and_sortable(store):
    ingest_eve(FIXTURE, store)
    rows = store.conn.execute("SELECT observed_at FROM events ORDER BY observed_at")
    times = [r[0] for r in rows]
    assert all(t.endswith("Z") for t in times)
    assert times == sorted(times)
    # 파일에서는 응답이 요청보다 앞에 있지만, 시각 정렬하면 요청이 먼저다
    first = store.conn.execute(
        "SELECT dns_direction FROM events ORDER BY observed_at LIMIT 1"
    ).fetchone()
    assert first["dns_direction"] == "request"


def test_dns_response_client_ip_stored(store):
    ingest_eve(FIXTURE, store)
    row = store.conn.execute(
        "SELECT client_ip, dns_answers FROM events WHERE dns_direction='response'"
    ).fetchone()
    assert row["client_ip"] == "10.10.0.22"
    assert row["dns_answers"] == '["198.51.100.20"]'


def test_symlink_and_missing_rejected(store, tmp_path):
    link = tmp_path / "link.jsonl"
    link.symlink_to(FIXTURE)
    with pytest.raises(IngestError):
        ingest_eve(link, store)
    with pytest.raises(IngestError):
        ingest_eve(tmp_path / "none.jsonl", store)
