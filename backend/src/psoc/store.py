"""SQLite 저장소. 표준 라이브러리 sqlite3만 쓴다 (MVP, ADR-0026).

SQL은 표준 문법만 써서 나중에 PostgreSQL로 옮기기 쉽게 한다.
시각은 UTC ISO 8601 문자열(`...Z`)로 저장하므로 문자열 정렬이 시간 정렬과 같다.
"""

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from psoc.models import NormalizedEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS ingests (
    ingest_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id     TEXT NOT NULL,
    file_path     TEXT NOT NULL,
    file_sha256   TEXT NOT NULL,
    ingested_at   TEXT NOT NULL,
    lines_total   INTEGER NOT NULL,
    stored        INTEGER NOT NULL,
    duplicates    INTEGER NOT NULL,
    unsupported   INTEGER NOT NULL,
    invalid       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id        TEXT PRIMARY KEY,
    fingerprint     TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL,
    observed_at     TEXT NOT NULL,
    client_ip       TEXT NOT NULL,
    src_ip          TEXT NOT NULL,
    src_port        INTEGER,
    dest_ip         TEXT NOT NULL,
    dest_port       INTEGER,
    proto           TEXT,
    community_id    TEXT,
    flow_id         INTEGER,
    severity        TEXT,
    rule_sid        INTEGER,
    rule_rev        INTEGER,
    rule_msg        TEXT,
    rule_category   TEXT,
    dns_direction   TEXT,
    dns_query       TEXT,
    dns_rrtype      TEXT,
    dns_rcode       TEXT,
    dns_answers     TEXT,
    http_hostname   TEXT,
    http_url_path   TEXT,
    http_url_query  TEXT,
    http_method     TEXT,
    http_status     INTEGER,
    http_user_agent TEXT,
    raw_file_sha256 TEXT NOT NULL,
    raw_line_no     INTEGER NOT NULL,
    ingest_id       INTEGER REFERENCES ingests(ingest_id)
);

CREATE INDEX IF NOT EXISTS idx_events_client_time ON events(client_ip, observed_at);
"""

_INSERT = """
INSERT OR IGNORE INTO events (
    event_id, fingerprint, kind, observed_at, client_ip, src_ip, src_port, dest_ip, dest_port,
    proto, community_id, flow_id, severity, rule_sid, rule_rev, rule_msg, rule_category,
    dns_direction, dns_query, dns_rrtype, dns_rcode, dns_answers,
    http_hostname, http_url_path, http_url_query, http_method, http_status, http_user_agent,
    raw_file_sha256, raw_line_no, ingest_id
) VALUES (
    :event_id, :fingerprint, :kind, :observed_at, :client_ip, :src_ip, :src_port, :dest_ip,
    :dest_port, :proto, :community_id, :flow_id, :severity, :rule_sid, :rule_rev, :rule_msg,
    :rule_category, :dns_direction, :dns_query, :dns_rrtype, :dns_rcode, :dns_answers,
    :http_hostname, :http_url_path, :http_url_query, :http_method, :http_status,
    :http_user_agent, :raw_file_sha256, :raw_line_no, :ingest_id
)
"""


def utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _row(ev: NormalizedEvent, ingest_id: int) -> dict:
    rule, dns, http = ev.rule, ev.dns, ev.http
    return {
        "event_id": ev.event_id,
        "fingerprint": ev.fingerprint,
        "kind": ev.kind,
        "observed_at": utc_iso(ev.observed_at),
        "client_ip": ev.client_ip,
        "src_ip": ev.src_ip,
        "src_port": ev.src_port,
        "dest_ip": ev.dest_ip,
        "dest_port": ev.dest_port,
        "proto": ev.proto,
        "community_id": ev.community_id,
        "flow_id": ev.flow_id,
        "severity": ev.severity,
        "rule_sid": rule.sid if rule else None,
        "rule_rev": rule.rev if rule else None,
        "rule_msg": rule.msg if rule else None,
        "rule_category": rule.category if rule else None,
        "dns_direction": dns.direction if dns else None,
        "dns_query": dns.query if dns else None,
        "dns_rrtype": dns.rrtype if dns else None,
        "dns_rcode": dns.rcode if dns else None,
        "dns_answers": json.dumps(list(dns.answers)) if dns else None,
        "http_hostname": http.hostname if http else None,
        "http_url_path": http.url_path if http else None,
        "http_url_query": http.url_query if http else None,
        "http_method": http.method if http else None,
        "http_status": http.status if http else None,
        "http_user_agent": http.user_agent if http else None,
        "raw_file_sha256": ev.raw_ref.file_sha256,
        "raw_line_no": ev.raw_ref.line_no,
        "ingest_id": ingest_id,
    }


class Store:
    def __init__(self, path: str | Path):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def begin_ingest(self, *, source_id: str, file_path: str, file_sha256: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO ingests (source_id, file_path, file_sha256, ingested_at,"
            " lines_total, stored, duplicates, unsupported, invalid)"
            " VALUES (?, ?, ?, ?, 0, 0, 0, 0, 0)",
            (source_id, file_path, file_sha256, utc_iso(datetime.now(UTC))),
        )
        return int(cur.lastrowid)

    def insert_event(self, ev: NormalizedEvent, ingest_id: int) -> bool:
        """저장하면 True, 같은 fingerprint가 이미 있으면 False (멱등)."""
        cur = self.conn.execute(_INSERT, _row(ev, ingest_id))
        return cur.rowcount == 1

    def finish_ingest(self, ingest_id: int, counts: dict) -> None:
        self.conn.execute(
            "UPDATE ingests SET lines_total=?, stored=?, duplicates=?, unsupported=?, invalid=?"
            " WHERE ingest_id=?",
            (
                counts["lines_total"],
                counts["stored"],
                counts["duplicates"],
                counts["unsupported"],
                counts["invalid"],
                ingest_id,
            ),
        )
        self.conn.commit()

    def count_events(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
