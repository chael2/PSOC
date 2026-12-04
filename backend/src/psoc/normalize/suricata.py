"""Suricata eve.json 줄 하나를 NormalizedEvent로 바꾼다.

필드 화이트리스트 방식이다 (레거시 `secsim/events.py`의 접근을 참고해 새로 작성했다).
레거시와 달리 쿼리 문자열과 User-Agent를 보존하고(탐지 증거), 원본 줄 위치(`raw_ref`)를 남긴다.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime

from psoc.models import (
    MAX_DNS_ANSWERS,
    MAX_STR,
    MAX_URL_QUERY,
    MAX_USER_AGENT,
    DnsInfo,
    HttpInfo,
    NormalizedEvent,
    RawRef,
    Rule,
)

SUPPORTED = {"alert", "dns", "http"}
MAX_LINE_BYTES = 1024 * 1024
_SEVERITY = {1: "high", 2: "medium", 3: "low"}


class InvalidLine(ValueError):
    """형식이 잘못된 줄. 건너뛰고 개수만 센다."""


class UnsupportedEvent(Exception):
    """지원하지 않는 event_type (flow, stats 등). 오류가 아니라 건너뜀이다."""


def fingerprint(source_id: str, raw: bytes) -> str:
    return hashlib.sha256(source_id.encode() + b"\0" + raw).hexdigest()


def _parse_time(value) -> datetime:
    if not isinstance(value, str):
        raise InvalidLine("timestamp가 없거나 문자열이 아니다")
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z")  # noqa: DTZ007 (%z 포함)
    except ValueError as exc:
        raise InvalidLine(f"timestamp 형식 오류: {value[:40]!r}") from exc
    return dt.astimezone(UTC)


def _s(value, limit: int = MAX_STR) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    return value[:limit]


def _int(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _split_url(url) -> tuple[str | None, str | None]:
    if not isinstance(url, str):
        return None, None
    path, sep, query = url.partition("?")
    return path[:MAX_STR], (query[:MAX_URL_QUERY] if sep else None)


def _dns(d: dict) -> DnsInfo:
    dns = d.get("dns")
    if not isinstance(dns, dict):
        raise InvalidLine("dns 객체가 없다")
    direction = dns.get("type")
    if direction not in ("request", "response"):
        raise InvalidLine(f"알 수 없는 dns.type: {direction!r}")
    queries = dns.get("queries")
    first = {}
    if isinstance(queries, list) and queries and isinstance(queries[0], dict):
        first = queries[0]
    answers = []
    raw_answers = dns.get("answers")
    if isinstance(raw_answers, list):
        for a in raw_answers[:MAX_DNS_ANSWERS]:
            if isinstance(a, dict) and a.get("rdata") is not None:
                answers.append(_s(a["rdata"]))
    return DnsInfo(
        direction=direction,
        query=_s(first.get("rrname")),
        rrtype=_s(first.get("rrtype"), 32),
        rcode=_s(dns.get("rcode"), 32),
        answers=tuple(answers),
    )


def _http(d: dict) -> HttpInfo:
    http = d.get("http")
    if not isinstance(http, dict):
        raise InvalidLine("http 객체가 없다")
    path, query = _split_url(http.get("url"))
    return HttpInfo(
        hostname=_s(http.get("hostname")),
        url_path=path,
        url_query=query,
        method=_s(http.get("http_method"), 32),
        status=_int(http.get("status")),
        user_agent=_s(http.get("http_user_agent"), MAX_USER_AGENT),
    )


def _rule(d: dict) -> tuple[Rule, str]:
    alert = d.get("alert")
    if not isinstance(alert, dict) or _int(alert.get("signature_id")) is None:
        raise InvalidLine("alert.signature_id가 없다")
    severity = _SEVERITY.get(alert.get("severity"), "info")
    rule = Rule(
        sid=alert["signature_id"],
        rev=_int(alert.get("rev")),
        msg=_s(alert.get("signature")) or "",
        category=_s(alert.get("category")),
    )
    return rule, severity


def normalize_line(
    raw: bytes, *, source_id: str, file_sha256: str, line_no: int
) -> NormalizedEvent:
    """한 줄을 정규화한다. 잘못된 줄은 InvalidLine, 지원하지 않는 유형은 UnsupportedEvent."""
    if len(raw) > MAX_LINE_BYTES:
        raise InvalidLine("줄이 너무 길다")
    try:
        d = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise InvalidLine("JSON 파싱 실패") from exc
    if not isinstance(d, dict):
        raise InvalidLine("JSON 객체가 아니다")

    kind = d.get("event_type")
    if kind not in SUPPORTED:
        raise UnsupportedEvent(str(kind))

    src_ip, dest_ip = d.get("src_ip"), d.get("dest_ip")
    if not isinstance(src_ip, str) or not isinstance(dest_ip, str):
        raise InvalidLine("src_ip/dest_ip가 없다")

    fields: dict = {}
    if kind == "alert":
        fields["rule"], fields["severity"] = _rule(d)
        if isinstance(d.get("http"), dict):
            fields["http"] = _http(d)
    elif kind == "dns":
        fields["dns"] = _dns(d)
    else:
        fields["http"] = _http(d)

    # DNS 응답은 출발지가 리졸버이므로 질의한 호스트(dest_ip)를 주체로 본다.
    is_dns_response = kind == "dns" and fields["dns"].direction == "response"
    try:
        return NormalizedEvent(
            event_id=str(uuid.uuid4()),
            fingerprint=fingerprint(source_id, raw),
            kind=kind,
            observed_at=_parse_time(d.get("timestamp")),
            client_ip=dest_ip if is_dns_response else src_ip,
            src_ip=src_ip,
            src_port=_int(d.get("src_port")),
            dest_ip=dest_ip,
            dest_port=_int(d.get("dest_port")),
            proto=_s(d.get("proto"), 16),
            community_id=_s(d.get("community_id"), 64),
            flow_id=_int(d.get("flow_id")),
            raw_ref=RawRef(file_sha256=file_sha256, line_no=line_no),
            **fields,
        )
    except ValueError as exc:  # pydantic ValidationError는 ValueError의 하위 클래스
        raise InvalidLine(f"검증 실패: {str(exc).splitlines()[0]}") from exc
