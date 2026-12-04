"""인시던트 화면용 요약 계산. 관찰 데이터(events)에서 계산한 값만 쓰고, 저장은 하지 않는다."""

import json
from collections import Counter
from datetime import datetime

from psoc.correlate import SEVERITY_ORDER


def fmt_duration(start: str, end: str) -> str:
    seconds = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    if seconds < 60:
        return f"{seconds:.1f}초"
    minutes, rest = divmod(int(seconds), 60)
    return f"{minutes}분 {rest}초"


def analyze(client_ip: str, events) -> dict:
    """이벤트 목록에서 유형별 개수, 접촉 대상, 발동한 룰 요약을 계산한다."""
    kinds = Counter(e["kind"] for e in events)

    peers, domains = set(), set()
    for e in events:
        if e["kind"] != "dns":  # DNS의 상대는 리졸버라서 접촉 대상에서 뺀다
            peers.add(e["dest_ip"] if e["client_ip"] == e["src_ip"] else e["src_ip"])
        for name in (e["dns_query"], e["http_hostname"]):
            if name:
                domains.add(name.lower())
    peers.discard(client_ip)

    rules: dict[tuple, dict] = {}
    for e in events:
        if e["kind"] != "alert":
            continue
        key = (e["rule_sid"], e["rule_msg"], e["rule_category"], e["severity"])
        r = rules.setdefault(key, {"count": 0, "first": e["observed_at"], "last": e["observed_at"]})
        r["count"] += 1
        r["first"] = min(r["first"], e["observed_at"])
        r["last"] = max(r["last"], e["observed_at"])
    rule_rows = [
        {"sid": k[0], "msg": k[1], "category": k[2], "severity": k[3], **v}
        for k, v in rules.items()
    ]
    rule_rows.sort(key=lambda r: (-SEVERITY_ORDER.index(r["severity"] or "info"), r["sid"]))

    return {
        "kinds": dict(sorted(kinds.items())),
        "peers": sorted(peers),
        "domains": sorted(domains),
        "rules": rule_rows,
    }


def detail_fields(e) -> list[tuple[str, str]]:
    """이벤트 한 건의 세부 필드를 (이름, 값) 목록으로 만든다. 비어 있는 값은 뺀다."""
    pairs: list[tuple[str, object]] = [
        ("프로토콜", e["proto"]),
        ("출발지 포트", e["src_port"]),
        ("목적지 포트", e["dest_port"]),
        ("client_ip(주체)", e["client_ip"]),
        ("community_id", e["community_id"]),
        ("flow_id", e["flow_id"]),
        ("심각도", e["severity"]),
        ("룰 SID / rev", f"{e['rule_sid']} / {e['rule_rev']}" if e["rule_sid"] else None),
        ("룰 분류", e["rule_category"]),
        ("HTTP 메서드", e["http_method"]),
        ("HTTP 호스트", e["http_hostname"]),
        ("HTTP 경로", e["http_url_path"]),
        ("HTTP 쿼리", e["http_url_query"]),
        ("HTTP 상태", e["http_status"]),
        ("User-Agent", e["http_user_agent"]),
        ("DNS 방향", e["dns_direction"]),
        ("DNS 질의", e["dns_query"]),
        ("DNS 유형", e["dns_rrtype"]),
        ("DNS rcode", e["dns_rcode"]),
        ("DNS 응답", ", ".join(json.loads(e["dns_answers"])) if e["dns_answers"] else None),
        ("event_id", e["event_id"]),
        ("원본 파일 sha256", e["raw_file_sha256"]),
        ("원본 줄 번호", e["raw_line_no"]),
    ]
    return [(label, str(v)) for label, v in pairs if v not in (None, "", "[]")]
