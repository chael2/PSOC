"""상관 분석 v0: 같은 client_ip + 시간 창으로 이벤트를 묶고 위협 정보와 대조한다.

결과(인시던트)는 관찰이 아니라 **추론**이다. 그래서 묶은 규칙과 근거(reasons)를 함께 저장한다.
관찰 데이터(events)는 바꾸지 않는다.
"""

import hashlib
import json
from datetime import datetime

from psoc.models import TIEntry
from psoc.ti import match_domain

RULE = "same_src_window"
DEFAULT_WINDOW_SECONDS = 600
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _rank(sev: str | None) -> int:
    return SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else 0


def _bump(sev: str) -> str:
    return SEVERITY_ORDER[min(_rank(sev) + 1, len(SEVERITY_ORDER) - 1)]


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def group_events(rows, window_seconds: int) -> list[list]:
    """client_ip별로 시간순 정렬하고, 앞 이벤트와 간격이 window를 넘으면 새 묶음으로 나눈다."""
    ordered = sorted(rows, key=lambda r: (r["client_ip"], r["observed_at"], r["raw_line_no"]))
    groups: list[list] = []
    for row in ordered:
        if groups:
            last = groups[-1][-1]
            gap = (_ts(row["observed_at"]) - _ts(last["observed_at"])).total_seconds()
            if last["client_ip"] == row["client_ip"] and gap <= window_seconds:
                groups[-1].append(row)
                continue
        groups.append([row])
    return groups


def match_indicators(row, indicators: list[TIEntry]) -> list[dict]:
    """이벤트 한 건의 주소·도메인 필드를 위협 정보와 대조한다."""
    ips = {"src_ip": row["src_ip"], "dest_ip": row["dest_ip"]}
    domains = {"dns_query": row["dns_query"], "http_hostname": row["http_hostname"]}
    answers = json.loads(row["dns_answers"]) if row["dns_answers"] else []

    found = []
    for ind in indicators:
        if ind.type == "ip":
            fields = list(ips.items()) + [("dns_answer", a) for a in answers]
            hits = [(f, v) for f, v in fields if v == ind.value]
        else:
            hits = [(f, v) for f, v in domains.items() if match_domain(v, ind.value)]
        for field, value in hits:
            found.append(
                {
                    "event_id": row["event_id"],
                    "field": field,
                    "value": value,
                    "indicator_type": ind.type,
                    "indicator": ind.value,
                    "source": ind.source,
                    "description": ind.description,
                }
            )
    return found


def build_incident(group: list, indicators: list[TIEntry], window_seconds: int) -> dict | None:
    alerts = [r for r in group if r["kind"] == "alert"]
    matches = [m for r in group for m in match_indicators(r, indicators)]
    if not alerts and not matches:
        return None  # 정상 트래픽만 있는 묶음은 인시던트가 아니다

    client_ip = group[0]["client_ip"]
    start, end = group[0]["observed_at"], group[-1]["observed_at"]
    reasons = [
        f"{RULE}: 같은 client_ip({client_ip})의 이벤트를 {window_seconds}초 이내 간격으로 묶음"
    ]

    severity = "info"
    title_parts = []
    if alerts:
        severity = max((a["severity"] or "info" for a in alerts), key=_rank)
        by_msg: dict[str, int] = {}
        for a in alerts:
            by_msg[a["rule_msg"]] = by_msg.get(a["rule_msg"], 0) + 1
        top = max(by_msg, key=lambda m: (by_msg[m], m))
        title_parts.append(f"{top} ×{by_msg[top]}")
        reasons.append(f"Suricata 알림 {len(alerts)}건, 최고 심각도 {severity}")
    if matches:
        names = sorted({f"{m['indicator']}({m['indicator_type']})" for m in matches})
        reasons.append(f"위협 정보 일치 {len(matches)}건: {', '.join(names)}")
        severity = _bump(severity) if alerts else "medium"
        reasons.append(f"위협 정보 일치로 심각도 산정: {severity}")
        title_parts.append("위협 정보 일치")

    digest = hashlib.sha256(f"{RULE}|{client_ip}|{start}".encode()).hexdigest()[:12]
    return {
        "row": {
            "incident_id": f"inc-{digest}",
            "client_ip": client_ip,
            "start_at": start,
            "end_at": end,
            "severity": severity,
            "title": " / ".join(title_parts) + f" ({client_ip})",
            "rule": RULE,
            "window_seconds": window_seconds,
            "event_count": len(group),
            "alert_count": len(alerts),
            "ti_match_count": len(matches),
        },
        "reasons": reasons,
        "event_ids": [r["event_id"] for r in group],
        "matches": matches,
    }


def run_correlation(store, indicators: list[TIEntry], window_seconds: int = DEFAULT_WINDOW_SECONDS):
    if window_seconds <= 0:
        raise ValueError("window_seconds는 양수여야 한다")
    groups = group_events(store.events_for_correlation(), window_seconds)
    incidents = [i for g in groups if (i := build_incident(g, indicators, window_seconds))]
    store.replace_incidents(incidents)
    return incidents
