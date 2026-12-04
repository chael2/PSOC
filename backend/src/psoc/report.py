"""터미널 리포트. 이벤트 값은 공격자가 조작할 수 있으므로 제어 문자를 걸러 출력한다."""

import json

from psoc.correlate import SEVERITY_ORDER


def safe(value, limit: int = 120) -> str:
    """제어 문자(터미널 이스케이프 포함)를 '?'로 바꾸고 길이를 제한한다."""
    text = "" if value is None else str(value)
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def sorted_incidents(incidents):
    return sorted(incidents, key=lambda i: (-SEVERITY_ORDER.index(i["severity"]), i["start_at"]))


def event_summary(e) -> str:
    if e["kind"] == "alert":
        return f"sid {e['rule_sid']} {safe(e['rule_msg'])}"
    if e["kind"] == "dns":
        answers = ", ".join(json.loads(e["dns_answers"] or "[]"))
        return f"{e['dns_direction']} {safe(e['dns_query'])} {safe(answers)}".strip()
    return f"{safe(e['http_method'])} {safe(e['http_hostname'])}{safe(e['http_url_path'])}"


def render_list(incidents) -> str:
    if not incidents:
        return "인시던트 없음"
    lines = [
        f"인시던트 {len(incidents)}건 (추론 결과입니다. 근거는 상세에서 확인하세요)",
        f"{'ID':<17}{'심각도':<9}{'client_ip':<16}{'시작(UTC)':<21}"
        f"{'이벤트':>5}{'알림':>5}{'TI':>4}  제목",
    ]
    for i in sorted_incidents(incidents):
        lines.append(
            f"{i['incident_id']:<17}{i['severity']:<9}{i['client_ip']:<16}"
            f"{i['start_at'][:19]:<21}{i['event_count']:>5}{i['alert_count']:>5}"
            f"{i['ti_match_count']:>4}  {safe(i['title'])}"
        )
    return "\n".join(lines)


def render_detail(incident, events, matches) -> str:
    i = incident
    lines = [
        f"{i['incident_id']}  심각도 {i['severity']}  {safe(i['title'])}",
        f"기간 {i['start_at']} ~ {i['end_at']} (UTC)",
        "",
        "[추론 근거]",
        *[f"  - {safe(r, 200)}" for r in json.loads(i["reasons"])],
        "",
        f"[관찰된 이벤트 {len(events)}건]",
    ]
    for e in events:
        lines.append(
            f"  {e['observed_at'][11:23]} {e['kind']:<5} {safe(e['src_ip'])}->{safe(e['dest_ip'])}"
            f"  {event_summary(e)}  (원본 줄 {e['raw_line_no']})"
        )
    lines += ["", f"[위협 정보 일치 {len(matches)}건]"]
    for m in matches:
        lines.append(
            f"  {m['field']}={safe(m['value'])} ~ {m['indicator']} "
            f"({m['indicator_type']}, {m['source']})"
        )
    return "\n".join(lines)
