"""정규화 이벤트 모델 (docs/design/event-schema.md 공통 형식의 MVP 부분집합).

외부 입력(eve.json)에서 온 값은 이 모델을 통과해야 저장된다. 알 수 없는 필드는 거부한다.
"""

import ipaddress
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, field_validator

Severity = Literal["info", "low", "medium", "high", "critical"]
Kind = Literal["alert", "dns", "http"]

MAX_URL_QUERY = 8 * 1024
MAX_USER_AGENT = 1024
MAX_STR = 2048
MAX_DNS_ANSWERS = 32


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class RawRef(_Strict):
    """원본 eve.json 줄을 가리키는 참조 (증거 출처 보존)."""

    file_sha256: str
    line_no: int


class Rule(_Strict):
    sid: int
    rev: int | None = None
    msg: str
    category: str | None = None


class DnsInfo(_Strict):
    direction: Literal["request", "response"]
    query: str | None = None
    rrtype: str | None = None
    rcode: str | None = None
    answers: tuple[str, ...] = ()


class HttpInfo(_Strict):
    hostname: str | None = None
    url_path: str | None = None
    url_query: str | None = None
    method: str | None = None
    status: int | None = None
    user_agent: str | None = None


class NormalizedEvent(_Strict):
    event_id: str
    fingerprint: str
    kind: Kind
    observed_at: datetime
    # 이벤트의 "주체" 호스트. DNS 응답은 출발지가 리졸버이므로 dest_ip가 질의한 호스트다.
    # 원본 값에서 규칙으로 계산한 파생 값이다 (관찰 값은 src_ip/dest_ip).
    client_ip: str
    src_ip: str
    src_port: int | None = None
    dest_ip: str
    dest_port: int | None = None
    proto: str | None = None
    community_id: str | None = None
    flow_id: int | None = None
    severity: Severity | None = None
    rule: Rule | None = None
    dns: DnsInfo | None = None
    http: HttpInfo | None = None
    raw_ref: RawRef

    @field_validator("src_ip", "dest_ip", "client_ip")
    @classmethod
    def _valid_ip(cls, v: str) -> str:
        return str(ipaddress.ip_address(v))

    @field_validator("src_port", "dest_port")
    @classmethod
    def _valid_port(cls, v: int | None) -> int | None:
        if v is not None and not 0 <= v <= 65535:
            raise ValueError("포트 범위 밖")
        return v

    @field_validator("observed_at")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("시간대 없는 시각은 허용하지 않는다")
        return v.astimezone(UTC)


class TIEntry(_Strict):
    """로컬 위협 정보 한 줄 (IP 또는 도메인)."""

    type: Literal["ip", "domain"]
    value: str
    source: str
    description: str = ""
