# PSOC 이벤트 스키마

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17). 아직 승인되지 않았다.

개정 3.1 (2026-11-17, T01 후속): Redis 결정 B(P1-Q2 대화상 결정, ADR-0025 승인 대기)에 맞춰 §1·§2·§3을 고쳤다. Redis Streams는 Phase 2d부터 쓰고, 수집 정합성의 기준은 PostgreSQL이다. §3의 새 형식은 **제안**이며, 확정은 2d 설계에서 한다.

태그: **[V]** 검증됨 (레거시) · **[R]** 권고 · **[A]** 가정 · **[Q]** 미해결 질문

모든 스키마는 코드의 Pydantic v2 모델이 기준(source of truth)이다. 빌드 단계에서 JSON Schema를 `docs/api/`로 내보낸다 [R]. 타임스탬프는 `Z`로 끝나는 RFC 3339 UTC 형식이고, IP는 IPv4/IPv6로 검증한 문자열이다.

---

## 1. 스키마 묶음

| 묶음 | 쓰이는 곳 | 목적 |
|---|---|---|
| **스트림 봉투(envelope)** | 모든 Redis Streams 메시지 | 라우팅, 버전 관리, 추적 |
| **원본 배치 기록** (`raw_batches`, 원본 저장소) | `ingest-api`·로컬 커넥터 → 정규화기 | 신뢰할 수 없는 원본 바이트와 해시. 정합성의 기준 (2c부터) |
| **원본 도착 신호** (`psoc.events.raw`) | 수집 경로 → 정규화기 | 원본 바이트 없이 `raw_ref`만 담은 신호 (2d부터, 제안) |
| **Common Event v1** (`psoc.events.normalized`, `events` 테이블) | 정규화기 → 모든 모듈 | 정규화된 형식 |
| **경보·인시던트·ActionRequest 변경 이벤트** | `psoc.alerts.changed`, `psoc.incidents.changed`, `psoc.soar.actions` | 도메인 알림 |
| **감사 레코드** | `audit_log` | 책임 추적 |

## 2. 스트림 봉투

> Redis Streams는 **Phase 2d부터** 도입한다 (ADR-0004, ADR-0025). 2c까지는 이 절의 스트림이 없고, 수집은 PostgreSQL `raw_batches` 커밋으로 끝난다. 2d부터도 스트림은 "처리할 것이 생겼다"는 신호 전달 계층이며, 메시지가 유실되거나 중복되어도 PostgreSQL 기준 대조 작업과 멱등성으로 결과가 같아야 한다.

```json
{
  "msg_id": "8c7e2c1e-2d0b-4a8e-9f3c-1d2b0e7f9a10",
  "type": "events.raw",
  "schema_version": "1",
  "produced_at": "2026-11-17T09:12:03.120Z",
  "producer": "ingest-api:source:security-vm-1",
  "trace_id": "4f2a…",
  "payload": { }
}
```

Redis Streams는 필드·값 쌍을 저장하므로, 봉투는 정규화된(canonical) JSON 하나를 담은 `data` 필드로 직렬화한다 [R]. 스트림 엔트리 ID(`<ms>-<seq>`)는 전송 계층 메타데이터일 뿐이다. 소비자는 `msg_id`와 페이로드 안의 식별자로 멱등성을 확보한다.

### 스트림 [R]

| 스트림 | 발행자 | 소비자 (그룹) | 페이로드 |
|---|---|---|---|
| `psoc.events.raw` | `ingest-api`, 로컬 커넥터 (`raw_batches` 커밋 뒤) | `normalize` | §3.2 (참조만) |
| `psoc.events.normalized` | 정규화기 | `detect`, `enrich`, `endpoint` | `{event_id, observed_at, kind, source_id}` (전체 이벤트가 아니라 참조) |
| `psoc.alerts.changed` | detect, api | `soar`, `notify` (나중에) | `{alert_id, change: created|updated|status, severity}` |
| `psoc.incidents.changed` | api | `soar` | `{incident_id, change}` |
| `psoc.soar.actions` | api (승인 시), soar | `soar` | `{action_request_id, request_hash}` |
| `psoc.analysis.jobs` | api | `analysis`, `sandbox` | `{job_id}` |
| `psoc.dlq.<stream>` | 프레임워크 | (수동 처리) | `{original, error, attempts}` |

규칙: 메시지에는 **본문이 아니라 ID**를 담는다. 소비자는 PostgreSQL에서 최신 상태를 읽으므로 오래된 메시지가 최신 상태를 덮어쓸 수 없다 [R].

개정 3까지는 `events.raw`를 예외로 두고 원본 바이트를 메시지에 한 번 실어 날랐다. Redis 결정 B에서는 원본이 이미 `raw_batches` 커밋으로 저장된 뒤에 신호를 보내므로 바이트를 실어 나를 이유가 없다. 그래서 **예외를 없애는 것을 제안한다** [R]. 근거와 남은 질문은 §3.3에 있다.

## 3. 원본 기록과 도착 신호

### 3.1 PostgreSQL 기준 원본 기록 (2c부터)

`ingest-api`는 원본 바이트를 파싱하기 전에 저장하고, 배치 레코드를 `raw_batches`에 커밋한 뒤 `202`를 응답한다 (component-design §5.1, ADR-0025). 이 기록이 "무엇을 받았는가"의 기준이다.

`raw_batches` 레코드가 담아야 할 정보 [R] (컬럼 이름과 타입은 2c 설계에서 확정한다):

| 정보 | 설명 |
|---|---|
| `batch_id` | 배치 식별자 (예: `b-20261117-0912-3b1f-0007`). `raw_ref.batch_id`가 가리키는 값 |
| `source_id`, `source_kind` | 토큰에 묶인 소스와 형식 (`suricata_eve` 등) |
| `received_at` | PSOC가 붙인 수신 시각 (UTC). 소스 자체 시각은 정규화 때 `observed_at`으로 추출한다 |
| `line_count`, `byte_size`, `encoding` | 배치 크기와 인코딩 |
| 배치 sha256, 줄 단위 sha256 | 원본 무결성과 증거 출처(provenance) 확인용 |
| 정규화 진행 위치 | 어디까지 처리했는지. 대조 작업은 이 값으로 미처리 배치를 찾는다 (2d) |
| `Idempotency-Key` 연결 | 같은 배치를 다시 보내도 새 배치가 생기지 않게 한다 (API §1) |

원본 바이트는 변경 불가(append-only)로 다루고, Common Event에는 복사하지 않는다 (§4 필드 규칙). 정규화기는 `raw_ref`로 원본 저장소에서 읽는다.

### 3.2 Redis 도착 신호 (`events.raw` 페이로드, 2d부터, 제안)

`raw_batches` 커밋 **뒤에** 발행한다. 발행이 실패해도 수집 요청은 실패시키지 않는다 (component-design §5.1).

```json
{
  "source_id": "3b1f…",
  "source_kind": "suricata_eve",
  "received_at": "2026-11-17T09:12:03.118Z",
  "raw_ref": {
    "store": "raw",
    "batch_id": "b-20261117-0912-3b1f-0007",
    "line_from": 1,
    "line_to": 5000,
    "sha256": "<배치 sha256>"
  }
}
```

- 메시지는 식별자와 참조만 담는다: `source_id`, `source_kind`, `received_at`, `raw_ref`(배치 ID, 줄 범위, 배치 해시). 봉투의 `msg_id`·`trace_id`는 §2와 같다.
- 정규화기는 메시지를 받으면 `raw_batches`에서 배치 상태와 진행 위치를 다시 읽고, 처리하지 않은 줄만 원본 저장소에서 읽는다. 같은 신호가 두 번 와도 결과가 같다 (멱등성).
- 개정 3의 `encoding`, `raw`(64 KiB 제한), `raw_truncated` 필드는 이 제안에서 뺀다. `encoding`은 `raw_batches`에 둔다.

### 3.3 원본 바이트를 메시지에 넣지 않는 근거와 남은 질문

근거 [R]:
- 원본은 신호 발행 전에 이미 PostgreSQL 기준으로 저장되어 있다. 메시지에 다시 실으면 같은 원본이 두 곳에 생기고, 어느 쪽이 기준인지 흐려진다 (ADR-0025, 독립 리뷰 HI-02·AI-05: 처리 기준은 `raw_batches`, Redis는 신호).
- 신뢰할 수 없는 원본 바이트를 Redis에 두지 않으면 Redis 쪽 노출 범위, 메모리 사용량, 스트림 트리밍에 따른 보존 문제가 줄어든다. 이 항목은 이 문서의 판단이며 [A] 측정하지 않았다.
- 정규화기가 항상 원본 저장소에서 읽으면 처리 경로가 하나가 된다. 개정 3에서는 64 KiB보다 긴 줄만 원본 저장소에서 읽어서 경로가 둘이었다.

남은 질문 [Q] (근거가 부족해 확정하지 않는다):
- 원본 바이트를 어디에 저장하는가: PostgreSQL 안(예: 배치 단위 `bytea`)인가, PostgreSQL이 해시와 위치를 기록하는 별도 원본 저장소(파일, 배치를 닫을 때 fsync)인가. 현재 문서들은 "원본 저장소"와 "PostgreSQL에 기록"을 함께 쓰고 있다. 2c 설계에서 정한다.
- 신호 단위: 배치마다 메시지 하나인가, 큰 배치를 줄 범위로 나누는가. 위 예시의 `line_from`·`line_to`는 나누는 경우를 위한 자리이다.
- 정규화기가 원본 저장소를 읽을 때 드는 비용과 지연. 2d에서 측정한다.
- 로컬 커넥터(Phase 3)도 같은 `raw_batches` 경로를 쓰는가.

## 4. Common Event v1

필드 이름은 Elastic Common Schema(ECS)를 참고했다. 나중에 OpenSearch 매핑을 쉽게 만들기 위해서지만, 쓰는 것은 일부뿐이다 [R]. 최상위 필드는 **고정(closed)**이고, 소스별 필드는 `attributes`에 넣는다.

```json
{
  "event_id": "6a0d…",
  "schema_version": "1",
  "fingerprint": "sha256:9f1c…",
  "kind": "alert",
  "category": "network",
  "observed_at": "2026-11-17T09:12:02.998Z",
  "ingested_at": "2026-11-17T09:12:03.201Z",
  "source": {
    "id": "3b1f…",
    "kind": "suricata_eve",
    "trust": "lab",
    "sensor": "lab-sensor-1"
  },
  "raw_ref": { "store": "raw", "batch_id": "b-20261117-0912-3b1f-0007", "line_no": 1842, "sha256": "e3b0c442…" },
  "severity": "high",
  "network": {
    "src_ip": "172.28.0.10", "src_port": 51234,
    "dst_ip": "172.28.0.20", "dst_port": 80,
    "transport": "tcp", "community_id": "1:Xy…"
  },
  "http": {
    "method": "GET", "status": 200, "host": "dvwa",
    "url_path": "/vulnerabilities/sqli/",
    "url_query": "id=1%27+OR+%271%27%3D%271&Submit=Submit",
    "user_agent": "secsim/20261117T091200Z-a1b2c3/sqli_tautology"
  },
  "dns": null,
  "tls": null,
  "rule": {
    "engine": "suricata", "id": "9000010", "rev": 2,
    "name": "SECSIM SQLi tautology in query",
    "category": "Web Application Attack",
    "ref": "suricata:9000010:2"
  },
  "labels": { "lab_run_id": "20261117T091200Z-a1b2c3", "lab_step_id": "sqli_tautology" },
  "attributes": { "suricata": { "flow_id": 123456789, "tx_id": 0, "app_proto": "http" } }
}
```

### 필드 규칙

| 필드 | 규칙 |
|---|---|
| `event_id` | 정규화기가 부여하는 UUID |
| `fingerprint` | `sha256(source_id ‖ 원본 바이트)`. 같은 줄을 다시 수집하면 같은 값이 나오므로 저장이 멱등적이다. |
| `kind` | 네트워크: `alert` · `http` · `dns` · `tls` · `flow` · `fileinfo` · `anomaly` · `sensor_stats`. 엔드포인트: 아래 "엔드포인트 블록" 참조. 기타: `sensor_pcap` · `agent_heartbeat` · `lab_step` · `unknown` |
| `category` | `network` · `endpoint` · `analysis` · `lab` · `platform` |
| `observed_at` | 소스의 타임스탬프를 UTC로 변환한 값. 없거나 파싱할 수 없으면 `received_at`을 쓰고 `labels.observed_at_estimated = true`로 표시한다 [R]. |
| `severity` | `info` · `low` · `medium` · `high` · `critical`. Suricata `alert.severity`는 1→high, 2→medium, 3→low, 그 외→info로 매핑하며, 룰별로 재정의할 수 있다 [R]. |
| `http.url_query` | 탐지 증거이므로 보존한다. 길이는 8 KiB로 제한. **[Q]** Q-12: `home` 신뢰 수준 소스의 마스킹 정책. |
| `http.user_agent` | 보존한다. 길이는 1 KiB로 제한. |
| Cookie, Authorization, 요청·응답 본문, `payload`/`payload_printable` | Common Event에 **절대** 복사하지 않는다. `raw_ref`로만 접근할 수 있다(권한 필요, 감사 대상) [R]. 레거시의 화이트리스트 원칙을 확장한 것이다 [V]. |
| `labels.lab_*` | `source.trust == "lab"`이고 User-Agent가 레거시 태그 정규식 `^secsim/(\d{8}T\d{6}Z-[0-9a-f]{6})/([a-z0-9][a-z0-9_]{0,63})$` [V]와 일치할 때**만** 설정한다 |
| `attributes` | 소스별 자유 형식. 직렬화했을 때 최대 32 KiB. 권한 판단이나 상관분석 키로는 쓰지 않는다. |

### Suricata 매핑 (초기)

| EVE `event_type` | `kind` | 매핑되는 블록 |
|---|---|---|
| `alert` | `alert` | network, http (있으면), rule, severity |
| `http` | `http` | network, http |
| `dns` | `dns` | network, dns `{query, rrtype, rcode, answers[] ≤ 32}` |
| `tls` | `tls` | network, tls `{sni, version, ja3/ja4 (있으면), subject, issuer, not_after}` |
| `flow` | `flow` | network, `attributes.suricata.flow {pkts, bytes, state}` |
| `fileinfo` | `fileinfo` | network, `file {name, size, sha256 (있으면)}` |
| `anomaly` | `anomaly` | network, `attributes` |
| `stats` | `sensor_stats` | `attributes` (소스 상태 판단에 사용) |
| 그 밖의 유형 | `unknown` | `attributes.event_type`, raw_ref |

정규화 실패(스키마에 맞지 않는 출력)는 `raw_ref`와 함께 DLQ로 보내고, 조용히 버리지 않는다. 레거시의 로드 상태 집계 방식과 같다 [V].

### Zeek 매핑 [R]

| Zeek 로그 | `kind` | 비고 |
|---|---|---|
| `conn` | `flow` | `uid` → `labels.zeek_uid`. `community_id`는 기록되는 경우에만 [A]. 바이트, 패킷, `conn_state`, `history`는 `attributes.zeek`에. |
| `dns` | `dns` | query, qtype, rcode, answers |
| `http` | `http` | method, host, uri (경로와 쿼리로 분리), status, user_agent |
| `ssl` / `x509` | `tls` | server_name, version, ja3 (패키지가 로드된 경우), 인증서 subject·issuer |
| `files` | `fileinfo` | fuid, mime, 해시 (활성화된 경우), size |
| `notice` | `alert` | `rule.engine = zeek`, `rule.id = note` (예: `Scan::Port_Scan`) |
| `weird` | `anomaly` | |

### 엔드포인트 블록 [R]

선택적 최상위 블록 추가: `host`, `process`, `file`, `registry`, `winlog`.

```json
{
  "kind": "process_start", "category": "endpoint",
  "observed_at": "2026-11-17T10:01:22.413Z",
  "source": { "id": "…", "kind": "winlog_agent", "trust": "home", "sensor": "win11-host" },
  "host": { "asset_id": "…", "name": "WIN11-HOST", "os": "windows" },
  "process": {
    "guid": "{6d3f…}", "pid": 4120, "image": "C:\\Windows\\System32\\cmd.exe",
    "command_line": "cmd.exe /c whoami", "user": "WIN11-HOST\\owner", "integrity": "Medium",
    "hashes": { "sha256": "…" },
    "parent": { "guid": "{1a2b…}", "pid": 3300, "image": "C:\\Windows\\explorer.exe" }
  },
  "winlog": { "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon",
              "event_id": 1, "record_id": 99812, "computer": "WIN11-HOST" },
  "attributes": { "winlog": { "event_data": { "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami", "…": "…" } } }
}
```

| Sysmon EID | `kind` | 블록 |
|---|---|---|
| 1 | `process_start` | process (+부모), host |
| 3 | `network_connection` | process, network (+ PSOC가 **계산한** `community_id`) |
| 5 | `process_end` | process |
| 8 / 10 | `remote_thread` / `process_access` | process, `attributes.target_process` |
| 11 / 23 / 26 | `file_create` / `file_delete` | process, file |
| 12 / 13 / 14 | `registry_change` | process, registry `{key, value_name, data (≤ 4 KiB)}` |
| 15 | `file_stream` | process, file |
| 16 / 25 | `sensor_config` / `sensor_tamper` | host, attributes |
| 22 | `dns_query` | process, dns |
| 그 밖의 ID | `winlog_other` | winlog, attributes |

Windows Security·System 이벤트의 `kind` 예시: `auth_logon` (4624), `auth_failure` (4625), `process_start` (4688, Sysmon이 없을 때의 대체 수단), `account_change` (4720/4722/4738), `log_cleared` (1102), `service_install` (7045). **[Q] Q-3**: 최종 이벤트 ID 목록.

엔드포인트 데이터 필드 규칙:
- `observed_at`은 Sysmon `UtcTime`이나 이벤트 `SystemTime`(둘 다 UTC)에서 가져온다. 에이전트의 시계 오차(clock skew)는 heartbeat로 기록한다.
- `process.command_line`은 8 KiB로 제한하며 **민감 정보**다. 외부로 자동 제출하지 않고, 로그와 내보내기에서는 마스킹한다.
- **Sysmon EID 3의 Community ID**는 정규화기가 프로토콜, 출발지 IP·포트, 목적지 IP·포트로 계산한다(v1 알고리즘, seed 0). 그러면 교차 소스 룰이 Suricata·Zeek 흐름과 결합할 수 있다. 이렇게 맺은 결합은 `inferred`다(NAT 때문에 깨질 수 있다).
- `attributes.winlog.event_data`는 Sigma 매칭을 위해 원본 필드명을 그대로 유지한다.

## 5. 도메인 레코드 (API와 스트림 형식)

### 경보 (Alert)

```json
{
  "alert_id": "…", "title": "SECSIM SQLi tautology in query",
  "rule_ref": "suricata:9000010:2", "assertion": "observed",
  "severity": "high", "confidence": "medium",
  "status": "new", "disposition": null,
  "first_seen_at": "…Z", "last_seen_at": "…Z", "event_count": 3,
  "src_ip": "172.28.0.10", "dst_ip": "172.28.0.20",
  "evidence": { "event_ids": ["…"], "truncated": false }
}
```

### ActionRequest

```json
{
  "action_request_id": "…",
  "action_type": "block_ip", "action_class": "containment",
  "target": { "type": "ipv4", "value": "203.0.113.5" },
  "parameters": { "duration_s": 3600, "direction": "inbound" },
  "executor": "dry_run",
  "justification": "10분 동안 이 IP에서 high 등급 경보 3건",
  "evidence_refs": [{ "type": "alert", "id": "…" }],
  "rollback_plan": { "action_type": "unblock_ip", "target": { "type": "ipv4", "value": "203.0.113.5" } },
  "expires_at": "…Z",
  "status": "pending_approval",
  "request_hash": "sha256:…"
}
```

### 에이전트 태스크 (후반 Phase)

```json
{
  "task_id": "…", "agent_id": "…",
  "action": "firewall_block_ip",
  "parameters": { "rule_name": "PSOC-7f3a", "remote_ip": "203.0.113.5", "direction": "inbound" },
  "request_hash": "sha256:…", "nonce": "b64…", "not_after": "…Z",
  "signature": "ed25519:…"
}
```

### 감사 레코드

```json
{
  "seq": 10422, "occurred_at": "…Z",
  "actor": { "type": "user", "id": "…" },
  "action": "action_request.approve",
  "target": { "type": "action_request", "id": "…" },
  "outcome": "success", "request_id": "…", "ip": "127.0.0.1",
  "details": { "request_hash": "sha256:…" },
  "prev_hash": "sha256:…", "hash": "sha256:…"
}
```

## 6. 관찰(observed)과 추론(inferred)

**[R]** `CLAUDE.md`가 요구하는 대로 이 구분을 스키마 수준의 속성으로 만든다.

| 객체 | 필드 | `observed`의 의미 | `inferred`의 의미 |
|---|---|---|---|
| Common Event | (항상 observed) | 센서가 기록한 사실 | — |
| 경보 | `assertion` | 센서 시그니처가 발동 (Suricata 경보, Zeek notice) | PSOC 상관분석·Sigma 룰의 결론 |
| Finding | `basis` | 참조된 증거에서 바로 나오는 사실 | 분석가나 시스템의 추론 |
| 분석 결과 | `basis` | 예: "PE 섹션 .text 엔트로피 7.8" | 예: "패킹되었을 가능성 높음" |
| 지표 | `verdict` + `source_name` | — | 항상 출처의 주장이며 신뢰도가 붙음 |
| 기법 매핑 | `basis` | — | 항상 inferred (출처와 함께) |

UI는 `inferred` 항목을 구별되는 표시로 보여주고, 항상 그 근거가 되는 `observed` 참조로 연결한다.

## 7. 버전 관리

- 모든 봉투와 이벤트에 `schema_version`이 있다. 필드 추가는 같은 버전을 유지하고, 호환이 깨지는 변경은 버전을 올린다. 전환 기간에는 정규화기가 두 버전을 함께 만들 수 있다 [R].
- 스키마가 바뀌어도 저장된 이벤트를 다시 쓰지 않는다. 원본 저장소에서 다시 정규화하는 것이 마이그레이션 방법이다.
