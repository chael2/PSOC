# PSOC REST API 명세 (v1, 제안)

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17), §2.1은 개정 3.1 (T01 후속). 아직 승인되지 않았다. 최종 기준은 FastAPI가 생성하는 OpenAPI 문서이며, 이 파일은 의도한 계약(contract)을 정의한다.

태그: **[V]** 검증됨 · **[R]** 권고 · **[Q]** 미해결 질문

## 1. 공통 규칙 [R]

- **리스너 분리 (ADR-0015):** `ui-api`(127.0.0.1)와 `ingest-api`(127.0.0.1 + VMnet host-only IP) 두 개로 나눈다. ⓘ 표시가 있는 경로는 `ingest-api`에서**만** 제공하고, 나머지는 모두 `ui-api`에서만 제공한다.
- 기본 경로는 `/api/v1`. 요청·응답 본문은 JSON(UTF-8)이다. 예외는 `/ingest/events`(NDJSON)와 파일 업로드·다운로드다.
- **인증:** UI는 세션 쿠키(`psoc_session`, HttpOnly, Secure, SameSite=Strict)를 쓰고, GET이 아닌 요청에 CSRF 헤더 `X-CSRF-Token`을 붙인다. 기계 간 통신은 `Authorization: Bearer psoc_<prefix>_<secret>`를 쓴다.
- **역할:** `viewer` ⊂ `analyst` ⊂ `admin`. 서비스 주체: `sensor`·`agent`(수집과 에이전트 경로만), `worker`(내부).
- **오류:** RFC 9457 `application/problem+json`. 필드는 `type`, `title`, `status`, `detail`, `instance`, 그리고 검증 오류용 `errors[]`.
- **페이지네이션:** 커서 기반. `?limit=50&cursor=<opaque>`. 응답은 `{ "items": [...], "next_cursor": "…" | null }`. `limit` 최대 200.
- **필터링:** 명시적인 쿼리 파라미터만 쓴다(OpenSearch 전까지 자유 형식 쿼리 언어 없음). 시간 범위는 `from`/`to`(RFC 3339, UTC).
- **멱등성:** `POST /ingest/events`, `POST /actions`, 업로드에서 `Idempotency-Key` 헤더를 받는다. 키는 24시간 보관한다.
- **감사:** 🅐 표시 엔드포인트는 거부된 경우까지 포함해 항상 감사 레코드를 남긴다.
- **속도 제한:** 로그인은 IP·계정별 분당 5회. 수집은 토큰별로 제한.
- **요청 크기 제한:** JSON 1 MiB, NDJSON 5 MiB, 업로드 100 MiB (설정 가능).

## 2. 엔드포인트

### 2.1 플랫폼

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/healthz` | 없음 | 생존 확인 (프로세스 동작 여부) |
| GET | `/readyz` | 없음 | 준비 상태. 필수 의존성에 연결할 수 있으면 200, 아니면 세부 정보 없이 503. 버전이나 세부 정보는 노출하지 않음. 필수 의존성은 아래 표를 따른다. |
| GET | `/api/v1/system/status` | viewer | 소스·에이전트 상태 요약, SOAR 모드. 스트림 지연·DLQ 건수는 Redis Streams를 도입하는 2d부터 포함한다. |
| GET/PATCH | `/api/v1/settings` | admin 🅐 | 플랫폼 설정 (`soar.execution_mode`, 보존 기간 등) |

`/readyz` 필수 의존성 (개정 3.1, 2026-11-17, Redis 결정 B·ADR-0025 반영):

| 시점 | 필수 의존성 | 비고 |
|---|---|---|
| Phase 1 (1g) | PostgreSQL | phase1-plan §1g `api/health.py`와 같다. Redis는 Phase 1 스택에 없으므로 확인하지 않는다. |
| Phase 2c | PostgreSQL | 수집은 `raw_batches` 커밋으로 끝나고 Redis에 의존하지 않는다. 원본 저장소를 PostgreSQL 밖에 두기로 하면 그 쓰기 가능 여부를 추가할지 2c에서 정한다 [Q]. |
| Phase 2d 이후 | PostgreSQL. Redis를 포함할지는 미결정 [Q] | Redis는 신호 계층이라 Redis가 멈춰도 수집 요청은 성공하고 대조 작업이 나중에 따라잡는다. 그래서 Redis 장애로 API 전체를 "준비 안 됨"으로 만들지, `system/status`의 지연 지표로만 드러낼지 2d 설계에서 정한다. |

### 2.2 인증·계정

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| POST | `/api/v1/auth/login` | 없음 🅐 | `{username, password}` → 세션 쿠키를 설정하고 CSRF 토큰을 돌려줌 |
| POST | `/api/v1/auth/logout` | 모두 🅐 | 세션 폐기 |
| GET | `/api/v1/auth/me` | 모두 | 현재 주체와 역할 |
| POST | `/api/v1/auth/step-up` | 모두 🅐 | 비밀번호 재입력. 세션에 `step_up_at`을 기록하며 5분간 유효. |
| GET/POST | `/api/v1/users` | admin 🅐 | 사용자 목록·생성 |
| PATCH | `/api/v1/users/{id}` | admin 🅐 | 역할, 활성·비활성, 초기화 |
| GET/POST | `/api/v1/tokens` | admin 🅐 | API 토큰 목록·생성 (secret은 한 번만 표시) |
| DELETE | `/api/v1/tokens/{id}` | admin 🅐 | 폐기 |

### 2.3 소스·에이전트·자산·수집

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET/POST | `/api/v1/sources` | viewer / admin 🅐 | 데이터 소스 목록·등록 |
| GET/PATCH | `/api/v1/sources/{id}` | viewer / admin 🅐 | 상세, 활성·비활성, 설정 |
| POST | `/api/v1/sources/{id}/token` | admin 🅐 | 소스 수집 토큰 발급·교체 |
| POST | `/api/v1/ingest/events` ⓘ | sensor/agent | NDJSON 배치 (≤ 5,000줄 / 5 MiB). `{accepted, rejected, batch_id}` 반환. 토큰은 소스 하나에 묶여 있다. |
| POST | `/api/v1/agents/enroll` ⓘ | 없음 + 일회용 등록 토큰 🅐 | 에이전트 id, 수집 토큰, 고정할 PSOC 태스크 서명 공개키 반환 |
| POST | `/api/v1/agents/heartbeat` ⓘ | agent | 버전, spool 크기, 버린 개수, 시계 오차, Sysmon 설정 해시 |
| GET | `/api/v1/agents/tasks` ⓘ | agent (`respond` 권한) | 서명된 태스크 가져오기 (후반 Phase) |
| POST | `/api/v1/agents/tasks/{id}/result` ⓘ | agent 🅐 | 실행 결과 또는 에이전트 측 거부 사유 |
| GET/POST | `/api/v1/agents` · `/agents/enrollment-tokens` | viewer / admin 🅐 | 에이전트 목록. 일회용 등록 토큰 생성. |
| PATCH | `/api/v1/agents/{id}` | admin 🅐 | 비활성화, `respond` 권한 부여·회수 |
| GET/POST/PATCH | `/api/v1/assets` | viewer / admin 🅐 | 자산 인벤토리, `protected` 표시 |
| GET | `/api/v1/dead-letters` | admin | DLQ 항목 |
| POST | `/api/v1/dead-letters/{id}/replay` | admin 🅐 | 수정 후 다시 발행 |

### 2.4 이벤트·네트워크

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/events` | viewer | 필터: `from`, `to`, `kind`, `source_id`, `asset_id`, `src_ip`, `dst_ip`, `port`, `community_id`, `rule_ref`, `process_guid`, `lab_run_id` |
| GET | `/api/v1/events/{id}` | viewer | 정규화된 이벤트 |
| GET | `/api/v1/events/{id}/raw` | analyst 🅐 | 원본 저장소의 원본 줄, `sha256`, 해시 검증 결과. `Content-Type: application/json`이고 원본은 JSON 문자열 값으로 담는다. HTML로 해석될 일이 없다. |
| GET | `/api/v1/pcap-refs` | viewer | `?from&to&source_id` (시간 범위 겹침 검색). `GET /alerts/{id}`에도 일치하는 참조가 포함된다. |

### 2.5 엔드포인트

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/assets/{id}/processes` | viewer | 필터: `image`, `from`, `to`, `user` |
| GET | `/api/v1/assets/{id}/processes/{guid}` | viewer | 프로세스 상세와 연결된 네트워크·파일·레지스트리 이벤트 |
| GET | `/api/v1/assets/{id}/processes/{guid}/tree` | viewer | `?ancestors=10&descendants=3`, 깊이 제한 |

### 2.6 탐지 룰·경보

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/rules` | viewer | Suricata·Zeek·Sigma·YARA·capa 메타데이터와 PSOC 상관분석 룰 |
| POST | `/api/v1/rules` | admin 🅐 | PSOC 상관분석 룰 또는 Sigma 룰 생성. Sigma는 지원 부분집합으로 검증하며, 미지원이면 사유와 함께 422. |
| PATCH | `/api/v1/rules/{id}` | admin 🅐 | 활성·비활성 또는 새 버전 |
| GET | `/api/v1/alerts` | viewer | 필터: `status`, `severity`, `assertion`, `rule_ref`, `src_ip`, `asset_id`, `from`, `to`, `assignee` |
| GET | `/api/v1/alerts/{id}` | viewer | 증거 이벤트 ID(페이지 단위), pcap 참조, ATT&CK 매핑 포함 |
| PATCH | `/api/v1/alerts/{id}` | analyst 🅐 | `status`, `disposition`, `assignee_id`, `comment` |
| POST | `/api/v1/alerts/bulk` | analyst 🅐 | 상태·판정 일괄 변경 (ID 500개까지) |
| POST | `/api/v1/alerts/{id}/promote` | analyst 🅐 | 인시던트 생성 또는 기존 인시던트에 연결 `{incident_id?}` |

### 2.7 인시던트

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET/POST | `/api/v1/incidents` | viewer / analyst 🅐 | 목록·생성 |
| GET/PATCH | `/api/v1/incidents/{id}` | viewer / analyst 🅐 | 상세, 상태, 담당자, 심각도 재정의 (사유 필수) |
| GET | `/api/v1/incidents/{id}/timeline` | viewer | 순서대로 정렬된 항목 (`occurred_at`) |
| POST | `/api/v1/incidents/{id}/timeline` | analyst 🅐 | 수동 항목 |
| GET/POST | `/api/v1/incidents/{id}/notes` | viewer / analyst 🅐 | 추가 전용 메모 |
| GET/POST | `/api/v1/incidents/{id}/findings` | viewer / analyst 🅐 | `{statement, basis: observed|inferred, confidence, refs[]}`. 참조 대상이 실제로 있어야 한다. |
| POST/DELETE | `/api/v1/incidents/{id}/alerts/{alert_id}` | analyst 🅐 | 연결·해제 |
| POST/DELETE | `/api/v1/incidents/{id}/artifacts/{artifact_id}` | analyst 🅐 | 연결·해제 |
| POST | `/api/v1/incidents/{id}/report` | analyst 🅐 | 보고서 아티팩트 생성 (`format: md|json`) |

### 2.8 위협 인텔리전스·ATT&CK

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/observables` | viewer | 필터: `type`, `value`, `seen_after` |
| GET | `/api/v1/observables/{id}` | viewer | 목격 기록, 지표, 연결된 인시던트 |
| GET/POST | `/api/v1/indicators` | viewer / analyst 🅐 | 지표 수동 생성 |
| PATCH | `/api/v1/indicators/{id}` | analyst 🅐 | 판정, 유효 기간, 신뢰도 |
| POST | `/api/v1/indicators/import` | admin 🅐 | CSV 업로드, 나중에 STIX 2.1 번들. 검증하고 크기를 제한한다. |
| POST | `/api/v1/observables/{id}/enrich` | analyst 🅐 | `{provider}`. 외부 제공자이고 대상이 해시가 아니면, 바로 실행하지 않고 `enrichment` 등급의 승인 필요 ActionRequest를 만든다. |
| GET | `/api/v1/attack/techniques` | viewer | ATT&CK 참조 (`?tactic`, `?q`) |
| GET | `/api/v1/attack/coverage` | viewer | 활성 룰이 있는 기법, 관찰·추론 경보 건수 |
| POST | `/api/v1/attack/import` | admin 🅐 | ATT&CK STIX 번들 파일 가져오기 (오프라인) |

### 2.9 증거·악성코드 분석

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| POST | `/api/v1/artifacts` | analyst 🅐 | multipart 업로드 `{file, kind, note, incident_id?}`. 스트리밍으로 받으며 해시를 계산하고, `kind=sample`이면 격리 보관. 해시 반환. |
| GET | `/api/v1/artifacts/{id}` | viewer | 메타데이터, 해시, 분석 요약 |
| GET | `/api/v1/artifacts/{id}/content` | analyst 🅐 | 다운로드. 샘플은 비밀번호가 걸린 압축 파일로만 제공. `attachment`, `octet-stream`. |
| GET | `/api/v1/artifacts/{id}/custody` | viewer | 증거 관리 이력 |
| POST | `/api/v1/artifacts/{id}/analyses` | analyst 🅐 | `{analyzer: hashes|filetype|entropy|strings|pe|elf|yara|capa}` |
| POST | `/api/v1/artifacts/{id}/sandbox` | analyst 🅐 | `{network_mode: none|simulated|routed}`로 승인 필요 ActionRequest 생성. 샌드박스가 설정되기 전에는 409. |
| GET | `/api/v1/analyses/{job_id}` | viewer | 상태와 결과 (결과마다 `basis` 포함) |
| GET | `/api/v1/sandbox/status` | viewer | CAPE 연결 상태와 대기열 (CAPE 세부 정보는 노출하지 않음) |

### 2.10 SOAR

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/playbooks` | viewer | 목록 |
| POST | `/api/v1/playbooks` | admin 🅐 | 새 playbook 버전 (검증) |
| PATCH | `/api/v1/playbooks/{id}` | admin 🅐 | 활성·비활성 |
| GET | `/api/v1/playbook-runs` | viewer | 실행 이력 |
| GET | `/api/v1/executors` | viewer | 실행기와 모드 |
| GET | `/api/v1/actions` | viewer | ActionRequest 목록. 필터: `status`, `action_class`, `incident_id`. |
| POST | `/api/v1/actions` | analyst 🅐 | 조치 제안 (타입이 정해진 대상·파라미터, 정당화 사유, 증거 참조, 만료 시각) |
| GET | `/api/v1/actions/{id}` | viewer | 승인·실행 기록 포함 |
| POST | `/api/v1/actions/{id}/approve` | analyst/admin 🅐 | 5분 이내 step-up 필수. 본문 `{request_hash, comment}`. 해시가 현재 요청과 다르면 409. |
| POST | `/api/v1/actions/{id}/reject` | analyst/admin 🅐 | `{comment}` |
| POST | `/api/v1/actions/{id}/cancel` | analyst 🅐 | `executing` 전에만 가능 |
| POST | `/api/v1/actions/{id}/rollback` | analyst 🅐 | 롤백 요청 생성 (롤백 요청도 승인 필요) |

**[Q]** Q-2: 사용자가 한 명이면 요청자와 승인자가 같은 사람이다. 그래서 두 사람 규칙(two-person rule) 대신 step-up 재인증과 대상 값 직접 입력(UI 확인 장치)을 요구하는 방식을 제안한다.

### 2.11 검증 실습 환경

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/lab/scenarios` | viewer | 가져온 시나리오 |
| POST | `/api/v1/lab/scenarios` | admin 🅐 | YAML 가져오기 (검증, `safe_load`, 레거시와 같은 규칙) |
| POST | `/api/v1/lab/scenarios/validate` | analyst | 저장하지 않고 검증만 |
| POST | `/api/v1/lab/runs` | admin 🅐 | 실행 요청. 실습 환경이 활성화된 경우에만 가능하며, 방식은 Q-8. |
| POST | `/api/v1/lab/runs/import` | admin 🅐 | 레거시 형식 `run.json` + `steps.jsonl` 가져오기 |
| GET | `/api/v1/lab/runs` / `/{id}` | viewer | 실행과 단계 |
| POST | `/api/v1/lab/runs/{id}/evaluate` | analyst 🅐 | PSOC 경보 기준으로 TP/FP/FN 계산 |
| GET | `/api/v1/lab/runs/{id}/evaluation` | viewer | 평가 결과 |

### 2.12 감사

| 메서드 | 경로 | 역할 | 설명 |
|---|---|---|---|
| GET | `/api/v1/audit` | admin | 필터: `actor`, `action`, `target_type`, `target_id`, `from`, `to` |
| GET | `/api/v1/audit/verify` | admin 🅐 | 해시 체인을 다시 계산. `{ok, checked, first_bad_seq?}` 반환. |

## 3. 예시: 조치 승인

```
POST /api/v1/auth/step-up            {"password":"…"}                   → 204
POST /api/v1/actions/7f…/approve     {"request_hash":"sha256:ab…","comment":"스캔 출발지 확인됨"}
                                     → 200 {"status":"approved", "execution_mode":"dry_run"}
```

`soar.execution_mode = dry_run`이면 이후 실행 기록에 `would_execute: "SIMULATED: block inbound 203.0.113.5 for 3600s via dry_run"`이 남는다.

## 4. v1 범위 밖
- WebSocket·SSE 실시간 업데이트 (처음에는 폴링. 실시간 복잡도를 피한 레거시 선례 [V]).
- 쿼리 언어. 원본 텍스트 전체 검색은 OpenSearch를 기다린다.
