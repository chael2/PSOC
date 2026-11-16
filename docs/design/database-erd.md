# PSOC 데이터베이스 ERD (PostgreSQL)

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17). 아직 승인되지 않았다. 테이블은 로드맵 Phase에 맞춰 단계적으로 만든다("Phase" 열 참조).

태그: **[V]** 검증됨 (레거시) · **[R]** 권고 · **[A]** 가정 · **[Q]** 미해결 질문

## 1. 규칙 [R]

- 기본 키는 `id uuid`. 타임스탬프는 `timestamptz`이며 UTC로 저장하고 반환한다.
- 변경 가능한 테이블에는 모두 `created_at`과 `updated_at`이 있다. 행위자는 `created_by` → `users.id`로 기록한다. 시스템·워커가 행위자일 때는 null로 두고 `created_by_principal text`에 서비스 이름을 적는다.
- 열거형은 PostgreSQL 네이티브 enum 대신 `text` + `CHECK` 제약으로 만든다(마이그레이션이 쉽다).
- JSON 추가 정보는 `attributes`라는 `jsonb` 열에 넣는다. 제약이 필요한 필드에는 쓰지 않는다.
- 소유권: 각 모듈이 자기 테이블을 소유한다(`component-design.md`). 모듈 간 외래 키는 읽기 목적에만 허용한다.
- 증거와 감사 데이터에는 논리 삭제(soft delete)를 쓰지 않는다. 변경할 수 없는 데이터다.

## 2. 엔티티 관계 다이어그램

```mermaid
erDiagram
    users ||--o{ sessions : has
    users ||--o{ api_tokens : owns
    users }o--o{ roles : "user_roles"
    users ||--o{ audit_log : "actor"

    sources ||--o{ api_tokens : "authenticates as"
    sources ||--o{ ingest_checkpoints : tracks
    sources ||--o{ raw_batches : produces
    raw_batches ||--o{ events : "raw_ref"
    sources ||--o{ events : emits

    detection_rules ||--o{ alerts : raises
    alerts ||--o{ alert_events : ""
    events ||--o{ alert_events : ""

    incidents ||--o{ incident_alerts : ""
    alerts ||--o{ incident_alerts : ""
    incidents ||--o{ incident_notes : ""
    incidents ||--o{ findings : ""
    findings ||--o{ finding_refs : "supports"
    incidents ||--o{ timeline_entries : ""

    observables ||--o{ event_observables : ""
    events ||--o{ event_observables : ""
    observables ||--o{ indicators : "asserted as"
    indicators ||--o{ sightings : ""
    events ||--o{ sightings : ""
    observables ||--o{ enrichment_results : ""
    incidents ||--o{ incident_observables : ""
    observables ||--o{ incident_observables : ""

    artifacts ||--o{ custody_events : ""
    incidents ||--o{ incident_artifacts : ""
    artifacts ||--o{ incident_artifacts : ""
    artifacts ||--o{ analysis_jobs : ""
    analysis_jobs ||--o{ analysis_results : ""

    playbooks ||--o{ playbook_runs : ""
    playbook_runs ||--o{ action_requests : proposes
    incidents ||--o{ action_requests : ""
    action_requests ||--o{ approvals : ""
    action_requests ||--o{ action_executions : ""
    executors ||--o{ action_executions : ""

    lab_scenarios ||--o{ lab_runs : ""
    lab_runs ||--o{ lab_steps : ""
    lab_runs ||--o{ detection_evaluations : ""
    lab_steps ||--o{ detection_evaluations : ""

    assets ||--o{ agents : "runs"
    agents ||--|| sources : "ships as"
    assets ||--o{ processes : "hosts"
    processes ||--o{ processes : "parent_guid"
    events ||--o{ processes : "first_event"
    sources ||--o{ pcap_refs : "sensor files"
    attack_techniques ||--o{ technique_mappings : ""
    agents ||--o{ agent_tasks : "pulls"
    action_executions ||--o| agent_tasks : "delivered as"
```

## 3. 테이블

### 3.1 인증·감사 (Phase 1)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `users` | id, username (고유, citext), password_hash (argon2id), is_active, failed_logins, locked_until, last_login_at | |
| `roles` | id, name (`admin`, `analyst`, `viewer`) | 초기 데이터로 생성 |
| `user_roles` | user_id, role_id (둘 다 PK) | |
| `sessions` | id, user_id, token_hash (고유), created_at, expires_at, last_seen_at, ip, user_agent_hash, step_up_at, revoked_at | 서버 측 세션 |
| `api_tokens` | id, prefix (고유), secret_hash, principal_type (`user`/`source`/`worker`), user_id?, source_id?, scopes text[], expires_at, revoked_at, last_used_at | secret 원문은 저장하지 않음 |
| `audit_log` | id bigserial, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome (`success`/`denied`/`error`), request_id, ip, details jsonb, prev_hash, hash | 추가 전용. 앱 역할에 UPDATE/DELETE 권한 없음. `bigserial`로 체인 순서를 보장한다. |
| `settings` | key (PK), value jsonb, updated_by, updated_at | 예: `soar.execution_mode`. 변경할 때마다 감사 로그에 남는다. |
| `audit_chain_head` | id (항상 1), last_seq, last_hash, updated_at | **Phase 1 계획 C-6에서 추가 제안.** 동시 기록 때 체인이 꼬이지 않도록 행 잠금으로 직렬화한다. |
| `login_attempts` | id, occurred_at, ip, username_hash, outcome | **Phase 1 계획에서 추가 제안.** 로그인 속도 제한용. 보존 기간을 둔다. |

Phase 1 계획 C-5: `users.username`은 `citext` 대신 `lower(username)` 고유 인덱스를 쓴다 (확장 설치 불필요). C-3: `audit_log.actor_id`에는 외래 키를 걸지 않는다.

### 3.2 소스·수집 (Phase 2)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `sources` | id, name (고유), kind (`suricata_eve`/`zeek`/`winlog_agent`/`lab`/`upload`/`cape`), trust (`lab`/`home`/`external`), config jsonb, enabled, last_event_at, last_error, status (`ok`/`stale`/`error`/`disabled`) | |
| `ingest_checkpoints` | source_id (PK), file_path, inode, offset, last_line_sha256, updated_at | 따라 읽는 파일마다 한 행 |
| `raw_batches` | id, source_id, storage_uri, opened_at, sealed_at, line_count, byte_size, sha256 (닫을 때), status (`open`/`sealed`) | 닫은 뒤에는 변경 불가 |
| `events` | id, fingerprint (파티션별 고유, 아래 참조), source_id, raw_batch_id, raw_line_no, raw_sha256, schema_version, kind, category, observed_at, ingested_at, severity, src_ip inet, src_port, dst_ip inet, dst_port, proto, community_id, http_method, url_path, url_query, http_status, dns_query, tls_sni, rule_ref, asset_id, process_guid, winlog_event_id, zeek_uid, labels jsonb, attributes jsonb | **`observed_at` 기준 월 단위 범위 파티션.** 자주 쓰는 필터 열은 인덱싱을 위해 별도 열로 둔다. 나머지는 `attributes`에. |
| `dead_letters` | id, stream, message_id, payload_ref, error, attempts, first_failed_at, last_failed_at, resolved_at | UI 표시와 재처리를 위한 DLQ 사본 |

fingerprint 고유성: 파티션 테이블의 고유 제약에는 파티션 키가 포함되어야 한다. 그래서 제약은 `(fingerprint, observed_at)`이다. **[R]** 정규화기는 원본 레코드에서 `observed_at`을 결정적으로 뽑아내므로, 같은 줄을 다시 수집하면 의도대로 충돌해서 중복 저장되지 않는다.

인덱스 [R]: `(observed_at DESC)`, `(src_ip, observed_at)`, `(dst_ip, observed_at)`, `(community_id)`, `(rule_ref, observed_at)`, `(source_id, observed_at)`, `(asset_id, observed_at)`, `(process_guid)`, `labels`에 대한 GIN 인덱스.

### 3.3 탐지·경보·인시던트 (Phase 3)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `detection_rules` | id, engine (`suricata`/`zeek`/`sigma`/`yara`/`capa`/`psoc`), external_ref (예: `suricata:9000010:2`), name, severity, confidence, enabled, definition jsonb (PSOC 룰), mitre text[], version, content_sha256 | Suricata 룰은 메타데이터(sid, rev, msg)만 등록. capa와 CAPE 시그니처도 메타데이터로 등록해, 그 ATT&CK 매핑과 경보가 `rule_id`를 가지게 한다. |
| `alerts` | id, rule_id, dedup_key (열려 있는 동안 고유), assertion (`observed`/`inferred`), title, severity, confidence, status, disposition, assignee_id, first_seen_at, last_seen_at, event_count, src_ip, dst_ip, asset_id, labels jsonb | |
| `alert_events` | alert_id, event_id, event_observed_at (모두 PK) | 복합 외래 키에 파티션 키 포함 |
| `incidents` | id, number (serial, 사람이 읽기 쉬운 번호), title, summary, severity, severity_override_reason, confidence, status, owner_id, opened_at, closed_at | |
| `incident_alerts` | incident_id, alert_id, linked_by, linked_at | |
| `incident_notes` | id, incident_id, author_id, body (일반 텍스트, 안전한 마크다운으로 렌더링), created_at | 추가 전용. 수정하면 새 버전 행이 생긴다. |
| `findings` | id, incident_id, statement, basis (`observed`/`inferred`), confidence (`low`/`medium`/`high`), author_type, author_id, created_at, superseded_by | **관찰과 추론을 명시적으로 구분** |
| `finding_refs` | finding_id, ref_type (`event`/`alert`/`artifact`/`analysis_result`/`sighting`/`process`), ref_id | finding별 근거 |
| `timeline_entries` | id, incident_id, occurred_at, recorded_at, entry_type, ref_type, ref_id, summary | 실제 발생 시각(`occurred_at`)과 기록 시각(`recorded_at`)을 구분한다 |

### 3.4 위협 인텔리전스·ATT&CK (Phase 7)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `observables` | id, type (`ipv4`/`ipv6`/`domain`/`url`/`sha256`/`sha1`/`md5`/`email`/`filename`), value (정규화), first_seen_at, last_seen_at | `(type, value)` 고유 |
| `event_observables` | event_id, event_observed_at, observable_id, role (`src`/`dst`/`query`/`file` 등) | |
| `indicators` | id, observable_id, verdict (`malicious`/`suspicious`/`benign`), confidence, tlp, source_name, source_ref, valid_from, valid_until, created_by | |
| `sightings` | id, indicator_id, event_id, event_observed_at, matched_at | |
| `enrichment_results` | id, observable_id, provider, requested_by, approval_id?, requested_at, status, response_sha256, response_artifact_id, summary jsonb | 원본 응답은 아티팩트로 저장 (신뢰하지 않음) |
| `incident_observables` | incident_id, observable_id, role | |
| `attack_techniques` | id (예: `T1059.001`), name, tactics text[], attack_version, deprecated, revoked | ATT&CK STIX 오프라인 가져오기 |
| `technique_mappings` | id, object_type (`rule`/`alert`/`finding`/`analysis_result`/`indicator`), object_id, technique_id, source (`sigma_tag`/`rule`/`capa`/`cape`/`analyst`), basis (항상 `inferred`), created_at | |

### 3.5 증거·분석 (Phase 9, 동적 분석은 11)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `artifacts` | id, sha256 (고유), sha1, md5, size, kind (`sample`/`pcap`/`report`/`raw_export`/`enrichment_response`/`sandbox_report`/`other`), storage_uri, quarantined bool, original_filename (메타데이터 전용), declared_mime, detected_type, submitted_by, submitted_at, source_note | 내용 주소 기반, 변경 불가 |
| `custody_events` | id, artifact_id, occurred_at, actor_type, actor_id, action (`received`/`stored`/`analyzed`/`downloaded`/`exported`/`submitted_external`), sha256_observed, details jsonb | 모든 접근을 기록 |
| `incident_artifacts` | incident_id, artifact_id, linked_by, linked_at | |
| `analysis_jobs` | id, artifact_id, analyzer (`hashes`/`filetype`/`entropy`/`strings`/`pe`/`elf`/`yara`/`capa`/`cape`), status, requested_by, approval_id?, external_task_id?, network_mode? (`none`/`simulated`/`routed`), started_at, finished_at, error | `cape`는 `approval_id` 필수 |
| `analysis_results` | id, job_id, basis (`observed`/`inferred`), key, value jsonb, verdict?, created_at | |

### 3.6 SOAR (Phase 8, 에이전트 실행은 10)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `playbooks` | id, name, version, definition jsonb, enabled, created_by, created_at | `(name, version)` 고유. 행은 변경 불가. |
| `playbook_runs` | id, playbook_id, trigger_type (`alert`/`incident`/`manual`), trigger_id, started_at, finished_at, status, log jsonb | |
| `executors` | id, name, kind (`dry_run`/`windows_agent`/…), enabled, config jsonb (비밀 값 없이 이름으로만 참조) | Phase 10 전에는 `dry_run`만 |
| `action_requests` | id, playbook_run_id?, incident_id?, alert_id?, action_type, action_class (`passive`/`enrichment`/`containment`), target jsonb (타입 지정), parameters jsonb, justification, evidence_refs jsonb, rollback_plan jsonb, expires_at, status, requested_by_type, requested_by_id, created_at, request_hash | `request_hash`는 승인이 적용되는 내용을 고정한다 |
| `approvals` | id, action_request_id, decision (`approved`/`rejected`), decided_by, decided_at, step_up_session_id, request_hash, comment | 승인 시점의 `request_hash`가 요청과 일치해야 한다 |
| `action_executions` | id, action_request_id, executor_id, mode (`dry_run`/`live`), started_at, finished_at, outcome, would_execute (dry-run), result jsonb, is_rollback bool | 모든 시도를 기록 |
| `agent_tasks` | id, agent_id, action_execution_id, payload jsonb, signature, nonce (고유), not_after, status (`queued`/`delivered`/`succeeded`/`failed`/`expired`/`rejected_by_agent`), delivered_at, result jsonb | 에이전트 측 검증 실패는 `rejected_by_agent`로 기록 |

### 3.7 엔드포인트·자산·센서 (Phase 2 / 5 / 6)

| 테이블 | 주요 열 | Phase | 비고 |
|---|---|---|---|
| `assets` | id, name, kind (`windows_host`/`security_vm`/`sandbox_host`/`lab_container`/`network_device`), os, os_version, addresses inet[], protected bool, last_seen_at, attributes | 2 | `protected=true`는 SOAR 보호 대상 확인에 쓰인다 |
| `agents` | id, asset_id, source_id (1:1), kind (`sensor_shipper`/`windows_agent`), version, enrolled_at, enrolled_by, signing_key_fingerprint (고정한 PSOC 키), capabilities text[] (`ship`, 나중에 `respond`), last_heartbeat_at, heartbeat jsonb (spool 크기, 버린 개수, Sysmon 설정 해시), status | 2 / 6 | `respond` 권한은 admin만 부여하며 감사 로그에 남는다 |
| `processes` | asset_id, process_guid (둘 다 PK), pid, parent_guid, parent_pid, image, command_line (≤ 8 KiB), user_name, integrity_level, hashes jsonb, started_at, ended_at, first_event_id, first_event_observed_at | 6 | **이벤트로부터 다시 만들 수 있는 파생 인덱스.** 재귀 CTE 트리를 위해 `(asset_id, parent_guid)` 인덱스. |
| `pcap_refs` | id, source_id, sensor_file, started_at, ended_at, size, sha256 (회전 시), status (`on_sensor`/`expired`/`copied`), copied_artifact_id? | 5 | pcap은 센서에 남는다. 시간 범위 겹침으로 조회. |

### 3.8 검증 실습 환경 (Phase 5)

| 테이블 | 주요 열 | 비고 |
|---|---|---|
| `lab_scenarios` | id, scenario_key (예: `dvwa_sqli_low`), version, definition jsonb, sha256, imported_from | YAML에서 가져옴 |
| `lab_runs` | id, 레거시 호환 run_key (`YYYYMMDDTHHMMSSZ-xxxxxx`), scenario_id, target, attacker_ip, outcome (`running`/`completed`/`aborted`/`error`), abort jsonb, started_at, finished_at, request_count, setup_requests | 레거시 `run.json`에 대응 [V] |
| `lab_steps` | id, run_id, step_key, method, path, status, hops jsonb, response_bytes, response_sha256, check_matched, expect_role, expect_sids int[], error, started_at, finished_at | 레거시 `steps.jsonl`에 대응 [V]. 본문은 저장하지 않음. |
| `detection_evaluations` | id, run_id, step_id?, result (`TP`/`FP`/`FN`/`OK`/`not_evaluated`/`aggregate`), expected_rule_refs, fired_rule_refs, alert_ids uuid[], evaluated_at | |

## 4. 데이터 관련 미해결 사항

- **[Q]** Q-6: 하루 예상 이벤트량과 보존 기간. 파티션 크기와 `events`를 OpenSearch로 더 일찍 옮겨야 하는지가 이것에 달려 있다. 특히 Sysmon은 설정에 따라 이벤트가 매우 많을 수 있다(사전 검증 F4에서 측정).
- **[A]** PostgreSQL 인스턴스 하나, 복제본 없음. 백업은 `pg_dump`와 원본 저장소 복사로 한다(로드맵 Phase 1 산출물).
