# PSOC 컴포넌트 설계

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17). 아직 승인되지 않았다.

태그: **[F]** 고정 요구사항 (CLAUDE.md / 소유자 지시) · **[V]** 검증됨 · **[R]** 권고 · **[A]** 가정 · **[Q]** 미해결 질문

모듈별 책임, 인터페이스, 핵심 규칙을 정리한다. 엔티티는 `../design/database-erd.md`, 메시지 형식은 `../design/event-schema.md`, 엔드포인트는 `../api/api-specification.md`에 있다.

---

## 1. `core`
- `config`: `pydantic-settings`로 환경 변수와 secret 파일을 읽는다. 필수 비밀 값이 없으면 시작 단계에서 실패한다(레거시 `${VAR:?}` 선례 [V]).
- `time`: `utcnow()`는 시간대 정보가 있는(aware) UTC datetime을 돌려준다. 시간대 없는(naive) `datetime.now()`는 테스트로 금지한다 [F].
- `ids`: `new_id()`는 UUID를, `fingerprint(*parts)`는 sha256 16진수 문자열을 돌려준다.
- `errors`: 도메인 예외를 RFC 9457 형식으로 변환한다.
- `logging`: JSON 로그. 마스킹(redaction) 필터가 `password`, `token`, `authorization`, `cookie`, `api_key`, `secret`를 가린다.

## 2. `identity`
- 로컬 사용자, 역할, 서버 측 세션, API 토큰(`psoc_<prefix>_<secret>`, sha256만 저장). Argon2id.
- 승인과 민감한 조회에는 step-up 재인증(5분 유효)을 요구한다.
- 로그인 속도 제한과 계정 잠금.
- **[Q] Q-2**: 단일 사용자인가, 여러 사용자인가. 기본값: admin 한 명. 승인 = step-up + 대상 값 입력 확인.

## 3. `audit`
- 서비스 계층에서 `audit.record(...)`를 호출한다. 해시 체인으로 연결하고(`hash = sha256(prev_hash ‖ canonical_json(row))`), `/audit/verify`로 검증한다.
- 기록이 필수인 행위: 인증, 토큰, 원본 이벤트·증거 조회, 업로드, 외부 제출, 조치 요청·승인·거부·실행, 설정 변경, 룰·playbook 변경, 에이전트 등록.
- DB 역할 `psoc_app`은 `audit_log`에 INSERT/SELECT만 가진다.

## 4. `sources` (센서, 에이전트, 자산)
- **소스:** 논리적 데이터 피드(`suricata_eve`, `zeek`, `winlog_agent`, `lab`, `upload`, `cape`). 각각 신뢰 수준(`lab`, `home`, `external`), 소유 토큰, 상태(`last_event_at`, `lag`, `status`)를 가진다.
- **에이전트:** 등록된 전송기와 에이전트. 일회용 토큰으로 등록하고, 각 에이전트는 자기 소스에만 쓸 수 있는 수집 토큰을 받는다. 60초마다 heartbeat를 보낸다. heartbeat가 5분간 없으면 플랫폼 경보를 낸다. 악성코드가 에이전트를 끄는 것 자체가 신호이기 때문이다. 단, on-demand 운영에서는 PSOC가 꺼져 있던 구간을 빼고 판단한다 (시스템 아키텍처 §11.5).
- **Windows 에이전트 권한 (ADR-0019):** 읽기 전용 단계에서는 SYSTEM이 아니라 가상 서비스 계정 + `Event Log Readers` 그룹으로 실행한다. PSOC가 꺼져 있으면 Event Log 북마크로 위치를 기억해 두었다가, 다시 켜지면 이어서 읽는다(catch-up).
- **자산:** 알려진 호스트(`windows_host`, `security_vm`, `sandbox_host`, `lab_container`, `network_device`)와 그 주소, 담당 에이전트. 보호 대상 확인과 프로세스 트리 범위 지정에 쓴다.
- 실습 환경 센서의 카나리 heartbeat(레거시 SID 9000000 [V]). Security VM에도 같은 방식으로, 카나리 호스트명으로 무해한 요청을 보내고 PSOC 룰로 확인한다 [R].

## 5. `ingest`

### 5.1 `ingest-api` (별도 리스너, ADR-0015)
- `POST /api/v1/ingest/events`: NDJSON, 최대 5 MiB / 5,000줄, `Idempotency-Key`, 소스 전용 토큰. `source_id`는 토큰이 결정하며, 페이로드에서 다른 소스라고 주장할 수 없다.
- `POST /api/v1/agents/heartbeat`, `GET /api/v1/agents/tasks`, `POST /api/v1/agents/tasks/{id}/result` (태스크 경로는 후반 Phase에서만).
- 순서 (Phase 2c, Redis 결정 B, ADR-0025): 형식 검증(UTF-8, 줄 크기 ≤ 1 MiB) → 원본 배치에 추가(배치를 닫을 때 fsync) → PostgreSQL `raw_batches`에 배치 레코드 커밋 → `202`. 내용을 파싱하기 전에 원본부터 저장한다. **2c는 Redis에 의존하지 않는다.**
- Phase 2d부터: `raw_batches` 커밋 **뒤에** `psoc.events.raw`로 신호를 발행한다. 발행이 실패해도 요청은 실패시키지 않는다. 처리 여부의 기준은 `raw_batches`의 정규화 진행 위치이고, 주기적인 대조 작업이 신호가 유실된 배치를 다시 찾아낸다 (독립 리뷰 HI-02, AI-05).

### 5.2 로컬 파일 커넥터
- 검증 실습 환경과 픽스처용. 읽기 전용으로 마운트된 파일을 따라 읽으며, 전송기와 같은 코드 경로를 쓴다. 레거시 `iter_raw_events`의 견고성을 이식한다 [V].

### 5.3 센서 전송기 (`sensor/`, Security VM에서 실행)
- `eve.json`과 Zeek `*.log`(JSON)를 따라 읽는다. 파일마다 `(inode, offset)` 체크포인트를 유지하고, 로그 회전(rotation)을 처리한다.
- PSOC에 연결할 수 없으면 디스크 버퍼(spool)에 쌓는다. 상한을 넘으면 가장 오래된 것부터 버리되 *개수를 세서* heartbeat로 보고한다.
- 판단이나 변환은 하지 않는다(프레이밍만). 정규화는 중앙에서 하므로 원본 바이트가 항상 기준이 된다.
- pcap 참조용으로 **pcap 파일 메타데이터**(이름, 시작·종료 시각, 크기, 회전 시 sha256)를 `sensor_pcap` 레코드로 보고한다(ADR-0020).

### 5.4 스트림 프레임워크 (Phase 2d에 도입, ADR-0004·0025)
- Redis Streams는 신호 전달 계층이다. 정합성의 기준은 PostgreSQL이다. Redis 데이터가 사라져도 PostgreSQL과 원본 저장소에서 다시 만들 수 있어야 한다.
- 역할별 소비자 그룹. DB 커밋 후 `XACK`. 60초 후 `XAUTOCLAIM`으로 재처리. 5회 실패하면 DLQ. 지연(lag) 지표. `MAXLEN ~` [A: 조정 필요].
- 메시지에는 ID와 참조만 담는다. 소비자는 상태를 PostgreSQL에서 다시 읽으므로, 오래된 메시지가 최신 상태를 덮어쓸 수 없다.
- `events.raw`도 원본 바이트 대신 `raw_ref`(배치 ID, 줄 범위, 해시)만 담는 것을 제안한다 (`../design/event-schema.md` §3.2·§3.3, 제안). 최종 형식과 원본 저장 매체는 2c·2d 설계에서 확정한다 [Q].

## 6. `events` (정규화)
- Common Event v1 (`event-schema.md` §4). 최상위 필드는 고정(closed)이고, 추가 정보는 `attributes`에 넣는다.
- 정규화기 (순수 함수, 픽스처로 테스트):
  - `suricata`: 레거시 `events.py`를 이식하고 확장한다 [V] (alert/http/dns/tls/flow/fileinfo/anomaly/stats).
  - `zeek`: conn, dns, http, ssl, x509, files, notice, weird. Zeek 내부 결합용 `uid`를 보존한다. Community ID에는 Zeek의 community-id 로깅이 필요하다 [A: 최신 Zeek에 내장된 것으로 보이며 검증 필요].
  - `winlog`: 일반 Windows 이벤트(Security, System, PowerShell/Operational). `winlog.channel`, `event_id`, `record_id`, `provider`. 원본 `EventData`는 `attributes.winlog.event_data`에 보존한다.
  - `sysmon`: Sysmon 이벤트 ID를 `kind`(process_start, network_connection, file_create, registry_* , dns_query 등)로 매핑하고, `process`/`file`/`registry`/`network` 블록을 채우며, EID 3의 **Community ID를 계산**한다.
- Suricata severity 매핑: 1→high, 2→medium, 3→low, 그 외→info. 룰별 재정의는 레거시 `severity_map`을 일반화한 것이다 [V].
- 실습 라벨(`lab_run_id`, `lab_step_id`)은 `trust=lab` 소스에만 붙인다(태그는 위조할 수 있다).
- 알 수 없는 유형은 `raw_ref`와 함께 `kind=unknown`으로 저장하고 절대 버리지 않는다. 실패는 DLQ로 보낸다.

## 7. `detection`

### 7.1 경보 전달 (passthrough)
- Suricata `alert`와 Zeek `notice` → 경보(`assertion=observed`). 중복 제거 키: `(source, rule_ref, src_ip, dst_ip, dst_port, 15분 구간)` [R].

### 7.2 PSOC 상관분석 룰 (YAML, Pydantic 검증, `content/` 디렉터리)
- `threshold` (레거시 무차별 대입 집계를 일반화 [V]), `ioc_match`, `sequence` (같은 키에서 일정 시간 안에 A 다음 B), `cross_source` (예: Suricata 경보와 같은 Community ID를 가진 Sysmon EID 3이 ±N초 안에 발생: **프로세스 귀속(process attribution)**).
- 각 룰은 `severity`, `confidence`, `attack` 기법, 추론 근거를 설명하는 `basis`를 선언한다. 룰이 만든 경보는 `inferred`다.

### 7.3 Sigma 엔진 [R]
- 룰은 pySigma로 파싱하고 [A], **문서화된 부분집합**을 지원하는 프로세스 내 매처로 컴파일한다. 지원 범위: logsource `product: windows`(`category`는 Sysmon/Security 채널에 매핑), 필드 수정자 `contains|startswith|endswith|all|re|cidr`, `1 of`/`all of`를 포함한 불리언 조건. 지원하지 않는 룰은 이유와 함께 로드 단계에서 거부하며, 일부만 적용하는 일은 없다.
- 매칭은 `attributes.winlog.event_data`의 **원본 Windows 필드명**(`Image`, `CommandLine`, `ParentImage` 등)으로 한다. 그래서 필드 매핑 계층이 필요 없다.
- `re`는 실행 시간이 제한된 엔진이나 타임아웃을 쓴다(위협 모델 T4). 가져오는 룰마다 양성·음성 픽스처 이벤트로 테스트한다.
- Sigma의 `tags: attack.tXXXX`로 ATT&CK 매핑을 채운다.
- **[Q] Q-17**: Sigma 룰 출처(SigmaHQ 일부?)와 라이선스 검토.

### 7.4 YARA
- 아티팩트에만 적용한다(정적 분석, §11). 실시간 이벤트 스트림에는 쓰지 않는다.

### 7.5 룰 관리
- 탐지 콘텐츠는 모두 `content/`에서 버전 관리하고, 해시와 함께 `detection_rules`로 가져온다. 활성화·비활성화는 감사 로그에 남는다. CI에서 룰 테스트 묶음을 실행한다.

## 8. `endpoint`
- Sysmon EID 1/5(대체 수단으로 4688)에서 파생한 **프로세스 인덱스**: `(asset_id, process_guid)` → pid, 부모 guid, 이미지, 명령줄(8 KiB까지), 사용자, 무결성 수준, 해시, 시작·종료 시각, `first_event_id`. 이벤트로부터 다시 만들 수 있으므로, 기준 데이터가 아니라 관찰 데이터의 캐시다.
- 프로세스 트리 조회: `parent_guid`에 대한 재귀 CTE, 최대 깊이 64. 각 노드에 연결된 네트워크·파일·레지스트리 이벤트를 함께 보여준다.
- 호스트 인벤토리: 마지막 접속 시각, 에이전트 버전, Sysmon 버전과 설정 해시(EID 16), 로그 삭제 이벤트(1102), Sysmon 변조 이벤트(EID 25, 가능한 경우).
- **개인정보 [R]:** 명령줄과 파일 경로에는 비밀 정보와 개인정보가 들어 있을 수 있다. 조사에 필요하므로 증거로 저장하지만, 로그·외부 제출·내보내기는 마스킹 규칙(예: `-p <pwd>` 패턴)을 거치고 외부 TI로 자동 전송하지 않는다.
- **[Q] Q-3**: Sysmon 설정 기준선(예: 커뮤니티 설정)과 수집할 Security 로그 이벤트.

## 9. `alerts`와 `incidents`
- 경보 생명주기: `new → triaged → in_progress → closed`. 판정(disposition): `true_positive | benign_true_positive | false_positive | duplicate | undetermined`.
- 인시던트는 경보, 관측값, 증거, 조치, 메모, 타임라인을 묶는다.
- **Finding**은 `basis ∈ {observed, inferred}`, `confidence`, 필수 증거 참조를 가진다 [F].
- 경보, finding, 인시던트 모두 심각도(severity)와 신뢰도(confidence)를 따로 관리한다 [F].
- 자동 그룹화(나중에, `inferred`): 일정 시간 안에 같은 호스트, 프로세스 트리, 관측값을 공유하는 경보를 한 인시던트로 묶자고 *제안*만 한다. 확정은 분석가가 한다.

## 10. `intel` (위협 인텔리전스와 ATT&CK)
- **관측값(observable)**은 정규화 단계에서 추출한 타입이 있는 값이다. **지표(indicator)**는 출처가 신뢰도·TLP·유효 기간과 함께 내린 판정이다. **목격(sighting)**은 지표가 이벤트와 일치한 기록이다. 새 지표가 들어오면 제한된 시간 범위 안에서 과거 이벤트에도 소급해 매칭한다.
- **평판·보강 어댑터:** 설정하기 전까지 비활성화 상태다. 강화된 HTTP 클라이언트를 쓴다(레거시 `client.py` 패턴 [V]). 자동 조회는 해시만 한다. 그 밖의 것(IP, URL, 도메인, 파일)은 `enrichment` 등급의 승인 필요 ActionRequest로 처리한다 [F]. RFC 1918, 링크 로컬 주소, 소유자 자신의 도메인은 절대 제출하지 않는다.
- **ATT&CK:** ATT&CK Enterprise STIX 번들을 버전별로 오프라인 가져와 `attack_techniques`에 저장한다 [R]. 매핑 출처는 Sigma 태그, 상관분석 룰, capa, CAPE 시그니처, 분석가다. 항상 출처와 함께 `basis=inferred`로 저장한다.
- **[Q] Q-5**: 허용할 TI 제공자와 API 키 전달 방식.

## 11. `evidence`와 `analysis`

### 11.1 증거 저장소
- 내용 주소 기반(`sha256/aa/bb/<sha256>`) 저장, 증거 관리 이력(custody) 이벤트, 크기 상한(기본 100 MiB).
- **격리 보관:** 샘플은 `noexec,nosuid,nodev`로 마운트된 볼륨에 비밀번호가 걸린 압축 파일로 저장하고, 파일명은 sha256으로 바꾼다. 다운로드는 압축 파일로만 가능하고 감사 로그에 남는다. **[Q] Q-16**: Windows Defender와 WSL2 볼륨의 상호작용.

### 11.2 정적 분석 (`worker:analysis`)
**전용 강화 컨테이너**에서 실행한다 [R]: 네트워크 없음(`network_mode: none`), 읽기 전용 루트 파일시스템, 비 root 사용자, 모든 capability 제거, `no-new-privileges`, 메모리·CPU·pids 제한, 작업별 타임아웃. 샘플은 파일 하나만 읽기 전용으로 마운트한다. 실행은 아니지만 적대적 파일을 다루는 파서에도 취약점이 있을 수 있으므로, 파서가 장악될 수 있다고 가정하고 설계한다.

| 분석기 | 출력 | basis |
|---|---|---|
| hashes | md5, sha1, sha256 (+ 선택: ssdeep/TLSH) | observed |
| filetype | magic 기반 형식, 선언된 확장자와의 불일치 | observed |
| entropy | 전체와 섹션별 | observed |
| strings | ASCII/UTF-16, 길이 ≥ 6, 최대 N개 또는 N바이트 | observed |
| pe | 헤더, 섹션, import·export, 서명, 타임스탬프, 리소스 (`pefile`/`lief`) | observed |
| elf | 헤더, 섹션, 심볼, 인터프리터 (`pyelftools`/`lief`) | observed |
| yara | `content/yara` 룰 매칭 결과 | 매칭은 observed, 의미는 inferred |
| capa | 기능(capability)과 ATT&CK/MBC 매핑 (`flare-capa`) [A: 설치 크기·메모리 평가 필요] | inferred |

압축 파일: 구성 파일 목록을 보여주고, 재귀 압축 해제는 제한한다(깊이 3, 파일 1,000개, 총 500 MiB). 압축 폭탄(zip bomb)을 막기 위해서다.

### 11.3 동적 분석 (`worker:sandbox`, 나중에, 사전 검증 후)
- 제출은 **항상 승인이 필요**하며, 네트워크 모드를 명시적으로 고른다(none, INetSim 같은 simulated, routed). routed는 따로 승인받지 않으면 꺼져 있다.
- PSOC는 허용 목록에 등록된 호스트에만 접속하는 강화 외부 클라이언트로, 관리 네트워크의 CAPE REST API와만 통신한다.
- 보고서는 신뢰하지 않는다. 스키마 검증과 크기 제한을 거치고, 원본 보고서는 아티팩트로 저장하며, 다음을 `inferred`로 추출한다: 프로세스 트리, 파일·레지스트리·네트워크 행위, 시그니처 → ATT&CK, IOC → 지표(`source=cape`, 시그니처별 신뢰도).
- CAPE가 돌려주는 드롭 파일과 메모리 덤프도 **샘플**이므로 격리 보관한다.
- **[Q] Q-4**: CAPE 호스팅 (시스템 아키텍처 §2.6).

## 12. `soar`

### 12.1 개념
- **Playbook** (YAML, Pydantic, 버전별 변경 불가): 트리거 조건 + 단계(`enrich`, `notify`, `tag`, `propose_action`).
- **정책 매칭:** 레거시 `respond.py`에서 이식한다 [V]. 순서가 있는 룰, 첫 번째 일치 우선(first match wins), 명시적 기본값, 파싱 시점 불변 조건(`mode` 값 검증).
- **ActionRequest:** 타입이 정해진 대상과 파라미터, 정당화 사유, 증거 참조, 롤백 계획, 만료 시각.

### 12.2 조치 목록

| 조치 | 등급 | 실행기 (최종) | 롤백 |
|---|---|---|---|
| `log`, `tag`, `annotate` | passive | 내부 | 해당 없음 |
| `notify` | passive | 내부 (UI). 나중에 이메일·웹훅. | 해당 없음 |
| `enrich_external` | enrichment | intel 어댑터 | 해당 없음 |
| `block_ip` | containment | `windows_agent` (Windows 방화벽 규칙 `PSOC-<id>`) | 규칙 삭제 |
| `quarantine_file` | containment | `windows_agent` (보호된 격리 디렉터리로 이동, 해시 기록) | 복원 |
| `kill_process` | containment | `windows_agent` (`ProcessGuid` 기준, PID·이미지 재확인) | 없음: **되돌릴 수 없으므로 추가 확인 필요** |
| `isolate_host` | containment | `windows_agent` (방화벽: PSOC 외 모든 통신 차단) | 규칙 제거. 확인이 없으면 **데드맨 스위치가 자동 복구**. |
| `firewall_rule` | containment | `windows_agent` | 규칙 삭제 |

### 12.3 상태 기계 (state machine)
```
proposed ─▶ pending_approval ─승인(step-up, request_hash)─▶ approved ─▶ executing ─▶ succeeded | failed
   │              ├─거부─▶ rejected   ├─만료─▶ expired        └─취소─▶ cancelled
   └─(passive)───────────────────────────────────────────────▶ executing
succeeded ─롤백 요청 (승인 필요)─▶ rolling_back ─▶ rolled_back | rollback_failed
containment의 expires_at 도달 ─▶ 자동 롤백 요청 (원래 승인에 포함된 것으로 간주)
```

### 12.4 안전 불변 조건 (모두 테스트함)
1. 전역 `soar.execution_mode = dry_run`이 기본값이다. 실제 실행에는 전역 모드 `live`, 활성화된 실행기, 승인된 요청 세 가지가 모두 필요하며, 각각 감사 로그에 남는다.
2. dry-run은 `would_execute: "SIMULATED: …"`를 만든다 (레거시 불변 조건 [V]).
3. **보호 대상**은 절대 조치 대상이 될 수 없다: PSOC 호스트, 그 게이트웨이, DNS 서버, VMnet 관리 주소, 에이전트 자신의 PSOC 연결. 요청, 승인, 실행 시점에 각각 확인한다.
4. 승인된 요청은 변경할 수 없다(`request_hash`). 실행기가 해시를 다시 확인한다.
5. 격리 조치에는 항상 `expires_at`가 있고 롤백 계획이 필수다 (`kill_process`는 예외로, "되돌릴 수 없음"을 명시적으로 확인해야 한다).
6. 임계값·집계 경보와 `lab` 신뢰 수준 경보는 격리 조치를 자동으로 제안하지 않는다 (레거시 무차별 대입 규칙의 일반화 [V]).
7. 타입이 정해진 파라미터만 쓰고 셸 문자열은 쓰지 않는다. 하위 프로세스가 필요하면 `shell=False`와 argv 목록을 쓴다 (레거시 `replay.py` [V]).
8. **격리 조치의 만료는 에이전트가 강제한다** (on-demand 운영, 시스템 아키텍처 §11.5). 에이전트는 적용한 규칙과 만료 시각을 로컬에 저장하고, PSOC가 꺼져 있어도 만료되면 직접 되돌린다.
9. 승인 전 재인증(step-up)과 **대상 값 직접 입력**을 요구한다 (Q-2 답변). 예를 들어 `block_ip 203.0.113.5`를 승인하려면 `203.0.113.5`를 다시 입력해야 한다.

### 12.5 Windows 에이전트 태스크 채널 (후반 Phase, ADR-0019)
- PSOC의 `worker:soar`가 Ed25519 키로 각 태스크에 서명한다. 키는 Compose secret으로 그 워커만 가진다. 태스크에는 에이전트 id, 조치, 타입이 정해진 파라미터, `request_hash`, `not_after`, nonce가 들어간다.
- 에이전트는 태스크를 **가져와서(pull)** 다음을 확인한다: 등록 시 고정한(pinned) 키로 서명, 에이전트 id, 만료 시각, 사용되지 않은 nonce, 조치가 **로컬 허용 목록**에 있는지. 허용 목록은 로컬 관리자만 고칠 수 있는 설정 파일이므로, PSOC가 장악되더라도 범위를 넓힐 수 없다.
- 에이전트 측 제한: 속도 제한, 보호 프로세스(`System`, `lsass.exe`, `csrss.exe`, 에이전트 자신, 보안 도구), 보호 IP, 동시 격리 조치 수 상한, 호스트 격리용 데드맨 스위치.
- 결과는 PSOC로 보고되어 감사 로그에 남는다. 에이전트도 로컬에 추가 전용 조치 로그를 남긴다.

## 13. `lab` (탐지 검증)
- 레거시 secsim 이식 (`targets`, `client`, `dvwa`는 그대로, `scenario` → Pydantic, `runner` → DB, `evaluate`는 재사용 평가서 §2.2의 결함 수정).
- 실행은 실습 환경의 attacker 컨테이너 안에서만 한다. 시작 방식은 **[Q] Q-8** (기본값: 레거시 형식 실행 결과 파일 가져오기).
- 기대 라벨과 **PSOC 경보**를 비교해 PSOC 파이프라인 전체를 측정한다. 나중에 Security VM(Suricata + Zeek)과 엔드포인트 시나리오(예: 무해한 Atomic 방식 테스트, **[Q] Q-18**)로 확장할 수 있다.

## 14. `api`
- 라우터 세트 두 개: `ui`, `ingest` (ADR-0015). 모든 곳에 Pydantic 응답 모델을 쓴다.
- 커서 기반 페이지네이션(최대 200). 쿠키 인증에는 CSRF double-submit. CORS 비활성화.
- 보안 헤더: 엄격한 CSP(인라인 스크립트 금지), `nosniff`, `no-referrer`, `frame-ancestors 'none'`. 두 리스너 모두 TLS(로컬 CA) [R].

## 15. `frontend` (React + TypeScript + Tailwind)
- 화면: **개요 대시보드**(보안 상태, 중요 경보, 진행 중 인시던트, 엔드포인트 상태, 센서 상태, 분석 대기열), 경보, 인시던트(타임라인, finding, 증거, 조치), 네트워크(이벤트, 흐름, pcap 참조), 엔드포인트(호스트, 프로세스 트리 탐색기), 분석(샘플, 결과, 샌드박스), 인텔(지표, ATT&CK 매트릭스), SOAR(playbook, 승인), 실습, 감사, 설정.
- 이벤트에서 온 값은 모두 공격자가 조작할 수 있다. 텍스트로만 렌더링하고, `dangerouslySetInnerHTML`은 lint로 금지하며, URL 자동 링크화도 하지 않는다. 명령줄은 고정폭 글꼴로 이스케이프해서 보여준다. 레거시 XSS 페이로드를 UI 테스트 픽스처로 쓴다 [V].
- 런타임에 CDN을 쓰지 않는다(Tailwind는 빌드 시점에 컴파일). 처음에는 폴링을 쓰고, 필요할 때만 SSE를 쓴다.
