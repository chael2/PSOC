# PSOC 개발 로드맵

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17). 아직 승인되지 않았다. 각 Phase와 아래의 환경 사전 검증 항목은 모두 명시적 승인을 받은 뒤에만 시작한다 [F].

원칙 [R]
- 모든 Phase는 **동작하고 테스트된 수직 슬라이스(vertical slice)**로 끝나며, 검토 가능한 세부 단계(1a, 1b, …)로 나눠 전달한다.
- 순서는 소유자의 우선순위를 따른다: 아키텍처 → 보안 → 유지보수성 → 테스트 가능성 → 신뢰할 수 있는 이벤트 처리 → 추적성 → 사용성 → 확장성 [F].
- 기술은 해당 Phase에서 필요할 때만 들여온다 [F]. OpenSearch와 MinIO는 마지막에, 필요성이 입증될 때만.
- 보안 통제는 그것이 보호하는 기능과 *함께* 만든다.
- 코드 Phase는 **픽스처 먼저**. 실제 환경(VM, Sysmon, CAPE)은 오프라인으로 코드 경로를 검증한 뒤 승인을 받아서만 연결한다.

개정 2 변경 사항: Security VM과 Zeek 추가, Windows 엔드포인트 Phase 추가 및 앞당김(엔드포인트가 실제 호스트를 보는 주된 수단이기 때문, 시스템 아키텍처 §2.3), Sigma, capa, 사전 검증 후의 CAPE, ATT&CK, 에이전트 기반 SOAR.

---

## 환경 사전 검증 (F-check)
코드 작업이 아니다. 소유자가 승인한 짧은 실험이며, 결과는 `docs/deployment/`에 기록한다. VM, 호스트 설정, 네트워크를 건드리므로 명시적 승인 없이는 하나도 하지 않는다 [F].

| ID | 검증 내용 | 필요한 시점 | 건드리는 것 |
|---|---|---|---|
| F1 | Docker Desktop이 VMnet host-only IP에만 포트를 게시할 수 있는지, Wi-Fi·LAN에서는 접근할 수 없는지 | Phase 5 전 | Docker Desktop, 경우에 따라 Windows 방화벽 규칙 |
| F2 | Security VM 센서 가시성: 옵션 A~D(시스템 아키텍처 §2.3)에서 Suricata·Zeek가 실제로 무엇을 보는지 | Phase 5 전 | VMware 네트워크 |
| F3 | `.wslconfig` 메모리·CPU 상한과 코어 스택의 실제 사용량 측정. [T01] 현재 `.wslconfig` 없음, WSL2 VM 메모리 약 15 GiB. Phase 1에는 충분, Phase 2 이후 고부하 작업 전 재측정 | Phase 2 전 | WSL2 설정 |
| F4 | 선택한 설정으로 Sysmon을 설치하고 하루 이벤트량 측정 | Phase 6 전 | Windows 호스트 (관리자 권한) |
| F5 | **Hyper-V 환경의 CAPE 호스팅**: 중첩 가상화가 가능한지, 아니면 대안 토폴로지(시스템 아키텍처 §2.6) | Phase 11 전 | VMware, 경우에 따라 별도 하드웨어 |
| F6 | 레거시 로그에 기록된 WSL 내부 Docker Engine [L]과 Docker Desktop이 함께 있을 때의 충돌과 context. **부분 해소 [T01, 2026-11-17]:** 실제 엔진은 Docker Desktop(`docker-desktop`)이고 WSL 내부 `dockerd`는 실행되지 않는다. 남은 항목: systemd를 켤 때의 소켓 경합 [A], 과거 데이터 `/var/lib/docker`(약 2.4 GB) 무결성 미확인. 정책은 ADR-0024 (제안) | Phase 1 전 | Docker 설정 (읽기 전용 확인만 수행) |

---

## Phase 0: 분석과 아키텍처 ✅ (이번 산출물)

## MVP: 수직 슬라이스 (2026-12-04 추가, ADR-0026)
> 세부 계획은 `mvp-plan.md`에 있다 (승인 2026-12-04). Phase 1보다 먼저 진행한다. 아래 Phase 1은 MVP 뒤로 보류한다.

- M0 방향 문서화 (ADR-0026, CLAUDE.md §7.3, README 뼈대)
- M1 컨테이너 개발 환경과 CI
- M2 합성 pcap 생성과 Suricata 오프라인 실행
- M3 `alert`·`dns`·`http` 정규화와 SQLite 저장
- M4 상관 분석 v0 (출발지 IP + 시간 창, 로컬 위협 정보 CSV)
- M5 FastAPI 읽기 전용 화면
- M6 데모 스크립트, README 완성

## Phase 1: 기반 (MVP 뒤로 보류, ADR-0026)
> 세부 계획은 `phase1-plan.md`에 있다 (2026-11-17, 승인 대기, **구현은 시작하지 않음**). 아래 목록은 그 계획의 P1-Q1~Q3 **대화상 결정**(2026-11-17)을 반영해 고쳤다: TLS는 2c로, Redis는 2d로 미루고, 감사(1e)와 인증(1f)의 순서를 바꾼다. 계획 전체의 승인은 아직 대기 중이다.

- 1a 저장소 구조, 해시로 고정한 의존성이 담긴 `pyproject.toml`, ruff, 오프라인 네트워크 가드를 갖춘 pytest(레거시 패턴), 로컬 CI 스크립트. 의존성 설치와 테스트는 컨테이너 안에서만 (P1-Q4).
- 1b ADR 0001~0025 작성 (한국어). 승인된 ADR과 대화상 결정, 제안 상태를 구분해 기록한다.
- 1c `deploy/compose.yaml` (프로필): postgres, `ui-api`. 127.0.0.1 바인딩, secret 파일, `env.example`. (redis는 2d로, 로컬 CA와 TLS는 2c로 이동)
- 1d `core` (설정, UTC, ID, 오류, 마스킹 JSON 로그), DB 세션, Alembic 기준선.
- 1e `audit`: 해시 체인, `/audit`, `/audit/verify`. (P1-Q3에 따라 인증보다 먼저)
- 1f `identity`: 사용자, Argon2id, 세션, CSRF, step-up, API 토큰, RBAC, 최초 admin 생성 CLI. 시작 전에 UQ-05(`Secure` 쿠키 동작) 확인.
- 1g 상태 확인 엔드포인트. 경로-역할 행렬 테스트. 모듈 경계 적합성 테스트.
- **인수 기준:** 스택이 정상 상태로 뜬다. 인증 흐름이 감사 로그에 남는다. 변조하면 verify가 탐지한다. 모든 단위 테스트가 오프라인으로 돈다.

## Phase 2: 신뢰할 수 있는 수집 파이프라인 (픽스처 기반)
- 2a `sources`, `assets`, `agents` 등록과 등록 토큰.
- 2b 원본 저장소(해시 배치)와 `raw_batches`.
- 2c `ingest-api` 리스너(별도 라우터 세트, ADR-0015), NDJSON 엔드포인트, 멱등성, TLS(ADR-0022). 원본 배치와 `raw_batches`를 PostgreSQL에 기록하고 202를 응답한다. **Redis에 의존하지 않는다** (Redis 결정 B, ADR-0025).
- 2d Redis Streams 도입과 스트림 프레임워크: 소비자 그룹, 커밋 후 ack, 재시도, DLQ, 지연 지표. `raw_batches` 커밋 뒤 신호 발행, PostgreSQL 기준 대조 작업. 정합성의 기준은 PostgreSQL이고 Redis는 신호 전달 계층이다.
- 2e Suricata 정규화기(레거시 `events.py` 이식)와 Zeek 정규화기. 픽스처: 레거시 EVE [V]와 합성 Zeek 로그.
- 2f 로컬 파일 커넥터와 **센서 전송기**(Python): 체크포인트, 로그 회전, spool, heartbeat. 픽스처 파일로 테스트.
- 2g 이벤트 API (해시 검증을 포함한 원본 조회).
- **인수 기준:** 픽스처를 넣으면 이벤트가 생기고, 다시 넣어도 중복은 0건이다. 워커를 죽여도 유실이 없다. 잘못된 줄은 `raw_ref`와 함께 DLQ로 간다. API가 내려가도 전송기가 버티고(spool) 다시 이어서 보낸다.

## Phase 3: 탐지, 경보, 인시던트
- 3a 룰 레지스트리(Suricata·Zeek 메타데이터 가져오기). `content/` 구조.
- 3b 중복 제거를 갖춘 Suricata·Zeek 경보 전달, `alert_events`, pcap 참조 조회.
- 3c 경보 생명주기와 일괄 처리.
- 3d 인시던트, 타임라인, 메모, **`basis`가 있는 finding**.
- 3e 상관분석 룰: `threshold`(레거시 무차별 대입 집계의 일반화 [V])와 `sequence`.
- **인수 기준:** 픽스처 경보가 올바르게 중복 제거된다. threshold 룰이 `inferred` 경보를 만든다. finding은 유효한 참조를 요구한다.

## Phase 4: 프런트엔드 MVP (React + TypeScript + Tailwind)
- 로그인, 개요 대시보드(보안 상태, 중요 경보, 인시던트, 소스 상태), 경보, 인시던트, 네트워크 이벤트.
- 레거시 페이로드로 만든 XSS 픽스처가 무해하게 렌더링된다. lint로 `dangerouslySetInnerHTML` 금지. CDN 없음.
- **인수 기준:** 분석가가 UI에서 경보를 분류(triage)해 인시던트로 만들기까지 처음부터 끝까지 할 수 있다.

## Phase 5: 실제 네트워크 센서 (Security VM + 검증 실습 환경)
*F1·F2와 VM·실습 컨테이너 생성·실행 승인이 필요하다.*
- 5a `sensor/` 템플릿: Suricata 설정(레거시 템플릿 [V]에 출력 항목 확장), Zeek JSON 로깅과 Community ID, 전송기 설치 안내. VM은 문서화된 절차에 따라 소유자가 만든다.
- 5b 검증 실습 환경을 `psoc/lab/`으로 이식하고 출처를 문서화한다 [F §2]. `psoc.lab` 모듈 (그대로 이식한 부분, Pydantic 시나리오, DB runner, 결함을 고친 평가기).
- 5c 실습 센서와 Security VM을 소스로 등록. 카나리 heartbeat.
- 5d 레거시 시나리오를 **PSOC 경보** 기준으로 평가.
- **인수 기준:** 실제 Suricata·Zeek 데이터가 PSOC로 흘러든다. 레거시 시나리오가 기대한 탐지를 재현한다(레거시 기준값 TP=4, FP=0, FN=0, 무차별 대입 집계 탐지 [L]). 이는 해당 입력에 대한 관찰 결과일 뿐이다.

## Phase 6: Windows 엔드포인트 모니터링 (읽기 전용)
*F4가 필요하다. Sysmon은 소유자가 직접 설치한다(관리자 작업).*
- 6a Go 에이전트: Windows 서비스, Sysmon·Security·System 채널(선택한 ID)에 대한 EvtSubscribe, 북마크, 디스크 spool, 등록, heartbeat, TLS. **대응 기능은 컴파일에 포함하지 않는다.**
- 6b `winlog`·`sysmon` 정규화기, EID 3의 Community ID 계산. 합성 Sysmon 픽스처.
- 6c `endpoint` 모듈: 프로세스 인덱스, 프로세스 트리 API, 호스트 인벤토리, 에이전트 누락 경보.
- 6d Sigma 엔진(지원 부분집합), 초기 룰 세트, 룰별 양성·음성 테스트.
- 6e UI: 엔드포인트 화면, 프로세스 트리 탐색기.
- **인수 기준:** 소유자가 직접 실행한 무해한 프로세스 체인(예: `explorer → cmd → whoami`)이 트리로 보인다. 초기 Sigma 룰이 픽스처에서 발동한다. 에이전트를 멈추면 경보가 뜬다.

## Phase 7: 위협 인텔리전스와 ATT&CK
- 관측값 추출, 지표, CSV 가져오기, 과거 이벤트 소급 IOC 매칭, 목격 기록.
- ATT&CK 오프라인 가져오기, 기법 매핑(Sigma 태그, 룰, 분석가), 커버리지 화면.
- 교차 소스 상관분석 룰(Suricata·Zeek 경보 ↔ Community ID가 같은 Sysmon EID 3 → 프로세스 귀속, `inferred`).
- 보강 어댑터 프레임워크(기본 비활성, 자동 조회는 해시만, 그 외는 승인 필요).
- **인수 기준:** 가져온 IOC가 과거 픽스처 이벤트와 매칭된다. ATT&CK 커버리지 화면이 정확하다. 사설 IP를 외부 조회하려 하면 거부된다.

## Phase 8: SOAR (dry-run)
- Playbook, 레거시 기반 정책 매칭 [V], ActionRequest 상태 기계, step-up과 `request_hash`를 쓰는 승인, 보호 대상, 만료·롤백 예약, `dry_run` 실행기.
- 레거시 `test_respond.py` 불변 조건 이식. 위협 모델 남용 사례 2, 3, 4, 10.
- **인수 기준:** 인시던트 → playbook → 승인 → `SIMULATED:` 실행 → 완전한 감사 기록 → 예약된 자동 롤백 기록.

## Phase 9: 증거와 정적 악성코드 분석
- 증거 저장소, 증거 관리 이력, 격리 보관(압축, `noexec`).
- 강화 분석 컨테이너: hashes, filetype, entropy, strings, PE, ELF, YARA, capa(capa는 리소스 사용량 평가 후).
- 테스트 데이터: 무해한 바이너리와 EICAR 테스트 문자열만 쓰며, 데이터로만 다루고 절대 실행하지 않는다. 저장소에 실제 악성코드를 두지 않는다 [R].
- **인수 기준:** 업로드하면 `basis`가 붙은 결과가 나온다. capa에서 ATT&CK 매핑이 나온다. 압축 폭탄 테스트 통과. 다운로드는 압축 파일로만. 증거 관리 이력이 남는다.

## Phase 10: 에이전트 대응 (Windows 호스트의 실제 SOAR)
*별도 승인 필요: 호스트 상태를 바꾸는 첫 Phase다.*
- 서명된 태스크 채널, 에이전트 측 검증, 로컬 허용 목록, 보호 목록, 데드맨 스위치.
- 실행기: `block_ip`와 `firewall_rule`(`PSOC-` 접두사가 붙은 Windows 방화벽 규칙), `quarantine_file`. `kill_process`와 `isolate_host`는 마지막에.
- **인수 기준:** 위협 모델 남용 사례 12~14 통과. 소유자와 합의한 테스트 IP로 차단과 롤백을 검증한다.

## Phase 11: 동적 분석 (CAPE)
*F5 성공, 별도 위협 모델 검토, 첫 실행 전 승인이 필요하다.*
- CAPE 어댑터(승인 필요 제출, 네트워크 모드 선택), 보고서 수집(신뢰하지 않음), 행위 기반 finding, IOC → 지표, 드롭 파일 → 격리 보관.

## Phase 12: 확장과 추가 기능 (각각 필요성 입증과 별도 승인)
- OpenSearch (PostgreSQL 이벤트 조회나 데이터량이 한계에 이를 때), MinIO (로컬 증거 저장소가 한계에 이를 때).
- 인시던트용 센서 pcap 회수. 알림. ET Open 룰셋 (Q-10). 실습 시나리오 추가 (Q-18).

---

## 마일스톤

| 마일스톤 | 완료 시점 | 보여주는 것 |
|---|---|---|
| M1 안전하게 동작하는 플랫폼 | 1 | 인증, 감사, 마이그레이션 |
| M2 신뢰할 수 있는 파이프라인 | 2~3 | 원본 우선 수집, 경보, 인시던트 |
| M3 쓸 수 있는 SOC | 4 | UI 분류 |
| M4 네트워크를 본다 | 5 | 실제 Suricata + Zeek, 자체 검증 |
| M5 엔드포인트를 본다 | 6 | Sysmon, 프로세스 트리, Sigma |
| M6 위협을 안다 | 7 | IOC, ATT&CK, 교차 소스 귀속 |
| M7 안전하게 대응한다 | 8, 10 | 승인 기반 SOAR, dry-run 다음 실제 실행 |
| M8 악성코드를 분석한다 | 9, 11 | 정적 분석, 이어서 샌드박스 동적 분석 |

핵심 경로: Phase 1 → 2 → 3. 그다음 4 / 5 / 6 / 7은 순서를 바꿀 수 있다. Phase 8은 3에, Phase 10은 6과 8에, Phase 11은 9와 F5에 의존한다.

**[A]** 일정 추정은 하지 않는다. 미해결 질문에 대한 답과 소유자가 쓸 수 있는 시간에 따라 달라진다.
