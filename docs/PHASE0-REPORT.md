# PSOC Phase 0 보고서: 저장소 분석 및 아키텍처 설계

작성일: 2026-11-17 · 개정 4 · 상태: **설계 승인됨 (2026-11-17, §9 참조)**. Phase 1은 세부 계획(`design/phase1-plan.md`)만 작성했고, 구현은 별도 승인을 기다린다.

태그 범례: **[V]** 파일을 직접 읽어 검증함 · **[L]** 레거시 문서의 주장(재검증하지 않음) · **[F]** CLAUDE.md 또는 소유자 지시로 고정됨 · **[R]** 권고 · **[A]** 가정(검증 필요) · **[Q]** 미해결 질문

## 1. 산출물

| 과업 | 문서 |
|---|---|
| 레거시 분석 (구조, 모듈, Suricata, 이벤트 처리·대응, 테스트, 재사용) | `design/legacy-reuse-assessment.md` |
| 아키텍처: 실행 환경, 토폴로지, 리소스 예산, ADR 목록 | `architecture/system-architecture.md` |
| 모듈 설계 (수집, 정규화기, Sigma, 엔드포인트, 위협 인텔리전스·ATT&CK, 분석, CAPE, SOAR, 에이전트 태스크) | `architecture/component-design.md` |
| ERD | `design/database-erd.md` |
| 이벤트 스키마 (Suricata, Zeek, Sysmon, Windows, 도메인 레코드) | `design/event-schema.md` |
| REST API (ui 리스너와 ingest 리스너) | `api/api-specification.md` |
| 위협 모델 (신뢰 경계 14개, 위협 39개, 남용 사례 테스트 16개) | `design/threat-model.md` |
| 로드맵 (12개 Phase + 환경 사전 검증 6개) | `design/development-roadmap.md` |

### 제약 때문에 하지 않은 일
- `legacy-suricata/`는 수정하지 않았다. 작업 후 새로 생기거나 바뀐 파일이 없음을 확인했다.
- 패키지 설치, Docker, VM, 네트워크·방화벽 설정은 건드리지 않았다. 실행한 명령은 읽기 전용 셸 명령뿐이다.
- **레거시 테스트는 실행하지 않았다.** pytest가 설치되어 있지 않고 설치는 범위 밖이므로, "327 passed"는 레거시 문서의 주장이다 [L].
- ADR 작성과 커밋은 하지 않았다. 모든 결정은 아직 제안 상태다.
- **[V]** `references/` 디렉터리가 비어 있어서 참고 문서는 활용하지 못했다.
- 2026-11-17: 소유자 지시에 따라 `psoc/CLAUDE.md` 끝에 `## Language Policy` 섹션을 추가했다. 기존 내용은 바꾸지 않았다.

## 2. 핵심 발견 사항

### 레거시 프로젝트
1. **[V]** `security-automation`(패키지명 secsim)은 잘 설계된, 실습 환경 전용 탐지 검증 도구(detection-validation harness)다. 모듈 14개, 2,229줄이다. PSOC로 가져갈 가치가 있는 안전 패턴이 많다. 기본 거부(default-deny) 대상 허용 목록, 강화된 HTTP 클라이언트, 엄격한 입력 검증, 실제 실행이 불가능한 강제 dry-run 대응 엔진, 네트워크 접근을 막은 테스트, 화이트리스트 기반 정규화가 그것이다.
2. **[V]** SOC 플랫폼은 아니다. 파일 기반 일괄 처리(batch)만 지원하고, 영속 저장소, 인증, 경보(alert)·인시던트 생명주기, 원본 증거 보존이 없다.
3. **[V]** 문서와 코드가 어긋나는 곳이 10군데 있다. 예를 들어 `replay.py`는 문서화도 CLI 연결도 되어 있지 않고, 문서에 적힌 Flask·Jinja2는 실제로 쓰이지 않으며, `.env.example`과 `.git`이 없다.
4. **[V]** 로직 한계가 7가지 있다. 예를 들어 정상 실행만 평가하면 오탐(FP)을 잡지 못하고, 집계(aggregate) 결과가 실행 필터를 무시하며, 단계별 대응 결정에 출발지 IP가 빠진다.
5. **[V]** Suricata 룰 6개는 특정 페이로드에 맞춘 좁은 룰이다. 회귀 테스트용 룰셋과 센서 카나리(canary)로 유지하는 것이 적절하다.

### 실행 환경
6. **[A] 네트워크 가시성이 가장 큰 아키텍처 제약이다.** Suricata/Zeek VM은 기본 상태에서 Windows 호스트나 홈 LAN 트래픽을 보지 못한다. 그래서 **Sysmon 네트워크 텔레메트리가 호스트 네트워크 활동을 보는 주된 수단**이 되고, 엔드포인트 Phase를 앞당겼다. 자세한 내용은 시스템 아키텍처 §2.3에 있다.
7. **[A] Hyper-V 환경에서 CAPE 구동이 어려울 수 있다.** WSL2와 Docker Desktop은 Hyper-V가 필요한데, Hyper-V 위의 VMware는 KVM 기반 CAPE 호스트에 필요한 중첩 가상화(nested virtualization)를 제공하지 못할 가능성이 높다. 그래서 동적 분석은 사전 검증 F5 뒤에 배치했다. 정적 분석은 영향을 받지 않는다.
8. **[A] 32 GB로는 모든 구성 요소를 동시에 실행할 수 없다** (추정 약 24~31 GB). 그래서 *daily*, *lab*, *analysis* 세 가지 운영 프로필을 제안한다.

## 3. 재사용 결정

| 그대로 재사용 | 수정 후 재사용 | 재설계 (안전 규칙은 유지) | 교체 |
|---|---|---|---|
| `targets.py`, `client.py`, `dvwa.py`, 테스트 대역(fakes), 네트워크 가드, 테스트 픽스처 | `events.py` 핵심 로직, `evaluate.py` (결함 수정), `replay.py` 검증 함수, 실습 환경 compose, `suricata.yaml` 템플릿, `local.rules` (실습 환경 전용), 시나리오·정책 데이터 | `scenario.py` → Pydantic, `runner.py` → DB, `respond.py` → SOAR playbook·승인·에이전트 실행기 | `report.py`, `dashboard.py`, `__main__.py` |

## 4. 아키텍처 요약 [R]

Docker Desktop 위에서 **모듈형 모놀리스(modular monolith)**(FastAPI, Pydantic, SQLAlchemy, Alembic)를 실행한다. 역할별 **워커(worker)** 프로세스가 **Redis Streams**와 **PostgreSQL**을 사용한다.

- **수집.** Linux Security VM(Suricata + Zeek)의 **Python 센서 전송기(shipper)**와 Windows의 **읽기 전용 Go 에이전트**(Sysmon + Event Log)가 **별도 `ingest-api` 리스너**로 데이터를 보낸다(push). localhost 밖에서 접근 가능한 것은 이 리스너뿐이다.
- **증거 우선 저장.** 원본 이벤트는 처리 전에 해시와 함께 먼저 저장된다. 모든 파생 레코드에 `raw_ref`가 붙고, pcap은 복사하지 않고 위치만 참조한다.
- **정규화.** 필드가 고정된 **Common Event v1** 스키마로 Suricata, Zeek, Windows, Sysmon 이벤트를 매핑한다. Sysmon 네트워크 이벤트의 Community ID는 PSOC가 직접 계산한다. 이렇게 하면 네트워크 경보를 그 연결을 만든 프로세스와 연결(process attribution)할 수 있다.
- **탐지.** Suricata·Zeek 경보 전달(passthrough), 원본 Windows 필드명으로 동작하는 프로세스 내 **Sigma 부분집합 엔진**, IOC 매칭, threshold·sequence·교차 소스(cross-source) 상관분석, 오프라인 **ATT&CK** 매핑을 제공한다. 모든 결과에 **관찰(observed)인지 추론(inferred)인지**가 표시된다.
- **대응.** SOAR는 **기본값이 dry-run**이다. 승인은 비밀번호 재입력(step-up)을 요구하고 `request_hash`에 묶이며, 보호 대상은 절대 조치 대상이 될 수 없다. 격리 조치에는 항상 만료 시각과 롤백이 있다. 나중에 추가할 에이전트 실행기는 서명된 pull 태스크, 로컬 허용 목록, 데드맨 스위치(dead-man switch)를 사용한다.
- **악성코드 분석.** 정적 분석(해시, PE/ELF, 문자열, 엔트로피, YARA, capa)은 **네트워크가 차단된 강화 컨테이너**에서 실행한다. 동적 분석은 **격리된 CAPE에서만** 하고, 다른 곳에서는 절대 실행하지 않는다.
- **감사.** 보안 관련 행위는 모두 해시 체인 감사 로그에 기록된다. OpenSearch와 MinIO는 필요성이 입증될 때만 도입한다.

## 5. 기술적 위험

| # | 위험 | 완화 방안 [R] |
|---|---|---|
| R1 | 센서가 호스트·LAN 트래픽을 보지 못함 [A] | 엔드포인트 텔레메트리 우선. 가시성 옵션 A~E. 사전 검증 F2. |
| R2 | Hyper-V 환경에서 CAPE 구동 불가 [A] | 사전 검증 F5. 전용 하드웨어나 대안 토폴로지. 정적 분석은 독립적으로 진행. 안전하지 않은 실행으로 대체하지 않음. |
| R3 | 메모리 부족 (32 GB) | 운영 프로필. `.wslconfig` 상한(F3). OpenSearch 연기. |
| R4 | 범위 과다: 1인 개발에 약 8개 도메인 | 수직 슬라이스. 핵심 경로 1→2→3. 실환경보다 픽스처 먼저. |
| R5 | 에이전트 대응 기능이 원격 코드 실행(RCE) 통로가 됨 | 처음에는 읽기 전용 에이전트. 서명·타입·허용 목록이 있는 태스크. 별도 승인 Phase(10). |
| R6 | SOAR가 스스로 서비스를 끊음 (격리 실수, 잘못된 차단) | dry-run 기본값, 보호 대상, 데드맨 스위치, 만료·롤백 |
| R7 | VMnet에 노출한 `ingest-api`가 LAN으로 새어 나감 | VMnet IP에만 바인딩. 범위를 좁힌 방화벽 규칙(승인 필요). 노출 테스트(F1). |
| R8 | 악성 파일 파서의 취약점 악용 | 강화된 분석 컨테이너 |
| R9 | 민감한 엔드포인트 텔레메트리 (명령줄, DNS 질의) | 민감 데이터 처리 규칙, 마스킹(redaction), localhost 전용 UI, 보존 기간 |
| R10 | Redis 데이터 손실로 이벤트 유실 | 원본 우선 저장, 전송기·에이전트의 디스크 버퍼(spool), 재처리(replay) |
| R11 | Sigma 부분집합 엔진이 규칙 의미를 다 지원하지 못함 | 지원 범위 명시. 미지원 룰은 명확히 거부. 룰별 테스트. |
| R12 | 도구 무게 (capa, lief) | 도입 전 리소스 사용량 평가. 격리 컨테이너. |
| R13 | 레거시용으로 WSL에 설치한 Docker Engine과 Docker Desktop의 충돌 | 사전 검증 F6 |
| R14 | 공급망 (PyPI, npm, Go 모듈, 이미지, 탐지 콘텐츠) | 해시·다이제스트로 버전 고정, 정기 감사, `content/` 리뷰 |

## 6. 예정 의존성 (아무것도 설치하지 않음)

| 영역 | 후보 [R] |
|---|---|
| 백엔드 | fastapi, uvicorn, pydantic v2, pydantic-settings, sqlalchemy 2, alembic, psycopg 3, redis-py, argon2-cffi, pyyaml, requests (레거시 클라이언트), cryptography (Ed25519 태스크 서명, 나중에) |
| 탐지 | pySigma (룰 파싱) [A], Community ID 구현 (작아서 직접 작성 가능) |
| 분석 (컨테이너) | pefile 또는 lief, pyelftools, yara-python, flare-capa [A: 무게 확인 필요], ssdeep/TLSH (선택) |
| 개발 | pytest, httpx, ruff, mypy, pip-audit |
| 프런트엔드 | React, TypeScript, Vite, Tailwind CSS, 라우터, 데이터 페칭 라이브러리 |
| 에이전트 | Go, golang.org/x/sys/windows (Event Log API). 외부 모듈 최소화. |
| 센서 (VM) | Suricata 8.0.x (레거시는 jasonish/suricata 8.0.8 사용 [V]), Zeek [A: 버전 미정] |
| 이미지 | postgres 16.x, redis 7.x, python 3.12-slim, 레거시 실습 이미지 [V] |

버전은 Phase 1에서 고정하며, 고정 시점 기준으로 최소 2주 이상 지난 버전을 쓴다.

## 7. 미해결 질문

소유자 설명으로 해결되거나 범위가 좁혀진 항목: 실행 환경(Windows, WSL2, Security VM, 샌드박스), 엔드포인트 텔레메트리(Sysmon + Event Log), 샌드박스 기술(CAPE), 프런트엔드 스타일링(Tailwind), 1인 운영자(Q-2 범위 축소), 문서 언어(한국어, Q-11 해결).

| ID | 질문 | 막히는 단계 | 답이 없을 때 기본값 [R] |
|---|---|---|---|
| **Q-1** | **네트워크 가시성:** Security VM이 목표로 할 옵션은 무엇인가 (시스템 아키텍처 §2.3의 A~E)? PSOC를 상시 실행해야 하는가 (Windows를 계속 켜 두는가)? | Phase 5 설계 | A (VM·실습 환경 구간만). Windows가 켜져 있을 때만 실행. |
| **Q-2** | 소유자 한 명이 대응 조치의 요청자이자 승인자인 것으로 확정하는가? | Phase 1 | 예. step-up과 입력 확인 방식. |
| **Q-3** | Sysmon 설정 기준선(커뮤니티 설정 또는 직접 작성)과 수집할 Windows 이벤트 ID 목록 | Phase 6 | 널리 쓰이는 커뮤니티 기준선 (라이선스와 노이즈 검토 후) |
| **Q-4** | CAPE 호스팅: 전용 장비, 분석할 때만 Hyper-V 비활성화, 또는 다른 토폴로지? | Phase 11 | F5 결과를 보고 결정 |
| **Q-5** | 허용할 위협 인텔리전스 제공자와 API 키 전달 방식 | Phase 7 | 로컬 지표만 사용 |
| **Q-6** | 예상 이벤트량과 보존 기간 | Phase 2 파티셔닝 | 이벤트 30일, 경보·인시던트 1년 [A] |
| **Q-7** | Windows 호스트에서 최종적으로 원하는 실제 대응 조치 (IP 차단, 격리 보관, 프로세스 종료, 호스트 격리) | Phase 10 | block_ip와 quarantine_file만 |
| **Q-8** | PSOC가 검증 실습 실행을 어떻게 시작할 것인가? | Phase 5 | 레거시 형식의 실행 결과 파일 가져오기 |
| **Q-9** | 컨테이너에서 Python 3.12를 쓰는가? | Phase 1 | 예 |
| **Q-10** | ET Open 룰셋 사용과 라이선스 수용 여부. PSOC SID 범위는 9100000~9199999로 하는가? | Phase 5 | 실습 룰과 소규모 PSOC 룰셋 |
| **Q-12** | URL 쿼리 문자열·명령줄 저장 정책 (전체, 마스킹, 경로만) | Phase 2 | DB에는 lab·home 신뢰 수준 모두 전체 저장. 내보내기·로그에서는 마스킹. |
| **Q-13** | 레거시 Git 이력을 구할 수 있는가? | — | 필요 없음 |
| **Q-14** | 레거시 `replay.py` (6a/6b)는 완성된 것인가, 작업 중인가? | Phase 5 | 검증 함수만 이식 |
| **Q-15** | 비밀 정보는 Docker Compose secret 파일로 관리해도 되는가? | Phase 1 | 예 (gitignore 처리) |
| **Q-16** | Windows Defender가 격리 샘플이 놓일 WSL2·Docker 볼륨을 검사하는가? | Phase 9 | 어느 경우든 압축 보관 |
| **Q-17** | Sigma 룰 출처 (예: 선별한 SigmaHQ 일부)와 라이선스 검토 | Phase 6 | `content/sigma`에 소규모 선별 세트 |
| **Q-18** | 실습 환경에 무해한 엔드포인트 테스트 시나리오(Atomic 방식)를 추가하는가? | Phase 6/7 | 나중에, 소유자가 승인한 스크립트만 |
| **Q-19** | 레거시 프로젝트가 WSL에 설치한 Docker Engine을 유지하는가, PSOC는 Docker Desktop만 쓰는가? | Phase 1 | Docker Desktop만 사용 (F6) |

## 8. 승인 요청

Phase 1을 시작하려면 다음이 필요하다.
1. 아키텍처와 ADR 목록(시스템 아키텍처 §7)에 대한 승인 또는 수정 의견. 특히 **ADR-0015**(별도 ingest 리스너), **ADR-0016**(push 방식 수집), **ADR-0017**(Sigma 부분집합 엔진), **ADR-0019**(에이전트는 읽기 전용부터).
2. 재사용 결정(§3)과 로드맵 순서(엔드포인트를 위협 인텔리전스·SOAR보다 먼저)에 대한 승인.
3. Phase 1을 막는 질문 **Q-2, Q-9, Q-15, Q-19**에 대한 답변 또는 기본값 수용.

승인을 받으면 Phase 1 세부 단계 계획(1a~1g)을 먼저 제시하고, 코드를 쓰기 전에 다시 승인을 받는다.

**Phase 0은 여기서 멈춘다.**

---

## 9. 승인 결과 (2026-11-17)

### 9.1 승인된 항목
- **ADR-0015** (별도 수집 리스너), **ADR-0016** (push 방식 수집), **ADR-0017** (Sigma 부분집합 엔진), **ADR-0019** (읽기 전용으로 시작하는 Windows 에이전트). 승인 조건에 따라 보안 전제조건과 제한사항을 `architecture/system-architecture.md` §11에 기록했다.
- 레거시 재사용 방향. 레거시 프로젝트는 계속 읽기 전용으로 둔다.
- 엔드포인트를 위협 인텔리전스·SOAR보다 먼저 하는 로드맵 순서.
- 나머지 ADR(0001~0014, 0018, 0020)은 Phase 1b에서 ADR 문서로 작성할 때 하나씩 승인받는다.

### 9.2 질문 답변

| ID | 답변 | 설계 반영 |
|---|---|---|
| Q-1 | 실험용 가상 네트워크와 자체 엔드포인트 이벤트 수집으로 시작한다. 초기에는 on-demand로 운영한다. 가정용 LAN 전체는 나중에 확장한다. | 시스템 아키텍처 §2.3, §11.5 (on-demand가 주는 영향) |
| Q-2 | 단일 사용자로 시작한다. 승인 전 재인증과 대상 값 직접 입력을 요구한다. | 컴포넌트 설계 §12.4 불변 조건 9 |
| Q-4 | VMware 기반 별도 격리 샌드박스. 동적 분석은 정적 분석과 기본 시스템이 안정된 뒤에 한다. | 시스템 아키텍처 §2.6. 중첩 가상화 문제는 남아 있으므로 F5는 계속 필요하다. |
| Q-7 | 읽기 전용 수집으로 시작한다. 이후 승인 기반 대응, 롤백, 감사 로그를 구현하고, 검증된 기능만 단계적으로 자동화한다. | ADR-0019 (§11.4), 로드맵 Phase 10 |
| Q-9 | Python 3.12 | ADR-0002 |
| Q-15 | Docker Compose secrets를 쓴다. 로컬 비밀 파일 권한과 Git 제외 정책을 적용한다. | Phase 1 계획 1a·1c |
| Q-19 | Docker Desktop만 쓰고 WSL2 Integration을 활용한다. | Phase 1 계획 1a·1c, F6 |

### 9.3 답변 반영 중 확인한 설계 변경 사항
- **on-demand 운영:** 다음 네 가지를 바꿨다 (시스템 아키텍처 §11.5).
  - heartbeat 누락 판단에서 PSOC가 꺼져 있던 구간을 뺀다.
  - SOAR 격리 조치의 만료를 PSOC 스케줄러가 아니라 에이전트가 강제한다.
  - Windows 에이전트는 Event Log 북마크로 따라잡기(catch-up)를 한다.
  - 주기 작업은 기동할 때 밀린 것을 따라잡는다.
- **Windows 에이전트 권한:** 읽기 전용 단계에서는 SYSTEM 대신 가상 서비스 계정으로 실행한다 (ADR-0019 전제조건 2).
- **VMware 샌드박스:** 소유자의 주 PC 하이퍼바이저 위에서 샘플이 실행되므로, 별도 물리 장비보다 격리 강도가 낮다는 잔여 위험을 기록했다.

---

## 10. 후속 메모 (T01 환경 점검과 문서 정합성, 2026-11-17)

이 보고서의 §1~§9는 Phase 0 당시 기록이므로 고치지 않았다. 이후 확인된 사항만 덧붙인다.

- **R13 / F6 (부분 해소):** T01 환경 점검에서 실제 Docker 엔진은 Docker Desktop(`docker-desktop`)이고, WSL 내부 Docker CE `dockerd`는 실행되지 않음을 확인했다. 남은 위험(systemd를 켤 때의 소켓 경합, 과거 데이터 `/var/lib/docker` 약 2.4 GB의 무결성 미확인)과 정책은 ADR-0024(제안)와 `design/phase1-plan.md` C-8에 있다.
- **R10:** Redis 결정 B(대화상 결정)에 따라 정합성의 기준은 PostgreSQL이고, Redis는 Phase 2d부터 신호 전달 계층으로 쓴다 (ADR-0025 예정).
- **Q-19:** 답변("Docker Desktop만 사용")은 그대로다. `kali-linux` WSL Integration은 해제했고, 대상은 `Ubuntu-22.04`만이다.
- Phase 1 질문 P1-Q1~Q7의 대화상 결정은 `design/phase1-plan.md` §4에 기록했다. Phase 1 구현은 시작하지 않았다.
