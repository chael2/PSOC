# PSOC — Personal Security Operations Center

침입 탐지 이벤트를 위협 정보와 연결해 **사건(incident)으로 묶고, 그렇게 판단한 근거까지 보여 주는** 개인 SOC입니다.
이전 프로젝트(Suricata 탐지·대응 자동화)의 다음 단계로, 탐지 이후의 "분석·조사"를 다룹니다.

> **현재 상태: MVP.** 합성 트래픽 하나로 "pcap → 탐지 → 정규화 → 사건으로 묶기 → 화면"이 끝까지 돌아갑니다.
> "된 것"에 적힌 것만 사실이고, 나머지는 계획입니다.

```
 합성 pcap ──► Suricata 8 (오프라인) ──► eve.json ──► 정규화 ──► SQLite ──► 상관 분석 ──► 웹 화면 / CLI
 (scapy,       자체 룰 2개                            (원본 줄     (관찰)     같은 client_ip + (읽기 전용,
  예약 주소만)                                         참조 보존)             시간 창 + 위협    127.0.0.1)
                                                                              정보 대조 (추론)
```

## 실행

필요한 것: Docker Desktop (WSL2 연동). 호스트에 아무것도 설치하지 않고 모두 컨테이너 안에서 돕니다.

```bash
scripts/demo.sh        # 전체 실행 → http://127.0.0.1:8000/incidents
scripts/ci.sh          # 린트 + 테스트 (컨테이너 안)
```

처음에는 이미지(`python:3.12-slim`, `jasonish/suricata:8.0.8`)와 패키지를 내려받습니다. 이미지가 캐시된 상태에서는 약 10초 걸렸습니다(1회 측정).

### 결과 (실제 출력)

```
ingest #1: 줄 15, 저장 15, 중복 0, 미지원 0, 잘못된 줄 0
위협 정보 4건 사용, 인시던트 2건 생성
ID               심각도      client_ip       시작(UTC)                이벤트   알림  TI  제목
inc-04cd84a3a299 critical 10.10.0.15      2026-12-01T09:00:00      6    2  11  PSOC synthetic canary beacon ×2 / 위협 정보 일치 (10.10.0.15)
inc-9d13fd6da3bb high     198.51.100.7    2026-12-01T09:02:00      6    3   0  PSOC synthetic SQLi tautology in query ×3 (198.51.100.7)
```

| 호스트 | 합성 시나리오 | 기대 결과 (테스트로 고정) |
|---|---|---|
| `10.10.0.15` | 악성 도메인 조회 후 표지 요청 2회 | 인시던트 — 알림 2 + 위협 정보 일치 → critical |
| `10.10.0.22` | 일반 조회·요청 | 인시던트 없음 |
| `198.51.100.7` | 내부 웹 서버로 SQLi 형태 요청 3회 | 인시던트 — 알림 3 → high |

### 화면

| 인시던트 목록 | 인시던트 상세 |
|---|---|
| ![인시던트 목록](docs/img/incidents-list.jpg) | ![인시던트 상세](docs/img/incident-detail.jpg) |

이벤트 줄을 누르면 정규화된 세부 필드와 원본 `eve.json` 줄 참조가 펼쳐집니다.

![이벤트 세부 필드](docs/img/incident-events.jpg)

## 설계 선택과 이유

| 선택 | 이유 |
|---|---|
| **관찰과 추론을 분리** | `events`는 관찰한 사실, `incidents`는 규칙으로 묶은 추론입니다. 인시던트는 언제든 `events`에서 다시 만들 수 있고, 묶은 규칙과 근거를 함께 저장해 화면에서 "관찰/추론" 태그로 구분합니다. 이전 프로젝트는 위조할 수 있는 User-Agent 태그로 상관했는데, 그 한계를 반복하지 않으려고 분석 키를 IP와 시간으로 한정하고 한계를 문서에 적었습니다. |
| **원본 줄 참조(`raw_ref`) 보존** | 이전 프로젝트는 쿼리 문자열 등을 버렸지만, SOC에서는 탐지 증거가 됩니다. 정규화된 이벤트에서 원본 `eve.json`의 줄 번호와 파일 해시로 되돌아갈 수 있게 했습니다. |
| **합성 pcap을 직접 생성** | 외부 pcap은 내용을 통제하기 어렵고 신뢰할 수 없습니다. 시나리오가 코드로 남고, 예약 주소만 쓰며, 같은 입력에서 같은 pcap이 나옵니다(sha256 일치 확인). |
| **SQLite + 표준 SQL** | 서버 없이 한 명령으로 재현됩니다. 나중에 PostgreSQL로 옮길 수 있게 표준 문법만 썼습니다. |
| **DNS 응답은 `dest_ip`를 주체로** | 실제 `eve.json`을 보니 DNS 응답은 출발지가 리졸버입니다. 그대로 묶으면 응답이 엉뚱한 호스트로 분류되어서, 질의한 호스트를 `client_ip`로 따로 계산해 저장합니다. |
| **외부 입력을 모두 검증** | `eve.json` 줄, 위협 정보 CSV, pcap을 신뢰하지 않습니다. 잘못된 줄은 건너뛰고 개수·사유를 보고하며, 같은 파일을 다시 넣어도 중복 저장되지 않습니다. |
| **화면은 읽기 전용·loopback 전용** | 인증이 없으므로 GET만 제공하고, DB를 읽기 전용으로 열고, Host 헤더를 검증하고, CSP와 자동 이스케이프를 씁니다(공격자가 조작할 수 있는 값이 HTML에 들어가므로 XSS 이스케이프 테스트 포함). `127.0.0.1` 게시 여부는 compose 정책 테스트로 강제합니다. |
| **격리·재현 가능한 실행** | 비 root(UID 1000), 불필요한 권한 제거, 분석·테스트 컨테이너는 네트워크 없음. 의존성은 해시로 고정하고 베이스 이미지는 다이제스트로 고정했습니다. |
| **MVP를 먼저, 기존 계획은 보류** | 인증·감사·PostgreSQL부터 만드는 기존 계획 대신, 보여 줄 수 있는 흐름 하나를 먼저 완성했습니다. 결정과 근거는 [ADR-0026](docs/adr/0026-mvp-vertical-slice.md)에 있습니다. |

## 샘플 데이터

pcap은 외부에서 받지 않고 `tools/pcapgen/gen_demo.py`가 직접 생성합니다. 주소는 RFC 1918·RFC 5737 예약 대역, 도메인은 RFC 2606 예약 이름(`.example`)만 쓰고, 실제 악성코드나 공격 트래픽은 쓰지 않습니다. 탐지 룰(`sensors/suricata/rules/psoc.rules`)과 위협 정보 CSV(`demo/ti/indicators.csv`)도 이 시나리오용으로 작성했습니다.

## 된 것 / 한계 / 앞으로

**된 것** (실행과 테스트로 확인)
- 합성 pcap → Suricata 오프라인 분석 → `eve.json` (알림 5, DNS 4, HTTP 6건)
- `alert`·`dns`·`http` 정규화와 멱등 SQLite 저장
- 상관 분석 v0와 위협 정보 대조 (인시던트 2건, 정상 호스트 제외)
- CLI 리포트와 읽기 전용 웹 화면 (목록·상세, 심각도 필터)
- 컨테이너 안 테스트 68개와 ruff 통과

**한계**
- 인증·권한·감사 로그 없음 (그래서 `127.0.0.1` 전용)
- 파일 일괄 처리이며 실시간 수집이 아님
- 상관 분석은 `client_ip`와 시간 창만 사용 (NAT 뒤 여러 호스트, IP를 바꾸는 공격자는 구분 못 함)
- 룰은 합성 시나리오용 2개, 위협 정보는 로컬 CSV만 사용
- 시각이 없거나 형식이 틀린 이벤트 줄은 버림
- `pip-audit`와 `mypy`는 아직 돌리지 않음

**앞으로 (계획)**
- 인증·권한, 감사 로그(해시 체인), PostgreSQL 전환 → [phase1-plan](docs/design/phase1-plan.md)
- 실시간 수집, 엔드포인트 로그, 악성코드 분석 연동, 통제된 대응(SOAR) → [로드맵](docs/design/development-roadmap.md)

## 구조와 문서

```
backend/            Python 패키지 psoc (정규화·저장·상관 분석·CLI·웹)와 테스트
sensors/suricata/   Suricata 설정과 룰        tools/pcapgen/   합성 pcap 생성기
demo/ti/            위협 정보 샘플 CSV        scripts/         demo.sh, ci.sh, run_sensor.sh, lock.sh
compose.yaml        서비스 정의               docs/            설계 문서, ADR, 위협 모델, 보안 검토
```

[MVP 계획](docs/design/mvp-plan.md) · [아키텍처](docs/architecture/system-architecture.md) · [위협 모델](docs/design/threat-model.md) · [레거시 재사용 평가](docs/design/legacy-reuse-assessment.md)
