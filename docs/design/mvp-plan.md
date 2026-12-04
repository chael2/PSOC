# MVP 계획: 끝까지 돌아가는 흐름 하나 (Vertical Slice)

상태: **승인** (2026-12-04, 소유자 대화상 승인. ADR-0026). M0부터 진행한다.

근거: 소유자 시작 프롬프트(`PSOC_시작_프롬프트.md`, 2026-12-04)와 대화상 결정 4건(2026-12-04).

| 결정 | 내용 |
|---|---|
| 방향 | **MVP 먼저.** 기존 Phase 1 계획(`phase1-plan.md`, 인증·감사·PostgreSQL)은 폐기하지 않고 MVP 뒤의 확장 단계로 보류한다. |
| 기존 문서 수정분 | `docs/t01-alignment`에 커밋 완료 (`1461115`). |
| 화면 | FastAPI 읽기 전용 웹. 127.0.0.1에서만 연다. |
| 샘플 pcap | 컨테이너 안에서 scapy로 **직접 생성**한 합성 pcap. 외부 다운로드 없음. |

---

## 1. 목표와 범위

**목표:** 면접·포트폴리오에서 명령 몇 줄로 "pcap → 탐지 → 정규화 → 사건으로 묶기 → 화면"이 실제로 돌아가는 것을 보여 준다.

**범위 안**
1. 수집: Docker Compose로 Suricata를 오프라인 모드(`suricata -r`)로 실행해 `eve.json` 생성
2. 정규화: `alert`·`dns`·`http` 이벤트를 공통 형식으로 바꿔 SQLite에 저장
3. 상관 분석 v0: 같은 출발지 IP + 시간 범위로 묶고, 로컬 위협 정보 CSV(IP·도메인)와 대조
4. 보여 주기: 인시던트 목록·상세 웹 화면 (+ 같은 데이터를 출력하는 CLI 요약)
5. 문서: README (구조도, 실행 방법, 스크린샷, 된 것 / 앞으로 할 것), pcap 출처

**범위 밖 (README에 "계획"으로만 적는다):** 실시간 수집, 인증·권한, 감사 해시 체인, PostgreSQL·Redis, 엔드포인트 에이전트, 악성코드 분석, SOAR, 외부 위협 정보 API.

**지키는 원칙 (CLAUDE.md §4·§5)**
- 실제 악성코드·외부 공격 트래픽을 쓰지 않는다. 합성 트래픽은 문서용 예약 주소만 쓴다.
- 모든 입력(eve.json 줄, CSV, pcap)을 신뢰하지 않고 검증한다.
- 원본 참조를 보존한다: 정규화 이벤트마다 `raw_ref = {file_sha256, line_no}`.
- 관찰(observed)과 추론(inferred)을 구분한다: 인시던트는 묶음 근거(규칙 이름)를 함께 저장하고, 화면에 "추론"으로 표시한다.
- 시각은 모두 UTC.

---

## 2. 데이터 흐름

```
[pcapgen]  scapy 합성 트래픽 ──► data/pcap/demo.pcap (+ sha256)
                                      │
[suricata] suricata -r demo.pcap ─────┘──► data/eve/eve.json
           (local.rules, community-id)          │
                                                ▼
[psoc ingest]  줄 단위 검증 → 화이트리스트 추출 → events 테이블 (SQLite)
               잘못된 줄은 건너뛰고 개수 집계, raw_ref 보존
                                                │
[psoc correlate] 출발지 IP + 시간 창 묶기 ──► incidents, incident_events
                 위협 정보 CSV 대조     ──► ti_matches
                                                │
[web]  FastAPI (127.0.0.1:8000, 읽기 전용) ◄────┘   /incidents, /incidents/{id}
[psoc report]  터미널 요약 (같은 쿼리)
```

모든 단계는 컨테이너 안에서 실행한다. 호스트에는 아무것도 설치하지 않는다 (P1-Q4).

---

## 3. 폴더 구조

```
psoc/
├── README.md
├── compose.yaml                  서비스: pcapgen, suricata, psoc(CLI), web
├── backend/
│   ├── Dockerfile                python:3.12-slim (다이제스트 고정), 비 root 사용자
│   ├── pyproject.toml            ruff·pytest 설정
│   ├── requirements/{base,dev}.in, .txt   해시 고정 lock (컨테이너 안에서 생성)
│   ├── src/psoc/
│   │   ├── cli.py                psoc ingest | correlate | report | run-all
│   │   ├── models.py             Pydantic: NormalizedEvent, Incident, TIEntry
│   │   ├── normalize/suricata.py eve.json → NormalizedEvent
│   │   ├── store.py              SQLite 스키마·저장 (표준 라이브러리 sqlite3)
│   │   ├── correlate.py          묶기 v0 + 위협 정보 대조
│   │   ├── ti.py                 CSV 로더·검증
│   │   └── web/{app.py, templates/}   읽기 전용 화면 (Jinja2 자동 이스케이프)
│   └── tests/                    단위 테스트 + 픽스처 (작은 eve.json 조각)
├── sensors/suricata/{suricata.yaml, rules/local.rules}
├── tools/pcapgen/gen_demo.py     합성 pcap 생성 스크립트 (시나리오가 코드로 명시됨)
├── demo/ti/indicators.csv        위협 정보 샘플 (예약 IP·도메인만)
├── data/                         pcap, eve.json, psoc.sqlite3 (모두 생성물, Git 제외)
├── scripts/{demo.sh, ci.sh}
└── docs/ (기존) + docs/adr/0026-mvp-vertical-slice.md
```

---

## 4. 사용 기술

| 영역 | 선택 | 이유 |
|---|---|---|
| 언어 | Python 3.12 | CLAUDE.md §3, 레거시와 같은 언어 |
| 탐지 | Suricata 8.0.x 공식 계열 이미지 (`jasonish/suricata`, 레거시와 같은 이미지, 버전 고정) | 레거시에서 검증한 이미지 |
| 저장 | SQLite (`sqlite3` 표준 라이브러리) | 시작 프롬프트 요구. 서버 불필요. 나중에 PostgreSQL로 옮길 때를 대비해 SQL은 표준 문법만 쓴다 |
| 모델·검증 | Pydantic v2 (`extra="forbid"`) | CLAUDE.md §3, 외부 입력 검증 |
| 웹 | FastAPI + Jinja2 서버 렌더링, JS 없음 | CLAUDE.md §3, 화면 단순 |
| pcap 생성 | scapy (pcapgen 컨테이너 안에서만) | 재현 가능한 합성 트래픽 |
| 테스트 | pytest, ruff | 컨테이너 안에서 실행 |

SQLAlchemy·React·Redis·PostgreSQL은 MVP에서 쓰지 않는다 (불필요한 복잡도 회피, CLAUDE.md §3).

---

## 5. 세부 설계

### 5.1 정규화 이벤트 (event-schema.md 공통 형식의 부분집합)

| 필드 | 설명 |
|---|---|
| `event_id` | UUID |
| `fingerprint` | `sha256(원본 줄 바이트)`. 같은 파일을 다시 넣어도 중복 저장되지 않는다 (멱등성) |
| `kind` | `alert` · `dns` · `http` (그 외 `event_type`은 건너뛰고 개수만 센다) |
| `observed_at` | eve `timestamp`를 UTC로 변환 |
| `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `community_id`, `flow_id` | 네트워크 공통 |
| `severity` | alert만. Suricata 1→high, 2→medium, 3→low (event-schema.md 매핑) |
| `rule` | `{sid, rev, msg, category}` (alert) |
| `dns` | `{query, rrtype, rcode, answers[] ≤ 32}` |
| `http` | `{hostname, url_path, url_query(≤ 8 KiB), method, status, user_agent(≤ 1 KiB)}` |
| `raw_ref` | `{file_sha256, line_no}` — 원본 eve.json 줄을 가리킨다 |

### 5.2 상관 분석 v0

- **묶기 규칙 `same_src_window`:** 같은 `src_ip`의 이벤트를 시간순으로 정렬하고, 앞 이벤트와 간격이 `window`(기본 10분) 이하이면 같은 묶음에 넣는다.
- **인시던트 생성 조건:** 묶음 안에 alert가 1건 이상이거나 위협 정보 일치가 1건 이상일 때만 인시던트로 만든다. 정상 DNS·HTTP만 있는 묶음은 인시던트가 아니다.
- **위협 정보 대조:** `src_ip`·`dest_ip`·DNS `query`·DNS `answers`·HTTP `hostname`을 CSV의 IP·도메인과 비교한다. 도메인은 소문자화하고 하위 도메인도 일치로 본다 (`a.bad.example`은 `bad.example`과 일치).
- **심각도(추론):** alert 최고 심각도. 위협 정보 일치가 있으면 한 단계 올린다. 근거를 `reasons[]`로 저장한다.
- 인시던트는 **추론 결과**다. 화면에서 "관찰된 이벤트"와 "추론 근거"를 나눠 보여 준다.

### 5.3 위협 정보 CSV

`type,value,source,description` (`type` = `ip` | `domain`). 로더는 IP 형식·도메인 문자·길이를 검증하고, 잘못된 행은 건너뛰고 보고한다. MVP 샘플에는 문서용 예약 값만 넣는다.

### 5.4 합성 시나리오 (안전한 값만)

| 호스트 | 주소 (RFC 1918 / RFC 5737 / RFC 2606) | 행동 |
|---|---|---|
| 내부 A | `10.10.0.15` | `update.malicious.example` DNS 조회 → `203.0.113.66` 응답 → 그 주소로 HTTP 요청 (URI에 탐지용 표지 문자열) |
| 내부 B | `10.10.0.22` | `www.example.com` 조회와 일반 HTTP 요청 (정상, 인시던트가 되면 안 됨) |
| 외부 C | `198.51.100.7` | 내부 웹 서버로 탐지용 표지가 든 요청 여러 건 (같은 출발지 묶음 확인용) |

기대 결과(테스트로 고정): 인시던트 2건(A, C), B는 인시던트 없음. A는 위협 정보 일치(도메인·IP)를 포함한다.

### 5.5 레거시 재사용 (CLAUDE.md §2: 복사 전 목적·의존성 기록)

| 레거시 | 목적 | 의존성 | 사용 방식 |
|---|---|---|---|
| `src/secsim/events.py` | eve 줄 화이트리스트 추출, 잘못된 줄 집계 | 표준 라이브러리 | **로직 참고 후 새로 작성.** 레거시는 원본을 버리지만 PSOC는 `raw_ref`를 보존한다 |
| `src/secsim/replay.py` `validate_pcap` | pcap magic·크기 상한·심볼릭 링크 거부 | 표준 라이브러리 | **이식** (출처 주석). `suricata -r` 실행은 compose 서비스로 대체해 `subprocess`를 쓰지 않는다 |
| `lab/suricata/suricata.yaml` | 최소 설정, `community-id: true` | Suricata 8 | 참고해서 오프라인용으로 새로 작성 (`dns` 출력 추가, `pcap-log` 끔) |
| `lab/suricata/rules/local.rules` | 표지 문자열 룰, SID 범위 예약 방식 | — | 방식만 재사용. PSOC 전용 SID 범위 `9100000–9199999` |
| `tests/conftest.py` 네트워크 가드 | 단위 테스트 중 소켓 차단 | pytest | **이식** (출처 주석) |

DVWA·공격 시나리오 실행(`runner.py`, `client.py`, `dvwa.py`)과 dry-run 대응(`respond.py`)은 MVP에서 쓰지 않는다.

---

### 5.6 M2에서 확인한 사항 (M3 정규화에 반영)

실제 `eve.json`(Suricata 8.0.8)을 확인해서 알게 된 점이다. [V]
- DNS 이벤트는 `dns.version = 3`이고 `type`이 `request`/`response`로 나뉜다. 질의는 `dns.queries[].rrname`, 응답 주소는 `dns.answers[].rdata`에 있다.
- DNS **응답**의 `src_ip`는 리졸버이고 `dest_ip`가 질의한 호스트다. 상관 분석에서 "출발지 IP" 키를 쓸 때 응답은 `dest_ip`를 호스트로 취급해야 한다 (같은 `flow_id`로 요청과 묶을 수 있다).
- `eve.json`은 시간순으로 정렬되어 있지 않다. 정규화는 줄 순서에 의존하지 않고, 상관 분석 전에 `observed_at`으로 정렬한다.
- HTTP 필드는 `http.hostname`, `http.url`(경로와 쿼리가 합쳐져 있음), `http.http_user_agent`, `http.http_method`, `http.status`다. `url_path`와 `url_query`는 정규화가 `?` 기준으로 나눈다.
- 알림 심각도는 `alert.severity`(1=high)다. 이 값은 classification 파일이 있어야 의미가 있어서, `sensors/suricata/rules/classification.config`를 저장소에 포함했다.
- 합성 시나리오 결과: 알림 5, DNS 4, HTTP 6건. pcap 64패킷이고, 두 번 생성한 pcap의 sha256이 같다 (재현 가능).

## 6. 구현 단계

각 단계가 끝나면 "무엇을 만들었고 어떻게 확인했는지"를 짧게 보고한다. 커밋은 소유자 확인 뒤에, AI 표시 없이 한다.

| 단계 | 내용 | 확인 방법 |
|---|---|---|
| M0 | ADR-0026(MVP 우선 방향), CLAUDE.md §7 갱신(MVP 단계 추가), README 뼈대, `.gitignore`(`data/`) | 문서 검토 |
| M1 | Dockerfile, lock 파일, compose, `ci.sh`, 네트워크 가드, 스모크 테스트 | 컨테이너 안 `ci.sh` 통과, 비 root 실행 |
| M2 | 합성 pcap 생성 + Suricata 오프라인 실행 | `eve.json`에 alert·dns·http가 기대 개수만큼 존재 |
| M3 | 정규화 + SQLite 저장 | 픽스처 단위 테스트, 재실행 시 중복 0건, 잘못된 줄 집계 |
| M4 | 상관 분석 v0 + 위협 정보 대조 + CLI 리포트 | 단위 테스트, 시나리오 기대 결과(인시던트 2건) 일치 |
| M5 | FastAPI 화면 (목록·상세) | 라우트 테스트, 출력 이스케이프 테스트, 브라우저 확인 |
| M6 | `scripts/demo.sh` 한 줄 실행, README 완성(구조도·스크린샷·된 것/앞으로 할 것), 포트폴리오 `seed-data.ts` 문안 | 깨끗한 상태에서 demo.sh 재실행 |

---

## 7. 실행 승인 (phase1-plan.md §1.1 위험도 정책 적용)

| 작업 | 위험도 | 승인 |
|---|---|---|
| 저장소 안 문서·코드 편집, 읽기 조회 | 낮음 | 자율 |
| 이미지 내려받기: `python:3.12-slim`, `jasonish/suricata:8.0.x` (버전 고정) | 중간 | **MVP 시작 시 일괄 승인 요청** |
| 이미지 빌드 중 PyPI 다운로드, 컨테이너 안 lock 생성 | 중간 | 위와 함께 |
| `docker compose run --rm`/`up`/`down` (`psoc` 프로젝트만, 볼륨 유지, 포트는 `127.0.0.1`만) | 중간 | 위와 함께 |
| feature branch 로컬 커밋 | 중간 | 단계 검토 후 |
| push, `main` 병합, GitHub 공개 여부 변경 | 높음 | 그때마다 |
| 컨테이너·볼륨·데이터 삭제 | 파괴적 | 그때마다 (기존 것은 삭제 금지) |

Docker 명령 전에는 항상 `docker info --format '{{.Name}}'`이 `docker-desktop`인지 확인한다.

---

## 8. 열린 질문

- **MQ-1** GitHub 저장소(`chael2/PSOC`)의 공개 여부. README·스크린샷에 개인 경로나 계정 정보가 들어가지 않게 M6에서 점검한다.
- ~~MQ-2~~ 해소 (M0): 기존 `.gitignore`가 `*.pcap`과 `samples/`를 제외하므로 pcap은 `data/pcap/`에 생성만 하고 Git에 넣지 않는다. 위협 정보 샘플은 `samples/` 대신 `demo/ti/`에 둔다 (비밀 차단 규칙을 완화하지 않기 위해).
