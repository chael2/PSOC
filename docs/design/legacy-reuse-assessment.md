# 레거시 재사용 평가: `legacy-suricata/` (secsim)

상태: Phase 0 초안, 개정 3 (한국어판, 2026-11-17). 아직 승인되지 않았다. 단, 레거시 재사용 *방향*은 Phase 0 승인 결과(`../PHASE0-REPORT.md` §9.1)에서 승인되었다. 개정 3.1 (2026-11-17): T01 환경 점검 결과를 §1과 §3.3에 반영했다.

**범례.** 모든 진술에 태그를 붙였다.

| 태그 | 의미 |
|---|---|
| **[V]** | 검증됨: Phase 0에서 `legacy-suricata/`의 파일을 직접 읽어 확인 |
| **[L]** | 레거시 주장: 레거시 문서나 개발 로그에 적혀 있지만 Phase 0에서 재검증하지 않음 (예: 테스트 결과, 실습 관찰) |
| **[F]** | 고정 요구사항: CLAUDE.md 또는 소유자 지시 |
| **[R]** | PSOC에 대한 권고 |
| **[A]** | 가정, 검증되지 않음 |
| **[Q]** | 미해결 질문, `../PHASE0-REPORT.md` 참조 |
| **[T01]** | 2026-11-17 데스크톱 WSL 환경 점검에서 읽기 전용으로 확인 |
| **[소유자]** | 소유자가 보고한 사실. 재검증하지 않음 |

방법: 레거시 트리의 모든 파일(69개, 약 520 KB)을 읽었다. 아무것도 실행하지 않았다. 레거시 테스트 묶음은 실행하지 **않았다**. 호스트에 pytest가 없고, 가상 환경도 없으며, 패키지 설치는 Phase 0 범위 밖이기 때문이다.

---

## 1. 레거시 프로젝트 개요

- **[F]** 소유자에 따르면 원래 프로젝트 이름은 `security-automation`이다. `legacy-suricata/`의 읽기 전용 사본은 패키지와 CLI 이름으로 `secsim`을 쓴다. 둘은 같은 프로젝트다.
- **[F]** 소유자의 방향: 레거시 Suricata 기반 탐지·대응 시스템은 **PSOC 네트워크 보안과 SOAR 기능의 기반**이지만, 단순히 합쳐서는 안 된다. 아래 판정은 이 방향을 따른다. 안전 불변 조건과 Suricata 파이프라인은 가져가고, 파일 기반 CLI 아키텍처는 가져가지 않는다.
- **[L]** 레거시 개발 로그에는 **WSL 안에 Docker Engine**(Docker 29.9.3)을 설치했다고 적혀 있다. 소유자의 현재 환경 목록에는 **Docker Desktop**이 있다. 둘을 함께 쓰면 충돌할 수 있다(Docker context, 포트 점유). 사전 검증 F6 항목이다.
- **[T01] F6 확인 결과 (2026-11-17):**
  - Docker Desktop과 Docker CE는 서로 다른 엔진이다. Docker Desktop은 Windows 쪽 `docker-desktop` WSL 배포판에서 엔진을 돌리고, WSL Integration으로 Ubuntu에 소켓 프록시를 제공한다. Docker CE는 Ubuntu 안에 직접 설치된 `dockerd`다.
  - 현재 실제로 쓰이는 엔진은 Docker Desktop(엔진 이름 `docker-desktop`)이다. Ubuntu의 Docker CE 패키지는 설치되어 있지만, systemd가 PID 1이 아니라서 `dockerd`는 실행되지 않는다.
  - 따라서 지금은 두 엔진이 동시에 동작하는 충돌이 없다. 다만 systemd를 켜면 `docker.service`(enabled)가 시작되어 소켓을 두고 경합할 수 있다 [A].
- **[소유자]** 과거 내부 Engine 데이터 `/var/lib/docker`는 약 2.4 GB다. 볼륨 `secsim-lab_dvwa_db`와 해시 이름 볼륨 3개, 이미지 메타데이터 디렉터리가 있다. 이 데이터는 **보존**하며 삭제하거나 정리하지 않는다. 볼륨 데이터와 이미지 레이어의 무결성은 **확인하지 않았다**.
- **[T01]** 레거시 실습 환경은 WSL 내부 Engine에 꼭 의존하지 않는다. `docs/LAB.md`의 전제 조건은 "Docker Engine with the Compose plugin"뿐이고, `scripts/lab_check.sh`는 `docker compose`만 호출한다. **[A]** 그러므로 Docker Desktop에서 다시 구축할 수 있을 것으로 본다. 다만 기존 데이터(이미지, `dvwa_db` 볼륨)를 Docker Desktop 쪽으로 완전히 복구할 수 있는지는 검증하지 않았다.
- **[V]** 프로젝트명은 "secsim", 즉 *Security Scenario-Based Vulnerability Assessment, Attack Detection & Incident Response Simulator*다 (`README.md`, `CLAUDE.md`). 1인 개발, 실습 환경 전용 도구다. 격리된 Docker 네트워크에서 DVWA를 대상으로 YAML 시나리오를 실행하고, Suricata가 트래픽을 관찰하며, 경보를 기대 라벨과 비교해 점수(TP/FP/FN)를 매기고, dry-run 대응 결정을 만들고, Markdown/JSON 보고서와 정적 HTML 대시보드를 생성한다.
- **[V]** **탐지 검증 / 퍼플팀(purple-team) 도구**이지 SOC 플랫폼이 아니다. 영속 저장소(`runs/` 아래 파일뿐), 서비스 프로세스, 인증, 다중 소스 수집, 인시던트 생명주기가 없다.
- **[V]** 기술 스택: Python만 쓴다. 런타임 의존성은 `PyYAML==6.0.3`과 `requests==2.32.3`, 개발 의존성은 `pytest==9.2.0`이다 (`requirements*.txt`). 패키지를 설치하지 않고 `src/`에서 바로 실행한다 (`pyproject.toml`에는 pytest 설정만 있다).
- **[V]** 버전 `0.1.0` (`src/secsim/__init__.py`).
- **[L]** 개발 로그에 따르면 Phase 0~5가 완료되었다. Phase 6(인시던트 대응 시뮬레이터)은 `README.md`와 `docs/PROJECT_PLAN.md`에 "연기됨"으로 되어 있다.

### 1.1 구성

```
legacy-suricata/
├── CLAUDE.md, README.md, pyproject.toml, requirements*.txt, .gitignore, .dockerignore
├── docs/            ARCHITECTURE.md, DEVELOPMENT_LOG.md, LAB.md, PROJECT_PLAN.md
├── lab/
│   ├── docker-compose.yml          내부 lab_net 위의 db (MariaDB), dvwa, suricata, attacker
│   ├── attacker/Dockerfile         python:3.12.8-slim-bookworm, 비 root 사용자 "runner"
│   └── suricata/{suricata.yaml, rules/local.rules}
├── response_policies/default.yaml
├── scenarios/       YAML 시나리오 7개 (lab_smoke, benign_browsing, DVWA 공격 5개)
├── scripts/lab_check.sh            9개 항목 실습 환경 인수 스크립트 (docker compose exec 사용)
├── src/secsim/      모듈 14개, 2,229줄
└── tests/           테스트 모듈 19개 (2,717줄) + 픽스처 (DVWA HTML, EVE JSONL, 시나리오)
```

### 1.2 레거시 문서와 코드의 불일치

모두 **[V]**다 (파일로 확인함).

| # | 불일치 | 근거 |
|---|---|---|
| D-1 | `docs/ARCHITECTURE.md`는 의존성으로 `jinja2`와 `flask`를 적고, 데이터 흐름에 "Jinja2가 렌더링… Flask 대시보드가 `runs/`를 읽음"이라고 쓴다. 하지만 둘 다 `requirements.txt`에 없고 어디서도 import하지 않는다. 대시보드는 문자열로 조립한 HTML이다. | `src/` grep, `requirements*.txt` |
| D-2 | ARCHITECTURE의 "실행별 파일"에는 실행 디렉터리마다 `events.jsonl`, `evaluation.json`, `decisions.jsonl`, `report.md/html`, `capture.pcap`이 있다고 적혀 있다. 실제로 runner가 쓰는 것은 `run.json`과 `steps.jsonl`뿐이다. 나머지는 CLI의 `--out` 플래그가 가리키는 곳에 쓰인다. | `runner.py`, `__main__.py` |
| D-3 | `src/secsim/replay.py`(260줄)와 `tests/test_replay.py`(테스트 35개)는 "Phase 6a"(pcap 검증)와 "6b"(`subprocess`로 `suricata -r` 실행)를 구현한다. Phase 5에서 끝나는 개발 로그에도, README에도 이 내용이 없고, 모듈은 **CLI에 연결되어 있지 않다**. | `replay.py`, `__main__.py` |
| D-4 | `replay.py` 모듈 docstring은 "Suricata를 실행하지 않고, 하위 프로세스를 만들지 않는다"고 하지만, 같은 파일의 `_default_runner`는 `subprocess.run`을 호출한다. docstring은 6a를, 코드는 6b까지를 반영한다. | `replay.py:1-15, 186-190` |
| D-5 | `replay.RULESET = "lab/suricata/rules/local.rules"`는 `replay.json` 메타데이터에 기록되지만 Suricata에는 **전달되지 않는다**. 실제 룰셋은 `suricata.yaml`의 `default-rule-path: /lab/rules`에서 온다. 메타데이터가 실제로 쓴 룰셋을 잘못 적을 수 있다. | `replay.py:27, 151-158`; `suricata.yaml:14-16` |
| D-6 | `docs/LAB.md`는 "`NET_ADMIN`/`NET_RAW`는 Suricata에만 준다"고 하지만, compose 파일은 `SYS_NICE`도 부여한다. | `lab/docker-compose.yml:51-54` |
| D-7 | `lab/.env.example`은 `LAB.md`, 개발 로그, `dvwa.py` 오류 메시지, `.gitignore`에서 언급되지만 이 사본에는 **존재하지 않는다**. | `ls` |
| D-8 | 개발 로그는 커밋 해시(`dbe36de`, `1daaf86` 등)를 인용하지만, 이 사본에는 **`.git` 디렉터리가 없어서** 이력을 확인할 수 없다. | `ls` |
| D-9 | `__main__.py` docstring은 `{validate,run,evaluate,respond}`만 나열하지만, 파서에는 `report`와 `dashboard`도 있다. | `__main__.py:1, 42` |
| D-10 | ARCHITECTURE의 초안 시나리오 스키마는 `sids: [9000001]`과 `response: block_ip`를 쓴다. 실제 시나리오는 `expected.response: none`을 쓰는데, 기본 정책은 high 등급 TP에 대해 `block_ip`를 만든다. `expected.response`는 검증만 하고 어디서도 결정과 **비교하지 않는다**. | `scenario.py:22,237-240`; `respond.py`; 시나리오 파일 |

---

## 2. Python 모듈 (`src/secsim/`)

### 2.1 모듈별 평가

| 모듈 | 줄 수 | 역할 [V] | 품질 관찰 [V] | 판정 [R] |
|---|---|---|---|---|
| `config.py` | 63 | 코드에 고정한 대상 허용 목록(`dvwa` → `http://dvwa:80`, 별칭 `172.28.0.20`), 제한 기본값과 범위, 요청별 타임아웃 10초 | 시나리오 파일이 접속 범위를 넓히지 못하도록 일부러 YAML 밖에 둔다. 좋은 설계다. | **개념 재사용.** PSOC는 *코드에 고정한 상한*(실습 서브넷, 스킴)을 유지하고, 그 *안에서* DB 기반 대상 레지스트리를 추가한다. |
| `targets.py` | 59 | 기본 거부 URL 검사: 스킴·호스트·포트 정확히 일치, userinfo 금지, 공백·제어 문자·백슬래시 금지, 리다이렉트 해석 | 작고 순수하며 테스트가 잘 되어 있다 (`test_targets.py`) | **그대로 재사용** (`psoc.lab`으로 이식) |
| `client.py` | 88 | `LabClient`: 모든 홉을 허용 목록으로 검사, 수동 리다이렉트(최대 5회), `trust_env=False`, 요청 예산, 지연, 마감 시각 | SSRF 방어에 해당하는 좋은 강화 기법. 시계와 sleep을 주입할 수 있어 테스트하기 좋다. | **그대로 재사용** (lab runner 워커). 모든 PSOC 외부 HTTP(TI 보강, CAPE)에도 패턴을 재사용. |
| `scenario.py` | 311 | 엄격한 YAML 시나리오 검증: `yaml.safe_load`, 알 수 없는 필드 거부, 모든 오류를 한꺼번에 수집 | 직접 작성한 검증 (레거시 결정: "pydantic/jsonschema 쓰지 않음") | **Pydantic v2 모델로 재설계** (PSOC 스택이 Pydantic을 요구) + `extra="forbid"`. `test_scenario.py`를 동작 명세로 이식. |
| `dvwa.py` | 141 | DVWA HTML 파싱 (CSRF `user_token`, 메시지, 로그인 상태, 보안 레벨)과 준비 절차 | 표준 라이브러리 `HTMLParser`. 자격 증명은 환경 변수에서 읽는다. | **재사용** (실습 *대상 어댑터* 플러그인) |
| `runner.py` | 153 | 시나리오 실행: `run_id`, 요청마다 UA 태그 `secsim/<run_id>/<step_id>`, 준비, 단계, 원자적(atomic) `run.json`, `steps.jsonl`. 본문, 쿠키, 토큰은 절대 쓰지 않는다. | 깔끔한 중단 분류(`completed`/`aborted`/`error`). 응답 본문은 저장하지 않고 해시만 남긴다. | **재설계:** 실행·단계를 PostgreSQL에 저장하고 실습 이벤트를 Redis로 발행. UA 상관 태그, 중단 의미론, "본문은 절대 저장하지 않음" 규칙은 **유지**. |
| `events.py` | 192 | Suricata EVE → 필드 화이트리스트로 `NormalizedEvent` 생성. 쿼리 문자열은 기본적으로 버림(마스킹은 선택). 상관 태그 파싱. | 잘못된 줄과 타입 오류에 강하다. 건너뛴 줄을 센다. | **핵심 로직 재사용** (화이트리스트 추출, 태그 파싱, 로드 상태 집계)을 PSOC Suricata 정규화기 안에서. 출력은 PSOC Common Event 스키마로 **재설계**하고, 레거시가 일부러 버리던 **원본 참조를 보존**. §2.3 참조. |
| `evaluate.py` | 207 | 오프라인 (run, step)별 TP/FP/FN, `src_ip`별 무차별 대입 집계 | §2.2의 한계 참조 | **로직 재사용** (PSOC 탐지 검증 모듈), 결함 수정 포함 |
| `respond.py` | 249 | dry-run 정책 엔진: `severity_map`, 순서 있는 첫 일치 우선 룰, `default_action`. 모든 결정은 `executed=false`, `would_execute="SIMULATED: …"`. | `mode`는 반드시 `dry_run`이어야 한다 (파싱 시점 불변 조건). 집계 탐지는 `block_ip`/`isolate`로 절대 격상되지 않는다. | **불변 조건과 매칭 방식 재사용** (PSOC SOAR 정책 평가의 씨앗). playbook + 조치 요청·승인 상태 기계로 **재설계** (`component-design.md` §12). |
| `report.py` | 165 | 평가와 결정으로 보고서 dict와 Markdown 생성. `src_ip`는 표시용으로만 교차 참조하고 추측하지 않는다. | 표현 전용 | **재설계** (API 기반 인시던트·검증 보고서). "추측하지 말고 비워 둔다" 규칙은 유지. |
| `dashboard.py` | 150 | 인라인 SVG를 쓴 오프라인 정적 HTML. 모든 값을 이스케이프한다. | JavaScript 없음, 외부 리소스 없음 | React 프런트엔드로 **교체**. 이 모듈이 증명한 **요구사항은 유지**: 공격자가 조작한 데이터의 출력 인코딩, 제3자 리소스 금지. |
| `replay.py` | 260 | libpcap 파일 검증(magic, 크기 상한, 심볼릭 링크·pcapng 금지), 출력 디렉터리 정책, `shell=False`와 타임아웃으로 `suricata -r` 실행 | TOCTOU 검사가 꼼꼼하다. D-3, D-4, D-5 문제가 있다. | pcap 증거 접수에 `validate_pcap`/`validate_out_dir` **재사용**. replay는 *실제로 쓴* 룰셋 해시를 기록하는 격리 분석 작업으로 **재설계**. |
| `__main__.py` | 188 | 하위 명령 6개를 가진 argparse CLI, 종료 코드 0/1/2 | 얇은 래퍼 | REST API로 **교체**. 관리용 CLI는 나중에 선택. |

### 2.2 레거시 로직의 검증된 한계

모두 **[V]**다 (코드를 읽어 확인). 실행해 보지는 않았다.

1. **정상 실행만 평가하면 FP를 보지 못한다.** `evaluate.py:86-91`은 *평가 중인 실행*에 있는 attack·aggregate 단계의 `expect_sids`로만 `fp_sids`를 만든다. `benign_browsing` 실행만 평가하면 `fp_sids`가 비므로, 정상 단계에서 공격 SID가 발동해도 FP로 집계되지 않는다.
2. **집계가 실행 필터를 무시한다.** `evaluate.py:140`은 `run_ids`와 상관없이 이벤트 파일의 SID 9000050 경보를 모두 가져오므로, 관련 없는 실행이 집계에 섞일 수 있다.
3. **집계 SID가 하드코딩되어 있다.** `evaluate.py`의 `AGGREGATE_SID = 9000050`, `scenario.py`의 `AGGREGATE_SIDS = (9000050,)`.
4. **단계별 결정에 출발지 IP가 없다.** `respond.decide()`는 `row.get("src_ip")`를 읽지만 `evaluate()`가 만드는 행에는 `src_ip`가 없다. 그래서 단계별 `would_execute`는 모두 "block source IP the source"가 된다. IP는 나중에 `report.py`에서 표시용으로만 채워진다.
5. **TP 심각도가 발동한 모든 SID를 기준으로 한다** (`respond.py:221`). 기대한 SID만이 아니다. 같은 단계에서 관련 없는 high 등급 SID가 발동하면 심각도가 올라간다.
6. **Suricata 자체의 `severity`**는 정규화되지만(`events.py`) 쓰이지 않는다. 심각도는 정책의 `severity_map`에서만 온다 (개발 로그의 "4d 건너뜀" 결정).
7. **상관관계가 위조 가능한 User-Agent 태그에 의존한다.** 실습 환경 안에서는 문제없고 "실습 전용 상관 보조 수단"으로 문서화되어 있다. PSOC의 실제 트래픽에서는 **절대** 신뢰해서는 안 된다.

### 2.3 설계상 긴장: 데이터 최소화 대 증거 보존

- **[V]** 레거시 `events.py`는 URL 쿼리 문자열, User-Agent 문자열, 본문을 일부러 버리고 원본 이벤트를 저장하지 않는다. 페이로드를 아는 실습 환경에서는 이렇게 해야 파일에 비밀 정보가 남지 않는다.
- **[V]** PSOC `CLAUDE.md`는 "원본 이벤트 참조 보존"과 "증거 출처 보존"을 요구한다.
- **[R]** PSOC는 두 속성을 분리해서 **둘 다** 지킨다.
  - *정규화된* 이벤트는 화이트리스트를 따른다. 다만 SOC에서는 쿼리 값이 탐지 증거이므로 (실습 환경과 달리) 전용 `url.query` 필드에 보존한다.
  - *원본* 줄은 원본 저장소에 변경 불가능하게 보존하고 `raw_ref`로 참조한다. 특권 역할만 읽을 수 있고, 읽을 때마다 감사 로그에 남는다.
- **[Q]** 정규화된 이벤트가 기본적으로 쿼리 문자열 전체, 마스킹한 값, 경로만 중 무엇을 가져야 하는가? (Q-12)

---

## 3. Suricata 설정과 룰

### 3.1 `lab/suricata/suricata.yaml` [V]

- 최소 설정이다. 적히지 않은 항목은 Suricata 기본값을 쓴다.
- `HOME_NET` = `172.28.0.0/24`, `HTTP_PORTS` = 80.
- EVE 출력: `alert` (`payload-printable: yes`), `http` (`extended: yes`), `flow`. `community-id: true`.
- `pcap-log` 활성화: 100 MB × 10개 파일, 압축 없음.
- `eth0`에서 AF_PACKET, `cluster_flow`. 체크섬 검증 꺼짐 (veth 오프로드 대응).
- 센서는 DVWA의 네트워크 네임스페이스(`network_mode: service:dvwa`)에서 `jasonish/suricata:8.0.8`로 실행된다.

평가:

- **[R]** 가져갈 만한 좋은 선택: Community ID (나중에 Zeek와 결합할 수 있다), 재분석용 pcap 링 버퍼, 버전을 고정한 이미지.
- **[A]** `payload-printable: yes` 때문에 원본 경보 레코드에 DVWA 세션 쿠키를 포함한 HTTP 요청 헤더 전체가 담겨 있을 가능성이 높다. 이 사본에는 원본 EVE 파일이 없어서 확인할 수 없었다. PSOC는 원본 EVE를 **민감 정보**로 다뤄야 한다.
- **[R]** PSOC에서는 센서 프로필(실습 환경 대 Security VM)별로 설정을 만들어야 한다. PSOC 정규화기에 필요해서 명시적으로 켜야 하는 출력: `alert`, `http`, `dns`, `tls`, `flow`, `fileinfo` (나중에), `anomaly`, `stats` (센서 상태 판단용).
- **[V]** 실습 환경에는 ET Open이나 다른 공개 룰셋이 없다 (ARCHITECTURE: "ET Open… 아직 통합하지 않음").

### 3.2 `lab/suricata/rules/local.rules` [V]

| SID | rev | 탐지 대상 | 매칭 방식 | 비고 |
|---|---|---|---|---|
| 9000000 | 1 | 카나리 표지 `secsim-canary` | `http.uri; content` | 가시성 확인용 |
| 9000010 | 2 | SQLi 따옴표-OR-따옴표 항진식(tautology) | `pcre …/iU` (정규화 URI 수정자, sticky buffer 없음) | `%27`/`'`, `+`/`%20`/공백 모두 허용 |
| 9000020 | 1 | URI 안의 `<script` | `pcre /(?:<|%3C)script/iU` | `<script` 태그만 |
| 9000030 | 1 | POST 본문의 `; id` | `http.request_body; pcre`, `\x3b` 이스케이프 | 리터럴 `;`가 룰 파싱을 깨뜨려서 이스케이프가 필요했다 |
| 9000040 | 1 | `page=./` 또는 `page=.%2f` | `http.uri; pcre` | DVWA 예제 파일 포함(file inclusion)만 |
| 9000050 | 1 | 무차별 대입 페이지 로그인 (`Login=Login`) | `content` + `threshold … by_src, count 2, seconds 60` | 같은 출발지의 실행들이 누적된다 (로그에 문서화됨) |

평가:

- **[V]** 모든 룰이 `SECSIM` 메시지와 프로젝트 SID 범위 9000000~9099999를 쓴다. 정확한 실습 페이로드에 맞춰 일부러 **좁게** 만들었다. 개발 로그는 결과가 "일반적인 탐지 성능을 입증하지 않는다"고 반복해서 밝힌다.
- **[R]** PSOC에서 이 룰을 실제 탐지 콘텐츠로 취급하지 **않는다**. 탐지 파이프라인의 정상 동작을 확인하는 **검증 실습 룰셋**, 즉 회귀 테스트 세트로 유지한다.
- **[R]** **SID 9000000(카나리)**을 **센서 상태 heartbeat**로 재사용한다. PSOC가 실습 환경에서 주기적으로 무해한 카나리를 발생시키고, 경보가 오지 않으면 알린다. 처음부터 끝까지를 확인하는 저렴하고 가치 있는 생존 신호다.
- **[R]** PSOC가 작성하는 룰에는 9000000~9099999와 겹치지 않는 새 SID 범위를 예약한다 (제안: 9100000~9199999). **[Q]** Q-10 (ET Open 같은 룰셋 출처와 라이선스).
- **[L]** 특정 pcap에서만 관찰된 디코딩 동작이 두 가지 있다 (`http.uri`에서 `%27`과 `%2F`가 인코딩된 채로 남음). PSOC 룰 작성자에게 유용한 지식이지만 일반화할 수는 없다.

### 3.3 실습 환경 토폴로지 (`lab/docker-compose.yml`) [V]

- `lab_net`은 `internal: true`(외부 통신 없음) 브리지, 서브넷 `172.28.0.0/24`, **게시된 포트 없음**.
- `attacker` 172.28.0.10 (비 root, UID/GID는 `.env`에서), `dvwa` 172.28.0.20 (다이제스트로 고정), `db` 172.28.0.30 (MariaDB 10.11.19), dvwa 네트워크 네임스페이스의 `suricata`.
- 비밀 값은 `lab/.env`에서 온다. `${VAR:?}`를 써서 값이 없으면 compose가 바로 실패한다.
- 마운트: `src/`, `scenarios/`, `tests/`는 읽기 전용, `runs/`는 쓰기 가능. 이미지 진입점이 `/etc/suricata`에 `chown`을 하기 때문에 Suricata 설정은 `/lab/` 아래에 읽기 전용으로 마운트한다.
- **[T01]** 저장 위치: 실습 산출물 `runs/`와 Suricata 출력 `lab/data/suricata`는 bind mount라서 엔진과 관계없이 `legacy-suricata/` 디렉터리 안에 있다. 반면 이미지(MariaDB, Suricata, attacker 빌드)와 named volume `dvwa_db`(실제 이름 `secsim-lab_dvwa_db` [소유자])는 과거 WSL 내부 Engine의 `/var/lib/docker`에만 있고, Docker Desktop 엔진에는 없다. Phase 5에서 이식할 때는 Docker Desktop에서 다시 빌드하는 것을 기본으로 한다 [R]. 기존 데이터의 복구 가능성은 검증하지 않았다.

**[R]** 이 실습 환경은 **선택적인 별도 Compose 프로젝트**(`psoc/lab/`)로, 문서화와 함께 이식한다. PSOC 코어 스택은 `lab_net`을 공유하지 않는다. PSOC로 넘어오는 것은 센서 출력(EVE 파일)뿐이며, 읽기 전용 볼륨을 통한다. **[Q]** Q-8.

---

## 4. 이벤트 처리와 대응 로직

### 4.1 레거시 데이터 흐름 [V]

```
scenario.yaml ─▶ scenario.py (검증) ─▶ runner.py + client.py + dvwa.py ─▶ runs/<id>/{run.json,steps.jsonl}
                                               │ HTTP (UA 태그 secsim/<run>/<step>)
                                               ▼
                                   DVWA ◀─ Suricata (같은 netns) ─▶ eve.json, log.pcap.*
                                                                           │
eve.json ─▶ events.py (정규화, 화이트리스트) ─▶ evaluate.py ─▶ evaluation.json
                                                                   │
                       response_policies/default.yaml ─▶ respond.py ─▶ decisions.json (dry-run)
                                                                   │
                                         report.py ─▶ report.md/json ─▶ dashboard.py ─▶ dashboard.html
```

- **[V]** 전부 일괄 처리이고 파일 기반이다. 각 단계는 `--out` 경로를 명시하는 별도 CLI 호출이다.
- **[V]** 상관관계는 UA 태그 `(run_id, step_id)`로만 맺는다. ARCHITECTURE 5단계에 적힌 "출발지 IP + 시간 범위" 대체 방식은 **구현되어 있지 않다** (`evaluate.py`, `events.py`에 해당 코드 없음).
- **[V]** 대응: 정책 결과(`TP`/`FP`/`FN`/`aggregate` + 심각도 + SID)를 `log`/`alert`/`block_ip`/`isolate` 중 하나의 조치로 매핑한다. 아무것도 실행하지 않으며 `--execute` 플래그도 없다. 테스트가 `respond.py`, `report.py`, `dashboard.py` 소스에 `subprocess`/`socket`이 없는지 확인한다.

### 4.2 PSOC에 필요하지만 레거시에 없는 것

| 필요 기능 | 레거시 | PSOC 방향 [R] |
|---|---|---|
| 연속 수집 | 파일 전체를 일괄로 읽음 | 오프셋을 저장하고, 로그 회전을 처리하고, 다시 읽어도 멱등적인 tail 방식 커넥터·전송기 |
| 다중 소스 이벤트 | Suricata만, http/alert만 | Suricata (alert/http/dns/tls/flow), Zeek, Sysmon·Windows, 분석 결과를 담는 Common Event 스키마 |
| 경보 생명주기 | 없음 (경보는 평가 입력일 뿐) | 상태, 담당자, 판정, 중복 제거·그룹화를 갖춘 경보 엔티티 |
| 인시던트 | 없음 | 타임라인, 메모, 연결된 증거·관측값, observed/inferred finding을 갖춘 인시던트 엔티티 |
| 원본 증거 | 일부러 버림 | 해시와 `raw_ref`를 갖춘 변경 불가 원본 저장소 |
| 대응 | dry-run 결정 기록 | 조치 요청 → 승인 → 실행기(기본 dry-run, 나중에 서명된 에이전트 태스크) → 감사, 롤백 |
| 영속성·조회 | JSON 파일 | PostgreSQL (나중에 OpenSearch) |
| 인증·권한·감사 | 없음 (로컬 사용자 한 명, CLI) | 사용자, 역할, API 토큰, 해시 체인 추가 전용 감사 로그 |

---

## 5. 테스트 묶음

### 5.1 사실

- **[V]** 테스트 모듈 19개, 2,717줄. `def test_*` 함수 242개이며 상당수가 parametrize를 써서 실제 수집되는 테스트 수는 더 많다.
- **[L]** 개발 로그는 Phase 5 이후 "호스트 327 passed, 컨테이너 326 passed + 1 skip"이라고 기록한다. **Phase 0에서 다시 실행하지 않았다** (pytest가 없고 설치는 범위 밖). `test_replay.py`는 그 로그 이후에 추가된 것으로 보여서 통과 여부를 **알 수 없다**.
- **[V]** `tests/conftest.py`의 autouse 픽스처가 `socket.connect`, `connect_ex`, `create_connection`, `getaddrinfo`를 몽키패치한다. `lab` 마커가 없는 테스트가 네트워크에 닿으면 실패한다. `lab` 테스트는 `SECSIM_IN_LAB=1`이 아니면 건너뛴다.
- **[V]** `tests/fakes.py`는 `FakeAdapter`(미리 정한 응답을 돌려주는 `requests` 전송 계층)와 `FakeClock`을 제공한다.
- **[V]** 픽스처: 정리된 DVWA HTML 페이지 (개발 로그에 따르면 CSRF 토큰을 가짜 값으로 바꿨다), 합성 EVE JSONL (`1:AAAA` 같은 가짜 Community ID), 빈 EVE 파일과 잘린 EVE 파일, 올바른·잘못된 시나리오 YAML.
- **[V]** "아키텍처 적합성" 테스트: 여러 모듈에 대해, 모듈 소스를 읽어 금지된 import나 호출(`subprocess`, `socket`, `requests`, `tcpreplay`, `--af-packet`)이 없는지 확인하는 테스트가 있다.

### 5.2 재사용 분류

| 테스트 모듈 | 재사용 [R] | 비고 |
|---|---|---|
| `conftest.py` 네트워크 가드 | PSOC 단위 테스트에 **패턴 채택** | 단위 테스트는 오프라인이어야 한다. 통합 테스트에는 명시적 마커를 붙인다. |
| `fakes.py` | lab 모듈에 **재사용** | |
| `test_targets.py`, `test_client.py` | lab 모듈과 함께 **그대로 이식** | SSRF·허용 목록 회귀 테스트로 훌륭하다. TI 보강·CAPE HTTP 클라이언트 테스트의 틀로도 쓴다. |
| `test_scenario.py` | Pydantic 모델 기준으로 다시 써서 **동작 명세로 이식** | 오류 메시지는 바뀐다. 테스트 케이스는 유지한다. |
| `test_dvwa_parse.py` + DVWA 픽스처 | **그대로 이식** | |
| `test_events.py` + EVE 픽스처 | **이식 후 확장** | `raw_ref`, dns/tls/flow, PSOC 스키마 매핑, Zeek·Sysmon 픽스처 추가 |
| `test_evaluate.py` | **이식** 후 §2.2의 한계 (1), (2)에 대한 테스트 추가 | |
| `test_respond.py` | **불변 조건 이식** (`mode`는 dry-run이어야 함, 집계는 절대 격상되지 않음, 첫 일치 우선, 전부 `SIMULATED`) → SOAR 정책 테스트 | |
| `test_replay.py` | **검증 부분 이식** (pcap magic, 크기 상한, 심볼릭 링크, 출력 디렉터리 정책) | 실행 조율 테스트는 재설계한 작업 실행기에 맞춘다. |
| `test_report.py`, `test_dashboard.py`, `test_cli_*.py` | 코드 테스트는 **이식하지 않고, 요구사항은 유지** (이스케이프, 외부 리소스 금지, 출력에 비밀 값 없음) | API 직렬화와 프런트엔드 테스트로 다시 표현한다. |
| `test_runner.py` | **부분 이식** | 파일 출력 검증을 DB 검증으로 바꾼다. 중단·비밀 값 없음 케이스는 유지. |
| `test_dvwa_lab.py` (`lab` 마커) | 선택적 실습 테스트 묶음에 유지 | 실행 중인 실습 환경이 필요하다. DVWA 데이터베이스를 초기화한다. |
| 소스 스캔 "subprocess 없음" 테스트 | 모듈 경계 테스트로 **아이디어 채택** (예: `psoc.soar.executors`, `psoc.analysis.sandbox` 밖에서는 `subprocess` import 금지) | |

---

## 6. 재사용 요약

| 구성 요소 | 결정 [R] | 근거 |
|---|---|---|
| `targets.py`, `client.py`, `dvwa.py`, `fakes.py` | **그대로 재사용** (PSOC `CLAUDE.md` §2에 따라 목적과 의존성을 문서화한 뒤) | 작고 순수하며 테스트가 잘 되어 있고 보안에 중요하다 |
| `events.py` 핵심, `evaluate.py` 로직, `replay.py` 검증 함수 | **수정 후 재사용** | 로직은 견고하지만 PSOC에 맞지 않는 출력 형식 |
| `scenario.py`, `runner.py`, `respond.py` | **불변 조건을 유지하며 재설계** | Pydantic, DB, 승인 워크플로로 옮겨야 한다 |
| `report.py`, `dashboard.py`, `__main__.py` | **교체** | API와 React로 대체. 안전 요구사항은 유지. |
| `local.rules` | **검증 실습 룰셋으로만 재사용** + 카나리는 상태 heartbeat로 | 좁고 페이로드에 특화됨 |
| `suricata.yaml` | 실습·Security VM 센서 프로필의 **템플릿으로 사용** | SOC에는 더 많은 출력이 필요하다 |
| `lab/docker-compose.yml`, attacker Dockerfile, `lab_check.sh` | **선택적 검증 실습 프로젝트로 재사용** | 검증된 격리 설계 |
| `scenarios/*.yaml`, `response_policies/default.yaml` | **데이터로 재사용** (새 스키마로 변환) | 문서화되어 있고 무해한 페이로드 |
| 레거시 문서 | **참고용으로만** | 불일치가 여러 군데 있다 (§1.2) |

이식 규칙 (PSOC `CLAUDE.md` §2): 나중 Phase에서 레거시 파일을 이식할 때는 PSOC 쪽 대응 파일에 출처(`legacy-suricata/<경로>`), 바뀐 점, 의존성을 모듈 docstring과 이식 PR·ADR에 기록한다.
