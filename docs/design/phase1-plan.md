# Phase 1 세부 개발 계획: 기반 (Foundation)

상태: **제안, 승인 대기** (2026-11-17). 이 계획이 승인되기 전에는 코드를 한 줄도 작성하지 않는다. **Phase 1 구현은 시작되지 않았다.**

**보류 (2026-12-04, ADR-0026):** MVP 수직 슬라이스(`mvp-plan.md`)를 먼저 만든다. 이 계획은 폐기하지 않고 MVP가 끝난 뒤 다시 검토한다. §1.1의 위험도 정책은 MVP 작업에도 적용한다 (CLAUDE.md §7.3).

개정 (2026-11-17, T01 문서 정합성): §4의 P1-Q1~Q7 답을 **대화상 결정**으로 기록하고, T01 환경 점검 결과를 C-7·C-8·§1.1·1a·1c에 반영했다. 대화상 결정은 이 계획 전체의 승인이나 ADR 승인과 다르다. 계획 승인과 ADR 승인(1b)은 여전히 대기 중이다.

태그: **[F]** 고정 요구사항·소유자 결정 · **[V]** 검증됨 · **[T01]** 2026-11-17 데스크톱 WSL 환경 점검(T01)에서 확인 · **[소유자]** 소유자가 보고한 사실(재검증하지 않음) · **[R]** 권고 · **[A]** 가정(구현 중 검증) · **[Q]** 결정 필요

---

## 0. 먼저 보고할 사항: 기존 설계와의 충돌과 변경 제안

계획을 구체화하는 과정에서 기존 아키텍처·로드맵과 맞지 않거나 보완이 필요한 부분을 찾았다. 각 항목을 승인하거나 수정해 주어야 계획이 확정된다.

| # | 대상 | 내용 | 제안 [R] |
|---|---|---|---|
| C-1 | 로드맵 1c "로컬 CA와 TLS" | 로컬 CA를 Windows 브라우저가 신뢰하게 하려면 Windows 인증서 저장소를 바꿔야 한다. 이는 호스트 설정 변경이다. Phase 1에서는 loopback 밖 리스너가 없으므로 TLS의 보안 이득도 작다. | **TLS를 Phase 2c(`ingest-api` 도입)로 미룬다.** Phase 1의 `ui-api`는 127.0.0.1에서 HTTP로만 제공한다. 설정 검증으로 "TLS 없이 loopback 밖 바인딩 금지"를 강제한다 (ADR-0015 전제조건 2를 Phase 1부터 적용). → **P1-Q1** |
| C-2 | 로드맵 1c "redis (ACL, AOF)" | Phase 1 기능 중 Redis를 쓰는 것이 없다. 로그인 속도 제한은 PostgreSQL로 충분하다. 쓰지 않는 서비스를 띄우면 공격 표면과 관리 부담만 늘어난다. | **Redis 도입을 Phase 2d(스트림 프레임워크)로 미룬다.** → **P1-Q2**. 2c(`ingest-api`)는 Redis 없이 PostgreSQL에 원본 배치와 `raw_batches`를 기록하는 것으로 끝낸다. 정합성 기준은 PostgreSQL이고, Redis는 2d부터 신호 전달 계층으로만 쓴다 (Redis 결정 B, ADR-0025). |
| C-3 | 로드맵 1e·1f 순서 | 인증(identity) 이벤트를 감사 로그에 남겨야 하므로, 감사(audit) 모듈이 먼저 있어야 한다. | **순서를 바꾼다: 1e = 감사, 1f = 인증.** 감사 레코드의 행위자 ID는 외래 키 없이 저장해서, 사용자 테이블 없이도 감사 모듈을 독립적으로 만들 수 있게 한다. → **P1-Q3** |
| C-4 | 컴포넌트 설계 §14 "CSRF double-submit" | 서버 측 세션이 있으므로, 세션에 CSRF 토큰을 저장하는 동기화 토큰(synchronizer token) 방식이 더 강하고 단순하다. | **synchronizer token 방식으로 바꾼다.** (설계 보완, 결정 필요 없음) |
| C-5 | ERD `users.username (citext)` | `citext`는 PostgreSQL 확장(extension) 설치가 필요하고, 그러려면 마이그레이션에 슈퍼유저 권한이 든다. | **`lower(username)` 고유 인덱스**로 대신한다. (설계 보완) |
| C-6 | ERD `audit_log` 해시 체인 | 동시에 여러 요청이 감사 레코드를 쓰면 `prev_hash`가 꼬일 수 있다. | 체인의 마지막 해시를 담는 한 행짜리 테이블 **`audit_chain_head`를 추가**하고, 행 잠금(`SELECT … FOR UPDATE`)으로 직렬화한다. (ERD 추가) |
| C-7 | 개발 환경 (Q-9, Q-19) | 호스트 Python은 3.10.12이고 pip는 설치되어 있지 않다. `venv`·`ensurepip` 모듈은 사용할 수 있다 [T01]. (이전 판의 "pip·venv가 준비되어 있지 않다"는 venv 부분이 틀렸다.) 호스트에 3.12를 설치하는 것은 호스트 설정 변경이다. | **모든 Python 의존성 설치와 테스트를 컨테이너 안에서만 한다.** 호스트에는 아무것도 설치하지 않는다. → **P1-Q4** |
| C-8 | Q-19 "Docker Desktop만 사용" | **[T01]** Docker Desktop 4.99.0(Engine 29.9.3)이 PSOC 엔진이다. 기본 context `default`(`unix:///var/run/docker.sock`)는 Docker Desktop WSL Integration 프록시로 연결되고, 엔진 이름은 `docker-desktop`이다. WSL 안에는 Docker CE 패키지(`docker-ce`, `docker-ce-cli`, `containerd.io` 등)가 설치되어 있지만, systemd가 PID 1이 아니므로 `dockerd`는 실행되지 않는다. `docker.service`·`docker.socket`은 enabled 상태로 남아 있다. **[소유자]** 과거 내부 Engine 데이터 `/var/lib/docker`(약 2.4 GB, 볼륨 `secsim-lab_dvwa_db`와 해시 이름 볼륨 3개)가 남아 있으며, 무결성은 확인하지 않았다. **[A]** systemd를 켜면 내부 `dockerd`가 같은 `/run/docker.sock`을 두고 Desktop 프록시와 경합할 수 있다. | Phase 1에서는 아무것도 지우거나 끄지 않는다. `/var/lib/docker`는 보존한다. systemd는 켜지 않는다. **Docker 명령 전에 엔진 이름이 `docker-desktop`인지 확인**한다 (CLAUDE.md §7.2). Docker CE 패키지 제거나 서비스 비활성화가 필요하면 높은 위험 작업으로 따로 승인을 요청한다(제거는 파괴적 작업). → ADR-0024 (제안) |
| C-9 | ORM 방식 (ADR 후보) | 동기(sync)와 비동기(async) SQLAlchemy 중 하나를 골라야 한다. | **동기 SQLAlchemy 2 + psycopg 3**을 쓴다. FastAPI가 동기 엔드포인트를 스레드 풀에서 실행하고, 1인 사용 규모에서는 성능 차이가 의미 없다. 테스트와 디버깅도 단순하다. ADR-0021로 기록한다. → **P1-Q5** |
| C-10 | Q-15 비밀 파일 권한 | Compose secret 파일은 bind mount라서 호스트의 소유자·권한이 그대로 보인다. 호스트에서 `600`(소유자 UID 1000)으로 두면 컨테이너 안의 다른 UID(예: postgres 999)가 읽지 못할 수 있다 [A]. | 1c에서 실제 동작을 확인한다. 안 되면 "전용 그룹 + `640`" 또는 "컨테이너 UID를 1000으로 맞춤" 중 하나를 고르고 보고한다. 비밀 파일은 반드시 WSL ext4(`/home/...`) 아래에 둔다. `/mnt/c`는 Unix 권한이 제대로 적용되지 않는다. |

---

## 1. Phase 1 전체 개요

**목표:** 이후 모든 기능이 올라설 "안전하게 동작하는 뼈대"를 만든다. 인증·권한·감사·마이그레이션·테스트 체계가 처음부터 갖춰진 상태로 Phase 2(수집 파이프라인)를 시작할 수 있어야 한다.

**범위 밖:** 이벤트 수집, Redis(C-2), TLS(C-1), 프런트엔드, 센서, 에이전트, SOAR 실행.

| 단계 | 이름 | 핵심 산출물 |
|---|---|---|
| 1a | 저장소 골격과 개발 환경 | 디렉터리 구조, `pyproject.toml`, 해시 고정 의존성, 컨테이너 기반 테스트, CI 스크립트 |
| 1b | ADR 작성 | ADR 0001~0025 (한국어), 승인 상태 기록 |
| 1c | Compose 인프라와 비밀 관리 | `deploy/compose.yaml`, PostgreSQL과 DB 역할, secrets, compose 정책 테스트 |
| 1d | `core`와 DB 계층 | 설정, UTC, ID, 오류, 로그 마스킹, SQLAlchemy, Alembic 기준선, 앱 팩토리 |
| 1e | `audit` (C-3에 따라 순서 변경) | 해시 체인 감사 로그, 검증기, 추가 전용 권한 |
| 1f | `identity` | 사용자, Argon2id, 세션, CSRF, step-up, API 토큰, RBAC, 최초 admin CLI |
| 1g | 플랫폼 마감과 인수 | health·readyz, 보안 헤더, settings, 경로-역할 행렬 테스트, 모듈 경계 테스트, 백업, 운영 문서, Phase 1 보고서 |

**작업 방식:** 단계마다 다음 순서로 진행한다.
1. 구현
2. `scripts/ci.sh`를 컨테이너 안에서 실행
3. 결과 보고
4. 소유자 검토
5. 다음 단계

Git (P1-Q6, 대화상 결정): `main`에 직접 커밋하지 않는다. `main`에서 만든 feature branch에서 작업하고, 단계 검토·승인 뒤 그 브랜치에 커밋한다. push와 `main` 병합은 소유자 승인 후에만 한다 (CLAUDE.md §7.2).

### 1.1 Phase 1 구현 중에 필요한 실행 승인

Phase 0의 "Docker를 실행하지 않는다" 제약은 Phase 1에서 다음 범위로만 풀어 달라고 요청한다. 이 밖의 일은 하지 않는다. 이 절은 Phase 1 계획이 승인된 뒤에 효력이 생긴다.

**승인 정책 (P1-Q7, 대화상 결정 2026-11-17).** 작업마다 위험도를 정하고, 위험도에 따라 승인 방식을 다르게 한다.

| 위험도 | 승인 방식 |
|---|---|
| 낮음 | 사전 정의된 범위 안에서 자율 수행. 보고에 기록한다. |
| 중간 | 개발 단계(1a~1g)를 시작할 때 일괄 승인 |
| 높음 | 목적과 영향을 설명하고 승인 요청 |
| 파괴적 | 매번 별도의 명시적 승인 |

고정 규칙(위험도와 무관):
- 기존 컨테이너와 볼륨을 삭제하지 않는다 (과거 내부 Engine 데이터 `/var/lib/docker` 포함).
- 데이터 삭제와 초기화는 별도 승인을 받는다.
- `legacy-suricata` 변경은 별도 승인을 받는다.

**실행 항목과 위험도 매핑.** 아래 매핑은 위 정책을 각 작업에 적용한 것이다. 매핑이 애매하면 더 높은 위험도로 취급한다.

| # | 실행 항목 | 시점 | 영향 | 위험도 |
|---|---|---|---|---|
| E-1 | `docker context ls`, `docker version`, `docker info` (읽기 전용) | 1a 시작, Docker 작업 전마다 | 없음. 어느 Docker 데몬을 쓰는지 확인한다 (F6). **T01(2026-11-17)에서 한 번 수행했다. 결과는 C-8.** | 낮음 |
| E-2 | 이미지 내려받기: `python:3.12.x-slim`, `postgres:16.x` (버전·다이제스트 고정) | 1a, 1c | 인터넷 다운로드 | 중간 |
| E-3 | 이미지 빌드 중 PyPI 패키지 다운로드, 컨테이너 안에서 lock 파일 생성 | 1a | 인터넷 다운로드. 호스트에는 설치하지 않는다. | 중간 |
| E-4 | PSOC 스택 `docker compose up/down` (`psoc` 프로젝트만, 레거시 실습 환경 제외, 볼륨 유지) | 1c 이후 | 127.0.0.1에만 포트 게시 | 중간 |
| E-5 | 호스트에서 **로컬 개발용** 비밀 파일 생성 스크립트 실행 (`umask 077`, 호스트 `python3` 표준 라이브러리 `secrets`만 사용, 기존 파일 덮어쓰기 금지, 실행 전 `git check-ignore`로 Git 제외 확인) | 1c | `psoc/deploy/secrets/` 아래 파일 생성. 아래 "비밀 파일 작업" 표의 첫 행에 해당한다. | 중간 |

**비밀 파일 작업 (E-5 세분화).** 판단 기준은 목적(로컬 실습인가, 운영·장기 사용인가), 저장 위치(Git 제외된 WSL ext4인가), 노출 범위(소유자 UID만인가, 원격·이력까지인가), 복구 가능성(다시 만들면 끝나는가, 회전과 이력 정리가 필요한가)이다. P1-Q7의 네 단계는 그대로 쓴다.

| 작업 | 목적·위치·노출·복구 | 위험도 |
|---|---|---|
| 로컬 개발 스택용 비밀 생성 (E-5): `postgres_superuser_password`, `psoc_migrator_password`, `psoc_app_password` | 로컬 실습용. Git에서 제외된 `deploy/secrets/`(WSL ext4, 권한 `600` 또는 C-10 결과). 노출은 소유자 UID와 해당 컨테이너뿐. 새 파일만 만들고 기존 파일은 덮어쓰지 않으므로 되돌릴 데이터가 없다. | 중간 |
| 운영 자격 증명·장기 비밀 생성: admin 비밀번호, API 토큰(`psoc_<prefix>_<secret>`), 2c 이후 TLS 개인 키, 외부 서비스 API 키 | 오래 쓰고, 유출되면 회전(rotation)과 영향 조사가 필요하다. admin 비밀번호는 소유자가 `psoc-admin create-admin`에서 직접 입력한다(1f). Claude는 원문을 보거나 대화·로그·문서에 남기지 않는다. | 높음 |
| 비밀을 걸러내는 `.gitignore`·`.dockerignore` 규칙 변경 | 실수하면 비밀이 Git 추적 대상이나 이미지 레이어에 들어갈 수 있다. | 높음 |
| 비밀 파일을 Git 추적 대상에 포함 (stage·commit) | CLAUDE.md §4 "비밀 노출 금지"에 따라 **하지 않는다** (위험도와 무관). 커밋 전 `git diff --cached --name-only`와 `check-secrets.sh`로 확인한다. 실수로 들어갔다면 즉시 중단·보고한다. 이후 조치(비밀 회전, 이력 재작성)는 각각 높음·파괴적 작업으로 따로 승인받는다. push되었다면 이력을 지워도 노출은 되돌릴 수 없다고 보고 회전을 우선한다. | 금지 |
| 비밀 파일 삭제·덮어쓰기·재생성(회전 포함), 비밀 디렉터리 초기화 | DB가 이미 그 비밀로 초기화되어 있으면 접속이 끊기고, 복구하려면 DB 역할 재설정이나 DB 초기화가 필요할 수 있다. 데이터 삭제·초기화 고정 규칙에도 해당한다. | 파괴적 |

그 밖의 작업 유형:

| 작업 | 위험도 |
|---|---|
| 읽기 전용 조회 (파일 읽기, `git status`·`git diff`, `docker ps`·`docker images` 같은 조회) | 낮음 |
| PSOC 저장소 안의 문서·코드 편집 (`legacy-suricata` 제외) | 낮음 |
| 컨테이너 안 테스트 실행 (`docker run --rm`, `docker compose run --rm test`) | 중간 |
| Git 작업 | 아래 "Git 작업" 표 |
| 호스트·WSL·systemd·Docker Desktop 설정 변경, `.wslconfig`, 호스트 패키지 설치, `sudo` 명령 | 높음 |
| 방화벽·라우팅·호스트 네트워크 변경 (CLAUDE.md §4) | 높음 |
| 127.0.0.1 밖으로 포트 게시 | 높음 (ADR-0015 전제조건 충족 후에만) |
| 컨테이너·볼륨 삭제(`down -v`, `volume rm`, `prune` 포함), DB 초기화, 데이터 삭제 | 파괴적 (기존 컨테이너·볼륨은 삭제 금지) |
| 호스트 패키지 제거 (예: Docker CE), `/var/lib/docker` 정리 | 파괴적 |
| 파일 삭제 (Git 이력 재작성·force push는 아래 Git 작업 표) | 파괴적 |
| `legacy-suricata` 변경 | 별도 승인 (CLAUDE.md §2) |

**Git 작업 (P1-Q6 `main` + feature branch 정책 유지).** 로컬 작업과 원격 반영은 노출 범위와 복구 가능성이 달라서 위험도를 다르게 둔다.

| 작업 | 노출·복구 | 위험도 |
|---|---|---|
| `main`에서 로컬 feature branch 생성·전환, 브랜치 안 편집 | 로컬에만 있다. 커밋 전 변경은 `git diff`로 보이고, 기존 이력을 바꾸지 않는다. | 낮음 |
| feature branch에 로컬 commit | 로컬 이력에만 남고 원격에는 보이지 않는다. 잘못된 커밋은 새 커밋으로 되돌릴 수 있다. P1-Q6에 따라 단계 결과를 검토·승인받은 **뒤에** 커밋한다. 커밋 전 비밀 파일이 stage되지 않았는지 확인한다. | 중간 |
| 원격 push (feature branch) | 원격 저장소(`origin`)에 공개된다. 한 번 올라간 내용은 지워도 캐시·복제본에 남을 수 있어 되돌릴 수 없다고 본다. 소유자 승인 후에만. | 높음 |
| `main` 병합 (로컬 병합, PR 병합 모두) | 승인된 기준선이 바뀐다. 소유자 승인 후에만. 병합 뒤 `main`을 원격에 push하는 것도 같은 승인 범위에 넣어 함께 설명한다. | 높음 |
| `main`에 직접 커밋 | P1-Q6에 따라 하지 않는다. | 금지 |
| Git 이력 재작성(rebase·amend로 이미 push한 커밋 변경, `reset --hard`), force push, 브랜치 삭제 | 기록이 사라질 수 있다. | 파괴적 |

방화벽, 라우팅, `.wslconfig`, VM, 레거시 디렉터리는 건드리지 않는다.

---

## 2. 단계별 계획

### 1a. 저장소 골격과 개발 환경

**1. 개발 목표**
재현할 수 있고(reproducible) 안전한 개발·테스트 환경을 만든다. 같은 lock 파일이면 언제 빌드해도 같은 의존성이 설치되고, 모든 테스트가 컨테이너 안에서 오프라인으로 돈다.

**2. 구현할 모듈**
`psoc` 패키지 골격(빈 모듈), 테스트 인프라(네트워크 가드, 마커), CI 스크립트.

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `backend/pyproject.toml` | 프로젝트 메타데이터, `requires-python = ">=3.12,<3.13"`, 의존성 선언, ruff·pytest·mypy 설정 |
| `backend/requirements/base.in`, `dev.in` | 직접 의존성 목록 |
| `backend/requirements/base.txt`, `dev.txt` | `pip-compile --generate-hashes`로 컨테이너 안에서 생성한 해시 고정 lock |
| `backend/Dockerfile` | 다단계 빌드: `runtime`(비 root 사용자 `psoc`, UID 1000) / `dev`(테스트 도구 포함). 베이스 이미지는 다이제스트로 고정. `pip install --require-hashes --no-deps`. |
| `backend/src/psoc/__init__.py` 외 모듈 디렉터리 | `core/`, `db/`, `audit/`, `identity/`, `api/` 빈 패키지 |
| `backend/tests/conftest.py` | 네트워크 가드 (레거시 패턴 이식): 단위 테스트는 소켓 연결 금지, `integration` 마커 테스트는 테스트 DB 호스트만 허용 |
| `backend/tests/unit/test_network_guard.py` | 가드 자체 테스트 (레거시 `test_network_guard.py` 이식, 출처 주석 포함) |
| `backend/tests/unit/test_smoke.py` | 패키지 import 확인 |
| `.dockerignore` | `deploy/secrets/`, `.git`, `.venv`, 샘플·pcap 경로 제외 |
| `scripts/ci.sh` | `ruff check` → `ruff format --check` → `mypy` → `pytest -m "not integration"` → (선택) `pip-audit` |
| `.gitignore` (수정) | `deploy/secrets/*` (README 제외), `deploy/backups/` 추가. 기존 규칙은 유지. |
| `README.md` | 프로젝트 개요와 개발 시작 방법 (한국어) |

**4. 데이터베이스 변경:** 없음.

**5. API 변경:** 없음.

**6. 테스트 전략**
- 네트워크 가드 자체 테스트: 연결·이름 조회가 차단되는지 확인한다.
- ruff 규칙에 `DTZ`(시간대 없는 datetime 금지), `S`(bandit 계열 보안 규칙), `B`, `E`, `F`, `I`를 켠다.
- CI 스크립트는 컨테이너 안에서 실행한다 (`docker compose run --rm test scripts/ci.sh`. 1c 전에는 `docker run`).

**7. 보안 검증 항목**
- 모든 의존성이 해시로 고정되어 있다. `--require-hashes` 없이는 설치되지 않는다.
- 이미지가 비 root로 실행된다 (`docker run … id` 결과 확인).
- 이미지 레이어에 비밀 값이나 `deploy/secrets/`가 들어가지 않는다 (`.dockerignore` + `docker history` 확인).
- `pip-audit` 기준선을 기록한다 (알려진 취약점 0건이 목표이고, 있으면 보고).

**8. 완료 조건·승인 기준**
- `scripts/ci.sh`가 컨테이너 안에서 성공한다.
- 같은 lock 파일로 두 번 빌드한 이미지의 패키지 목록(`pip freeze`)이 같다.
- 호스트에 Python 패키지가 설치되지 않았다.

**9. 예상 기술적 위험**
- Docker 엔진 혼동 (C-8). [T01] 현재는 Docker Desktop 엔진만 쓰이고 WSL 내부 `dockerd`는 실행되지 않는다. 다만 CLI(`/usr/bin/docker`)는 Ubuntu의 `docker-ce-cli` 패키지가, `compose`·`buildx` 플러그인은 Docker Desktop이 제공해서 출처가 섞여 있다. 한쪽만 업데이트되면 버전이 어긋날 수 있다. 엔진 이름 확인(E-1)으로 잘못된 엔진에서 빌드하는 일을 막는다.
- `pip-compile` 해시 생성은 플랫폼별로 다를 수 있다. Linux 컨테이너 한 플랫폼만 대상으로 하므로 위험은 낮다.
- 고정한 버전이 나중에 취약점 공지를 받을 수 있다. 정기 `pip-audit`으로 관리한다.

---

### 1b. ADR 작성

**1. 개발 목표**
Phase 0의 결정을 ADR로 공식화해서, 이후 구현이 문서화된 근거를 따르게 한다.

**2. 구현할 모듈:** 없음 (문서).

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `docs/adr/README.md` | ADR 형식, 상태 정의(제안 / 승인 / 대체됨 / 폐기), 작성 규칙 |
| `docs/adr/0000-template.md` | 템플릿: 배경, 결정, 근거, 대안, **보안 전제조건**, **제한사항**, 결과, 관련 문서 |
| `docs/adr/0001-modular-monolith.md` … `0020-pcap-references.md` | 시스템 아키텍처 §7의 20개 결정 |
| `docs/adr/0021-sync-sqlalchemy.md` | C-9 결정 (P1-Q5) |
| `docs/adr/0022-tls-timing.md` | C-1 결정 (P1-Q1): TLS는 2c, 전제조건은 "TLS 없이 loopback 밖 바인딩 금지"와 1f 전 UQ-05 확인 |
| `docs/adr/0023-container-only-dev.md` | C-7 결정 (P1-Q4) |
| `docs/adr/0024-docker-desktop-single-engine.md` | C-8, Q-19: Docker Desktop 단일 엔진 정책 |
| `docs/adr/0025-postgresql-consistency-redis-signal.md` | C-2 후속 (Redis 결정 B): PostgreSQL 정합성 기준, Redis 신호 전달 |
| (갱신) `docs/adr/0002-python-312.md`, `docs/adr/0004-redis-streams.md` | 0002에 호스트 Python 사용 범위를, 0004에 도입 시점(2d)과 0025와의 관계를 담는다 |

ADR 파일은 아직 하나도 없다 (`docs/adr/`는 빈 디렉터리). 위 파일은 1b에서 만든다.

ADR 상태 (1b에서 파일을 만들 때 아래 구분을 그대로 적는다. 1b 검토 전에는 어떤 ADR도 새로 "승인"으로 표시하지 않는다):
- **승인됨**: 0015, 0016, 0017, 0019 (PHASE0-REPORT §9.1). 시스템 아키텍처 §11의 전제조건과 제한사항을 그대로 옮긴다.
- **결정 기록됨, ADR 승인 대기**: 0002 (Q-9 답변 "Python 3.12", PHASE0-REPORT §9.2). 0024의 기본 방향 (Q-19 답변 "Docker Desktop만 사용").
- **대화상 결정, ADR 승인 대기**: 0021 (P1-Q5), 0022 (P1-Q1), 0023 (P1-Q4), 0025와 0004의 도입 시점 (P1-Q2, Redis 결정 B).
- **제안**: 나머지 전부와 0024의 세부 정책. 1b 검토 때 승인을 받는다.

**4. 데이터베이스 변경:** 없음. **5. API 변경:** 없음.

**6. 테스트 전략**
간단한 문서 검사 스크립트로 확인한다: 모든 ADR에 필수 절(특히 보안 전제조건·제한사항)이 있는지, 상태 값이 올바른지.

**7. 보안 검증 항목**
- 보안에 영향을 주는 ADR(0005, 0008~0012, 0015~0020)마다 전제조건과 제한사항이 비어 있지 않다.
- 위협 모델의 위협 번호(T#)와 서로 참조한다.

**8. 완료 조건·승인 기준**
소유자가 ADR 목록의 상태(승인 / 수정 / 보류)를 확정한다.

**9. 예상 기술적 위험**
문서와 구현이 시간이 지나며 어긋날 수 있다(drift). 이후 Phase에서 결정이 바뀌면 기존 ADR을 수정하지 않고, 새 ADR로 "대체됨"을 기록한다.

---

### 1c. Compose 인프라와 비밀 관리

**1. 개발 목표**
`docker compose up` 한 번으로 PostgreSQL과 API 뼈대가 뜨는 스택을 만든다. 비밀 값은 파일로만 다루고, DB 포트는 밖으로 열지 않으며, 최소 권한 DB 역할을 처음부터 쓴다.

**2. 구현할 모듈**
배포 구성(코드 모듈 아님), DB 초기화 스크립트, 비밀 생성·점검 스크립트, compose 정책 테스트.

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `deploy/compose.yaml` | 서비스: `postgres`, `migrate`(일회성, migrator 역할), `api`(ui-api), `test`(profile `test`). 네트워크: `psoc_backend`(`internal: true`), `psoc_edge`(api 포트 게시용). api 포트는 `127.0.0.1:8000:8000`만. restart 정책 없음. |
| `deploy/env.example` | 비밀이 아닌 설정 예시 (로그 수준, 바인딩 주소 등) |
| `deploy/secrets/README.md` | 비밀 파일 목록, 생성 방법, 권한 정책 (한국어) |
| `deploy/postgres/init/01-roles.sh` | 최초 기동 시 역할 생성: `psoc_migrator`(스키마 소유, DDL), `psoc_app`(DML). `public` 스키마의 기본 권한 회수. 비밀번호는 `/run/secrets`에서 읽는다. |
| `scripts/gen-secrets.sh` | `umask 077`로 무작위 비밀 생성 (`postgres_superuser_password`, `psoc_migrator_password`, `psoc_app_password`). 이미 있으면 덮어쓰지 않는다. |
| `scripts/check-secrets.sh` | 권한(`600` 또는 C-10 결과), Git 제외 여부(`git check-ignore`), 빈 파일 여부 점검 |
| `backend/tests/unit/test_compose_policy.py` | `compose.yaml`을 파싱해 정책 검사 (아래 7번) |

**4. 데이터베이스 변경**
- PostgreSQL 16.x 인스턴스, DB `psoc`.
- 역할 `psoc_migrator`, `psoc_app` 생성. 테이블은 아직 없다. (`psoc_ingest`는 Phase 2에서 추가)

**5. API 변경:** 없음 (컨테이너만 뜨고, 엔드포인트는 1d부터).

**6. 테스트 전략**
- 단위 테스트: compose 정책 테스트 (오프라인, YAML 파싱만).
- 통합 확인 (수동 + 스크립트):
  - postgres healthcheck 통과
  - `psoc_app`으로 접속 가능, `psoc_app`은 테이블을 만들 수 없음
  - Windows 호스트에서 5432 포트에 접속할 수 없음

**7. 보안 검증 항목** (compose 정책 테스트로 자동 검사)
- `privileged: true`, `/var/run/docker.sock` 마운트, `network_mode: host`, `cap_add`가 없다 (위협 모델 T26).
- 게시 포트는 모두 `127.0.0.1:` 접두사를 가진다.
- 비밀번호를 환경 변수로 넘기지 않고 `*_FILE` + `secrets:`만 쓴다. `docker inspect`에 비밀 값이 보이지 않는다.
- 이미지는 다이제스트로 고정되어 있다.
- 비밀 파일은 Git에서 제외되어 있고 권한이 제한되어 있다 (`check-secrets.sh`).

**8. 완료 조건·승인 기준**
- 스택 기동 → postgres 정상 → 역할 확인.
- DB 포트가 외부에 노출되지 않았음을 확인.
- 정책 테스트 통과.
- `docker compose down` 후 볼륨을 남기는 정지와 볼륨까지 지우는 초기화 절차가 문서화되어 있다.

**9. 예상 기술적 위험**
- C-10: bind mount 비밀 파일의 UID·권한 문제 [A].
- Docker Desktop이 `127.0.0.1` 게시 포트를 Windows 브라우저에서 접근할 수 있게 전달하는지 확인 필요 [A]. 같은 포트가 LAN이나 다른 WSL 배포판에서 접근되지 않는지도 함께 확인한다. **UQ-01은 미해결**이며 1c에서 승인 후 검증한다.
- `internal: true` 네트워크와 포트 게시를 함께 쓰려면 api가 `psoc_edge`(외부 통신 가능)에도 붙어야 한다. 그래서 api 컨테이너는 외부로 나가는 연결이 가능한 상태가 된다. Phase 1에서는 수용하고, 외부 통신 차단은 이후 과제로 기록한다.

---

### 1d. `core`와 DB 계층

**1. 개발 목표**
모든 모듈이 공통으로 쓰는 기반을 만든다: 설정, UTC 시간, ID, 오류 형식, 안전한 로그, DB 연결, 마이그레이션 체계, FastAPI 앱 팩토리.

**2. 구현할 모듈**
`psoc.core` (config, time, ids, errors, logging), `psoc.db` (base, engine, session, migrations), `psoc.api` (app factory, `/healthz`).

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `backend/src/psoc/core/config.py` | `pydantic-settings`. 비밀 값은 `SecretStr`, 파일에서 읽음. **검증 규칙:** 필수 비밀 값이 없으면 시작 실패. TLS 없이 loopback 밖 주소로 바인딩하면 시작 실패 (C-1). |
| `backend/src/psoc/core/time.py` | `utcnow()`, RFC 3339 `Z` 직렬화 도우미 |
| `backend/src/psoc/core/ids.py` | `new_id()`, `fingerprint()` |
| `backend/src/psoc/core/errors.py` | 도메인 예외, RFC 9457 problem 응답, 전역 예외 처리기 (500은 일반 메시지만, 내부 정보 없음) |
| `backend/src/psoc/core/logging.py` | JSON 로그, `request_id`, 마스킹 필터 |
| `backend/src/psoc/db/base.py` | `DeclarativeBase`, 제약 조건 이름 규칙, UTC `timestamptz` 타입 |
| `backend/src/psoc/db/session.py` | 엔진·세션 팩토리, 요청 단위 세션 의존성 |
| `backend/alembic.ini`, `backend/src/psoc/db/migrations/env.py` | Alembic. 마이그레이션은 `psoc_migrator`로 실행한다. |
| `backend/src/psoc/db/migrations/versions/0001_baseline.py` | 기준선: `psoc_app`에 대한 기본 권한(`ALTER DEFAULT PRIVILEGES`) 설정 |
| `backend/src/psoc/api/app.py` | `create_app(router_set="ui")` 팩토리, `/healthz` |
| `backend/tests/unit/core/*`, `backend/tests/integration/test_migrations.py` | 아래 테스트 |

**4. 데이터베이스 변경**
- `alembic_version` 테이블.
- `psoc_app`이 이후 `psoc_migrator`가 만드는 테이블에 SELECT/INSERT/UPDATE/DELETE를 기본으로 받도록 기본 권한을 설정한다. 감사 테이블은 1e에서 따로 제한한다.

**5. API 변경**
`GET /healthz` (인증 없음, 본문 `{"status":"ok"}`만).

**6. 테스트 전략**
- 단위:
  - 설정 검증 (비밀 값 누락, TLS 없는 외부 바인딩 → 실패)
  - `SecretStr`이 `repr`·로그에 나오지 않음
  - `utcnow()`가 시간대를 가짐
  - 마스킹 필터 (`password`, `token`, `authorization`, `cookie` 키와 `Bearer …` 패턴)
  - problem 응답 형식
  - 500 응답에 스택 트레이스가 없음
- 통합 (`integration` 마커, 테스트 DB):
  - `alembic upgrade head` → `downgrade base` → `upgrade head` 왕복
  - 마이그레이션은 migrator 역할로, 앱은 app 역할로 접속하는지 확인

**7. 보안 검증 항목**
- 비밀 값이 로그·오류·`/healthz`에 노출되지 않는다.
- 앱은 DDL 권한이 없는 `psoc_app`으로만 접속한다.
- 시간대 없는 datetime이 코드에 없다 (ruff `DTZ`).

**8. 완료 조건·승인 기준**
CI 통과, 마이그레이션 왕복 성공, `curl http://127.0.0.1:8000/healthz` 성공 (Windows 브라우저에서도 확인).

**9. 예상 기술적 위험**
- Alembic과 역할 분리의 조합: 기본 권한은 "테이블을 만드는 역할" 기준으로 걸리므로, migrator가 직접 설정해야 한다. 순서를 틀리면 권한이 빠진다. 통합 테스트로 확인한다.
- 동기 SQLAlchemy 결정(C-9)이 승인되지 않으면 1d 설계가 바뀐다.

---

### 1e. `audit`: 해시 체인 감사 로그 (C-3에 따라 1f보다 먼저)

**1. 개발 목표**
보안 관련 행위를 변조를 탐지할 수 있는 형태로 기록한다. 앱 역할로는 기록을 고치거나 지울 수 없고, 누군가 DB를 직접 고치면 검증에서 드러나야 한다.

**2. 구현할 모듈**
`psoc.audit` (models, service, verify, cli).

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `backend/src/psoc/audit/models.py` | `AuditLog`, `AuditChainHead` |
| `backend/src/psoc/audit/service.py` | `record(session, actor, action, target, outcome, details)`. 업무 변경과 **같은 트랜잭션**에서 기록한다. 거부·실패 기록은 `record_independent()`로 **별도 트랜잭션**에서 커밋한다 (요청이 롤백되어도 남도록). |
| `backend/src/psoc/audit/canonical.py` | 정규화(canonical) JSON: 키 정렬, 고정 구분자, UTF-8, datetime은 RFC 3339 `Z`, float 금지 |
| `backend/src/psoc/audit/verify.py` | 체인 전체 재계산, 처음 어긋나는 `seq` 보고 |
| `backend/src/psoc/audit/cli.py` | `psoc-admin audit verify` |
| `backend/src/psoc/db/migrations/versions/0002_audit.py` | 테이블과 권한 |
| `backend/tests/unit/audit/*`, `backend/tests/integration/audit/*` | 아래 테스트 |

**4. 데이터베이스 변경**
- `audit_log` (ERD §3.1). 행위자 ID에는 외래 키를 걸지 않는다 (C-3).
- `audit_chain_head` (한 행: `last_seq`, `last_hash`) (C-6).
- 권한:
  - `psoc_app`: `audit_log`에 `INSERT, SELECT`만. `UPDATE, DELETE, TRUNCATE`는 `REVOKE`.
  - `audit_chain_head`에는 `SELECT, UPDATE`만.

**5. API 변경**
이 단계에서는 없다. `GET /api/v1/audit`, `GET /api/v1/audit/verify`는 RBAC가 생기는 1f에서 연결한다. 그 전에는 CLI로 검증한다.

**6. 테스트 전략**
- 단위:
  - 정규화 JSON의 결정성 (같은 입력 → 같은 바이트)
  - 체인 생성·검증
  - 행 하나를 바꾸면 검증이 정확히 그 `seq`를 지목함
  - `details`의 비밀 키 마스킹과 크기 제한(8 KiB)
- 통합:
  - 스레드 N개가 동시에 기록해도 체인이 유효함
  - `psoc_app`으로 UPDATE/DELETE를 시도하면 권한 오류
  - 업무 트랜잭션이 롤백되면 감사 기록도 롤백됨
  - 거부 기록은 롤백과 무관하게 남음

**7. 보안 검증 항목**
- 추가 전용 권한이 DB 수준에서 강제된다 (위협 모델 T11).
- 감사 `details`에 비밀번호, 토큰, 쿠키가 들어가지 않는다.
- 남는 위험: DB 슈퍼유저는 체인 전체를 다시 계산해서 덮어쓸 수 있다. 개인 플랫폼이므로 수용하며, 체인 마지막 해시를 외부로 내보내는 기능은 이후 과제로 둔다.

**8. 완료 조건·승인 기준**
모든 테스트 통과. 테스트 DB에서 수동으로 행을 고친 뒤 `psoc-admin audit verify`가 실패를 보고하는 것을 시연한다.

**9. 예상 기술적 위험**
- 체인 헤드 행 잠금 때문에 동시 기록이 직렬화된다. 1인 사용 규모에서는 문제없지만, Phase 2 이후 대량 이벤트는 감사 대상이 아니다(감사는 보안 행위만).
- 정규화 JSON의 미묘한 차이(유니코드 정규화, 타임스탬프 정밀도) 때문에 검증이 잘못 실패할 수 있다. 직렬화 규칙을 한 곳에서만 정의하고 테스트한다.

---

### 1f. `identity`: 사용자, 세션, 토큰, 권한

**1. 개발 목표**
단일 사용자 환경(Q-2)이지만 RBAC 구조를 갖춘 인증을 만든다. 로그인부터 step-up 재인증, API 토큰까지 모든 인증 사건이 감사 로그에 남는다.

**2. 구현할 모듈**
`psoc.identity` (models, passwords, tokens, sessions, csrf, rbac, service, router, cli), `psoc.audit.router`.

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `backend/src/psoc/identity/models.py` | `User`, `Role`, `UserRole`, `Session`, `ApiToken`, `LoginAttempt` |
| `backend/src/psoc/identity/passwords.py` | Argon2id 해시·검증·재해시 판단 (`argon2-cffi`) |
| `backend/src/psoc/identity/tokens.py` | `psoc_<prefix>_<secret>` 생성·파싱, sha256 저장, 상수 시간 비교 |
| `backend/src/psoc/identity/sessions.py` | 세션 생성(로그인마다 새 토큰, 세션 고정 방지), 유휴·절대 만료, 폐기, step-up 시각 |
| `backend/src/psoc/identity/csrf.py` | synchronizer token (C-4) |
| `backend/src/psoc/identity/rbac.py` | `require_role("analyst")` 같은 의존성. 기본 거부. |
| `backend/src/psoc/identity/service.py` · `router.py` | 업무 로직과 경로 |
| `backend/src/psoc/identity/cli.py` | `psoc-admin create-admin`: admin이 아직 없을 때만 동작한다. 비밀번호는 `getpass`로 두 번 입력받고, 명령줄 인자나 환경 변수로는 받지 않는다. |
| `backend/src/psoc/audit/router.py` | `GET /audit`, `GET /audit/verify` (admin) |
| `backend/src/psoc/db/migrations/versions/0003_identity.py` | 테이블, 역할 초기 데이터 |
| `backend/tests/...` | 아래 테스트 |

**4. 데이터베이스 변경**
- `users`: `lower(username)` 고유 인덱스 (C-5)
- `roles`: admin, analyst, viewer 초기 데이터
- `user_roles`
- `sessions`: `token_hash` 고유, `csrf_token_hash`, `step_up_at`, `expires_at`, `idle_expires_at`, `revoked_at`
- `api_tokens`
- `login_attempts`: IP, 사용자명 해시, 시각, 결과. 속도 제한에 쓰며 보존 기간을 둔다.

**5. API 변경**
- `POST /api/v1/auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/step-up`
- `GET/POST /api/v1/users`, `PATCH /users/{id}`
- `GET/POST /api/v1/tokens`, `DELETE /tokens/{id}`
- `GET /api/v1/audit`, `GET /audit/verify`

**6. 테스트 전략**
- 단위:
  - 해시·검증·재해시
  - 토큰 형식과 파싱 실패 처리
  - CSRF 토큰 검증
  - 만료 계산 (가짜 시계)
- 통합 (API 수준, 테스트 DB):
  - 로그인 성공·실패
  - 계정 잠금과 시간이 지난 뒤 해제
  - IP별 속도 제한
  - 세션 유휴·절대 만료
  - 로그아웃 뒤 세션 무효화
  - step-up 5분 창 (가짜 시계)
  - API 토큰 인증, 폐기, 만료
  - 쿠키 인증 요청은 CSRF가 없으면 403, bearer 토큰 요청은 CSRF 불필요
  - viewer가 admin 경로에 접근하면 403, 인증 없으면 401
  - 각 인증 사건(거부 포함)에 해당하는 감사 레코드가 있음
- 사용자 열거(enumeration) 방지:
  - 없는 사용자로 로그인해도 응답 내용이 같음
  - 응답 시간도 비슷함 (더미 해시로 Argon2를 항상 실행)

**7. 보안 검증 항목**
- 비밀번호, 세션 토큰, API 토큰 원문이 DB·로그·감사 기록 어디에도 없다 (해시만 저장).
- 쿠키 속성: `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure`.
- 로그인할 때마다 새 세션 토큰을 발급한다 (세션 고정 방지).
- 잠금은 시간 기반이다. 단일 admin이 영구히 잠기지 않도록 CLI 복구 절차를 둔다.
- 최초 admin CLI는 admin이 이미 있으면 거부한다.

**8. 완료 조건·승인 기준**
모든 테스트 통과. 다음 수동 시연이 성공한다: CLI로 admin 생성 → Windows 브라우저나 curl로 로그인 → `/auth/me` → 토큰 발급 → 토큰으로 호출 → 로그아웃 → 감사 로그 조회·검증.

**9. 예상 기술적 위험**
- **[A]** TLS를 미루면(C-1) `Secure` 쿠키를 `http://127.0.0.1`에서 쓰게 된다. 최신 Chrome·Edge·Firefox는 localhost를 안전한 출처(secure context)로 취급하는 것으로 알려져 있지만, 1f에서 실제 브라우저로 확인한다. 안 되면 개발 모드에서만 `Secure`를 끄는 대신, TLS 도입을 앞당기는 쪽을 제안한다. 이 확인은 독립 리뷰 **UQ-05(미해결)**와 같은 항목이며, 1f를 시작하기 전에 끝내야 한다 (ADR-0022 전제조건).
- Argon2id는 CPU를 많이 쓰므로 로그인 반복 요청이 DoS가 될 수 있다. 속도 제한을 해시 계산 전에 적용한다.
- 단일 admin을 잠그거나 비밀번호를 잊는 경우를 대비해 CLI 복구 절차가 필요하다.

---

### 1g. 플랫폼 마감과 Phase 1 인수

**1. 개발 목표**
Phase 1을 "안전하게 동작하는 플랫폼"(마일스톤 M1)으로 마무리한다. 공통 보안 장치를 붙이고, 이후 모든 Phase에 적용될 구조 검사 테스트를 만들며, 운영 절차를 문서화한다.

**2. 구현할 모듈**
`psoc.api.middleware` (보안 헤더, `request_id`, 본문 크기 제한), `psoc.api.health` (`/readyz`), `psoc.settings` (설정 저장소), 구조 검사 테스트.

**3. 생성·수정할 파일**

| 파일 | 내용 |
|---|---|
| `backend/src/psoc/api/middleware.py` | CSP(`default-src 'none'; frame-ancestors 'none'` 등 API용 엄격 정책), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`(인증 응답), 본문 1 MiB 제한 |
| `backend/src/psoc/api/health.py` | `/readyz`: DB 연결만 확인하고, 실패해도 세부 정보 없이 503 |
| `backend/src/psoc/settings/` (models, service, router) | `GET/PATCH /api/v1/settings`. 초기값 `soar.execution_mode = "dry_run"`. **`live`로 바꾸는 요청은 Phase 10 전까지 거부**한다 (불변 조건을 코드로 고정). |
| `backend/src/psoc/api/system.py` | `GET /api/v1/system/status` (DB 상태, SOAR 모드, 버전 없음) |
| `backend/src/psoc/db/migrations/versions/0004_settings.py` | `settings` 테이블과 초기 데이터 |
| `backend/tests/architecture/test_route_matrix.py` | 모든 경로를 나열해서, 각 경로에 명시적인 역할 의존성이 있거나 공개 허용 목록(`/healthz`, `/readyz`, `/auth/login`)에 있는지 확인한다. viewer 토큰으로 GET이 아닌 모든 경로를 호출하면 403. |
| `backend/tests/architecture/test_module_boundaries.py` | `subprocess`, `socket`, `requests`는 허용된 모듈에서만 import 가능. 서비스 계층은 `psoc.api`를 import하지 않음. 레거시 소스 스캔 패턴을 이식한다. |
| `scripts/backup.sh` | 컨테이너 안에서 `pg_dump` → `deploy/backups/` (Git 제외, 권한 `600`) |
| `docs/deployment/phase1-runbook.md` | 비밀 생성, 기동, 마이그레이션, admin 생성, 백업·복구, 정지·초기화 (한국어) |
| `docs/PHASE1-REPORT.md` | 실행한 테스트와 결과, 남은 위험, 다음 Phase 제안 (한국어) |

**4. 데이터베이스 변경**
`settings` 테이블 (ERD §3.1). 설정 변경은 감사 로그에 남는다.

**5. API 변경**
`GET /readyz`, `GET/PATCH /api/v1/settings` (admin), `GET /api/v1/system/status` (viewer).

**6. 테스트 전략**
- 구조 검사 테스트 (경로-역할 행렬, 모듈 경계, compose 정책) — 이후 Phase마다 자동으로 새 코드에 적용된다.
- 미들웨어 테스트: 헤더가 붙는지, 본문 제한을 넘으면 413인지.
- settings에서 `live`로 바꾸면 거부되고 그 거부가 감사 로그에 남는지.
- **Phase 1 인수 시나리오 스크립트** (처음부터 끝까지):
  1. 비밀 생성
  2. 스택 기동
  3. 마이그레이션
  4. admin 생성
  5. 로그인
  6. 토큰 발급
  7. 감사 검증 성공
  8. 테스트 DB에서 감사 행 변조
  9. 검증 실패 확인
  10. 백업·복구

**7. 보안 검증 항목**
- 위협 모델 남용 사례 8(viewer의 GET 외 경로 → 전부 403)과 9(감사 행 변조 탐지)를 자동 테스트로 통과한다.
- `/readyz`, `/healthz`, 오류 응답이 버전, 스택, DB 정보를 드러내지 않는다.
- 백업 파일 권한이 제한되고 Git에서 제외된다.
- SOAR 실행 모드를 `live`로 바꿀 수 없다.

**8. 완료 조건·승인 기준 (= Phase 1 전체 인수 기준)**
1. `scripts/ci.sh`가 컨테이너 안에서 통과한다 (단위 + 구조 테스트).
2. 통합 테스트가 테스트 DB에서 통과한다.
3. 인수 시나리오 스크립트의 모든 단계가 성공한다.
4. 호스트에는 Python 패키지가 설치되지 않았고, 레거시 디렉터리는 바뀌지 않았다.
5. `PHASE1-REPORT.md`에 실행한 것, 실행하지 않은 것, 실패와 남은 위험이 사실대로 기록되어 있다.
6. 소유자가 보고서를 검토하고 Phase 1 완료를 승인한다.

**9. 예상 기술적 위험**
- 경로-역할 행렬 테스트는 FastAPI 의존성 구조를 들여다봐야 해서 구현이 까다로울 수 있다. 경로마다 명시적인 메타데이터(태그)를 붙이는 방식으로 단순화할 수 있다.
- 실제 DB를 쓰는 통합 테스트는 느리고 불안정(flaky)할 수 있다. 테스트마다 트랜잭션을 롤백하는 격리 방식을 쓴다.
- 범위가 커질(scope creep) 위험이 있다. Phase 1에 없는 기능(예: UI)은 넣지 않는다.

---

## 3. 의존성 계획 (Phase 1에서 실제로 추가하는 것)

| 구분 | 패키지 | 용도 |
|---|---|---|
| 런타임 | fastapi, uvicorn, pydantic (v2), pydantic-settings, sqlalchemy (2.x), alembic, psycopg (3, binary), argon2-cffi | API, 설정, DB, 마이그레이션, 비밀번호 해시 |
| 개발 | pytest, httpx (TestClient), ruff, mypy, pip-tools, pip-audit | 테스트, 린트, 타입 검사, lock 생성, 취약점 감사 |
| 이미지 | `python:3.12.x-slim-bookworm`, `postgres:16.x` | 다이제스트로 고정 |

**Phase 1에서 추가하지 않는 것:** redis-py (C-2), PyYAML (Phase 2 이후, compose 정책 테스트에 필요하면 dev 의존성으로만), requests (Phase 5 lab), cryptography (Phase 10).

정확한 버전은 1a에서 정하며, 고정 시점 기준으로 최소 2주 이상 지난 버전을 쓴다.

---

## 4. 결정이 필요한 질문

아래 "결정" 열은 2026-11-17 소유자와의 대화에서 정한 **대화상 결정**이다. 이 계획 전체의 승인이나 ADR 승인을 뜻하지 않는다. 정식 기록은 "기록 위치" 열의 문서로 한다. ADR은 1b에서 만들고 그때 승인을 받는다.

| ID | 질문 | 권고 (원래) | 결정 (대화상 결정, 2026-11-17) | 기록 위치 |
|---|---|---|---|---|
| **P1-Q1** | TLS를 Phase 2c로 미루고, Phase 1은 127.0.0.1 HTTP로만 운영할까? (C-1) | 예. "TLS 없이 외부 바인딩 금지"를 설정 검증으로 강제한다. | 예. Phase 1은 localhost HTTP, TLS는 **2c**. `Secure` 쿠키 동작(UQ-05)과 localhost 바인딩(UQ-01) 검증이 필요하다. | ADR-0022 (예정) |
| **P1-Q2** | Redis 도입을 Phase 2d로 미룰까? (C-2) | 예 | 예. Phase 1은 PostgreSQL 중심. 2c는 Redis 없이 PostgreSQL에 원본 배치와 `raw_batches`를 기록하고, 2d에서 Redis Streams를 도입한다 (Redis 결정 B). | ADR-0004 갱신, ADR-0025 (예정) |
| **P1-Q3** | 1e(감사)와 1f(인증)의 순서를 바꿀까? (C-3) | 예 | 예. 감사 기반을 인증보다 먼저 만든다. | 이 계획 §1, 로드맵 Phase 1 |
| **P1-Q4** | 의존성 설치와 테스트를 컨테이너 안에서만 할까? 호스트에는 아무것도 설치하지 않는다. (C-7) | 예 | 예. 컨테이너 전용 개발 환경. 호스트 Python 환경은 건드리지 않는다. | ADR-0023 (예정), CLAUDE.md §7.2 |
| **P1-Q5** | 동기 SQLAlchemy 2 + psycopg 3을 쓸까? (C-9) | 예 | 예 | ADR-0021 (예정) |
| **P1-Q6** | Git 커밋 정책: 각 세부 단계를 검토·승인한 뒤 그 단계를 하나의 커밋으로 남길까, 아니면 커밋은 소유자가 직접 할까? | 단계 승인 후 커밋 (브랜치 `phase1`, 메시지는 한국어 요약 + 영어 기술 용어) | `main` + feature branch. `main`에서 만든 브랜치에서 작업하고 단계 승인 후 커밋한다. push와 병합은 승인 후. | 이 계획 §1, CLAUDE.md §7.2 |
| **P1-Q7** | §1.1의 실행 항목 E-1~E-5를 승인하는가? | 승인 필요 | 위험도 기반 승인 정책(낮음·중간·높음·파괴적)을 쓴다. E-1~E-5와 그 밖의 작업은 §1.1의 매핑을 따른다. | 이 계획 §1.1, CLAUDE.md §7.2 |
