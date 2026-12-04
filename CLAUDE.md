# PSOC - Personal Security Operations Center

## 1. Project Overview
PSOC is a modular personal security operations platform.
It integrates endpoint monitoring, network detection,
malware analysis, threat intelligence, incident management,
and controlled SOAR response.

## 2. Workspace Rules
- All new PSOC files must be created inside this directory.
- ../legacy-suricata/ is strictly read-only.
- ../references/ is reference-only.
- Never modify, move, or delete legacy project files.
- Do not copy legacy files into the new implementation
  without first documenting their purpose and dependencies.

## 3. Architecture
- Backend: Python, FastAPI, Pydantic, SQLAlchemy
- Frontend: React, TypeScript
- Database: PostgreSQL
- Queue: Redis Streams
- Search: OpenSearch (later phase)
- Object Storage: MinIO (later phase)
- Collector: Go (later phase)
- Deployment: Docker Compose

Avoid unnecessary technologies and premature complexity.

## 4. Security Requirements
- Never execute unknown binaries or malware samples.
- Never execute malware on the host or ordinary containers.
- Treat all uploaded files and external analysis results as untrusted.
- Do not upload private files to external services without approval.
- Never expose secrets, API keys, or credentials.
- Do not change firewall, routing, or host network settings
  without explicit approval.
- Do not execute privileged commands without approval.
- SOAR destructive actions require explicit human approval.
- Preserve evidence provenance and audit records.

## 5. Development Rules
- Use small, independently testable implementation steps.
- Add tests for new functionality.
- Document architecture decisions in docs/adr/.
- Use UTC timestamps.
- Validate all external input.
- Preserve raw event references.
- Distinguish observed evidence from inferred conclusions.

## 6. Legacy Suricata Integration
The legacy project is located at ../legacy-suricata/.

Inspect and evaluate:
- src/secsim/
- lab/suricata/
- scenarios/
- response_policies/
- tests/
- docs/

Do not assume every legacy component should be reused.
Provide a reuse assessment before implementation.

## 7. Workflow

### 7.1 Phase 0 (설계 승인 완료, 2026-11-17)
아래 규칙은 Phase 0 동안 적용했다. Phase 1 세부 계획이 승인되기 전까지는
이 규칙이 계속 적용된다 (§7.2는 그 승인 뒤에 효력이 생긴다).
예외: §7.3 MVP 범위 안의 작업에는 §7.3이 우선한다.
- Start with Phase 0: repository analysis and architecture planning.
- Do not implement application features during Phase 0.
- Do not install packages or modify host configuration.
- Do not start Docker services or VMware VMs.
- Produce documentation and a development roadmap.
- Stop after Phase 0 and wait for explicit approval.

### 7.2 Phase 1 이후 실행 범위
상태: P1-Q6·P1-Q7 대화상 결정(2026-11-17)을 반영한 규칙이다.
Phase 1 세부 계획(`docs/design/phase1-plan.md`)이 승인되어야 효력이 생긴다.
단, MVP 작업(§7.3)에는 2026-12-04부터 이 절의 규칙을 적용한다.

- 실행 승인은 P1-Q7 위험도 기반 정책을 따른다.
  작업별 위험도 매핑은 `docs/design/phase1-plan.md` §1.1에 둔다.
  - 낮은 위험: 사전 정의된 범위 안에서 자율 수행하고 보고에 기록한다.
  - 중간 위험: 개발 단계(1a~1g)를 시작할 때 일괄 승인을 받는다.
  - 높은 위험: 목적과 영향을 설명하고 승인을 요청한다.
  - 파괴적 작업: 매번 별도의 명시적 승인을 받는다.
- 다음은 위험도와 관계없이 고정 규칙이다.
  - 기존 컨테이너와 볼륨을 삭제하지 않는다
    (과거 WSL 내부 Docker Engine 데이터 `/var/lib/docker` 포함).
  - 데이터 삭제와 초기화는 별도 승인을 받는다.
  - `../legacy-suricata/` 변경은 별도 승인을 받는다 (§2의 읽기 전용 규칙은 그대로 유지).
- Docker 엔진: PSOC는 Docker Desktop 엔진 하나만 쓴다 (Q-19, ADR-0024 제안).
  Docker 명령을 실행하기 전에 `docker info --format '{{.Name}}'` 결과가
  `docker-desktop`인지 확인한다. 다르면 중단하고 보고한다.
  WSL 안의 Docker CE 패키지와 systemd는 건드리지 않는다.
- 호스트 Python에는 패키지를 설치하지 않는다. 의존성 설치와 테스트는
  컨테이너 안에서만 한다 (P1-Q4, ADR-0023 예정).
- `docker` 그룹 권한은 사실상 root 권한이다. 승인 범위 밖의 Docker 명령은
  §4의 privileged command로 취급한다.
- Git (P1-Q6): `main`에 직접 커밋하지 않는다. 작업은 `main`에서 만든
  feature branch에서 하고, 단계 검토·승인 뒤 커밋한다. push와 `main` 병합은
  소유자 승인 후에만 한다. 로컬 commit(중간)과 원격 push(높음)는 위험도가
  다르다. Git·비밀 파일 작업의 위험도는 `docs/design/phase1-plan.md` §1.1을 따른다.
- 비밀 파일을 Git 추적 대상에 넣지 않는다 (§4).

### 7.3 MVP 수직 슬라이스 (승인 2026-12-04, ADR-0026)
Phase 1(1a~1g)보다 먼저 MVP를 만든다. 계획은 `docs/design/mvp-plan.md`에 둔다.
Phase 1 계획은 폐기하지 않고 MVP 뒤로 보류한다.

- MVP 작업은 Phase 1 계획 승인 여부와 관계없이 `mvp-plan.md` 범위 안에서 진행한다.
  §7.1의 Phase 0 제약은 이 범위 안에서 풀린다.
- 실행 승인은 §7.2의 위험도 정책과 고정 규칙을 그대로 따른다.
  단계 단위는 1a~1g 대신 M0~M6이다. 작업별 위험도는 `mvp-plan.md` §7에 둔다.
- 커밋 메시지, 코드, README 어디에도 AI 관련 표시(Co-Authored-By 등)를 넣지 않는다.
- 커밋과 push는 소유자가 확인한 뒤에만 한다.
- 각 단계(M0~M6)가 끝나면 무엇을 만들었고 어떻게 확인했는지 짧게 보고한다.
- 확인하지 않은 수치·기능은 README에 쓰지 않는다. 안 된 것은 "계획"으로 적는다.
- 샘플 트래픽은 직접 생성한 합성 pcap만 쓴다. 주소는 RFC 1918·RFC 5737,
  도메인은 RFC 2606 예약 이름만 쓴다.

## Language Policy
PSOC 프로젝트와 관련된 모든 소통은 한국어를 기본으로 한다.
이 지침은 Phase 0을 포함한 PSOC의 모든 개발 단계에 적용한다.

- 모든 설명, 답변, 질문, 진행 상황 보고는 한국어로 작성한다.
- 모든 프로젝트 문서와 개발 보고서(docs/, ADR, Phase 보고서 등)는 한국어로 작성한다.
- 프로그래밍 언어, API, 라이브러리, 기술 용어, 코드 식별자는 영어 원문을 유지한다.
- 코드 주석은 가능하면 한국어로 작성한다.
- 기술적인 설명은 한국어로 쉽게 풀어서 설명하고,
  필요한 경우 영어 기술 용어를 괄호로 병기한다. (예: 멱등성(idempotency))
- 사용자가 명시적으로 요청하지 않는 한 영어로 답변하지 않는다.
