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
- Start with Phase 0: repository analysis and architecture planning.
- Do not implement application features during Phase 0.
- Do not install packages or modify host configuration.
- Do not start Docker services or VMware VMs.
- Produce documentation and a development roadmap.
- Stop after Phase 0 and wait for explicit approval.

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
