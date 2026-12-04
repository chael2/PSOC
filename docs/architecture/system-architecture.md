# PSOC 시스템 아키텍처

상태: Phase 0 제안, 개정 3 (한국어판, 2026-11-17). 개정 2에서 소유자의 프로젝트 배경 설명을 반영했다(다중 환경, 엔드포인트 모니터링, Zeek, Sigma, capa, CAPE, ATT&CK). 아직 승인되지 않았다. 결정은 승인을 받고 `docs/adr/`에 ADR로 기록된 뒤에야 확정된다.

승인 범위 (2026-11-17): Phase 0 승인 결과(`../PHASE0-REPORT.md` §9)에 따라 ADR-0015, 0016, 0017, 0019와 레거시 재사용 방향, 로드맵 순서는 승인되었다. 이 문서의 나머지 결정은 ADR 승인(Phase 1b) 전까지 제안 상태다. 개정 3.1 (2026-11-17)에서 T01 환경 점검 결과와 Phase 1 대화상 결정(P1-Q1~Q7, Redis 결정 B)을 반영했다.

태그: **[F]** `psoc/CLAUDE.md` 또는 소유자 지시로 고정 · **[V]** 검증된 사실 · **[T01]** 2026-11-17 데스크톱 WSL 환경 점검에서 확인 · **[R]** 권고 · **[A]** 가정(검증 필요) · **[Q]** 미해결 질문 (ID는 `../PHASE0-REPORT.md` 참조)

---

## 1. 목표, 우선순위, 비목표

### 소유자가 정한 우선순위 [F]
1. 올바른 아키텍처 2. 설계 단계부터의 보안(security by design) 3. 유지보수성 4. 테스트 가능성 5. 신뢰할 수 있는 이벤트 처리 6. 증거 추적성 7. 실용적인 사용성 8. 확장성

### 목표
- **[F]** 네트워크 모니터링(Suricata, Zeek), Windows 엔드포인트 모니터링(Sysmon, Event Log), 악성코드 분석(정적 분석, CAPE를 통한 동적 분석), 위협 인텔리전스(IOC, 평판, ATT&CK), 탐지·상관분석(Suricata, Sigma, YARA, IOC, 교차 소스), 인시던트 관리, 승인·롤백을 갖춘 SOAR를 하나로 통합한 플랫폼.
- **[F]** 데모용에 그치지 않고 소유자의 *실제* 개인 환경에서 쓸모가 있어야 한다.
- **[F]** 포트폴리오 수준의 품질: 명확한 모듈 경계, ADR, 테스트, 위협 모델.
- **[F]** 레거시 Suricata 탐지·대응 프로젝트를 네트워크 보안과 SOAR 기능의 **기반**으로 삼는다(§9).

### 비목표
- **[F]** 필요성이 입증되기 전에는 마이크로서비스, Kafka 같은 복잡한 인프라를 도입하지 않는다.
- **[R]** 멀티테넌시와 고가용성(HA)은 다루지 않는다. OpenSearch 도입이 정당화되기 전까지 자체 쿼리 언어도 만들지 않는다.
- **[F]** 악성코드는 Windows 호스트, WSL2, 일반 컨테이너 어디에서도 실행하지 않는다. 격리된 일회용 샌드박스 VM에서만 실행한다.

---

## 2. 물리·가상 환경

### 2.1 보유 환경 (소유자 제공 [F])
Windows 11 · WSL2 Ubuntu · RAM 32 GB · SSD 1 TB 이상 · Docker Desktop · VMware Workstation · VirtualBox · VS Code · Claude Code CLI

**실측 [T01]:**
- Windows 11 Home, RAM 31.9 GB, 논리 CPU 12개.
- WSL2: Ubuntu 22.04 (`Ubuntu-22.04`), Python 3.10.12. 같은 WSL2 VM에 `kali-linux`, `docker-desktop` 배포판도 있다.
- WSL2 VM 메모리 약 15 GiB, swap 4 GiB, 디스크 여유 약 949 GB. `%UserProfile%\.wslconfig` 파일은 없다. **[A]** 15 GiB는 WSL 기본 한도(호스트 RAM의 약 50%)가 적용된 값으로 본다.
- Docker Desktop 4.99.0 (Engine 29.9.3, Compose 5.7.0, WSL2 백엔드). WSL Integration 대상은 `Ubuntu-22.04` 하나다 (`kali-linux`는 2026-11-17에 해제). Docker Desktop `AutoStart`는 꺼져 있다.
- WSL 안에는 Docker CE 패키지도 설치되어 있지만 실행되지 않는다. PSOC 엔진은 Docker Desktop이다 (ADR-0024 제안, 위협 모델 TB-15).

### 2.2 PSOC 구성 요소 배치 [R]

| 환경 | 실행 요소 | 비고 |
|---|---|---|
| **Windows 11 호스트** | 브라우저(PSOC UI) · Sysmon (소유자가 관리자 권한으로 설치) · **PSOC Windows 에이전트**(Go, 나중에)가 Sysmon과 Event Log를 읽음 | 에이전트는 **읽기 전용**으로 시작한다. 대응 기능은 별도 승인을 받은 뒤 후반 Phase에서만 추가한다 (§6, 위협 모델). |
| **WSL2 Ubuntu + Docker Desktop** | **PSOC 코어**: `api`, `ingest-api`, 워커, PostgreSQL, Redis(Phase 2d부터), 프런트엔드. 나중에 OpenSearch, MinIO. · 선택: 검증 실습 환경(레거시 이식) · 개발 도구 | 코어는 Docker Desktop(WSL2 백엔드) 엔진 하나에서만 실행한다. WSL 내부 Docker CE 엔진은 쓰지 않는다 (ADR-0024 제안). |
| **Linux Security VM** (VMware) | Suricata, Zeek, 로컬 pcap 링 버퍼, **PSOC 센서 전송기(shipper)** | EVE와 Zeek JSON을 TLS로 PSOC에 보낸다. pcap은 VM에 남기고 위치만 참조한다. |
| **CAPE 샌드박스** (격리된 VM 환경) | CAPE 호스트와 일회용 분석 게스트 | PSOC는 전용 관리 네트워크의 CAPE REST API로**만** 접근한다. 게스트는 LAN, 호스트, 인터넷으로 가는 경로가 없다. |

**[R] 코어를 Security VM이 아니라 Docker Desktop에 두는 이유:** 개발 환경과 실행 환경이 같아지고(Compose 파일 하나), 센서 VM은 작고 교체하기 쉽게 유지되며, 탐지 데이터가 적대적 트래픽을 직접 다루는 장비와 분리된다. 대가도 있다. 코어는 Windows가 켜져 있고 **Docker Desktop이 실행 중일 때만** 동작하며 (`AutoStart`가 꺼져 있다 [T01]), Security VM이 VMware host-only 네트워크를 거쳐 코어에 접근해야 한다(§2.4).

### 2.3 네트워크 가시성: 가장 큰 미해결 제약

VMware VM 안의 Suricata/Zeek 센서는 자신의 가상 NIC로 들어오는 패킷만 본다. **[A]** 그래서 기본 상태에서는 Windows 호스트 자신의 트래픽이나 다른 LAN 기기의 트래픽을 보지 못한다.
- VMware NAT 또는 host-only 모드에서는 VM 자신과 같은 VMnet에 있는 다른 VM의 트래픽만 보인다.
- Wi-Fi 위의 브리지(bridged) 모드에서는 다른 단말의 트래픽을 무차별 모드(promiscuous)로 캡처하기가 일반적으로 불가능하다. 유선 이더넷이라면 스위치에 따라 달라진다.

센서가 무엇을 모니터링할지에 대한 선택지 (**[Q] Q-1**, 소유자가 결정):

| 옵션 | 보이는 범위 | 비용·위험 |
|---|---|---|
| **A. VM·실습 환경 구간만** | 실습 환경, (센서를 거치도록 했다면) 샌드박스 외부 통신, VM 자체 | 호스트 변경 없음. "실제 환경" 가치는 가장 낮음. |
| **B. 센서를 특정 VM·구간의 인라인 게이트웨이로 사용** | 센서를 경유하도록 한 VM들의 모든 트래픽 | VM 네트워크 재구성. Windows 호스트 변경 없음. |
| **C. Windows 호스트에서 캡처해 센서로 전송** (Npcap/pktmon → pcap → `suricata -r`/`zeek -r`) | Windows 호스트 트래픽 (준실시간 또는 일괄) | 호스트에 캡처 도구 필요 (승인 항목). 호스트 개인정보 노출 증가. |
| **D. 관리형 스위치·라우터의 미러(SPAN) 포트** | 홈 LAN 전체 | 하드웨어 지원 필요. 호스트 변경 없음. |
| **E. Windows 호스트 트래픽을 센서 VM 경유로 라우팅** | 호스트의 모든 트래픽 | **호스트 라우팅을 바꾼다. 명시적 승인 필수 [F]. 자기 자신의 네트워크를 끊을 위험(self-DoS)이 가장 크다.** |

**[R]** 지금은 **A**를 기준으로 만든다. 수집 설계는 모든 옵션에서 똑같고, 바뀌는 것은 센서가 받는 입력뿐이다. 코어가 동작하면 C나 D를 다시 검토한다. E는 별도 설계 리뷰 없이는 진행하지 않는다.

**[F] 소유자 결정 (Q-1, 2026-11-17):** 실험용 가상 네트워크(옵션 A)와 자체 엔드포인트 이벤트 수집을 중심으로 시작한다. 초기에는 **필요할 때만 켜는 방식(on-demand)**으로 운영하고, 가정용 LAN 전체 모니터링은 나중에 확장한다. on-demand 운영이 설계에 주는 영향은 §11.5에 정리했다.

이 제약 때문에 **Windows 엔드포인트 텔레메트리(Sysmon EID 3, EID 22)가 호스트 네트워크 활동을 보는 PSOC의 주된 수단**이 된다. 그래서 엔드포인트 모듈이 "실제 환경" 목표의 중심이 되고, 로드맵에서 엔드포인트를 개정 1보다 앞당겼다.

### 2.4 네트워크 경로 [R]

```
Windows 호스트
 ├─ 브라우저 ──────────────▶ 127.0.0.1:8443  (ui-api 리스너, TLS)         ──┐
 ├─ PSOC Windows 에이전트 ─▶ 127.0.0.1:8444  (ingest 리스너, TLS+토큰)     ──┤ Docker Desktop
 │                                                                         │ (WSL2 백엔드)
 └─ VMnet1 host-only 어댑터 (예: 192.168.x.1)                               │ PSOC 코어
       ▲   이 IP에는 ingest 리스너(8444)만 게시                              ──┘
       │ TLS + 소스 전용 토큰 (나중에 mTLS)
 Linux Security VM (VMnet1 관리 NIC, 감시 대상 구간의 캡처 NIC)
       └─ 센서 전송기 ──▶ 192.168.x.1:8444 /api/v1/ingest/*

 PSOC worker:analysis ──▶ 전용 host-only 관리 네트워크(VMnetN)의 CAPE REST API
                          CAPE 게스트: 별도 격리 구간, 호스트·LAN·인터넷으로 가는 경로 없음
```

- **같은 앱에서 리스너 두 개 [R]:** `ui-api`(ingest를 뺀 모든 라우터, 127.0.0.1에만 바인딩)와 `ingest-api`(수집·에이전트 라우터만, 127.0.0.1과 VMnet1 호스트 IP에 바인딩). VM이 장악되더라도 수집 표면 외에는 닿을 수 없다.
- **[A]** 이 장비에서 두 가지를 검증해야 한다. Docker Desktop이 특정 Windows 호스트 IP(VMnet1 주소)에만 포트를 게시할 수 있는지, 그리고 컨테이너에서 CAPE 관리 IP에 접근할 수 있는지다. 이것이 사전 검증 항목이다(로드맵의 F-check).
- **[F]** VMnet1에서 8444 포트로 들어오는 연결을 허용하는 Windows 방화벽 규칙이 필요하다면, 그것은 호스트 네트워크 변경이므로 사전에 명시적 승인을 받는다.

### 2.5 리소스 예산 (32 GB) [A, 추정치이며 측정 필요]

| 구성 요소 | RAM | 실행 시점 |
|---|---|---|
| Windows 11 + 데스크톱 앱 | 6~8 GB | 항상 |
| WSL2/Docker Desktop: PSOC 코어 (Postgres, Redis, api 2개, 워커 약 5개, 프런트엔드) | 2.5~4 GB | 항상 |
| OpenSearch 단일 노드 (힙 1 GB, 나중에) | 2~3 GB | 필요성이 입증될 때 |
| Linux Security VM (Suricata + Zeek, vCPU 2~4) | 3~4 GB | "monitoring" 프로필 |
| 검증 실습 환경 (DVWA, MariaDB, attacker, Suricata) | 약 1.5 GB | "lab" 프로필에서만 |
| CAPE 호스트 + Windows 게스트 1개 | 8~10 GB | "analysis" 프로필에서만 |

전부 동시에 실행하면 약 24~31 GB로 32 GB에 너무 가깝다. **[R] 운영 프로필:**
- **daily** = 코어 + Security VM + 에이전트 (약 13~16 GB)
- **lab** = daily + 검증 실습 환경
- **analysis** = 코어 + CAPE (Security VM은 필요하면 일시 정지)

또한 소유자가 `.wslconfig`에 메모리·CPU 상한을 설정해야 한다. 이는 호스트 설정 변경이므로 승인이 필요하다 [F].

**[T01] 현재 상태:** `.wslconfig`가 없어 WSL2 VM 메모리는 약 15 GiB다. WSL2 쪽 요소(코어, 검증 실습 환경, OpenSearch)와 Docker Desktop 엔진은 이 한도 하나를 같이 쓴다. VMware VM(Security VM, CAPE)은 이 한도 밖에서 Windows 메모리를 쓴다. Phase 1(PostgreSQL + `ui-api`)에는 충분하다고 평가한다. Phase 2 이후 고부하 작업 전에 사전 검증 F3에서 다시 측정한다.

### 2.6 CAPE를 위한 가상화 제약 [A, 매우 중요, 반드시 검증]
WSL2와 Docker Desktop은 Windows 하이퍼바이저 플랫폼(Hyper-V)이 필요하다. Hyper-V가 켜져 있으면 VMware Workstation은 Hyper-V 위에서 동작한다. **[A]** 이 모드에서 VMware는 일반적으로 게스트에 VT-x/AMD-V를 노출하는 중첩 가상화를 **지원하지 않는다**. CAPE의 권장 구성은 Linux 호스트가 **KVM** 게스트를 실행하는 방식이라서, CAPE 호스트 자체가 VM이면 중첩 가상화가 필요하다.

결과와 선택지 (**[Q] Q-4**):
1. 중첩 KVM을 쓰는 CAPE 호스트 VM. Hyper-V가 켜져 있으면 **사실상 불가능할 가능성이 높다**.
2. CAPE 호스트용 전용 물리 장비. 가장 깔끔하게 격리된다.
3. 분석할 때만 Hyper-V를 끈다. 분석하는 동안 WSL2와 Docker Desktop을 쓸 수 없어 운영이 번거롭다.
4. KVM이 아닌 machinery로 VMware나 VirtualBox 게스트를 제어하는 CAPE. **[A]** Hyper-V 환경에서 가능한지 검증되지 않았고 토폴로지가 특이하다.

**[F] 소유자 결정 (Q-4, 2026-11-17):** VMware 기반의 별도 격리 샌드박스 환경을 쓴다. 동적 분석은 정적 분석과 기본 시스템이 안정된 뒤에 구현한다. **[A]** 위의 중첩 가상화 문제는 VMware를 쓰기로 한 결정만으로는 해결되지 않는다. CAPE를 VMware 위에서 어떤 구조로 돌릴지는 여전히 F5에서 검증해야 한다. 또한 샘플이 소유자의 주 PC 하이퍼바이저 위에서 실행되므로, 별도 물리 장비보다 격리 강도가 낮다는 잔여 위험을 받아들여야 한다 (위협 모델 T34, T36).

**[R]** 동적 분석은 로드맵 마지막에 두고, 전용 사전 검증(spike)을 먼저 한다. 정적 분석(해시, PE/ELF, 문자열, 엔트로피, YARA, capa)은 가상화가 필요 없어 독립적으로 만들 수 있다. **어떤 경우에도 샘플을 다른 곳에서 실행하는 방식으로 대체하지 않는다** [F].

---

## 3. 아키텍처 스타일

**[R] 모듈형 모놀리스 + 워커** (소유자 선호 [F]). Python 패키지 `psoc` 하나, 이미지 하나로 여러 역할의 프로세스를 띄운다.

| 프로세스 | 역할 |
|---|---|
| `ui-api` | UI와 분석가용 REST API |
| `ingest-api` | 센서·에이전트용 수집 엔드포인트 (제한된 라우터 세트) |
| `worker:normalize` | 원본(raw) → Common Event |
| `worker:detect` | Suricata/Zeek 경보 전달, Sigma, IOC 매칭, 상관분석 |
| `worker:enrich` | 로컬 위협 인텔리전스, 승인된 외부 조회, ATT&CK 매핑 |
| `worker:analysis` | **네트워크가 차단된 강화 컨테이너**에서 정적 분석 |
| `worker:sandbox` | CAPE 제출과 결과 폴링 (나중에) |
| `worker:soar` | 승인된 조치 요청 실행 (기본값 dry-run) |
| `worker:scheduler` | 보존 기간 정리, 상태 점검, 카나리, 파티션 관리 |

코어 밖의 원격 구성 요소는 Security VM의 **센서 전송기**(Python)와 **Windows 에이전트**(Go) 두 개다. 둘 다 얇게 만든다. 데이터를 보내기만 하고 탐지 판단은 하지 않는다.

---

## 4. 논리 아키텍처

```
            ┌──────────────── 데이터 소스 ─────────────┐
            │ Suricata EVE · Zeek JSON (Security VM)  │
            │ Sysmon · Win Event Log (Windows 에이전트)│
            │ 실습 환경 센서 (검증 실습 환경)            │
            │ 업로드 파일 · CAPE 보고서 · TI 피드        │
            └───────────────┬─────────────────────────┘
                            ▼
  ingest-api ──▶ 원본 저장소 (변경 불가, 해시 배치) ──▶ psoc.events.raw
                                                              │
  (2c: 원본 배치와 raw_batches를 PostgreSQL에 기록. 2d부터: Redis Streams 신호, ADR-0025)
                              worker:normalize ──▶ Common Event v1 ──▶ PostgreSQL events (나중에 OpenSearch)
                                                              │
                                                psoc.events.normalized
                         ┌────────────────────┬──────────────┴───────────┐
                         ▼                    ▼                          ▼
              worker:detect           worker:enrich                파생 인덱스
              Suricata/Zeek 경보       IOC 목격(sighting)            프로세스 트리, 호스트 인벤토리,
              Sigma (엔드포인트)        평판 조회 (승인 시)            관측값(observable)
              IOC 매칭, 상관분석        ATT&CK 매핑
                         │
                         ▼
                 경보 (observed | inferred) ──▶ 인시던트 (finding: observed | inferred)
                                                      │
                                     SOAR: playbook → ActionRequest → 승인 → 실행기
                                                      │                    (기본값 dry-run)
  샘플 ──▶ 증거 저장소 (격리 보관) ──▶ 정적 분석 ──▶ (승인 시) CAPE ──▶ IOC (inferred)
                                                      │
                                        감사 로그 (해시 체인) ◀── 보안 관련 모든 행위
```

---

## 5. 런타임 구성 요소

| 구성 요소 | 기술 | 도입 Phase (로드맵) |
|---|---|---|
| `ui-api`, `ingest-api` | FastAPI, Pydantic v2, SQLAlchemy 2, Alembic [F] | 1 / 2 |
| 워커 | Python, Redis Streams 소비자(consumer) | 2d 이후 |
| PostgreSQL | 16.x [A: Phase 1에서 고정]. 수집 정합성의 기준 (ADR-0025) | 1 |
| Redis | 7.x, Streams, AOF, ACL 사용자. 신호 전달 계층 (ADR-0025) | 2d (P1-Q2, Redis 결정 B) |
| 프런트엔드 | React + TypeScript + Tailwind CSS [F], Vite [R] | 4 |
| 센서 전송기 | Python (커넥터 코드 재사용). 나중에 Go 에이전트로 대체 가능. | 2 |
| Security VM | Ubuntu LTS [A], Suricata (레거시와 같은 8.0.x [V]), Zeek [A: 버전 미정] | 5 |
| Windows 에이전트 | Go [F], Windows 서비스, EvtSubscribe 기반 | 6 |
| 정적 분석 | Python: hashlib, `pefile`/`lief`, `pyelftools`, `yara-python`, `flare-capa` [A: 무게 평가 필요] | 9 |
| CAPE | 외부, 격리 | 11 (사전 검증 후) |
| OpenSearch / MinIO | Compose 프로필, 필요성이 입증될 때 도입 [F] | 12 |

---

## 6. 주요 시나리오별 데이터 흐름

### 6.1 네트워크 경보 (Suricata/Zeek)
1. Security VM에서 Suricata나 Zeek가 JSON을 기록한다. 전송기가 저장된 오프셋(offset)부터 파일을 따라 읽는다(tail).
2. 전송기가 소스 전용 토큰과 `Idempotency-Key`를 붙여 NDJSON 배치를 `ingest-api`로 POST한다.
3. `ingest-api`는 원본 배치를 원본 저장소에 먼저 기록하고(줄 단위·배치 단위 sha256), PostgreSQL `raw_batches`에 배치 레코드를 커밋한 뒤 202를 응답한다 (2c, Redis 의존 없음). 2d부터는 커밋 뒤 `raw_ref`를 담은 신호를 `psoc.events.raw`에 발행한다. 신호가 유실되어도 `raw_batches` 기준 대조 작업이 미처리 배치를 다시 찾아낸다 (ADR-0025).
4. `worker:normalize` → Common Event v1 → `events` 테이블 (fingerprint 기준 멱등(idempotent) 저장).
5. `worker:detect`: Suricata 경보 → 경보(`observed`). Zeek `notice` → 경보(`observed`). 상관분석 룰 → 경보(`inferred`).
6. Suricata pcap-log는 VM에 그대로 둔다. PSOC는 **pcap 참조**(센서, 파일, 시간 범위)만 기록하므로, 분석가는 어떤 pcap이 해당 경보 시점을 담고 있는지 알 수 있다. pcap 회수는 나중에 별도 기능으로 명시적으로 추가한다.

### 6.2 엔드포인트 프로세스 활동 (Sysmon)
1. Windows 에이전트가 `Microsoft-Windows-Sysmon/Operational`, `Security`, `System` 채널(선택한 이벤트 ID)을 구독한다. 북마크(bookmark)로 읽은 위치를 기억하고, PSOC가 내려가 있으면 디스크에 버퍼링한다.
2. 127.0.0.1의 `ingest-api`로 전송한다. 정규화할 때 원본 `EventData` 필드를 Sigma용으로 보존한다.
3. 파생 **프로세스 인덱스** (Sysmon EID 1/5 기반): `(host, ProcessGuid)` → 부모, 이미지, 명령줄. 프로세스 트리는 재귀 CTE로 조회한다.
4. `worker:detect`가 원본 Windows 필드명으로 Sigma 룰을 평가한다(부분집합 엔진, 컴포넌트 설계 §7.3).
5. **교차 소스 결합:** Sysmon EID 3(네트워크 연결)에 대해 PSOC가 5-튜플(5-tuple)로 Community ID를 *직접 계산*한다. 그러면 같은 흐름(flow)에 대한 Suricata·Zeek 경보를 그 연결을 연 프로세스와 연결할 수 있다. **[A]** 센서가 NAT 이전의 같은 흐름을 볼 때만 성립하며(§2.3), 결과는 항상 `inferred`로 표시한다.

### 6.3 악성코드 샘플
업로드 (나중에는 에이전트가 수집한 파일도) → 내용 주소 기반(content-addressed) 격리 저장 → 강화 컨테이너에서 정적 분석 작업 → `basis`가 붙은 결과 → 선택: **승인된** CAPE 제출 → CAPE 보고서를 신뢰할 수 없는 데이터로 가져옴 → 행위 기반 finding과 IOC를 `inferred` 지표(`source=cape`)로 저장 → 과거 이벤트에 대해 IOC 매칭 실행.

### 6.4 대응
경보/인시던트 → playbook → ActionRequest → (파괴적 조치라면) step-up 승인, `request_hash`에 묶임 → `worker:soar` → 실행기:
- `dry_run` (기본값, 항상 사용 가능)
- 나중에: `windows_agent` 실행기. PSOC가 **태스크**에 서명하면 에이전트가 가져가서(pull) 서명, 로컬 허용 목록, 만료 시각을 확인한 뒤 실행하고 결과를 보고한다. 타입이 정해진 허용 목록 조치만 가능하다(`PSOC-` 접두사가 붙은 Windows 방화벽 규칙 추가·삭제, 파일 격리 보관, `ProcessGuid` 기준 프로세스 종료). **임의 명령 실행은 절대 없다.**
- 모든 단계가 감사 로그에 남는다. 모든 격리(containment) 조치에는 만료 시각과 롤백이 있다.

---

## 7. 공통 결정 사항 (ADR 제안)

| ADR | 결정 [R] | 기각한 대안 (이유) |
|---|---|---|
| 0001 | 모듈형 모놀리스, 이미지 하나, 역할별 프로세스 | 마이크로서비스 (부담 과다) [F] |
| 0002 | 컨테이너는 Python 3.12. 호스트 Python 3.10.12 [V]는 표준 라이브러리만 쓰는 보조 스크립트(예: 비밀 파일 생성)에만 사용. 호스트 pip는 없으며 [T01] 설치하지 않는다. | 3.10 (타입 기능이 오래됨), 호스트 3.12 설치 (호스트 변경) |
| 0003 | PostgreSQL이 기준 저장소(system of record). 이벤트는 월 단위 파티션. OpenSearch는 데이터량이나 검색 요구가 정당화할 때만. | OpenSearch 우선 도입 (RAM, §2.5) |
| 0004 | Redis Streams, 소비자 그룹(consumer group), 최소 1회 전달(at-least-once), 멱등 소비자, 스트림별 DLQ. **Phase 2d에 도입**한다. 처리 여부의 기준은 Redis가 아니라 PostgreSQL이다 (0025). | Kafka·RabbitMQ (정당화되지 않음) [F] |
| 0005 | 원본 증거는 발행 **전에** 저장. 모든 파생 레코드는 `raw_ref`를 가짐. | PostgreSQL 행에 원본 JSON 저장 |
| 0006 | UUID 키와 수집 멱등성을 위한 결정적(deterministic) `fingerprint` | 자연 키(natural key) |
| 0007 | 모든 곳에서 UTC: `timestamptz`, RFC 3339 `Z` 형식 [F] | — |
| 0008 | UI 세션은 서버 측 쿠키(HttpOnly, Secure, SameSite=Strict). 기계 간 통신은 해시로 저장한 불투명(opaque) 토큰. Argon2id. | JWT (폐기가 어려움) |
| 0009 | RBAC: admin, analyst, viewer, 서비스 주체 sensor, agent, worker | ABAC (시기상조) |
| 0010 | 해시 체인 기반 추가 전용(append-only) 감사 로그 | 외부 WORM 저장소 (나중에) |
| 0011 | SOAR 실행은 전역 기본값 `dry_run`. 승인은 `request_hash`에 묶임. 보호 대상. 만료·롤백 필수. | — |
| 0012 | PSOC 안에서 샘플 실행 금지. 정적 분석은 네트워크 차단 강화 컨테이너에서. 동적 분석은 격리된 CAPE에서만. | 컨테이너 샌드박스 (금지됨) [F] |
| 0013 | Alembic 마이그레이션, `/api/v1`, RFC 9457 오류 형식 | — |
| 0014 | 검증 실습 환경은 별도 Compose 프로젝트로 유지. 실습 센서 출력만 PSOC로 들어옴. | 코어에 통합 |
| 0015 | **별도 `ingest-api` 리스너**: loopback 밖에 노출되는 유일한 표면 | 모든 인터페이스에 리스너 하나 |
| 0016 | 센서·에이전트는 TLS와 소스 전용 토큰으로 **push** (나중에 mTLS) | 코어가 센서에서 pull (VM에 서비스를 열어야 함) |
| 0017 | Sigma: 원본 Windows 필드명 기준으로 지원 부분집합을 프로세스 내에서 평가. 룰 파싱은 pySigma [A: 적합성 확인 필요]. | Sigma를 SQL·OpenSearch 쿼리로 변환 (검색 백엔드가 먼저 필요) |
| 0018 | ATT&CK: ATT&CK STIX 데이터를 버전별로 오프라인 가져와 참조 테이블에 저장. 매핑은 출처와 함께 `inferred`로 기록. | ATT&CK API 실시간 호출 |
| 0019 | Windows 에이전트는 읽기 전용부터. 대응은 **서명된 pull 태스크**, 에이전트 측 허용 목록, 데드맨 스위치로. | push 명령, 범용 "명령 실행" 기능 |
| 0020 | pcap은 센서에 둔다. PSOC는 pcap *참조*를 저장. 복사는 인시던트 단위로 명시적으로. | 모든 pcap 전송 (디스크, 개인정보) |
| 0021 | 동기 SQLAlchemy 2 + psycopg 3 (P1-Q5) | async SQLAlchemy (1인 규모에서 이득 없음, 테스트·디버깅 복잡) |
| 0022 | TLS는 Phase 2c(`ingest-api`)에 도입. Phase 1 `ui-api`는 127.0.0.1 HTTP만. 전제조건: TLS 없이 loopback 밖 바인딩 금지(설정 검증), 1f 전에 `Secure` 쿠키 동작 확인(UQ-05) (P1-Q1) | Phase 1 로컬 CA (Windows 인증서 저장소 변경 필요) |
| 0023 | 컨테이너 전용 개발 환경: 의존성 설치·lock 생성·테스트는 컨테이너 안에서만. 호스트에는 설치하지 않는다 (P1-Q4) | 호스트 venv (호스트 3.10, 환경 오염) |
| 0024 | Docker Desktop 단일 엔진. WSL 내부 Docker CE는 설치된 채 사용하지 않는다. Docker 명령 전에 엔진 이름 `docker-desktop` 확인. systemd는 켜지 않는다. 과거 데이터 `/var/lib/docker`는 보존. WSL Integration 대상은 `Ubuntu-22.04`만 (Q-19, T01) | WSL 내부 Engine 병행 (소켓 경합, 엔진 혼동), 즉시 패키지 제거 (파괴적, 레거시 데이터 손실 위험) |
| 0025 | 수집 정합성의 기준은 PostgreSQL(`raw_batches`의 처리 위치)이다. Redis Streams는 "새 데이터가 왔다"는 신호 전달 계층이다. 2c는 Redis 없이 동작하고, 2d에서 신호와 DB 기준 대조 작업을 함께 도입한다 (P1-Q2, Redis 결정 B, 독립 리뷰 HI-02·AI-05) | Redis를 처리 기준으로 사용 (유실 구간), 2c에서 Redis 도입 (순서 의존) |

**ADR 상태 구분 (2026-11-17).** 위 표는 결정 내용이고, 상태는 다음과 같다. `docs/adr/`에는 아직 ADR 파일이 없다. 파일은 Phase 1b에서 만든다.

| 상태 | ADR |
|---|---|
| 승인됨 (PHASE0-REPORT §9.1, 전제조건·제한사항은 §11) | 0015, 0016, 0017, 0019 |
| 결정 기록됨, ADR 승인 대기 (Phase 0 질문 답변) | 0002 (Q-9), 0024의 기본 방향 (Q-19) |
| 대화상 결정, ADR 승인 대기 (Phase 1 질문, `../design/phase1-plan.md` §4) | 0021 (P1-Q5), 0022 (P1-Q1), 0023 (P1-Q4), 0025와 0004의 도입 시점 (P1-Q2, Redis 결정 B) |
| 제안 | 나머지 전부, 0024의 세부 정책 |

---

## 8. 저장소 구조 (제안)

```
psoc/
├── backend/
│   ├── pyproject.toml
│   ├── src/psoc/
│   │   ├── core/ db/ audit/ identity/
│   │   ├── sources/        센서, 에이전트, 자산 등록 및 상태
│   │   ├── ingest/         원본 저장소, 수집 라우터, 스트림 발행자
│   │   ├── events/         Common Event 스키마, normalizers/{suricata,zeek,winlog,sysmon}
│   │   ├── endpoint/       프로세스 인덱스, 호스트 인벤토리, 프로세스 트리 조회
│   │   ├── detection/      passthrough, sigma/, correlation/, 룰 레지스트리
│   │   ├── alerts/ incidents/
│   │   ├── intel/          관측값, 지표, 목격, 보강(enrichment) 어댑터, attack/
│   │   ├── evidence/       아티팩트, 증거 관리 이력(custody), 격리 보관
│   │   ├── analysis/       static/ (hashes, pe, elf, strings, entropy, yara, capa), sandbox/ (cape)
│   │   ├── soar/           playbook, 정책 (레거시 기반), 조치, 승인, executors/
│   │   ├── lab/            레거시 secsim 이식
│   │   ├── api/            앱 팩토리, ui·ingest 라우터 세트
│   │   └── workers/        스트림 프레임워크와 역할별 진입점
│   └── tests/              unit (오프라인, 네트워크 차단) · integration (마커) · fixtures
├── sensor/                 전송기 (Python) + Security VM 설정 템플릿 (suricata.yaml, zeek local.zeek)
├── agent/                  Go Windows 에이전트 (나중에)
├── frontend/               React + TS + Tailwind
├── deploy/                 compose.yaml (프로필: core, lab, search, storage), env.example, secrets/ (gitignore)
├── lab/                    검증 실습 환경 이식본
├── content/                탐지 콘텐츠: suricata/, sigma/, yara/, playbooks/ (버전 관리, 리뷰 대상)
└── docs/
```

모듈 규칙 [R]: 각 모듈은 자기 테이블을 소유한다. 다른 모듈의 데이터는 서비스 함수나 스트림 이벤트로만 접근한다. 외부 연결이나 하위 프로세스(subprocess) 실행은 `soar/executors`, `analysis/sandbox`, `lab`에서만 허용하며, 테스트로 강제한다. 이는 레거시의 "금지된 import" 적합성 테스트(fitness test) 패턴을 따른 것이다 [V].

---

## 9. 레거시 프로젝트가 PSOC의 기반이 되는 방식

| 레거시 자산 [V] | PSOC에서의 역할 |
|---|---|
| Suricata 연동 (EVE 정규화, 화이트리스트 원칙, Community ID) | Suricata 정규화기의 핵심 |
| `local.rules` (SID 9000000~9000050) | 검증 실습 환경의 회귀 룰셋. 카나리는 센서 상태 신호(heartbeat)로 활용. |
| `respond.py` 정책 엔진과 dry-run 불변 조건 | SOAR 정책 평가의 핵심. "…하지 않으면 아무것도 실행되지 않는다"는 원칙을 ADR-0011로 일반화. |
| `client.py`/`targets.py` 강화 기법 | 모든 PSOC 외부 HTTP 클라이언트(TI, CAPE)의 기본 패턴 |
| 검증 실습 환경 (compose, 시나리오, 평가기) | PSOC 자신의 탐지 파이프라인을 처음부터 끝까지 측정 |
| 네트워크 차단 테스트, 소스 스캔 적합성 테스트 | PSOC 테스트 전략 |
| `replay.py` pcap 검증 | pcap 증거 접수 |

자세한 내용은 `../design/legacy-reuse-assessment.md`에 있다.

---

## 10. 품질 속성

| 속성 | 접근 방식 |
|---|---|
| 신뢰할 수 있는 이벤트 처리 | 원본 우선 저장, 멱등성을 갖춘 최소 1회 전달, DLQ, 전송기·에이전트의 디스크 버퍼, 원본 저장소에서 재처리, 스트림 지연(lag)·소스 정지(stale) 경보 |
| 증거 추적성 | 모든 곳의 `raw_ref`, 해시, 증거 관리 이력 이벤트, pcap 참조, 스키마 수준의 `observed`/`inferred` |
| 보안 | 외부 연결 기본 거부, 별도 수집 리스너, 승인 절차, 서명된 에이전트 태스크, 강화 분석 컨테이너, 감사 체인 |
| 테스트 가능성 | 순수 함수인 정규화기와 룰 엔진을 픽스처 묶음(레거시 EVE, 합성 Sysmon XML/JSON, Zeek 로그, Sigma 테스트 케이스)으로 테스트. 네트워크 차단 단위 테스트. |
| 리소스 적합성 | 운영 프로필(§2.5). 무거운 구성 요소는 선택 사항. |

---

## 11. 승인된 ADR의 보안 전제조건과 제한사항 (2026-11-17)

소유자가 ADR-0015, 0016, 0017, 0019를 승인했다. 승인 조건은 "각 결정의 보안상 전제조건과 제한사항을 명확히 기록한다"이다.
- **전제조건**은 해당 기능을 켜기 전에 반드시 충족해야 하는 조건이다. 하나라도 빠지면 그 기능을 활성화하지 않는다.
- **제한사항**은 그 결정을 따르더라도 남는 약점이다.

이 내용은 Phase 1b에서 각 ADR 문서의 "보안 전제조건"과 "제한사항" 절로 옮겨 적는다.

### 11.1 ADR-0015: 별도 수집 리스너 (승인)

**결정.** UI·분석가용 `ui-api`와 센서·에이전트용 `ingest-api`를 별도 프로세스(별도 컨테이너)로 띄운다. loopback(127.0.0.1) 밖에 노출되는 것은 `ingest-api`뿐이다.

보안 전제조건:
1. 두 리스너는 같은 코드베이스를 쓰지만 **라우터 세트가 완전히 분리**된다. `ingest-api`에는 UI·인증·관리 라우터가 마운트되지 않는다. 앱이 노출하는 경로 목록을 검사하는 테스트로 확인한다.
2. **TLS와 소스 토큰 인증이 구현되기 전에는 loopback 밖 바인딩을 금지한다.** 설정 검증에서, loopback이 아닌 주소로 바인딩하는데 TLS가 꺼져 있으면 프로세스가 시작 단계에서 실패하도록 한다.
3. `ingest-api`는 전용 DB 역할(`psoc_ingest`)로 접속한다. 수집에 필요한 테이블(토큰 조회, 체크포인트, 원본 배치, 멱등성 키)에 대한 최소 권한만 가진다.
4. VMnet 노출은 사전 검증 F1(VMnet IP에만 게시되는지, LAN·Wi-Fi에서 접근할 수 없는지)을 통과하고, Windows 방화벽 규칙 변경을 승인받은 뒤에만 한다. 규칙 범위는 VMnet 어댑터와 출발지 서브넷으로 제한한다.
5. 요청 본문 크기 제한, 줄 크기 제한, 토큰별 속도 제한을 둔다.

제한사항:
- 두 리스너는 같은 이미지와 같은 DB를 공유한다. 프로세스 수준의 분리이지 호스트 수준의 분리가 아니다. `ingest-api`가 장악되면 `psoc_ingest` 권한 범위 안의 DB 쓰기와 원본 저장소 쓰기가 가능하다.
- `ingest-api`가 과부하에 걸리면(DoS) 공유하는 DB와 디스크를 통해 UI에도 영향이 간다.
- Docker Desktop의 포트 게시 동작에 의존한다. F1에서 검증하기 전까지 [A]다.

### 11.2 ADR-0016: 센서·에이전트의 push 방식 이벤트 수집 (승인)

**결정.** Security VM의 전송기와 Windows 에이전트가 `ingest-api`로 이벤트를 밀어 넣는다(push). PSOC가 센서에 접속해 가져오는(pull) 방식은 쓰지 않는다.

보안 전제조건:
1. loopback이 아닌 경로는 TLS 필수다 (ADR-0015 전제조건 2와 같다). mTLS는 나중에 추가한다.
2. 수집 토큰은 **소스 하나에 묶이고**, DB에는 해시만 저장한다. `source_id`는 토큰에서 결정하며, 페이로드 내용으로 바꿀 수 없다.
3. **원본 우선 저장:** 원본 배치를 저장한 뒤에만 `202`를 응답한다. 응답 전에 실패하면 송신 측이 다시 보낸다.
4. `Idempotency-Key`와 이벤트 `fingerprint`로 재전송 때문에 중복이 생기지 않게 한다.
5. 송신 측은 PSOC가 꺼져 있는 동안 데이터를 보존해야 한다. 전송기는 디스크 spool을 쓰고, Windows 에이전트는 Event Log 북마크를 쓴다. spool 상한을 넘겨 데이터를 버리면 그 개수를 반드시 보고한다.
6. 토큰 교체(rotation)와 폐기 절차를 문서화하고 감사 로그에 남긴다.

제한사항:
- 송신 측이 장악되면 그 소스 명의로 거짓 이벤트를 넣을 수 있다. 신뢰 수준 표시와 사람의 승인으로 피해를 줄일 수는 있지만 막을 수는 없다 (위협 모델 T9, T28).
- mTLS 전까지 클라이언트 인증은 bearer 토큰 하나에 의존한다. 토큰이 탈취되면 교체하기 전까지 위장이 가능하다.
- on-demand 운영에서는 PSOC가 꺼져 있는 시간만큼 이벤트가 늦게 들어온다. 송신 측 보존 한도를 넘으면 데이터가 유실된다 (§11.5).

### 11.3 ADR-0017: Sigma 부분집합 엔진 (승인)

**결정.** Sigma 룰을 pySigma로 파싱하고, 문서화한 지원 범위만 PSOC 프로세스 안에서 평가한다. 매칭은 원본 Windows 필드명으로 한다.

보안 전제조건:
1. **지원 범위를 문서화**하고, 지원하지 않는 기능을 쓰는 룰은 로드 단계에서 이유와 함께 **거부**한다. 일부만 적용하는 일은 없다.
2. 가져오는 룰마다 **양성·음성 픽스처 테스트**가 있어야 활성화할 수 있다.
3. 정규식(`re` 수정자)에는 입력 길이 제한과 실행 시간 제한을 두거나 RE2 계열 엔진을 쓴다 (위협 모델 T4, T39).
4. 룰별로 평가 시간 예산을 두고, 예산을 반복해서 넘기는 룰은 자동으로 비활성화하고 경보를 낸다.
5. 원본 필드(`attributes.winlog.event_data`)를 손실 없이 보존한다.
6. Phase 6 초기에 짧은 사전 검증으로 pySigma가 이 용도에 맞는지 확인하고, 룰 출처의 라이선스를 검토한다 (Q-17).

제한사항:
- Sigma 전체 의미론을 지원하지 않는다. 예를 들어 Sigma correlation이나 `count()` 같은 집계는 지원하지 않으며, 필요하면 PSOC 상관분석 룰로 대신한다.
- 필드 매핑 계층이 없으므로 Sysmon·Windows Security/System 로그소스 룰만 대상이다.
- 결과는 "PSOC 엔진 기준"이다. 다른 백엔드로 변환한 Sigma와 결과가 다를 수 있으며, 경보는 `inferred`로 표시한다.
- 이벤트 한 건씩 평가하므로, 시간 창(window)이 필요한 탐지는 이 엔진으로 할 수 없다.

### 11.4 ADR-0019: 읽기 전용으로 시작하는 Windows 에이전트 (승인)

**결정.** Windows 에이전트는 Event Log(Sysmon, Security, System) 수집만 하는 읽기 전용으로 시작한다. 대응 기능은 승인 기반 대응, 롤백, 감사 로그가 구현되고 검증된 뒤 단계적으로 추가한다 (Q-7 답변).

보안 전제조건:
1. 읽기 전용 단계(Phase 6)의 바이너리에는 **대응 코드를 컴파일하지 않는다.** 빌드 태그로 제외하고, 산출물에 대응 관련 심볼이 없는지 테스트로 확인한다.
2. 읽기 전용 단계에서는 SYSTEM 권한으로 실행하지 않는다. **가상 서비스 계정**(`NT SERVICE\psoc-agent`)을 `Event Log Readers` 그룹에 넣는 방식을 우선 쓴다. **[A]** Sysmon 채널의 기본 ACL이 이 그룹의 읽기를 허용하는지는 사전 검증 F4에서 확인하고, 허용하지 않으면 채널 ACL 조정(호스트 변경, 승인 필요)을 검토한다.
3. 에이전트 설정 파일은 로컬 관리자만 수정할 수 있도록 ACL을 건다. 수집 토큰은 DPAPI(machine 범위)로 보호해서 저장한다.
4. 등록 토큰은 일회용이고 짧은 시간만 유효하다. 등록할 때 PSOC 서명 공개키를 고정(pin)한다 (나중에 대응 단계에서 쓴다).
5. **자동 업데이트를 하지 않는다.** 자동 업데이트는 원격 코드 실행 통로가 되기 때문이다. 설치와 업데이트는 소유자가 직접 한다.
6. PSOC로는 127.0.0.1의 `ingest-api`에만 연결한다.

제한사항:
- 대응 기능이 없으므로 탐지 후 조치는 수동으로 한다.
- 호스트가 커널 수준에서 장악되면 에이전트와 Sysmon도 믿을 수 없다(이벤트 위조, 중단). heartbeat 누락과 Sysmon 변조 탐지로 일부만 완화할 수 있다 (위협 모델 T31).
- Windows Event Log는 크기 한도를 넘으면 오래된 기록을 덮어쓴다. on-demand 운영에서 PSOC가 오래 꺼져 있으면 수집 전에 로그가 사라질 수 있다. 로그 크기를 늘리는 것은 호스트 설정 변경이다(승인 필요).
- 대응 단계에서는 방화벽 규칙 관리 때문에 더 높은 권한이 필요하다. 그때 권한 분리 구조(예: 별도의 대응 전용 서비스)를 새 ADR로 결정한다.

### 11.5 on-demand 운영(Q-1)이 설계에 주는 영향

PSOC 코어가 항상 켜져 있다는 가정에 기대던 부분을 다음처럼 바꾼다.

| 영역 | 기존 가정 | 변경 [R] |
|---|---|---|
| 에이전트 데이터 보존 | 디스크 spool | Event Log **북마크 기반 따라잡기(catch-up)**를 우선한다. 에이전트는 PSOC가 다시 켜지면 마지막 북마크부터 읽는다. spool은 보조 수단이다. |
| heartbeat 누락 경보 | 5분 동안 heartbeat가 없으면 경보 | "PSOC가 꺼져 있던 시간"과 "에이전트가 멈춘 시간"을 구분한다. PSOC 가동 기록(`platform_uptime`)과 에이전트가 보고한 공백을 비교한 뒤에만 경보를 낸다. |
| SOAR 격리 조치의 만료·자동 롤백 | PSOC 스케줄러가 만료 시각에 롤백 | 만료는 **에이전트 쪽에서 강제**한다. 방화벽 규칙과 함께 만료 시각을 에이전트 로컬에 저장하고, PSOC가 꺼져 있어도 에이전트가 직접 되돌린다. PSOC 스케줄러는 보조 확인만 한다 (Phase 10). |
| 보존 기간 정리, 파티션 관리 | 주기 작업 | 기동할 때 밀린 작업을 따라잡는 방식으로 실행한다. |
| 센서 상태 | 지연(lag)·정지(stale) 경보 | PSOC가 꺼져 있던 구간은 경보 대상에서 뺀다. |
