"""compose.yaml 정책 테스트: 게시하는 포트는 모두 127.0.0.1에만 묶는다 (ADR-0026).

컨테이너 프로세스는 0.0.0.0에 바인딩해야 포트 게시가 동작한다. 그래서 외부 노출 여부는
앱 설정이 아니라 compose의 게시 주소로 통제하고, 이 테스트로 강제한다.
"""

from pathlib import Path

import pytest

COMPOSE = Path("/compose.yaml")


def _published_ports(text: str) -> list[str]:
    ports, in_block, indent = [], False, 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped == "ports:":
            in_block, indent = True, len(line) - len(line.lstrip())
            continue
        if in_block:
            if stripped.startswith("- ") and len(line) - len(line.lstrip()) > indent:
                ports.append(stripped[2:].split("#")[0].strip().strip("\"'"))
            elif stripped and not stripped.startswith("#"):
                in_block = False
    return ports


@pytest.mark.skipif(not COMPOSE.exists(), reason="compose.yaml이 마운트되지 않은 환경")
def test_all_published_ports_bind_loopback():
    ports = _published_ports(COMPOSE.read_text(encoding="utf-8"))
    assert ports, "web 서비스의 포트 게시가 있어야 한다"
    assert all(p.startswith("127.0.0.1:") for p in ports), ports


def test_policy_parser_detects_unsafe_port():
    sample = 'services:\n  web:\n    ports:\n      - "8000:8000"\n    user: x\n'
    assert _published_ports(sample) == ["8000:8000"]
