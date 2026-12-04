"""테스트 공통 설정.

네트워크 가드는 레거시 프로젝트 `legacy-suricata/tests/conftest.py`의 패턴을 이식했다
(목적: 단위 테스트 중 외부 접속을 막는다. 의존성: pytest, 표준 라이브러리 socket).
`network` 마커가 붙은 테스트만 접속할 수 있다.
"""

import socket

import pytest


class NetworkAccessError(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def _block_network(request, monkeypatch):
    if request.node.get_closest_marker("network"):
        return

    def guard(*args, **kwargs):
        raise NetworkAccessError("오프라인 테스트에서는 네트워크 접근이 허용되지 않는다")

    monkeypatch.setattr(socket.socket, "connect", guard)
    monkeypatch.setattr(socket.socket, "connect_ex", guard)
    monkeypatch.setattr(socket, "create_connection", guard)
    monkeypatch.setattr(socket, "getaddrinfo", guard)
