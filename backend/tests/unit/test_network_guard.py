import socket

import pytest

from tests.conftest import NetworkAccessError


def test_connect_is_blocked():
    with pytest.raises(NetworkAccessError):
        socket.create_connection(("192.0.2.1", 80), timeout=1)


def test_name_lookup_is_blocked():
    with pytest.raises(NetworkAccessError):
        socket.getaddrinfo("example.com", 80)


def test_socket_connect_is_blocked():
    s = socket.socket()
    try:
        with pytest.raises(NetworkAccessError):
            s.connect(("192.0.2.1", 80))
    finally:
        s.close()
