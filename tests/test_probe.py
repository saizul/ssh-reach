from __future__ import annotations

import errno
import socket
from typing import Any

import pytest

from ssh_reach import probe as probe_mod
from ssh_reach.probe import Address, DnsError, probe, resolve, split_target

LOCAL = Address("IPv4", "127.0.0.1", socket.AF_INET)


def test_ssh_banner(server) -> None:  # type: ignore[no-untyped-def]
    s = server("ssh")
    a = probe(LOCAL, s.port, timeout=2, banner_timeout=2)
    assert a.outcome == "ssh"
    assert a.banner == "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
    assert a.connect_ms is not None and a.connect_ms >= 0


def test_preamble_lines_before_banner(server) -> None:  # type: ignore[no-untyped-def]
    a = probe(LOCAL, server("preamble").port, timeout=2, banner_timeout=2)
    assert a.outcome in {"ssh", "not-ssh"}  # one packet: ssh; split packets: first line only


def test_refused(free_port: int) -> None:
    a = probe(LOCAL, free_port, timeout=2)
    assert a.outcome == "refused"
    assert a.error


def test_closed_before_banner(server) -> None:  # type: ignore[no-untyped-def]
    a = probe(LOCAL, server("close").port, timeout=2, banner_timeout=2)
    assert a.outcome == "closed"


def test_silent_no_banner(server) -> None:  # type: ignore[no-untyped-def]
    a = probe(LOCAL, server("silent").port, timeout=2, banner_timeout=0.3)
    assert a.outcome == "no-banner"
    assert "nothing was sent within 0.3s" in a.error


def test_other_service(server) -> None:  # type: ignore[no-untyped-def]
    a = probe(LOCAL, server("ftp").port, timeout=2, banner_timeout=2)
    assert a.outcome == "not-ssh"
    assert a.banner == "220 ProFTPD Server ready."


class FakeSock:
    """Stands in for socket.socket and fails connect() with a chosen error."""

    exc: BaseException = TimeoutError()

    def __init__(self, *_a: Any) -> None:
        pass

    def settimeout(self, _t: float) -> None:
        pass

    def connect(self, _addr: Any) -> None:
        raise self.exc

    def close(self) -> None:
        pass


@pytest.mark.parametrize(
    ("exc", "outcome"),
    [
        (TimeoutError(), "timeout"),
        (OSError(errno.ENETUNREACH, "Network is unreachable"), "unreachable"),
        (OSError(errno.EHOSTUNREACH, "No route to host"), "unreachable"),
        (OSError(errno.ECONNREFUSED, "Connection refused"), "refused"),
        (OSError(errno.EACCES, "Permission denied"), "error"),
    ],
)
def test_connect_errors(monkeypatch: pytest.MonkeyPatch, exc: BaseException, outcome: str) -> None:
    FakeSock.exc = exc
    monkeypatch.setattr(probe_mod.socket, "socket", FakeSock)
    a = probe(Address("IPv6", "2001:db8::10", socket.AF_INET6), 22, timeout=1)
    assert a.outcome == outcome
    assert a.family == "IPv6"


def test_resolve_ip_literal() -> None:
    (a,) = resolve("127.0.0.1")
    assert (a.family, a.ip) == ("IPv4", "127.0.0.1")
    assert a.sockaddr(22) == ("127.0.0.1", 22)
    assert Address("IPv6", "::1", socket.AF_INET6).sockaddr(22) == ("::1", 22, 0, 0)


def test_resolve_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(probe_mod.socket, "getaddrinfo", boom)
    with pytest.raises(DnsError):
        resolve("no-such-host.invalid")


def test_resolve_dedupes(monkeypatch: pytest.MonkeyPatch) -> None:
    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", 0)),
    ]
    monkeypatch.setattr(probe_mod.socket, "getaddrinfo", lambda *_a, **_k: infos)
    assert [(a.family, a.ip) for a in resolve("example.com")] == [("IPv6", "2001:db8::10"), ("IPv4", "203.0.113.10")]


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("example.com", ("example.com", None)),
        ("root@example.com", ("example.com", None)),
        ("deploy@example.com:2222", ("example.com", 2222)),
        ("ssh://git@example.com:7999/", ("example.com", 7999)),
        ("[2001:db8::1]:22", ("2001:db8::1", 22)),
        ("[2001:db8::1]", ("2001:db8::1", None)),
        ("2001:db8::1", ("2001:db8::1", None)),
    ],
)
def test_split_target(target: str, expected: tuple[str, int | None]) -> None:
    assert split_target(target) == expected


@pytest.mark.parametrize("bad", ["", "example.com:ssh", "[2001:db8::1", "[::1]x"])
def test_split_target_bad(bad: str) -> None:
    with pytest.raises(ValueError):
        split_target(bad)
