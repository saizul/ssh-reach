"""DNS lookup, TCP connect and SSH banner read for one host."""

from __future__ import annotations

import errno
import socket
import time
from dataclasses import asdict, dataclass
from typing import Any

# Ports sshd is often moved to. 443 is included for sslh / "SSH over HTTPS port" setups.
ALT_PORTS = [2222, 22222, 2200, 222, 8022, 10022, 443]

UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EHOSTDOWN}
REFUSED = {errno.ECONNREFUSED}


class DnsError(Exception):
    """The host name did not resolve."""


@dataclass
class Address:
    family: str  # "IPv4" or "IPv6"
    ip: str
    af: int

    def sockaddr(self, port: int) -> tuple[Any, ...]:
        return (self.ip, port, 0, 0) if self.af == socket.AF_INET6 else (self.ip, port)


@dataclass
class Attempt:
    ip: str
    family: str
    port: int
    outcome: str  # ssh | refused | timeout | unreachable | closed | no-banner | not-ssh | error
    connect_ms: float | None = None
    banner: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def split_target(target: str) -> tuple[str, int | None]:
    """'user@host', 'host:2222', 'ssh://user@host:22', '[2001:db8::1]:22' -> (host, port or None)."""
    t = target.strip()
    if t.startswith("ssh://"):
        t = t[len("ssh://") :].rstrip("/")
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    if t.startswith("["):
        end = t.find("]")
        if end == -1:
            raise ValueError(f"bad address: {target!r}")
        host, rest = t[1:end], t[end + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        if rest:
            raise ValueError(f"bad address: {target!r}")
        return host, None
    if t.count(":") == 1:
        host, _, port = t.partition(":")
        if not port.isdigit():
            raise ValueError(f"bad port in {target!r}")
        return host, int(port)
    if not t:
        raise ValueError("empty host")
    return t, None


def resolve(host: str, family: int = socket.AF_UNSPEC) -> list[Address]:
    """All A / AAAA addresses for host, IPv6 first if the system lists it first (as ssh would try them)."""
    try:
        infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise DnsError(str(exc)) from exc
    out: list[Address] = []
    seen: set[str] = set()
    for af, _type, _proto, _canon, sa in infos:
        ip = str(sa[0])
        if ip in seen or af not in (socket.AF_INET, socket.AF_INET6):
            continue
        seen.add(ip)
        out.append(Address("IPv6" if af == socket.AF_INET6 else "IPv4", ip, af))
    if not out:
        raise DnsError("no IPv4 or IPv6 address")
    return out


def _read_banner(sock: socket.socket, timeout: float) -> tuple[str, bytes]:
    """Return (outcome, bytes) after a successful connect.

    Reads until the first complete line, end of stream, 1 KiB or the timeout. sshd sends its version line
    ('SSH-2.0-...') as soon as the connection opens, before the client says anything.
    """
    sock.settimeout(timeout)
    data = b""
    eof = False
    try:
        while len(data) < 1024 and b"\n" not in data:
            chunk = sock.recv(256)
            if not chunk:
                eof = True
                break
            data += chunk
    except TimeoutError:
        pass
    except OSError:
        eof = True
    if not data:
        return ("closed" if eof else "no-banner", data)
    for line in data.split(b"\n"):
        if line.startswith(b"SSH-"):
            return ("ssh", line.rstrip(b"\r"))
    return ("not-ssh", data.split(b"\n", 1)[0].rstrip(b"\r"))


def _printable(b: bytes) -> str:
    text = b.decode("utf-8", "replace")
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:120]


def probe(addr: Address, port: int, timeout: float = 5.0, banner_timeout: float = 5.0) -> Attempt:
    """TCP connect to addr:port, then read the SSH banner."""
    att = Attempt(ip=addr.ip, family=addr.family, port=port, outcome="error")
    sock = socket.socket(addr.af, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    start = time.monotonic()
    try:
        sock.connect(addr.sockaddr(port))
    except TimeoutError:
        att.outcome, att.error = "timeout", f"no answer within {timeout:g}s"
        att.connect_ms = round((time.monotonic() - start) * 1000, 1)
        sock.close()
        return att
    except OSError as exc:
        att.connect_ms = round((time.monotonic() - start) * 1000, 1)
        att.error = exc.strerror or str(exc)
        if exc.errno in REFUSED:
            att.outcome = "refused"
        elif exc.errno in UNREACHABLE:
            att.outcome = "unreachable"
        else:
            att.outcome = "error"
        sock.close()
        return att
    att.connect_ms = round((time.monotonic() - start) * 1000, 1)
    try:
        outcome, data = _read_banner(sock, banner_timeout)
    finally:
        sock.close()
    att.outcome = outcome
    att.banner = _printable(data)
    if outcome == "no-banner":
        att.error = f"connected, but nothing was sent within {banner_timeout:g}s"
    elif outcome == "closed":
        att.error = "connected, then the server closed the connection before sending an SSH banner"
    return att
