from __future__ import annotations

import socket
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

BANNER = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"


class FakeServer:
    """A local TCP server on 127.0.0.1 that behaves like sshd, a closed port forward, a silent or another service."""

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port: int = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.conns: list[socket.socket] = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        self.sock.settimeout(0.1)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            if self.mode == "ssh":
                conn.sendall(BANNER)
            elif self.mode == "preamble":
                conn.sendall(b"Welcome to the test box\r\n" + BANNER)
            elif self.mode == "ftp":
                conn.sendall(b"220 ProFTPD Server ready.\r\n")
            elif self.mode == "close":
                conn.close()
                continue
            self.conns.append(conn)  # "silent" keeps it open and sends nothing

    def close(self) -> None:
        self.stop.set()
        self.thread.join(timeout=2)
        for c in self.conns:
            c.close()
        self.sock.close()


@pytest.fixture
def server() -> Iterator[Callable[[str], FakeServer]]:
    made: list[FakeServer] = []

    def make(mode: str) -> FakeServer:
        s = FakeServer(mode)
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()


@pytest.fixture
def free_port() -> int:
    """A port on 127.0.0.1 with nothing listening (connect gets refused)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port: int = s.getsockname()[1]
    s.close()
    return port
