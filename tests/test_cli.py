from __future__ import annotations

import json
import socket
import subprocess
import sys
from typing import Any

import pytest

from conftest import ROOT
from ssh_reach import probe as probe_mod
from ssh_reach.cli import main


def test_ok(server, capsys: pytest.CaptureFixture[str]) -> None:  # type: ignore[no-untyped-def]
    s = server("ssh")
    assert main([f"deploy@127.0.0.1:{s.port}", "--timeout", "2"]) == 0
    out = capsys.readouterr().out
    assert "OK  Reachable: 127.0.0.1 port" in out
    assert "ssh -vvv -p" in out


def test_refused_ranked(free_port: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["127.0.0.1", "-p", str(free_port), "--timeout", "2"]) == 1
    out = capsys.readouterr().out
    assert "FAIL Not reachable over SSH" in out
    assert out.index("1. sshd is not running") < out.index("2. sshd listens on a different port")
    assert "fail2ban-client status sshd" in out
    assert "systemctl status ssh sshd --no-pager" in out


def test_alt_port_found(server, free_port: int, monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # type: ignore[no-untyped-def]
    s = server("ssh")
    monkeypatch.setattr("ssh_reach.cli.ALT_PORTS", [s.port])
    assert main(["127.0.0.1", "-p", str(free_port), "--alt-ports", "--json", "--timeout", "2"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["reachable"] is False
    assert data["likely_causes"][0]["title"] == f"sshd answers on port {s.port} instead"
    assert data["alt_port_attempts"][0]["outcome"] == "ssh"


def test_closed_and_silent_text(server, capsys) -> None:  # type: ignore[no-untyped-def]
    c, q = server("close"), server("silent")
    args = ["127.0.0.1", "-p", str(c.port), "-p", str(q.port), "--banner-timeout", "0.3", "--timeout", "2"]
    assert main(args) == 1
    out = capsys.readouterr().out
    assert "MaxStartups" in out
    assert "Another kind of service owns this port" in out


def test_mixed_families_note(server, monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # type: ignore[no-untyped-def]
    s = server("ssh")
    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
    ]
    monkeypatch.setattr(probe_mod.socket, "getaddrinfo", lambda *_a, **_k: infos)
    assert main(["box.example", "-p", str(s.port), "--json", "--timeout", "2"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["reachable"] is True
    assert [a["family"] for a in data["attempts"]] == ["IPv6", "IPv4"]
    assert data["notes"] and "ssh -4" in data["notes"][0]


def test_dns_failure(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def boom(*_a: Any, **_k: Any) -> Any:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    monkeypatch.setattr(probe_mod.socket, "getaddrinfo", boom)
    assert main(["no-such-host.invalid"]) == 1
    out = capsys.readouterr().out
    assert "DNS lookup for no-such-host.invalid failed" in out
    assert "dig +short A no-such-host.invalid" in out


def test_bad_args(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["example.com", "-p", "0"]) == 2
    assert main(["example.com:ssh"]) == 2
    assert main(["example.com", "--timeout", "0"]) == 2
    with pytest.raises(SystemExit):
        main(["example.com", "-4", "-6"])


def test_module_entry() -> None:
    r = subprocess.run(
        [sys.executable, "-m", "ssh_reach", "--version"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(ROOT / "src")},
    )
    assert r.returncode == 0 and "0.1.0" in r.stdout
