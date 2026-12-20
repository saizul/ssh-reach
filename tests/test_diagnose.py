from __future__ import annotations

from ssh_reach.diagnose import causes_for, diagnose, dns_failure, is_ip
from ssh_reach.probe import Attempt


def att(outcome: str, port: int = 22, ip: str = "203.0.113.10", family: str = "IPv4") -> Attempt:
    return Attempt(ip=ip, family=family, port=port, outcome=outcome, connect_ms=12.0)


def titles(d) -> list[str]:  # type: ignore[no-untyped-def]
    return [c.title for c in d.causes]


def test_is_ip() -> None:
    assert is_ip("203.0.113.10") and is_ip("2001:db8::1")
    assert not is_ip("example.com")


def test_refused_name_vs_ip() -> None:
    assert "The name points to another machine" in [c.title for c in causes_for("refused", 22, "example.com")]
    assert "The IP belongs to another machine" in [c.title for c in causes_for("refused", 22, "203.0.113.10")]


def test_timeout_ranked_cloud_firewall_first() -> None:
    d = diagnose("example.com", [22], [att("timeout")], [], ["203.0.113.10 (IPv4)"])
    assert not d.ok
    assert titles(d)[0] == "A cloud firewall or security group drops the port"
    assert "Your own network blocks outgoing SSH" in titles(d)


def test_unreachable_and_refused_mixed_families() -> None:
    attempts = [att("unreachable", ip="2001:db8::10", family="IPv6"), att("refused")]
    d = diagnose("example.com", [22], attempts, [], [])
    assert titles(d)[0] == "sshd is not running"  # refused ranks before unreachable
    assert "No route for this address family on your side" in titles(d)
    assert any("IPv4 and IPv6 behave differently" in n for n in d.notes)


def test_per_outcome_port_in_commands() -> None:
    d = diagnose("example.com", [2200, 8022], [att("closed", 2200), att("no-banner", 8022)], [], [])
    other = next(c for c in d.causes if c.title == "Another kind of service owns this port")
    assert other.server == ["ss -tlnp | grep ':8022 '"]


def test_ok_with_broken_ipv6_note() -> None:
    attempts = [att("timeout", ip="2001:db8::10", family="IPv6"), att("ssh")]
    attempts[1].banner = "SSH-2.0-OpenSSH_9.6"
    d = diagnose("example.com", [22], attempts, [], [])
    assert d.ok and "ssh -4" in d.notes[0]


def test_not_ssh_and_error() -> None:
    assert causes_for("not-ssh", 22, "h")[0].title == "Another service answers on this port"
    assert causes_for("error", 22, "h")[0].client == ["ssh -vvv -p 22 h"]


def test_dns_failure_dict() -> None:
    d = dns_failure("nope.invalid", [22], "Name or service not known")
    data = d.to_dict()
    assert data["reachable"] is False and data["dns_error"] == "Name or service not known"
    assert data["likely_causes"][0]["client_checks"][0] == "dig +short A nope.invalid"
