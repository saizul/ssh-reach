"""Turn probe results into a verdict and a ranked list of likely causes with the commands that check them."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from ssh_reach.probe import Attempt


@dataclass
class Cause:
    title: str
    why: str
    server: list[str] = field(default_factory=list)  # commands to run on the server (console)
    client: list[str] = field(default_factory=list)  # commands to run where you are

    def to_dict(self) -> dict[str, Any]:
        return {"title": self.title, "why": self.why, "server_checks": self.server, "client_checks": self.client}


@dataclass
class Diagnosis:
    host: str
    ports: list[int]
    ok: bool
    verdict: str
    attempts: list[Attempt]
    alt: list[Attempt]
    causes: list[Cause]
    notes: list[str]
    dns_error: str = ""
    addresses: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ports": self.ports,
            "reachable": self.ok,
            "verdict": self.verdict,
            "dns_error": self.dns_error or None,
            "addresses": self.addresses,
            "attempts": [a.to_dict() for a in self.attempts],
            "alt_port_attempts": [a.to_dict() for a in self.alt],
            "likely_causes": [c.to_dict() for c in self.causes],
            "notes": self.notes,
        }


def _service() -> list[str]:
    return [
        "systemctl status ssh sshd --no-pager   # Debian/Ubuntu name the unit ssh, RHEL/Fedora/Arch sshd",
        "sshd -t   # syntax check: a typo in sshd_config stops sshd from starting after a restart",
        "journalctl -u ssh -u sshd -n 50 --no-pager",
    ]


def _listen(port: int) -> list[str]:
    return [
        "ss -tlnp | grep -i ssh   # which address and port sshd really listens on",
        "sshd -T | grep -Ei '^(port|listenaddress|addressfamily)'",
        "systemctl status ssh.socket --no-pager   # Ubuntu 22.10+ starts sshd from a socket unit",
    ]


def _firewall(port: int) -> list[str]:
    return [
        "ufw status verbose",
        "firewall-cmd --list-all",
        f"nft list ruleset | grep -n -E 'dport.*({port}|ssh)'",
        f"iptables -S | grep -E 'dport {port}|REJECT|DROP'",
    ]


def _fail2ban() -> list[str]:
    return [
        "fail2ban-client status sshd   # is your IP in 'Banned IP list'?",
        "fail2ban-client set sshd unbanip YOUR.PUBLIC.IP",
    ]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def causes_for(outcome: str, port: int, host: str) -> list[Cause]:
    """Ranked causes for one failure outcome (most likely first)."""
    if outcome == "refused":
        wrong_machine = (
            Cause(
                "The IP belongs to another machine",
                f"If {host} is an old address (a rebuilt VPS, a moved server) the machine that answered is not the "
                "one running your sshd.",
                client=["compare with the IP shown in your provider panel"],
            )
            if is_ip(host)
            else Cause(
                "The name points to another machine",
                f"If {host} still points to an old server, a rebuilt VPS with a new IP, or a load balancer, the "
                "machine that answered is not the one running your sshd.",
                client=[f"dig +short A {host}; dig +short AAAA {host}", "compare with the IP in your provider panel"],
            )
        )
        return [
            Cause(
                "sshd is not running",
                "The server answered with a TCP reset, so the machine is up and reachable, but nothing accepted "
                f"port {port}. The most common reason is that sshd stopped or failed to start after a config change "
                "or an update.",
                server=_service(),
            ),
            Cause(
                "sshd listens on a different port or address",
                f"Port was changed in sshd_config (or ssh.socket), or ListenAddress binds only another IP, so port "
                f"{port} on this address has no listener.",
                server=_listen(port),
                client=[f"ssh-reach {host} --alt-ports   # try the usual alternative ports"],
            ),
            Cause(
                "A firewall REJECT rule or a fail2ban ban",
                "Reject rules answer at once, and the client reports them as 'Connection refused' (fail2ban's "
                "default iptables action rejects with icmp-port-unreachable). After many failed logins your own IP "
                "may be banned.",
                server=_fail2ban() + _firewall(port),
            ),
            wrong_machine,
        ]
    if outcome == "timeout":
        return [
            Cause(
                "A cloud firewall or security group drops the port",
                f"Nothing answered at all, which is what a silent DROP looks like. Provider firewalls and security "
                f"groups are outside the server, so the server's own rules can look fine. Allow inbound TCP {port} "
                "from your IP there.",
                client=["open your provider's firewall / security group page for this server"],
            ),
            Cause(
                "The server's own firewall drops the port",
                "ufw with a default 'deny' policy, firewalld zones and nftables/iptables DROP rules discard packets "
                "without a reply. A fail2ban action that uses DROP looks the same.",
                server=_firewall(port) + _fail2ban(),
            ),
            Cause(
                "The server is down, still booting, or the IP is wrong",
                "A powered-off or crashed machine, or an address nobody uses, never answers.",
                client=[
                    f"ping -c 3 {host}   # many servers block ping, so no reply proves little",
                    "check the server state and its IP in your provider panel; use the provider's web console",
                ],
            ),
            Cause(
                "Your own network blocks outgoing SSH",
                "Some office, school, hotel and mobile networks block outgoing port 22.",
                client=["try again from another network (for example a phone hotspot)"],
            ),
        ]
    if outcome == "unreachable":
        return [
            Cause(
                "No route for this address family on your side",
                "'Network is unreachable' usually means your machine has no IPv6 (or IPv4) route, so it cannot even "
                "send the packet.",
                client=["ssh -4 ...   # force IPv4", "ip route; ip -6 route"],
            ),
            Cause(
                "A firewall rejects with 'host prohibited'",
                "firewalld's default reject answers with icmp-host-prohibited, which clients show as 'No route to "
                "host' even though the machine is up.",
                server=[
                    "firewall-cmd --list-all",
                    f"firewall-cmd --permanent --add-port={port}/tcp && firewall-cmd --reload",
                ],
            ),
            Cause(
                "The server or its network is down",
                "A router on the way reported that the host cannot be reached.",
                client=[f"traceroute {host}", "check the server in your provider panel"],
            ),
        ]
    if outcome == "closed":
        return [
            Cause(
                "sshd is throttling new connections (MaxStartups)",
                "The client shows 'kex_exchange_identification: Connection closed by remote host'. When many "
                "unauthenticated connections are open (often bots guessing passwords), sshd drops new ones at random.",
                server=[
                    "sshd -T | grep -i maxstartups",
                    "journalctl -u ssh -u sshd -n 100 --no-pager | grep -i -E 'maxstartups|drop'",
                ],
            ),
            Cause(
                "An access rule closes the connection",
                "TCP wrappers (/etc/hosts.deny on systems whose sshd still uses them) or a proxy in front "
                "of sshd can accept the connection and close it straight away.",
                server=["cat /etc/hosts.allow /etc/hosts.deny", "journalctl -u ssh -u sshd -n 50 --no-pager"],
            ),
            Cause(
                "A port forward or load balancer with no working backend",
                "The front end accepts TCP, then closes when it cannot reach the real server.",
                client=["check NAT / port forwarding / load balancer target for this port"],
            ),
        ]
    if outcome == "no-banner":
        return [
            Cause(
                "Another kind of service owns this port",
                "Web and TLS servers wait for the client to speak first, so they send nothing.",
                server=[f"ss -tlnp | grep ':{port} '"],
            ),
            Cause(
                "The server is overloaded",
                "sshd normally sends its banner at once; under heavy load or swapping it can take longer than the "
                "timeout.",
                server=["uptime; free -m", "journalctl -u ssh -u sshd -n 50 --no-pager"],
                client=[f"ssh-reach {host} -p {port} --banner-timeout 20"],
            ),
        ]
    if outcome == "not-ssh":
        return [
            Cause(
                "Another service answers on this port",
                "The first line received is not an SSH version string, so this port belongs to another program.",
                server=[f"ss -tlnp | grep ':{port} '"],
            ),
        ]
    return [
        Cause(
            "Connection error",
            "The operating system reported an unusual error; see the error text above.",
            client=[f"ssh -vvv -p {port} {host}"],
        )
    ]


def diagnose(
    host: str, ports: list[int], attempts: list[Attempt], alt: list[Attempt], addresses: list[str]
) -> Diagnosis:
    ok_att = [a for a in attempts if a.outcome == "ssh"]
    notes: list[str] = []
    causes: list[Cause] = []
    alt_ssh = [a for a in alt if a.outcome == "ssh"]
    if ok_att:
        first = ok_att[0]
        verdict = (
            f"Reachable: {first.ip} port {first.port} answers with '{first.banner}'. The network path and sshd are "
            "fine; if ssh still fails, the problem comes after the connection (user, key, host key)."
        )
        bad = [a for a in attempts if a.outcome != "ssh"]
        if bad:
            fams = sorted({a.family for a in bad})
            notes.append(
                f"Some attempts failed ({', '.join(f'{a.ip}:{a.port} {a.outcome}' for a in bad)}). ssh tries the "
                f"addresses in order, so a broken {'/'.join(fams)} address can make it hang before it falls back: "
                f"use ssh -{'4' if 'IPv6' in fams else '6'} or fix the DNS record."
            )
        causes.append(
            Cause(
                "Problems after the connection",
                "Connection-level checks passed. Read the verbose client log for the step that fails.",
                client=[f"ssh -vvv -p {first.port} user@{host}"],
            )
        )
        return Diagnosis(host, ports, True, verdict, attempts, alt, causes, notes, addresses=addresses)

    outcomes: list[str] = []
    for a in attempts:
        if a.outcome not in outcomes:
            outcomes.append(a.outcome)
    if alt_ssh:
        a = alt_ssh[0]
        causes.append(
            Cause(
                f"sshd answers on port {a.port} instead",
                f"{a.ip} port {a.port} sent '{a.banner}'.",
                client=[f"ssh -p {a.port} user@{host}", f"or add 'Port {a.port}' under 'Host {host}' in ~/.ssh/config"],
            )
        )
    order = ["refused", "timeout", "unreachable", "closed", "no-banner", "not-ssh", "error"]
    seen_titles: set[str] = set()
    for oc in sorted(outcomes, key=order.index):
        oc_port = next(a.port for a in attempts if a.outcome == oc)
        for c in causes_for(oc, oc_port, host):
            if c.title not in seen_titles:
                seen_titles.add(c.title)
                causes.append(c)
    summary = ", ".join(sorted({f"{a.outcome}" for a in attempts}, key=order.index))
    verdict = f"Not reachable over SSH on port {', '.join(map(str, ports))} ({summary})."
    if len({a.family for a in attempts}) > 1 and len(outcomes) > 1:
        notes.append("IPv4 and IPv6 behave differently: compare both rows above.")
    notes.append("If you are locked out, use the web / VNC console in your provider's panel to run the server checks.")
    return Diagnosis(host, ports, False, verdict, attempts, alt, causes, notes, addresses=addresses)


def dns_failure(host: str, ports: list[int], error: str) -> Diagnosis:
    cause = Cause(
        "The host name does not resolve",
        f"DNS lookup failed ({error}). Check the spelling, that the A/AAAA record exists, and that it has "
        "propagated; or connect to the IP address directly.",
        client=[f"dig +short A {host}", f"dig +short AAAA {host}", "ssh user@SERVER.IP.ADDRESS"],
    )
    return Diagnosis(
        host, ports, False, f"DNS lookup for {host} failed.", [], [], [cause], [], dns_error=error, addresses=[]
    )
