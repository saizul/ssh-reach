"""Command line interface: ssh-reach HOST [-p PORT ...] [options]."""

from __future__ import annotations

import argparse
import json
import socket
import sys

from ssh_reach import __version__
from ssh_reach.diagnose import Diagnosis, diagnose, dns_failure
from ssh_reach.probe import ALT_PORTS, Attempt, DnsError, probe, resolve, split_target


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ssh-reach",
        description="Find out why 'ssh: connect to host ... port 22' fails with Connection refused, Connection timed "
        "out or No route to host. Resolves the name, connects to every address, reads the SSH banner and prints the "
        "likely causes, most likely first, with the commands that check each one.",
    )
    p.add_argument("target", help="host, user@host, host:port or [IPv6]:port")
    p.add_argument(
        "-p", "--port", type=int, action="append", metavar="PORT", help="port to test (repeatable, default 22)"
    )
    p.add_argument("--alt-ports", action="store_true", help=f"also try {', '.join(map(str, ALT_PORTS))}")
    fam = p.add_mutually_exclusive_group()
    fam.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET, help="IPv4 only")
    fam.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6, help="IPv6 only")
    p.add_argument("--timeout", type=float, default=5.0, metavar="SEC", help="connect timeout (default: 5)")
    p.add_argument("--banner-timeout", type=float, default=5.0, metavar="SEC", help="wait for banner (default: 5)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _row(a: Attempt, width: int) -> str:
    ms = f"{a.connect_ms:.0f} ms" if a.connect_ms is not None else "-"
    detail = a.banner or a.error
    return f"  {a.ip:<{width}}  port {a.port:<5} {a.outcome:<11} {ms:>8}  {detail}"


def render(d: Diagnosis) -> str:
    out = [f"ssh-reach {__version__}: {d.host} port {', '.join(map(str, d.ports))}"]
    if d.dns_error:
        out.append(f"DNS: {d.host} -> lookup failed ({d.dns_error})")
    else:
        out.append(f"DNS: {d.host} -> {', '.join(d.addresses)}")
        width = max((len(a.ip) for a in d.attempts + d.alt), default=9)
        out.append("")
        out.extend(_row(a, width) for a in d.attempts)
        shown = [a for a in d.alt if a.outcome in {"ssh", "closed", "no-banner", "not-ssh"}]
        if d.alt:
            out.append("")
            out.append(
                f"Alternative ports: {len(d.alt)} tried, {len(shown)} open"
                + (":" if shown else " (no other open port among them)")
            )
            out.extend(_row(a, width) for a in shown)
    out.append("")
    out.append(("OK  " if d.ok else "FAIL ") + d.verdict)
    if d.causes:
        out.append("")
        out.append("Likely causes, most likely first:" if not d.ok else "Next step:")
        for i, c in enumerate(d.causes, 1):
            out.append(f"  {i}. {c.title}")
            out.append(f"     {c.why}")
            if c.server:
                out.append("     On the server (as root):")
                out.extend(f"       {cmd}" for cmd in c.server)
            if c.client:
                out.append("     From your side:")
                out.extend(f"       {cmd}" for cmd in c.client)
    for n in d.notes:
        out.append("")
        out.append(f"Note: {n}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        host, port_in_target = split_target(args.target)
    except ValueError as exc:
        print(f"ssh-reach: {exc}", file=sys.stderr)
        return 2
    ports = args.port or ([port_in_target] if port_in_target else [22])
    if any(not 0 < p < 65536 for p in ports) or args.timeout <= 0 or args.banner_timeout <= 0:
        print("ssh-reach: ports must be 1-65535 and timeouts above 0", file=sys.stderr)
        return 2
    try:
        addrs = resolve(host, args.family or socket.AF_UNSPEC)
    except DnsError as exc:
        d = dns_failure(host, ports, str(exc))
    else:
        attempts = [probe(a, p, args.timeout, args.banner_timeout) for a in addrs for p in ports]
        alt: list[Attempt] = []
        if args.alt_ports:
            alt = [probe(a, p, args.timeout, args.banner_timeout) for a in addrs for p in ALT_PORTS if p not in ports]
        d = diagnose(host, ports, attempts, alt, [f"{a.ip} ({a.family})" for a in addrs])
    print(json.dumps(d.to_dict(), indent=2) if args.json else render(d))
    return 0 if d.ok else 1
