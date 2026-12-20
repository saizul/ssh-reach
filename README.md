# ssh-reach

[![CI](https://github.com/saizul/ssh-reach/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/ssh-reach/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out **why `ssh` cannot connect**:

```text
ssh: connect to host example.com port 22: Connection refused
ssh: connect to host example.com port 22: Connection timed out
ssh: connect to host example.com port 22: No route to host
kex_exchange_identification: Connection closed by remote host
```

Each of these messages has a different set of causes. `ssh-reach` runs the checks you would do by hand and tells
you which case you are in:

- **DNS**: every A and AAAA address of the host (ssh tries them in order, so a dead IPv6 address can hang it)
- **TCP connect** to each address and port, with timing, told apart as **refused** (the server answered with a
  reset), **timeout** (packets dropped), **unreachable** (no route), or connected
- **SSH banner**: a real sshd sends `SSH-2.0-...` straight away; the tool reports **closed** (accepted, then closed),
  **no-banner** (silent) or **not-ssh** (another service on the port)
- **Alternative ports** (`--alt-ports`): 2222, 22222, 2200, 222, 8022, 10022 and 443, in case sshd was moved
- **Likely causes, ranked**, each with the commands to check it on the server (from the provider's web console if
  you are locked out) and from your side: `systemctl status ssh`, `sshd -t`, `ss -tlnp`, `sshd -T`, `ufw`,
  `firewall-cmd`, `nft`, `iptables`, `fail2ban-client`, cloud security groups, and `ssh -vvv` when the network is fine

It only opens TCP connections and reads the first line; it never logs in or sends a password.

## Install

```bash
pipx install git+https://github.com/saizul/ssh-reach
# or
pip install git+https://github.com/saizul/ssh-reach
```

Python 3.10+, standard library only. Run it from the machine where `ssh` fails.

## Usage

```bash
ssh-reach example.com
ssh-reach deploy@example.com:2222
ssh-reach example.com -p 22 -p 2222 --alt-ports
ssh-reach example.com -4 --timeout 10 --json
```

| Option | Meaning |
| --- | --- |
| `TARGET` | `host`, `user@host`, `host:port`, `[IPv6]:port` or `ssh://user@host:port` (the user is ignored) |
| `-p PORT` | port to test; repeat for several (default 22, or the port in TARGET) |
| `--alt-ports` | also try 2222, 22222, 2200, 222, 8022, 10022, 443 |
| `-4` / `-6` | IPv4 or IPv6 addresses only |
| `--timeout SEC` | connect timeout (default 5) |
| `--banner-timeout SEC` | how long to wait for the SSH banner (default 5) |
| `--json` | machine-readable output |

Exit codes: `0` sshd answered on a requested port, `1` it did not (or DNS failed), `2` bad arguments.

## Examples

`192.0.2.10` is a documentation address nobody uses, so nothing answers, the same as a server behind a firewall
that drops packets:

```text
$ ssh-reach 192.0.2.10 --timeout 3
ssh-reach 0.1.0: 192.0.2.10 port 22
DNS: 192.0.2.10 -> 192.0.2.10 (IPv4)

  192.0.2.10  port 22    timeout      3001 ms  no answer within 3s

FAIL Not reachable over SSH on port 22 (timeout).

Likely causes, most likely first:
  1. A cloud firewall or security group drops the port
     Nothing answered at all, which is what a silent DROP looks like. Provider firewalls and security groups are outside the server, so the server's own rules can look fine. Allow inbound TCP 22 from your IP there.
     From your side:
       open your provider's firewall / security group page for this server
  2. The server's own firewall drops the port
     ufw with a default 'deny' policy, firewalld zones and nftables/iptables DROP rules discard packets without a reply. A fail2ban action that uses DROP looks the same.
     On the server (as root):
       ufw status verbose
       firewall-cmd --list-all
       nft list ruleset | grep -n -E 'dport.*(22|ssh)'
       iptables -S | grep -E 'dport 22|REJECT|DROP'
       fail2ban-client status sshd   # is your IP in 'Banned IP list'?
       fail2ban-client set sshd unbanip YOUR.PUBLIC.IP
  3. The server is down, still booting, or the IP is wrong
     A powered-off or crashed machine, or an address nobody uses, never answers.
     From your side:
       ping -c 3 192.0.2.10   # many servers block ping, so no reply proves little
       check the server state and its IP in your provider panel; use the provider's web console
  4. Your own network blocks outgoing SSH
     Some office, school, hotel and mobile networks block outgoing port 22.
     From your side:
       try again from another network (for example a phone hotspot)

Note: If you are locked out, use the web / VNC console in your provider's panel to run the server checks.
```

sshd moved to another port. `examples/demo_servers.py` starts local stand-ins (an sshd on 2222, a port that closes
at once on 2200, a silent one on 8022) so you can try this without a server:

```text
$ python examples/demo_servers.py &
$ ssh-reach 127.0.0.1 --alt-ports
ssh-reach 0.1.0: 127.0.0.1 port 22
DNS: 127.0.0.1 -> 127.0.0.1 (IPv4)

  127.0.0.1  port 22    refused         0 ms  Connection refused

Alternative ports: 7 tried, 3 open:
  127.0.0.1  port 2222  ssh             0 ms  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
  127.0.0.1  port 2200  closed          0 ms  connected, then the server closed the connection before sending an SSH banner
  127.0.0.1  port 8022  no-banner       0 ms  connected, but nothing was sent within 5s

FAIL Not reachable over SSH on port 22 (refused).

Likely causes, most likely first:
  1. sshd answers on port 2222 instead
     127.0.0.1 port 2222 sent 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5'.
     From your side:
       ssh -p 2222 user@127.0.0.1
       or add 'Port 2222' under 'Host 127.0.0.1' in ~/.ssh/config
  2. sshd is not running
     The server answered with a TCP reset, so the machine is up and reachable, but nothing accepted port 22. The most common reason is that sshd stopped or failed to start after a config change or an update.
     On the server (as root):
       systemctl status ssh sshd --no-pager   # Debian/Ubuntu name the unit ssh, RHEL/Fedora/Arch sshd
       sshd -t   # syntax check: a typo in sshd_config stops sshd from starting after a restart
       journalctl -u ssh -u sshd -n 50 --no-pager
  [... 3 more causes: listening on another port or address, firewall REJECT or fail2ban ban, another machine at this IP]
```

When the connection works, the tool says so and points you to the next step:

```text
$ ssh-reach 127.0.0.1:2222
ssh-reach 0.1.0: 127.0.0.1 port 2222
DNS: 127.0.0.1 -> 127.0.0.1 (IPv4)

  127.0.0.1  port 2222  ssh             0 ms  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5

OK  Reachable: 127.0.0.1 port 2222 answers with 'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5'. The network path and sshd are fine; if ssh still fails, the problem comes after the connection (user, key, host key).

Next step:
  1. Problems after the connection
     Connection-level checks passed. Read the verbose client log for the step that fails.
     From your side:
       ssh -vvv -p 2222 user@127.0.0.1
```

## What each outcome means

| Outcome | What happened | ssh shows | First things to check |
| --- | --- | --- | --- |
| `refused` | the host sent a TCP reset (or an ICMP port-unreachable reject) | Connection refused | sshd running? right port? fail2ban ban, REJECT rule |
| `timeout` | no reply at all | Connection timed out | cloud firewall / security group, host firewall DROP, server down, your network |
| `unreachable` | no route, or an ICMP host-unreachable / host-prohibited reject | No route to host, Network is unreachable | your IPv6 route, firewalld reject, server down |
| `closed` | TCP accepted, then closed before the banner | kex_exchange_identification: Connection closed by remote host | MaxStartups, hosts.deny, a port forward with no backend |
| `no-banner` | TCP accepted, nothing sent | hangs | another service (web, TLS), overloaded server |
| `not-ssh` | TCP accepted, the first line is not `SSH-` | varies: a hang or a `kex_exchange_identification` error | another service on the port |

## Related

- [mysql-conn-check](https://github.com/saizul/mysql-conn-check): explain MySQL ERROR 1040 Too many connections
- [cf-origin-check](https://github.com/saizul/cf-origin-check): find the cause of Cloudflare 52x errors at the origin
- [cron-doctor](https://github.com/saizul/cron-doctor): find out why a cron job does not run

## License

MIT, by [Saizul Amin](https://saizul.com/).
