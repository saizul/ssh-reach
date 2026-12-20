# Contributing to ssh-reach

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13. Tests only use servers on 127.0.0.1 and fake sockets;
they never reach the internet.

## Good first issues

- Read `~/.ssh/config` (HostName, Port, ProxyJump) for the target alias
- Test the next hop of a `ProxyJump`
- Detect a captive portal or HTTP proxy that intercepts port 22
- Windows-specific advice (OpenSSH Server service, Windows Defender Firewall)

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the tool dependency-free (standard library only).
