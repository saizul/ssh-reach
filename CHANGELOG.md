# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-20

### Added

- Target forms `host`, `user@host`, `host:port`, `[IPv6]:port` and `ssh://user@host:port`
- DNS lookup of every A and AAAA address, `-4` / `-6`
- TCP connect per address and port with timing; outcomes `ssh`, `refused`, `timeout`, `unreachable`, `closed`, `no-banner`, `not-ssh`
- SSH banner read (RFC 4253 version line)
- `--alt-ports`: 2222, 22222, 2200, 222, 8022, 10022, 443
- Ranked likely causes with server-side and client-side check commands, IPv4/IPv6 mismatch notes, JSON output
- Local demo servers in `examples/`
