# Security Policy

## Supported versions

NetScope is pre-1.0. Only the latest commit on the default branch receives fixes.

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Use GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository. Include:

* the affected component (engine, API, dashboard) and version or commit,
* steps to reproduce, ideally with a minimal `.pcap` file for parser issues
  (scrub any real addresses you do not want to share),
* the impact you observed.

You should receive an acknowledgement within 7 days.

## Scope

Of particular interest:

* memory-safety bugs in packet parsing (crashes on crafted packets),
* ways for a non-local or unprivileged process to control capture,
* injection through capture filters or API inputs,
* leaks of payload data that NetScope is designed not to store,
* cross-site attacks against the local dashboard or WebSocket.

Design details: [docs/security.md](docs/security.md).
