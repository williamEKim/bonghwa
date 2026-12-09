# Security Policy

Bonghwa is experimental and has not had an external security review. It must not be relied on for safety-critical use.

## Reporting a vulnerability

Please report vulnerabilities privately using GitHub's private vulnerability reporting (Security tab, "Report a vulnerability") once the repository is public. Do not open a public issue for security problems.

Include:

- What you found and which component it affects (frame parser, relay, crypto, platform glue).
- Steps or a test case to reproduce it.
- Your assessment of impact (for example: spoofed SOS, tracking, denial of service, memory safety).

## Scope

In scope:

- Parsing of untrusted radio input (frame codec, fragmentation, reassembly).
- Relay logic: replay, flooding, cache poisoning, rate-limit bypass.
- Identity and signature handling, once implemented.
- Metadata exposure and device tracking.

Out of scope:

- Attacks that require physical access to an unlocked device.
- Weaknesses of the underlying Bluetooth radio or the phone operating system.

## Supported versions

Only the latest commit on `main` is supported. There is no bug bounty.
