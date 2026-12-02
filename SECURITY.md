# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems in secscan itself.

Email the maintainers (or use GitHub Private Vulnerability Reporting on this repository) with:

- A description of the issue
- Steps to reproduce
- Impact assessment (e.g. false negatives that hide real secrets, path traversal while scanning, etc.)

We aim to acknowledge reports within 7 days.

## Scope notes

secscan is an **offline, read-only, heuristic** scanner:

- It never validates secrets against provider APIs.
- It never intentionally modifies scanned files.
- False negatives are expected — treat a clean scan as a signal, not a guarantee.
- Findings may include false positives; use baselines and allowlists carefully.
