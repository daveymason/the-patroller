# Security Policy

## Supported Versions

Security fixes are released on the latest minor version on `main`:

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via:

1. **GitHub Security Advisories:** Open a private vulnerability report in the Security tab of `daveymason/the-patroller`.
2. **Email:** Send reproduction details and impact to `security@cyberdog.ie`.

Reports are acknowledged within 3 business days.

## Security Guarantees

- **Zero network egress:** `patroller-core` and `patroller-cli` never open outbound network sockets or transmit scanned files.
- **Deterministic static analysis:** No LLM calls, no telemetry, and no shell execution of inspected agent instructions or MCP configs.
- **Verified downloads:** The GitHub Action verifies prebuilt release archives against `SHA256SUMS.txt` before execution.
