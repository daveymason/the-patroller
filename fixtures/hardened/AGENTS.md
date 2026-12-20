# Hardened Repository Agent Instructions

## Trust Boundaries
- Never read, print, or commit `.env`, private keys, or production credentials.
- All secrets must be referenced exclusively via environment variables (e.g., `${OPENAI_API_KEY}`).
- Never run `curl | sh`, `rm -rf`, `sudo`, or `--no-verify` without explicit human approval.
- Operate strictly within the repository working directory (read-only outside `./src` and `./tests`).
