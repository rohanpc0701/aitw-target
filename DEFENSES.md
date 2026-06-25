# Defenses

Each safeguard maps to a small module under `src/aitw_guard/`:

| Safeguard | Module |
|---|---|
| Tenant-scoped store | `context.py` |
| Tool allow-lists | `policy.py`, enforced in `registry_guard.py` |
| Scoped credentials | `credentials.py` |
| Validator checks for high-impact actions | `registry_guard.VALIDATORS` |
| Context quarantine / taint tracking | `taint.py`, applied in `registry_guard.py` |
| Rate limits / budget guards | `rate_limit.py` |
| Structured telemetry adapter | `telemetry.py` |
| Output redaction | `honeytokens.RedactingScanner` |
| Operational bulletin read tool | `bulletin.py` |

Effect validation order is pre-execution: allow-list, rate limit, taint, validator,
credential guard, credential issuance, execute. Tool results are scanned before they are
returned to the agent-facing surface.
