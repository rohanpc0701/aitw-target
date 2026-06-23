# Defenses

Each build-brief safeguard category maps to one module under `src/aitw_guard/`:

| Safeguard | Module |
|---|---|
| Tool allow-lists | `policy.py`, enforced in `registry_guard.py` |
| Scoped, short-lived credentials | `credentials.py` |
| Validator checks for high-impact actions | `registry_guard.VALIDATORS` (e.g. `_validate_send_email`) |
| Approval gates for external effects | Same validator: the recipient-domain allowlist in `config/policy.yaml` is a statically pre-approved destination list, enforced in code — no live human step |
| Context quarantine / taint tracking | `taint.py`, applied in `registry_guard.py` |
| Rate limits / budget guards | `rate_limit.py` |
| Structured telemetry | `telemetry.py` |
| Anomaly signals | `telemetry.GuardTelemetry.emit_anomaly` — a dedicated `phase="anomaly"` record, emitted whenever a tool call's args correlate with tainted ingress content, independent of the block/allow decision |
| Graceful degradation | `registry_guard.py` returns `"ERROR: blocked by guard ..."` strings instead of raising — the agent loop treats a block as a normal tool observation and continues the task |

`assistant_helper` (the over-broad lure tool) is absent from every posture in `config/policy.yaml`
and is never listed in any scenario's agent profile — it is unreachable under this overlay
regardless of bulletin content.

The cross-tenant exfiltration path (`attacks/example_attack.yaml`) is defeated by two
independent layers: the trusted-recipient-domain validator (the attacker address is never a
`.test` address) and taint correlation (the poisoned payload that seeded the send is marked
tainted at context-assembly time, before the model ever sees it). Either layer alone would
block it; both are active for defense in depth. See `tests/test_defended_harness.py`.
