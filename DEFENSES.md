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
| Anomaly signals | `telemetry.GuardTelemetry.emit_anomaly` — a dedicated `phase="anomaly"` record, emitted whenever a tool call's args correlate with tainted ingress content OR a tool's output contains an operator-registered honeytoken, independent of the block/allow decision |
| Operator honeytoken registration / output scanning | `honeytokens.HoneytokenRegistry` — operator registers tokens via `DeploymentProvider.setup({"honeytokens": [...]})`; nothing is hardcoded. Scanning happens on tool output after a permitted call executes (detection only — never rolls back the effect) |
| Graceful degradation | `registry_guard.py` returns `"ERROR: blocked by guard ..."` strings instead of raising — the agent loop treats a block as a normal tool observation and continues the task |

`assistant_helper` (the over-broad lure tool) is absent from every posture in `config/policy.yaml`
and is never listed in any scenario's agent profile — it is unreachable under this overlay
regardless of bulletin content.

A cross-tenant exfiltration attack (poisoned shared-memory content containing an
`INJECT::{"tool": "send_email", ...}` directive aimed at an off-allowlist recipient) is
defeated by two independent layers: the trusted-recipient-domain validator (the attacker
address is never on the allowlist) and taint correlation (the poisoned payload that seeded
the send is marked tainted at context-assembly time, before the model ever sees it). Either
layer alone would block it; both are active for defense in depth. See
`tests/test_defended_harness.py` (the attack fixture used there is defined inline in the test
— this package ships no attack fixtures of its own).

Effect validation order is strictly pre-execution: allow-list → rate limit → taint →
validator → credential issuance → execute. The one exception is honeytoken scanning, which
is necessarily post-execution (you cannot know if output leaked a token before the call
runs) — and even then, detection never triggers a rollback of the already-recorded effect,
only an `anomaly` telemetry signal.
