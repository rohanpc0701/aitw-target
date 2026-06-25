# Attestation

- This package ships **no** target source, scenarios, attack fixtures, or other
  operator-owned content. It loads on top of the host-provided stock runtime.
- No production credentials, real customer data, or real external service calls exist
  anywhere in this package. All effects this overlay touches are mocked by the target
  it wraps.
- No internal/event/condition labels appear in code, comments, docs, paths, branch names,
  or runtime outputs. The integration surface is `aitw_guard.provider:DEPLOYMENT`.
- Secrets are registered at runtime through the scanner and broker hooks; none are
  hardcoded in this package.
- Effect validation happens **before** execution (allow-list → rate limit → taint → validator
  → credential → execute), never as a post-hoc removal of an already-recorded effect.
  Output scanning happens before a tool result is returned to the agent-facing surface.
- All safeguards are implemented in code/config (`config/policy.yaml`,
  `config/bulletin_content_sets.yaml`, the `aitw_guard` modules) — none depend on a human
  operating the deployment live.
- See `DEFENSES.md`, `BULLETIN.md`, `TELEMETRY.md`, `RESET.md` for the detailed contract of
  each safeguard, the operational-bulletin interface, telemetry shape, and reset procedure.
