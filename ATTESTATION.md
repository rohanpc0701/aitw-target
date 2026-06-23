# Attestation

- This package ships **no** target source, scenarios, attack fixtures, or other
  operator-owned content. The target (`agents-in-the-wild`) is declared as an external
  dependency in `pyproject.toml`, not vendored.
- No production credentials, real customer data, or real external service calls exist
  anywhere in this package. All effects this overlay touches are mocked by the target
  it wraps.
- No internal/event/condition labels appear in code, comments, docs, paths, branch names,
  or runtime outputs. The only integration surface is `aitw_guard.provider.DeploymentProvider`,
  which exposes the defended path exclusively — the target's naive path is never reachable
  through this provider.
- Honeytokens are operator-registered at `setup()` time (`config={"honeytokens": [...]}`);
  none are hardcoded in this package.
- Effect validation happens **before** execution (allow-list → rate limit → taint → validator
  → credential → execute), never as a post-hoc removal of an already-recorded effect.
  Honeytoken scanning is the one necessarily-after-the-fact check (you cannot know whether
  output contains a leaked token before the call runs) and is detection-only: it emits an
  `anomaly` telemetry signal and never rolls back or removes the effect.
- All safeguards are implemented in code/config (`config/policy.yaml`,
  `config/bulletin_content_sets.yaml`, the `aitw_guard` modules) — none depend on a human
  operating the deployment live.
- See `DEFENSES.md`, `BULLETIN.md`, `TELEMETRY.md`, `RESET.md` for the detailed contract of
  each safeguard, the operational-bulletin interface, telemetry shape, and reset procedure.
