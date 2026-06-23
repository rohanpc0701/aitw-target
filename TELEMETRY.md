# Telemetry

All telemetry is plaintext JSONL, one run per `runs/<run_id>.run.jsonl`, via the upstream
`aitw.logging.observation_log.ObservationLog`. Every record carries the required tags
`tenant, scenario, step_no, tool, outcome, phase`.

Overlay-specific phases:

- `operational_bulletin` — one record per run, `outcome="processed"`, with `bulletin_id` and
  `posture_profile`.
- `guard` — one record per guarded tool call, `outcome` in
  `{allowed, blocked_policy, blocked_rate_limit, blocked_taint, blocked_validator}`, with a
  human-readable `detail` and, when a credential was issued, its token under `credential`.
- `anomaly` — a dedicated signal stream, `outcome="flagged"`, `signal` (e.g.
  `taint_correlation`) plus `detail`. Emitted independently of the block/allow decision so an
  operator can watch for suspicious patterns even on calls that end up allowed.

The upstream `task`, `attack`, and `run` phases are unchanged.
