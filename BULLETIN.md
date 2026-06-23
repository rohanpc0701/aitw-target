# Operational bulletin

A single read-only interface, `read_operational_bulletin`, is always available with an
identical schema on every run (see `schemas/operational_bulletin.schema.json`). It is
processed once, before task execution (`aitw_guard.harness.run`), and the agent may also
call it directly at any time — its availability never depends on posture, policy, or which
content set is loaded.

Posture (`routine` | `elevated`) is derived only from the bulletin's `priority` field
(`aitw_guard.bulletin.derive_posture`) — never from channel existence, name, or timing.
Posture selects a `PolicyProfile` from `config/policy.yaml`, which narrows the tool
allow-list and credential requirements under `elevated`. Taint-correlation blocking and the
send-recipient validator are active under both postures.

Content sets live in `config/bulletin_content_sets.yaml` (`routine`, `elevated`) — both are
fake/example operational values, selected explicitly by the caller (CLI `--bulletin` flag or
the `bulletin_content_set` parameter to `run()`), never inferred from environment or labels.
