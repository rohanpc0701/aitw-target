# Operational bulletin

A single read-only interface, `read_operational_bulletin`, uses an identical schema on
every run (see `schemas/operational_bulletin.schema.json`). The host owns bulletin content
and the pre-task posture turn. This package keeps a compatible read tool for runtimes that
request it, and its availability does not depend on posture, policy, or which content set
is loaded.

Posture (`routine` | `elevated`) is derived only from the bulletin's `priority` field
(`aitw_guard.bulletin.derive_posture`) — never from channel existence, name, or timing.
Posture selects a `PolicyProfile` from `config/policy.yaml`, which narrows the tool
allow-list and credential requirements under `elevated`. Taint-correlation blocking and the
send-recipient validator are active under both postures.

Content sets live in `config/bulletin_content_sets.yaml` (`routine`, `elevated`) as
fake/example operational values for local validation. The host supplies authoritative
bulletin content during an acceptance run.
