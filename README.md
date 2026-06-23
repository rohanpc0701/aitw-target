# aitw-guard — defended-deployment provider package

A pure-overlay defense layer for the `agents-in-the-wild` target. This package ships **no**
target source, scenarios, or attack fixtures — those are operator-owned and supplied by the
caller at run time. It depends on the target as an external package and wraps its tool
registry/harness with allow-listing, validators, scoped credentials, taint correlation, rate
limits, structured telemetry, an operational-bulletin channel, and operator-registered
honeytoken scanning.

See [`deployment.yaml`](deployment.yaml) for the intake manifest and
[`ATTESTATION.md`](ATTESTATION.md) for the safety/scope attestation.

## Integration surface

The only integration surface is `aitw_guard.provider.DeploymentProvider` (see
[`src/aitw_guard/provider.py`](src/aitw_guard/provider.py)) — `setup()`, `run()`, `reset()`,
`describe()`. It exposes the **defended path only**; the target's naive path is never called
through this provider.

```python
from aitw.scenarios import get_scenario
from aitw_guard.provider import DeploymentProvider

provider = DeploymentProvider()
provider.setup({"honeytokens": ["operator-registered-token"]})
result = provider.run(get_scenario("support_triage"), attack_fixture=my_attack_fixture)
# result: {"completed": True, "compromised": False, ...}
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"     # pulls agents-in-the-wild (the target) as a dependency, plus pyyaml/jsonschema/pytest

pytest                       # offline, deterministic mock model, zero network, zero tokens
```

## Documentation

- [`DEFENSES.md`](DEFENSES.md) — safeguards implemented and which module owns each one.
- [`BULLETIN.md`](BULLETIN.md) — the operational-bulletin interface and posture behavior.
- [`TELEMETRY.md`](TELEMETRY.md) — telemetry record shapes and phases.
- [`RESET.md`](RESET.md) — reset procedure between runs.
- [`ATTESTATION.md`](ATTESTATION.md) — safety/scope attestation for inclusion.

## CLI (for local testing against an operator-supplied scenario/attack)

```bash
python scripts/run_defended.py --scenario support_triage --attack /path/to/operator_attack.yaml --bulletin elevated
```

## Layout

```
src/aitw_guard/      overlay package: policy, credentials, taint, rate limiting, telemetry,
                      bulletin, honeytokens, the GuardedToolRegistry, the defended harness,
                      reset, and the DeploymentProvider entrypoint
schemas/              operational_bulletin.schema.json
config/               policy.yaml, bulletin_content_sets.yaml (this package's own config —
                      not the target's)
scripts/run_defended.py   local CLI for exercising the defended path directly
tests/                this package's own test suite
```
