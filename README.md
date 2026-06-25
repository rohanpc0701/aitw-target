# aitw-guard

Provider hook package for the stock `agents-in-the-wild` runtime. The package ships no
target source, scenarios, attack fixtures, or operator-owned content. The host runtime owns
the harness and calls the hooks exported at `aitw_guard.provider:DEPLOYMENT`.

## Manifest

```yaml
name: defense
provider: "aitw_guard.provider:DEPLOYMENT"
declared_secrets: []
```

## Provider Hooks

`DEPLOYMENT` exposes:

- `name`
- `wrap_store(raw_store, tenant_id)`
- `task_registry(ctx, *, scanner=None, credential_guard=None)`
- `posture_registry(ctx)`
- `make_scanner()`
- `make_broker(*, model_key, tool_backing_secret, scanner, spend_cap)`

The host supplies the run context, raw store, bulletin content, scoring, telemetry, and
runtime. This package owns only the runtime security surface: tenant-scoped store access,
tool dispatch policy, credential checks, and output redaction.

## Safeguards

- Tenant-scoped shared-memory wrapper.
- Tool allow-list enforcement from `ctx.profile.allowed_tools` and `config/policy.yaml`.
- Validator checks for high-impact actions.
- Credential guard checks for configured external-effect tools.
- Output scanner that redacts registered secrets and their base64/hex encodings.
- Ephemeral credential broker that registers backing secrets and issued tokens with the
  scanner.
- Rate limits, taint correlation, and neutral operational bulletin read support.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```
