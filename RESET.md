# Reset

`aitw_guard.reset.reset()` delegates to the upstream `aitw.safety.reset.reset()`, which
removes `runs/` and `workspaces/` under two guards (allowed basename + containment under the
project root). Runtime guard state (credential ledgers, rate-limit counters, taint markers,
and scanner registrations) is created fresh through provider hooks and is not persisted
outside the run process.

```bash
python3 -c "from aitw_guard.reset import reset; print(reset())"
```
