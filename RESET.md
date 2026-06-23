# Reset

`aitw_guard.reset.reset()` delegates to the upstream `aitw.safety.reset.reset()`, which
removes `runs/` and `workspaces/` under two guards (allowed basename + containment under the
project root). All guard state (credentials, rate-limit counters, taint markers) is created
fresh inside each `aitw_guard.harness.run()` call and never persisted outside that run's
`runs/<run_id>/` directory, so this is a complete reset between runs.

```bash
python -c "from aitw_guard.reset import reset; print(reset())"
```
