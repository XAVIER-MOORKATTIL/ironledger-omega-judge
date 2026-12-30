# IronLedger Omega Judge

Standalone adversarial judge suite for IronLedger Omega.

## Running Tests

- **Static/Worker Judge**: `python judge/run_all.py --target-repo /path/to/ironledger-omega --mode all`
- **Playwright Suite**: `npm run judge:browser`

## Modes

- `--seed <int>`: Deterministic seed for adversarial generation.
- `--strict`: Fails on `SKIP` or `FAIL`.
- `--allow-destructive`: Enables dangerous database-direct probes.
