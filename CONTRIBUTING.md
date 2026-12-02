# Contributing to secscan

Thanks for helping make secret and web-security scanning better.

## Principles

1. **Offline & local only** — no HTTP clients, telemetry, or update checks.
2. **Read-only scans** — never modify files under the scan root.
3. **Mask secrets** — output shows at most the first 4 and last 2 characters.
4. **Honest heuristics** — document false-positive/negative limits; don't claim CVE matches.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

### Adding a secret rule

1. Append a `[[rules]]` block to `assets/secrets.rules.toml`.
2. Add true-positive and false-positive samples in `tests/secret_samples.rs`.
3. Run `cargo test --test secret_samples`.

### Adding a web check

1. Create `src/web/checks/your_rule.rs` implementing `Check`.
2. Register it in `src/web/checks/mod.rs` → `all_checks()`.
3. Add unit tests in the same file and, if useful, a fixture under `fixtures/`.

## Pull requests

- Keep commits focused; include tests for new rules.
- Do not commit real secrets — fixtures must use obvious fake values.
- Update `secscan explain` docs / `docs/good-first-issues.md` when adding user-facing rules.
