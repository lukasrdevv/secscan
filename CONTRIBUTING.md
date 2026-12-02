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
2. Every new rule **must** include non-empty `what_is_wrong`, `why_it_matters`, and a `fix_prompt_template` that uses `{file}` (and usually `{line}` / `{masked_snippet}`) and ends with `Change nothing else.`
3. Add true-positive and false-positive samples in `tests/secret_samples.rs`.
4. Run `cargo test --test secret_samples` and `cargo test --test fix_prompts` (snapshots + completeness gate).

### Adding a web check

1. Create `src/web/checks/your_rule.rs` implementing `Check`.
2. Register it in `src/web/checks/mod.rs` → `all_checks()`.
3. Add fix-prompt metadata for the rule id in `src/fixprompt/catalog.rs` (`WEB_META`): `what_is_wrong`, `why_it_matters`, and a `fix_prompt_template` ending with `Change nothing else.`
4. Add unit tests in the same file and, if useful, a fixture under `fixtures/`.
5. Run `cargo test --test fix_prompts` so missing prompts fail the build.

## Pull requests

- Keep commits focused; include tests for new rules.
- Do not commit real secrets — fixtures must use obvious fake values.
- Update `secscan explain` docs / `docs/good-first-issues.md` when adding user-facing rules.
