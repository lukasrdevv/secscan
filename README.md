# secscan

**Offline** CLI that scans **local project folders** for leaked secrets and web-security misconfigurations.

[![CI](https://github.com/lukasrdevv/secscan/actions/workflows/ci.yml/badge.svg)](https://github.com/lukasrdevv/secscan/actions/workflows/ci.yml)

> secscan never opens a network socket. Pass a folder path — URLs are rejected.

## Demo

![secscan demo](assets/demo/secscan.gif)

TUI demo: generate with `vhs assets/demo/secscan-tui.tape` → `assets/demo/secscan-tui.gif`

[CLI SVG](assets/demo/secscan.svg) · [TUI tape](assets/demo/secscan-tui.tape) · regenerate with `vhs assets/demo/secscan.tape` / `vhs assets/demo/secscan-tui.tape`

<details>
<summary>Generate the GIFs locally with VHS</summary>

```bash
# https://github.com/charmbracelet/vhs
cargo install --path .
vhs assets/demo/secscan.tape
vhs assets/demo/secscan-tui.tape
```

</details>

## Install

```bash
# From source
cargo install --git https://github.com/lukasrdevv/secscan --locked

# Or clone and install
git clone https://github.com/lukasrdevv/secscan
cd secscan && cargo install --path . --locked
```

**Prebuilt binaries** (Windows + Linux) are attached to [GitHub Releases](https://github.com/lukasrdevv/secscan/releases) via the release workflow / cargo-dist. macOS is tested in CI; release artifacts focus on Windows and Linux.

## Quick start

```bash
secscan                      # interactive TUI (TTY only)
secscan ui .                 # same, explicit path
secscan config               # first-run prefs (theme, default folder, fix tool)
secscan init                 # writes .secscan.toml (+ optional --hook)
secscan secrets .            # scan working tree
secscan secrets . --history  # every commit diff
secscan secrets . --staged   # pre-commit / index only
secscan web .                # static web-security checks + A–F grade
secscan rules
secscan explain aws-access-key
```

Output formats: `--format table|json|sarif`. Exit non-zero with `--fail-on low|medium|high`.
Scripts/CI: the TUI never opens when stdout is not a TTY, or when `--no-tui`, `--json`, or `--sarif` is set.

## Terminal UI

`secscan` / `secscan ui [PATH]` opens a full-screen, keyboard-first UI (ratatui). Fully offline, folder-only, secrets always masked, and the tool never changes project files except confirmed exports / baseline writes.

### Keys

| Key | Action |
|-----|--------|
| `↑`/`↓` or `j`/`k` | Move |
| `Tab` | Switch list / detail |
| `Enter` | Start scan / open detail |
| `Esc` | Back |
| `/` | Filter findings |
| `1`–`4` | Severity filter (crit/high/med/low); `0` clears |
| `g` | Group by file → rule → flat |
| `s` | Sort severity → file → rule |
| `t` | Cycle fix-prompt style (cursor/claude/generic) |
| `c` | Copy selected fix prompt |
| `a` | Copy all (grouped) for current filter |
| `e` | Export `fix-prompts.md` + JSON/SARIF (confirm) |
| `i` | Add secret finding to baseline (confirm) |
| `r` | Rescan |
| `?` | Help overlay |
| `q` / `Ctrl+C` | Quit |

### Config location

UI prefs (default folder, theme, fix-prompt tool) live in a TOML file via the `directories` crate — **no tokens or keys**:

- Windows: `%APPDATA%\secscan\secscan\config.toml`
- macOS: `~/Library/Application Support/dev.secscan.secscan/config.toml`
- Linux: `~/.config/secscan/config.toml`

Run `secscan config` (or `secscan config --force`) to re-open the wizard.

## AI fix prompts

Every finding includes a short, ready-to-paste prompt for a coding AI. secscan stays fully offline — it only generates text (no network, no model calls). Prompts never include full secrets, only the masked snippet, and always end with **Change nothing else.**

```bash
secscan secrets . --fix-prompts          # findings + copyable prompts
secscan fix <id>                           # prompt for one finding (id from the table)
secscan fix <id> --tool cursor --copy      # Cursor @file prefix + clipboard
secscan fix --all --out fix-prompts.md     # Markdown checklist by severity
secscan fix --all --group                  # one prompt per rule with location list
```

![AI fix prompt demo](assets/demo/fix-prompts.gif)

For leaked secrets, the CLI also prints a separate warning (not inside the prompt): rotate the key now — removing it from the code does not make it safe if it is already in git history.

## What it checks

### `secscan secrets`

- Embedded rules for AWS, GitHub/GitLab, OpenAI/Anthropic, Stripe, Supabase service-role, Google, Slack, JWTs, PEM/OpenSSH keys, DB URLs, high-entropy `.env` assignments
- False-positive reduction: Shannon entropy, placeholders, `secscan:ignore`, path allowlists
- Risky files: unignored `.env*`, `id_rsa`, `*.pem`/`*.p12`, `credentials.json`, secret-looking files under `public/` / `dist/` / `.next/static`
- Masked snippets only (first 4 + last 2 characters)

### `secscan web`

Stack-aware static checks (Next.js, Express/Hono/Fastify, Vite/React, Vercel/Netlify, nginx, Docker):

1. Security headers (CSP/HSTS/…) including weak CSP
2. Cookie flags (`httpOnly` / `secure` / `sameSite`)
3. CORS wildcards / credentials / reflected Origin
4. Browser-exposed secrets (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`)
5. Dangerous patterns (XSS sinks, `eval`, SQL/command injection, disabled TLS, weak hashes, hardcoded JWT secrets)
6. Build hygiene (public source maps, sensitive files, `robots.txt`)
7. Offline dependency hygiene (unpinned/`latest`, git URLs, install scripts) — **no CVE claims**; use `npm audit` / `cargo audit`
8. Docker (`latest`, root user, secrets in `ENV`/`ARG`, `.dockerignore`)
9. Letter grade A–F with file:line, why, and fix

New web rules are one file implementing the `Check` trait.

## GitHub Action

```yaml
- uses: lukasrdevv/secscan/action@main
  with:
    path: .
    fail-on: high
    scan-web: true
    upload-sarif: true
```

## Compared to gitleaks & trufflehog

| | secscan | gitleaks | trufflehog |
|--|---------|----------|------------|
| Offline / no network | ✅ by design | ✅ (optional verify) | Often verifies via APIs |
| Secret scanning | ✅ | ✅ (mature) | ✅ (mature) |
| Web misconfig checks | ✅ (headers, CORS, cookies, XSS sinks, Docker, …) | ❌ | ❌ |
| SARIF | ✅ | ✅ | ✅ |
| Provider API validation | ❌ never | Optional | Common |
| Best at | Portfolio-friendly all-in-one local gate for secrets **and** web hygiene | High-signal secret hunting at scale | Verified secret leakage |

Use gitleaks/trufflehog when you need battle-tested secret corpora or live verification. Use secscan when you want a single offline binary that also reviews web config and refuses to phone home.

## Honest limitations

- **Static & heuristic** — encrypted archives, exotic encodings, and clever obfuscation can hide secrets.
- **False negatives happen** — a clean scan is not a guarantee.
- **False positives happen** — use `.secscan.toml` allowlists, baselines, and `secscan:ignore`.
- **No CVE database** — dependency findings are hygiene-only; run `npm audit` / `cargo audit`.
- **Not a substitute for code review, SAST, or pentests.**

## License

MIT — see [LICENSE](LICENSE).
