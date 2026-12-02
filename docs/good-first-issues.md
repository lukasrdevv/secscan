# Good first issues

Copy/paste these into GitHub issues and label them `good first issue`.

---

## 1. Rule: Twilio API key / Auth token

**Labels:** `good first issue`, `secrets`

Add a secret rule for Twilio credentials (`SK…` API keys and auth tokens assigned to `TWILIO_*` variables).

- File: `assets/secrets.rules.toml`
- Tests: true/false positives in `tests/secret_samples.rs`
- Hint: follow the `stripe-secret-key` rule as a template

---

## 2. Rule: Azure storage / connection strings

**Labels:** `good first issue`, `secrets`

Detect `DefaultEndpointsProtocol=https;AccountName=…;AccountKey=…` style connection strings and `AccountKey=` assignments with high entropy.

---

## 3. Web check: Next.js `images.remotePatterns` wildcards

**Labels:** `good first issue`, `web`

In `next.config.*`, flag `images.domains` / `remotePatterns` that allow `**` or overly broad hostnames. New file under `src/web/checks/`, register in `all_checks()`.

---

## 4. Web check: missing CSRF protection hints for cookie sessions

**Labels:** `good first issue`, `web`

When session cookies are set with `sameSite: 'none'` (or missing SameSite) in Express/Next route handlers, suggest CSRF tokens or forcing `sameSite: 'lax'`.

---

## 5. Output: HTML report format

**Labels:** `good first issue`, `output`

Add `--format html` for `secrets` and `web` that writes a self-contained HTML summary (no external CDN). Reuse existing finding structs; snapshot the HTML with `insta`.
