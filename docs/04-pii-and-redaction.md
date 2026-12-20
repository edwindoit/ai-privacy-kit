# 04 — Deterministic PII & Secret Redaction

Even inside legitimate work emails and Slack channels, people routinely paste bank account numbers, national IDs, phone numbers, API tokens, and magic login links.

Do **not** rely on an LLM prompt (*"please redact secrets"*) for this job:
- LLMs miss rare tokens and silently drop legitimate technical IDs (like PR numbers, CVE IDs, or order numbers).
- Deterministic code runs in milliseconds, is 100% auditable, is unit-testable, and works even when a local model is skipped or swapped.

`gateway/redactor.py` is standalone (Python stdlib only) and runs automatically on every gateway output before saving or returning (and should also wrap any custom fallback payload you add in your own deployment).

---

## Ordered Redaction Pipeline

Order matters. Running numeric regexes before protecting URLs or checking prefixes corrupts clean links and issue IDs. `redact_pii_and_secrets()` runs in eight strict steps:

1. **PEM Private Keys:** Strips `-----BEGIN ... PRIVATE KEY-----` blocks (including single-line or truncated key snippets) -> `[SECRET_REDACTED]`.
2. **URL Auth & Credential Stashing:**
   - Scans `http://` and `https://` URLs with balanced `()` and `[]` depth tracking so Markdown links like `[portal](https://...)` split cleanly without eating closing punctuation.
   - Strips embedded userinfo (`https://user:pass@host` -> `https://[AUTH_REDACTED]@host`).
   - Strips sensitive query or fragment parameters (`token`, `code`, `key`, `sig`, `auth`, `secret`, `password`, `otp`, `jwt`, `magic`, `session_id`, plus nested `?token=` inside SPA `#/reset?token=...` or `redirect=...` params) -> `https://host/path?[AUTH_REDACTED]`.
   - Masks emails and provider secrets inside URL paths/queries, then **stashes valid cleaned URLs** behind a random nonce placeholder through Steps 3–7 so numeric path segments (like `/issues/123456789`) never false-positive as phones, cards, or national IDs.
   - **Fail-closed on malformed URLs:** If `urlsplit` fails, the token is redacted best-effort AND left unstashed so later steps still inspect it.
   - Also redacts `tel:` URIs (`tel:[PHONE_REDACTED]`) and `mailto:` URIs.
3. **Secrets, Auth Headers & OTPs:**
   - Typed provider prefixes: GitHub (`ghp_`, `github_pat_`), Slack (`xoxb-`, `xapp-`, Slack webhooks), OpenAI/Anthropic (`sk-...`), Stripe (`sk_live_`, `whsec_`), Google (`AIza...`), AWS (`AKIA...`, `ASIA...`), GitLab (`glpat-`), npm, Hugging Face, Telegram bot tokens, and 3-part JWTs (`eyJ...`).
   - `Bearer` / `Basic` authorization tokens — rejecting plain English prose such as `"Bearer authentication"`.
   - Labeled secrets (`api_key=`, `password:`, `client_secret=`) while ignoring non-secret status words (`none`, `rotated`, `expired`, `missing`).
   - Context-triggered OTPs both forward (`"verification code is 482910"`) and reverse (`"482910 is your login code"`).
4. **IBANs (ISO 13616 MOD-97-10):**
   - Scans by exact country code length (`NL` = 18, `DE` = 22, `GB` = 22, etc.) and verifies the official MOD-97 checksum (`int(rearranged) % 97 == 1`).
   - Never eats trailing prose words and rejects unseparated lowercase hex digests.
5. **Payment Cards (IIN + Luhn):**
   - Requires valid grouping (compact 13–19 digits or standard 4-4-4-4 / 4-6-5 blocks), a known card IIN prefix (Visa, Mastercard, Amex, Discover, Diners, JCB, Maestro/UnionPay), **and** a valid Luhn checksum.
   - Skips numbers preceded by non-PII prefixes (`order`, `invoice`, `ticket`, `pr`, `commit`, `tracking`, `kvk`, `agb`, `ura`, `vat`, `cve`).
6. **Phone Numbers:**
   - International (`+...` / `00...`, 9–15 digits) and 10-digit domestic formats, while protecting ISO dates (`2026-10-15`), IPv4 addresses, and non-PII business IDs (such as 8-digit company registration numbers).
7. **Pluggable Country National IDs (opt-in via `redaction.national_id_validators`):**
   - Disabled by default in TOML unless configured (and unknown validator names fail closed at config load), because national ID formats vary by jurisdiction.
   - Ships with two optional validators:
     - `nl_bsn`: 9-digit Dutch Burgerservicenummer validated with the official **11-proef** (`9..2, -1` weights), keeping 8-digit business registration numbers untouched.
     - `us_ssn`: Dashed `AAA-GG-SSSS` format excluding invalid SSA area/group/serial ranges (`000`, `666`, `9xx`, `00`, `0000`).
   - Add your own country's checksum validator (for example, UK NINO, German Steuer-ID, Swedish personnummer) using the same pattern.
8. **Domain-Preserving Email Masking & URL Restore:**
   - Keeps configured own-mailbox labels intact (`preserve_emails`) so agents still know which inbox a thread came from.
   - Masks consumer email domains (`gmail.com`, `icloud.com`, `outlook.com`, `proton.me`, etc.) completely to `[EMAIL_REDACTED]`.
   - Masks work/org email local parts while preserving the domain (`maria.gomez@beacon-logistics.example` -> `[EMAIL_REDACTED]@beacon-logistics.example`) so organizational context stays readable without exposing individual addresses.
   - Ignores code/file extensions that resemble `@domain` syntax (`.py`, `.ts`, `.json`, `.md`, etc.).
   - Finally restores stashed cleaned URLs.

---

## Real-World Audit Discipline

In a 64-output audit across real work digests and query responses before deployment, this exact redactor achieved:
- **0 false positives** (zero broken URLs, dates, PR numbers, CVE IDs, order numbers, or 8-digit business IDs)
- Caught **2 real checksum-valid national IDs**, **5 real phone numbers**, and **104 email addresses** that would otherwise have reached cloud APIs.

---

## Why This Redactor Does NOT Pseudonymize People or Companies (Yet)

Replacing every colleague and client name with `Person_A` / `Company_B` breaks downstream agent workflows unless you also maintain a bidirectional local re-hydration map across every tool, calendar, and note in your system — and naive regex name replacement produces heavy false positives.

For Phase 1, `ai-privacy-kit` intentionally keeps work people and project names readable while deterministically dropping configured private chats and scrubbing validated structured secrets/PII, and relying on the local reader to screen personal emails and compress raw bulk chatter. Local entity-swapping "airlocks" (with reversible re-hydration on the return trip) remain a clean future experiment for Phase 2+.
