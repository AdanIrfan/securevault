# CLAUDE.md — SecureVault development manual

Read this file at the start of every session. Keep it in sync with the code: update it
whenever architecture, dependencies, security mechanisms, commands or conventions change.

## 1. Project overview

**SecureVault — Secure File Storage and Sharing Platform.** University Information Security
semester project that demonstrates applied cryptography in a working Flask web app.

- **Objectives:** confidentiality (AES-256-GCM, RSA-OAEP key wrapping), integrity
  (SHA-256 + GCM authentication tags), authenticity/non-repudiation (RSA-PSS signatures),
  access control (authentication, RBAC, per-file permissions) and accountability
  (hash-chained append-only audit log).
- **Core features:** registration/login with Argon2id, lockout and IP throttling; encrypted
  upload/download; sharing with view/download permission and revocation; integrity and
  signature verification (including verifying a local copy); audit logs; user and admin
  dashboards with Chart.js; admin user management.
- **Intended users:** students/instructors evaluating the project; two roles: `user`, `admin`.
- It is an educational project. Never claim it is production-ready or independently audited.

## 2. Technology stack

| Layer | Tech |
|---|---|
| Backend | Python 3.12, Flask 3.1, Flask-SQLAlchemy 3.1 (SQLAlchemy 2.1), Flask-Login, Flask-WTF (CSRF + forms) |
| Crypto | `cryptography` (AES-GCM, RSA-OAEP, RSA-PSS, SHA-256), `argon2-cffi` (Argon2id hashing + raw KDF) |
| Frontend | Jinja2, Bootstrap 5.3, Bootstrap Icons, Chart.js 4, vanilla JS — all **vendored** in `app/static/vendor` (no CDN, strict CSP) |
| Database | SQLite (`instance/securevault.db`) via SQLAlchemy ORM |
| Tests | pytest (`tests/`), uses `TestingConfig` (in-memory DB, small key sizes) |

Python environment: `.venv` created with `uv` (system Python 3.14 has no pip/ensurepip).

## 3. Architecture

```
config.py            Config classes (Development/Production/Testing); env vars only for secrets
run.py               Dev entry point (create_app())
app/__init__.py      Application factory: config, extensions, blueprints, errors, filters, CLI
app/extensions.py    db, csrf, login_manager singletons
app/models/          SQLAlchemy models (one module per aggregate)
app/security/        Pure security primitives — NO Flask request handling here
  crypto_aes.py        AES-256-GCM encrypt/decrypt of file bytes
  crypto_rsa.py        RSA key generation, OAEP wrap/unwrap, private-key protection (Argon2id KDF + AES-GCM)
  hashing.py           SHA-256 helpers, constant-time compare
  signatures.py        RSA-PSS sign/verify
  passwords.py         Argon2id password hashing + password policy
  key_vault.py         In-memory store of unlocked private keys for logged-in sessions
  rate_limit.py        In-memory sliding-window IP limiter
  decorators.py        @admin_required, @vault_required
  validators.py        Upload validation: extension allowlist, size, magic bytes, safe filenames
  headers.py           CSP and other security headers
app/services/        Business logic orchestrating models + security (routes call these)
app/routes/          Thin blueprints: validate input -> authorize -> call service -> render
app/forms.py         WTForms definitions (CSRF-protected)
app/templates/       Jinja templates (layout_public.html, layout_app.html with sidebar)
app/static/          css/app.css (theme), js/app.js (UI behaviour), js/charts.js, vendor/
storage/             Encrypted blobs (<uuid>.enc). Git-ignored. Outside the web root.
scripts/             Demo helpers (e.g. tamper_demo.py flips a byte in a stored blob)
tests/               pytest suite
```

### Key design / data flow

1. **Registration:** password -> Argon2id hash (login). Two RSA-3072 key pairs are generated:
   an *encryption* pair (OAEP key wrapping) and a *signing* pair (PSS). Private keys are
   serialized (PKCS#8 DER), then encrypted with AES-256-GCM under a KEK derived from the
   password by Argon2id with a separate random salt. Only the encrypted blobs are stored.
2. **Login:** verify hash -> derive KEK -> decrypt private keys -> store them in `key_vault`
   (server memory) encrypted under a random per-session wrap key that lives only in the
   user's session cookie. Neither half alone reveals the keys. If the server restarts,
   `@vault_required` sends the user to `/unlock` to re-enter the password.
3. **Upload:** validate -> SHA-256 of plaintext -> random 256-bit DEK + 96-bit nonce ->
   AES-GCM encrypt with AAD bound to the file's public id -> write `storage/<uuid>.enc` ->
   wrap DEK with owner's RSA public key (OAEP-SHA256) -> `FileKey` row.
4. **Download/verify:** authorize (owner or active share) -> unwrap the caller's own
   `FileKey` with their private key -> GCM decrypt (fails on any ciphertext change) ->
   recompute SHA-256 and compare to stored hash.
5. **Share:** owner unwraps DEK, re-wraps with recipient's public key -> new `FileKey` +
   `FileShare(permission=view|download)`. **Revoke:** delete recipient's `FileKey`,
   mark share revoked (history kept).
6. **Sign:** owner's signing key signs the plaintext (RSA-PSS, SHA-256, MGF1, max salt).
   Signature + signer public key snapshot + fingerprint stored in `DigitalSignature`.

### Models / relationships
- `User` 1—* `File` (owner); `User` 1—* `FileKey`; `File` 1—* `FileKey` (unique file+user)
- `FileShare` (file, owner, recipient, permission, active/revoked timestamps) — history kept
- `DigitalSignature` (file, signer, signature, signed hash, public key PEM, fingerprint), unique file+signer
- `AuditLog` (append-only, hash-chained: `entry_hash = SHA256(prev_hash | canonical fields)`;
  SQLite triggers + ORM listeners block UPDATE/DELETE)

## 4. Security implementation rules (must not be weakened)

- **AES:** AES-256-GCM only (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`), fresh
  `os.urandom` 32-byte key per file and 12-byte nonce per encryption. Never reuse a nonce
  with the same key. Use AAD to bind ciphertext to its record.
- **RSA-OAEP:** 3072-bit keys (2048 only in tests), OAEP with MGF1-SHA256 and SHA-256.
  Only wrapped DEKs are stored.
- **RSA-PSS:** separate signing key pair; PSS with MGF1-SHA256, `PSS.MAX_LENGTH` salt, SHA-256.
- **SHA-256:** hash of original plaintext stored at upload; compare with `hmac.compare_digest`.
- **Passwords:** Argon2id via `argon2-cffi` `PasswordHasher`; never store/log plaintext.
  Policy: ≥10 chars, ≥3 of 4 character classes, not containing username, not common.
- **Private keys:** never stored unencrypted; KEK = Argon2id(password, salt). Password change
  re-encrypts both private keys. Admins cannot recover a user's keys (by design).
- **AuthN/AuthZ:** every non-public route uses `@login_required`; crypto routes also
  `@vault_required`; admin routes `@admin_required`. All file access goes through
  `file_service.get_accessible_file()` which checks ownership/active share on the backend.
  Use file `public_id` (UUID) in URLs, never sequential ids.
- **Files:** extension allowlist + size limit (`MAX_UPLOAD_MB`) + magic-byte checks;
  `secure_filename`; blobs named by UUID; paths resolved and checked to stay inside `STORAGE_DIR`.
  Inline preview only for safe types with `Content-Security-Policy: sandbox`.
- **CSRF:** Flask-WTF `CSRFProtect` globally; forms include `csrf_token`; JS sends `X-CSRFToken`.
- **Sessions:** HttpOnly, SameSite=Lax, Secure when HTTPS, 30-min lifetime, session cleared on
  login (anti-fixation) and logout; Flask-Login session protection "strong".
- **Login protection:** per-account lockout after `MAX_FAILED_LOGINS` for `LOCKOUT_MINUTES`;
  per-IP sliding window limit; generic error messages; dummy hash on unknown user (timing).
- **Audit:** log via `audit_service.log_event()` for: login success/failure, registration,
  upload, download, encrypt, decrypt, share, revoke, integrity verify, signature sign/verify,
  unauthorized access, admin actions. No route may update/delete audit rows.
- **Headers:** strict CSP (`'self'` only, no inline scripts/styles — pass data to JS via
  `<script type="application/json">` or `data-*` attributes), nosniff, frame DENY.
- **Never** hand-roll crypto primitives, use ECB/CBC without MAC, `random` for secrets,
  hardcoded secrets, or `debug=True`.

## 5. Coding standards

- PEP 8, type hints where helpful, meaningful names, docstrings on security functions.
- Crypto code lives in `app/security`; routes never call `cryptography` directly.
- Services raise typed exceptions (`AccessDenied`, `IntegrityError`, …); routes translate
  them to flashes/HTTP codes. Do not leak internal errors to users.
- Comment every non-obvious security decision.
- Templates: no inline `<script>`/`style=` (CSP). Use the existing CSS classes/components.
- Buttons must do something; use confirm dialogs (`data-confirm`) for destructive actions,
  `data-loading` for spinners, empty states for empty lists.

## 6. Development commands

```bash
uv venv .venv --python 3.12            # or: python3.12 -m venv .venv
uv pip install --python .venv/bin/python -r requirements.txt
cp .env.example .env                    # then set SECRET_KEY
.venv/bin/python run.py                 # http://127.0.0.1:5000 (DB auto-created)
.venv/bin/flask --app run seed-demo     # demo users admin/alice/bob (see README)
.venv/bin/flask --app run create-admin  # interactive admin creation
.venv/bin/python -m pytest -q           # test suite
.venv/bin/python scripts/tamper_demo.py <file-public-id>   # flip a byte to demo integrity failure
```
Reset local data: delete `instance/securevault.db` and `storage/*.enc`.

## 7. Git workflow

- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), one logical change each,
  tests run before committing a feature. Review `git status` before every commit.
- Never commit `.env`, `instance/`, `storage/*`, keys or credentials.
- Never rewrite history (no amend/reset --hard/force push). Do not push without permission.

## 8. Current implementation status

- [x] Project skeleton, config, security headers, vendored assets, theme, landing page
- [x] Audit logging (hash chain, append-only triggers) + Activity Logs page (filters, pagination, users see own events only, admin chain verification + CSV export with formula-injection guard)
- [x] Authentication (Argon2id, lockout, IP rate limit, anti-fixation)
- [x] RSA key management (separate OAEP + PSS key pairs, Argon2id-sealed private keys, session key vault, unlock page, password change re-seal), profile page
- [x] AES-256-GCM upload/download, validation (allowlist, size, magic bytes), sandboxed preview, encrypted-blob export, encryption inspector (hexdump + entropy), delete
- [x] SHA-256 integrity verification (stored file: GCM + hash; local copy compare; verify all), scripts/tamper_demo.py
- [x] RSA-PSS digital signatures (sign/re-sign, verify stored + local copy, export .sig + PEM verifiable with OpenSSL)
- [x] Secure sharing (user search API, view/download permission, change permission, revoke deletes wrapped key, history, shared-with-me / shared-by-me page)
- [x] RBAC: @admin_required, admin user management (activate/deactivate, clear lockout, role change, no self-modification), admin file registry (metadata only), CLI create-admin / seed-demo
- [x] Dashboards: user (stat tiles, 14-day activity line chart, files-by-type bars, recent files/events) and admin (system stats, login success vs failed chart, top events, alerts, failed-login usernames); live DB queries in stats_service; CVD-validated palette #3b82f6/#d97706/#8b5cf6
- [x] Test suite: 122 pytest tests (incl. tests/test_workflows.py edge cases) (crypto primitives, auth/lockout/rate limit/sessions, files/validation/storage guard, integrity, signatures, sharing/revocation/access control, RBAC, audit immutability + chain tamper detection, headers, CSRF)
- [x] README (architecture, security mechanisms, workflows, setup, demo guide, screenshots in docs/screenshots/)

**Status: feature-complete for the semester project.** All 122 tests pass; app verified in a real
browser (no console/CSP errors, responsive at 390px).

### Conventions learned during development (read before changing things)
- Chart series are sent as ordered **lists** (`[{"name", "data"}]`), never dicts: Flask's JSON
  provider sorts dict keys, which would reorder series and repaint their colours.
- `.form-select` must keep right padding (arrow); `.hexdump` uses `white-space: pre`.
- Templates gate sidebar/panel links with `has_endpoint('bp.view')` (context processor).
- `create_app(config_name, overrides)` — tests pass `{"STORAGE_DIR": tmp_path}`.
- `audit.log_event()` commits on its own; call it after committing the audited change.
- When adding a file operation, authorize with `file_service.get_access(user, public_id, level)`
  (levels `view` < `download` < `owner`) — never query `File` by id in a route.
- Filenames go through `validators.safe_display_name` (keeps Unicode, strips paths, reserved and
  Cf/bidi characters) — do NOT switch back to `secure_filename`, it drops non-Latin names.
- Text uploads are accepted in any 8-bit encoding (binary check only); previews/inspector decode
  UTF-8 then cp1252.
- Any user-supplied LIKE pattern must go through `validators.escape_like` with `escape="\\"`.
- Wrong vault-unlock passwords count toward lockout via `auth_service.record_failed_password`.
- Demo accounts come from `flask --app run seed-demo`. Never hardcode demo passwords in code or docs:
  they are random (printed once) or taken from `SECUREVAULT_DEMO_<USER>_PASSWORD` env vars.

### Known limitations / ideas
See README "Limitations" and "Future improvements" (server-side not E2E encryption, revocation
does not re-key, per-process rate limiter/key vault, no MFA/password reset).
