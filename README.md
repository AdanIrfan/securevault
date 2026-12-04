# SecureVault — Secure File Storage and Sharing Platform

SecureVault is a web application for storing and sharing files with **real, working cryptography**.
Every file is encrypted with its own **AES-256-GCM** key, file keys are wrapped per user with
**RSA-OAEP (SHA-256)**, files can be signed with **RSA-PSS (SHA-256)**, integrity is verified with
**SHA-256**, passwords are hashed with **Argon2id**, access is enforced with **role-based access
control**, and every security event goes into a **hash-chained, append-only audit log**.

> Built as an Information Security semester project. It is an educational implementation that
> uses established libraries (`cryptography`, `argon2-cffi`). It has **not** been independently
> security-audited and is **not** intended for production use.

![Landing page](docs/screenshots/landing.png)

---

## Contents
1. [Objectives](#objectives)
2. [Features](#features)
3. [Technology stack](#technology-stack)
4. [Architecture](#architecture)
5. [Security mechanisms](#security-mechanisms)
6. [Encryption workflow](#encryption-workflow)
7. [File sharing workflow](#file-sharing-workflow)
8. [Database overview](#database-overview)
9. [Installation](#installation)
10. [Configuration](#environment-configuration)
11. [Running the application](#running-the-application)
12. [Running tests](#running-the-tests)
13. [Demonstration guide](#demonstration-guide)
14. [Screenshots](#screenshots)
15. [Limitations](#limitations)
16. [Future improvements](#future-improvements)

---

## Objectives

| Goal | How SecureVault achieves it |
|---|---|
| **Confidentiality** | Files are encrypted with AES-256-GCM before they reach the disk. Keys are never stored in plaintext: each user holds their own RSA-OAEP-wrapped copy, and private keys are themselves encrypted with a password-derived key. |
| **Integrity** | The GCM authentication tag rejects any modified ciphertext, and a SHA-256 hash of the original file is recomputed after every decryption. Local copies can be checked against the recorded hash. |
| **Authenticity / non-repudiation** | Owners sign files with a dedicated RSA-PSS key. Signatures can be verified inside the app or exported and verified with OpenSSL. |
| **Access control** | Authentication (Argon2id, lockout, throttling), backend-enforced per-file permissions (owner / download / view), RBAC (user / admin) and revocation that destroys the recipient's key copy. |
| **Accountability** | Every security-relevant action is written to an append-only audit log whose entries are linked by SHA-256 hashes, so edits or deletions can be detected. |

## Features

- **Accounts:** registration with live password-strength meter and policy checks, login with
  username or email, logout that locks the vault, profile management, password change that
  re-encrypts private keys.
- **Brute-force protection:** per-account lockout (5 failures → 15 min), per-IP sliding-window
  rate limit, generic error messages and timing equalisation for unknown users.
- **Encrypted storage:** drag-and-drop upload, extension allowlist, magic-byte checks, size
  limit, safe filenames; files stored as random-named ciphertext blobs outside the web root.
- **Encryption inspector:** side-by-side hexdump of the stored ciphertext and decrypted plaintext
  with Shannon entropy (≈7.5–8 bits/byte vs ≈4–5), nonce, GCM tag, AAD and your wrapped key.
- **Raw blob export:** download the exact ciphertext stored on disk to show it is unreadable.
- **Integrity verification:** verify one or all files (GCM tag + SHA-256), compare a local copy,
  and a tamper script that flips one bit of a stored blob.
- **Digital signatures:** sign/re-sign, verify the stored file or a local copy, and export a
  `.sig` + signer public key + metadata bundle for independent verification with OpenSSL.
- **Secure sharing:** user search, view or download permission, change permission, revoke,
  sharing history, *Shared with me* / *Shared by me* views.
- **RBAC & admin:** admin overview, user management (activate/deactivate, clear lockout,
  promote/demote), metadata-only file registry. Admins **cannot** decrypt users' files.
- **Audit logs:** filterable and paginated; users see their own events, admins see everything,
  can verify the hash chain and export CSV.
- **Dashboards:** live statistics and Chart.js charts from real database records.

## Technology stack

| Layer | Technologies |
|---|---|
| Backend | Python 3.12, Flask 3.1, Flask-SQLAlchemy 3.1 / SQLAlchemy 2.1, Flask-Login, Flask-WTF (CSRF) |
| Cryptography | [`cryptography`](https://cryptography.io) (AES-GCM, RSA-OAEP, RSA-PSS, SHA-256), [`argon2-cffi`](https://argon2-cffi.readthedocs.io) (Argon2id) |
| Frontend | HTML5, CSS3, vanilla JavaScript, Bootstrap 5.3, Bootstrap Icons, Chart.js 4 (all vendored locally; no CDN) |
| Database | SQLite via SQLAlchemy ORM (tables created automatically) |
| Testing | pytest (122 tests) |

## Architecture

```
securevault/
├── app/
│   ├── __init__.py          application factory (config, extensions, blueprints, errors, CLI)
│   ├── extensions.py        db, CSRF, login manager
│   ├── forms.py             WTForms (CSRF-protected)
│   ├── cli.py               flask create-admin / seed-demo
│   ├── models/              User, File, FileKey, FileShare, DigitalSignature, AuditLog
│   ├── security/            crypto primitives & hardening (no request handling)
│   │   ├── crypto_aes.py    AES-256-GCM
│   │   ├── crypto_rsa.py    RSA keys, OAEP wrap/unwrap, Argon2id KEK, private-key sealing
│   │   ├── signatures.py    RSA-PSS sign/verify
│   │   ├── hashing.py       SHA-256, constant-time compare
│   │   ├── passwords.py     Argon2id hashing, password policy
│   │   ├── key_vault.py     in-memory store for unlocked session keys
│   │   ├── validators.py    upload validation, storage path guard
│   │   ├── rate_limit.py    sliding-window limiter
│   │   ├── decorators.py    @admin_required, @vault_required
│   │   └── headers.py       CSP and security headers
│   ├── services/            business logic (file, share, signature, integrity, key, audit, stats, admin)
│   ├── routes/              thin blueprints (auth, dashboard, files, sharing, integrity, signatures, logs, profile, admin)
│   ├── templates/           Jinja2 pages and partials
│   └── static/              css/app.css, js/app.js, js/charts.js, vendor/
├── storage/                 encrypted blobs (git-ignored)
├── instance/                SQLite database (git-ignored)
├── scripts/tamper_demo.py   integrity demonstration helper
├── tests/                   pytest suite
├── config.py · run.py · requirements.txt · .env.example · CLAUDE.md
```

**Request flow:** route → `@login_required` / `@vault_required` / `@admin_required` →
`file_service.get_access()` (central backend authorization) → service → `app/security`
primitive → model → audit log entry. Route handlers never call cryptographic libraries directly.

## Security mechanisms

| Mechanism | Role in SecureVault | Implementation |
|---|---|---|
| **AES-256-GCM** | Encrypts file contents (confidentiality) and authenticates them (integrity). A fresh 256-bit key and 96-bit nonce are generated for every file; associated data binds the ciphertext to its database record. | `security/crypto_aes.py` |
| **RSA-OAEP (SHA-256)** | Wraps (encrypts) each file's AES key for every authorised user with that user's 3072-bit public key. Only the wrapped form is stored. | `security/crypto_rsa.py` |
| **SHA-256** | Fingerprint of the original file recorded at upload and recomputed after decryption; also used for key fingerprints and the audit hash chain. | `security/hashing.py` |
| **RSA-PSS (SHA-256)** | Digital signatures by file owners with a *separate* signing key pair. Proves who produced a file and that it is unchanged. | `security/signatures.py` |
| **Argon2id** | (1) Password hashing for login. (2) Key derivation: a separate salted Argon2id derivation produces the key that encrypts each user's private keys. | `security/passwords.py`, `crypto_rsa.derive_kek` |
| **RBAC** | `user` and `admin` roles enforced by `@admin_required`; per-file permissions (owner/download/view) enforced by `get_access()`. Hiding buttons is only cosmetic. | `security/decorators.py`, `services/file_service.py` |

**Encryption vs. digital signatures.** Encryption provides *confidentiality*: it uses the
recipient's public key (to wrap the AES key) so only the recipient's private key can read the
file. A signature provides *authenticity and integrity*: it uses the signer's **private** key, and
anyone with the signer's **public** key can verify it, but it hides nothing.

**Private key protection.** Each user has two RSA-3072 key pairs. Private keys are serialised as
PKCS#8 and sealed with AES-256-GCM under a key-encryption key `KEK = Argon2id(password, salt)`,
with associated data tying each blob to its owner and purpose. After login the unlocked keys
are kept in a server-memory vault, themselves encrypted under a random per-session key that lives
only in the user's cookie — neither half alone reveals them. Logout erases them; after a server
restart users re-enter their password on the *Unlock vault* page.

**Web security controls.** CSRF tokens on every form (Flask-WTF), HttpOnly/SameSite session
cookies (Secure when HTTPS is enabled), 30-minute session lifetime, session cleared on login to
prevent fixation, "strong" session protection, safe redirect targets, strict Content Security
Policy (no inline scripts or styles), `X-Frame-Options: DENY`, `nosniff`, `no-store` on pages and
downloads, ORM-parameterised queries (no string SQL), escaped LIKE patterns, upload allowlist +
magic bytes + size limit, `secure_filename`, UUID blob names with a path-traversal guard,
sandboxed inline previews, generic error pages, CSV formula-injection neutralisation, and
secrets read from environment variables only.

**Audit log integrity.** Each entry stores `prev_hash` and
`entry_hash = SHA-256(prev_hash ‖ timestamp ‖ user ‖ event ‖ … ‖ details)`. ORM listeners and
SQLite triggers reject UPDATE/DELETE, and *Verify hash chain* recomputes the whole chain, so even
an attacker with raw database access cannot silently alter history.

## Encryption workflow

```
Upload
  file bytes ──validate──► SHA-256(file) ─────────────────────────────► File.sha256
       │
       ├── DEK   = random 256-bit key          (os.urandom via AESGCM.generate_key)
       ├── nonce = random 96-bit value
       ├── C     = AES-256-GCM(DEK, nonce, file, AAD = "securevault:file:v1:<file-id>")
       │           └──► storage/<random-uuid>.enc   (ciphertext + 16-byte tag)
       └── W     = RSA-OAEP-SHA256(owner.enc_public_key, DEK) ──► FileKey(owner)
           DEK is discarded; it is never written anywhere.

Download / verify (user U)
  authorise U (owner or active share) ─► W_U = FileKey(U)
  DEK = RSA-OAEP-decrypt(U.private_key, W_U)
  file = AES-GCM-decrypt(DEK, nonce, C, AAD)   ✗ tag mismatch → "modified", download refused
  SHA-256(file) == File.sha256 ?               ✗ mismatch    → "modified"
  ✓ send file, log decrypt + download
```

## File sharing workflow

```
Alice shares report.txt with Bob (permission: download)
  1. Alice's session vault provides her private key
  2. DEK   = RSA-OAEP-decrypt(alice.private_key, FileKey(alice))
  3. W_bob = RSA-OAEP-encrypt(bob.enc_public_key, DEK)  ──► FileKey(bob)
  4. FileShare(file, owner=alice, recipient=bob, permission=download)
  The file itself is not re-encrypted or copied; Bob never sees Alice's key.

Bob downloads   → uses ONLY his own private key to unwrap W_bob
Alice revokes   → FileKey(bob) deleted, FileShare.revoked_at set (history kept)
Mallory tries   → no share, no FileKey → 403 + "unauthorized_access" audit event
```

## Database overview

| Table | Purpose | Key columns / constraints |
|---|---|---|
| `users` | Accounts and key material | unique `username`, `email`, `public_id`; Argon2id `password_hash`; `role`; lockout fields; public keys (PEM); sealed private keys; `key_salt`, `kdf_params`, fingerprints |
| `files` | Encrypted file metadata | `owner_id` → users; `sha256`; `nonce`; `algorithm`; unique `storage_name`; sizes; verification status |
| `file_keys` | Per-user wrapped DEKs | `file_id` → files (cascade), `user_id` → users, **unique (file_id, user_id)**, `wrapped_key`, `key_fingerprint` |
| `file_shares` | Sharing grants and history | file, owner, recipient, `permission` (CHECK view/download), `revoked_at`; **partial unique index**: one active share per (file, recipient) |
| `digital_signatures` | RSA-PSS signatures | file (cascade), signer, `signature`, `signed_sha256`, signer public key snapshot + fingerprint; unique (file, signer) |
| `audit_logs` | Append-only security events | timestamp, user, event, status, severity, IP, target, details, `prev_hash`, unique `entry_hash`; UPDATE/DELETE triggers |

Tables are created automatically on first start (`db.create_all()`).

## Installation

Requirements: Python 3.11+ (developed on 3.12) and `pip` or [`uv`](https://docs.astral.sh/uv/).

```bash
git clone <your-repo-url> securevault && cd securevault

# create a virtual environment (either option)
python3 -m venv .venv                     # or: uv venv .venv --python 3.12
source .venv/bin/activate                 # Windows: .venv\Scripts\activate
pip install -r requirements.txt           # or: uv pip install -r requirements.txt
```

## Environment configuration

```bash
cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into SECRET_KEY in .env
```

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_KEY` | *(required; random ephemeral key in development)* | Signs session cookies |
| `SECUREVAULT_ENV` | `development` | `development`, `production` or `testing` |
| `DATABASE_URL` | `sqlite:///instance/securevault.db` | SQLAlchemy URL |
| `STORAGE_DIR` | `./storage` | Encrypted blob directory (outside the web root) |
| `MAX_UPLOAD_MB` | `16` | Upload size limit |
| `SESSION_COOKIE_SECURE` | `false` | Set `true` when served over HTTPS |
| `SESSION_LIFETIME_MINUTES` | `30` | Session lifetime |
| `MAX_FAILED_LOGINS` / `LOCKOUT_MINUTES` | `5` / `15` | Account lockout policy |

`.env`, the database and `storage/` are git-ignored and must never be committed.

## Running the application

```bash
flask --app run seed-demo      # optional: demo users + sample encrypted, signed, shared files
python run.py                  # → http://127.0.0.1:5000
```

Other commands:

```bash
flask --app run create-admin   # interactive admin account creation
python scripts/tamper_demo.py  # list files; pass a file id to flip one bit of its blob
```

### Demo accounts

`seed-demo` creates three local demo accounts — `admin` (administrator), `alice` (owns
`confidential-report.txt`, signed and shared, and `grades.csv`) and `bob` (download access to
the report, view access to the CSV). **No demo password is stored in this repository.** Each
password is either:

- **generated randomly** with Python's `secrets` module and printed **once** in the terminal
  when you run `seed-demo` — copy them before closing the terminal; or
- **chosen by you** through environment variables, which must satisfy the password policy:

```bash
export SECUREVAULT_DEMO_ADMIN_PASSWORD='your-own-strong-passphrase'
export SECUREVAULT_DEMO_ALICE_PASSWORD='another-strong-passphrase'
export SECUREVAULT_DEMO_BOB_PASSWORD='a-third-strong-passphrase'
flask --app run seed-demo
```

Running `seed-demo` again skips accounts that already exist and leaves their passwords unchanged.
If you lose a demo password, reset the demo data (below) and seed again. Demo accounts are for
local demonstration only — never seed them on a publicly reachable server.

To reset all data, stop the server and delete `instance/securevault.db` and `storage/*.enc`.

## Running the tests

```bash
python -m pytest            # 122 tests, ~1 min
python -m pytest -v tests/test_crypto.py
```

| Test module | Covers |
|---|---|
| `test_crypto.py` | AES-GCM round trip, nonce/key uniqueness, tamper/wrong-key/wrong-AAD detection, RSA key generation, OAEP wrap/unwrap, private-key sealing, SHA-256 vectors, RSA-PSS sign/verify/tamper |
| `test_auth.py` | Argon2id hashing, password policy, registration, login/logout, lockout, IP rate limit, protected routes, open-redirect protection, cookie flags, vault unlock, password change re-sealing |
| `test_files.py` | Encryption at rest, unique ciphertexts, download, tampered download refused, invalid uploads, size limits (app limit and HTTP 413), filename sanitising, storage path guard, preview sandboxing, delete |
| `test_integrity_signatures.py` | Integrity intact/tampered/local copy/verify-all, signing, signature verification, modified-file detection, re-sign, export, owner-only signing |
| `test_sharing_access.py` | Sharing, per-user wrapped keys, view vs download, permission change, revocation, unauthorized access on every route, share management by non-owners, user search |
| `test_workflows.py` | Edge cases from a manual workflow review: Unicode/RTL-override filenames, Windows-1252 CSVs, missing blobs, vault-unlock lockout, LIKE-wildcard escaping, preview policies, profile updates, public-key export, delete cascades, deactivated recipients, log filters/pagination, deleted-entry chain detection, chart data, key vault and rate limiter units, CLI commands, tamper script |
| `test_admin_audit.py` | Admin-only routes, admins cannot decrypt, deactivate/reactivate, unlock, role change, no self-modification, privilege escalation blocked, log visibility, audit immutability, hash-chain tamper detection, CSV export, dashboards, security headers, CSRF, error pages |

Tests use an in-memory database, a temporary storage directory and smaller (test-only) key sizes
and Argon2 parameters for speed.

## Demonstration guide

Run `flask --app run seed-demo` and `python run.py`, then open two browser windows (one private).

1. **Registration & password security** — open *Create account*, type a weak password and watch
   the strength meter and policy checklist. In *Admin → User management* show the account; in the
   database, `password_hash` starts with `$argon2id$`.
2. **Encryption** — sign in as **alice**, upload a `.txt` file and open it. Click *Run decryption
   demo*: the ciphertext hexdump is random-looking (entropy ≈ 7.5–8 bits/byte), the plaintext is
   readable (≈ 4–5). Click *Encrypted blob* and open the downloaded `.enc` file: it is unreadable.
   Show `storage/` contains only random names ending in `.enc`.
3. **Key management** — *Profile & keys* shows two RSA-3072 key fingerprints and the Argon2id
   parameters protecting the private keys. Change the password and show the files still decrypt.
4. **Sharing & access control** — share a file with **bob** as *View*. In bob's window: preview
   works, download is refused (403). Change the permission to *Download*: bob can download using
   *his own* key. *Your access* shows "2 users can unwrap this file key". Revoke: bob gets 403.
5. **Unauthorized access** — copy a file URL from alice and open it as **bob** (not shared): 403,
   and a critical *Unauthorized access* event appears in the admin audit log. Signed in as bob, try
   `/admin/` → 403.
6. **Integrity** — on *Integrity check* click *Verify all* (all intact). Run
   `python scripts/tamper_demo.py` to list ids, then `python scripts/tamper_demo.py <id>`; verify
   again: **MODIFIED — AES-GCM authentication failed**, and downloads are refused. Run the script
   again to restore. Also download a text file, change one character, and use *Compare a local copy*
   to show the completely different SHA-256.
7. **Digital signatures** — on *Digital signatures*, verify alice's signed `confidential-report.txt`
   (VALID). Upload a modified local copy → **INVALID**. Export the signature and verify with OpenSSL:
   ```bash
   openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:-2 \
     -verify signer_public.pem -signature confidential-report.txt.sig confidential-report.txt
   ```
8. **Brute force** — enter a wrong password 5 times for bob: the account locks; the admin sees it
   as *Locked* and can clear the lockout.
9. **Audit log & dashboards** — as **admin**, open *Admin overview* (live stats and charts) and
   *Activity logs*; filter by *Integrity failure* or *Login failed*, click *Verify hash chain*
   (intact) and *Export CSV*.

## Screenshots

These were captured from the running app with the demo data. Replace them with your own as needed.

| | |
|---|---|
| **User dashboard** ![Dashboard](docs/screenshots/dashboard.png) | **Admin overview** ![Admin](docs/screenshots/admin-dashboard.png) |
| **Integrity check after tampering** ![Integrity](docs/screenshots/integrity-tamper.png) | **Encryption inspector** ![Inspector](docs/screenshots/encryption-inspector.png) |
| **Audit log** ![Audit log](docs/screenshots/audit-log.png) | *Add more screenshots here (sharing, signatures, profile)* |

## Limitations

- **Server-side encryption, not end-to-end.** Encryption and decryption happen on the server.
  While a user is signed in, their unlocked private keys exist in server memory (encrypted under a
  per-session key held in their cookie). A compromised running server could capture keys; a
  stolen database and storage directory alone cannot be decrypted without users' passwords.
- **Revocation does not re-encrypt.** Revoking deletes the recipient's wrapped key, but a recipient
  who downloaded the file earlier keeps that copy, and in theory could have kept the DEK. Re-keying
  on revocation is a listed improvement.
- **Lost password = lost files.** By design there is no key escrow or recovery.
- **In-memory rate limiter and key vault** are per process; a multi-process deployment would need
  a shared store (e.g. Redis) and HTTPS with `SESSION_COOKIE_SECURE=true`.
- Files are processed in memory (16 MB limit by default); no streaming encryption for very large files.
- Inline previews are limited to images, PDFs and text; other types are download-only. Image and
  text previews run in a CSP sandbox; PDFs cannot (browser PDF viewers refuse sandboxed
  documents), so they get a no-network CSP instead and rely on the browser's PDF viewer isolation.
- If a user only browses non-cryptographic pages for longer than the session lifetime, their
  in-memory keys expire before the session does and the *Unlock vault* page appears.
- Lockout messages reveal that a username exists once it is under attack (unknown usernames
  are never "locked").
- Password-change re-seals the keys only for the current session; other sessions keep their
  unlocked keys until they expire.
- SQLite is used for easy demonstration; the audit-log triggers are SQLite-specific.
- No email verification, MFA or password reset flow.

## Future improvements

- Client-side (browser) end-to-end encryption with WebCrypto so the server never sees keys.
- Re-keying a file (new DEK) on revocation, and key rotation for user RSA keys.
- TOTP / WebAuthn multi-factor authentication; email verification.
- Streaming chunked AES-GCM for large files; S3-compatible object storage.
- Redis-backed rate limiting and key vault; PostgreSQL with row-level append-only policies.
- Signed audit-log checkpoints (periodically signing the chain head) and SIEM export.
- Expiring share links and download limits.
- Hybrid post-quantum key encapsulation (ML-KEM) for key wrapping.

## License

See [LICENSE](LICENSE).
