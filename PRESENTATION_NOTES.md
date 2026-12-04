# SecureVault — Presentation Script and Technical Notes

Companion to `SecureVault_Presentation.pptx`. Each "Slide" section below is also stored as
that slide's speaker notes. Every technical claim was checked against the source code
(`config.py`, `app/security/*`, `app/services/*`) and the test suite (122 passing tests).

Suggested timing: about 1–1.5 minutes per slide, roughly 18 minutes plus questions.
Replace `[Student Name]` and `[Registration Number]` on slide 1 before presenting.

---

## Slide 1 — Title

**Script.** Good morning. My project is SecureVault, a secure file storage and sharing platform built for our Information Security course. The focus of this project is not the website itself but the security underneath it: every file is encrypted with AES-256-GCM, file keys are protected with RSA-OAEP, files can be signed with RSA-PSS, integrity is checked with SHA-256, and passwords are hashed with Argon2id. Over the next slides I will show what threats the system addresses, how each mechanism works, how I verified it with automated tests, and what its limitations are.

**Key point.** The five algorithm labels on this slide are exactly the five primitives used in the code. Each one will be explained on its own slide.

---

## Slide 2 — Introduction

**Script.** SecureVault is a web platform where a file is encrypted before it ever touches the disk, can only be shared through a cryptographic key made for one specific recipient, and where every security-relevant action is recorded in a tamper-evident log. The problem it addresses is simple: ordinary file storage keeps files readable on disk and trusts whoever manages to log in or copy the server. If the disk, the database or a backup is stolen, the files are exposed. Why does this matter? Most real data breaches target stored data, insiders can misuse access, and silent tampering — changing a document without anyone noticing — can be worse than theft. The same building blocks I used here are used by cloud drives, online banking and electronic health records.

The three numbers on the right summarise the design: one fresh AES-256 key for every file, two RSA-3072 key pairs for every user — one for encryption and one for signing — and 29 different security event types recorded in the audit log.

**If asked: why a separate key per file?** If one file key ever leaked, only that single file would be exposed. Per-file keys also make sharing possible: we can give one person the key to one file without giving access to anything else.

---

## Slide 3 — Problem Statement

**Script.** These are the six risks of ordinary storage and sharing that the project was designed against. Unauthorized access: someone guesses or steals a password and can open every file. Data theft: an attacker copies the disk or the database and reads the files directly. Tampering: a file is changed and nobody can tell. Weak authentication: passwords stored in plain text or with fast hashes like MD5 are cracked quickly. Privacy violations: system administrators or operators can read user data. And unauthorized sharing: links and copies spread to people who were never supposed to see them.

The green line under each risk is the countermeasure SecureVault actually implements. For example, against data theft, the storage folder only ever contains AES-256-GCM ciphertext, so a stolen disk is useless without the keys. Against privacy violations, admins in SecureVault do not hold any file keys, so even an administrator cannot decrypt a user's file — our tests confirm an admin gets HTTP 403.

**If asked: what does a stolen database give an attacker?** Password hashes (Argon2id), public keys, wrapped (encrypted) file keys and private keys that are themselves encrypted with a password-derived key. Without users' passwords none of these can be turned into file contents.

---

## Slide 4 — Project Objectives and the CIA Triad

**Script.** The project's objectives map onto the CIA triad — Confidentiality, Integrity and Availability — plus the "AAA" controls: authentication, authorization and accountability.

Confidentiality means only authorised people can read data; we achieve it with AES-256-GCM file encryption and RSA-OAEP key wrapping. Integrity means data cannot be changed without detection; we use the GCM authentication tag, a SHA-256 hash of the original file and RSA-PSS signatures. Authentication proves who a user is — Argon2id password hashing, account lockout and secure sessions. Authorization decides what an authenticated user may do — role-based access control plus per-file permissions. Accountability means actions can be traced to a user — the hash-chained audit log. Secure sharing combines confidentiality and authorization: the file key is re-wrapped for each recipient and can be revoked.

I want to be honest about availability: the system supports it in the sense that each authorised user has their own working key copy, but backups, replication and denial-of-service protection are outside the scope of this project.

**Terminology.** *Authentication* answers "who are you?"; *authorization* answers "what are you allowed to do?". They are different controls and a system needs both.

---

## Slide 5 — System Architecture

**Script.** This diagram shows how a request flows through the system. The user's browser talks to the Flask application. Every form carries a CSRF token and the browser holds a session cookie. The Flask layer adds security headers such as a strict Content Security Policy.

Next is the authentication layer: Argon2id password verification, lockout and the session. It also holds the session key vault — the user's unlocked private keys, kept in server memory and encrypted under a random key that lives only in the user's cookie. Then the authorization layer: the `@admin_required` decorator for admin pages, and a single function, `get_access()`, that every file operation goes through. It checks whether the user is the owner or has an active share with enough permission.

Only after these checks does the service layer run — files, sharing, signatures, integrity, statistics — and it calls the cryptographic layer, which is a separate module wrapping the well-established `cryptography` and `argon2-cffi` libraries. Ciphertext goes to the storage folder under random UUID names, outside the web root. Metadata, wrapped keys, shares and signatures go to the SQLite database, and security events are written to the audit log.

A design rule I followed: route handlers never call cryptographic libraries directly. All cryptography lives in one place, which makes it easier to review and test.

**If asked: why not implement AES yourself?** Writing your own cryptographic primitives is a classic security mistake — subtle bugs such as timing leaks or nonce reuse break them. The project uses audited libraries and focuses on using them correctly.

---

## Slide 6 — Security Mechanisms Overview

**Script.** This table lists the mechanisms, and I verified each one in the source code. File encryption uses AES-256-GCM with a 96-bit random nonce and a 128-bit authentication tag. Key wrapping uses RSA-OAEP with SHA-256 and 3072-bit RSA keys. The integrity hash is SHA-256 of the original file. Digital signatures use RSA-PSS with SHA-256 and the maximum salt length. Passwords use Argon2id with time cost 3, 64 MiB of memory and parallelism 4; a separate Argon2id derivation also produces the key-encryption key that protects private keys. Access control is RBAC with user and admin roles plus owner, download and view permissions per file. Session security covers HttpOnly and SameSite cookies, CSRF tokens, a 30-minute lifetime and login throttling. And the audit log is a SHA-256 hash chain that is append-only.

**If asked: why RSA-3072 and not 2048?** NIST guidance maps RSA-3072 to roughly 128-bit security, which matches AES-128-level strength and is recommended beyond 2030. The test suite uses 2048-bit keys only to run faster.

---

## Slide 7 — File Encryption and Key Wrapping

**Script.** Here is what happens when a file is uploaded. First the server generates a brand-new 256-bit data encryption key, called the DEK, and a 96-bit nonce from the operating system's secure random generator. The file is encrypted with AES-256-GCM. As associated data we include the file's identifier, which binds the ciphertext to its database record — if someone swapped two encrypted blobs, decryption would fail. The output is the ciphertext plus a 16-byte authentication tag, saved as `storage/<uuid>.enc`.

The DEK itself must never be stored in plain text, so we wrap it: it is encrypted with RSA-OAEP using the owner's RSA-3072 public key. Only the wrapped DEK is saved, in the FileKey table, and the plaintext DEK is discarded. To decrypt, the owner's private key unwraps the DEK, AES-GCM decrypts the file and checks the tag.

This is called hybrid encryption. Symmetric encryption, AES, uses one shared key for both directions and is very fast, so it handles the bulk file data. Asymmetric encryption, RSA, uses a public key to encrypt and a private key to decrypt; it is slow and can only encrypt small messages, so it only wraps the 32-byte file key.

Why GCM? GCM is an authenticated encryption mode: counter mode provides confidentiality and the GMAC tag provides integrity. If even one bit of the ciphertext, nonce or associated data changes, decryption fails instead of returning corrupted data.

And how are private keys protected? They are encrypted with AES-256-GCM under a key derived from the user's password with Argon2id. In the app, the "Encryption inspector" shows the ciphertext hexdump next to the plaintext: ciphertext entropy is about 7.5–8 bits per byte, plaintext text about 4–5.

**If asked: what if a nonce is reused?** With GCM, reusing a nonce under the same key is catastrophic — it leaks the XOR of plaintexts and allows tag forgery. SecureVault uses a fresh key per file and a fresh random nonce per encryption, so a (key, nonce) pair is never reused.

---

## Slide 8 — Data Integrity and Tamper Detection

**Script.** Integrity means the data is exactly what was originally stored — nothing added, removed or changed. At upload, SecureVault computes the SHA-256 hash of the original file and stores it. SHA-256 maps any input to a fixed 256-bit fingerprint; it is one-way, and finding two inputs with the same hash is computationally infeasible.

When a file is downloaded or verified, the system first decrypts it — AES-GCM already checks the authentication tag — and then recomputes SHA-256 of the result and compares it with the stored hash using a constant-time comparison. Users can also upload a local copy, for example a file received by email, and compare it with the original hash.

The example in the bottom left shows the avalanche effect. "grade: A" and "grade: A+" differ by one character, yet their SHA-256 hashes are completely different. These are the real hashes, computed for this slide.

On the right is a real result from the application. The script `tamper_demo.py` flipped a single bit in the stored ciphertext. Verification immediately reported MODIFIED: the AES-GCM authentication failed, decryption was refused, and a critical integrity-failure event was written to the audit log. Running the script again restores the file.

Important distinction: hashing is not encryption. SHA-256 has no key and cannot be reversed, but it hides nothing — anyone can hash a file. It is used to detect change, not to keep secrets.

**If asked: why both the GCM tag and SHA-256?** The GCM tag protects the stored ciphertext and needs the key. The SHA-256 hash is a key-independent fingerprint of the original content: it lets anyone compare a local copy without decrypting, and it is the value that gets signed.

---

## Slide 9 — Digital Signatures

**Script.** A digital signature proves who produced a piece of data and that it has not been changed since. In SecureVault, the owner signs the file content with their private signing key using RSA-PSS with SHA-256 and the maximum salt length. Before signing, the server decrypts and integrity-checks the file, so we never sign corrupted data.

To verify, anyone with access to the file takes the content — either the stored file or a local copy — together with the signature and the signer's public key. If even one byte differs, verification fails and the result is INVALID. Signatures can also be exported as a `.sig` file with the signer's public key and verified outside the application with OpenSSL; I tested this and OpenSSL reported "Verified OK".

Key roles are reversed compared with encryption. To encrypt for someone you use *their public key* and only *their private key* decrypts. To sign, you use *your private key* and everyone verifies with *your public key*.

RSA-OAEP and RSA-PSS are both RSA, but with different padding schemes for different jobs. OAEP is encryption padding, for confidentiality. PSS is signature padding, for authenticity. SecureVault also applies key separation: each user has one key pair for encryption and a different key pair for signing, so a key is never used for two purposes.

**If asked: what is non-repudiation?** Because only the owner holds the private signing key, a valid signature is evidence that the owner signed that exact content; they cannot plausibly deny it. In our design the private key is protected by the owner's password.

**If asked: why PSS instead of PKCS#1 v1.5?** PSS is a randomized, provably secure padding scheme and is the modern recommendation; v1.5 signatures are deterministic and have a history of implementation attacks.

---

## Slide 10 — Authentication and Access Control

**Script.** Authentication answers "who are you?". Passwords are never stored. They are hashed with Argon2id — time cost 3, 64 MiB of memory, parallelism 4 — with a random salt per user. After five wrong passwords the account is locked for 15 minutes, and each IP address is limited to 10 login attempts per 5 minutes. For unknown usernames the server still runs a dummy hash, so attackers cannot tell from timing whether an account exists. At login the old session is cleared to prevent session fixation; cookies are HttpOnly and SameSite=Lax, and sessions last 30 minutes.

SecureVault adds a "vault unlock" step. The password does two jobs: it is verified against the Argon2id hash, and it derives — again with Argon2id and a separate salt — the key that decrypts the user's private keys. After a server restart, users re-enter their password to unlock the vault. Wrong unlock attempts also count toward the lockout.

Authorization answers "what may you do?". The table shows the role-based rules. A regular user can upload, share and sign their own files, but can open other people's files only if they were shared with them. An admin can manage users and view all file metadata and the full audit trail, but cannot open user files — admins hold no wrapped keys.

Password hashing is different from ordinary hashing. SHA-256 is designed to be fast, which is exactly what an attacker wants for guessing billions of passwords. Argon2id is deliberately slow and memory-hard, so every guess costs time and 64 MiB of RAM, which defeats GPU cracking rigs.

Finally, all of this is enforced on the server. Hiding a button is only cosmetic. Denied requests return HTTP 403 and create a critical "unauthorized access" audit event.

**If asked: what is a salt?** A random value stored with each hash, so two users with the same password get different hashes and precomputed rainbow tables are useless.

---

## Slide 11 — Secure File Sharing

**Script.** Sharing is where the hybrid design pays off. Suppose Alice shares a file with Bob. Step 1: Alice's private key, from her unlocked session vault, unwraps her copy of the file's DEK. Step 2: the DEK is wrapped again with RSA-OAEP using Bob's public key. Step 3: a new FileKey row for Bob and a FileShare record with the permission — view or download — are saved. Step 4: when Bob opens the file, he unwraps his own copy with his own private key.

Note what does not happen. The file is not re-encrypted or copied, and Alice never gives Bob her password or private key. Each person needs their own private key.

With view permission, Bob can preview and verify the file but the download route returns HTTP 403. Revoking deletes Bob's wrapped key immediately, while the share record is kept as history. A user who was never given a share has no key and receives 403, and the attempt is audited.

This is why secure key distribution matters: encryption is only as strong as the protection of its keys. Sharing a password or an unprotected link spreads access uncontrollably; per-user wrapped keys limit access to exactly the intended people.

**If asked: can Bob still read the file after revocation?** Not through SecureVault — his key copy is gone. But if he downloaded the file earlier he keeps that copy, and in theory he could have kept the DEK. Re-encrypting with a new key on revocation is listed as a future improvement.

---

## Slide 12 — Audit Logging and Security Monitoring

**Script.** An audit log is a chronological record of security-relevant events: who did what, when and from where. SecureVault records 29 event types — for example successful and failed logins, account lockouts, registrations, uploads, encryption and decryption, downloads, sharing and revocation, integrity failures, signature results, unauthorized access attempts and admin actions.

Accountability matters because it links actions to identities, deters misuse and makes investigation possible. For example, a burst of failed logins against one username, followed by a lockout, indicates a brute-force attempt; a critical "unauthorized access" event shows someone probing file IDs that are not theirs.

The log is protected against tampering in two ways. First, it is append-only: SQLAlchemy listeners and SQLite triggers reject UPDATE and DELETE statements. Second, it is hash-chained: every entry stores the hash of the previous entry, and its own hash covers the previous hash plus all its fields. If someone with direct database access edits or deletes a record, the chain breaks at that point, and the admin's "Verify hash chain" button reports exactly which entry. Our tests simulate this attack by dropping the trigger and editing a row.

The screenshot shows the real admin audit trail. Admins can filter and export CSV, while regular users only see their own events.

**If asked: can an attacker rewrite the whole chain?** An attacker with full database write access could recompute every hash from the tampered point onward. A future improvement is to periodically sign the latest chain hash or store it externally, so a rewritten chain would no longer match.

---

## Slide 13 — Security Testing and Demonstration

**Script.** The project has an automated test suite of 122 pytest tests, and all of them pass with zero failures. The chart shows how they are distributed across modules.

Authentication tests check that hashes are Argon2id, the password policy, lockout after five failures, the IP rate limit, session fixation protection, open-redirect protection and cookie flags. Authorization tests try every file route as an unauthorised user and expect 403 or 404, confirm that admins cannot decrypt user files, and test privilege-escalation attempts. Encryption tests confirm the disk contains only ciphertext, that keys and nonces are unique, and that a wrong key or wrong associated data fails. Integrity tests flip a bit and expect a GCM failure, and compare modified local copies. Signature tests check that a signature becomes invalid after an edit, and the export was verified with OpenSSL. Sharing tests cover view versus download, revocation deleting the wrapped key, and re-sharing.

The 34 workflow tests came from a manual review of the main journeys. That review found and fixed real bugs: non-Latin filenames such as Urdu names were rejected, a missing encrypted file caused a server error, and wrong vault-unlock passwords did not count toward lockout. Each fix now has a regression test.

For the live demonstration I can upload a file, show the encryption inspector, share it with a second account, run the tamper script and show the integrity failure in the audit log.

**If asked: how do you know tests do not just test themselves?** They exercise the real application through HTTP requests and inspect the real database and stored files, for example reading the blob from disk and asserting the plaintext is not present.

---

## Slide 14 — Limitations and Future Improvements

**Script.** No security system is perfect, and it is important to be precise about what this one does not do. The left column describes the system as it exists today; the right column lists improvements that are not yet built.

First, encryption happens on the server, not in the browser, so it is not end-to-end. While a user is signed in, their unlocked private keys are in server memory, so a fully compromised running server could capture them; a stolen database and storage folder alone cannot be decrypted. Second, revocation does not re-encrypt the file. Third, there is no key recovery: a forgotten password means the files are lost. Fourth, the rate limiter and key vault are in-memory and the database is SQLite, which suits a single-process demo. And it has not been independently audited — it is an educational implementation.

Proposed improvements: multi-factor authentication such as TOTP or WebAuthn; recovery codes and re-keying on revocation; malware scanning of uploads before encryption; production hardening with Redis-based rate limiting, SIEM alerting, HTTPS with HSTS and PostgreSQL; and an external penetration test and code review.

**If asked: what about malware?** SecureVault validates file types with an allowlist and magic-byte checks and serves previews in a sandbox, but it does not scan contents for malware. That is why malware scanning is listed as an improvement.

---

## Slide 15 — Conclusion

**Script.** To conclude: SecureVault applies security by construction. For confidentiality, files only ever exist on disk as AES-256-GCM ciphertext, and their keys are wrapped per user with RSA-OAEP. For integrity, GCM tags, SHA-256 hashes and RSA-PSS signatures make any modification visible. For access control, Argon2id authentication, server-side RBAC and revocable per-file grants decide who can do what, and every decision is recorded in a tamper-evident audit log.

The project applied the core concepts of this course: symmetric versus asymmetric cryptography, hashing versus encryption, digital signatures, password hashing, authentication versus authorization, and audit trails. These are the same mechanisms that protect real systems such as cloud storage, messaging apps and banking. Thank you — I am happy to take questions or show a live demonstration.

---

## Technical appendix

### Encryption vs hashing vs digital signatures

| | Encryption | Hashing | Digital signature |
|---|---|---|---|
| Goal | Confidentiality | Integrity (fingerprint) | Authenticity + integrity + non-repudiation |
| Reversible? | Yes, with the key | No (one-way) | Not applicable (sign / verify) |
| Key | Symmetric key or public/private pair | None | Signer's private key signs, public key verifies |
| In SecureVault | AES-256-GCM, RSA-OAEP | SHA-256 | RSA-PSS (SHA-256) |

### Symmetric vs asymmetric cryptography

- **Symmetric (AES):** one secret key encrypts and decrypts. Fast, suitable for bulk data. The
  problem is distributing the key securely.
- **Asymmetric (RSA):** a public key encrypts or verifies, a private key decrypts or signs. Slow and
  limited to small messages, but it solves key distribution.
- **Hybrid encryption (used here):** AES encrypts the file, RSA-OAEP encrypts the AES key.

### Why AES-GCM gives confidentiality and integrity

GCM = Galois/Counter Mode. Counter (CTR) mode turns AES into a stream cipher, which provides
confidentiality. GHASH, a polynomial MAC over GF(2^128), produces a 128-bit tag over the
ciphertext and the associated data, which provides integrity and authenticity. Decryption
verifies the tag before releasing plaintext. This makes it an AEAD scheme (Authenticated
Encryption with Associated Data).

### Why SHA-256 alone is not encryption

There is no key and no decryption. Anyone can compute the hash of a known file, and a hash of a
guessable value (for example a short password) can be brute-forced. Hashing proves a file has
not changed; it never hides its contents.

### RSA-OAEP vs RSA-PSS

Raw ("textbook") RSA is insecure. OAEP adds randomized padding for *encryption* (here: wrapping
the 32-byte DEK), which provides confidentiality and IND-CCA2 security. PSS adds randomized
padding for *signatures*, which provides authenticity. Different jobs, different padding, and in
SecureVault different key pairs (key separation).

### Password hashing vs ordinary hashing

| | SHA-256 | Argon2id |
|---|---|---|
| Speed | Very fast (good for files) | Deliberately slow (t=3) |
| Memory | Tiny | 64 MiB per hash (memory-hard → resists GPUs/ASICs) |
| Salt | None built in | Random salt embedded in the hash string |
| Use in SecureVault | File fingerprints, audit chain | Password storage, key derivation (KEK) |

### Authentication vs authorization

- **Authentication** verifies identity (password check, lockout, session).
- **Authorization** checks permissions after identity is known (RBAC roles, `get_access()` with
  owner > download > view).

### How each mechanism maps to an objective

| Mechanism | Objective |
|---|---|
| AES-256-GCM | Confidentiality, integrity (tag) |
| RSA-OAEP key wrapping | Confidentiality, controlled sharing |
| SHA-256 | Integrity |
| RSA-PSS | Authenticity, integrity, non-repudiation |
| Argon2id | Authentication; protection of private keys |
| RBAC + per-file permissions | Authorization |
| CSRF tokens, secure cookies, throttling | Session security / authentication |
| Hash-chained audit log | Accountability |

### Verified parameters (from `config.py` and `app/security`)

- AES-256-GCM: 32-byte key, 12-byte nonce, 16-byte tag, AAD `securevault:file:v1:<file id>`.
- RSA: 3072-bit, e = 65537; OAEP(MGF1-SHA256, SHA-256); PSS(MGF1-SHA256, max salt), SHA-256.
- Argon2id (passwords and KEK): time cost 3, memory 64 MiB, parallelism 4; 16-byte KEK salt.
- Login: lockout after 5 failures for 15 min; 10 attempts per IP per 5 min; 30-min sessions.
- Upload: 16 MB limit, extension allowlist, magic-byte checks, Unicode-safe filename sanitising.
- Audit: 29 event types, SHA-256 hash chain, ORM listeners + SQLite triggers block changes.
- Tests: 122 passing (`python -m pytest`).

---

## Anticipated instructor questions

1. **Where are the keys stored?** Public keys in plain PEM. Private keys only as AES-256-GCM
   ciphertext under an Argon2id-derived key. File keys only as RSA-OAEP-wrapped blobs per user.
   During a session, unlocked keys are held in memory, encrypted under a random key kept in the
   user's cookie.
2. **What happens if the database is stolen?** The attacker gets Argon2id hashes, wrapped keys and
   encrypted private keys. They would have to crack each user's password through a memory-hard KDF
   before any file could be decrypted.
3. **Can the admin read my files?** No. Admins have no wrapped key for files they do not own, and
   `get_access()` returns 403. Admins see metadata only.
4. **Why is GCM better than CBC?** CBC provides no integrity on its own (it needs a separate MAC)
   and is exposed to padding-oracle attacks when misused. GCM is authenticated encryption.
5. **What if two files are identical?** Their ciphertexts still differ, because each uses a
   different random key and nonce (tested).
6. **How is CSRF prevented?** Every POST form carries a Flask-WTF token, cookies are SameSite=Lax,
   and the CSP forbids inline scripts.
7. **How is SQL injection prevented?** All queries go through the SQLAlchemy ORM with bound
   parameters, and user-supplied LIKE wildcards are escaped.
8. **How is path traversal prevented?** Filenames are only metadata. Blobs are stored as random
   `<uuid>.enc` names, and every path is resolved and checked to stay inside the storage folder.
9. **Is it production-ready?** No. It is an educational implementation; see the limitations slide.
