# NorthVault / PasswordManager

A local-first password vault built with browser-native HTML, CSS, JavaScript modules, Web Crypto, and IndexedDB. The application makes no application network requests and has no runtime package dependencies.

## Release status

**Hardened development build — not yet approved for storing real credentials.**

The code has received a security-hardening pass and automated regression tests, but it has not received an independent security audit, full browser compatibility testing, or an operational deployment review. Password-manager software is high impact: passing the current tests is not evidence that it is safe for production. Do not use this build as the sole copy of important passwords.

## Architecture

- Web Crypto API: PBKDF2-HMAC-SHA-256 derives a key-encryption key; AES-256-GCM provides authenticated encryption.
- Envelope encryption: a random 256-bit data-encryption key encrypts vault contents, while the master-password-derived key encrypts (wraps) that data key. The data key is imported as non-extractable for normal vault operations.
- IndexedDB: stores one encrypted vault record; plaintext credentials are not persisted.
- ES modules: application code is separated by crypto, storage, vault, and UI responsibilities.
- No analytics, advertising, remote fonts, external scripts, sync, or application network calls.
- No third-party runtime dependencies.

## Cryptographic backend layout

Cryptography is isolated behind separate implementation modules:

- `src/crypto/backend/kdf-backend.js` owns password-to-key derivation. It currently registers PBKDF2-HMAC-SHA-256, validates salt/work-factor bounds, and exposes a constrained provider-registration seam for a future reviewed KDF.
- `src/crypto/backend/aes-gcm-backend.js` owns authenticated encryption and decryption using AES-256-GCM, including nonce/tag validation, authenticated metadata, payload bounds, and best-effort clearing of plaintext byte buffers.
- `src/crypto/key-derivation.js` and `src/crypto/aes-gcm.js` remain stable facade modules so the vault layer does not depend on backend implementation details.

**Argon2id is not installed or active yet.** Adding it safely requires selecting and pinning a maintained, independently reviewed browser-compatible implementation, deciding its memory/time/parallelism parameters for supported devices, and introducing a new authenticated vault format that records the KDF identifier and parameters. Until those steps and migration tests are complete, existing vaults continue to use PBKDF2-HMAC-SHA-256. Do not describe the current build as Argon2-protected.

## Security controls

- Random 128-bit per-vault salt.
- PBKDF2-HMAC-SHA-256 with 600,000 iterations and a non-extractable 256-bit AES-GCM key.
- Fresh random 96-bit nonce and 128-bit authentication tag for every encryption.
- Vault format v3 authenticates format/KDF metadata when encrypting the vault and separately when wrapping the data key.
- v1/v2 vaults are decrypted using their original scheme and migrated to v3 after successful authentication.
- Strict bounds on KDF parameters, password input, ciphertext size, and decrypted entry fields.
- Legacy v1 vaults are migrated only after successful decryption.
- IndexedDB first-run creation is uniqueness-constrained.
- Vault writes use transactional revision checks to detect competing tabs instead of silently overwriting newer data.
- Five-minute inactivity lock, shorter hidden-tab lock, manual lock, and page lifecycle handling.
- Credential form fields and in-memory entry references are cleared when locking. JavaScript cannot guarantee physical zeroization of strings or garbage-collected memory.
- Restrictive document CSP and production hosting headers are provided in `_headers`.

## Run locally

Use a current browser and serve the project from localhost or HTTPS. Web Crypto is unavailable on ordinary insecure origins.

```sh
npm test
```

The test suite uses Node's built-in test runner and Web Crypto implementation. GitHub Actions runs it on pushes and pull requests.

## Deployment headers

The root `_headers` file uses the static-hosting header format supported by Cloudflare Pages and Netlify. Verify that your chosen host actually applies these headers; GitHub Pages does not process this file as a response-header configuration.

The production header policy includes CSP with `frame-ancestors 'none'`, HSTS, nosniff, no-referrer, cross-origin isolation/resource restrictions, and a restrictive Permissions Policy. Keep the application on HTTPS. If you deploy behind a different host or reverse proxy, configure equivalent response headers there and verify them in the browser's network panel.

The HTML meta CSP is only a fallback. In particular, `frame-ancestors` and HSTS must be delivered as HTTP response headers.

## Known limitations and release blockers

- **Independent security audit is required.** Review the cryptographic design, session lifecycle, storage model, UI, dependency and deployment chain.
- **Envelope encryption is a new v3 format and needs adversarial review.** Review data-key wrapping, metadata binding, nonce handling, migration rollback, and key rotation before release.
- **Browser testing is incomplete.** Test current stable Chrome, Edge, Firefox, and Safari, including IndexedDB failures, private browsing restrictions, quota exhaustion, multiple tabs, page suspension, and crash/restart behavior.
- **No secure backup/export/import yet.** Browser storage can be cleared or evicted. Do not rely on this app as the only copy of credentials.
- **No recovery mechanism.** Losing the master password means losing access to the vault.
- **No sync or breach monitoring.** The application is intentionally offline/local-only.
- **Clipboard contents are not automatically cleared.** Clearing it could overwrite newer content copied by the user; treat copied passwords as exposed to other applications that can read the clipboard.
- **PBKDF2-HMAC-SHA-256 is still the password KDF.** This is not plain SHA-256: PBKDF2 applies a random per-vault salt and 600,000 iterations. It is a defensible Web Crypto baseline, but unlike Argon2id it is not memory-hard. Before production, evaluate a reviewed Argon2id implementation (likely WebAssembly) and its supply-chain, maintenance, licensing, and browser compatibility risks. Do not silently swap algorithms; add a versioned KDF identifier and migration tests.
- **Local device compromise is out of scope.** Malware, a compromised browser profile, malicious extensions, browser developer tools, or another process running as the same user may access secrets while the vault is unlocked.
- **No guarantee of secure deletion.** IndexedDB/browser storage and JavaScript memory do not provide a reliable secure-erasure primitive.

A production release should be blocked until the audit, browser test matrix, backup/recovery design, threat model, and deployment checks are complete and documented.
