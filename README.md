# NorthVault / PasswordManager

A local-first password vault built with browser-native HTML, CSS, JavaScript modules, Web Crypto, IndexedDB, and one pinned WebAssembly KDF dependency. The application makes no application network requests.

## Release status

**Hardened development build — not yet approved for storing real credentials.**

The code has received a security-hardening pass and automated regression tests, but it has not received an independent security audit, full browser compatibility testing, or an operational deployment review. Password-manager software is high impact: passing the current tests is not evidence that it is safe for production. Do not use this build as the sole copy of important passwords.

## Architecture

- Web Crypto API: AES-256-GCM provides authenticated encryption and non-extractable key handling.
- Argon2id v1.3 (via the pinned `hash-wasm` WebAssembly package) derives the v4 key-encryption key. PBKDF2-HMAC-SHA-256 remains available only to unlock and migrate legacy v1-v3 vaults.
- Envelope encryption: a random 256-bit data-encryption key encrypts vault contents, while the master-password-derived key encrypts (wraps) that data key. The data key is imported as non-extractable for normal vault operations.
- IndexedDB: stores one encrypted vault record; plaintext credentials are not persisted.
- ES modules: application code is separated by crypto, storage, vault, and UI responsibilities.
- No analytics, advertising, remote fonts, external scripts, sync, or application network calls.
- One runtime dependency: `hash-wasm` pinned to `4.13.0`, with zero transitive runtime dependencies. The Argon2id WebAssembly module is bundled by the package; it is not downloaded from a CDN at runtime.

## Cryptographic backend layout

Cryptographic operations are separated by responsibility:

- `src/crypto/backend/kdf-backend.js` selects the versioned KDF provider.
- `src/crypto/backend/argon2id-backend.js` adapts the pinned `hash-wasm` Argon2id WebAssembly implementation to the app's non-extractable AES key interface.
- `src/crypto/key-management.js` wraps a random data-encryption key using AES-GCM.
- `src/crypto/aes-gcm.js` encrypts vault contents and authenticates all versioned KDF metadata.

New vaults use format v4 with Argon2id v1.3: 64 MiB memory, 3 passes, 4 lanes, a 16-byte random salt, and a 32-byte derived key. This matches RFC 9106's second recommended Argon2id profile for memory-constrained environments. The parameters are deliberately fixed and validated before running Argon2, preventing a modified vault record from requesting arbitrary memory or CPU work. Device benchmarking is still required before release.

Legacy v1-v3 vaults continue to use their original PBKDF2 parameters for unlock. After successful authentication and vault-schema validation, they are migrated to v4 using a fresh salt and fresh random data-encryption key. The previous format is never relabeled as Argon2id.

## Security controls

- Random 128-bit per-vault salt.
- Argon2id v1.3 using 64 MiB, 3 passes, 4 lanes, and 256-bit output for new vaults.
- PBKDF2-HMAC-SHA-256 with the original 600,000 iterations retained only for legacy vault unlock/migration.
- Fresh random 96-bit nonce and 128-bit authentication tag for every encryption.
- Vault format v4 authenticates all Argon2id parameters and salt both when encrypting the vault and when wrapping the data key.
- v1/v2/v3 vaults are decrypted using their original scheme and migrated to v4 only after successful authentication.
- Strict bounds on KDF parameters, password input, ciphertext size, and decrypted entry fields.
- Legacy v1 vaults are migrated only after successful decryption.
- IndexedDB first-run creation is uniqueness-constrained.
- Vault writes use transactional revision checks to detect competing tabs instead of silently overwriting newer data.
- Five-minute inactivity lock, shorter hidden-tab lock, manual lock, and page lifecycle handling.
- Credential form fields and in-memory entry references are cleared when locking. JavaScript cannot guarantee physical zeroization of strings or garbage-collected memory.
- Restrictive document CSP and production hosting headers are provided in `_headers`.

## Run locally

Install the exact dependency versions and build the local Argon2id browser bundle before serving. Use a current browser and serve the project from localhost or HTTPS. Web Crypto is unavailable on ordinary insecure origins.

```sh
npm ci
npm run build
# Serve the repository root over localhost or HTTPS
npm test
```

The build copies only the pinned package's standalone Argon2id UMD bundle into `dist/vendor`; the browser loads that local file, with no CDN or network dependency. The test suite uses Node's built-in test runner, Web Crypto, and the pinned Argon2id dependency. GitHub Actions installs from the lockfile, builds, and runs tests on pushes and pull requests.

## Deployment headers

The root `_headers` file uses the static-hosting header format supported by Cloudflare Pages and Netlify. Verify that your chosen host actually applies these headers; GitHub Pages does not process this file as a response-header configuration.

The production header policy includes CSP with `frame-ancestors 'none'`, HSTS, nosniff, no-referrer, cross-origin isolation/resource restrictions, and a restrictive Permissions Policy. Keep the application on HTTPS. If you deploy behind a different host or reverse proxy, configure equivalent response headers there and verify them in the browser's network panel.

The HTML meta CSP is only a fallback. In particular, `frame-ancestors` and HSTS must be delivered as HTTP response headers.

## Known limitations and release blockers

- **Independent security audit is required.** Review the cryptographic design, session lifecycle, storage model, UI, dependency and deployment chain.
- **Argon2id v4 and envelope encryption need independent adversarial review.** Review the WASM implementation and supply chain, data-key wrapping, metadata binding, nonce handling, migration rollback, and key rotation before release.
- **Browser testing is incomplete.** Test current stable Chrome, Edge, Firefox, and Safari, including IndexedDB failures, private browsing restrictions, quota exhaustion, multiple tabs, page suspension, and crash/restart behavior.
- **No secure backup/export/import yet.** Browser storage can be cleared or evicted. Do not rely on this app as the only copy of credentials.
- **No recovery mechanism.** Losing the master password means losing access to the vault.
- **No sync or breach monitoring.** The application is intentionally offline/local-only.
- **Clipboard contents are not automatically cleared.** Clearing it could overwrite newer content copied by the user; treat copied passwords as exposed to other applications that can read the clipboard.
- **Argon2id has not been independently audited as integrated here.** The library is pinned and has no runtime dependencies, but that is not equivalent to a security audit. Benchmark supported browsers/devices and review the complete dependency provenance before production.
- **Local device compromise is out of scope.** Malware, a compromised browser profile, malicious extensions, browser developer tools, or another process running as the same user may access secrets while the vault is unlocked.
- **No guarantee of secure deletion.** IndexedDB/browser storage and JavaScript memory do not provide a reliable secure-erasure primitive.

A production release should be blocked until the audit, browser test matrix, backup/recovery design, threat model, and deployment checks are complete and documented.
