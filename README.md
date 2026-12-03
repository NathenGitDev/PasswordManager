# PasswordManager

A standards-based, local-first password manager built with platform Web APIs.

## Status
Early development scaffold. Not suitable for storing real credentials.

## Principles
- HTML, CSS, JavaScript ES modules, Web Crypto, and IndexedDB.
- Encrypt the complete vault before persistent storage.
- Never persist the master password or plaintext credential records.
- Separate cryptography, persistence, vault operations, and UI.

## Development
Serve this directory from localhost or HTTPS. No build step or third-party runtime dependency is required.

## Architecture
- src/crypto: password-based key derivation and authenticated encryption.
- src/storage: IndexedDB persistence.
- src/vault: vault operations and password generation.
- src/ui: DOM rendering and interaction.
- src/styles: application styling.

## Security notes
The first implementation uses PBKDF2-HMAC-SHA-256 because it is available in Web Crypto. Web Crypto does not provide Argon2id. The iteration count is versioned with vault metadata for future migration. This is a development baseline, not a substitute for professional security review.
