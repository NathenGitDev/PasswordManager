# PasswordManager

A local-first password manager prototype built with browser-native web standards.

## Status

**Development prototype — do not store real credentials yet.** It has not received an independent security audit or full browser test coverage.

## Platform APIs

- HTML and CSS for the interface.
- JavaScript ES modules for application logic.
- Web Crypto API for PBKDF2-HMAC-SHA-256 and AES-256-GCM.
- IndexedDB for local persistence.
- No analytics, advertising, remote fonts, or application network calls in the current prototype.

## Security controls currently implemented

- A random 128-bit per-vault salt.
- PBKDF2-HMAC-SHA-256 with 600,000 iterations and a 256-bit AES-GCM key.
- A fresh 96-bit AES-GCM nonce for each vault encryption.
- A 128-bit authentication tag.
- Vault format v2 authenticates the KDF algorithm, hash, iteration count, format version, and salt as additional authenticated data.
- Bounded KDF parameters reject corrupted metadata that could otherwise request excessive derivation work.
- Legacy v1 vaults are migrated only after successful decryption.
- Vault creation uses an IndexedDB uniqueness constraint to prevent simultaneous first-run creation from silently overwriting another vault.
- Five-minute inactivity lock and a shorter lock delay while the page is hidden.
- No plaintext credential records or master password are written to IndexedDB.
- A restrictive document Content Security Policy and no-referrer policy.

## Development

Serve the repository from localhost or HTTPS. Web Crypto requires a secure context. Run automated checks with:

```sh
npm test
```

## Important limitations

- PBKDF2 is used because it is available in Web Crypto; the API does not expose Argon2id.
- JavaScript cannot guarantee zeroization of immutable strings or garbage-collected objects.
- The current app is local-only; it has no sync, breach lookup, or server component.
- A meta CSP is a fallback for static hosting. Production deployment should also send security headers from the web server, including CSP, HSTS, frame protections, and a restrictive Permissions-Policy.
- Security-sensitive software requires independent review, threat modeling, and testing across supported browsers before real-world use.
