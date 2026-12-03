// Versioned password-based key-derivation backend.
// PBKDF2-HMAC-SHA-256 is retained for compatibility and because it is available
// in Web Crypto. It is deliberately isolated so a reviewed Argon2id provider
// can be introduced without changing vault or encryption code.
export const PBKDF2_BACKEND_ID = "PBKDF2-HMAC-SHA-256";
export const PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 600_000;
export const MAX_PBKDF2_ITERATIONS = 1_200_000;
const SALT_BYTES = 16;
const MAX_MASTER_PASSWORD_CODEPOINTS = 1_024;

const providers = new Map();

export function registerKdfBackend(provider) {
  if (!provider || typeof provider.id !== "string" ||
      typeof provider.validate !== "function" ||
      typeof provider.deriveKey !== "function") {
    throw new TypeError("Invalid KDF backend.");
  }
  if (providers.has(provider.id)) throw new Error("KDF backend already registered.");
  providers.set(provider.id, Object.freeze(provider));
}

registerKdfBackend({
  id: PBKDF2_BACKEND_ID,
  validate(salt, iterations) {
    if (!(salt instanceof Uint8Array) || salt.byteLength !== SALT_BYTES) {
      throw new Error("Vault salt is invalid.");
    }
    if (!Number.isSafeInteger(iterations) ||
        iterations < MIN_PBKDF2_ITERATIONS ||
        iterations > MAX_PBKDF2_ITERATIONS) {
      throw new Error("Vault key-derivation settings are unsupported.");
    }
  },
  async deriveKey(masterPassword, salt, iterations) {
    const encodedPassword = new TextEncoder().encode(masterPassword);
    try {
      const material = await crypto.subtle.importKey("raw", encodedPassword, "PBKDF2", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    } finally {
      // Best-effort clearing of the byte buffer. JavaScript strings and engine
      // internal copies cannot be reliably zeroized.
      encodedPassword.fill(0);
    }
  }
});

export function createSalt() {
  return crypto.getRandomValues(new Uint8Array(SALT_BYTES));
}

export function validateKdfParameters(salt, iterations, backendId = PBKDF2_BACKEND_ID) {
  const provider = providers.get(backendId);
  if (!provider) throw new Error("Vault key-derivation backend is unsupported.");
  provider.validate(salt, iterations);
}

export async function deriveVaultKey(masterPassword, salt, iterations = PBKDF2_ITERATIONS, backendId = PBKDF2_BACKEND_ID) {
  if (typeof masterPassword !== "string" ||
      [...masterPassword].length < 12 ||
      [...masterPassword].length > MAX_MASTER_PASSWORD_CODEPOINTS) {
    throw new Error("Use a master password between 12 and 1,024 characters.");
  }
  const provider = providers.get(backendId);
  if (!provider) throw new Error("Vault key-derivation backend is unsupported.");
  provider.validate(salt, iterations);
  return provider.deriveKey(masterPassword, salt, iterations);
}
