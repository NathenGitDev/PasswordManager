// Versioned password-to-key derivation backends.
// PBKDF2 remains available solely for decrypting/migrating legacy v1-v3 vaults.
// New vaults use Argon2id (RFC 9106, second recommended profile).
import { createArgon2idProvider } from "./argon2id-backend.js";

export const PBKDF2_BACKEND_ID = "PBKDF2";
export const ARGON2ID_BACKEND_ID = "Argon2id";
export const PBKDF2_ITERATIONS = 600_000;
export const ARGON2ID_PARAMETERS = Object.freeze({
  version: 19, // Argon2 v1.3
  memoryKiB: 65_536,
  iterations: 3,
  parallelism: 4,
  hashLength: 32
});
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
    if (!Number.isSafeInteger(iterations) || iterations < 600_000 || iterations > 1_200_000) {
      throw new Error("Vault PBKDF2 work factor is unsupported.");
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
      encodedPassword.fill(0);
    }
  }
});

registerKdfBackend(createArgon2idProvider(ARGON2ID_PARAMETERS));

export function createSalt() {
  return crypto.getRandomValues(new Uint8Array(SALT_BYTES));
}

function getProvider(backendId) {
  const provider = providers.get(backendId);
  if (!provider) throw new Error("Vault key-derivation backend is unsupported.");
  return provider;
}

export function validateKdfParameters(salt, parameters = PBKDF2_ITERATIONS, backendId = PBKDF2_BACKEND_ID) {
  getProvider(backendId).validate(salt, parameters);
}

export async function deriveVaultKey(
  masterPassword,
  salt,
  parameters = PBKDF2_ITERATIONS,
  backendId = PBKDF2_BACKEND_ID
) {
  if (typeof masterPassword !== "string" ||
      [...masterPassword].length < 12 ||
      [...masterPassword].length > MAX_MASTER_PASSWORD_CODEPOINTS) {
    throw new Error("Use a master password between 12 and 1,024 characters.");
  }
  const provider = getProvider(backendId);
  provider.validate(salt, parameters);
  return provider.deriveKey(masterPassword, salt, parameters);
}
