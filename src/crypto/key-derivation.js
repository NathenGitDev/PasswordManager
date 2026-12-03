const PBKDF2_ITERATIONS = 600_000;
const MIN_ITERATIONS = 600_000;
const MAX_ITERATIONS = 1_200_000;
const SALT_BYTES = 16;
const MAX_MASTER_PASSWORD_CODEPOINTS = 1_024;

export function createSalt() {
  return crypto.getRandomValues(new Uint8Array(SALT_BYTES));
}

export function validateKdfParameters(salt, iterations) {
  if (!(salt instanceof Uint8Array) || salt.byteLength !== SALT_BYTES) {
    throw new Error("Vault salt is invalid.");
  }
  if (!Number.isSafeInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
    throw new Error("Vault key-derivation settings are unsupported.");
  }
}

export async function deriveVaultKey(masterPassword, salt, iterations = PBKDF2_ITERATIONS) {
  if (typeof masterPassword !== "string" ||
      [...masterPassword].length < 12 ||
      [...masterPassword].length > MAX_MASTER_PASSWORD_CODEPOINTS) {
    throw new Error("Use a master password between 12 and 1,024 characters.");
  }

  validateKdfParameters(salt, iterations);

  const encodedPassword = new TextEncoder().encode(masterPassword);
  const material = await crypto.subtle.importKey("raw", encodedPassword, "PBKDF2", false, ["deriveKey"]);

  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export { PBKDF2_ITERATIONS };
