const WRAP_LABEL = "PasswordManager:DEK:v3:";
const encoder = new TextEncoder();

function wrappingAad(metadata) {
  if (!metadata || metadata.formatVersion !== 3 ||
      metadata.kdf !== "PBKDF2" || metadata.hash !== "SHA-256" ||
      !Number.isSafeInteger(metadata.iterations) ||
      !Array.isArray(metadata.salt) || metadata.salt.length !== 16 ||
      metadata.salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Key-wrapping metadata is invalid.");
  }
  return encoder.encode(WRAP_LABEL + JSON.stringify({
    formatVersion: metadata.formatVersion,
    kdf: metadata.kdf,
    hash: metadata.hash,
    iterations: metadata.iterations,
    salt: metadata.salt
  }));
}

export function createDataEncryptionKey() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export async function importDataEncryptionKey(raw) {
  if (!(raw instanceof Uint8Array) || raw.byteLength !== 32) {
    throw new Error("Vault data-encryption key has an invalid length.");
  }
  return crypto.subtle.importKey(
    "raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]
  );
}

export async function wrapDataEncryptionKey(wrappingKey, rawDataKey, metadata) {
  const aad = wrappingAad(metadata);
  if (!(rawDataKey instanceof Uint8Array) || rawDataKey.byteLength !== 32) {
    throw new Error("Vault data-encryption key has an invalid length.");
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    wrappingKey,
    rawDataKey
  );
  return { version: 1, iv: Array.from(iv), ciphertext: Array.from(new Uint8Array(ciphertext)) };
}

export async function unwrapDataEncryptionKey(wrappingKey, wrapped, metadata) {
  if (!wrapped || wrapped.version !== 1 ||
      !Array.isArray(wrapped.iv) || wrapped.iv.length !== 12 ||
      wrapped.iv.some(value => !Number.isInteger(value) || value < 0 || value > 255) ||
      !Array.isArray(wrapped.ciphertext) || wrapped.ciphertext.length !== 48 ||
      wrapped.ciphertext.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Wrapped vault key is invalid.");
  }
  const raw = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(wrapped.iv),
      additionalData: wrappingAad(metadata),
      tagLength: 128
    },
    wrappingKey,
    new Uint8Array(wrapped.ciphertext)
  );
  try {
    if (raw.byteLength !== 32) throw new Error("Unwrapped vault key has an invalid length.");
    return await importDataEncryptionKey(new Uint8Array(raw));
  } finally {
    new Uint8Array(raw).fill(0);
  }
}
