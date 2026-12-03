const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const LEGACY_AAD = encoder.encode("PasswordManager:v1");
const MAX_CIPHERTEXT_BYTES = 64 * 1024 * 1024;

function metadataAad(metadata) {
  if (!metadata || ![2, 3].includes(metadata.formatVersion) ||
      metadata.kdf !== "PBKDF2" || metadata.hash !== "SHA-256" ||
      !Number.isSafeInteger(metadata.iterations) ||
      !Array.isArray(metadata.salt) || metadata.salt.length !== 16 ||
      metadata.salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Vault authentication metadata is invalid.");
  }
  const authenticatedMetadata = {
    formatVersion: metadata.formatVersion,
    kdf: metadata.kdf,
    hash: metadata.hash,
    iterations: metadata.iterations,
    salt: metadata.salt
  };
  return encoder.encode("PasswordManager:v" + metadata.formatVersion + ":" + JSON.stringify(authenticatedMetadata));
}

function bytesFromArray(values, expectedLength, label, maxLength = MAX_CIPHERTEXT_BYTES) {
  if (!Array.isArray(values) ||
      (expectedLength !== null && values.length !== expectedLength) ||
      values.length > maxLength ||
      values.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error(`Vault ${label} is invalid.`);
  }
  return new Uint8Array(values);
}

export async function encryptVault(key, value, metadata) {
  const additionalData = metadataAad(metadata);
  const plaintext = encoder.encode(JSON.stringify(value));
  if (plaintext.byteLength > MAX_CIPHERTEXT_BYTES - 16) {
    throw new Error("Vault is too large to encrypt.");
  }

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData, tagLength: 128 },
    key,
    plaintext
  );

  return {
    version: metadata.formatVersion,
    iv: Array.from(iv),
    ciphertext: Array.from(new Uint8Array(ciphertext))
  };
}

export async function decryptVault(key, encrypted, metadata) {
  if (!encrypted || ![1, 2, 3].includes(encrypted.version)) {
    throw new Error("Unsupported or damaged vault format.");
  }
  const iv = bytesFromArray(encrypted.iv, 12, "nonce", 12);
  const ciphertext = bytesFromArray(encrypted.ciphertext, null, "ciphertext");
  if (ciphertext.length < 16) throw new Error("Vault ciphertext is truncated.");

  if (encrypted.version !== 1 && metadata?.formatVersion !== encrypted.version) {
    throw new Error("Vault metadata and encrypted payload versions do not match.");
  }
  const additionalData = encrypted.version === 1 ? LEGACY_AAD : metadataAad(metadata);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData, tagLength: 128 },
    key,
    ciphertext
  );
  return JSON.parse(decoder.decode(plaintext));
}
