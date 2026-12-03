// Authenticated-encryption backend: AES-256-GCM via the browser's Web Crypto API.
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const LEGACY_AAD = encoder.encode("PasswordManager:v1");
const MAX_CIPHERTEXT_BYTES = 64 * 1024 * 1024;
const TAG_BYTES = 16;
const IV_BYTES = 12;

function metadataAad(metadata) {
  if (!metadata || metadata.formatVersion !== 2 ||
      metadata.kdf !== "PBKDF2" || metadata.hash !== "SHA-256" ||
      !Number.isSafeInteger(metadata.iterations) ||
      !Array.isArray(metadata.salt) || metadata.salt.length !== 16) {
    throw new Error("Vault authentication metadata is invalid.");
  }
  const authenticatedMetadata = {
    formatVersion: metadata.formatVersion,
    kdf: metadata.kdf,
    hash: metadata.hash,
    iterations: metadata.iterations,
    salt: metadata.salt
  };
  return encoder.encode("PasswordManager:v2:" + JSON.stringify(authenticatedMetadata));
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
  if (plaintext.byteLength > MAX_CIPHERTEXT_BYTES - TAG_BYTES) {
    plaintext.fill(0);
    throw new Error("Vault is too large to encrypt.");
  }

  try {
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData, tagLength: 128 },
      key,
      plaintext
    );
    return {
      version: 2,
      iv: Array.from(iv),
      ciphertext: Array.from(new Uint8Array(ciphertext))
    };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptVault(key, encrypted, metadata) {
  if (!encrypted || ![1, 2].includes(encrypted.version)) {
    throw new Error("Unsupported or damaged vault format.");
  }
  const iv = bytesFromArray(encrypted.iv, IV_BYTES, "nonce", IV_BYTES);
  const ciphertext = bytesFromArray(encrypted.ciphertext, null, "ciphertext");
  if (ciphertext.length < TAG_BYTES) throw new Error("Vault ciphertext is truncated.");

  const additionalData = encrypted.version === 1
    ? LEGACY_AAD
    : metadataAad(metadata);

  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData, tagLength: 128 },
    key,
    ciphertext
  );

  try {
    return JSON.parse(decoder.decode(plaintext));
  } finally {
    new Uint8Array(plaintext).fill(0);
  }
}
