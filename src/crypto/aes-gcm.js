const encoder = new TextEncoder();
const decoder = new TextDecoder();
const LEGACY_AAD = encoder.encode("PasswordManager:v1");

function metadataAad(metadata) {
  // Fixed field order creates a stable authenticated representation.
  const authenticatedMetadata = {
    formatVersion: metadata.formatVersion,
    kdf: metadata.kdf,
    hash: metadata.hash,
    iterations: metadata.iterations,
    salt: metadata.salt
  };
  return encoder.encode("PasswordManager:v2:" + JSON.stringify(authenticatedMetadata));
}

export async function encryptVault(key, value, metadata) {
  if (!metadata || metadata.formatVersion !== 2) {
    throw new Error("Current vault metadata is required for encryption.");
  }

  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: metadataAad(metadata), tagLength: 128 },
    key,
    plaintext
  );

  return {
    version: 2,
    iv: Array.from(iv),
    ciphertext: Array.from(new Uint8Array(ciphertext))
  };
}

export async function decryptVault(key, encrypted, metadata) {
  if (
    !encrypted ||
    ![1, 2].includes(encrypted.version) ||
    !Array.isArray(encrypted.iv) ||
    encrypted.iv.length !== 12 ||
    !Array.isArray(encrypted.ciphertext) ||
    encrypted.ciphertext.length < 16
  ) {
    throw new Error("Unsupported or damaged vault format.");
  }

  const additionalData = encrypted.version === 1
    ? LEGACY_AAD
    : metadataAad(metadata);

  const plaintext = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: new Uint8Array(encrypted.iv),
      additionalData,
      tagLength: 128
    },
    key,
    new Uint8Array(encrypted.ciphertext)
  );

  return JSON.parse(decoder.decode(plaintext));
}
