const encoder = new TextEncoder();
const decoder = new TextDecoder();
const VAULT_AAD = encoder.encode("PasswordManager:v1");
export async function encryptVault(key, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: VAULT_AAD, tagLength: 128 }, key, plaintext
  );
  return { version: 1, iv: Array.from(iv), ciphertext: Array.from(new Uint8Array(ciphertext)) };
}
export async function decryptVault(key, encrypted) {
  if (encrypted?.version !== 1 || !Array.isArray(encrypted.iv) || !Array.isArray(encrypted.ciphertext)) {
    throw new Error("Unsupported or damaged vault format.");
  }
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(encrypted.iv), additionalData: VAULT_AAD, tagLength: 128 },
    key, new Uint8Array(encrypted.ciphertext)
  );
  return JSON.parse(decoder.decode(plaintext));
}
