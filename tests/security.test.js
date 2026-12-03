import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

globalThis.crypto = webcrypto;

import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS } from "../src/crypto/key-derivation.js";
import { decryptVault, encryptVault } from "../src/crypto/aes-gcm.js";
import { generatePassword } from "../src/vault/password-generator.js";

const masterPassword = "correct horse battery staple";
const salt = createSalt();
const key = await deriveVaultKey(masterPassword, salt);
const metadata = {
  formatVersion: 2,
  kdf: "PBKDF2",
  hash: "SHA-256",
  iterations: PBKDF2_ITERATIONS,
  salt: Array.from(salt)
};

test("vault encryption round-trips using AES-GCM", async () => {
  const expected = { entries: [{ site: "example.test", username: "user", password: "secret" }] };
  const encrypted = await encryptVault(key, expected, metadata);
  assert.equal(encrypted.version, 2);
  assert.deepEqual(await decryptVault(key, encrypted, metadata), expected);
});

test("each encryption uses a fresh 96-bit nonce", async () => {
  const first = await encryptVault(key, { entries: [] }, metadata);
  const second = await encryptVault(key, { entries: [] }, metadata);
  assert.equal(first.iv.length, 12);
  assert.equal(second.iv.length, 12);
  assert.notDeepEqual(first.iv, second.iv);
});

test("changing authenticated KDF metadata makes decryption fail", async () => {
  const encrypted = await encryptVault(key, { entries: [] }, metadata);
  const changed = { ...metadata, iterations: metadata.iterations + 1 };
  await assert.rejects(() => decryptVault(key, encrypted, changed));
});

test("tampering with ciphertext makes decryption fail", async () => {
  const encrypted = await encryptVault(key, { entries: [] }, metadata);
  encrypted.ciphertext[0] ^= 1;
  await assert.rejects(() => decryptVault(key, encrypted, metadata));
});

test("legacy v1 ciphertext remains decryptable for safe migration", async () => {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify({ entries: [] }));
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: new TextEncoder().encode("PasswordManager:v1"),
      tagLength: 128
    },
    key,
    plaintext
  );
  const legacy = {
    version: 1,
    iv: Array.from(iv),
    ciphertext: Array.from(new Uint8Array(ciphertext))
  };
  assert.deepEqual(await decryptVault(key, legacy), { entries: [] });
});

test("password generator enforces bounds and returns requested length", () => {
  assert.equal(generatePassword(32).length, 32);
  assert.throws(() => generatePassword(11), RangeError);
  assert.throws(() => generatePassword(129), RangeError);
});
