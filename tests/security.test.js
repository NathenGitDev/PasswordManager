import test from "node:test";
import assert from "node:assert/strict";
import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS, validateKdfParameters } from "../src/crypto/key-derivation.js";
import {
  ARGON2ID_BACKEND_ID,
  ARGON2ID_PARAMETERS
} from "../src/crypto/key-derivation.js";

import { decryptVault, encryptVault } from "../src/crypto/aes-gcm.js";
import { generatePassword } from "../src/vault/password-generator.js";
import {
  createDataEncryptionKey,
  importDataEncryptionKey,
  wrapDataEncryptionKey,
  unwrapDataEncryptionKey
} from "../src/crypto/key-management.js";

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
  const changedIterations = { ...metadata, iterations: metadata.iterations + 1 };
  const changedSalt = { ...metadata, salt: Array.from(createSalt()) };
  await assert.rejects(() => decryptVault(key, encrypted, changedIterations));
  await assert.rejects(() => decryptVault(key, encrypted, changedSalt));
});

test("tampering with ciphertext makes decryption fail", async () => {
  const encrypted = await encryptVault(key, { entries: [] }, metadata);
  encrypted.ciphertext[0] ^= 1;
  await assert.rejects(() => decryptVault(key, encrypted, metadata));
});

test("malformed nonce and ciphertext arrays are rejected before decryption", async () => {
  await assert.rejects(() => decryptVault(key, { version: 2, iv: [256, ...Array(11).fill(0)], ciphertext: Array(16).fill(0) }, metadata));
  await assert.rejects(() => decryptVault(key, { version: 2, iv: Array(12).fill(0), ciphertext: [1, -1, ...Array(14).fill(0)] }, metadata));
  await assert.rejects(() => decryptVault(key, { version: 2, iv: Array(11).fill(0), ciphertext: Array(16).fill(0) }, metadata));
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

test("KDF rejects unsupported work factors and invalid salts", () => {
  assert.throws(() => validateKdfParameters(new Uint8Array(16), 599_999));
  assert.throws(() => validateKdfParameters(new Uint8Array(15), PBKDF2_ITERATIONS));
  assert.throws(() => validateKdfParameters(new Uint8Array(16), 1_200_001));
});

test("master password length is bounded", async () => {
  await assert.rejects(() => deriveVaultKey("short", salt));
  await assert.rejects(() => deriveVaultKey("x".repeat(1025), salt));
});

test("password generator enforces bounds and returns requested length", () => {
  const generated = generatePassword(64);
  assert.equal(generated.length, 64);
  assert.match(generated, /[a-z]/);
  assert.match(generated, /[A-Z]/);
  assert.match(generated, /[2-9]/);
  assert.match(generated, /[!@#$%^&*()\-_=+]/);
  assert.throws(() => generatePassword(11), RangeError);
  assert.throws(() => generatePassword(129), RangeError);
});


test("v3 envelope encryption wraps a random data key and decrypts vault data", async () => {
  const v3Metadata = { ...metadata, formatVersion: 3 };
  const wrappingKey = await deriveVaultKey(masterPassword, salt);
  const rawDataKey = createDataEncryptionKey();
  const dataKey = await importDataEncryptionKey(rawDataKey);
  const wrapped = await wrapDataEncryptionKey(wrappingKey, rawDataKey, v3Metadata);
  const encrypted = await encryptVault(dataKey, { entries: [{ id: "a", password: "secret" }] }, v3Metadata);
  rawDataKey.fill(0);

  const unwrappedKey = await unwrapDataEncryptionKey(wrappingKey, wrapped, v3Metadata);
  assert.equal(encrypted.version, 3);
  assert.deepEqual(
    await decryptVault(unwrappedKey, encrypted, v3Metadata),
    { entries: [{ id: "a", password: "secret" }] }
  );
});

test("v3 wrapped data key authenticates metadata and rejects tampering", async () => {
  const v3Metadata = { ...metadata, formatVersion: 3 };
  const wrappingKey = await deriveVaultKey(masterPassword, salt);
  const rawDataKey = createDataEncryptionKey();
  const wrapped = await wrapDataEncryptionKey(wrappingKey, rawDataKey, v3Metadata);
  const changedMetadata = { ...v3Metadata, iterations: v3Metadata.iterations + 1 };
  await assert.rejects(() => unwrapDataEncryptionKey(wrappingKey, wrapped, changedMetadata));
  wrapped.ciphertext[0] ^= 1;
  await assert.rejects(() => unwrapDataEncryptionKey(wrappingKey, wrapped, v3Metadata));
  rawDataKey.fill(0);
});


test("Argon2id derives a non-extractable AES-256 key using the pinned profile", async () => {
  const argonSalt = createSalt();
  const argonKey = await deriveVaultKey(
    masterPassword,
    argonSalt,
    ARGON2ID_PARAMETERS,
    ARGON2ID_BACKEND_ID
  );
  assert.equal(argonKey.algorithm.name, "AES-GCM");
  assert.equal(argonKey.algorithm.length, 256);
  assert.equal(argonKey.extractable, false);
});

test("v4 Argon2id envelope binds all KDF parameters and wraps the data key", async () => {
  const argonSalt = createSalt();
  const metadataV4 = {
    formatVersion: 4,
    kdf: ARGON2ID_BACKEND_ID,
    kdfVersion: ARGON2ID_PARAMETERS.version,
    memoryKiB: ARGON2ID_PARAMETERS.memoryKiB,
    iterations: ARGON2ID_PARAMETERS.iterations,
    parallelism: ARGON2ID_PARAMETERS.parallelism,
    hashLength: ARGON2ID_PARAMETERS.hashLength,
    salt: Array.from(argonSalt)
  };
  const wrappingKey = await deriveVaultKey(
    masterPassword,
    argonSalt,
    ARGON2ID_PARAMETERS,
    ARGON2ID_BACKEND_ID
  );
  const rawDataKey = createDataEncryptionKey();
  const dataKey = await importDataEncryptionKey(rawDataKey);
  const wrappedKey = await wrapDataEncryptionKey(wrappingKey, rawDataKey, metadataV4);
  const expected = { entries: [{ id: "argon-test", password: "secret" }] };
  const encrypted = await encryptVault(dataKey, expected, metadataV4);
  rawDataKey.fill(0);

  const unwrappedKey = await unwrapDataEncryptionKey(wrappingKey, wrappedKey, metadataV4);
  assert.equal(encrypted.version, 4);
  assert.deepEqual(await decryptVault(unwrappedKey, encrypted, metadataV4), expected);

  const tamperedMetadata = { ...metadataV4, memoryKiB: metadataV4.memoryKiB * 2 };
  await assert.rejects(() => decryptVault(unwrappedKey, encrypted, tamperedMetadata));
  await assert.rejects(() => unwrapDataEncryptionKey(wrappingKey, wrappedKey, tamperedMetadata));
});

test("Argon2id rejects altered or unsupported resource parameters before allocation", async () => {
  const argonSalt = createSalt();
  const unsupported = { ...ARGON2ID_PARAMETERS, memoryKiB: 1_048_576 };
  assert.throws(() => validateKdfParameters(argonSalt, unsupported, ARGON2ID_BACKEND_ID));
});
