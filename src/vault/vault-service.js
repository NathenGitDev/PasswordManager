import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS } from "../crypto/key-derivation.js";
import { createDataEncryptionKey, wrapDataEncryptionKey, unwrapDataEncryptionKey } from "../crypto/key-management.js";
import { decryptVault, encryptVault } from "../crypto/aes-gcm.js";
import { createVaultRecord, readVaultRecord, writeVaultRecord } from "../storage/indexed-db.js";

const EMPTY_VAULT = Object.freeze({ entries: [] });
const MAX_ENTRIES = 10_000;
const MAX_SITE_LENGTH = 2_048;
const MAX_USERNAME_LENGTH = 1_024;
const MAX_PASSWORD_LENGTH = 4_096;

function currentMetadata(salt) {
  return {
    formatVersion: 3,
    kdf: "PBKDF2",
    hash: "SHA-256",
    iterations: PBKDF2_ITERATIONS,
    salt: Array.from(salt)
  };
}

function validateRecord(record) {
  if (!record || ![1, 2, 3].includes(record.formatVersion)) throw new Error("Vault format is unsupported.");
  if (record.kdf !== "PBKDF2" || record.hash !== "SHA-256") throw new Error("Vault key-derivation algorithm is unsupported.");
  if (!Array.isArray(record.salt) || record.salt.length !== 16 ||
      record.salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Vault salt is invalid.");
  }
  if (!Number.isSafeInteger(record.iterations) || record.iterations < 600_000 || record.iterations > 1_200_000) {
    throw new Error("Vault key-derivation settings are unsupported.");
  }
  if (record.encrypted?.version !== record.formatVersion) {
    throw new Error("Vault metadata and encrypted payload versions do not match.");
  }
  if (record.formatVersion === 3 && (!record.wrappedKey || record.wrappedKey.version !== 1)) {
    throw new Error("Vault data-encryption key is missing or invalid.");
  }
  if (record.revision !== undefined && (!Number.isSafeInteger(record.revision) || record.revision < 0)) {
    throw new Error("Vault revision is invalid.");
  }
}

function validateVault(vault) {
  if (!vault || typeof vault !== "object" || !Array.isArray(vault.entries) || vault.entries.length > MAX_ENTRIES) {
    throw new Error("Vault contents are invalid or exceed the supported size.");
  }
  const ids = new Set();
  for (const entry of vault.entries) {
    if (!entry || typeof entry !== "object" ||
        typeof entry.id !== "string" || entry.id.length < 1 || entry.id.length > 128 ||
        ids.has(entry.id) ||
        typeof entry.site !== "string" || entry.site.length < 1 || entry.site.length > MAX_SITE_LENGTH ||
        typeof entry.username !== "string" || entry.username.length > MAX_USERNAME_LENGTH ||
        typeof entry.password !== "string" || entry.password.length < 1 || entry.password.length > MAX_PASSWORD_LENGTH ||
        typeof entry.createdAt !== "string" || !Number.isFinite(Date.parse(entry.createdAt))) {
      throw new Error("A saved login is malformed or exceeds the supported field limits.");
    }
    ids.add(entry.id);
  }
}

async function makeV3Record(masterPassword, vault, revision = 0) {
  const salt = createSalt();
  const metadata = currentMetadata(salt);
  const wrappingKey = await deriveVaultKey(masterPassword, salt, metadata.iterations);
  const dataKey = await createDataEncryptionKey();
  const [encrypted, wrappedKey] = await Promise.all([
    encryptVault(dataKey, vault, metadata),
    wrapDataEncryptionKey(wrappingKey, dataKey, metadata)
  ]);
  return { ...metadata, encrypted, wrappedKey, revision };
}

export async function createVault(masterPassword) {
  const record = await makeV3Record(masterPassword, EMPTY_VAULT);
  await createVaultRecord(record);
  const wrappingKey = await deriveVaultKey(masterPassword, new Uint8Array(record.salt), record.iterations);
  const key = await unwrapDataEncryptionKey(wrappingKey, record.wrappedKey, record);
  return { key, vault: { entries: [] }, revision: 0 };
}

export async function unlockVault(masterPassword) {
  const record = await readVaultRecord();
  if (!record) throw new Error("No vault exists yet. Create one first.");
  validateRecord(record);
  const salt = new Uint8Array(record.salt);
  const wrappingKey = await deriveVaultKey(masterPassword, salt, record.iterations);

  let key;
  let vault;
  if (record.formatVersion === 3) {
    key = await unwrapDataEncryptionKey(wrappingKey, record.wrappedKey, record);
    vault = await decryptVault(key, record.encrypted, record);
  } else {
    // v1/v2 used the password-derived key directly. Preserve read compatibility,
    // then migrate only after authenticated decryption and schema validation.
    vault = await decryptVault(wrappingKey, record.encrypted, record);
    validateVault(vault);
    const migrated = await makeV3Record(masterPassword, vault, record.revision ?? 0);
    await writeVaultRecord(migrated, record.revision ?? 0);
    const migratedWrappingKey = await deriveVaultKey(masterPassword, new Uint8Array(migrated.salt), migrated.iterations);
    key = await unwrapDataEncryptionKey(migratedWrappingKey, migrated.wrappedKey, migrated);
    return { key, vault, revision: (record.revision ?? 0) + 1 };
  }

  validateVault(vault);
  return { key, vault, revision: record.revision ?? 0 };
}

export async function saveVault(key, vault, expectedRevision) {
  const snapshot = structuredClone(vault);
  validateVault(snapshot);
  if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) {
    throw new Error("Vault session revision is invalid. Lock and unlock again.");
  }
  const record = await readVaultRecord();
  if (!record) throw new Error("Vault metadata is missing.");
  validateRecord(record);
  if (record.formatVersion !== 3) throw new Error("Vault migration is incomplete; unlock the vault again.");
  if ((record.revision ?? 0) !== expectedRevision) {
    throw new Error("The vault changed in another tab. Lock and unlock again before saving.");
  }
  const encrypted = await encryptVault(key, snapshot, record);
  await writeVaultRecord({ ...record, encrypted }, expectedRevision);
  return expectedRevision + 1;
}

export async function vaultExists() {
  return Boolean(await readVaultRecord());
}
