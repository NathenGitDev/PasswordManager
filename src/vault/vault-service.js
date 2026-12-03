import {
  ARGON2ID_BACKEND_ID,
  ARGON2ID_PARAMETERS,
  createSalt,
  deriveVaultKey,
  PBKDF2_ITERATIONS
} from "../crypto/key-derivation.js";
import {
  createDataEncryptionKey,
  importDataEncryptionKey,
  wrapDataEncryptionKey,
  unwrapDataEncryptionKey
} from "../crypto/key-management.js";
import { decryptVault, encryptVault } from "../crypto/aes-gcm.js";
import { createVaultRecord, readVaultRecord, writeVaultRecord } from "../storage/indexed-db.js";

const EMPTY_VAULT = Object.freeze({ entries: [] });
const MAX_ENTRIES = 10_000;
const MAX_SITE_LENGTH = 2_048;
const MAX_USERNAME_LENGTH = 1_024;
const MAX_PASSWORD_LENGTH = 4_096;

function currentMetadata(salt) {
  return {
    formatVersion: 4,
    kdf: ARGON2ID_BACKEND_ID,
    kdfVersion: ARGON2ID_PARAMETERS.version,
    memoryKiB: ARGON2ID_PARAMETERS.memoryKiB,
    iterations: ARGON2ID_PARAMETERS.iterations,
    parallelism: ARGON2ID_PARAMETERS.parallelism,
    hashLength: ARGON2ID_PARAMETERS.hashLength,
    salt: Array.from(salt)
  };
}

function validateRecord(record) {
  if (!record || ![1, 2, 3, 4].includes(record.formatVersion)) {
    throw new Error("Vault format is unsupported.");
  }
  if (!Array.isArray(record.salt) || record.salt.length !== 16 ||
      record.salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Vault salt is invalid.");
  }
  if (record.encrypted?.version !== record.formatVersion) {
    throw new Error("Vault metadata and encrypted payload versions do not match.");
  }

  if (record.formatVersion <= 3) {
    if (record.kdf !== "PBKDF2" || record.hash !== "SHA-256" ||
        !Number.isSafeInteger(record.iterations) ||
        record.iterations < 600_000 || record.iterations > 1_200_000) {
      throw new Error("Legacy vault key-derivation settings are unsupported.");
    }
  } else if (
    record.kdf !== ARGON2ID_BACKEND_ID ||
    record.kdfVersion !== ARGON2ID_PARAMETERS.version ||
    record.memoryKiB !== ARGON2ID_PARAMETERS.memoryKiB ||
    record.iterations !== ARGON2ID_PARAMETERS.iterations ||
    record.parallelism !== ARGON2ID_PARAMETERS.parallelism ||
    record.hashLength !== ARGON2ID_PARAMETERS.hashLength
  ) {
    throw new Error("Vault Argon2id parameters are unsupported.");
  }

  if ([3, 4].includes(record.formatVersion) &&
      (!record.wrappedKey || record.wrappedKey.version !== 1)) {
    throw new Error("Vault data-encryption key is missing or invalid.");
  }
  if (record.revision !== undefined &&
      (!Number.isSafeInteger(record.revision) || record.revision < 0)) {
    throw new Error("Vault revision is invalid.");
  }
}

function validateVault(vault) {
  if (!vault || typeof vault !== "object" ||
      !Array.isArray(vault.entries) || vault.entries.length > MAX_ENTRIES) {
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

async function makeV4Record(masterPassword, vault, revision = 0) {
  const salt = createSalt();
  const metadata = currentMetadata(salt);
  const wrappingKey = await deriveVaultKey(
    masterPassword,
    salt,
    ARGON2ID_PARAMETERS,
    ARGON2ID_BACKEND_ID
  );
  const rawDataKey = createDataEncryptionKey();
  try {
    const dataKey = await importDataEncryptionKey(rawDataKey);
    const [encrypted, wrappedKey] = await Promise.all([
      encryptVault(dataKey, vault, metadata),
      wrapDataEncryptionKey(wrappingKey, rawDataKey, metadata)
    ]);
    return {
      record: { ...metadata, encrypted, wrappedKey, revision },
      key: dataKey
    };
  } finally {
    rawDataKey.fill(0);
  }
}

export async function createVault(masterPassword) {
  const { record, key } = await makeV4Record(masterPassword, EMPTY_VAULT);
  await createVaultRecord(record);
  return { key, vault: { entries: [] }, revision: 0 };
}

async function unlockV4Record(masterPassword, record) {
  const salt = new Uint8Array(record.salt);
  const wrappingKey = await deriveVaultKey(
    masterPassword,
    salt,
    {
      version: record.kdfVersion,
      memoryKiB: record.memoryKiB,
      iterations: record.iterations,
      parallelism: record.parallelism,
      hashLength: record.hashLength
    },
    ARGON2ID_BACKEND_ID
  );
  const key = await unwrapDataEncryptionKey(wrappingKey, record.wrappedKey, record);
  const vault = await decryptVault(key, record.encrypted, record);
  validateVault(vault);
  return { key, vault, revision: record.revision ?? 0 };
}

export async function unlockVault(masterPassword) {
  const record = await readVaultRecord();
  if (!record) throw new Error("No vault exists yet. Create one first.");
  validateRecord(record);

  const salt = new Uint8Array(record.salt);
  let vault;
  let key;

  if (record.formatVersion === 4) {
    return unlockV4Record(masterPassword, record);
  }

  // v1-v3 vaults retain their original PBKDF2 parameters for decryption.
  const legacyWrappingKey = await deriveVaultKey(masterPassword, salt, record.iterations);
  if (record.formatVersion === 3) {
    key = await unwrapDataEncryptionKey(legacyWrappingKey, record.wrappedKey, record);
    vault = await decryptVault(key, record.encrypted, record);
  } else {
    vault = await decryptVault(legacyWrappingKey, record.encrypted, record);
  }

  validateVault(vault);
  // Migrate only after authenticated decryption and schema validation. The
  // revision check prevents a stale tab from replacing a newer vault.
  const migrated = await makeV4Record(masterPassword, vault, record.revision ?? 0);
  try {
    await writeVaultRecord(migrated.record, record.revision ?? 0);
    return {
      key: migrated.key,
      vault,
      revision: (record.revision ?? 0) + 1
    };
  } catch (migrationError) {
    // Another tab may have completed the same migration first. Re-read and
    // unlock the winning record instead of failing an otherwise valid login.
    const latestRecord = await readVaultRecord();
    if (latestRecord?.formatVersion === 4) {
      validateRecord(latestRecord);
      return unlockV4Record(masterPassword, latestRecord);
    }
    throw migrationError;
  }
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
  if (record.formatVersion !== 4) {
    throw new Error("Vault migration is incomplete; unlock the vault again.");
  }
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
