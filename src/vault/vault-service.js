import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS } from "../crypto/key-derivation.js";
import { decryptVault, encryptVault } from "../crypto/aes-gcm.js";
import { createVaultRecord, readVaultRecord, writeVaultRecord } from "../storage/indexed-db.js";

const EMPTY_VAULT = Object.freeze({ entries: [] });
const MAX_ENTRIES = 10_000;
const MAX_SITE_LENGTH = 2_048;
const MAX_USERNAME_LENGTH = 1_024;
const MAX_PASSWORD_LENGTH = 4_096;

function currentMetadata(salt) {
  return {
    formatVersion: 2,
    kdf: "PBKDF2",
    hash: "SHA-256",
    iterations: PBKDF2_ITERATIONS,
    salt: Array.from(salt)
  };
}

function validateRecord(record) {
  if (!record || ![1, 2].includes(record.formatVersion)) throw new Error("Vault format is unsupported.");
  if (record.kdf !== "PBKDF2" || record.hash !== "SHA-256") throw new Error("Vault key-derivation algorithm is unsupported.");
  if (!Array.isArray(record.salt) || record.salt.length !== 16 ||
      record.salt.some(value => !Number.isInteger(value) || value < 0 || value > 255)) {
    throw new Error("Vault salt is invalid.");
  }
  if (!Number.isSafeInteger(record.iterations) || record.iterations < 600_000 || record.iterations > 1_200_000) {
    throw new Error("Vault key-derivation settings are unsupported.");
  }
  if (record.formatVersion === 2 && record.encrypted?.version !== 2) {
    throw new Error("Vault metadata and encrypted payload versions do not match.");
  }
  if (record.formatVersion === 1 && record.encrypted?.version !== 1) {
    throw new Error("Legacy vault format is invalid.");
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

export async function createVault(masterPassword) {
  const salt = createSalt();
  const metadata = currentMetadata(salt);
  const key = await deriveVaultKey(masterPassword, salt, metadata.iterations);
  const encrypted = await encryptVault(key, EMPTY_VAULT, metadata);
  await createVaultRecord({ ...metadata, encrypted });
  return { key, vault: { entries: [] } };
}

export async function unlockVault(masterPassword) {
  const record = await readVaultRecord();
  if (!record) throw new Error("No vault exists yet. Create one first.");

  validateRecord(record);
  const salt = new Uint8Array(record.salt);
  const key = await deriveVaultKey(masterPassword, salt, record.iterations);
  const vault = await decryptVault(key, record.encrypted, record);
  validateVault(vault);

  // Re-encrypt legacy data only after successful authentication. Compare-and-swap
  // prevents a stale tab from overwriting a vault that changed during migration.
  if (record.formatVersion === 1) {
    const metadata = currentMetadata(salt);
    const encrypted = await encryptVault(key, vault, metadata);
    await writeVaultRecord({ ...metadata, encrypted }, record.revision ?? 0);
  }

  return { key, vault };
}

export async function saveVault(key, vault) {
  // Capture a stable snapshot before the first await: auto-lock may scrub the
  // live session while IndexedDB is being read.
  const snapshot = structuredClone(vault);
  validateVault(snapshot);

  const record = await readVaultRecord();
  if (!record) throw new Error("Vault metadata is missing.");
  validateRecord(record);
  if (record.formatVersion !== 2) throw new Error("Vault migration is incomplete; unlock the vault again.");
  const revision = record.revision ?? 0;
  const encrypted = await encryptVault(key, snapshot, record);
  await writeVaultRecord({ ...record, encrypted }, revision);
}

export async function vaultExists() {
  return Boolean(await readVaultRecord());
}
