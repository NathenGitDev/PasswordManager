import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS } from "../crypto/key-derivation.js";
import { decryptVault, encryptVault } from "../crypto/aes-gcm.js";
import { createVaultRecord, readVaultRecord, writeVaultRecord } from "../storage/indexed-db.js";

const EMPTY_VAULT = { entries: [] };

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
}

export async function createVault(masterPassword) {
  const salt = createSalt();
  const metadata = currentMetadata(salt);
  const key = await deriveVaultKey(masterPassword, salt, metadata.iterations);
  const encrypted = await encryptVault(key, EMPTY_VAULT, metadata);
  await createVaultRecord({ ...metadata, encrypted });
  return { key, vault: structuredClone(EMPTY_VAULT) };
}

export async function unlockVault(masterPassword) {
  const record = await readVaultRecord();
  if (!record) throw new Error("No vault exists yet. Create one first.");

  validateRecord(record);
  const salt = new Uint8Array(record.salt);
  const key = await deriveVaultKey(masterPassword, salt, record.iterations);
  const vault = await decryptVault(key, record.encrypted, record);
  if (!vault || !Array.isArray(vault.entries)) throw new Error("Vault contents are invalid.");

  // Migrate v1 data only after successful authentication and decryption.
  if (record.formatVersion === 1) {
    const metadata = currentMetadata(salt);
    const encrypted = await encryptVault(key, vault, metadata);
    await writeVaultRecord({ ...metadata, encrypted });
  }

  return { key, vault };
}

export async function saveVault(key, vault) {
  const record = await readVaultRecord();
  if (!record) throw new Error("Vault metadata is missing.");
  validateRecord(record);
  const encrypted = await encryptVault(key, vault, record);
  await writeVaultRecord({ ...record, encrypted });
}

export async function vaultExists() {
  return Boolean(await readVaultRecord());
}
