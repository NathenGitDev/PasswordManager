import { createSalt, deriveVaultKey, PBKDF2_ITERATIONS } from "../crypto/key-derivation.js";
import { decryptVault, encryptVault } from "../crypto/aes-gcm.js";
import { readVaultRecord, writeVaultRecord } from "../storage/indexed-db.js";
const EMPTY_VAULT = { entries: [] };
export async function createVault(masterPassword) {
  if (await readVaultRecord()) throw new Error("A vault already exists on this device.");
  const salt = createSalt();
  const key = await deriveVaultKey(masterPassword, salt);
  const encrypted = await encryptVault(key, EMPTY_VAULT);
  await writeVaultRecord({
    formatVersion: 1, kdf: "PBKDF2", hash: "SHA-256",
    iterations: PBKDF2_ITERATIONS, salt: Array.from(salt), encrypted
  });
  return { key, vault: structuredClone(EMPTY_VAULT) };
}
export async function unlockVault(masterPassword) {
  const record = await readVaultRecord();
  if (!record) throw new Error("No vault exists yet. Create one first.");
  const key = await deriveVaultKey(masterPassword, new Uint8Array(record.salt), record.iterations);
  const vault = await decryptVault(key, record.encrypted);
  if (!vault || !Array.isArray(vault.entries)) throw new Error("Vault contents are invalid.");
  return { key, vault };
}
export async function saveVault(key, vault) {
  const record = await readVaultRecord();
  if (!record) throw new Error("Vault metadata is missing.");
  await writeVaultRecord({ ...record, encrypted: await encryptVault(key, vault) });
}
export async function vaultExists() {
  return Boolean(await readVaultRecord());
}
