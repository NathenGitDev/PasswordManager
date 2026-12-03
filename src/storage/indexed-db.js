const DATABASE_NAME = "password-manager";
const DATABASE_VERSION = 1;
const STORE_NAME = "vault";
function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE_NAME)) {
        request.result.createObjectStore(STORE_NAME, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Could not open local storage."));
    request.onblocked = () => reject(new Error("Database upgrade is blocked by another open tab."));
  });
}
export async function readVaultRecord() {
  const db = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = db.transaction(STORE_NAME, "readonly").objectStore(STORE_NAME).get("primary");
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error ?? new Error("Could not read the vault."));
    });
  } finally { db.close(); }
}
export async function writeVaultRecord(record) {
  const db = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).put({ ...record, id: "primary" });
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error ?? new Error("Could not save the vault."));
      tx.onabort = () => reject(tx.error ?? new Error("Vault save was aborted."));
    });
  } finally { db.close(); }
}
