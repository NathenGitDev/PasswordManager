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
  const database = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const request = database.transaction(STORE_NAME, "readonly")
        .objectStore(STORE_NAME).get("primary");
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error ?? new Error("Could not read the vault."));
    });
  } finally {
    database.close();
  }
}

export async function createVaultRecord(record) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, "readwrite");
      const request = transaction.objectStore(STORE_NAME).add({ ...record, id: "primary" });
      request.onsuccess = resolve;
      request.onerror = () => reject(request.error ?? new Error("A vault already exists or could not be created."));
      transaction.onabort = () => reject(transaction.error ?? new Error("Vault creation was aborted."));
    });
  } finally {
    database.close();
  }
}

export async function writeVaultRecord(record) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, "readwrite");
      transaction.objectStore(STORE_NAME).put({ ...record, id: "primary" });
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transaction.error ?? new Error("Could not save the vault."));
      transaction.onabort = () => reject(transaction.error ?? new Error("Vault save was aborted."));
    });
  } finally {
    database.close();
  }
}
