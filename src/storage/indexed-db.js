const DATABASE_NAME = "password-manager";
const DATABASE_VERSION = 1;
const STORE_NAME = "vault";
const PRIMARY_KEY = "primary";

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE_NAME, DATABASE_VERSION);
    let blocked = false;
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE_NAME)) {
        request.result.createObjectStore(STORE_NAME, { keyPath: "id" });
      }
    };
    request.onsuccess = () => {
      const database = request.result;
      if (blocked) {
        database.close();
        return;
      }
      database.onversionchange = () => database.close();
      resolve(database);
    };
    request.onerror = () => reject(request.error ?? new Error("Could not open local storage."));
    request.onblocked = () => {
      blocked = true;
      reject(new Error("Database upgrade is blocked by another open tab."));
    };
  });
}

function transactionError(transaction, fallback) {
  return transaction.error ?? new Error(fallback);
}

export async function readVaultRecord() {
  const database = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, "readonly");
      const request = transaction.objectStore(STORE_NAME).get(PRIMARY_KEY);
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error ?? new Error("Could not read the vault."));
      transaction.onabort = () => reject(transactionError(transaction, "Vault read was aborted."));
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
      transaction.objectStore(STORE_NAME).add({ ...record, id: PRIMARY_KEY, revision: 0 });
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transactionError(transaction, "A vault already exists or could not be created."));
      transaction.onabort = () => reject(transactionError(transaction, "Vault creation was aborted."));
    });
  } finally {
    database.close();
  }
}

// Compare-and-swap prevents two tabs from silently overwriting newer vault data.
export async function writeVaultRecord(record, expectedRevision) {
  const database = await openDatabase();
  try {
    await new Promise((resolve, reject) => {
      const transaction = database.transaction(STORE_NAME, "readwrite");
      const store = transaction.objectStore(STORE_NAME);
      const request = store.get(PRIMARY_KEY);
      let conflict = false;

      request.onsuccess = () => {
        const current = request.result;
        const revision = current?.revision ?? 0;
        if (!current || revision !== expectedRevision) {
          conflict = true;
          transaction.abort();
          return;
        }
        store.put({ ...record, id: PRIMARY_KEY, revision: expectedRevision + 1 });
      };
      request.onerror = () => transaction.abort();
      transaction.oncomplete = resolve;
      transaction.onerror = () => reject(transactionError(transaction, "Could not save the vault."));
      transaction.onabort = () => reject(conflict
        ? new Error("The vault changed in another tab. Lock and unlock again before saving.")
        : transactionError(transaction, "Vault save was aborted."));
    });
  } finally {
    database.close();
  }
}
