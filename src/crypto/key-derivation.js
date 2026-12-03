const PBKDF2_ITERATIONS = 600_000;
export function createSalt() {
  return crypto.getRandomValues(new Uint8Array(16));
}
export async function deriveVaultKey(masterPassword, salt, iterations = PBKDF2_ITERATIONS) {
  if (typeof masterPassword !== "string" || masterPassword.length < 12) {
    throw new Error("Use a master password with at least 12 characters.");
  }
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(masterPassword), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}
export { PBKDF2_ITERATIONS };
