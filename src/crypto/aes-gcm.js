// Stable public API retained for vault-service and existing imports.
// AES-GCM implementation is isolated as an authenticated-encryption backend.
export { encryptVault, decryptVault } from "./backend/aes-gcm-backend.js";
