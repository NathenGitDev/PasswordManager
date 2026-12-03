// Stable public API retained for vault-service and existing imports.
// The implementation lives behind the versioned KDF backend registry.
export {
  createSalt,
  deriveVaultKey,
  validateKdfParameters,
  PBKDF2_ITERATIONS
} from "./backend/kdf-backend.js";
