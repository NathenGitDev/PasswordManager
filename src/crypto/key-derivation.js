// Stable public API retained for vault-service and existing imports.
// The implementation lives behind the versioned KDF backend registry.
export {
  createSalt,
  deriveVaultKey,
  validateKdfParameters,
  PBKDF2_ITERATIONS,
  ARGON2ID_BACKEND_ID,
  ARGON2ID_PARAMETERS
} from "./backend/kdf-backend.js";
