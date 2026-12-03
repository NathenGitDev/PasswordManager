import { argon2id } from "hash-wasm";

// RFC 9106's second recommended profile: 64 MiB, t=3, p=4,
// 128-bit salt and a 256-bit output. Fixed bounds prevent hostile vault
// metadata from requesting unbounded memory or CPU during unlock.
export function createArgon2idProvider(profile) {
  return {
    id: "Argon2id",
    validate(salt, parameters) {
      if (!(salt instanceof Uint8Array) || salt.byteLength !== 16) {
        throw new Error("Vault salt is invalid.");
      }
      if (!parameters || parameters.version !== profile.version ||
          parameters.memoryKiB !== profile.memoryKiB ||
          parameters.iterations !== profile.iterations ||
          parameters.parallelism !== profile.parallelism ||
          parameters.hashLength !== profile.hashLength) {
        throw new Error("Vault Argon2id parameters are unsupported.");
      }
    },
    async deriveKey(masterPassword, salt, parameters) {
      const encodedPassword = new TextEncoder().encode(masterPassword);
      let derivedBytes;
      try {
        derivedBytes = await argon2id({
          password: encodedPassword,
          salt,
          parallelism: parameters.parallelism,
          iterations: parameters.iterations,
          memorySize: parameters.memoryKiB,
          hashLength: parameters.hashLength,
          outputType: "binary"
        });
        if (!(derivedBytes instanceof Uint8Array) || derivedBytes.byteLength !== 32) {
          throw new Error("Argon2id returned an invalid key length.");
        }
        return await crypto.subtle.importKey(
          "raw",
          derivedBytes,
          { name: "AES-GCM" },
          false,
          ["encrypt", "decrypt"]
        );
      } finally {
        encodedPassword.fill(0);
        if (derivedBytes instanceof Uint8Array) derivedBytes.fill(0);
      }
    }
  };
}
