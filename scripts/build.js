import { copyFile, mkdir } from "node:fs/promises";

const vendorDirectory = new URL("../dist/vendor/", import.meta.url);
const packageBundle = new URL("../node_modules/hash-wasm/dist/argon2.umd.min.js", import.meta.url);
const outputBundle = new URL("../dist/vendor/argon2.umd.min.js", import.meta.url);

await mkdir(vendorDirectory, { recursive: true });
await copyFile(packageBundle, outputBundle);
console.log("Prepared local Argon2id WebAssembly bundle.");
