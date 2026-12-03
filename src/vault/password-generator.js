const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*()-_=+";

export function generatePassword(length = 20) {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new RangeError("Password length must be between 12 and 128.");
  }

  const alphabet = LOWER + UPPER + DIGITS + SYMBOLS;
  const limit = Math.floor(256 / alphabet.length) * alphabet.length;
  const result = [];

  // Rejection sampling avoids the modulo bias caused by byte % alphabet.length.
  while (result.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(Math.max(16, (length - result.length) * 2)));
    for (const byte of bytes) {
      if (byte < limit) result.push(alphabet[byte % alphabet.length]);
      if (result.length === length) break;
    }
  }

  return result.join("");
}
