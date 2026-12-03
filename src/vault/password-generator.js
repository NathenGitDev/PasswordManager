const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*()-_=+";
export function generatePassword(length = 20) {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new RangeError("Password length must be between 12 and 128.");
  }
  const alphabet = LOWER + UPPER + DIGITS + SYMBOLS;
  const bytes = crypto.getRandomValues(new Uint8Array(length));
  return Array.from(bytes, byte => alphabet[byte % alphabet.length]).join("");
}
