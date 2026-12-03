const LOWER = "abcdefghijkmnopqrstuvwxyz";
const UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS = "23456789";
const SYMBOLS = "!@#$%^&*()-_=+";
const GROUPS = [LOWER, UPPER, DIGITS, SYMBOLS];
const ALPHABET = GROUPS.join("");
const UINT32_RANGE = 0x1_0000_0000;

function randomIndex(maxExclusive) {
  const limit = Math.floor(UINT32_RANGE / maxExclusive) * maxExclusive;
  const value = new Uint32Array(1);
  do {
    crypto.getRandomValues(value);
  } while (value[0] >= limit);
  return value[0] % maxExclusive;
}

export function generatePassword(length = 20) {
  if (!Number.isInteger(length) || length < 12 || length > 128) {
    throw new RangeError("Password length must be between 12 and 128.");
  }

  // Guarantee at least one character from every group, then fill and shuffle
  // using rejection-sampled cryptographic randomness.
  const result = GROUPS.map(group => group[randomIndex(group.length)]);
  while (result.length < length) {
    result.push(ALPHABET[randomIndex(ALPHABET.length)]);
  }

  for (let index = result.length - 1; index > 0; index -= 1) {
    const swapIndex = randomIndex(index + 1);
    [result[index], result[swapIndex]] = [result[swapIndex], result[index]];
  }

  return result.join("");
}
