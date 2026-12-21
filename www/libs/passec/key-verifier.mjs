export const KEY_VERIFIER_VERSION = 1;
export const KEY_VERIFIER_ITERATIONS = 600_000;
const SALT_BYTES = 16;
const VERIFIER_BYTES = 32;
const encoder = new TextEncoder();

function encodeBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeBase64Url(value, expectedLength, label) {
  if (typeof value !== "string" || value.length !== Math.ceil(expectedLength * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError(`Invalid ${label} encoding`);
  }
  let binary;
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  } catch {
    throw new TypeError(`Invalid ${label} encoding`);
  }
  const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
  if (bytes.length !== expectedLength || encodeBase64Url(bytes) !== value) {
    throw new TypeError(`Invalid ${label} length or encoding`);
  }
  return bytes;
}

async function deriveVerifier(password, salt) {
  if (typeof password !== "string" || password.length === 0) {
    throw new TypeError("Bucket key must not be empty");
  }
  if (encoder.encode(password).length > 4096) {
    throw new TypeError("Bucket key is too long");
  }
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    hash: "SHA-256",
    salt,
    iterations: KEY_VERIFIER_ITERATIONS,
  }, material, VERIFIER_BYTES * 8);
  return new Uint8Array(bits);
}

export async function createKeyVerifier(password) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const verifier = await deriveVerifier(password, salt);
  return {
    version: KEY_VERIFIER_VERSION,
    salt: encodeBase64Url(salt),
    verifier: encodeBase64Url(verifier),
  };
}

export async function verifyKey(password, metadata) {
  if (!metadata || metadata.version !== KEY_VERIFIER_VERSION) {
    throw new TypeError("Unsupported bucket key verifier version");
  }
  const salt = decodeBase64Url(metadata.salt, SALT_BYTES, "salt");
  const expected = decodeBase64Url(metadata.verifier, VERIFIER_BYTES, "verifier");
  const actual = await deriveVerifier(password, salt);
  let difference = 0;
  for (let index = 0; index < actual.length; index += 1) {
    difference |= actual[index] ^ expected[index];
  }
  return difference === 0;
}
