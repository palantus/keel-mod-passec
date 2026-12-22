export const MAX_ENCRYPTED_BACKUP_BYTES = 16 * 1024 * 1024;
const MAX_IMPORT_BYTES = MAX_ENCRYPTED_BACKUP_BYTES;
const MAX_BUCKETS = 100;
const MAX_EVENTS = 10_000;
const MAX_EVENT_CONTENT_BYTES = 1_000_000;
const encoder = new TextEncoder();

function isBase64Url(value, expectedBytes) {
  const expectedLength = Math.ceil(expectedBytes * 4 / 3);
  if (typeof value !== "string" || value.length !== expectedLength || !/^[A-Za-z0-9_-]+$/.test(value)) {
    return false;
  }
  try {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const bytes = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
    return bytes.length === expectedBytes;
  } catch {
    return false;
  }
}

function hasLegacyCipherEnvelope(value) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) return false;
  try {
    const bytes = atob(value);
    return bytes.startsWith("Salted__") && bytes.length >= 32 && (bytes.length - 16) % 16 === 0;
  } catch {
    return false;
  }
}

function normalizeVerifier(value) {
  if (value === undefined || value === null) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value)
      || value.version !== 1 || !isBase64Url(value.salt, 16)
      || !isBase64Url(value.verifier, 32)) {
    throw new TypeError("Backup contains an unsupported or malformed key verifier");
  }
  return { version: 1, salt: value.salt, verifier: value.verifier };
}

function normalizeBucket(bucket) {
  if (!bucket || typeof bucket !== "object" || Array.isArray(bucket) || !Array.isArray(bucket.items)) {
    throw new TypeError("Select an encrypted backup containing bucket items");
  }
  if (bucket.title !== undefined && bucket.title !== null && typeof bucket.title !== "string") {
    throw new TypeError("Backup bucket title is malformed");
  }
  const title = typeof bucket.title === "string" && bucket.title ? bucket.title : "New bucket";
  if (encoder.encode(title).length > 9999) throw new TypeError("Backup bucket title is too long");

  const ids = new Set();
  const items = bucket.items.map(item => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new TypeError("Backup contains a malformed encrypted event");
    }
    const id = typeof item.id === "number"
      ? item.id
      : typeof item.id === "string" && /^\d+$/.test(item.id) ? Number(item.id) : NaN;
    if (!Number.isSafeInteger(id) || id <= 0 || ids.has(id)) {
      throw new TypeError("Backup contains invalid or duplicate event IDs");
    }
    if (typeof item.content !== "string" || !item.content
        || encoder.encode(item.content).length > MAX_EVENT_CONTENT_BYTES) {
      throw new TypeError("Backup contains malformed encrypted event content");
    }
    if (!hasLegacyCipherEnvelope(item.content)) {
      throw new TypeError("Backup contains content that is not encrypted ciphertext");
    }
    if (item.timestamp !== undefined && typeof item.timestamp !== "string") {
      throw new TypeError("Backup event timestamp is malformed");
    }
    ids.add(id);
    return {
      id,
      ...(item.timestamp === undefined ? {} : { timestamp: item.timestamp }),
      content: item.content,
    };
  }).sort((left, right) => left.id - right.id);

  return {
    title,
    ...(bucket.keyVerifier === undefined || bucket.keyVerifier === null
      ? {} : { keyVerifier: normalizeVerifier(bucket.keyVerifier) }),
    items,
  };
}

export function parseEncryptedBackup(text) {
  if (typeof text !== "string" || !text || encoder.encode(text).length > MAX_IMPORT_BYTES) {
    throw new TypeError("Encrypted backup file is empty or too large");
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new TypeError("Encrypted backup is not valid JSON");
  }
  const sourceBuckets = Array.isArray(value) ? value : [value];
  if (sourceBuckets.length === 0 || sourceBuckets.length > MAX_BUCKETS) {
    throw new TypeError("Encrypted backup must contain between 1 and 100 buckets");
  }
  const eventCount = sourceBuckets.reduce((total, bucket) => total
    + (Array.isArray(bucket?.items) ? bucket.items.length : 0), 0);
  if (eventCount > MAX_EVENTS) {
    throw new TypeError("Encrypted backup exceeds the supported event limit");
  }
  const buckets = sourceBuckets.map(normalizeBucket);
  const contentBytes = buckets.reduce((total, bucket) => total
    + bucket.items.reduce((subtotal, item) => subtotal + encoder.encode(item.content).length, 0), 0);
  if (contentBytes > MAX_IMPORT_BYTES) {
    throw new TypeError("Encrypted backup exceeds the supported event limit");
  }
  return buckets;
}

export async function importEncryptedBackup(text, api) {
  if (!api || typeof api.post !== "function") {
    throw new TypeError("PassSec API client is unavailable");
  }
  const buckets = parseEncryptedBackup(text);
  const result = await api.post("passec/buckets/import", {
    type: "json",
    json: JSON.stringify(buckets),
  });
  if (result?.success !== true) throw new Error("Encrypted backup import was not confirmed");
  return buckets.length;
}

export async function importEncryptedBackupAndRefresh(text, api, refresh) {
  const count = await importEncryptedBackup(text, api);
  try {
    return { count, refreshed: await refresh() === true };
  } catch {
    return { count, refreshed: false };
  }
}
