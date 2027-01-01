import CryptoJS from "./aes.mjs";
import { verifyKey } from "./key-verifier.mjs";

function validateEvent(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Decrypted event is not an object");
  }
  if (!new Set(["new", "edit", "del"]).has(value.type) || typeof value.id !== "string" || !value.id) {
    throw new TypeError("Decrypted event has an unsupported operation");
  }
  if (value.type === "new") {
    if (typeof value.password !== "string") throw new TypeError("New event has no password value");
    if (value.tags !== undefined && !Array.isArray(value.tags)) throw new TypeError("New event tags are malformed");
  }
  if (value.type === "edit") {
    const fields = ["title", "username", "password", "tags"];
    if (!fields.some(field => Object.hasOwn(value, field))) throw new TypeError("Edit event is empty");
    if (value.tags !== undefined && !Array.isArray(value.tags)) throw new TypeError("Edit event tags are malformed");
  }
  return value;
}

export function encryptEvent(event, key) {
  if (typeof key !== "string" || !key) throw new TypeError("Bucket key is required");
  validateEvent(event);
  return CryptoJS.AES.encrypt(JSON.stringify(event), key).toString();
}

export function decryptEventLedger(events, key) {
  if (!Array.isArray(events) || typeof key !== "string" || !key) {
    throw new TypeError("A bucket key and complete event list are required");
  }
  return events.map(event => {
    if (!event || typeof event.content !== "string" || !event.content) {
      throw new TypeError("Encrypted event is malformed");
    }
    const plaintext = CryptoJS.AES.decrypt(event.content, key).toString(CryptoJS.enc.Utf8);
    if (!plaintext) throw new TypeError("Event could not be decrypted");
    return { ...event, decrypted: validateEvent(JSON.parse(plaintext)) };
  });
}

export async function unlockEventLedger(events, key, keyVerifier) {
  if (!Array.isArray(events) || typeof key !== "string" || !key) {
    throw new TypeError("A bucket key and complete event list are required");
  }
  if (keyVerifier && !(await verifyKey(key, keyVerifier))) {
    throw new Error("Incorrect bucket password.");
  }
  if (keyVerifier) {
    try {
      return { events: decryptEventLedger(events, key), legacy: false, partial: false, skippedCount: 0 };
    } catch {
      throw new Error("The key check passed, but the event history could not be read.");
    }
  }

  const decrypted = [];
  let skippedCount = 0;
  for (const event of events) {
    try {
      decrypted.push({ ...event, decrypted: decryptEventLedger([event], key)[0].decrypted });
    } catch {
      decrypted.push(event);
      skippedCount += 1;
    }
  }
  if (events.length > 0 && skippedCount === events.length) {
    throw new Error("Could not decrypt the full history. Check the key; no partial data was opened.");
  }
  return { events: decrypted, legacy: true, partial: skippedCount > 0, skippedCount };
}

export function replayPasswordRows(events) {
  const passwords = [];
  const seen = new Set();
  for (const event of events) {
    const item = event.decrypted;
    if (!item) continue;
    if (item.type === "new") {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      passwords.push({
        ...item,
        title: item.title || "N/A",
        username: item.username || "",
        tags: Array.isArray(item.tags) ? item.tags.filter(tag => typeof tag === "string" && tag) : [],
      });
      continue;
    }
    const index = passwords.findIndex(password => password.id === item.id);
    if (index < 0) continue;
    if (item.type === "del") {
      passwords.splice(index, 1);
      continue;
    }
    for (const field of ["title", "username", "password", "tags"]) {
      if (Object.hasOwn(item, field)) passwords[index][field] = item[field];
    }
  }
  return passwords;
}
