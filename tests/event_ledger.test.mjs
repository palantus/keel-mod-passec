import test from "node:test";
import assert from "node:assert/strict";
import CryptoJS from "../www/libs/passec/aes.mjs";
import { decryptEventLedger, encryptEvent, replayPasswordRows, unlockEventLedger } from "../www/libs/passec/event-ledger.mjs";

const key = "a strong local bucket key";

test("legacy CryptoJS event ciphertext round-trips with the compatible format", () => {
  const content = encryptEvent({ type: "new", id: "pw-1", title: "Mail", username: "me", password: "secret", tags: [] }, key);
  assert.match(content, /^U2FsdGVkX1/);
  const decrypted = CryptoJS.AES.decrypt(content, key).toString(CryptoJS.enc.Utf8);
  assert.equal(JSON.parse(decrypted).password, "secret");
});

test("legacy ciphertext salt uses Web Crypto rather than Math.random", () => {
  const originalRandom = Math.random;
  Math.random = () => { throw new Error("Math.random must not be used for encryption salt"); };
  try {
    assert.match(encryptEvent({ type: "new", id: "pw-rng", password: "secret" }, key), /^U2FsdGVkX1/);
  } finally {
    Math.random = originalRandom;
  }
});

test("ledger replay applies new, edit, and delete records in event order", () => {
  const entries = [
    { id: 1, timestamp: "2026-01-01T00:00:00Z", content: encryptEvent({ type: "new", id: "pw-1", title: "Mail", username: "me", password: "old", tags: ["work"] }, key) },
    { id: 2, timestamp: "2026-01-02T00:00:00Z", content: encryptEvent({ type: "edit", id: "pw-1", password: "new" }, key) },
    { id: 3, timestamp: "2026-01-03T00:00:00Z", content: encryptEvent({ type: "new", id: "pw-2", title: "Other", username: "", password: "remove", tags: [] }, key) },
    { id: 4, timestamp: "2026-01-04T00:00:00Z", content: encryptEvent({ type: "del", id: "pw-2" }, key) },
  ];
  const decrypted = decryptEventLedger(entries, key);
  assert.equal(decrypted.length, entries.length);
  assert.deepEqual(replayPasswordRows(decrypted), [
    { type: "new", id: "pw-1", title: "Mail", username: "me", password: "new", tags: ["work"] },
  ]);
});

test("ledger replay rejects any undecryptable or malformed event instead of partial success", () => {
  const valid = { id: 1, timestamp: "2026-01-01T00:00:00Z", content: encryptEvent({ type: "new", id: "pw-1", password: "secret", tags: [] }, key) };
  const damaged = { id: 2, timestamp: "2026-01-02T00:00:00Z", content: "not ciphertext" };
  assert.throws(() => decryptEventLedger([valid, damaged], key));
  assert.throws(() => decryptEventLedger([{ ...valid, content: encryptEvent({ type: "unknown", id: "pw-2" }, key) }], key));
});

test("verified bucket unlock rejects the wrong key before opening event history", async () => {
  const { createKeyVerifier } = await import("../www/libs/passec/key-verifier.mjs");
  const keyVerifier = await createKeyVerifier(key);
  const events = [{ id: 1, content: encryptEvent({ type: "new", id: "pw-1", password: "secret", tags: [] }, key) }];

  await assert.rejects(unlockEventLedger(events, "wrong key", keyVerifier), /Incorrect bucket password/);
});

test("legacy bucket unlock requires complete history but remains explicitly unverified", async () => {
  const events = [{ id: 1, content: encryptEvent({ type: "new", id: "pw-1", password: "secret", tags: [] }, key) }];

  const unlocked = await unlockEventLedger(events, key, null);
  assert.equal(unlocked.legacy, true);
  assert.equal(unlocked.events.length, 1);
  assert.equal(unlocked.events[0].decrypted.password, "secret");
});

test("empty legacy bucket unlocks without claiming that the key was verified", async () => {
  const unlocked = await unlockEventLedger([], key, null);

  assert.equal(unlocked.legacy, true);
  assert.deepEqual(unlocked.events, []);
});

test("legacy unlock keeps the full ledger and reports undecryptable events when some decrypt", async () => {
  const events = [
    { id: 1, content: encryptEvent({ type: "new", id: "pw-1", password: "secret" }, key) },
    { id: 2, content: encryptEvent({ type: "new", id: "pw-2", password: "other key" }, "different key") },
  ];

  const unlocked = await unlockEventLedger(events, key, null);

  assert.equal(unlocked.legacy, true);
  assert.equal(unlocked.partial, true);
  assert.equal(unlocked.skippedCount, 1);
  assert.equal(unlocked.events.length, 2);
  assert.equal(unlocked.events[0].decrypted.password, "secret");
  assert.equal(unlocked.events[1].decrypted, undefined);
  assert.equal(unlocked.events[1].content, events[1].content);
});

test("legacy partial unlock retains skipped event IDs as the sync cursor", async () => {
  const events = [
    { id: 8, content: encryptEvent({ type: "new", id: "pw-1", password: "secret" }, key) },
    { id: 19, content: encryptEvent({ type: "new", id: "pw-2", password: "other key" }, "different key") },
  ];

  const unlocked = await unlockEventLedger(events, key, null);
  const lastObservedId = unlocked.events.reduce((max, event) => Math.max(max, event.id), 0);

  assert.equal(lastObservedId, 19);
  assert.deepEqual(replayPasswordRows(unlocked.events).map(row => row.password), ["secret"]);
});

test("legacy unlock still rejects when no event can be decrypted", async () => {
  const events = [{ id: 1, content: encryptEvent({ type: "new", id: "pw-1", password: "secret" }, "different key") }];

  await assert.rejects(unlockEventLedger(events, key, null), /Could not decrypt the full history/);
});

test("verified bucket unlock remains strict when any event cannot be decrypted", async () => {
  const { createKeyVerifier } = await import("../www/libs/passec/key-verifier.mjs");
  const keyVerifier = await createKeyVerifier(key);
  const events = [
    { id: 1, content: encryptEvent({ type: "new", id: "pw-1", password: "secret" }, key) },
    { id: 2, content: encryptEvent({ type: "new", id: "pw-2", password: "other key" }, "different key") },
  ];

  await assert.rejects(unlockEventLedger(events, key, keyVerifier), /event history could not be read/i);
});
