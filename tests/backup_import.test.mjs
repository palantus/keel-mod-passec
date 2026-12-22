import test from "node:test";
import assert from "node:assert/strict";
import { encryptEvent } from "../www/libs/passec/event-ledger.mjs";
import {
  importEncryptedBackup,
  importEncryptedBackupAndRefresh,
  parseEncryptedBackup,
} from "../www/libs/passec/backup-import.mjs";

const cipherOne = encryptEvent(
  { type: "new", id: "import-one", password: "synthetic-one", tags: [] },
  "synthetic import key",
);
const cipherTwo = encryptEvent(
  { type: "new", id: "import-two", password: "synthetic-two", tags: [] },
  "synthetic import key",
);
const verifier = {
  version: 1,
  salt: "BwcHBwcHBwcHBwcHBwcHBw",
  verifier: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
};

test("single encrypted backup is normalized and events are ordered by source ID", () => {
  const parsed = parseEncryptedBackup(JSON.stringify({
    id: 71,
    title: "Imported vault",
    keyVerifier: verifier,
    items: [
      { id: 2, timestamp: "2026-01-02T00:00:00Z", content: cipherTwo },
      { id: 1, timestamp: "2026-01-01T00:00:00Z", content: cipherOne },
    ],
  }));

  assert.deepEqual(parsed, [{
    title: "Imported vault",
    keyVerifier: verifier,
    items: [
      { id: 1, timestamp: "2026-01-01T00:00:00Z", content: cipherOne },
      { id: 2, timestamp: "2026-01-02T00:00:00Z", content: cipherTwo },
    ],
  }]);
});

test("legacy bucket arrays import only encrypted event fields", () => {
  const parsed = parseEncryptedBackup(JSON.stringify([{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne, password: "must-not-be-forwarded" }],
  }]));

  assert.deepEqual(parsed, [{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne }],
  }]);
});

test("plain password exports and malformed encrypted buckets are rejected", () => {
  assert.throws(() => parseEncryptedBackup(JSON.stringify([
    { id: "pw-1", title: "Mail", username: "local", password: "local-only" },
  ])), /encrypted backup/i);
  assert.throws(() => parseEncryptedBackup(JSON.stringify([{
    title: "Plain content",
    items: [{ id: 1, content: "synthetic plaintext password" }],
  }])), /encrypted ciphertext/i);
  assert.throws(() => parseEncryptedBackup(JSON.stringify([{ title: "No items" }])), /items/i);
  assert.throws(() => parseEncryptedBackup("not json"), /JSON/i);
});

test("plaintext event content is rejected before an API request", async () => {
  let requests = 0;
  await assert.rejects(
    importEncryptedBackup(JSON.stringify([{
      title: "Plain content",
      items: [{ id: 1, content: "synthetic plaintext password" }],
    }]), {
      post: async () => {
        requests += 1;
        return { success: true };
      },
    }),
    /encrypted ciphertext/i,
  );
  assert.equal(requests, 0);
});

test("unsupported or malformed key verifiers are rejected before upload", () => {
  assert.throws(() => parseEncryptedBackup(JSON.stringify([{
    title: "Bad verifier",
    keyVerifier: { version: 2, salt: "x", verifier: "y" },
    items: [],
  }])), /key verifier/i);
});

test("event limit is checked before normalizing every event", () => {
  const items = Array.from({ length: 10_001 }, (_, index) => ({
    id: index + 1,
    content: "ciphertext",
  }));
  items[items.length - 1] = null;

  assert.throws(
    () => parseEncryptedBackup(JSON.stringify([{ title: "Too many", items }])),
    /event limit/i,
  );
});

test("import sends only normalized encrypted fields to the API", async () => {
  let request;
  const count = await importEncryptedBackup(JSON.stringify([{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne, password: "must-not-be-forwarded" }],
  }]), {
    post: async (path, body) => {
      request = { path, body };
      return { success: true };
    },
  });

  assert.equal(count, 1);
  assert.equal(request.path, "passec/buckets/import");
  assert.deepEqual(JSON.parse(request.body.json), [{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne }],
  }]);
});

test("successful import reports when refreshing the bucket list fails", async () => {
  const result = await importEncryptedBackupAndRefresh(JSON.stringify([{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne }],
  }]), {
    post: async () => ({ success: true }),
  }, async () => false);

  assert.deepEqual(result, { count: 1, refreshed: false });

  const thrownRefresh = await importEncryptedBackupAndRefresh(JSON.stringify([{
    title: "Legacy vault",
    items: [{ id: 1, content: cipherOne }],
  }]), {
    post: async () => ({ success: true }),
  }, async () => {
    throw new Error("refresh failed");
  });

  assert.deepEqual(thrownRefresh, { count: 1, refreshed: false });
});
