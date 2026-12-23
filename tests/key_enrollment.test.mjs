import test from "node:test";
import assert from "node:assert/strict";
import { enrollLegacyBucketKeyVerifier } from "../www/libs/passec/key-enrollment.mjs";

test("empty legacy bucket saves a future key check only after explicit confirmation", async () => {
  const bucket = { id: 42, keyVerifier: null };
  const keyVerifier = {
    version: 1,
    salt: "BwcHBwcHBwcHBwcHBwcHBw",
    verifier: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk",
  };
  let confirmation;
  let saved;

  const enrolled = await enrollLegacyBucketKeyVerifier({
    bucket,
    events: [],
    key: "synthetic local key",
    confirm: async message => { confirmation = message; return true; },
    createVerifier: async key => {
      assert.equal(key, "synthetic local key");
      return keyVerifier;
    },
    saveVerifier: async (id, value) => {
      saved = { id, value };
      return { keyVerifier: value };
    },
  });

  assert.equal(enrolled, true);
  assert.match(confirmation, /no old ciphertext/i);
  assert.equal(saved.id, 42);
  assert.deepEqual(saved.value, keyVerifier);
  assert.equal(JSON.stringify(saved).includes("synthetic local key"), false);
  assert.deepEqual(bucket.keyVerifier, keyVerifier);
});

test("legacy history uses a confirmation that records the complete replay", async () => {
  let confirmation;
  const bucket = { id: 8, keyVerifier: null };

  const enrolled = await enrollLegacyBucketKeyVerifier({
    bucket,
    events: [{ id: 1, content: "opaque-ciphertext" }],
    key: "synthetic local key",
    confirm: async message => { confirmation = message; return true; },
    createVerifier: async () => ({ version: 1, salt: "salt", verifier: "proof" }),
    saveVerifier: async (_id, keyVerifier) => ({ keyVerifier }),
  });

  assert.equal(enrolled, true);
  assert.match(confirmation, /complete legacy history decrypted successfully/i);
  assert.equal(bucket.keyVerifier.version, 1);
});

test("declining legacy enrollment does not derive or send a verifier", async () => {
  const bucket = { id: 9, keyVerifier: null };
  let derived = false;
  let saved = false;

  const enrolled = await enrollLegacyBucketKeyVerifier({
    bucket,
    events: [],
    key: "synthetic local key",
    confirm: async () => false,
    createVerifier: async () => { derived = true; return {}; },
    saveVerifier: async () => { saved = true; return {}; },
  });

  assert.equal(enrolled, false);
  assert.equal(derived, false);
  assert.equal(saved, false);
  assert.equal(bucket.keyVerifier, null);
});

test("locked or already verified buckets do not start legacy enrollment", async () => {
  let calls = 0;
  const dependencies = {
    events: [],
    confirm: async () => { calls += 1; return true; },
    createVerifier: async () => { calls += 1; return {}; },
    saveVerifier: async () => { calls += 1; return {}; },
  };

  assert.equal(await enrollLegacyBucketKeyVerifier({
    ...dependencies,
    bucket: { id: 11, keyVerifier: null },
    key: null,
  }), false);
  const existingVerifier = { version: 1, salt: "saved-salt", verifier: "saved-proof" };
  const bucket = { id: 12, keyVerifier: existingVerifier };
  assert.equal(await enrollLegacyBucketKeyVerifier({
    ...dependencies,
    bucket,
    key: "synthetic local key",
  }), false);
  assert.equal(calls, 0);
  assert.deepEqual(bucket.keyVerifier, existingVerifier);
});

test("a failed enrollment response leaves the legacy bucket unenrolled", async () => {
  const bucket = { id: 10, keyVerifier: null };

  await assert.rejects(enrollLegacyBucketKeyVerifier({
    bucket,
    events: [],
    key: "synthetic local key",
    confirm: async () => true,
    createVerifier: async () => ({ version: 1, salt: "salt", verifier: "proof" }),
    saveVerifier: async () => ({ success: true }),
  }), /was not saved/i);

  assert.equal(bucket.keyVerifier, null);
});
