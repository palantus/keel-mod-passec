import test from "node:test";
import assert from "node:assert/strict";
const verifierModule = await import("../www/libs/passec/key-verifier.mjs");
const { createKeyVerifier, verifyKey, KEY_VERIFIER_ITERATIONS } = verifierModule;

test("new verifier metadata is salted, versioned, and validates only the same key", async () => {
  const first = await createKeyVerifier("correct horse battery staple");
  const second = await createKeyVerifier("correct horse battery staple");

  assert.equal(first.version, 1);
  assert.notEqual(first.salt, second.salt);
  assert.equal(Buffer.from(first.salt, "base64url").length, 16);
  assert.equal(Buffer.from(first.verifier, "base64url").length, 32);
  assert.equal(KEY_VERIFIER_ITERATIONS, 600_000);
  assert.equal(await verifyKey("correct horse battery staple", first), true);
  assert.equal(await verifyKey("wrong key", first), false);
});

test("verifier validation rejects unsupported and malformed metadata", async () => {
  await assert.rejects(verifyKey("key", { version: 2, salt: "AA", verifier: "AA" }));
  await assert.rejects(verifyKey("key", { version: 1, salt: "not base64!", verifier: "AA" }));
  await assert.rejects(verifyKey("key", { version: 1, salt: "A".repeat(10_000_000), verifier: "AA" }));
});
