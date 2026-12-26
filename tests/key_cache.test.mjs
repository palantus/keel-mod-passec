import assert from "node:assert/strict";
import test from "node:test";
import { readCachedBucketKey, writeCachedBucketKey } from "../www/libs/passec/key-cache.mjs";

function memoryStorage() {
  const values = new Map();
  return {
    getItem: key => values.get(key) ?? null,
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: key => values.delete(key),
  };
}

test("remembered PassSec keys are isolated by bucket and can be cleared", () => {
  const storage = memoryStorage();

  assert.equal(readCachedBucketKey(storage, 10), null);
  storage.setItem("passec-bucket-9-key", "legacy-cached-key");
  assert.equal(readCachedBucketKey(storage, 9), "legacy-cached-key");
  writeCachedBucketKey(storage, 10, "first-key");
  writeCachedBucketKey(storage, 11, "second-key");

  assert.equal(readCachedBucketKey(storage, 10), "first-key");
  assert.equal(readCachedBucketKey(storage, 11), "second-key");

  writeCachedBucketKey(storage, 10, null);
  assert.equal(readCachedBucketKey(storage, 10), null);
  assert.equal(readCachedBucketKey(storage, 11), "second-key");
});
