const storageKey = bucketId => `passec-bucket-${bucketId}-key`;

export function readCachedBucketKey(storage, bucketId) {
  return storage.getItem(storageKey(bucketId)) || null;
}

export function writeCachedBucketKey(storage, bucketId, key) {
  const name = storageKey(bucketId);
  if (key) storage.setItem(name, key);
  else storage.removeItem(name);
}
