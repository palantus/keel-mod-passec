export async function enrollLegacyBucketKeyVerifier({
  bucket,
  events,
  key,
  confirm,
  createVerifier,
  saveVerifier,
}) {
  if (!bucket || !key || bucket.keyVerifier) return false;
  if (!Array.isArray(events)) throw new TypeError("Bucket event history is required");

  const message = events.length === 0
    ? "This bucket has no old ciphertext, so the entered key cannot be checked. Save a verifier to check this key on future unlocks?"
    : "The complete legacy history decrypted successfully. Save a verifier to check this key on future unlocks?";
  if (!(await confirm(message))) return false;

  const keyVerifier = await createVerifier(key);
  if (!keyVerifier) throw new Error("Bucket key check could not be created.");
  const result = await saveVerifier(bucket.id, keyVerifier);
  if (!result?.keyVerifier) throw new Error("Bucket key check was not saved.");

  bucket.keyVerifier = result.keyVerifier;
  return true;
}
