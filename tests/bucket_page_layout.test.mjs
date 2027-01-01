import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { fileURLToPath } from "node:url";

const pagePath = fileURLToPath(new URL("../www/pages/passec/buckets.mjs", import.meta.url));
const source = await readFile(pagePath, "utf8");

test("PassSec lists keep the action bar, password filters, and shared tables", () => {
  assert.match(source, /<action-bar>/);
  assert.match(source, /<action-bar-item id="back"/);
  assert.match(source, /<action-bar-menu label="Options"/);
  assert.match(source, /<data-table><table[^>]*id="buckets-table"/);
  assert.match(source, /<data-table><table[^>]*id="passwords-table"/);
  assert.match(source, /Filter by tag/);
  assert.match(source, /Search passwords/);
  assert.match(source, /<label for="entry-password">Password<\/label><input id="entry-password" autocomplete="new-password">/);
  assert.match(source, /#entry-tags-label\{white-space:nowrap\}/);
  assert.match(source, /id="multi-select"[^>]*>Multi select/);
  assert.match(source, /id="select-all-passwords" type="checkbox"/);
  assert.match(source, /data-bulk-action="delete"/);
  assert.match(source, /data-bulk-action="add-tag"/);
  assert.match(source, /data-bulk-action="remove-tag"/);
  assert.match(source, /id="unlock-cache-key" type="checkbox"/);
  assert.match(source, /readCachedBucketKey\(localStorage, this\.bucket\.id\)/);
  assert.match(source, /#unlock-key-label\{white-space:nowrap\}/);
});

test("partial legacy unlock keeps skipped events, allows edits, and blocks verifier enrollment", () => {
  assert.match(source, /Partial legacy unlock:/);
  assert.match(source, /These events remain in the encrypted bucket/);
  assert.doesNotMatch(source, /This bucket is read-only/);
  assert.match(source, /if \(this\.partialUnlock\) return;/);
  assert.match(source, /!this\.bucket \|\| !!this\.bucket\.keyVerifier \|\| this\.partialUnlock/);
  assert.match(source, /This export includes only the events decrypted with this key/);

  const saveEvent = source.match(/async saveEvent\(event\) \{([\s\S]*?)\n  \}/)?.[1];
  const editEntry = source.match(/editEntry\(row = null\) \{([\s\S]*?)\n  \}/)?.[1];
  const applyBulkAction = source.match(/async applyBulkAction\(action\) \{([\s\S]*?)\n  \}/)?.[1];
  assert.ok(saveEvent);
  assert.ok(editEntry);
  assert.ok(applyBulkAction);
  assert.doesNotMatch(saveEvent, /partialUnlock/);
  assert.doesNotMatch(editEntry, /partialUnlock/);
  assert.doesNotMatch(applyBulkAction, /partialUnlock/);
});
