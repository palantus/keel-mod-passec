import assert from "node:assert/strict";
import test from "node:test";
import { buildTagEditEvents } from "../www/libs/passec/bulk-actions.mjs";

test("adding a tag creates edits only for selected rows that do not already have it", () => {
  const rows = [
    { id: 1, tags: ["work"] },
    { id: "two", tags: ["personal", "urgent"] },
    { id: "three", tags: [] },
  ];

  assert.deepEqual(buildTagEditEvents(rows, new Set(["1", "two"]), " urgent ", "add"), [
    { type: "edit", id: 1, tags: ["work", "urgent"] },
  ]);
});

test("removing a tag preserves other tags and skips unchanged selected rows", () => {
  const rows = [
    { id: "one", tags: ["work", "urgent", "urgent"] },
    { id: "two", tags: ["personal"] },
    { id: "three", tags: ["urgent"] },
  ];

  assert.deepEqual(buildTagEditEvents(rows, new Set(["one", "two"]), "urgent", "remove"), [
    { type: "edit", id: "one", tags: ["work"] },
  ]);
});

test("tag actions reject empty tags and unknown actions", () => {
  assert.throws(() => buildTagEditEvents([{ id: "one", tags: [] }], new Set(["one"]), "  ", "add"), /non-empty/);
  assert.throws(() => buildTagEditEvents([{ id: "one", tags: [] }], new Set(["one"]), "work", "replace"), /action/);
});
