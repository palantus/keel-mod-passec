export function buildTagEditEvents(rows, selectedIds, tag, action) {
  const normalizedTag = typeof tag === "string" ? tag.trim() : "";
  if (!normalizedTag) throw new TypeError("Tag must be non-empty");
  if (action !== "add" && action !== "remove") throw new TypeError("Unknown tag action");

  const selected = new Set([...selectedIds].map(String));
  const events = [];
  for (const row of rows) {
    if (!selected.has(String(row.id))) continue;
    const tags = Array.isArray(row.tags) ? row.tags : [];
    const nextTags = action === "add"
      ? tags.includes(normalizedTag) ? tags : [...tags, normalizedTag]
      : tags.filter(existing => existing !== normalizedTag);
    if (nextTags.length !== tags.length || nextTags.some((value, index) => value !== tags[index])) {
      events.push({ type: "edit", id: row.id, tags: nextTags });
    }
  }
  return events;
}
