// Search as the agent's ListFilter.Text does: a case-insensitive substring
// of the name, a tag, or a plain non-file value; never secret or locked
// fields, never file contents or names.

export function matches(item, query) {
  const q = String(query || "").toLowerCase();
  if (q === "") return true;
  const has = (s) => typeof s === "string" && s.toLowerCase().includes(q);
  if (has(item.name)) return true;
  if ((item.tags || []).some(has)) return true;
  return (item.fields || []).some((f) => f.level === "plain" && f.kind !== "file" && has(f.value));
}

// filter returns the items matching query, in their order.
export function filter(items, query) {
  if (!query) return items.slice();
  return items.filter((it) => matches(it, query));
}
