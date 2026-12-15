// An item's history (desktop spec §7.2), as the agent gives it: gap
// markers as their own rows with their reason, unkeyed events marked
// unverified, and the side log each event came from named.
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall } from "../bridge.js";
import { when } from "../format.js";

// describe says what an event did, from its kind, action, field and
// decision; names and values come from the log as text.
export function describe(e) {
  const parts = [e.kind];
  if (e.action && e.action !== e.kind) parts.push(e.action);
  if (e.field) parts.push("“" + e.field + "”");
  if (e.decision && e.decision !== "allow") parts.push("(" + e.decision + ")");
  return parts.join(" ");
}

export function renderHistory(root, itemID, opts = {}) {
  const call = opts.call || bridgeCall;
  clear(root);
  const list = el("div", { class: "hist" });
  const note = el("p", { class: "muted" });
  root.append(el("section", { class: "history" }, el("h1", {}, "History"), note, list));
  call("history", { item: itemID, limit: 1000 }).then((h) => {
    const recs = (h && h.records) || [];
    if (!recs.length) note.append("No history for this item.");
    if (h && h.truncated) note.append("Only the newest 1,000 events are shown.");
    for (const r of recs) {
      const src = r.source && r.source !== "audit.log" ? el("span", { class: "src", title: "from a side log" }, isolate(r.source)) : null;
      if (r.gap) {
        list.append(el("div", { class: "hist-row gap", role: "note" }, el("span", { class: "time" }, when(r.time)), el("span", { class: "what" }, "History is missing here: ", r.gap), src));
        continue;
      }
      const e = r.event || {};
      list.append(el("div", { class: "hist-row" + (r.unverified ? " unverified" : "") },
        el("span", { class: "time" }, when(r.time || e.time)),
        el("span", { class: "what" }, describe(e)),
        el("span", { class: "who" }, e.requester ? isolate(e.requester) : ""),
        r.unverified ? el("span", { class: "badge warn", title: "Not written under the log key: who wrote it cannot be verified" }, r.sealed ? "unverified (sealed)" : "unverified") : null,
        src));
    }
  }, (e) => note.append((e && e.err) || "The history could not be read."));
  return { cleanup() {} };
}
