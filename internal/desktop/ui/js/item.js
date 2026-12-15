// Item rendering shared by the screens: every vault string goes through
// isolate() as text.
import { el, isolate, link } from "./dom.js";
import { typeLabel, size } from "./format.js";

// itemRow is an item's row in the list, with its badges: 🔒 for an item
// lock, "below template" when a field is weaker than its type's template,
// and why SSH or git cannot use it.
export function itemRow(item) {
  const below = (item.fields || []).some((f) => f.below_template);
  const why = (item.unavailable || []).join("; ");
  return el("div", { class: "item-row" },
    el("span", { class: "item-name" }, isolate(item.name)),
    item.locked ? el("span", { class: "badge lock", title: "This item has a lock password", "aria-label": "locked" }, "🔒") : null,
    below ? el("span", { class: "badge", title: "A field is less protected than its type's template" }, "below template") : null,
    why ? el("span", { class: "badge warn", title: why }, isolate(why)) : null,
    el("span", { class: "item-type" }, typeLabel(item.type)));
}

// fieldValue shows a field's value as the list and detail may: plain
// values as text (a url as a link button), files by name and size, and
// secret or locked values hidden.
export function fieldValue(f) {
  if (f.kind === "file") return el("span", { class: "file" }, isolate(f.file_name || "file"), f.size ? " · " + size(f.size) : "");
  if (f.level !== "plain") return el("span", { class: "hidden-value", "aria-label": "hidden" }, "••••••••");
  if (f.kind === "url" && f.value) return link(f.value, f.value);
  return el("span", { class: "value" }, isolate(f.value || ""));
}

// itemDetail is an item's fields, read-only.
export function itemDetail(item) {
  return el("section", { class: "detail" },
    el("h1", {}, isolate(item.name)),
    el("p", { class: "tags" }, (item.tags || []).map((t) => el("span", { class: "tag" }, isolate(t)))),
    el("dl", { class: "fields" }, (item.fields || []).map((f) => [
      el("dt", {}, isolate(f.name)),
      el("dd", {}, fieldValue(f)),
    ])));
}
