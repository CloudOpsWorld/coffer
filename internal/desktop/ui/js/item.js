// Item rendering shared by the screens: every vault string goes through
// isolate() as text.
import { el, isolate, link } from "./dom.js";
import { typeLabel, size } from "./format.js";

// itemRow is an item's row in the list.
export function itemRow(item) {
  return el("div", { class: "item-row" },
    el("span", { class: "item-name" }, isolate(item.name)),
    el("span", { class: "item-type" }, typeLabel(item.type)),
    item.locked ? el("span", { class: "badge", title: "This item has a lock password" }, "locked") : null);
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
