// The vault (desktop spec §7.2): a searchable, virtualised list and the
// selected item's detail. Keys: Ctrl+F search, ↑/↓ select, Enter or
// Ctrl+C copy the main field, Ctrl+Shift+C the password, Esc clear search.
import { el, clear } from "../dom.js";
import { call as bridgeCall, events as bridgeEvents } from "../bridge.js";
import { bind } from "../keys.js";
import { filter } from "../search.js";
import { VirtualList } from "../list.js";
import { itemRow } from "../item.js";
import { renderDetail } from "./detail.js";

const rowHeight = 56;

// renderVault draws the vault into root; opts: call, events (tests pass
// fakes), select (an item id to select first), category (an item type to
// show only), onCounts (called with {type: count} at each load). It
// returns {list, cleanup}.
export function renderVault(root, opts = {}) {
  const call = opts.call || bridgeCall;
  const events = opts.events || bridgeEvents;
  const undo = [];
  let items = [];
  let mains = {};
  let detail = null;

  clear(root);
  const search = el("input", { type: "search", class: "search", placeholder: "Search coffer", "aria-label": "Search", spellcheck: "false", autocomplete: "off" });
  const listBox = el("div", { class: "vlist", "aria-label": "Items" });
  const detailPane = el("div", { class: "detailpane" });
  const empty = el("p", { class: "empty", hidden: true }, "No items.");
  const newBtn = el("button", { type: "button", class: "small new-item", title: "New item (Ctrl+N)" }, "New");
  const category = opts.category || "";
  newBtn.addEventListener("click", () => opts.onNew && opts.onNew());
  root.append(el("div", { class: "vault" }, el("div", { class: "listpane" }, el("div", { class: "list-head" }, search, newBtn), listBox, empty), detailPane));
  const list = new VirtualList(listBox, rowHeight, (it) => itemRow(it));

  const showSelected = () => {
    if (detail) detail.cleanup();
    detail = null;
    const it = list.selected();
    clear(detailPane);
    if (it) detail = renderDetail(detailPane, it, { call, events, onEdit: opts.onEdit, onHistory: opts.onHistory });
  };
  undo.push(() => detail && detail.cleanup());

  const apply = (keepID) => {
    const shown = filter(category ? items.filter((it) => it.type === category) : items, search.value);
    list.setItems(shown);
    empty.hidden = shown.length > 0;
    let i = keepID ? shown.findIndex((it) => it.id === keepID) : 0;
    if (shown.length) list.select(Math.max(0, i));
    showSelected();
  };
  search.addEventListener("input", () => apply());

  listBox.addEventListener("click", (e) => {
    const r = e.target.closest(".vrow");
    if (!r || r.dataset.index === "") return;
    list.select(Number(r.dataset.index));
    showSelected();
  });

  const fieldOf = (it, name) => (it.fields || []).find((f) => f.name === name);
  const copyField = (name) => {
    const it = list.selected();
    const f = it && fieldOf(it, name);
    if (f && detail) detail.copy(f);
  };
  const copyMain = () => {
    const it = list.selected();
    if (!it) return;
    const main = mains[it.type] || (it.fields || []).find((f) => f.kind !== "file")?.name;
    // The main field may be absent from a sparse item; the agent says so.
    if (main && !fieldOf(it, main) && detail) {
      detail.copy({ name: main, level: "secret" });
      return;
    }
    copyField(main);
  };
  const move = (d) => {
    if (!items.length) return;
    list.select(list.sel + d);
    showSelected();
  };
  const selectionInField = () => {
    const a = document.activeElement;
    return a && typeof a.selectionStart === "number" && a.selectionStart !== a.selectionEnd;
  };
  undo.push(
    bind("ctrl+f", () => {
      search.focus();
      search.select();
    }, "vault"),
    bind("arrowdown", () => move(1), "vault"),
    bind("arrowup", () => move(-1), "vault"),
    bind("enter", () => copyMain(), "vault"),
    bind("ctrl+c", () => (selectionInField() ? false : copyMain()), "vault"),
    bind("ctrl+shift+c", () => copyField("password"), "vault"),
    bind("ctrl+n", () => (opts.onNew ? opts.onNew() : false), "vault"),
    bind("escape", () => {
      if (search.value === "") return false;
      search.value = "";
      apply();
    }, "vault"),
  );

  const load = (keepID) =>
    Promise.all([call("list"), call("types")]).then(([l, ts]) => {
      items = l || [];
      mains = {};
      for (const t of ts || []) if (t.main) mains[t.type] = t.main;
      if (opts.onCounts) {
        const counts = {};
        for (const it of items) counts[it.type] = (counts[it.type] || 0) + 1;
        opts.onCounts(counts);
      }
      apply(keepID);
    }, (e) => {
      clear(detailPane);
      detailPane.append(el("p", { class: "empty" }, (e && e.err) || "The vault could not be listed."));
    });
  undo.push(events.on("items-changed", () => load(list.selected() && list.selected().id)));
  load(opts.select);
  return {
    list,
    cleanup() {
      for (const u of undo.splice(0)) u();
    },
  };
}
