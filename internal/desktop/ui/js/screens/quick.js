// Quick access (desktop spec §7.5): type to search, Enter copies the main
// field, Tab/Shift+Tab choose another field and Enter copies it, Ctrl+T
// shows the TOTP code, ↑/↓ move between items, Esc hides. After a copy the
// window hides (host action quick-hide).
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall, events as bridgeEvents } from "../bridge.js";
import { bind } from "../keys.js";
import { filter } from "../search.js";
import { typeLabel } from "../format.js";
import { fieldRequest } from "./detail.js";

const shown = 8; // results on screen

export function renderQuick(root, opts = {}) {
  const call = opts.call || bridgeCall;
  const events = opts.events || bridgeEvents;
  const undo = [];
  let items = [];
  let mains = {};
  let results = [];
  let sel = 0;
  let chosen = -1; // index into the selected item's fields; -1 = main
  let code = null;

  clear(root);
  const input = el("input", { type: "search", class: "quick-search", placeholder: "Search coffer", "aria-label": "Search coffer", spellcheck: "false", autocomplete: "off" });
  const list = el("div", { class: "quick-results", role: "listbox" });
  const note = el("p", { class: "quick-note", role: "status" });
  root.append(el("div", { class: "quick" }, input, list, note));

  const say = (...t) => {
    clear(note);
    note.append(...t);
  };
  const hide = () => call("quick-hide").catch(() => {});
  const fieldsOf = (it) => (it.fields || []).filter((f) => f.kind !== "file");
  const current = () => results[sel];

  function draw() {
    clear(list);
    results.slice(0, shown).forEach((it, i) => {
      const row = el("div", { class: "qrow", role: "option", "aria-selected": i === sel ? "true" : "false" },
        el("span", { class: "item-name" }, isolate(it.name)), el("span", { class: "item-type" }, typeLabel(it.type)));
      row.addEventListener("click", () => {
        sel = i;
        chosen = -1;
        copy();
      });
      list.append(row);
      if (i === sel) {
        const fs = fieldsOf(it);
        list.append(el("div", { class: "qfields" }, fs.map((f, k) =>
          el("span", { class: "qfield" + (k === chosen ? " chosen" : "") }, isolate(f.name)))));
        if (code) list.append(el("div", { class: "qcode" }, code));
      }
    });
    if (!results.length && input.value) say("No items match.");
  }

  function apply() {
    results = filter(items, input.value);
    sel = 0;
    chosen = -1;
    code = null;
    say();
    draw();
  }
  input.addEventListener("input", apply);

  function copy() {
    const it = current();
    if (!it) return;
    const fs = fieldsOf(it);
    let f = chosen >= 0 ? fs[chosen] : (it.fields || []).find((x) => x.name === mains[it.type]);
    if (!f) f = fs[0];
    if (!f) return;
    fieldRequest(call, it, f, "copy").then((r) => {
      if (!r) return;
      input.value = "";
      hide();
    }, (e) => say((e && e.err) || "Could not copy."));
  }

  function totp() {
    const it = current();
    const f = it && (it.fields || []).find((x) => x.kind === "totp");
    if (!f) {
      say("This item has no one-time code.");
      return;
    }
    fieldRequest(call, it, f, "totp").then((r) => {
      if (!r) return;
      code = `${r.code} · ${r.secondsLeft} s`;
      draw();
    }, (e) => say((e && e.err) || "Could not get the code."));
  }

  const cycle = (d) => {
    const it = current();
    if (!it) return;
    const n = fieldsOf(it).length;
    if (!n) return;
    chosen = chosen < 0 ? (d > 0 ? 0 : n - 1) : (chosen + d + n) % n;
    draw();
  };
  const move = (d) => {
    if (!results.length) return;
    sel = Math.max(0, Math.min(sel + d, Math.min(results.length, shown) - 1));
    chosen = -1;
    code = null;
    draw();
  };
  undo.push(
    bind("enter", () => copy(), "quick"),
    bind("tab", () => cycle(1), "quick"),
    bind("shift+tab", () => cycle(-1), "quick"),
    bind("ctrl+t", () => totp(), "quick"),
    bind("arrowdown", () => move(1), "quick"),
    bind("arrowup", () => move(-1), "quick"),
    bind("escape", () => {
      input.value = "";
      hide();
    }, "quick"),
  );

  function load() {
    return Promise.all([call("list"), call("types")]).then(([l, ts]) => {
      items = l || [];
      mains = {};
      for (const t of ts || []) if (t.main) mains[t.type] = t.main;
      apply();
    }, (e) => {
      items = [];
      results = [];
      draw();
      if (e && e.code === "locked") {
        const open = el("button", { type: "button", class: "small" }, "Open coffer");
        open.addEventListener("click", () => call("quick-open").catch(() => {}));
        say("coffer is locked. ", open);
      } else say((e && e.err) || "The agent is not reachable.");
    });
  }
  undo.push(events.on("quick-show", () => {
    input.value = "";
    load();
    input.focus();
  }));
  undo.push(events.on("items-changed", () => load()));
  load();
  input.focus();
  return {
    cleanup() {
      for (const u of undo.splice(0)) u();
    },
  };
}
