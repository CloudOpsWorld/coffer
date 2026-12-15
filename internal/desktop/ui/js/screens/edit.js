// Adding and editing an item (desktop spec §7.2, items v2 §4): fields from
// the type's template with their default levels, custom fields, a level
// per field. A save sends the complete ordered field list and only the
// values the person changed; the agent keeps the rest. Also the item lock
// (set, change, remove), delete, and file fields (attach-file).
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall, secret } from "../bridge.js";
import { size, typeLabel } from "../format.js";
import { withLockPassword } from "./lockdlg.js";
import { modal } from "./modal.js";

// Every vault field kind (TestEditorKinds checks against vault.Kinds).
const kinds = ["text", "multiline", "url", "email", "password", "totp", "ssh-private-key", "ssh-public-key", "pem",
  "card-number", "expiry", "pin", "date", "file", "pgp-private-key", "pgp-public-key"];
// Kinds whose values span lines (key blocks) get a text area.
const multiLine = ["multiline", "pem", "ssh-private-key", "pgp-private-key", "pgp-public-key"];
const levels = ["plain", "secret", "locked"];

// The CLI's words (internal/cli/itemlock.go), kept the same.
const differText = "Use a password different from the vault passphrase.";
const noEscrowText = "A forgotten lock password means these fields are lost for good.";
const confirmText = "Type I understand to continue:";
const minLockLen = 12;

const failText = (e, what) => (e && e.err) || what;

// renderEdit draws the form into root. opts: call (tests pass a fake),
// item (an ItemMeta to edit) or type (a new item's type; none: pick one),
// onDone(meta or null after a delete), onCancel(). Returns {cleanup}.
export function renderEdit(root, opts = {}) {
  const call = opts.call || bridgeCall;
  const item = opts.item || null;
  const onDone = opts.onDone || (() => {});
  const onCancel = opts.onCancel || (() => {});
  let type = item ? item.type : opts.type || "";
  let templates = [];
  let fields = []; // {name, kind, level, from, value, changed, token, fileName, size}

  clear(root);
  const nameIn = el("input", { type: "text", class: "item-name", "aria-label": "Name", placeholder: "Name", spellcheck: "false" });
  const tagsIn = el("input", { type: "text", class: "item-tags", "aria-label": "Tags", placeholder: "Tags, comma-separated", spellcheck: "false" });
  const typeSel = el("select", { class: "item-type", "aria-label": "Type", hidden: !!item });
  const list = el("div", { class: "edit-fields" });
  const error = el("p", { class: "form-error", role: "alert", hidden: true });
  const status = el("p", { class: "toast", role: "status" });
  const btn = (label, fn, cls) => {
    const b = el("button", { type: "button", class: cls || "" }, label);
    b.addEventListener("click", fn);
    return b;
  };
  const showError = (text) => {
    clear(error);
    error.append(text);
    error.hidden = false;
  };
  const say = (text) => {
    clear(status);
    status.append(text);
  };

  if (item) {
    nameIn.value = item.name;
    tagsIn.value = (item.tags || []).join(", ");
    fields = (item.fields || []).map((f) => ({ name: f.name, kind: f.kind, level: f.level, from: f.name,
      value: f.level === "plain" && f.kind !== "file" ? f.value || "" : "", changed: false, fileName: f.file_name, size: f.size }));
  }

  function fieldRow(fs) {
    const nameF = el("input", { type: "text", class: "fname", "aria-label": "Field name", spellcheck: "false" });
    nameF.value = fs.name;
    nameF.addEventListener("input", () => (fs.name = nameF.value));
    const levelSel = el("select", { class: "level", "aria-label": "Protection" }, levels.map((l) => el("option", { value: l }, l)));
    levelSel.value = fs.level;
    levelSel.addEventListener("change", () => {
      fs.level = levelSel.value;
      render();
    });
    let kindEl;
    if (fs.from) {
      kindEl = el("span", { class: "fkind" }, fs.kind);
    } else {
      kindEl = el("select", { class: "kind", "aria-label": "Kind" }, kinds.map((k) => el("option", { value: k }, k)));
      kindEl.value = fs.kind;
      kindEl.addEventListener("change", () => {
        fs.kind = kindEl.value;
        render();
      });
    }
    let valueEl;
    if (fs.kind === "file") {
      const label = el("span", { class: "file" }, fs.fileName ? [isolate(fs.fileName), fs.size ? " · " + size(fs.size) : ""] : "No file");
      valueEl = el("span", { class: "fvalue" }, label, " ", btn("Attach…", () =>
        call("attach-file").then((r) => {
          if (!r || r.cancelled) return;
          fs.token = r.token;
          fs.fileName = r.name;
          fs.size = r.size;
          render();
        }, (e) => showError(failText(e, "The file could not be attached.")))));
    } else {
      const secretLevel = fs.level !== "plain";
      const input = multiLine.includes(fs.kind)
        ? el("textarea", { class: "fvalue-input", rows: "3", spellcheck: "false", "aria-label": fs.name })
        : el("input", { type: secretLevel ? "password" : "text", class: "fvalue-input", spellcheck: "false", autocomplete: "off", "aria-label": fs.name });
      if (secretLevel && item && fs.from && !fs.changed) input.placeholder = "unchanged";
      input.value = fs.changed || !secretLevel ? fs.value : "";
      input.addEventListener("input", () => {
        fs.value = input.value;
        fs.changed = true;
      });
      valueEl = el("span", { class: "fvalue" }, input);
    }
    const remove = btn("Remove", () => {
      fields.splice(fields.indexOf(fs), 1);
      render();
    }, "small");
    return el("div", { class: "edit-field" }, nameF, kindEl, levelSel, valueEl, remove);
  }

  function render() {
    clear(list);
    list.append(...fields.map(fieldRow));
  }

  function fromTemplate(t) {
    const tm = templates.find((x) => x.type === t);
    fields = ((tm && tm.fields) || []).map((f) => ({ name: f.name, kind: f.kind, level: f.level, from: "", value: "", changed: false }));
    render();
  }

  function args() {
    const names = fields.map((f) => f.name.trim());
    if (names.some((n) => n === "")) return "Every field needs a name.";
    if (new Set(names).size !== names.length) return "Two fields have the same name.";
    if (nameIn.value.trim() === "") return "The item needs a name.";
    const a = { name: nameIn.value.trim(), tags: tagsIn.value.split(",").map((t) => t.trim()).filter(Boolean) };
    if (item) a.id = item.id;
    else a.type = type;
    a.fields = fields.map((f) => {
      const s = { name: f.name.trim(), kind: f.kind, level: f.level };
      if (f.from) s.from = f.from;
      if (f.kind === "file" && f.fileName) s.fileName = f.fileName;
      return s;
    });
    const values = {};
    const files = {};
    for (const f of fields) {
      if (f.kind === "file") {
        if (f.token) files[f.name.trim()] = f.token;
      } else if (f.changed) {
        values[f.name.trim()] = secret(f.value);
      }
    }
    if (Object.keys(values).length) a.values = values;
    if (Object.keys(files).length) a.files = files;
    return a;
  }

  let saving = false;
  function save() {
    if (saving) return;
    error.hidden = true;
    const a = args();
    if (typeof a === "string") {
      showError(a);
      return;
    }
    saving = true;
    const done = (m) => {
      saving = false;
      for (const f of fields) {
        f.value = "";
        f.changed = false;
      }
      if (m) onDone(m);
    };
    call("put", a).then(done, (e) => {
      if (e && e.code === "lock-password-required" && item) {
        return withLockPassword(item.name, "its locked fields", (lock) => call("put", { ...a, lock })).then(done, (e2) => {
          saving = false;
          showError(failText(e2, "The item could not be saved."));
        });
      }
      saving = false;
      showError(failText(e, "The item could not be saved."));
    });
  }

  // Item lock dialogs.
  const pw = (label) => el("input", { type: "password", "aria-label": label, placeholder: label, autocomplete: "off", spellcheck: "false" });
  const newLockChecks = (p1, p2, ok) => {
    if (p1.value.length < minLockLen) return `The lock password is too short: use at least ${minLockLen} characters.`;
    if (p1.value !== p2.value) return "The two lock passwords differ.";
    if (ok.value !== "I understand") return "Not confirmed: nothing was changed.";
    return "";
  };
  const lockReply = (dlg, text) => [() => {
    dlg.close();
    say(text);
  }, (e) => {
    for (const i of document.querySelectorAll(".modal input[type=password]")) i.value = "";
    dlg.error(failText(e, "That did not work."));
  }];

  function setLock() {
    const p1 = pw("New lock password");
    const p2 = pw("Repeat it");
    const ok = el("input", { type: "text", "aria-label": "Confirmation", spellcheck: "false", autocomplete: "off" });
    const checks = fields.filter((f) => f.kind !== "file").map((f) => {
      const c = el("input", { type: "checkbox", value: f.name, checked: f.level !== "plain" });
      return el("label", { class: "check" }, c, " ", isolate(f.name));
    });
    modal("Set lock password", el("div", { class: "modal-body" },
      el("p", {}, differText), p1, p2,
      el("p", { class: "warn" }, noEscrowText), el("label", {}, confirmText), ok,
      el("p", {}, "Fields to lock:"), el("div", { class: "checks" }, checks)), "Set lock", (dlg) => {
      const bad = newLockChecks(p1, p2, ok);
      if (bad) {
        dlg.error(bad);
        return;
      }
      const chosen = checks.map((l) => l.querySelector("input")).filter((c) => c.checked).map((c) => c.value);
      const newLock = secret(p1.value);
      p1.value = p2.value = "";
      return call("lock-set", { item: item.id, fields: chosen, newLock }).then(...lockReply(dlg, "Lock password set."));
    });
  }

  function changeLock() {
    const cur = pw("Current lock password");
    const p1 = pw("New lock password");
    const p2 = pw("Repeat it");
    const ok = el("input", { type: "text", "aria-label": "Confirmation", spellcheck: "false", autocomplete: "off" });
    modal("Change lock password", el("div", { class: "modal-body" }, cur, el("p", {}, differText), p1, p2,
      el("p", { class: "warn" }, noEscrowText), el("label", {}, confirmText), ok), "Change lock", (dlg) => {
      const bad = cur.value === "" ? "Enter the current lock password." : newLockChecks(p1, p2, ok);
      if (bad) {
        dlg.error(bad);
        return;
      }
      const a = { item: item.id, lock: secret(cur.value), newLock: secret(p1.value) };
      cur.value = p1.value = p2.value = "";
      return call("lock-change", a).then(...lockReply(dlg, "Lock password changed."));
    });
  }

  function removeLock() {
    const cur = pw("Current lock password");
    modal("Remove lock password", el("div", { class: "modal-body" }, el("p", {}, "The fields go back to the vault's own protection."), cur), "Remove lock", (dlg) => {
      if (cur.value === "") {
        dlg.error("Enter the current lock password.");
        return;
      }
      const lock = secret(cur.value);
      cur.value = "";
      return call("lock-remove", { item: item.id, lock }).then(...lockReply(dlg, "Lock password removed."));
    });
  }

  function del() {
    modal("Delete item", el("p", {}, "Delete “", isolate(item.name), "”? The agent will ask you to confirm."), "Delete", (dlg) =>
      call("delete", { item: item.id }).then(() => {
        dlg.close();
        onDone(null);
      }, (e) => dlg.error(failText(e, "The item could not be deleted."))), { danger: true });
  }

  const itemActions = item
    ? el("div", { class: "item-actions" },
      item.locked
        ? [btn("Change lock password…", changeLock, "small"), btn("Remove lock password…", removeLock, "small")]
        : btn("Set lock password…", setLock, "small"),
      btn("Delete…", del, "small danger"))
    : null;

  root.append(el("section", { class: "edit" },
    el("h1", {}, item ? "Edit item" : "New item"),
    el("div", { class: "edit-head" }, typeSel, nameIn, tagsIn),
    list,
    el("div", { class: "edit-actions" }, btn("Add field", () => {
      fields.push({ name: "", kind: "text", level: "plain", from: "", value: "", changed: false });
      render();
      const last = list.lastElementChild;
      if (last) last.querySelector("input.fname").focus();
    }, "small"), el("span", { class: "spacer" }), btn("Cancel", () => onCancel()), btn("Save", save, "primary")),
    error, status, itemActions));

  typeSel.addEventListener("change", () => {
    type = typeSel.value;
    fromTemplate(type);
  });
  render();
  if (!item) {
    call("types").then((ts) => {
      templates = ts || [];
      clear(typeSel);
      typeSel.append(...templates.map((t) => el("option", { value: t.type }, typeLabel(t.type))));
      if (!type && templates.length) type = templates[0].type;
      typeSel.value = type;
      fromTemplate(type);
      nameIn.focus();
    }, (e) => showError(failText(e, "The item types could not be read.")));
  }
  return {
    cleanup() {
      for (const f of fields) f.value = "";
      for (const m of document.querySelectorAll(".modal")) m.remove();
    },
  };
}
