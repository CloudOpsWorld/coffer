import { test, assert, eq, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { renderEdit } from "../js/screens/edit.js";
import { renderDetail } from "../js/screens/detail.js";
import { fakeBridge, fakeEvents, frames } from "./fake.js";

const types = [
  {
    type: "login",
    main: "password",
    fields: [
      { name: "username", kind: "text", level: "plain" },
      { name: "password", kind: "password", level: "secret" },
      { name: "url", kind: "url", level: "plain" },
      { name: "otp", kind: "totp", level: "secret" },
    ],
  },
  { type: "file", main: "file", fields: [{ name: "file", kind: "file", level: "secret" }] },
];

const existing = {
  id: "i1",
  name: "github",
  type: "login",
  tags: ["work"],
  version: 3,
  fields: [
    { name: "username", kind: "text", level: "plain", value: "alice" },
    { name: "password", kind: "password", level: "secret" },
    { name: "url", kind: "url", level: "plain", value: "https://github.com" },
  ],
};

async function mount(opts, answers = {}) {
  const f = document.getElementById("fixture");
  clear(f);
  const fb = fakeBridge({ types, put: { id: "new1", name: "x" }, ...answers });
  let finished;
  const e = renderEdit(f, { call: fb.call, onDone: (m) => (finished = m), onCancel: () => (finished = "cancel"), ...opts });
  await frames(3);
  await sleep(5);
  return { f, fb, e, done: () => finished };
}

const rows = (f) => [...f.querySelectorAll(".edit-field")];
const setVal = (input, v) => {
  input.value = v;
  input.dispatchEvent(new Event("input", { bubbles: true }));
};
const click = (root, label) => {
  const b = [...root.querySelectorAll("button")].find((x) => x.textContent === label);
  assert(b, "no button " + label);
  b.click();
};

test("edit: a new login has the template's fields and levels", async () => {
  const { f, e } = await mount({ type: "login" });
  try {
    const got = rows(f).map((r) => r.querySelector("input.fname").value + ":" + r.querySelector("select.level").value);
    eq(JSON.stringify(got), JSON.stringify(["username:plain", "password:secret", "url:plain", "otp:secret"]), "fields");
  } finally {
    e.cleanup();
  }
});

test("edit: a new item sends its name, type, fields and typed values", async () => {
  const { f, fb, e, done } = await mount({ type: "login" });
  try {
    setVal(f.querySelector("input.item-name"), "aws");
    setVal(rows(f)[1].querySelector(".fvalue-input"), "hunter2");
    click(f, "Save");
    await sleep(5);
    const put = fb.calls.find((c) => c.action === "put");
    assert(put, "no put");
    eq(put.args.name, "aws", "name");
    eq(put.args.type, "login", "type");
    eq(put.args.fields.length, 4, "fields sent");
    eq(JSON.stringify(Object.keys(put.args.values)), JSON.stringify(["password"]), "values");
    eq(put.args.values.password, btoa("hunter2"), "value as a secret");
    eq(done().id, "new1", "onDone");
  } finally {
    e.cleanup();
  }
});

test("edit: changing only username sends only username's value", async () => {
  const { f, fb, e } = await mount({ item: existing });
  try {
    eq(rows(f)[0].querySelector(".fvalue-input").value, "alice", "plain value shown");
    eq(rows(f)[1].querySelector(".fvalue-input").value, "", "a secret value is never shown");
    setVal(rows(f)[0].querySelector(".fvalue-input"), "bob");
    click(f, "Save");
    await sleep(5);
    const put = fb.calls.find((c) => c.action === "put");
    eq(put.args.id, "i1", "id");
    eq(put.args.type, undefined, "type sent on an edit");
    eq(JSON.stringify(Object.keys(put.args.values)), JSON.stringify(["username"]), "values");
    eq(JSON.stringify(put.args.fields.map((x) => x.name)), JSON.stringify(["username", "password", "url"]), "complete ordered field list");
    eq(put.args.fields[1].from, "password", "kept field names its source");
  } finally {
    e.cleanup();
  }
});

test("edit: a custom field can be added and a level changed", async () => {
  const { f, fb, e } = await mount({ item: existing });
  try {
    click(f, "Add field");
    const r = rows(f).at(-1);
    setVal(r.querySelector("input.fname"), "recovery");
    r.querySelector("select.level").value = "secret";
    r.querySelector("select.level").dispatchEvent(new Event("change", { bubbles: true }));
    setVal(r.querySelector(".fvalue-input"), "codes");
    rows(f)[2].querySelector("select.level").value = "secret";
    rows(f)[2].querySelector("select.level").dispatchEvent(new Event("change", { bubbles: true }));
    click(f, "Save");
    await sleep(5);
    const put = fb.calls.find((c) => c.action === "put");
    eq(put.args.fields[3].name, "recovery", "added field");
    eq(put.args.fields[3].level, "secret", "added field level");
    eq(put.args.fields[2].level, "secret", "changed level");
    eq(JSON.stringify(Object.keys(put.args.values).sort()), JSON.stringify(["recovery"]), "values");
  } finally {
    e.cleanup();
  }
});

test("edit: lock-set without I understand sends nothing", async () => {
  const { f, fb, e } = await mount({ item: existing }, { "lock-set": {} });
  try {
    click(f, "Set lock password…");
    const dlg = document.querySelector(".modal");
    assert(dlg, "no dialog");
    assert(dlg.textContent.includes("A forgotten lock password means these fields are lost for good."), "no-escrow warning missing");
    const [p1, p2, ok] = dlg.querySelectorAll("input");
    setVal(p1, "correct horse 1");
    setVal(p2, "correct horse 1");
    setVal(ok, "i understand");
    click(dlg, "Set lock");
    await sleep(5);
    eq(fb.count("lock-set"), 0, "lock-set sent without the exact confirmation");
    setVal(ok, "I understand");
    click(dlg, "Set lock");
    await sleep(5);
    const ls = fb.calls.find((c) => c.action === "lock-set");
    assert(ls, "lock-set not sent with the confirmation");
    eq(ls.args.newLock, btoa("correct horse 1"), "new lock as a secret");
    eq(ls.args.item, "i1", "item");
    assert(Array.isArray(ls.args.fields) && ls.args.fields.includes("password"), "fields: " + JSON.stringify(ls.args.fields));
  } finally {
    e.cleanup();
    document.querySelectorAll(".modal").forEach((n) => n.remove());
  }
});

test("edit: delete without confirmation sends nothing", async () => {
  const { f, fb, e } = await mount({ item: existing }, { delete: {} });
  try {
    click(f, "Delete…");
    let dlg = document.querySelector(".modal");
    assert(dlg, "no confirmation");
    click(dlg, "Cancel");
    await sleep(5);
    eq(fb.count("delete"), 0, "delete sent after Cancel");
    click(f, "Delete…");
    dlg = document.querySelector(".modal");
    click(dlg, "Delete");
    await sleep(5);
    eq(fb.count("delete"), 1, "delete after confirming");
    eq(fb.calls.find((c) => c.action === "delete").args.item, "i1", "item");
  } finally {
    e.cleanup();
    document.querySelectorAll(".modal").forEach((n) => n.remove());
  }
});

test("edit: an attached file's token goes into put.files", async () => {
  const { f, fb, e } = await mount({ type: "file" }, { "attach-file": { token: "tok-1", name: "id.png", size: 2048 } });
  try {
    setVal(f.querySelector("input.item-name"), "passport");
    click(rows(f)[0], "Attach…");
    await sleep(5);
    assert(rows(f)[0].textContent.includes("id.png"), "file name not shown");
    click(f, "Save");
    await sleep(5);
    const put = fb.calls.find((c) => c.action === "put");
    eq(JSON.stringify(put.args.files), JSON.stringify({ file: "tok-1" }), "files");
    eq(put.args.values, undefined, "values for a file field");
    eq(put.args.fields[0].fileName, "id.png", "file name");
  } finally {
    e.cleanup();
  }
});

test("edit: save-file asks for the field only and shows no bytes", async () => {
  const f = document.getElementById("fixture");
  clear(f);
  const fb = fakeBridge({ "save-file": { saved: true } });
  const d = renderDetail(f, { id: "i2", name: "passport", type: "file", fields: [{ name: "file", kind: "file", level: "secret", file_name: "id.png", size: 2048 }] }, { call: fb.call, events: fakeEvents() });
  try {
    click(f.querySelector('[data-field="file"]'), "Save…");
    await sleep(5);
    const c = fb.calls.find((x) => x.action === "save-file");
    eq(JSON.stringify(c.args), JSON.stringify({ item: "i2", field: "file" }), "save-file args");
    assert(f.textContent.includes("id.png") && f.textContent.includes("2.0 KB"), "name and size: " + f.textContent);
    assert(f.textContent.includes("Saved."), "no saved notice");
  } finally {
    d.cleanup();
  }
});
