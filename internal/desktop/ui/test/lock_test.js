import { test, assert, eq, frame, sleep } from "./harness.js";
import { clear } from "../js/dom.js";
import { renderLock } from "../js/screens/lock.js";

// A fake bridge call: status answers st; unlock answers with unlock().
function fakeCall(st, unlock) {
  const calls = [];
  const call = (action, args) => {
    calls.push({ action, args });
    if (action === "status") return Promise.resolve({ agent: st, host: [] });
    if (action === "unlock") return unlock(args);
    return Promise.reject({ code: "bad-request", err: "unexpected " + action });
  };
  return { call, calls };
}

async function mount(st, unlock, onUnlocked = () => {}) {
  const f = document.getElementById("fixture");
  clear(f);
  const fc = fakeCall(st, unlock);
  renderLock(f, { call: fc.call, onUnlocked });
  for (let i = 0; i < 5; i++) await frame();
  return { f, fc };
}

async function submit(f, pass) {
  const input = f.querySelector("input.pass");
  assert(input, "no passphrase field");
  input.value = pass;
  f.querySelector("button.unlock").click();
  for (let i = 0; i < 5; i++) await frame();
  await sleep(10);
  return input;
}

const locked = { unlocked: false, vault: "C:\\Users\\x\\coffer\\vault.coffer" };

const states = [
  ["presence-unavailable", "agent: cannot ask for your confirmation"],
  ["locked-out", "locked out: try again in 5 min"],
  ["device-unavailable", "device unavailable: the security key is not connected"],
  ["wrong-passphrase", "wrong passphrase"],
  ["error", "the agent is not reachable: coffer.exe did not start"],
];

for (const [code, err] of states) {
  test(`lock:states: ${code} shows the agent's text and re-enables the form`, async () => {
    const { f } = await mount(locked, () => Promise.reject({ code, err }));
    const input = await submit(f, "pw");
    const shown = f.querySelector(".lock-error");
    assert(shown && !shown.hidden, "no error shown");
    assert(shown.textContent.includes(err), `error text ${JSON.stringify(shown.textContent)} lacks ${JSON.stringify(err)}`);
    eq(input.disabled, false, "field disabled");
    eq(f.querySelector("button.unlock").disabled, false, "button disabled");
    eq(f.querySelectorAll("[aria-busy=true]").length, 0, "still busy");
  });
}

test("lock:states: shows the vault's file name", async () => {
  const { f } = await mount(locked, () => Promise.resolve({}));
  assert(f.textContent.includes("vault.coffer"), "vault name missing: " + f.textContent);
});

test("lock:states: no vault says how to make one", async () => {
  const { f } = await mount({ unlocked: false, vault: "C:\\x\\vault.coffer", no_vault: true }, () => Promise.resolve({}));
  assert(f.textContent.includes("No vault yet. Create one with: coffer init"), "text: " + f.textContent);
  eq(f.querySelector("input.pass"), null, "a passphrase field with no vault");
});

test("lock:states: unlocking while busy is ignored", async () => {
  let n = 0;
  const { f } = await mount(locked, () => { n++; return new Promise(() => {}); });
  const input = f.querySelector("input.pass");
  input.value = "pw";
  f.querySelector("button.unlock").click();
  f.querySelector("button.unlock").click();
  await frame();
  eq(n, 1, "unlock requests");
  eq(input.disabled, true, "field enabled while busy");
});

test("lock:clear: the field is emptied after a refusal", async () => {
  const { f } = await mount(locked, () => Promise.reject({ code: "wrong-passphrase", err: "wrong passphrase" }));
  const input = await submit(f, "hunter2");
  eq(input.value, "", "field value");
});

test("lock:clear: the field is emptied after unlocking, and the passphrase goes as a secret", async () => {
  let unlocked = false;
  const { f, fc } = await mount(locked, () => Promise.resolve({ weak: false }), () => { unlocked = true; });
  const input = await submit(f, "hunter2");
  eq(input.value, "", "field value");
  assert(unlocked, "onUnlocked not called");
  const u = fc.calls.find((c) => c.action === "unlock");
  eq(u.args.pass, btoa("hunter2"), "pass argument");
});
