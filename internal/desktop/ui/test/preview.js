(() => {
// Design preview (not shipped): the real app against a fake host with
// sample data. Serve internal/desktop/ui and open test/preview.html#lock;
// ?dark forces the dark theme; ?locked starts locked.
const now = Date.now();
const iso = (m) => new Date(now - m * 60000).toISOString();
const items = [
  ["GitHub", "login", ["work", "dev"], "alice@example.com", "https://github.com/login", true],
  ["AWS production", "api-token", ["work", "ops"], "", "", false],
  ["Fastmail", "login", ["personal"], "alice@fastmail.com", "https://app.fastmail.com", true],
  ["Home router", "login", ["home"], "admin", "http://192.168.1.1", false],
  ["Deploy key", "ssh-key", ["ops"], "", "", false],
  ["Bank of Example", "login", ["finance"], "alice.r", "https://bank.example", true],
  ["Passport", "secure-note", ["documents"], "", "", false],
  ["Stripe live", "api-token", ["work"], "", "", false],
  ["Wi-Fi Cabin", "login", ["home"], "cabin-5g", "", false],
  ["Tax return 2025", "secure-note", ["finance"], "", "", false],
].map(([name, type, tags, user, url, otp], i) => ({
  id: "i" + i, name, type, tags, updated: iso(i * 377), locked: i === 4,
  fields: type === "login" ? [
    { name: "username", kind: "text", level: "plain", value: user },
    { name: "password", kind: "password", level: "secret" },
    ...(url ? [{ name: "url", kind: "url", level: "plain", value: url }] : []),
    ...(otp ? [{ name: "one-time code", kind: "totp", level: "secret" }] : []),
  ] : type === "api-token" ? [
    { name: "token", kind: "password", level: "secret" },
    { name: "scope", kind: "text", level: "plain", value: "read, deploy" },
  ] : type === "ssh-key" ? [
    { name: "private key", kind: "password", level: "locked" },
    { name: "public key", kind: "text", level: "plain", value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG… deploy@ci" },
  ] : [{ name: "notes", kind: "text", level: "plain", value: "Number 123456789, expires 2031-04-02." }],
}));
for (let i = 10; i < 400; i++) items.push({ ...items[i % 10], id: "i" + i, name: items[i % 10].name + " " + i });
const types = [
  { type: "login", main: "password", label: "Login" },
  { type: "api-token", main: "token", label: "API token" },
  { type: "ssh-key", main: "private key", label: "SSH key" },
  { type: "secure-note", main: "notes", label: "Secure note" },
];
const status = {
  agent: { unlocked: true, vault: "C:\\Users\\alice\\coffer\\vault.coffer", items: items.length, idle_timeout: "15m0s", backend: "windows-hello, hardware", presence: "windows-hello", counter: "dpapi (software)", ssh: true, ssh_endpoint: "\\\\.\\pipe\\openssh-ssh-agent", protection: "hardware" },
  host: [],
};
const q = new URLSearchParams(location.search);
let unlocked = !q.has("locked");
if (q.has("dark")) document.documentElement.dataset.theme = "dark";
const audit = Array.from({ length: 30 }, (_, i) => ({ time: iso(i * 13), kind: ["use", "unlock", "change", "lock"][i % 4], decision: i % 9 === 3 ? "deny" : "allow", item: items[i % 10].name, field: "password", requester: "coffer-desktop.exe", method: "windows-hello", keyed: i !== 7 }));
const answers = {
  status: () => ({ ...status, agent: { ...status.agent, unlocked } }),
  unlock: (a) => (atob(a.passphrase || "") === "wrong" ? Promise.reject({ code: "denied", err: "wrong passphrase" }) : ((unlocked = true), fire("unlocked"), {})),
  lock: () => ((unlocked = false), fire("locked"), {}),
  list: () => (unlocked ? items : Promise.reject({ code: "locked", err: "coffer is locked" })),
  types: types,
  show: (a) => items.find((x) => x.id === a.item),
  copy: { clearsIn: 30 },
  reveal: { value: "correct-horse-battery-staple" },
  totp: { code: "492 817", secondsLeft: 18, period: 30, digits: 6 },
  history: { events: audit.slice(0, 8).map((e) => ({ ...e, verified: true })), gaps: [] },
  "audit-verify": { Entries: 1204 },
  "audit-show": audit,
  backup: { path: "C:\\Users\\alice\\coffer\\backups\\coffer-backup-20261215.coffer" },
  capture: {},
  put: (a) => ({ id: a.item || "new" }),
  "quick-hide": {},
  "open-url": {},
};
const listeners = [];
function post(data) {
  for (const fn of listeners) fn({ data });
}
function fire(kind) {
  setTimeout(() => post({ event: kind }), 0);
}
globalThis.chrome = {
  webview: {
    addEventListener: (t, fn) => t === "message" && listeners.push(fn),
    postMessage(s) {
      const { id, action, args } = JSON.parse(s);
      const a = answers[action];
      Promise.resolve()
        .then(() => (a === undefined ? Promise.reject({ code: "bad-request", err: "preview: " + action }) : typeof a === "function" ? a(args || {}) : a))
        .then((data) => setTimeout(() => post({ id, ok: true, data }), 40), (e) => setTimeout(() => post({ id, ok: false, code: e.code, err: e.err }), 40));
    },
  },
};

})();
