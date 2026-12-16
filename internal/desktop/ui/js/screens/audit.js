// The audit screen (desktop spec §7.4): whether the log verifies (or the
// tampering found), and the newest 200 events, filtered by text.
import { el, clear, isolate } from "../dom.js";
import { call as bridgeCall } from "../bridge.js";
import { when } from "../format.js";
import { describe } from "./history.js";

const newest = 200;

export function renderAudit(root, opts = {}) {
  const call = opts.call || bridgeCall;
  clear(root);
  const verify = el("p", { class: "verify" }, "Verifying the log…");
  const filterIn = el("input", { type: "search", class: "audit-filter", placeholder: "Filter", "aria-label": "Filter events", spellcheck: "false" });
  const rows = el("div", { class: "audit-rows" });
  root.append(el("section", { class: "audit" }, el("h1", {}, "Audit log"), verify, filterIn, rows));

  call("audit-verify").then((r) => {
    clear(verify);
    verify.classList.add("good");
    verify.append(`Verified: ${(r && r.Entries) || 0} entries.`, r && r.Rebased ? " The log was rebased after a quarantine." : "",
      r && r.QuarantinedName ? [" Quarantined: ", isolate(r.QuarantinedName)] : "");
  }, (e) => {
    clear(verify);
    verify.classList.add("bad");
    verify.append(e && e.code === "audit-tampered" ? "The log does not verify: " : "The log could not be verified: ", (e && e.err) || "");
  });

  const apply = () => {
    const q = filterIn.value.toLowerCase();
    for (const r of rows.children) r.hidden = q !== "" && !r.dataset.text.includes(q);
  };
  filterIn.addEventListener("input", apply);
  call("audit-show", { last: newest }).then((evs) => {
    for (const e of (evs || []).slice().reverse()) {
      const text = [e.kind, e.item, e.field, e.action, e.decision, e.method, e.requester].filter(Boolean).join(" ");
      const r = el("div", { class: "audit-row" },
        el("span", { class: "time" }, when(e.time)),
        el("span", { class: "what" }, describe(e)),
        el("span", { class: "item" }, e.item ? isolate(e.item) : ""),
        el("span", { class: "who" }, e.requester ? isolate(e.requester) : ""),
        e.keyed ? null : el("span", { class: "badge warn", title: "Not written under the log key" }, "unverified"));
      r.dataset.text = text.toLowerCase();
      rows.append(r);
    }
    apply();
  }, (e) => rows.append(el("p", { class: "muted" }, (e && e.err) || "The events could not be read.")));
  return { cleanup() {} };
}
