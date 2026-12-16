// Loaded first, as a classic script: reports a module that failed to load
// (and any uncaught error) to the Go test at once instead of a timeout.
addEventListener("error", (e) => {
  const what = e.target && e.target.src ? "failed to load " + e.target.src : String(e.message || e);
  chrome.webview.postMessage(JSON.stringify({ test: "__load__", ok: false, msg: what }));
}, true);
addEventListener("unhandledrejection", (e) => {
  chrome.webview.postMessage(JSON.stringify({ test: "__load__", ok: false, msg: "unhandled rejection: " + String(e.reason && (e.reason.stack || e.reason.err || e.reason)) }));
});
