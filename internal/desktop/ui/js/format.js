// Display helpers.

// when formats an ISO time as a local date and time.
export function when(iso) {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// size formats a byte count.
export function size(n) {
  if (!(n >= 0)) return "";
  if (n < 1024) return n + " B";
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
  return (n / 1024 / 1024).toFixed(1) + " MB";
}

// typeLabel names an item type for people.
const labels = { login: "Login", "secure-note": "Secure note", "api-token": "API token", "ssh-key": "SSH key", file: "File", card: "Card", identity: "Identity", totp: "One-time code" };
export function typeLabel(t) {
  return labels[t] || t;
}
