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
// Every vault type has one (TestTypeLabels checks against vault.Catalogue).
const labels = {
  login: "Login",
  "ssh-key": "SSH key",
  "api-token": "API token",
  "secure-note": "Secure note",
  card: "Card",
  "bank-account": "Bank account",
  identity: "Identity",
  "totp-seed": "Authenticator seed",
  "recovery-codes": "Recovery codes",
  certificate: "Certificate",
  database: "Database",
  wifi: "Wi-Fi",
  "software-licence": "Software licence",
  "pgp-key": "PGP key",
  "cloud-credential": "Cloud credential",
  "oauth-client": "OAuth client",
  "encryption-key": "Encryption key",
  "disk-recovery-key": "Disk recovery key",
  "crypto-wallet": "Crypto wallet",
  vpn: "VPN",
  file: "File",
  custom: "Custom",
};
export function typeLabel(t) {
  return labels[t] || t;
}
