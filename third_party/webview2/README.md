# Microsoft WebView2 loader

`x64/WebView2Loader.dll` is Microsoft's WebView2 loader, unchanged, from the
official SDK package `Microsoft.Web.WebView2` **1.0.4402.50** on nuget.org
(`build/native/x64/WebView2Loader.dll`). It is the only non-Go binary the
desktop app ships (desktop spec §6, spike ruling W1).

- SHA-256: `aab9cedc175f7c4173a864e4d8b5708ccde7a2bd5fd07ea7365e85944e6aaff3`
- Size: 195,424 bytes
- Authenticode signer: Microsoft Corporation (status Valid on 2026-12-15)
- Licence: BSD-3-Clause (`LICENSE.txt`, from the package); `NOTICE.txt` as shipped

The app loads it only by full path, from next to `coffer-desktop.exe`, after
checking the SHA-256 above (pinned in `internal/desktop/webview2/loader.go`)
and the Authenticode signature (`WinVerifyTrust`). To update it: take the
new file from the official package, update the hash in both places, and
re-run the `webview2` tests.
