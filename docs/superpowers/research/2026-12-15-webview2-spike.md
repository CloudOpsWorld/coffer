# Spike: WebView2 from Go with no cgo (desktop app plan 1, Task 1)

Date: 2026-12-15. Machine: Windows 11 Pro 10.0.26300, WebView2 Runtime
158.0.4370.61, Go 1.25.4. Spike code was throwaway and is not in the
repository. This document is what the spike leaves behind.

**Source of every vtable slot and IID:** `WebView2.h` from Microsoft's
official SDK package `Microsoft.Web.WebView2` 1.0.4402.50, downloaded from
nuget.org with the owner's approval on 2026-12-15. The package was only read;
nothing from it was run, except as noted under W1.

**Spike program:**
- A Win32 window and message loop.
- `CreateCoreWebView2EnvironmentWithOptions` through the loader DLL.
- Hand-written COM over `x/sys/windows`: vtable calls via `syscall.SyscallN`,
  and handler objects implemented in Go with `syscall.NewCallback`.
- A controller, settings, resource interception, navigation, new-window,
  permission, download and process-failed handlers, and web messages both
  ways.

## Rulings

| # | Question | Finding | Ruling |
|---|---|---|---|
| W1 | Loader without `WebView2Loader.dll`? | Microsoft documents only the loader's `CreateCoreWebView2EnvironmentWithOptions` (or its static `.lib`, which needs a C linker, so cgo). Creating the environment without it would mean calling an undocumented export of the runtime's `EmbeddedBrowserWebView.dll`. Through the loader, the environment was created and reported runtime 158.0.4370.61. | **Ship Microsoft's `WebView2Loader.dll`** (x64, SDK 1.0.4402.50, Authenticode signer "Microsoft Corporation", status Valid). Load it **by full path** from the app's install folder, after `WinVerifyTrust` and a signer check; never through the DLL search order. Add it to the SBOM and the runtime-components table (spec §6, §15). |
| W2 | Which lockdown settings exist? | `QueryInterface` for `ICoreWebView2Settings8` (IID `9e6b0e8f-86ad-4e81-8147-a9b5edb68650`) succeeded. Every `put_` of §8.3 returned S_OK: dev tools, default context menus, host objects, zoom control, built-in error page, status bar, default script dialogs, browser accelerator keys, password autosave, general autofill, pinch zoom, swipe navigation, reputation checking (SmartScreen). Read back: dev tools, password autosave, general autofill and reputation checking were all 0. | All of §8.3 is available. The production code sets each one and reads it back; any failure is fatal (the app refuses to start). |
| W2b | Content and navigation lockdown | With a `*` resource filter, every request reached `WebResourceRequested`: our origin got 200 from the embedded files with the CSP header; `favicon.ico` and `https://example.com/` got 403. `fetch("https://example.com/")` failed ("Failed to fetch"; `connect-src` violation). The inline `<script>` did not run (`script-src-elem` violation). `window.open` returned null and `NewWindowRequested` fired (blocked by `put_Handled(TRUE)` with no new window). `location.href = "https://example.com/"` was cancelled in `NavigationStarting`, and the page stayed at `https://app.coffer.invalid/index.html`. | Matches spec §8.2–§8.3. Keep the filter at `*` (not only our origin), so that anything the engine loads is answered by us. |
| W3 | Does capture exclusion hide the WebView2 content? | With `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` on the top-level window (affinity read back 0x11), a screen capture (GDI `CopyFromScreen`) of the window's area shows the windows *behind* it. The control run, with affinity 0, shows the page and its text. | Holds for GDI capture. **Pending a manual check** with Snipping Tool, Xbox Game Bar and a Teams share (the Windows Graphics Capture path), recorded in `verification-status.md` by Task 14. |
| W4 | Does closing the controller end the renderer? | The renderer (`msedgewebview2.exe --type=renderer` for our user data folder) was PID 25928. After `ICoreWebView2Controller::Close` and a new controller, 25928 no longer existed, and a new renderer (32792) served the reloaded page. | `View.Recreate` = `Close` the controller, then create a new one in the same environment (spec §8.6). |
| W5 | Does a Windows Hello prompt from the agent come to the front over the app? | Not testable unattended: it needs a real Hello gesture. | **Pending a manual check** (Task 14). The app calls `GrantForeground` (the CLI's `AllowSetForegroundWindow` grant) before each request, as the CLI does. |
| W6 | What network traffic does the locked-down engine make? | During 22 s with the page loaded, no remote TCP endpoint was open for the app or any of its `msedgewebview2.exe` processes (sampled every 2 s with `Get-NetTCPConnection`). UDP and DNS were not measured. The Evergreen runtime's updater runs as a separate system service, outside the app. | No in-process traffic seen. Known-limitations states: the runtime updater's traffic (a system service), and that UDP/DNS was not measured. |
| W7 | Is the WebView2 runtime on the `windows-2025` GitHub runner? | Could not be confirmed from the runner-image documentation found. | The CI step checks the runtime's registry key (`pv`). If it's missing, it installs Microsoft's Evergreen standalone installer before the `webview2`-tagged tests. `RuntimeVersion()` erroring fails the job (never skips). |

## Other facts for Task 3

- `put_Bounds` takes a `RECT` by value; on x64 that is passed as a pointer
  to a copy (16-byte aggregate).
- String outputs (`LPWSTR*`) are `CoTaskMemAlloc`ed. Copy them, zero them,
  then `CoTaskMemFree`.
- `TryGetWebMessageAsString` works when the page posts a string, so the page
  always posts a JSON *string*.
- `CreateWebResourceResponse(IStream*, status, reason, headers, out)`: an
  `IStream` from `SHCreateMemStream` (shlwapi, a system DLL). Pass a null
  stream for an empty body.
- Handlers must stay reachable (a map keyed by the object pointer). The
  environment and controller must be `AddRef`ed and kept.
- WebView2 needs an STA thread (`CoInitializeEx(…, COINIT_APARTMENTTHREADED)`)
  locked with `runtime.LockOSThread`, and that thread must pump messages.
