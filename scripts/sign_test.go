package scripts

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var signVars = []string{"ARTIFACT_SIGNING_ENDPOINT", "ARTIFACT_SIGNING_ACCOUNT", "ARTIFACT_SIGNING_PROFILE",
	"AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET", "WINDOWS_PFX_BASE64", "WINDOWS_PFX_PASSWORD", "GITHUB_OUTPUT"}

// signEnv is the test's environment without any signing secret, plus set.
func signEnv(set ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		keep := true
		for _, v := range signVars {
			if strings.HasPrefix(strings.ToUpper(kv), v+"=") {
				keep = false
			}
		}
		if keep {
			env = append(env, kv)
		}
	}
	return append(env, set...)
}

type signFixture struct {
	t         *testing.T
	dist, out string
}

func newSignFixture(t *testing.T, bins ...string) *signFixture {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("sign-windows.ps1 runs on Windows")
	}
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not found")
	}
	root := t.TempDir()
	f := &signFixture{t: t, dist: filepath.Join(root, "dist"), out: filepath.Join(root, "github_output")}
	if err := os.MkdirAll(f.dist, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, b := range bins {
		if err := os.WriteFile(filepath.Join(f.dist, b), []byte("stand-in "+b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *signFixture) run(extra []string, env ...string) (string, bool) {
	f.t.Helper()
	script, err := filepath.Abs("sign-windows.ps1")
	if err != nil {
		f.t.Fatal(err)
	}
	args := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script,
		"-Dir", f.dist, "-OutputFile", f.out}, extra...)
	cmd := exec.Command("powershell.exe", args...)
	cmd.Env = signEnv(env...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func (f *signFixture) output() string {
	b, _ := os.ReadFile(f.out)
	if strings.HasPrefix(string(b), "\ufeff") {
		f.t.Errorf("output file starts with a BOM: the runner would not see its first key")
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// No secrets: nothing is signed, nothing changes, and the job says so.
func TestSignUnsignedWithoutSecrets(t *testing.T) {
	f := newSignFixture(t, "coffer-windows-amd64.exe", "coffer-desktop-windows-amd64.exe")
	out, ok := f.run(nil)
	if !ok {
		t.Fatalf("failed:\n%s", out)
	}
	if !strings.Contains(f.output(), "signed=false\n") || !strings.Contains(out, "UNSIGNED") {
		t.Errorf("no signed=false / UNSIGNED notice; output file %q\n%s", f.output(), out)
	}
	if b, _ := os.ReadFile(filepath.Join(f.dist, "coffer-windows-amd64.exe")); string(b) != "stand-in coffer-windows-amd64.exe" {
		t.Error("a binary changed although nothing was to be signed")
	}
}

// Half a secret set must fail, never fall back to an unsigned release.
func TestSignHalfConfiguredFails(t *testing.T) {
	f := newSignFixture(t, "coffer-windows-amd64.exe")
	for _, env := range [][]string{
		{"WINDOWS_PFX_BASE64=AAAA"},
		{"ARTIFACT_SIGNING_ENDPOINT=https://weu.codesigning.azure.net/", "AZURE_CLIENT_ID=x"},
	} {
		out, ok := f.run(nil, env...)
		if ok || !strings.Contains(out, "half configured") {
			t.Errorf("%v: ok=%v\n%s", env, ok, out)
		}
	}
	if strings.Contains(f.output(), "signed=") {
		t.Errorf("a half-configured run wrote %q", f.output())
	}
}

func TestSignNoBinariesFails(t *testing.T) {
	f := newSignFixture(t)
	if out, ok := f.run(nil); ok || !strings.Contains(out, "no Windows binaries") {
		t.Errorf("ok=%v\n%s", ok, out)
	}
}

// A PFX signs every coffer Windows binary and leaves the Microsoft loader
// DLL alone. Uses a throwaway self-signed certificate (no timestamp, no
// network); needs the Windows SDK's signtool (CI's windows image has it).
func TestSignPFX(t *testing.T) {
	f := newSignFixture(t, "coffer-windows-amd64.exe", "coffer-windows-arm64.exe", "coffer-desktop-windows-amd64.exe")
	findTool := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`(Get-ChildItem -Path (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.*\x64\signtool.exe') -ErrorAction SilentlyContinue | Select-Object -First 1).FullName`)
	tool, _ := findTool.Output()
	if strings.TrimSpace(string(tool)) == "" {
		t.Skip("signtool.exe (Windows SDK) not installed")
	}
	// Real PE files to sign: copies of a small system program.
	ping, err := exec.LookPath("ping.exe")
	if err != nil {
		t.Skip("ping.exe not found")
	}
	pe, err := os.ReadFile(ping)
	if err != nil {
		t.Fatal(err)
	}
	// A copy of ping.exe keeps its Authenticode hash, which a Windows
	// catalog lists: Get-AuthenticodeSignature may then report Microsoft's
	// catalog signature, not the one embedded here (as on the windows-2025
	// runner). A new COFF time stamp makes the hash one no catalog has.
	pe = uncataloged(t, pe)
	for _, n := range []string{"coffer-windows-amd64.exe", "coffer-windows-arm64.exe", "coffer-desktop-windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(f.dist, n), pe, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dll := filepath.Join(f.dist, "WebView2Loader.dll")
	if err := os.WriteFile(dll, pe, 0o644); err != nil {
		t.Fatal(err)
	}
	pfx := filepath.Join(t.TempDir(), "test.pfx")
	mk := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `
$c = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=coffer signing test' -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(1)
$pw = ConvertTo-SecureString -String 'test-only' -AsPlainText -Force
Export-PfxCertificate -Cert $c -FilePath '`+pfx+`' -Password $pw | Out-Null
Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $c.Thumbprint)
[Convert]::ToBase64String([IO.File]::ReadAllBytes('`+pfx+`'))`)
	b64, err := mk.Output()
	if err != nil {
		t.Fatalf("make test certificate: %v", err)
	}
	out, ok := f.run([]string{"-NoTimestamp"}, "WINDOWS_PFX_BASE64="+strings.TrimSpace(string(b64)), "WINDOWS_PFX_PASSWORD=test-only")
	if !ok {
		t.Fatalf("signing failed:\n%s", out)
	}
	if !strings.Contains(f.output(), "signed=true\n") || !strings.Contains(f.output(), "signer=CN=coffer signing test\n") {
		t.Errorf("output file %q", f.output())
	}
	for _, n := range []string{"coffer-windows-amd64.exe", "coffer-windows-arm64.exe", "coffer-desktop-windows-amd64.exe"} {
		b, _ := os.ReadFile(filepath.Join(f.dist, n))
		if bytes.Equal(b, pe) {
			t.Errorf("%s not signed", n)
		}
	}
	if b, _ := os.ReadFile(dll); !bytes.Equal(b, pe) {
		t.Error("WebView2Loader.dll was changed")
	}
}

// uncataloged returns a copy of the PE image pe with a new COFF header time
// stamp, so its Authenticode hash is in no Windows catalog.
func uncataloged(t *testing.T, pe []byte) []byte {
	t.Helper()
	if len(pe) < 0x40 || pe[0] != 'M' || pe[1] != 'Z' {
		t.Fatal("not a PE image")
	}
	off := int(binary.LittleEndian.Uint32(pe[0x3c:]))
	if off+12 > len(pe) || string(pe[off:off+4]) != "PE\x00\x00" {
		t.Fatal("no PE header")
	}
	out := append([]byte(nil), pe...)
	stamp := binary.LittleEndian.Uint32(out[off+8:])
	binary.LittleEndian.PutUint32(out[off+8:], stamp^0x5a5a5a5a)
	return out
}
