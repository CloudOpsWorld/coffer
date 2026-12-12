package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Dir returns the per-user coffer data directory, creating it if needed:
// $COFFER_HOME if set (tests, e2e); otherwise %APPDATA%\coffer on Windows,
// ~/Library/Application Support/coffer on macOS, and
// $XDG_DATA_HOME/coffer (default ~/.local/share/coffer) elsewhere.
//
// On Unix the directory is created 0700, and an existing one is checked
// (checkDir): a symlink or a directory owned by another user is refused,
// and group/other permissions are removed (audit finding A-13). On
// Windows no DACL is set here: the
// default ACL inherited from %APPDATA% already restricts access to the user
// (and SYSTEM/Administrators); the agent pipe DACL is handled separately.
func Dir() (string, error) {
	d := os.Getenv("COFFER_HOME")
	if d == "" {
		switch runtime.GOOS {
		case "windows":
			base := os.Getenv("APPDATA")
			if base == "" {
				return "", errors.New("store: %APPDATA% is not set")
			}
			d = filepath.Join(base, "coffer")
		case "darwin":
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			d = filepath.Join(home, "Library", "Application Support", "coffer")
		default:
			base := os.Getenv("XDG_DATA_HOME")
			if base == "" || !filepath.IsAbs(base) {
				home, err := os.UserHomeDir()
				if err != nil {
					return "", err
				}
				base = filepath.Join(home, ".local", "share")
			}
			d = filepath.Join(base, "coffer")
		}
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	if err := checkDir(d); err != nil {
		return "", err
	}
	return d, nil
}

func inDir(name string) (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, name), nil
}

// VaultPath is the default vault file location.
func VaultPath() (string, error) { return inDir("vault.coffer") }

// LogPath is the default audit log location.
func LogPath() (string, error) { return inDir("audit.log") }

// SocketPath is the agent endpoint: a Unix socket in Dir() on Unix (note the
// ~104 byte sun_path limit; keep COFFER_HOME short), a named pipe on Windows
// whose name carries the user name and a hash of the absolute Dir(), so
// separate data directories (COFFER_HOME) get separate agents.
func SocketPath() (string, error) {
	if runtime.GOOS == "windows" {
		d, err := Dir()
		if err != nil {
			return "", err
		}
		if d, err = filepath.Abs(d); err != nil {
			return "", err
		}
		sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(d))))
		u := strings.Map(func(r rune) rune {
			if r == '\\' || r == '/' {
				return '_'
			}
			return r
		}, os.Getenv("USERNAME"))
		return `\\.\pipe\coffer-agent-` + u + "-" + hex.EncodeToString(sum[:8]), nil
	}
	return inDir("agent.sock")
}

// SSHSocketPath is the SSH agent endpoint (the value for SSH_AUTH_SOCK): a
// Unix socket ssh.sock in Dir() (0700) on Unix, and on Windows the pipe
// Windows OpenSSH clients use, \\.\pipe\openssh-ssh-agent.
func SSHSocketPath() (string, error) {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\openssh-ssh-agent`, nil
	}
	return inDir("ssh.sock")
}

// InSyncFolder reports whether path lies inside a cloud-sync folder
// (OneDrive, iCloud Drive / Mobile Documents, Dropbox, Google Drive), judged
// by path segments and the %OneDrive% family of environment variables.
func InSyncFolder(path string) (provider string, ok bool) {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	clean := filepath.Clean(path)
	for _, env := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		if root := os.Getenv(env); root != "" && within(clean, filepath.Clean(root)) {
			return "OneDrive", true
		}
	}
	for _, seg := range strings.FieldsFunc(clean, func(r rune) bool { return r == '/' || r == '\\' }) {
		l := strings.ToLower(seg)
		switch {
		case l == "onedrive" || strings.HasPrefix(l, "onedrive -"):
			return "OneDrive", true
		case l == "mobile documents" || l == "icloud drive" || l == "iclouddrive":
			return "iCloud Drive", true
		case l == "dropbox" || strings.HasPrefix(l, "dropbox ("):
			return "Dropbox", true
		case l == "google drive" || l == "googledrive" || l == "my drive":
			return "Google Drive", true
		}
	}
	return "", false
}

func within(p, root string) bool {
	if runtime.GOOS == "windows" {
		p, root = strings.ToLower(p), strings.ToLower(root)
	}
	return p == root || strings.HasPrefix(p, strings.TrimRight(root, string(filepath.Separator))+string(filepath.Separator))
}
