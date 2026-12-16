#!/usr/bin/env bash
# Package release archives from the cross-built binaries in dist/.
#
#   scripts/package.sh VERSION       (run after `make cross`)
#
# Writes into release/:
#   coffer_<VERSION>_<os>_<arch>.tar.gz   (linux, darwin)
#   coffer_<VERSION>_windows_<arch>.zip
#   coffer-server_<VERSION>_linux_<arch>.tar.gz   (only once cmd/coffer-server exists)
#   SHA256SUMS
#
# Each client archive holds the binary, the installer for that OS, the
# matching setup guide and the security notes; the windows/amd64 zip also
# holds the desktop app (coffer-desktop.exe), Microsoft's WebView2Loader.dll
# (hash-checked against the value the app pins) and the DLL's licence. Archives are reproducible:
# fixed file order, owner and timestamp (the commit time).
set -euo pipefail

version=${1:?usage: scripts/package.sh VERSION}
# The version names files and archive members: one word of [A-Za-z0-9._+-].
if ! [[ $version =~ ^[A-Za-z0-9._+-]+$ ]]; then
	echo "package.sh: bad version: $version" >&2
	exit 1
fi

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=release
rm -rf "$out" && mkdir -p "$out"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

epoch=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH=$epoch

tarball() { # dir name
	tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
		-C "$stage" -czf "$out/$2.tar.gz" "$1"
}
zipball() { # dir name
	(cd "$stage" && find "$1" -exec touch -d "@$epoch" {} + &&
		find "$1" -type f | LC_ALL=C sort | zip -q -X -@ "$root/$out/$2.zip")
}

# The WebView2 loader shipped with the desktop app: exactly the file the app
# pins (LoaderSHA256 in internal/desktop/webview2/loader.go); the app refuses
# any other, so a mismatch fails here, before an archive is made.
loader=third_party/webview2/x64/WebView2Loader.dll
want=$(tr -d '\r' < internal/desktop/webview2/loader.go |
	sed -n 's/^const LoaderSHA256 = "\([0-9a-f]\{64\}\)"$/\1/p')
if [ -z "$want" ]; then
	echo "package.sh: no LoaderSHA256 in internal/desktop/webview2/loader.go" >&2
	exit 1
fi
got=$(sha256sum "$loader" | cut -d' ' -f1)
if [ "$got" != "$want" ]; then
	echo "package.sh: $loader has SHA-256 $got, the app pins $want" >&2
	exit 1
fi

# The CLI binary of each platform (dist/ also holds coffer-server-* and
# coffer-desktop-*, which are not platforms of their own).
for bin in dist/coffer-windows-* dist/coffer-linux-* dist/coffer-darwin-*; do
	[ -e "$bin" ] || { echo "package.sh: no $bin (run make cross first)" >&2; exit 1; }
	base=$(basename "$bin")          # coffer-<os>-<arch>[.exe]
	plat=${base#coffer-}; plat=${plat%.exe}
	os=${plat%-*}; arch=${plat#*-}
	name="coffer_${version}_${os}_${arch}"
	dir="$stage/$name"
	mkdir -p "$dir"
	case $os in
	windows)
		install -m 0755 "$bin" "$dir/coffer.exe"
		install -m 0644 scripts/install.ps1 "$dir/"
		# The desktop app: windows/amd64 only, with Microsoft's loader DLL
		# (unchanged, never re-signed) and its licence.
		if [ "$arch" = amd64 ]; then
			install -m 0755 dist/coffer-desktop-windows-amd64.exe "$dir/coffer-desktop.exe"
			install -m 0644 "$loader" "$dir/WebView2Loader.dll"
			install -m 0644 third_party/webview2/LICENSE.txt "$dir/WebView2Loader-LICENSE.txt"
			install -m 0644 third_party/webview2/NOTICE.txt "$dir/WebView2Loader-NOTICE.txt"
		fi
		;;
	*)
		install -m 0755 "$bin" "$dir/coffer"
		install -m 0755 scripts/install.sh "$dir/"
		;;
	esac
	guide=$os; [ "$os" = darwin ] && guide=macos
	install -m 0644 "docs/setup/$guide.md" "$dir/SETUP.md"
	install -m 0644 docs/security/known-limitations.md "$dir/KNOWN-LIMITATIONS.md"
	if [ "$os" = windows ]; then zipball "$name" "$name"; else tarball "$name" "$name"; fi
	echo "packaged $name"
done

# The team server, once it exists on this branch: Linux only (it is deployed
# on a server), with its deploy files if the tree has them.
if [ -d cmd/coffer-server ]; then
	for arch in amd64 arm64; do
		name="coffer-server_${version}_linux_${arch}"
		dir="$stage/$name"
		mkdir -p "$dir"
		CGO_ENABLED=0 GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local GOOS=linux GOARCH=$arch \
			go build -trimpath -ldflags "-X main.Version=$version" -o "$dir/coffer-server" ./cmd/coffer-server
		if [ -d deploy ]; then cp -R deploy/. "$dir/"; fi
		tarball "$name" "$name"
		echo "packaged $name"
	done
fi

(cd "$out" && sha256sum -- * | LC_ALL=C sort -k2 > SHA256SUMS)
cat "$out/SHA256SUMS"
