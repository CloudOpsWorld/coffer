#!/bin/sh
# Install coffer from an unpacked release archive (Linux, macOS).
#
#   ./install.sh                 installs into ~/.local/bin
#   ./install.sh --prefix DIR    installs into DIR (e.g. /usr/local/bin, with sudo)
#
# Check the archive before unpacking it:
#   sha256sum -c SHA256SUMS --ignore-missing      (Linux)
#   shasum -a 256 -c SHA256SUMS --ignore-missing  (macOS)
set -eu

prefix="${HOME}/.local/bin"
while [ $# -gt 0 ]; do
	case $1 in
	--prefix) [ $# -ge 2 ] || { echo "install.sh: --prefix needs a directory" >&2; exit 2; }
		prefix=$2; shift 2 ;;
	-h|--help) sed -n '2,9p' "$0"; exit 0 ;;
	*) echo "install.sh: unknown argument: $1" >&2; exit 2 ;;
	esac
done

here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/coffer" ] || { echo "install.sh: run it from the unpacked archive (no ./coffer here)" >&2; exit 1; }

mkdir -p "$prefix"
# Install to a temporary name, then rename: a running coffer is never left
# with a half-written binary.
tmp="$prefix/.coffer.install.$$"
cp "$here/coffer" "$tmp"
chmod 0755 "$tmp"
mv -f "$tmp" "$prefix/coffer"
echo "installed: $prefix/coffer ($("$prefix/coffer" version 2>/dev/null || echo "version unknown"))"

case ":$PATH:" in
*":$prefix:"*) ;;
*) echo "note: $prefix is not on your PATH; add it to your shell profile." ;;
esac
echo "next: read SETUP.md (in this folder) for the one-time device setup."
