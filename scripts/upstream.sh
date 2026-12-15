#!/bin/sh
# Rebuilds third_party/wireguard from the pinned upstream commit and the one patch.
#
#   scripts/upstream.sh gen    rewrite third_party/wireguard in place
#   scripts/upstream.sh check  fail when the committed copy differs from a fresh build
set -eu

upstream=golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee
patch_file=patches/wireguard-go-static-key-dh.patch
target=third_party/wireguard
packages='LICENSE conn device ipc ratelimiter replay rwcancel tai64n tun'

gen() {
	src=$(go mod download -json "$upstream" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')
	rm -rf "$1"
	mkdir -p "$1"
	for pkg in $packages; do cp -R "$src/$pkg" "$1/"; done
	chmod -R u+w "$1"
	patch_file=$PWD/$patch_file
	(cd "$1" && patch -p1 <"$patch_file")
	find "$1" -name '*_test.go' -delete
	rm -rf "$1/tun/netstack"
	# The copy is part of this module, so every import of the upstream path names this module.
	find "$1" -name '*.go' -exec sed -i 's#golang\.zx2c4\.com/wireguard#paepcke.de/yubiguard/third_party/wireguard#g' {} +
}

case "${1:-}" in
gen) gen "$target" ;;
check)
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	gen "$tmp/wireguard"
	diff -r "$target" "$tmp/wireguard"
	;;
*)
	echo "usage: $0 gen|check" >&2
	exit 1
	;;
esac
