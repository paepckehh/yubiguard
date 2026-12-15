# AGENTS.md

Before any Go coding, review, debugging, troubleshooting, or setup task, load the
`samber/cc-skills-golang@golang-how-to` skill first. It routes to whichever other Go
skills the task needs. Load `ponytail` as well and keep the change minimal.

## What this project is

`yubiguard` is a WireGuard **client**. The private key is derived from a key on a
YubiKey 5 NFC. One touch unlocks it for a session. It is never written to disk.
Design and rationale: `ARCHITECTURE.md`.

## Project goal: it runs from the repository alone

Everything `yubiguard` needs is inside this repository. The program builds and runs
with nothing but Go:

```
go run paepcke.de/yubiguard/cmd/yubiguard@latest
```

That command downloads the module and builds exactly what a module proxy serves.
It does not use a `vendor/` directory, a `replace` directive or a `Makefile` step,
so nothing may depend on any of them. `cmd/yubiguard/gorun_test.go` proves it: the
test serves the working tree from a local file proxy and runs the `@version` form
the way a user does.

## Rules that must never be broken

- Never change the WireGuard protocol. Every handshake and data packet comes from
  upstream `golang.zx2c4.com/wireguard`.
- Never add code that writes the private key, a card seed, a preshared key or a PIN
  to disk, or prints or logs them.
- Import upstream modules. Do not copy upstream code. The only exception is
  `third_party/wireguard`: it is the pinned upstream commit plus the single patch
  in `patches/`, kept in the repository because a build from a module proxy cannot
  apply a patch. Never edit it by hand, change the patch, or add a second patch.
- Use an existing library before writing new code.

## The upstream copy

`third_party/wireguard` is not written by hand. `scripts/upstream.sh` builds it from
the upstream commit named in the script and `patches/wireguard-go-static-key-dh.patch`,
then removes the upstream tests and rewrites every import path to this module. The
copy stays exactly as large as the patch needs: the packages the handshake uses.

```
make upstream   # rewrite the copy, only after moving the script to a new commit
make check     # fails when the copy differs from a fresh build
```

## Build

Build and test go through `make`:

```
go run paepcke.de/yubiguard/cmd/yubiguard@latest   # the supported way to run it
make            # build, test
make check      # gofmt, go vet, go mod tidy -diff, upstream copy unchanged, release tag in version.go
make race       # tests under the race detector (needs cgo)
make cross      # darwin, windows, freebsd builds
```

`vendor/` is an optional build artifact of `make vendor` and is never committed.

## Release

`.github/workflows/release.yml` publishes on every `v*` tag. GoReleaser builds
Linux amd64 and Windows amd64/arm64 on ubuntu-24.04. Linux arm64 is built on
ubuntu-24.04-arm and appended to the same release. Nothing in the build needs
cgo: the card is reached through the local `pcscd` daemon.

Every new release tag also goes into `internal/version/version.go`, in the same commit
that the tag points to: a build without `-ldflags`, such as `go run ...@latest`, shows
that value instead of the tag the linker would set. Never cut a tag alone. `make check`
fails when the newest tag is not the release tag of its own commit, so it goes green
only after the tag of the new release exists.

```
edit internal/version/version.go to the new tag   # then commit it
git tag v0.2.17                                 # on the commit that has the bump
make check                                     # green only once the tag exists
git push origin main v0.2.17
```

## Tests

- Every test and build must finish. Always pass `-timeout` to `go test`.
- Independent tests call `t.Parallel()`.
- Tests that need a real YubiKey are behind the `yubikey` build tag and never run in
  the default suite.
