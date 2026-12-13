# AGENTS.md

Before any Go coding, review, debugging, troubleshooting, or setup task, load the
`samber/cc-skills-golang@golang-how-to` skill first. It routes to whichever other Go
skills the task needs. Load `ponytail` as well and keep the change minimal.

## What this project is

`yubiguard` is a WireGuard **client**. The private key is derived from a key on a
YubiKey 5 NFC. One touch unlocks it for a session. It is never written to disk.
Design and rationale: `ARCHITECTURE.md`.

## Rules that must never be broken

- Never change the WireGuard protocol. Every handshake and data packet comes from
  upstream `golang.zx2c4.com/wireguard`.
- Never add code that writes the private key, a card seed, a preshared key or a PIN
  to disk, or prints or logs them.
- Import upstream modules. Do not copy upstream code. The only permitted change is
  the single patch in `patches/`, and it stays as small as possible.
- Use an existing library before writing new code.

## Build

The upstream patch must be applied before anything compiles, so build and test go
through `make`:

```
make            # vendor + patch, build, test
make check      # gofmt, go vet, go mod tidy -diff
make race       # tests under the race detector
make cross      # darwin, windows, freebsd builds
```

After changing a Go import, run `make vendor` again so `vendor/` matches `go.mod`.
`vendor/` is never committed.

## Release

`.github/workflows/release.yml` publishes on every `v*` tag. GoReleaser builds
Linux amd64 and Windows amd64/arm64 on ubuntu-24.04. Linux arm64 is built on
ubuntu-24.04-arm and appended to the same release, because piv-go needs cgo and
a cross toolchain for it would be fragile. macOS and FreeBSD are not released
until they are known to compile.

## Tests

- Every test and build must finish. Always pass `-timeout` to `go test`.
- Independent tests call `t.Parallel()`.
- Tests that need a real YubiKey are behind the `yubikey` build tag and never run in
  the default suite.
