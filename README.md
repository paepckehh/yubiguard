<p align="center">
  <img src="assets/hero.svg" alt="yubiguard: WireGuard private key derived from a YubiKey 5 NFC, never written to disk, one touch per session" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/YubiKey_5_NFC-firmware_5.7%2B-4ADE80?style=for-the-badge&logo=yubico&logoColor=white" alt="YubiKey 5 NFC firmware 5.7+">
  <img src="https://img.shields.io/badge/private_key-in__memory__only-22D3EE?style=for-the-badge&logo=keybase&logoColor=white" alt="private key in memory only">
  <img src="https://img.shields.io/badge/secrets-ML--KEM--768-A78BFA?style=for-the-badge&logo=openid&logoColor=white" alt="ML-KEM-768">
  <img src="https://img.shields.io/badge/integrity-sphincs-F59E0B?style=for-the-badge&logo=sonarqube&logoColor=white" alt="sphincs integrity">
  <img src="https://img.shields.io/badge/protocol-100%25_standard_WireGuard-B91C1C?style=for-the-badge&logo=wireguard&logoColor=white" alt="100% standard WireGuard">
</p>

<h1 align="center">yubiguard</h1>
<p align="center"><strong>Your WireGuard private key is never written to disk.</strong><br>
Derived from a key on the YubiKey. Unlocked with one touch. Kept in memory only.</p>

<p align="center">
  <a href="#-what-is-this"><kbd>What is this</kbd></a> ·
  <a href="#-screenshots"><kbd>Screenshots</kbd></a> ·
  <a href="#-quickstart"><kbd>Quickstart</kbd></a> ·
  <a href="#-how-it-works"><kbd>How it works</kbd></a> ·
  <a href="#-honest-limits"><kbd>Honest limits</kbd></a> ·
  <a href="ARCHITECTURE.md"><kbd>ARCHITECTURE.md</kbd></a> ·
  <a href="AGENTS.md"><kbd>AGENTS.md</kbd></a>
</p>

---

> [!WARNING]
> **Evaluation / beta — internal test lab only.** This project is actively in
> development and is **not** ready for stable public use. The library API and
> configuration file format are **not stable** and may change without notice.
> API and configuration stability freeze for a public stable release is planned
> for **mid-March 2027**.

---

> [!TIP]
> **TL;DR** — `yubiguard enroll -config wg0.conf` (touch the key twice) → add the printed
> public key on your server → `sudo yubiguard run -config wg0.conf` (touch the key once).
> That is the whole ceremony.

## 🛡️ What is this?

**yubiguard** is a WireGuard **client** for Linux, macOS and Windows, written in
Go. It speaks the standard WireGuard protocol through the official `wireguard-go`
library. Your server does not change. Your protocol does not change.

What changes is where the private key lives. A normal client keeps it in a config
file. Here it is derived from a key inside the YubiKey and exists only in the
memory of a running tunnel. One touch starts a session. Nothing is written to disk.

**Project goal:** (a) provide a functional, production-ready, cross-platform secure
WireGuard client with a minimal change diff against upstream, and (b) once the
project succeeds, pursue upstream API support.

<table>
<tr>
<td width="34%" align="center">

### 🔐 Identity
The interface key is derived from a key on the YubiKey. One touch at start unlocks
it for the session; later handshakes need no touch.

</td>
<td width="33%" align="center">

### 🧊 Secrets
Optional preshared keys are sealed with hybrid encryption. ML-KEM-768
establishes the key, AES-256-GCM encrypts the secrets with it. Opening them
needs the card.

</td>
<td width="33%" align="center">

### ✅ Integrity
The sealed store is signed with a hash-based signature scheme (`sphincs`).

</td>
</tr>
</table>

## 📸 Screenshots

The successful path with the YubiKey in the slot. The config keeps its normal shape;
only the `PrivateKey` value changes to a reference to the card:

<img src="assets/screenshots/terminal-run.png" alt="Terminal showing yubiguard asking for one touch, reporting the tunnel is up, then the yubiguard interface with address 10.9.0.2 and a successful ping through it" width="100%">

One touch unlocks the interface key for the session. The device is up with the
address from the config, traffic routes through it, and the card is not needed
again until the next start.

Without a card, `run` stops before anything is unlocked:

<img src="assets/screenshots/terminal-no-yubikey.png" alt="Terminal showing wg0.conf with the YubiKey reference and yubiguard run stopping with the message no YubiKey found" width="100%">

<img src="assets/screenshots/terminal-usage.png" alt="Terminal showing the version v0.2.8 and the usage text of yubiguard" width="100%">

## ⚡ Quickstart

```bash
git clone https://github.com/paepckehh/yubiguard && cd yubiguard
make                            

# 1. Your usual client config, with a placeholder key line.
#    Keep Address, DNS, MTU and the [Peer] section as they are.
yubiguard enroll -config wg0.conf      # derives the key FROM the YubiKey, touch twice
yubiguard seal   -config wg0.conf      # only if the file holds a plaintext preshared key

# → prints: PublicKey: hH5...        add this as a peer on your server

sudo yubiguard run -config wg0.conf     # touch the key once per session
```

Several YubiKeys may be plugged in at the same time. The commands list them and
use the one whose key the config names; `enroll` asks which one to use.

The config file keeps its normal shape. One line changes:

```ini
[Interface]
PrivateKey = YUBIGUARD-ON-YUBIKEY-PIV-X25519:zUt8...   # was the real key, now a reference
Address = 10.9.0.2/32
DNS = 10.9.0.1

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
PresharedKey = YUBIGUARD-SEALED-MLKEM768              # optional, sealed into wg0.conf.secrets
```

## 🧬 How it works

```mermaid
graph LR
    A[🖱️ yubiguard run] --> B[📇 Open YubiKey<br/>check public key]
    B --> C{wg.conf valid?<br/>signature OK?}
    C --> D[(create TUN)]
    D --> E[🌱 wireguard-go<br/>upstream, unmodified protocol]
    E --> F[🔑 session key<br/>in memory, one touch]
    F --> G[(🔒 Key exchange<br/>computed on YubiKey)]
    G --> H[🌍 Stock WireGuard server]
    style F stroke:#4ade80,stroke-width:2px
    style G stroke:#22d3ee,stroke-width:2px
    style H stroke:#a78bfa,stroke-width:2px
```

- **The key never touches disk.** The YubiKey 5 NFC with firmware 5.7 or later holds
  an X25519 key that never leaves it. One touch derives the WireGuard key from it,
  and the key lives only in the memory of the running tunnel. `yubiguard` hands
  it to `wireguard-go` through one small patch.
- **Upstream plus one patch, kept in the repository.** `third_party/wireguard` is
  the pinned upstream commit with a single diff of a few dozen lines applied.
  It is part of the repository, so `go run` needs no build step.
- **`wg.conf` stays yours.** Only the `PrivateKey` value is replaced by a visible
  reference. Stock `wg` tools reject the file instead of connecting with a wrong key.

## 🧰 Under the hood

```
cmd/yubiguard/   entry point: enroll · seal · run · version
internal/config/   wg.conf parsing and rewriting
internal/yubikey/  PIV X25519 key on the card: one touch unlocks the session key
internal/store/    ML-KEM-768 sealed store, sphincs signature
internal/tunnel/   TUN device, addresses, routes, DNS
internal/version/  version string shown at start-up
third_party/wireguard/   upstream wireguard-go at the pinned commit, plus the one patch
patches/           that patch, the record of every change to upstream
scripts/           rebuilds third_party/wireguard from upstream and the patch
```

```bash
make          # build, test
make check    # gofmt · go vet · go mod tidy -diff · upstream copy unchanged · release tag in version.go
make race     # the suite under the race detector
```

The program also runs straight from a clone, with no build step:

```bash
go run paepcke.de/yubiguard/cmd/yubiguard        # from a clone
```

It needs nothing beyond the module itself: no vendor directory and no `make`
step. A test in `cmd/yubiguard` checks the `@latest` form against a local module
proxy, so this cannot break silently.

## ⚠️ Honest limits

- **The key is in memory while the tunnel runs.** One touch starts a session. Anything
  that reads the memory of the running program, or gets you to touch the key for a
  session it started, has the key for good.
- **No key backup.** The key exists once. Lose the card and you enroll a new one.
- **Not quantum-safe on its own.** WireGuard's handshake uses X25519. To protect
  recorded traffic against future attacks, use a preshared key, on the server too.
- **Verified on a YubiKey 5 NFC.** Current firmware was tested. The card's X25519
  behaviour on other firmware versions is not documented publicly; check them:

  ```bash
  go test -tags yubikey -run TestHardware -v ./internal/yubikey   # touch when asked
  ```
- **Only Linux is tested.** The whole program builds for Windows. macOS and
  FreeBSD code is written against the `wg-quick` scripts but was not compiled:
  that build needs a toolchain for those systems.

## 📄 License

Bundled dependencies keep their licenses: `wireguard-go` (MIT, its license is in
`third_party/wireguard`), `pcscid`
(MIT), `netlink` (Apache-2.0), `sphincs` (BSD-3-Clause).

---

<p align="center"><sub>Built with a gopher, a key and an unreasonable dislike of private keys on disk.</sub></p>
