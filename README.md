<p align="center">
  <img src="assets/hero.svg" alt="yubiguard: WireGuard private key generated on a YubiKey 5 NFC, never exported, touch to connect" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/YubiKey_5_NFC-firmware_5.7%2B-4ADE80?style=for-the-badge&logo=yubico&logoColor=white" alt="YubiKey 5 NFC firmware 5.7+">
  <img src="https://img.shields.io/badge/private_key-on__card__only-22D3EE?style=for-the-badge&logo=keybase&logoColor=white" alt="private key on card only">
  <img src="https://img.shields.io/badge/secrets-ML--KEM--768-A78BFA?style=for-the-badge&logo=openid&logoColor=white" alt="ML-KEM-768">
  <img src="https://img.shields.io/badge/integrity-sphincs-F59E0B?style=for-the-badge&logo=sonarqube&logoColor=white" alt="sphincs integrity">
  <img src="https://img.shields.io/badge/protocol-100%25_standard_WireGuard-B91C1C?style=for-the-badge&logo=wireguard&logoColor=white" alt="100% standard WireGuard">
</p>

<h1 align="center">yubiguard-go</h1>
<p align="center"><strong>Your WireGuard private key never existed on your computer.</strong><br>
Generated on the YubiKey. Kept on the YubiKey. Used on the YubiKey. One touch to connect.</p>

<p align="center">
  <a href="#-what-is-this"><kbd>What is this</kbd></a> ·
  <a href="#-quickstart"><kbd>Quickstart</kbd></a> ·
  <a href="#-how-it-works"><kbd>How it works</kbd></a> ·
  <a href="#-honest-limits"><kbd>Honest limits</kbd></a> ·
  <a href="ARCHITECTURE.md"><kbd>ARCHITECTURE.md</kbd></a> ·
  <a href="AGENTS.md"><kbd>AGENTS.md</kbd></a>
</p>

---

> [!IMPORTANT]
> **Not yet verified on real hardware.** No YubiKey was available while this was
> built. Run the hardware test in [Honest limits](#-honest-limits) before you rely on it.

> [!TIP]
> **TL;DR** — `yubiguard-go enroll -config wg0.conf` (touch the key) → add the printed
> public key on your server → `sudo yubiguard-go run -config wg0.conf` (touch the key).
> That is the whole ceremony.

## 🛡️ What is this?

**yubiguard-go** is a WireGuard **client** for Linux, macOS and Windows, written in
Go. It speaks the standard WireGuard protocol through the official `wireguard-go`
library. Your server does not change. Your protocol does not change.

What changes is where the private key lives. A normal client keeps it in a config
file. Here it is generated inside the YubiKey and stays there. There is no command
that can read it out.

<table>
<tr>
<td width="34%" align="center">

### 🔐 Identity
The X25519 key is generated on the YubiKey. Every handshake is computed on the
card and needs your touch.

</td>
<td width="33%" align="center">

### 🧊 Secrets
Optional preshared keys are sealed with ML-KEM-768. Opening them needs the card.

</td>
<td width="33%" align="center">

### ✅ Integrity
The sealed store is signed with a hash-based signature scheme (`sphincs`).

</td>
</tr>
</table>

## ⚡ Quickstart

```bash
git clone <this-repo> yubiguard-go && cd yubiguard-go
make                                   # patch upstream, build, test

# 1. Your usual client config, with a placeholder key line.
#    Keep Address, DNS, MTU and the [Peer] section as they are.
yubiguard-go enroll -config wg0.conf      # generates the key ON the YubiKey, touch once
yubiguard-go seal   -config wg0.conf      # only if the file holds a plaintext preshared key

# → prints: PublicKey: hH5...        add this as a peer on your server

sudo yubiguard-go run -config wg0.conf     # touch the key when a handshake needs it
```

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
    A[🖱️ yubiguard-go run] --> B[📇 Open YubiKey<br/>check public key]
    B --> C{wg.conf valid?<br/>signature OK?}
    C --> D[(create TUN)]
    D --> E[🌱 wireguard-go<br/>upstream, unmodified protocol]
    E --> F{Every handshake<br/>🔑 touch}
    F --> G[(🔒 Key exchange<br/>computed on YubiKey)]
    G --> H[🌍 Stock WireGuard server]
    style F stroke:#4ade80,stroke-width:2px
    style G stroke:#22d3ee,stroke-width:2px
    style H stroke:#a78bfa,stroke-width:2px
```

- **The key never leaves the card.** The YubiKey 5 NFC with firmware 5.7 or later can
  generate an X25519 key and compute the key exchange internally. `yubiguard-go` gives
  that ability to `wireguard-go` through one small patch.
- **One patch, nothing copied.** `patches/` holds a single diff of a few dozen lines.
  `make` applies it to the upstream library at build time.
- **`wg.conf` stays yours.** Only the `PrivateKey` value is replaced by a visible
  reference. Stock `wg` tools reject the file instead of connecting with a wrong key.

## 🧰 Under the hood

```
cmd/yubiguard-go/   entry point: enroll · seal · run · version
internal/config/   wg.conf parsing and rewriting
internal/yubikey/  PIV X25519 key: generate on card, key exchange on card
internal/store/    ML-KEM-768 sealed store, sphincs signature
internal/tunnel/   TUN device, addresses, routes, DNS
patches/           the single patch applied to upstream at build time
```

```bash
make          # patch upstream, build, test
make check    # gofmt · go vet · go mod tidy -diff
make race     # the suite under the race detector
```

## ⚠️ Honest limits

- **Touch, often.** WireGuard starts a new handshake every two minutes while traffic
  flows. Each one needs a touch. This is deliberate: it is what proves you are there.
- **No key backup.** The key exists once. Lose the card and you enroll a new one.
- **Not quantum-safe on its own.** WireGuard's handshake uses X25519. To protect
  recorded traffic against future attacks, use a preshared key, on the server too.
- **Hardware test.** The card's X25519 behaviour is not documented publicly. Check it:

  ```bash
  go test -tags yubikey -run TestHardware -v ./internal/yubikey   # touch when asked
  ```
- **Only Linux is tested.** The whole program builds for Windows. macOS and
  FreeBSD code is written against the `wg-quick` scripts but was not compiled:
  that build needs a toolchain for those systems.

## 📄 License

Bundled dependencies keep their licenses: `wireguard-go` (MIT), `piv-go`
(Apache-2.0), `netlink` (Apache-2.0), `sphincs` (BSD-3-Clause).

---

<p align="center"><sub>Built with a gopher, a key and an unreasonable dislike of private keys on disk.</sub></p>
