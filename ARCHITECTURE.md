<p align="center">
  <img src="assets/hero-architecture.svg" alt="yubiguard architecture: the X25519 key stays on the YubiKey, one touch puts a session key in RAM, cmd and internal packages drive the imported wireguard-go library through a single patch, and a stock WireGuard server sees only the standard protocol" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/YubiKey_5_NFC-firmware_5.7%2B-4ADE80?style=for-the-badge&logo=yubico&logoColor=white" alt="YubiKey 5 NFC firmware 5.7+">
  <img src="https://img.shields.io/badge/private_key-in__memory__only-22D3EE?style=for-the-badge&logo=keybase&logoColor=white" alt="private key in memory only">
  <img src="https://img.shields.io/badge/secrets-ML--KEM--768-A78BFA?style=for-the-badge&logo=openid&logoColor=white" alt="ML-KEM-768">
  <img src="https://img.shields.io/badge/integrity-sphincs-F59E0B?style=for-the-badge&logo=sonarqube&logoColor=white" alt="sphincs integrity">
  <img src="https://img.shields.io/badge/protocol-100%25_standard_WireGuard-B91C1C?style=for-the-badge&logo=wireguard&logoColor=white" alt="100% standard WireGuard">
</p>

<h1 align="center">yubiguard · architecture</h1>

<p align="center">
  <strong>A WireGuard client whose private key is derived from a YubiKey and never written to disk.</strong><br>
  One touch unlocks it for a session. The WireGuard protocol is untouched.
</p>

<p align="center">
  <a href="#-design-goals"><kbd>Goals</kbd></a> ·
  <a href="#-system-overview"><kbd>Overview</kbd></a> ·
  <a href="#-lifecycle"><kbd>Lifecycle</kbd></a> ·
  <a href="#-key-derivation"><kbd>Key derivation</kbd></a> ·
  <a href="#-threat-model"><kbd>Threat model</kbd></a> ·
  <a href="#-components"><kbd>Components</kbd></a> ·
  <a href="#-platform-support"><kbd>Platforms</kbd></a> ·
  <a href="README.md"><kbd>README</kbd></a>
</p>

> [!NOTE]
> Module path: `paepcke.de/yubiguard`. The document describes the design as
> implemented and verified on a YubiKey 5 NFC with current firmware. Other
> firmware versions and cards need the hardware test before they can be relied on.
> The short version lives in [README.md](README.md).

## 📑 Table of contents

- [Design goals](#-design-goals)
- [System overview](#-system-overview)
- [Lifecycle](#-lifecycle)
  - [Enroll](#enroll)
  - [Seal](#seal)
  - [Run](#run)
- [Key derivation](#-key-derivation)
- [Options evaluated](#-options-evaluated)
- [Protocol integration](#-protocol-integration)
- [Config format](#-config-format)
- [Sealed store](#-sealed-store)
- [Threat model](#-threat-model)
- [Components](#-components)
- [Platform support](#-platform-support)
- [Tests](#-tests)
- [Known limits](#-known-limits)
- [To confirm on other firmware](#-to-confirm-on-other-firmware)

## 🎯 Design goals

| # | Goal | How it is met |
| --- | --- | --- |
| 1 | 100% compatible with a stock Linux WireGuard server | Upstream `golang.zx2c4.com/wireguard` builds every handshake and data packet. No protocol byte is changed. |
| 2 | Import upstream modules wherever possible | Every dependency but the one patch is imported unchanged. |
| 3 | Carry upstream only where a patch leaves no other way | One patch file of a few dozen lines adds a hook for the private key. Its result lives in `third_party/wireguard`. |
| 8 | Run from the repository alone, with no build step | `go run paepcke.de/yubiguard/cmd/yubiguard@latest` builds exactly what the module proxy serves. Everything it needs is committed. |
| 4 | Private key derived from the YubiKey, never written to disk | The card holds an X25519 key that never leaves it. One touch per session derives the interface key from it. The key lives only in the memory of the running tunnel. |
| 5 | Post-quantum storage | Hybrid ML-KEM-768 and AES-256-GCM for secrets that must exist off the card, `paepcke.de/sphincs` for integrity. |
| 6 | `wg.conf` stays backward compatible | Only the `PrivateKey` value is replaced by a visible reference. |
| 7 | Cross-platform, real TUN device | Linux first, macOS and Windows supported, BSD optional. |

## 🧭 System overview

The program sits between an ordinary `wg.conf` file, a YubiKey, and the upstream
WireGuard implementation. The server and the protocol stay stock.

```mermaid
flowchart LR
    U[User] -->|one touch| Y[YubiKey 5 NFC<br/>PIV slot 9d<br/>X25519 key]
    Y -->|ECDH + HKDF-SHA3-256| S[Session key<br/>RAM only]
    C[wg0.conf<br/>card reference] --> R[yubiguard run]
    S --> R
    R --> T[TUN device]
    T --> W[wireguard-go<br/>upstream plus one patch]
    W -->|standard WireGuard UDP| V[Stock WireGuard server]
    R -.->|applies| N[addresses, routes, DNS]
    style S stroke:#4ade80,stroke-width:2px
    style Y stroke:#22d3ee,stroke-width:2px
    style V stroke:#a78bfa,stroke-width:2px
```

- **The key never touches disk.** The YubiKey 5 NFC with firmware 5.7 or later
  holds an X25519 key in PIV slot `9d`. One touch derives the WireGuard key from
  it, and the key lives only in the memory of the running tunnel.
- **Upstream plus one patch, kept in the repository.** `patches/` holds a single
  diff of a few dozen lines. `third_party/wireguard` is the upstream library with
  that patch applied, committed so that a build from a module proxy needs no
  build step.
- **`wg.conf` stays yours.** Only the `PrivateKey` value is replaced by a visible
  reference. Stock `wg` tools reject the file instead of connecting with a wrong
  key.
- **One touch per session.** No later handshake needs the card, including the
  rekey after 120 seconds of traffic.

## 🔄 Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Enroll
    Enroll --> Ready: config rewritten
    Ready --> Seal: optional, plaintext preshared keys
    Seal --> Ready: sealed store written
    Ready --> Running: run + one touch
    Running --> Ready: Ctrl-C, key cleared
    Running --> Running: handshakes, no touch
```

### Enroll

`yubiguard enroll` creates the card key and rewrites the config.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as yubiguard enroll
    participant Card as YubiKey PIV 9d
    participant File as wg0.conf
    User->>CLI: enroll -config wg0.conf
    CLI->>Card: open PIV application
    CLI->>Card: generate X25519 key, touch policy always
    Card-->>User: touch 1
    CLI->>Card: card key exchange
    Card-->>User: touch 2
    Card-->>CLI: shared secret
    CLI->>CLI: HKDF-SHA3-256, three seeds
    CLI->>File: replace PrivateKey with card reference
    CLI->>File: move plaintext preshared keys into sealed store
    CLI-->>User: print interface public key
```

1. Open the PIV application in the key-management slot (`9d`).
2. Generate an X25519 key on the card with touch policy "always". First touch.
3. One more card key exchange derives the interface key. Second touch. Its public
   key is the only part of the interface key that ever leaves the process.
4. Replace the `PrivateKey` line in `wg.conf` with a reference to the card.
5. Seal every plaintext preshared key into the store.
6. Print the interface public key. It must be added as a peer on the server.

Running enroll again reuses the existing key unless the `force` flag is set.

### Seal

After enroll, a plaintext preshared key in the config can be moved into the
sealed store.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as yubiguard seal
    participant Card as YubiKey
    participant File as wg0.conf
    participant Store as wg0.conf.secrets
    User->>CLI: seal -config wg0.conf
    CLI->>File: read plaintext preshared keys
    CLI->>Card: one card key exchange
    Card-->>User: one touch
    Card-->>CLI: shared secret
    CLI->>CLI: derive ML-KEM and sphincs seeds
    CLI->>Store: encrypt preshared keys and sign the record
    CLI->>File: replace each key with the sealed marker
```

One card key exchange and one touch. Each sealed line is replaced with a marker.

### Run

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as yubiguard run
    participant File as wg0.conf
    participant Card as YubiKey
    participant Store as wg0.conf.secrets
    participant TUN as TUN device
    participant WG as wireguard-go
    CLI->>File: parse and validate the card reference
    CLI->>Card: open and compare the public key
    CLI->>User: "Touch the YubiKey now"
    User->>Card: one touch
    Card-->>CLI: shared secret
    CLI->>CLI: HKDF-SHA3-256, interface key and store seeds
    opt config has sealed preshared keys
        CLI->>Store: verify signature, ML-KEM decapsulate
        Store-->>CLI: preshared keys
    end
    CLI->>TUN: create device
    CLI->>WG: hand the interface key over the patch hook
    CLI->>TUN: apply addresses, routes and DNS
    CLI-->>User: tunnel is up
    Note over CLI,WG: no further touch for the whole session
    User->>CLI: Ctrl-C or SIGTERM
    CLI->>TUN: remove routes and close the device
    CLI->>CLI: clear the interface key from memory
```

1. Parse `wg.conf`. Reject it if `PrivateKey` is not a yubiguard reference.
2. Open the card and check that its public key matches the reference.
3. Print a clear request to touch the key now. One card key exchange yields the
   interface key and, if the config has sealed preshared keys, the seeds that
   open the store. One touch for the whole session.
4. Create the TUN device and hand the interface key to the upstream device.
5. Apply addresses, routes and DNS.
6. On exit, remove addresses, routes and DNS settings, close the TUN device and
   clear the interface key from memory.

## 🔑 Key derivation

One card key exchange produces all three seeds. Nothing is stored.

```mermaid
flowchart TD
    K[Card private key<br/>never leaves PIV] --> E[Card ECDH<br/>fixed public label point]
    E --> H[HKDF-SHA3-256]
    H --> I[32-byte interface key]
    H --> M[64-byte ML-KEM-768 seed]
    H --> P[sphincs seed]
    I --> R[RAM, locked if the kernel allows it]
    M --> S[opens the sealed store]
    P --> V[verifies the store signature]
    R --> W[wireguard-go static key hook]
```

| Operation | When | Touch |
| --- | --- | --- |
| Generate key | Enroll | Yes |
| Derive the session keys | Every start of `run`, once more at enroll, and for `seal` | Yes |

- a 32-byte seed that is the WireGuard interface private key,
- a 64-byte seed for the ML-KEM-768 decapsulation key,
- a seed for the sphincs signing key.

Neither the card's private key nor the seeds are stored anywhere. The interface
key exists only in the memory of a running tunnel. The program asks the kernel to
keep that memory in RAM so that a swap file cannot write it to disk. Where the
kernel refuses, `run` prints a warning and continues.

## ⚖️ Options evaluated

### Carrying traffic

| Option | Privileges | Verdict |
| --- | --- | --- |
| Real TUN device from upstream `tun` | Root, administrator, or `CAP_NET_ADMIN` | Chosen. Carries all IP traffic. |
| In-process network stack from upstream `tun/netstack` | None | Rejected. Only serves programs that connect through it. |

### Handing the card into the WireGuard library

| Option | Verdict |
| --- | --- |
| Pass a key derived from the card with `IpcSet` | Rejected. Upstream would hold a copy of the key that this program cannot lock or clear. |
| `go:linkname` into unexported functions | Rejected. Fragile and breaks on every upstream change. |
| Small upstream patch, kept in the repository | Chosen. The key stays in a buffer that this program keeps in RAM and clears when the tunnel stops. |

Upstream holds the private key as a plain 32-byte array and calls its
Diffie-Hellman method at four places. The patch routes that call to the session
key.

### Deriving the WireGuard key from a YubiKey 5 NFC

| Option | Firmware | Key can leave the card | Verdict |
| --- | --- | --- | --- |
| PIV X25519 key, card does every key exchange | 5.7 or later | Never | Rejected. Every WireGuard handshake mixes in a fresh random value, so the card and a touch were needed for every re-key. |
| One card key exchange derives the interface key | 5.7 or later | Yes, in process memory during a session | Chosen. One touch per session. |
| OpenPGP app X25519 key | 5.2.3 or later | Never | Rejected. The card decrypts data instead of returning the key exchange result. |
| OTP app challenge-response secret | Any | Yes, and anyone holding the card can recreate it | Rejected. No PIN, no touch. |

Firmware cannot be upgraded, so this table depends on the card being on 5.7 or
later.

### Post-quantum layer

| Layer | Choice | Why |
| --- | --- | --- |
| Encryption | ML-KEM-768 and AES-256-GCM, both from the Go standard library | Hybrid encryption. ML-KEM-768 establishes the key, AES-256-GCM encrypts the secrets with it. |
| Integrity | `paepcke.de/sphincs` | It is a signature scheme. It cannot encrypt. |

The two encryption schemes form one hybrid construction. ML-KEM-768 is a key
encapsulation scheme and cannot encrypt the secrets itself. It wraps a fresh 32-byte
shared secret, and that secret is the AES-256-GCM key. Neither works alone:
without the ML-KEM shared secret there is no AES key, and without AES-GCM the
secrets are not encrypted.

This is hybrid in the sense of key encapsulation plus symmetric cipher. It is not a
key exchange that combines a classical and a post-quantum scheme. The AES key is
the ML-KEM shared secret alone, with no second key mixed in.

The interface private key is not encrypted and not stored. It is derived at
start-up and exists only in the memory of a running tunnel.

### Addresses, routes and DNS

| Platform | Addresses and routes | DNS |
| --- | --- | --- |
| Linux | `github.com/vishvananda/netlink` | `resolvconf` |
| macOS | `ifconfig` and `route` | `networksetup` |
| BSD | `ifconfig` and `route` | Not handled |
| Windows | `netsh` | `netsh` |

Linux is pure Go. The other platforms call the same system commands that
`wg-quick` calls.

## 🔌 Protocol integration

The upstream device keeps its normal handshake. The patch only replaces the
static Diffie-Hellman step.

```mermaid
flowchart LR
    P[patches/wireguard-go-static-key-dh.patch] --> V[third_party/wireguard<br/>upstream plus the patch]
    V --> B[go build]
    B --> Y[yubiguard binary]
    Y --> D[Device.SetExternalStaticKey]
    D --> H[static SharedSecret calls]
    H --> S[session key in process RAM]
    S --> C[cleared on exit]
```

The patch adds one optional function to the device's static identity and one
exported setter, `SetExternalStaticKey`. When the function is set, the four
Diffie-Hellman call sites call it instead of the device's own key field. That
keeps the interface key out of upstream and in a buffer that this program locks
and clears.

A build from a module proxy, such as `go run paepcke.de/yubiguard/cmd/yubiguard@latest`,
builds only what the module itself contains. It ignores a `vendor/` directory and
rejects a `replace` directive, so the patched library has to be part of the module.
`third_party/wireguard` is exactly that.

```mermaid
flowchart TD
    U[upstream commit<br/>pinned in scripts/upstream.sh] --> G[scripts/upstream.sh gen]
    P[patches/wireguard-go-static-key-dh.patch] --> G
    G --> T[third_party/wireguard<br/>committed]
    T --> B[go build<br/>go run at latest]
    B --> Y[yubiguard binary]
```

1. `scripts/upstream.sh gen` downloads the pinned upstream commit.
2. It applies `patches/wireguard-go-static-key-dh.patch`, drops the upstream tests
   and rewrites every import path to this module.
3. The result is committed. `make check` rebuilds it and fails when the two differ.

If upstream accepts the patch, the patch file is deleted and the copy goes away.

## 🧾 Config format

The file keeps its normal shape. One line changes.

```ini
[Interface]
PrivateKey = YUBIGUARD-ON-YUBIKEY-PIV-X25519:<base64 public key of the card>
Address = 10.9.0.2/32
DNS = 10.9.0.1
MTU = 1420

[Peer]
PublicKey = <base64>
AllowedIPs = 0.0.0.0/0, ::/0
PresharedKey = YUBIGUARD-SEALED-MLKEM768
```

```mermaid
flowchart LR
    F[wg0.conf] --> P[parse]
    P --> V{PrivateKey is a card reference?}
    V -- no --> X[reject the file]
    V -- yes --> K[bind to the card public key]
    K --> R[run]
```

- `PrivateKey` is the only changed value. It names the card and binds the file to
  one card.
- The interface public key that the server knows is derived from the card key. It
  is not in the file and it is not the public key of the card.
- `PresharedKey` with the sealed marker is optional. Without it no store is
  needed.
- The stock `wg` tool rejects the file with "Key is not the correct length or
  format". It fails closed. It never connects with a wrong key.
- Rewriting keeps file order. Untouched lines keep their position and text.
- Enroll replaces the old private key line and moves plaintext preshared keys
  into the store. The old plain values stay in the file's history, in backups
  and on the server. Remove them there by hand.

## 🔐 Sealed store

The store lives next to the config as `<config>.secrets` with mode `0600`. Its
secrets are protected by hybrid encryption: ML-KEM-768 establishes the key and
AES-256-GCM encrypts the secrets with it.

```mermaid
flowchart TD
    S[One card key exchange] --> H[HKDF-SHA3-256]
    H --> K[ML-KEM-768 seed]
    H --> G[sphincs seed]
    K --> E[ML-KEM-768 encapsulation]
    E -->|shared secret is the key| A[AES-256-GCM]
    P[JSON map: peer public key to preshared key] --> A
    A --> R[store record]
    R --> D[SHA3-512 digest]
    G --> Z[sphincs signature]
    D --> Z
    Z --> F[wg0.conf.secrets, mode 0600]
```

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 7 | Magic `YUBIGRD` |
| 7 | 1 | Version |
| 8 | 32 | Card public key |
| 40 | 1088 | ML-KEM-768 ciphertext |
| 1128 | 12 | AES-GCM nonce |
| 1140 | variable | AES-256-GCM ciphertext and tag |
| last | 41000 | sphincs signature |

- ML-KEM-768 and AES-256-GCM work as a hybrid pair. ML-KEM-768 transports a fresh
  32-byte shared secret. That secret is the AES key, and AES-GCM encrypts the
  secrets with it.
- The sealed bytes are associated data of the AES-GCM record, so a store cannot
  be moved to another card.
- The signature covers every byte before it.
- The plaintext is a JSON map from peer public key to preshared key.

## 🛡️ Threat model

### Assets

- **Interface private key.** It proves the client's identity to the server.
- **Preshared key.** It is an optional second secret shared with the server.

### Adversaries

```mermaid
flowchart LR
    A[Attacker] --> L{Laptop or wg0.conf stolen}
    L --> L1[No private key on disk]
    A --> S{Sealed store copied}
    S --> S1[ML-KEM-768 ciphertext<br/>needs card and touch]
    A --> T{Config or store altered}
    T --> T1[Integrity check fails]
    A --> O{Key used without owner}
    O --> O1[Blocked until one touch]
    A --> M{Running process memory read}
    M --> M1[Interface key exposed]
    style L1 stroke:#4ade80,stroke-width:2px
    style S1 stroke:#4ade80,stroke-width:2px
    style T1 stroke:#4ade80,stroke-width:2px
    style O1 stroke:#4ade80,stroke-width:2px
    style M1 stroke:#f87171,stroke-width:2px
```

| Adversary | What happens |
| --- | --- |
| Steals the laptop or the `wg.conf` file | Finds no private key. The file holds a reference to the card only. |
| Copies the preshared key from disk | Finds it sealed under ML-KEM-768. Opening it needs the card and a touch. |
| Alters `wg.conf` or the sealed store | The signature check fails and the program refuses to start. |
| Uses the key without the owner present | Fails until the owner touches the card once at start-up. After that the running program can use the key until it stops. |
| Reads the memory of the running tunnel | Obtains the interface key, and keeps it after the tunnel stops. |
| Guesses the PIN | The card has a limited retry counter. A blocked PIN is unblocked with the PUK. |

### What is not protected

- **WireGuard traffic against a future break of X25519.** The handshake itself
  uses X25519. A 32-byte preshared key closes this gap, because WireGuard mixes
  it into its key derivation with hash-based functions. The server must then
  hold the same preshared key. That is a standard server feature, not a protocol
  change.
- **Loss of the card.** No key backup exists, by design. Enroll a new key and add
  its public key on the server.

### Cost of the touch

One touch at every start of `run`. No handshake needs the card again. Upstream
starts a new handshake after 120 seconds of traffic (`RekeyAfterTime`) and the
user is not asked for anything.

## 🧩 Components

```text
cmd/yubiguard/       entry point: subcommands enroll, seal, run, version
internal/config/     wg.conf parsing and rewriting
internal/yubikey/    PIV X25519 key: generate on card, key exchange on card
internal/store/      ML-KEM-768 sealed store, sphincs signature
internal/tunnel/     TUN device, addresses, routes, DNS, upstream device
internal/version/    version string shown at start-up
third_party/wireguard/   upstream library at the pinned commit, plus the one patch
patches/             the single patch, the record of every change to upstream
scripts/             rebuilds the copy from upstream and the patch
```

```mermaid
flowchart TD
    CMD[cmd/yubiguard] --> CFG[internal/config]
    CMD --> YK[internal/yubikey]
    CMD --> ST[internal/store]
    CMD --> TN[internal/tunnel]
    CMD --> VER[internal/version]
    YK --> ST
    TN --> YK
    ST --> SP[paepcke.de/sphincs]
    ST --> MK[ML-KEM-768 from the standard library]
    TN --> WG[third_party/wireguard<br/>upstream plus one patch]
    TN --> NL[github.com/vishvananda/netlink on Linux]
```

Dependencies: upstream `wireguard-go` in `third_party/wireguard`, `paepcke.de/pcscid`,
`paepcke.de/sphincs`, `github.com/vishvananda/netlink`, `golang.org/x/term`.

## 🌍 Platform support

```mermaid
flowchart LR
    O[One Go codebase] --> L["Linux<br/>netlink + resolvconf"]
    O --> M["macOS<br/>ifconfig, route, networksetup"]
    O --> W["Windows<br/>netsh + Wintun"]
    O --> B["BSD<br/>ifconfig + route"]
    style L stroke:#4ade80,stroke-width:2px
```

| Platform | TUN device | Addresses, routes, DNS | Status |
| --- | --- | --- | --- |
| Linux | Yes | Yes | Built and unit tested. |
| Windows | Yes, needs Wintun | Yes | Builds from any machine. Not run. |
| macOS | Yes | Yes | Builds without cgo, since the card is reached through `pcscd`. Not run. |
| BSD | Yes | Addresses and routes only | Optional. Not compiled. The session key cannot be locked in RAM there. |

The card is reached through PC/SC. The client speaks to the local `pcscd`
over its socket itself, so the build needs neither cgo nor `libpcsclite`. The
`pcscd` daemon has to be running where the key is used.

## 🧪 Tests

```mermaid
flowchart LR
    T[Test suite] --> C[config: parse, rewrite, order preserved]
    T --> S[store: seal, open, wrong card, tampering]
    T --> K[yubikey: software stand-in against Go X25519]
    T --> H[handshake: two devices through the session key]
    T --> W[hardware test behind the yubikey build tag]
```

| Area | Test |
| --- | --- |
| Config | Parse, rewrite, order preserved, malformed lines rejected |
| Store | Seal and open, wrong card rejected, tampering detected, signature required |
| Card | Software stand-in checked against Go's X25519; one card key exchange per session; real card test behind the `yubikey` build tag |
| Handshake | Two upstream devices talk through the session key, in both directions, with the card used once |

```bash
make          # build, test
make check    # gofmt, go vet, go mod tidy -diff, upstream copy unchanged, release tag in version.go
make race     # the suite under the race detector
make cross    # Windows build from any machine
```

Every test is bounded by a `-timeout`. Tests that need a real card are excluded
from the default suite.

## ⚠️ Known limits

- **Verified on a YubiKey 5 NFC.** Current firmware was tested and the card
  returns the raw 32-byte shared secret for an X25519 key exchange. Older firmware
  and other cards need the hardware test in `internal/yubikey` to pass first.
- **The interface key is in memory.** It exists in the memory of the running
  tunnel from the one touch until the tunnel stops. Anything that reads that
  memory, or gets the owner to touch the card for a session it started, obtains
  the interface key for good. The same card key exchange also yields the store
  seeds, so it opens the sealed preshared keys as well.
- **The PIN is held in memory.** If a PIN is used, it stays in process memory
  while the tunnel runs.
- **Sealing writes over plaintext keys.** The `seal` command needs a plaintext
  preshared key to work on. The old value stays in the file's history and in
  backups, so remove it there by hand.
- **`paepcke.de/sphincs` is experimental.** Its author describes it as unaudited.
  It gives the same tamper detection that a MAC with a card-bound key would give.
- **Windows needs Wintun.** The driver ships inside the upstream module.

## 🔬 To confirm on other firmware

All of this is tested and confirmed on a YubiKey 5 NFC with current firmware. For
other firmware versions and cards, confirm:

- The card returns the raw 32-byte shared secret.
- A stock server accepts the public key derived from it as a peer.

Run the hardware test there:

```bash
go test -tags yubikey -run TestHardware -v ./internal/yubikey   # touch when asked
```

---

<p align="center">
  <sub>WireGuard protocol by upstream. Key custody by the card. Nothing secret on disk.</sub>
</p>
