# yubiguard-go: Architecture

WireGuard client in pure Go. The private key is generated on a YubiKey 5 NFC and
never leaves it. Zero protocol changes. Works with any standard WireGuard server.

Module: `paepcke.de/yubiguard-go`

## 1. Goals

| # | Goal | How it is met |
| --- | --- | --- |
| 1 | 100% compatible with a stock Linux WireGuard server | Upstream `golang.zx2c4.com/wireguard` builds every handshake and data packet. No protocol byte is changed. |
| 2 | Import upstream modules wherever possible | `device`, `conn` and `tun` are imported unchanged. |
| 3 | Clone upstream only when there is no other way | One patch file of a few dozen lines adds a hook for the private key. Nothing else is copied. |
| 4 | Private key generated on the YubiKey, never exported | PIV X25519 key, generated on the card. The card performs the key exchange. Touch is mandatory. |
| 5 | Post-quantum storage | ML-KEM-768 for secrets that must exist off the card, `paepcke.de/sphincs` for integrity. |
| 6 | `wg.conf` stays backward compatible | Only the `PrivateKey` value is replaced by a visible reference. |
| 7 | Cross-platform, real TUN device | Linux first, macOS and Windows supported, BSD optional. |

## 2. Options evaluated

### 2.1 Carrying traffic

| Option | Privileges | Verdict |
| --- | --- | --- |
| Real TUN device from upstream `tun` | Root, administrator, or `CAP_NET_ADMIN` | Chosen. Carries all IP traffic. |
| In-process network stack from upstream `tun/netstack` | None | Rejected. Only serves programs that connect through it. |

### 2.2 Handing the card into the WireGuard library

| Option | Verdict |
| --- | --- |
| Pass a key derived from the card with `IpcSet` | Rejected. The key exists in process memory. |
| `go:linkname` into unexported functions | Rejected. Fragile and breaks on every upstream change. |
| Small upstream patch, applied at build time | Chosen. See section 7. |

Upstream holds the private key as a plain 32-byte array and calls its
Diffie-Hellman method at four places. There is no other way to route that call to a card.

### 2.3 Keeping the WireGuard key on a YubiKey 5 NFC

| Option | Firmware | Key leaves the card | Verdict |
| --- | --- | --- | --- |
| PIV X25519 key, card does the key exchange | 5.7 or later | Never | Chosen. |
| Card key only encrypts a key generated off-card | Any | Yes, in memory | Rejected. Weakens goal 4. |
| OpenPGP app X25519 key | 5.2.3 or later | Never | Rejected. The card decrypts data instead of returning the key exchange result. |
| OTP app challenge-response secret | Any | Yes, and anyone holding the card can recreate it | Rejected. No PIN, no touch. |

Firmware cannot be upgraded, so this table depends on the card being on 5.7 or later.

### 2.4 Post-quantum layer

| Layer | Choice | Why |
| --- | --- | --- |
| Encryption | ML-KEM-768 from the Go standard library | It is a key encapsulation scheme. |
| Integrity | `paepcke.de/sphincs` | It is a signature scheme. It cannot encrypt. |

The interface private key is not encrypted at all, because it never exists off the card.

### 2.5 Addresses, routes and DNS

| Platform | Addresses and routes | DNS |
| --- | --- | --- |
| Linux | `github.com/vishvananda/netlink` | `resolvconf` |
| macOS | `ifconfig` and `route` | `networksetup` |
| BSD | `ifconfig` and `route` | Not handled |
| Windows | `netsh` | `netsh` |

Linux is pure Go. The other platforms call the same system commands that `wg-quick` calls.

## 3. Threat model

### Assets

- **Interface private key.** It proves the client's identity to the server.
- **Preshared key.** It is an optional second secret shared with the server.

### Adversaries

| Adversary | What happens |
| --- | --- |
| Steals the laptop or the `wg.conf` file | Finds no private key. The file holds a reference only. |
| Copies the preshared key from disk | Finds it sealed under ML-KEM-768. Opening it needs the card and a touch. |
| Alters `wg.conf` or the sealed store | The signature check fails and the program refuses to start. |
| Uses the key without the owner present | Fails. Every key exchange needs a touch. |
| Guesses the PIN | The card has a limited retry counter. A blocked PIN is unblocked with the PUK. |

### What is not protected

- **WireGuard traffic against a future break of X25519.** The handshake itself uses
  X25519. A 32-byte preshared key closes this gap, because WireGuard mixes it into
  its key derivation with hash-based functions. The server must then hold the same
  preshared key. That is a standard server feature, not a protocol change.
- **Loss of the card.** No key backup exists, by design. Enroll a new key and add its
  public key on the server.

### Cost of the touch

Upstream starts a new handshake after 120 seconds of traffic (`RekeyAfterTime`).
Each handshake needs one card operation and one touch. Expect a touch roughly every
two minutes while the tunnel is in use.

## 4. Components

```
cmd/yubiguard-go/    entry point: subcommands enroll, seal, run, version
internal/config/     wg.conf parsing and rewriting
internal/yubikey/    PIV X25519 key: generate on card, key exchange on card
internal/store/      ML-KEM-768 sealed store, sphincs signature
internal/tunnel/     TUN device, addresses, routes, DNS, upstream device
internal/version/    version string shown at start-up
patches/             the single patch applied to upstream at build time
```

Dependencies: `golang.zx2c4.com/wireguard`, `github.com/go-piv/piv-go/v2`,
`paepcke.de/sphincs`, `github.com/vishvananda/netlink`, `golang.org/x/term`.

## 5. Life cycle

### Enroll

1. Open the PIV application in the slot for key management (9d).
2. Generate an X25519 key on the card with touch policy "always".
3. Read the public key. This is the only part that ever leaves the card.
4. Replace the `PrivateKey` line in `wg.conf` with the reference.
5. Seal every plaintext preshared key into the store.
6. Print the public key. It must be added as a peer on the server.

Running enroll again reuses the existing key unless the `force` flag is set.

### Seal

After enroll, a plaintext preshared key in the config can be moved into the
sealed store. One card operation. Each sealed line is replaced with a marker.

### Run

1. Parse `wg.conf`. Reject it if `PrivateKey` is not a yubiguard reference.
2. Open the card and check that its public key matches the reference.
3. If the config has sealed preshared keys, open the store. One card operation.
4. Create the TUN device and hand the card to the upstream device.
5. Apply addresses, routes and DNS.
6. On exit, remove addresses, routes and DNS settings, then close the TUN device.

## 6. Config format

```
[Interface]
PrivateKey = YUBIGUARD-ON-YUBIKEY-PIV-X25519:<base64 public key>
Address = 10.9.0.2/32
DNS = 10.9.0.1
MTU = 1420

[Peer]
PublicKey = <base64>
AllowedIPs = 0.0.0.0/0, ::/0
PresharedKey = YUBIGUARD-SEALED-MLKEM768
```

- `PrivateKey` is the only changed value. It names the card and binds the file to
  one public key.
- `PresharedKey` with the sealed marker is optional. Without it no store is needed.
- The stock `wg` tool rejects the file with "Key is not the correct length or
  format". It fails closed. It never connects with a wrong key.
- Rewriting keeps file order. Untouched lines keep their position and text.
- Enroll replaces the old private key line and moves plaintext preshared keys into
  the store. The old plain values stay in the file's history, in backups and on the
  server. Remove them there by hand.

## 7. The upstream patch

The patch adds one optional function to the device's static identity and one
exported setter, `SetExternalStaticKey`. When the function is set, the four
Diffie-Hellman call sites call it instead of the in-memory key.

Applied at build time:

1. `go mod vendor` fetches the pinned upstream commit.
2. `patch` applies `patches/wireguard-go-static-key-dh.patch`.
3. The `vendor` directory is a build artifact. It is not committed.

If upstream accepts the patch, the patch file is deleted and nothing else changes.

## 8. Store format

The store lives next to the config as `<config>.secrets` with mode `0600`.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 7 | Magic `YUBIGRD` |
| 7 | 1 | Version |
| 8 | 32 | Card public key |
| 40 | 1088 | ML-KEM-768 ciphertext |
| 1128 | 12 | AES-GCM nonce |
| 1140 | variable | AES-256-GCM ciphertext and tag |
| last | 41000 | sphincs signature |

- The AES key is the ML-KEM shared secret.
- The sealed bytes are associated data of the AES-GCM record, so a store cannot be
  moved to another card.
- The signature covers every byte before it.
- The plaintext is a JSON map from peer public key to preshared key.

## 9. Keys and card operations

| Operation | When | Touch |
| --- | --- | --- |
| Generate key | Enroll | Yes |
| Derive the store seed | Open or create the store | Yes |
| Key exchange | Every handshake | Yes |

The store seed comes from one card key exchange with a fixed public label point.
HKDF then splits it into two seeds:

- a 64-byte seed for the ML-KEM-768 decapsulation key,
- a 1088-byte seed for the sphincs signing key.

Neither the card's private key nor the two seeds are stored anywhere.

## 10. Platform support

| Platform | TUN device | Addresses, routes, DNS | Status |
| --- | --- | --- | --- |
| Linux | Yes | Yes | Built and unit tested. |
| Windows | Yes, needs Wintun | Yes | Builds from any machine. Not run. |
| macOS | Yes | Yes | Not compiled: the build needs cgo and an Apple toolchain. |
| BSD | Yes | Addresses and routes only | Optional. Not compiled, same reason as macOS. |

The card is reached through PC/SC. On Linux that needs `libpcsclite` and CGO.

## 11. Limits

- **Untested on hardware here.** No YubiKey was available while this was written.
  The public documentation does not state what the card returns for an X25519 key
  exchange. The `piv-go` library treats the answer as the shared secret. The
  hardware test in `internal/yubikey` must pass before relying on it.
- **One handshake blocks others.** Upstream processes handshakes one after another.
  A slow card operation delays every other peer until the user touches.
- **Card removal.** Handshakes fail until the card is back. Existing keys keep
  working until they expire after three minutes.
- **The PIN is held in memory.** If a PIN is used, it stays in process memory
  while the tunnel runs.
- **Sealing writes over plaintext keys.** The `seal` command needs a plaintext
  preshared key to work on. The old value stays in the file's history and in
  backups, so remove it there by hand.
- **`paepcke.de/sphincs` is experimental.** Its author describes it as unaudited.
  It gives the same tamper detection that a MAC with a card-bound key would give.
- **Windows needs Wintun.** The driver ships inside the upstream module.

## 12. Tests

| Area | Test |
| --- | --- |
| Config | Parse, rewrite, order preserved, malformed lines rejected |
| Store | Seal and open, wrong card rejected, tampering detected, signature required |
| Card | Software stand-in checked against Go's X25519; real card test behind the `yubikey` build tag |
| Handshake | Two upstream devices talk through the card code path, in both directions |

## 13. To confirm on hardware

- The card returns the raw 32-byte shared secret.
- Its public key matches a standard X25519 implementation.
- It accepts every public key the WireGuard handshake sends.
- A handshake succeeds against a stock Linux server.
