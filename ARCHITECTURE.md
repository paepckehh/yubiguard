# yubiguard-go: Architecture

WireGuard client in pure Go. The private key is derived from a key on a YubiKey 5 NFC
and is never written to disk. One touch unlocks it for a session. Zero protocol
changes. Works with any standard WireGuard server.

Module: `paepcke.de/yubiguard-go`

## 1. Goals

| # | Goal | How it is met |
| --- | --- | --- |
| 1 | 100% compatible with a stock Linux WireGuard server | Upstream `golang.zx2c4.com/wireguard` builds every handshake and data packet. No protocol byte is changed. |
| 2 | Import upstream modules wherever possible | `device`, `conn` and `tun` are imported unchanged. |
| 3 | Clone upstream only when there is no other way | One patch file of a few dozen lines adds a hook for the private key. Nothing else is copied. |
| 4 | Private key derived from the YubiKey, never written to disk | The card holds an X25519 key that never leaves it. One touch per session derives the interface key from it. The key lives only in the memory of the running tunnel. |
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
| Pass a key derived from the card with `IpcSet` | Rejected. Upstream would hold a copy of the key that this program cannot lock or clear. |
| `go:linkname` into unexported functions | Rejected. Fragile and breaks on every upstream change. |
| Small upstream patch, applied at build time | Chosen. The key stays in a buffer that this program keeps in RAM and clears when the tunnel stops. |

Upstream holds the private key as a plain 32-byte array and calls its
Diffie-Hellman method at four places. The patch routes that call to the session key.

### 2.3 Deriving the WireGuard key from a YubiKey 5 NFC

| Option | Firmware | Key can leave the card | Verdict |
| --- | --- | --- | --- |
| PIV X25519 key, card does every key exchange | 5.7 or later | Never | Rejected. Every WireGuard handshake mixes in a fresh random value, so the card and a touch were needed for every re-key. |
| One card key exchange derives the interface key | 5.7 or later | Yes, in process memory during a session | Chosen. One touch per session. |
| OpenPGP app X25519 key | 5.2.3 or later | Never | Rejected. The card decrypts data instead of returning the key exchange result. |
| OTP app challenge-response secret | Any | Yes, and anyone holding the card can recreate it | Rejected. No PIN, no touch. |

Firmware cannot be upgraded, so this table depends on the card being on 5.7 or later.

### 2.4 Post-quantum layer

| Layer | Choice | Why |
| --- | --- | --- |
| Encryption | ML-KEM-768 from the Go standard library | It is a key encapsulation scheme. |
| Integrity | `paepcke.de/sphincs` | It is a signature scheme. It cannot encrypt. |

The interface private key is not encrypted and not stored. It is derived at start-up
and exists only in the memory of a running tunnel.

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
| Steals the laptop or the `wg.conf` file | Finds no private key. The file holds a reference to the card only. |
| Copies the preshared key from disk | Finds it sealed under ML-KEM-768. Opening it needs the card and a touch. |
| Alters `wg.conf` or the sealed store | The signature check fails and the program refuses to start. |
| Uses the key without the owner present | Fails until the owner touches the card once at start-up. After that the running program can use the key until it stops. |
| Reads the memory of the running tunnel | Obtains the interface key, and keeps it after the tunnel stops. |
| Guesses the PIN | The card has a limited retry counter. A blocked PIN is unblocked with the PUK. |

### What is not protected

- **WireGuard traffic against a future break of X25519.** The handshake itself uses
  X25519. A 32-byte preshared key closes this gap, because WireGuard mixes it into
  its key derivation with hash-based functions. The server must then hold the same
  preshared key. That is a standard server feature, not a protocol change.
- **Loss of the card.** No key backup exists, by design. Enroll a new key and add its
  public key on the server.

### Cost of the touch

One touch at every start of `run`. No handshake needs the card again. Upstream
starts a new handshake after 120 seconds of traffic (`RekeyAfterTime`) and the
user is not asked for anything.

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
2. Generate an X25519 key on the card with touch policy "always". One touch.
3. One more card key exchange derives the interface key. A second touch. Its public
   key is the only part of the interface key that ever leaves the process.
4. Replace the `PrivateKey` line in `wg.conf` with the public key of the card.
5. Seal every plaintext preshared key into the store.
6. Print the interface public key. It must be added as a peer on the server.

Running enroll again reuses the existing key unless the `force` flag is set.

### Seal

After enroll, a plaintext preshared key in the config can be moved into the
sealed store. One card key exchange and one touch. Each sealed line is replaced with a marker.

### Run

1. Parse `wg.conf`. Reject it if `PrivateKey` is not a yubiguard reference.
2. Open the card and check that its public key matches the reference.
3. Print a clear request to touch the key now. One card key exchange yields the
   interface key and, if the config has sealed preshared keys, the seeds that open
   the store. One touch for the whole session.
4. Create the TUN device and hand the interface key to the upstream device.
5. Apply addresses, routes and DNS.
6. On exit, remove addresses, routes and DNS settings, close the TUN device and
   clear the interface key from memory.

## 6. Config format

```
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

- `PrivateKey` is the only changed value. It names the card and binds the file to
  one card.
- The interface public key that the server knows is derived from the card key. It
  is not in the file and it is not the public key of the card.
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
Diffie-Hellman call sites call it instead of the device's own key field. That
keeps the interface key out of upstream and in a buffer that this program
locks and clears.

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
| Derive the session keys | Every start of `run`, once more at enroll, and for `seal` | Yes |

The interface key and the store seeds come from one card key exchange with a fixed
public label point. HKDF then splits the result into three seeds:

- a 32-byte seed that is the WireGuard interface private key,
- a 64-byte seed for the ML-KEM-768 decapsulation key,
- a 1088-byte seed for the sphincs signing key.

Neither the card's private key nor the seeds are stored anywhere. The interface key
exists only in the memory of a running tunnel. The program asks the kernel to keep
that memory in RAM so that a swap file cannot write it to disk. Where the kernel
refuses, `run` prints a warning and continues.

## 10. Platform support

| Platform | TUN device | Addresses, routes, DNS | Status |
| --- | --- | --- | --- |
| Linux | Yes | Yes | Built and unit tested. |
| Windows | Yes, needs Wintun | Yes | Builds from any machine. Not run. |
| macOS | Yes | Yes | Not compiled: the build needs cgo and an Apple toolchain. |
| BSD | Yes | Addresses and routes only | Optional. Not compiled, same reason as macOS. The session key cannot be locked in RAM there. |

The card is reached through PC/SC. On Linux that needs `libpcsclite` and CGO.

## 11. Limits

- **Untested on hardware here.** No YubiKey was available while this was written.
  The public documentation does not state what the card returns for an X25519 key
  exchange. The `piv-go` library treats the answer as the shared secret. The
  hardware test in `internal/yubikey` must pass before relying on it.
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

## 12. Tests

| Area | Test |
| --- | --- |
| Config | Parse, rewrite, order preserved, malformed lines rejected |
| Store | Seal and open, wrong card rejected, tampering detected, signature required |
| Card | Software stand-in checked against Go's X25519; one card key exchange per session; real card test behind the `yubikey` build tag |
| Handshake | Two upstream devices talk through the session key, in both directions, with the card used once |

## 13. To confirm on hardware

- The card returns the raw 32-byte shared secret.
- A stock server accepts the public key derived from it as a peer.
