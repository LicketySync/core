# LicketySync keys

Status: draft. This file is what `licketysync-keys` implements and what reviewers
check it against. The plan ("LicketySync: Project Plan") is the design; where this file and the
plan disagree, raise it. `suites.md` fixes the algorithms and their crates; `threat-model.md` names
the adversaries; `protocol.md` puts these keys and records on the wire. **Issues** is the list of
problems a device shows its person (the plan's Issues panel): every failure this file and
`protocol.md` name raises one that states its cause, so nothing is dropped without trace.

Each section says in plain words what the thing is for, then defines it exactly. Anything marked
"phase N" is not needed for phase 0 ("simulated peers converge") and may be left unimplemented, but
its format is fixed now.

**What this file no longer has.** The drafts described an issued-keys
model. Removed, with nothing in its place unless this file says so: the owner (root)
key and its 24-word recovery phrase, the master secret, the identity key and its catalogue key,
issued, per-person and child keys, key IDs, grants and their chains, `may_share`, expiry and
renewal, revocation, suspension, lift, rotation, epochs of data keys and their ladder, wrapping a
data key to a public key (X-Wing through HPKE), the key-record quotas and refusal memory, per-key
device admission, linked devices and their link codes, fork evidence, hybrid signatures, the
exported root file, the Folder record, separate handshake proofs per tier and the drafts' version
vectors (version vectors of another form are `protocol.md` §4.4's). The drafts never shipped, so
their field numbers, record types and labels carry no compatibility duty: where this file still
marks one `reserved` or "never used", that is only a reading aid, and `suites.md`'s rule that a
label is never reused applies from the first release on.

**Section map.** Section numbers do not follow the drafts. Where each of the drafts' sections went:

| Drafts | Now |
| --- | --- |
| 0 Notation; 0.1 sizes; 0.2 hybrid signatures; 0.3 key pair sets; 0.4 identity hashes | 0; 0.1; 0.2 ML-DSA-65 signatures; removed; 0.3 |
| 1 Derivation tree: 1.1 phrase and master secret, 1.2 from the master secret, 1.3 device keys, 1.4 issued keys | 1 Folder keys (new); removed; removed; 8.1; removed |
| 2 Folder identity: 2.1 folder ID and root key ID, 2.2 Folder record, 2.3 discovery hashes | 2: 2.1 folder ID; removed; 2.2 |
| 3 Data key and epochs: 3.1 definitions, 3.2 keys from a data key, 3.3 chunks, 3.4 Padmé | 3 Data encryption: removed; 3.1; 3.2; 3.3; and 3.4 sealed metadata (new) |
| 4 Issued keys: 4.1 tiers, 4.2 flags, expiry and fresh keys | 4 Handshake proofs (new); tiers in 1.3; removed |
| 5 Grant record and canonical encoding: 5.1 envelope, 5.2 encoding, 5.3 to 5.5 grants | 5 Signed records: 5.1; 5.2; 5.3 index records (new) |
| 6 Key string: 6.1 Bech32m, 6.2 link, 6.3 file | 6: 6.1; 6.3; 6.4; and 6.2 words (new) |
| 7 Rotation, revocation, suspension and lift | 7 Making, unlinking and sharing again (new) |
| 8 Linked devices and root holders: 8.1 linking, 8.2 exported root file, 8.3 paper form, 8.4 where secrets rest | 8 Keys on a device: removed; removed; removed (the words are 6.2); 8.4; and 8.1 device keys, 8.2 key store (new) |
| 9 Test vectors; 10 Label registry; 11 Phase map | 9; 10; 11 |

## 0. Notation and constants

- `a || b` is concatenation. `be16(n)`, `be32(n)`, `be64(n)` are unsigned big-endian integers of
  that width, `u8(n)` one byte. `x[0..n]` is the first `n` bytes of `x`.
- `BLAKE3(x)` is the plain 32-byte BLAKE3 hash. `H(label, x) = BLAKE3(label || 0x00 || x)` is the
  **labelled hash**, used for every identifier over public data. `BLAKE3_keyed(k, x)` is BLAKE3 in
  keyed mode with the 32-byte key `k`, which is always a key derived for that one use, so its input
  carries no label. `derive_key(label, material)` is BLAKE3 in derive-key mode: `label` is the
  context string, `material` uniformly random key material, output 32 bytes. Every label has the
  form `licketysync/v1/<area>/<purpose>` (`suites.md` §2.4) and is listed in the registry in section
  10. No key is ever used raw for two purposes: a key that serves several uses is the parent of one
  derived key per use.
- `XChaCha(k, n, aad, pt)` is XChaCha20-Poly1305 with a 32-byte key `k`, a 24-byte nonce `n`,
  associated data `aad`, returning ciphertext with the 16-byte tag appended.
- `Sign(sk, label, body)` and `Verify(pk, label, body, sig)` are defined in section 0.2.
- A **suite** number is a 16-bit integer, 1 to 65 535 (`suites.md` §1); Protocol Buffers carries
  it as `uint32`, and a value outside that range is malformed. A folder's suite is the suite of its
  keys, fixed when the folder is made (§1.1); nothing moves a folder to another suite (§7).
- A **tier** is one byte: `1` write, `2` read, `3` sealed. Lower numbers can do more.
- No key expires, and nothing in this file compares a key or a signature with a clock. Nor is a
  record's counter, inside its seal, compared with a clock: when written it is at
  least its writer's clock, or `CLOCK_FLOOR_MAX` when the clock reads later (the clock floor), and
  it is at most a fixed ceiling; deletions are forgotten only by a watermark, a counter that a
  write holder signs in a cleanup's sealed part, when its own clock says it has held them a year
  (`protocol.md` §4.4, "Expiry by the watermark"); every other time field is informational.
- Randomness (secrets, nonces, salts) reaches the keys crate from the caller through **the
  runtime's randomness trait**: backed by the operating system's generator in production, by a
  seeded generator in the simulator so that a run replays exactly (`suites.md` §4.3).

### 0.1 Suite 1 sizes

Suite 1 is the whole set in `suites.md`: ML-DSA-65 signatures, XChaCha20-Poly1305 for data, BLAKE3
for hashing and key derivation, and Argon2id for passphrases (the local key store, §8.2).
Sizes the keys crate checks on every parse:

| Item | Bytes |
| --- | --- |
| ML-DSA-65 public key / signature / seed | 1 952 / 3 309 / 32 |
| Write secret, data key, access key and every key derived from them | 32 |
| Folder ID, device ID, record hash, ciphertext hash, path tag | 32 |
| Device public key as Hello carries it, `be16(suite) \|\| device_pk` | 1 954 |
| libp2p identity and DHT public keys (Ed25519) | 32 |
| Sealed part of an index record / of a cleanup (§3.4) | 40 + 2^k, 2^8 ≤ 2^k ≤ 2^21 / 40 + 256, 512 or 1 024 |
| Key string payload: write / read / sealed (§6.1) | 34 / 66 / 66 |
| Key string: write / read / sealed (§6.1) | 65 / 116 / 116 characters |
| Write key as words (§6.2) | 24 words |

A key string that names a suite this release does not implement is refused with "this key needs a
newer release of LicketySync" (§6.1); the suite is judged before the payload's length, since a later
suite's payloads may have other lengths, so the sizes above apply to suite 1, and to test versions'
numbers (`suites.md` §1.1), only. A record whose
`suite` is not its folder's suite is
malformed (`protocol.md` §5), since the folder's key exists under one suite only.

### 0.2 Signatures

Every signature on a record or a DeviceProof is pure ML-DSA-65 (FIPS 204, `ML-DSA.Sign`: no prehash,
an empty context string) over the body prefixed with a label, so a signature made for one purpose
can never be presented for another (`suites.md` §2.2):

```
M = label || 0x00 || body                          # label = licketysync/v1/sig/<type>, ASCII
Sign(sk, label, body)        = ML-DSA-65.Sign(sk, M, ctx = "")              # 3 309 bytes, hedged
Verify(pk, label, body, sig) = len(pk) == 1952 AND len(sig) == 3309 AND ML-DSA-65.Verify(pk, M, sig, ctx = "")
```

There are three labels: `sig/index` for index records and `sig/cleanup` for cleanup records (§5),
and `sig/device-proof` for the DeviceProof (`protocol.md` §3.4). Signing is **hedged**: each
signature mixes in fresh randomness, so signing one body twice gives two different signatures, both
valid. Nothing depends on a signature's bytes: a record is identified by the hash of its body
(§5.1). Test vectors and the simulator use FIPS 204's deterministic variant (`suites.md` §2.2,
"Signing is hedged"); a verifier cannot tell the two apart.

The transport's Ed25519 keys (the libp2p identity and, in phase 2, the DHT key, §8.1) sign only what
libp2p and BEP 44 define, never a layout with a label of this file.

### 0.3 Identity hashes and canonical keys

```
folder_id = H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk)    # 32 bytes, §2.1
device_id = H("licketysync/v1/hash/id/device", be16(suite) || device_pk)    # 32 bytes, §8.1
```

`folder_vk` is the folder's ML-DSA-65 verification key (§1.2) and `device_pk` a device's ML-DSA-65
public key (§8.1), 1 952 bytes each, so each hash covers 1 954 bytes. The two kinds use two labels,
so that a device key presented as a folder key, or the reverse, can never produce a matching ID.
Hashes of other public data (records, chunks, discovery, the transcript, path tags, set digests) use
`H` under their own `licketysync/v1/hash/<purpose>` labels.

**The folder ID is the hash of the verification key**, and the only one: key strings, hints, beacons
and messages carry the 32-byte ID, and the 1 952-byte key travels in one message, to a peer that
says it needs it (§1.4).

**Canonical keys.** An ML-DSA-65 public key is a 32-byte seed and 1 536 coefficients of exactly 10
bits, so every string of 1 952 bytes is the encoding of exactly one key, and a key has one encoding
and one ID. There is no point to validate and no small-order key. Degenerate keys exist (`t1` = 0,
say, for which anyone can sign), but only a key's maker can choose one, which is the same as
publishing the secret. The length is the only check on a
received key, made before the crate's parser sees it, since that parser also takes DER (`suites.md`
§2.2). A received libp2p identity key, which is Ed25519, must still be the canonical encoding of a
point that is not of small order (`suites.md` §2.6).

## 1. Folder keys

A folder is its write secret. Everything else derives from it in one direction only, so each tier's
key holds exactly what that tier may do, and any holder can hand out its own tier or a lower one
without asking anyone, as in Resilio Sync (plan, Folder keys). There is no owner, no per-person key
and no record of who holds which key: holding a key is the access.

### 1.1 The write secret

- A device creates a folder (§7.1) by drawing 32 bytes through the runtime's randomness trait: the
  **write secret** `ws`. The folder's suite is the suite this release creates folders under (suite
  1, or a test version's number for it, `suites.md` §1.1); it is carried in every key string of the
  folder (§6.1) and hashed into its folder ID (§0.3).
- `ws` is the write key. It is never derived from anything, and it leaves a device only as the
  write key string or words (§6), each time only after the operating system's own user
  authentication (§6).

### 1.2 Derivation tree

```
ws: the write secret, 32 random bytes
├── folder signing seed = derive_key("licketysync/v1/folder/ml-dsa-65", ws)            the seed ξ of ML-DSA.KeyGen
│     → the folder's ML-DSA-65 key pair (folder_sk, folder_vk)
│     → folder_id = H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk)          §0.3
└── data key dk = derive_key("licketysync/v1/folder/data-key", ws)
      ├── access key      ak  = derive_key("licketysync/v1/data/access-key", dk)        the sealed key's secret
      │     ├── hint key    = derive_key("licketysync/v1/handshake/hint-key", ak)       folder hints, §4
      │     └── payload key = derive_key("licketysync/v1/handshake/payload-key", ak)    folder-proof keys, §4
      ├── chunk key       ck  = derive_key("licketysync/v1/data/chunk-key", dk)         chunk ciphertext, §3.2
      ├── chunk nonce key nk  = derive_key("licketysync/v1/data/chunk-nonce-key", dk)   convergent chunk nonces, §3.2
      ├── chunk hash key  hk  = derive_key("licketysync/v1/data/chunk-hash-key", dk)    plaintext chunk hashes, §3.2
      ├── chunk table key ctk = derive_key("licketysync/v1/data/chunk-table-key", dk)   chunk boundaries, §3.2
      ├── chunk cut key   cck = derive_key("licketysync/v1/data/chunk-cut-key", dk)     chunk boundaries, §3.2
      ├── record key      rk  = derive_key("licketysync/v1/data/record-key", dk)        sealed metadata, §3.4
      └── path-tag key    tk  = derive_key("licketysync/v1/data/path-tag-key", dk)      path tags, §3.5
```

Every derived key is 32 bytes and nothing below a node yields the node: `ak` does not give `dk`,
`dk` does not give `ws` or `folder_sk`, and `folder_vk` gives nothing secret. The signing seed is
all ML-DSA-65 needs: FIPS 204's key generation expands 32 uniformly random bytes into the whole key
pair, so the write secret stays 32 bytes, and with it the 24 words and the write key string. Paths
exist only inside an index record's sealed metadata, under `rk` with the rest of the metadata, and,
as keyed path tags that name no path to anyone without `tk`, in the record's clear fields (§3.5).
The keys last as long as the folder. There are no epochs: a folder that needs new
keys is a new folder (§7).

### 1.3 The three keys

| Tier | Byte | The key holds | Its holder can | Its holder cannot |
| --- | --- | --- | --- | --- |
| Write | 1 | `ws` | Derive every key in §1.2; sign index records and cleanups; verify, decrypt, change and delete anything; give out any tier | — |
| Read | 2 | `folder_id`, `dk` | Verify every record; decrypt contents, names and structure; derive `ak` and every key under `dk`; give out read or sealed | Sign: every peer rejects a change it makes, and its own edits are never sent (what the engine shows for them is phase 1's design) |
| Sealed | 3 | `folder_id`, `ak` | Verify every record and every chunk against the hashes the signed records name; store, serve and forward ciphertext; give out sealed | Decrypt anything; test by hashes whether the folder holds a known file (TM-14), or by chunk lengths beyond what its size, its number of chunks and identical 64-byte windows show (§3.2: a window decides alike wherever it recurs, so a lightly edited copy of a known file can show; `threat-model.md` §5); sign |

Read and sealed keys both carry the folder ID, which commits to `folder_vk`: their holder gets the
verification key from a peer and checks it against the ID (§1.4), and from then on verifies every
update. The two halves of a read or sealed key are not bound to each other by the key itself: a key
made by hand from halves of two different folders computes handshake hints that match no peer's,
because the hint covers the folder ID (§4), and so opens nothing anywhere.

A holder derives the lower keys from its own: the app shows a write holder all three key strings
and a read holder the read and sealed ones. **Lowering** a device means the device replaces its
stored key with a lower one; one lowered from write first stores `folder_vk` in both places of §1.4,
and only then erases `ws`. Nothing lets one device lower another. **Raising** a device means
giving it a higher key; a device raised from sealed simply decrypts the ciphertext it already
holds, since the data key is the folder's for its whole life.

An **invite** is one of the three key strings sent as a link, a QR code or a file (§6). It is not a
separate kind: it has no expiry, no use count and no approval step, and any number of devices may
join with it (plan, Folder keys).

### 1.4 The verification key: from whom, and how it is checked

A write holder derives `folder_vk` from `ws`. A read or sealed holder starts with the folder ID
alone and gets the key from a peer:

- **Asking.** Its FolderProof says, under the seal, that it needs the key (`protocol.md` §3.5).
- **From whom.** Any peer that has the folder open with it and holds the key, whatever its tier,
  sends it in a `FolderKey` message before any record (`protocol.md` §4.3). A device that holds one
  record of the folder holds the key, since it verified the record, so whoever has something to send
  can send the key first, and one peer online is enough for an invite to work. Two devices that both
  lack the key have no records to offer either; each waits for a third.
- **Checking.** The receiver requires 1 952 bytes whose hash is the folder ID,
  `H("licketysync/v1/hash/id/folder", be16(suite) || key) == folder_id`, with the ID and suite of
  its own key string, before anything uses or stores the key. A wrong key closes the connection that
  brought it and changes nothing else: the receiver
  still needs the key and takes it from any other peer. The cost to it is one hash of 1 954 bytes,
  at most once per folder per connection.
- **Storing.** The key is committed to the folder's index store before any record, and is checked
  against the ID again each time the folder opens. A second copy lies in the key store (§8.2) and
  replaces one that is missing or fails, so a device that holds the only surviving copy of a folder
  never waits for a peer to read it; the key is asked for again only when both copies fail. A key
  store that cannot take its copy is a log line and is tried again at the next open.
- **Before it arrives** the device verifies, stores and applies no record, and starts no round
  (`protocol.md` §3.5). It can already announce the folder, prove it, and give out its own key and
  lower ones, since none of these needs `folder_vk`. The folder shows as waiting for a peer.

**Why the hash is enough.** Making another key with the same ID is a second preimage of BLAKE3:
about 2^256 work, about 2^128 for a quantum computer. The person who makes a folder could look for
two keys with one ID (a collision, about 2^128 work), and would gain nothing the write key does not
already give. The ID comes from the key string, outside the protocol, so a peer can withhold the
verification key, as it can withhold records (TM-41), but never choose it.

## 2. Folder identity

The folder ID names the folder on the wire once a folder is open, and in discovery only through
salted or dated hashes of it. Every holder of any key derives it; the sync protocol sends it only on
a connection where the folder is open, so only to peers that have proven a key to it.

### 2.1 Folder ID

```
folder_id = H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk)    # 32 bytes, §0.3
```

Every protocol message after a folder has opened names it by this ID (`protocol.md` §3.5). The ID is
known to every key holder at every tier; a relay never learns it, since a reservation and a circuit
name peers, never a folder, and the end-to-end channel inside the circuit carries the rest (TLS 1.3
with X25519MLKEM768 between native ends, Noise only where a browser client is one end, `suites.md`
§2.6; `threat-model.md` TM-25), though a relay that records a circuit with a browser client at one
end, whose Noise is classical, could read the ID in it with a future quantum computer
(`threat-model.md` section 5, the quantum entry). It grants no access,
but it lets its holder confirm the folder's presence on a LAN and compute its DHT announcements
(§2.2), and so track it; logs therefore redact it by default (`threat-model.md` TM-6), and error
values may carry it because they are not logs (`suites.md` §4.1).

There is no folder-wide signed record. The drafts' Folder record, and the revision and required
features it last carried, are gone for now: every reader decodes every format code its
release implements (§3.2), and features are negotiated per connection in the Hello
(`protocol.md` §5). A folder-level requirement, if one is ever needed, is a later phase's design.

### 2.2 Discovery hashes

Two different constructions, because the LAN can carry a fresh salt in every beacon and the DHT
cannot.

**LAN beacon (phase 1).** A beacon tells the devices on the local network that this device can sync
some folders, in a form that only a device holding one of them recognises and that names neither
the folders nor the device. `protocol.md` §3.7 says how beacons travel and how a listener handles
them.

```
peer_tag = H("licketysync/v1/hash/discovery-peer", salt || peer)[0..16]
lan_id   = H("licketysync/v1/hash/discovery-lan", salt || folder_id || peer_tag || be64(minute))[0..16]
beacon   = "lsb" || u8(1) || salt || peer_tag || be16(quic_port) || be16(tcp_port)
           || u8(n) || id_1 || … || id_n                  # 41 + 16n bytes
```

- `peer` is the announcer's 32-byte libp2p identity key (§8.1).
- `salt` is 16 bytes drawn through the runtime's randomness trait for each beacon, so fresh for each
  interface and each round (`protocol.md` §3.7): no beacon goes out on two interfaces, whose
  networks one salt would tie together. The two carriers of one interface send the same beacon.
- `quic_port` and `tcp_port` are the ports the device listens on for sync over QUIC (UDP) and TCP,
  `0` for a transport it does not listen on, never both. Every device listens on one fixed default
  port, `SYNC_PORT` = 17962, for both, so that the ports say nothing about a device; only when that
  port is taken does it listen on one the system assigns, which its beacons then carry. To come: it
  first tries 17964 to 17967 in turn, so that a firewall's rules can name every port that a second
  person or a second device on one computer listens on. `lan_id`
  does not cover the ports, so a replayer picks the port its replay's dials go to; a phase 1 item is
  that it covers both, which stops a replayer choosing the ports, though not the replay, nor a
  forger who holds a folder ID.
- `minute = floor(unix_seconds / 60)` by the announcer's clock as it makes the beacon. The beacon
  does not carry it: a listener tries every minute within 5 of its own (`protocol.md` §3.7), so a
  beacon shows nothing of the device's clock to anyone who knows no folder ID it names, and two
  devices whose clocks differ by more than 5 minutes do not find each other this way (devices
  without a real-time clock drift).
- `id_1 … id_n` are one `lan_id` per folder the device announces (`threat-model.md` TM-25) and
  random 16-byte fillers, drawn through the runtime's randomness trait, up to `n`, the least of 4,
  8, 16, 32 and 64 that holds them, sorted strictly ascending bytewise (a filler equal to another ID
  is drawn again), so that a beacon shows the number of folders only to within that bucket and has
  one encoding. A device that announces more than 64 folders sends a beacon of 64 for each 64 or
  part of 64, each under its own salt.
- `"lsb"` is the three ASCII bytes `6c 73 62`, and `1` the format's version. A beacon is `41 + 16n`
  bytes: 105, 169, 297, 553 or 1 065. A decoder requires that prefix and version, `n` one of the
  five, exactly the length for that `n`, a port other than `0` and the IDs strictly ascending; any
  other beacon is malformed. A beacon carries no folder ID, key material, peer ID, device or host
  name, clock or address: a listener dials the address it came from.

**What a beacon shows.** To anyone who knows neither a folder ID it names nor the announcer's
identity key, its hashes link no two beacons to one folder or one device, even seconds apart:
libp2p's own mDNS would put the peer ID in every announcement, which is why LicketySync uses its own
beacon. Its clear fields show that a device runs LicketySync, the ports it listens on, which are
every device's unless its default was taken, and the bucket of its number of folders; its source
address links the beacons from one interface, which no hashing hides (`threat-model.md` §5). Someone
who knows a device's identity key (anyone who has connected to it or that it dialed) can tell its
beacons. Someone who knows a folder ID can tell which address announces the folder, which device too
with a known identity key, and the announcer's clock to the minute, by trying minutes; and can forge
a beacon that names the folder, from any on-link source and with any ports, which makes every device
that holds the folder with LAN discovery on dial that source and, past the tag check, send its
certificate, Hello and FolderProofs, which only a key holder opens (`threat-model.md` §3.1). Anyone
can capture a beacon and send it again. A listener checks the peer's identity against the peer tag
within the TLS handshake, before it shows its own, so a replay cannot steer its sync to another
device or have the dial tell that device who dialed, and drops a salt it has heard from another
address, so a replay works only where the original went unheard, on another network or at a listener
that missed it, while the hashes match: up to 11 minutes after the beacon was made, about 6 where
the clocks agree, unless the listener's clock is set back (`protocol.md` §3.7). There the dials that
follow tell the replayer that each dialer holds a folder the beacon named, though not which: the
dial is the signal, a residual leak (`threat-model.md` §5).

**Mainline DHT (phase 2).** `day = floor(unix_seconds / 86400)` and
`dht_id(day) = H("licketysync/v1/hash/discovery-dht", folder_id || be64(day))[0..20]`. A device
announces under `dht_id(today)` and looks up `dht_id(today - 1)`, `dht_id(today)` and
`dht_id(today + 1)`, which covers clock disagreement of up to a day. The address record it announces
is a BEP 44 mutable item signed by the device's DHT key (§8.1) and carries addresses only, never the
libp2p peer ID, so the separate DHT key buys real unlinkability: a crawler ties announcements to a
DHT key, not to the identity the transport will authenticate; how the item is placed under `dht_id`
is phase 2's design. It never carries, in a version that has them, the list of hole-punch
coordinators the device keeps reservations with, nor the public relays, since an address through a
coordinator or a relay names the device's peer ID and the coordinator's or relay's: those go only to
the peers of the device's folders and in invites (§6.3; `threat-model.md` TM-25). Still to design
with them: a rotating alias that coordinators accept in place of the device's peer ID, so that the
address record can carry the list without the peer ID. Announcements cannot be linked across days
without the folder ID, except through the stable DHT key itself (§8.1).

## 3. Data encryption

Contents, names and folder structure are encrypted under keys derived from the folder's data key
before they leave a device, so sealed peers, relays and the network see ciphertext only (plan,
Encrypted connections: "Second layer"). The data key is the folder's for its whole life.

### 3.1 Keys derived from the data key

| Key | Definition | Used for |
| --- | --- | --- |
| Access key | `ak = derive_key("licketysync/v1/data/access-key", dk)` | The sealed key's secret; parent of the handshake's hint key and payload key (§4), and used for nothing else |
| Chunk key | `ck = derive_key("licketysync/v1/data/chunk-key", dk)` | XChaCha key for chunk ciphertext (§3.2) |
| Chunk nonce key | `nk = derive_key("licketysync/v1/data/chunk-nonce-key", dk)` | Keyed BLAKE3 for convergent chunk nonces (§3.2) |
| Chunk hash key | `hk = derive_key("licketysync/v1/data/chunk-hash-key", dk)` | Keyed BLAKE3 over plaintext chunks (§3.2) |
| Record key | `rk = derive_key("licketysync/v1/data/record-key", dk)` | XChaCha key for the sealed metadata of index records (§3.4) |
| Chunk table key | `ctk = derive_key("licketysync/v1/data/chunk-table-key", dk)` | Keyed BLAKE3 for the chunker's two secret tables (§3.2) |
| Chunk cut key | `cck = derive_key("licketysync/v1/data/chunk-cut-key", dk)` | Its first 16 bytes: the AES-128 key of the chunker's cut decisions (§3.2) |
| Path-tag key | `tk = derive_key("licketysync/v1/data/path-tag-key", dk)` | Keyed BLAKE3 for path tags, the file IDs (§3.5) |

### 3.2 Chunk encryption

The engine splits a file into chunks, and this section fixes where a chunk ends and what it becomes.
The protocol constant `MAX_CHUNK_PLAINTEXT` is 4 MiB (4 194 304 bytes) of raw content; the engine's
largest chunk must not exceed it.

**Chunk boundaries.** From phase 1 the engine cuts files with the keyed chunker of Truong, Merz,
Scarlata, Günther and Paterson (CCS 2025, IACR ePrint 2025/558, Theorem 4.5): whether a chunk ends
after a byte depends only on the 64 bytes that end at it, through a keyed universal hash and then
AES-128, so that the cuts are pseudorandom to anyone without the data key, even one that has seen
the cuts of files it knows or chose (`suites.md`, chunk boundaries):

```
P      = x^64 + x^4 + x^3 + x + 1          # irreducible over GF(2); a u64 holds a polynomial of degree < 64, bit k the coefficient of x^k
e_i    = BLAKE3_keyed(ctk, u8(i))          # i = 0 ..= 255
T0[i]  = le64(e_i[0..8]);  T1[i] = le64(e_i[8..16])
W      = b_0 .. b_63                       # the 64 bytes that end at the byte considered, oldest first
d_t    = XOR over j of x^(63-j) * T_t[b_j] mod P     # t = 0, 1; carry-less products over GF(2)
c      = AES-128(cck[0..16], le64(d_0) || le64(d_1))       # little-endian, as processors hold the digests
cut(W) = be32(c[0..4]) < 2^12              # the first 20 bits of c are zero: probability 2^-20
```

A file of `n` bytes is cut from `s = 0`: its next chunk is `data[s ..= k]` for the least `k` with
`s + MIN - 1 <= k < min(s + MAX, n)` and `cut(data[k-63 ..= k])`, else `data[s .. min(s + MAX, n)]`,
and the chunk after it starts where it ends. `MIN` is 524 288 (512 KiB) and `MAX` is
`MAX_CHUNK_PLAINTEXT`, so every window lies inside its chunk and a chunk's first `MIN - 1` bytes are
never evaluated, about one byte in three of a large file; an empty file has no chunks. Chunks
average about 1.47 MiB: 512 KiB plus a geometric length of mean 1 MiB, about 3 % of them cut at
`MAX`. Implementations roll the digests, `d' = d*x XOR (x^64 * T_t[b_out] mod P) XOR T_t[b_in]`, and
encrypt them in batches; their cuts are the definition's (`keys`'s `chunker` module).

Every key holder of the folder computes the same cuts, so identical files cut into identical chunks
and deduplicate, and a device that reads a file again finds the chunks its record names. Every
device therefore runs this one rule. AES-128 runs on the processor's AES instructions where it has
them (AES-NI and VAES on x86, the ARMv8 cryptography extension) and on the AES crate's constant-time
bitsliced code where it does not (a Raspberry Pi 4, older x86, the browser build), which gives the
same cuts more slowly: on one laptop core (`keys`'s `chunker_speed` example) about 510 MB/s of
file with AES instructions and 26 MB/s without; a Raspberry Pi 4 manages an estimated 4 to
5 MB/s, so reading a changed 4 GB file there again takes about a quarter of an hour. A device that
cut fixed-size chunks instead would show a sealed peer no more, but would share no chunk with other
devices' copies of the same files: every copy and every edit it made or received would travel whole,
and a file another device wrote, read again there, would not cut into the chunks its record names.

Chunk lengths show a sealed peer, a relay or an observer nothing of where content lies but what
identical windows show (`threat-model.md` TM-14, §5). By the paper's Theorem 4.5, a party that asks
for the cuts of `q` windows of its choice tells them from coins of bias 2^-20 (one per window, a
repeated window repeating its coin) with an advantage (its chance of guessing which it is shown,
less 1/2) of at most `Adv_PRF(AES-128) + q^2 * ε / (2 * 2^20)`, where `ε` is the hash's collision
probability. Any universal rolling hash may replace the paper's polynomial one (its §4.3); the two
tables make two different windows collide with probability `ε = 2^-128`, so the term is
`q^2 * 2^-149`. The tables and the AES key are BLAKE3 outputs, so BLAKE3's advantage as a PRF adds
to the bound. By the paper's Theorem 4.3, the lengths of a file's chunks, all but the last, are then
indistinguishable from `MIN` plus a geometric length of mean 2^20, capped at `MAX`, as long as no
evaluated window repeats one evaluated before; a known file's chunk lengths then confirm only what
its total size, about as closely as Padmé shows its chunks' (§3.3), and its number of chunks
confirm. Identical 64-byte windows always decide alike, so where windows repeat, cuts are
predictable: in repeated content, such as a long run of one byte value, which is cut at `MAX` (or,
in one folder in 2^20 for each value, at `MIN`); and at any window whose cut a peer has seen, which
cuts again wherever it recurs, so that a lightly edited copy of a known file, whose cut windows
stay, is recognisable by its chunk lengths with no chunk identical. Identical chunks show by
design. Keyed rolling hashes that cut on the hash itself, FastCDC's gear table among them, are not
used: each cut is an algebraic equation in their key, and Alexeev, Percival and Zhang (IACR
ePrint 2025/532) and the paper above recover such keys from the cuts of known files.

```
raw            : the chunk's bytes (1 ..= MAX_CHUNK_PLAINTEXT)
plain_hash     = BLAKE3_keyed(hk, raw)                           # 32 bytes; the key-holder-side reference
payload        = compress(compression, raw)                      # compression 0 = none (phase 0: always 0)
header         = u8(compression) || be32(len(payload))
L              = len(header || payload)
L'             = padme(L)                                        # §3.3
plaintext      = header || payload || zeros(L' - L)
nonce          = BLAKE3_keyed(nk, plaintext)[0..24]
ct             = XChaCha(ck, nonce, folder_id, plaintext)        # aad = the 32-byte folder ID
stored         = nonce || ct                                     # L' + 40 bytes
cipher_hash    = H("licketysync/v1/hash/chunk", stored)          # 32 bytes; what sealed peers see
```

- Encryption is **deterministic** for the folder and the plaintext, so identical chunks give
  identical `stored` bytes and sealed peers can deduplicate and verify by `cipher_hash`. The nonce
  is a keyed hash of the exact padded plaintext, never of the raw content alone, so two different
  plaintexts never share a nonce under one key, and the associated data is a function of the key
  and the folder's suite, under which alone the secret is used (`suites.md` §1.1, §2.3).
- Writer rules: `1 ≤ len(raw) ≤ MAX_CHUNK_PLAINTEXT`; with compression `0`, `payload = raw`; with
  any other code the writer falls back to `0` when the compressed form is not shorter, so
  `len(payload) ≤ len(raw)` always.
- Decryption, in order: `46 ≤ stored_len ≤ 4 325 416` and `stored_len - 40 = padme(stored_len - 40)`
  (a stored length that is not a Padmé length is malformed); split the nonce; `XChaCha` open; read
  the header; `1 ≤ len(payload) ≤ L' - 5` and, for compression `0`, `len(payload) ≤ MAX_CHUNK_PLAINTEXT`;
  every padding byte is `0x00`; `compression` is a code this release implements; decompress into a
  buffer of at most `MAX_CHUNK_PLAINTEXT` bytes, stopping at the bound, and require at least one
  byte out; recompute `plain_hash` and compare with the record. Who is blamed for a failure is
  `protocol.md` §4.6's business: when the ciphertext hash matched, the sender delivered what the
  writer stored, so the fault is the writer's.
- **Compression codes**: `0` none, `1` deflate, `2` zstd, `3` lz4; the code sits inside the
  ciphertext because ciphertext itself does not compress. A reader decodes every code its release
  implements and treats any other as a writer fault. Phase 0 implements and writes `0`
  only. A writer cannot know which releases will read its chunks, so a code other than `0` is
  written only by releases that every supported release of major 1 can read: a decoder added before
  1.0 (when no release has shipped) becomes part of major 1's baseline, and a code added after 1.0
  needs a folder-level requirement first, a later phase's design. Known cost:
  compressing before encrypting makes the padded length depend on the content's compressibility, a
  CRIME-style length channel on top of the size leak Padmé already bounds; the threat model records
  it, and compression stays off by default.
- `hk` is the folder's for its whole life, so plaintext chunk hashes stay stable across renames and
  copies and local deduplication keeps working; only key holders can compute them.

### 3.3 Padmé padding

Padmé (Nikitin et al., PURBs 2019) rounds a length up to a multiple of `2^(E - S)`, where `E =
floor(log2 L)` and `S` is the number of bits in `E`: the low `E - S` bits of the padded length are
zero and only about `log2(log2 L) + 1` bits of it carry information. It adds less than `2^-S` of the
length, and so shows the length to within that: under 1/32, about 3 %, from 64 KiB (`E` from 16 to
31); under 1/16, about 6 %, from 256 bytes to 64 KiB (`E` from 8 to 15); and at most 15/129, about
12 %, below 256 bytes. Overhead is therefore at most 12 %, 3 % on average. It pads chunks; sealed
metadata takes a power of two instead (§3.4). Both are written in the keys crate (`suites.md`
§2.3).

```
padme(L):
    if L < 2: return L
    E = floor(log2(L))                  # position of the highest set bit
    S = bit_length(E)                   # bits needed to write E
    last = E - S
    mask = (1 << last) - 1
    return (L + mask) & ~mask
```

Examples the crate's vectors must reproduce: `padme(5) = 5`, `padme(9) = 10`, `padme(100) = 104`,
`padme(1000) = 1024`, `padme(65 537) = 67 584`, `padme(1 048 577) = 1 081 344`.

**Chunk sizes, the size a sealed peer sees.** A chunk's padded size is its `stored_len`, `padme(L) +
40` where `L` is the chunk's header and payload (§3.2), and it is the one size in a record that a
sealed peer reads (`protocol.md` §4.4). What the scheme costs and leaves visible:

| Chunk of about | Padded to a multiple of | Distinct padded sizes per doubling | Most bytes added |
| --- | --- | --- | --- |
| 16 KiB | 1 KiB | 16 | 6 % |
| 64 KiB | 2 KiB | 32 | 3 % |
| 1 MiB | 32 KiB | 32 | 3 % |
| 4 MiB | 128 KiB | 32 | 3 % |

So a sealed peer learns each chunk's size to within about 3 % from 64 KiB, about 6 % from 256 bytes
to 64 KiB (a small file, or a file's last chunk) and about 12 % below
that, and the total size of a file version about as closely as its chunks'; the bytes added are at
most as much, 3 % on average, plus 40 bytes per chunk for the nonce and tag. A coarser scheme
(powers of two, at up to 100 % and 33 % on average) would hide more and cost more; suite 1 keeps
Padmé (`suites.md` §2.3).

### 3.4 Sealed metadata

Everything that would name a file or date it (path, kind, true size, times, mode, plaintext chunk
hashes, the writer ID and counter, the version vector and the
deletion marks) sits in the sealed part of its index record (`protocol.md` §4.4, `SealedMeta`),
which only read and write holders open; a cleanup's issuer, counter and the
watermark it carries sit in its own sealed part (`CleanupMeta`), which still fits 256 bytes.

```
meta   = canonical SealedMeta (or CleanupMeta) bytes (§5.2)
bucket = the least power of two that is at least max(256, len(meta) + 4)          # 256, 512, 1 024, …, 2^21
plain  = be32(len(meta)) || meta || zeros(bucket - len(meta) - 4)
aad    = folder_id || path_tag            # 64 bytes for an index record, rebuilt from its clear fields
       | folder_id                        # 32 bytes for a cleanup
nonce  = 24 bytes through the runtime's randomness trait
sealed = nonce || XChaCha(rk, nonce, aad, plain)          # field 13 of an index record, 5 of a cleanup
```

`len(sealed)` is 40 (the nonce and the tag) plus the bucket: for an index record a power of two from
256 to 2^21, so at most `MAX_SEALED_BYTES`, 2 097 192; for a cleanup 256, 512 or 1 024; any other
length is malformed. The largest metadata `protocol.md` §4.4 allows (a 4 096-byte path, 32 768
plaintext hashes and a full vector) is about 1 120 000 bytes and fills the 2^21 bucket, so an honest
writer never passes the cap; a writer whose sealed part would pass it does not write the record and
raises an issue. A reader opens `sealed` under the aad it rebuilds, reads the length, requires `4 +
len(meta) ≤ len(plain)`, the bucket to be exactly the least power of two that holds the metadata (at
least 256 bytes), and every padding byte to be zero, and parses the metadata; a sealed part padded
further than that is a writer fault on every release, so that implementations never split over it. A
sealed part therefore cannot be moved to a record of another folder or file ID, nor between an index
record and a cleanup, whose aads differ in length; the signature over the body that holds it binds
it to everything else, and its random nonce keeps two seals distinct even for one path. Failures
after the length check, a path whose tag (§3.5) is not the record's `path_tag` and a malformed dot
or vector among them, are writer faults (`protocol.md` §4.4 step 7).

**Why powers of two, and what they cost** (so that sealed peers see almost nothing).
Padmé, which pads chunks, would show a sealed
part's length to within 16 bytes at a typical record's size (128 to 511 bytes): about 8 % at about
200 bytes, up to about 12 % below 256 bytes; and under 1/16, about 6 %, from 256 bytes (§3.3); and
with it how long the path is and how many entries the vector has, that is roughly how many devices
wrote the file.
Rounded up to a power of two of at least 256 bytes, the length shows only its class: for a path of
about 90 bytes, a one-chunk record whose dot and vector name one or two devices fills 256 bytes,
three to seven 512, eight to eighteen 1 024, and nineteen or more, up to a full vector, 2 048; a
shorter path moves each boundary up by about one device for every 46 bytes, and every 34 bytes of
plaintext hashes (one per chunk) pushes it the same way, so the class cannot be told apart into
those causes. The cost is up to half of the sealed part, about a quarter on average, against Padmé's
3 %: about 50 bytes on a typical record of about 3.8 KB, most of which is its signature
(`protocol.md` §2, `threat-model.md` §5).

### 3.5 Path tags (file IDs)

An index record names its path in the clear only by a **path tag**, its file ID, so that every peer,
sealed ones included, can group the versions of one path, and only read and write holders can tell
which path a tag is (`protocol.md` §4.4, "File IDs"):

```
path_tag = BLAKE3_keyed(tk, path)          # 32 bytes; path: the UTF-8 bytes exactly as SealedMeta.path holds them
```

The hash is keyed, so nobody without `tk` can compute a tag from a guessed path (TM-14), and tags of
paths in one directory are unrelated, so they show nothing about the tree. A read or write holder
finds which records lie beneath a directory from their paths. The keys crate computes tags for the
index and protocol crates; nobody else calls BLAKE3 for them (`suites.md` §2.4). (An earlier draft
built tags as chains of hashes that sealed peers could check; signed cleanups made
that unnecessary.)

## 4. Handshake proofs

At the folder proof (`protocol.md` §3.5) each side shows that it holds a key to the folder, without
sending the key and in a way bound to the one connection. There is one proof for all three tiers:
possession of the access key `ak`, which every tier holds. The keys and values it
needs are derived here, so that the protocol crate computes none of them itself.

```
hint_key    = derive_key("licketysync/v1/handshake/hint-key", ak)          # once per folder
payload_key = derive_key("licketysync/v1/handshake/payload-key", ak)       # once per folder
hint        = BLAKE3_keyed(hint_key, folder_id || th || u8(role))         # 32 bytes
proof_key   = BLAKE3_keyed(payload_key, folder_id || th)                  # 32 bytes, the XChaCha key of the payload
```

- `th` is the transcript hash (`protocol.md` §3.3), which covers both sides' fresh nonces, and
  `role` is the prover's role byte (`protocol.md` §3.2).
- **The proof.** The prover seals a small payload under `proof_key` with `aad = hint`
  (`protocol.md` §3.5). Only a holder of `ak` derives `proof_key`, so a payload that opens proves
  that its sender holds `ak`; `proof_key` covers `th`, so it cannot be replayed into another
  connection, and the hint, which is the associated data, covers the role, so it cannot be
  reflected back to its sender. The payload names the tier the prover reports, and says whether the
  prover needs the folder's verification key (§1.4); nothing checks the tier,
  and it is shown marked "reported", like a device name, and relied on only to tell how soon a
  change of the greatest watermark owes a round on the connection (`protocol.md` §3.5), since
  nothing else in the protocol gives a peer more for a higher tier: records and chunks are verified
  by signature and hash whoever sends them, and only a key holder can open what it receives.
- Every tier holds `ak` (write and read holders derive it from `dk`), so every holder computes the
  hints and proof keys of its folders, and nobody without a key can: a relay, or anyone who knows
  only the folder ID, can neither open a proof nor tell which folder one is for. The drafts keyed
  both with the folder ID, which every person who ever saw a key string knew.
- `ak` itself keys nothing: it is only the parent of `hint_key` and `payload_key`, so no key is used
  raw for two purposes (§0).
- The folder ID in the hint and the proof key binds a key's halves (§1.3): a read or sealed key made
  from two folders' halves yields hints no holder of either folder computes.

## 5. Signed records and the canonical encoding

There are two kinds of signed record: the index record and the cleanup (`protocol.md` §4.4). Both
are public within the folder: every peer, sealed ones included, stores, verifies and forwards it.
Everything signed is a Protocol Buffers body that the signer serialises canonically and that every
verifier treats as opaque bytes: hashed, signed and forwarded exactly as received, never re-encoded.
There are no key records: no secret key ever travels inside a folder, and the one public key that
does, `folder_vk`, is accepted only when it hashes to the folder ID (§1.4, TM-9).

### 5.1 The signed envelope

```proto
message SignedRecord {
  bytes body      = 1;   // canonical bytes of an index record or a cleanup (protocol.md §4.4)
  bytes signature = 2;   // Sign(folder_sk, label, body), the label of the body's record type; 3 309 bytes
  reserved 3;            // was key_signature, a grant's proof of possession
}
```

`record_hash = H("licketysync/v1/hash/record", body)`. Two SignedRecords with equal bodies are the
same record, whatever their signatures: a receiver that already holds a record with that hash
ignores the second without verifying it (`protocol.md` §4.4 step 2). A `signature` of any length but
3 309 is malformed, and so is an encoded `SignedRecord` larger than `MAX_INDEX_RECORD_BYTES` (4 000
000
bytes, `protocol.md` §2), judged at parse, before the duplicate check. Every body begins with the
same three fields, so a parser can read the suite and type before anything else:

```proto
// Common prefix of every body: field numbers 1 to 3 mean this in every record type.
uint32 suite       = 1;   // the folder's suite; any other value is malformed
uint32 record_type = 2;   // 16 Index, 17 Cleanup; every other value is malformed (1 to 8 were the drafts' Folder and key records)
bytes  folder_id   = 3;   // 32 bytes
```

The label is `licketysync/v1/sig/index` for record type 16 and `licketysync/v1/sig/cleanup` for
record type 17. A record type a later release adds gets its own label, so a body can never be
presented as another type. Any write holder signs; every
verifier uses the folder's `folder_vk`.

### 5.2 Canonical encoding

Producers emit proto3 wire format under these rules, which prost's encoder follows; the encoding is
deterministic and every variable-length item is length-prefixed:

1. Fields in increasing field-number order, each exactly once.
2. A field whose value is the proto3 default (`0`, `false`, empty bytes or string, empty repeated)
   is omitted entirely.
3. Repeated scalars are packed; repeated messages and bytes appear in the order given and that
   order is part of the record's meaning (chunk lists).
4. Varints are minimal; no unknown fields; nested messages follow the same rules.
5. A list that the specification keys by a field (the `vector` in sealed metadata, keyed by
   `device_id`) is written sorted ascending by that key, bytewise, each key once, and a list of
   fingerprints (an index record's `replaces`, a cleanup group's `forget`) ascending, bytewise,
   without repeats.

Verifiers never re-encode a body and never require it to be canonical: the bytes received are the
bytes hashed and signed, and unknown fields inside them are stored and forwarded untouched, which is
how a newer peer adds fields an older one never sees. A field number marked `reserved` in this file
or in `protocol.md` is an unknown field to every decoder. A verifier does reject a body it cannot
parse, a field of the wrong length, a value outside its stated range, or a field that is not
repeated occurring more than once; it accepts a repeated scalar field packed or unpacked, or partly
each, concatenating the values in the order they appear (`protocol.md` §2); and it rejects a list of
fingerprints out of order or with repeats (`protocol.md` §4.4 step 1), and a reader treats a vector
out of order or naming one device twice as a writer fault (step 7), so that every verifier reads one
list the same way.

### 5.3 Index records and cleanups

An index record's body, and a cleanup's, are `protocol.md` §4.4's. Any write holder signs them with
`Sign(folder_sk, "licketysync/v1/sig/index", body)` and `Sign(folder_sk,
"licketysync/v1/sig/cleanup", body)`; every peer, sealed ones included, verifies them with
`folder_vk`, and nothing in them is charged to anyone until that signature has verified; their
sealed metadata is §3.4's. The `writer_id` inside a record's seal is the random ID that the device
which wrote it uses in this folder (`protocol.md` §4.4, "Writer IDs"; to come, its device ID until
then), as the signer claims it, and nothing proves it: every write holder signs with the same key.
With the record's `counter` it is the record's dot, which orders that device's records and which
other records' vectors name (`protocol.md` §4.4); it is never shown as the record's author. Two
records with one dot are concurrent versions (`protocol.md` §4.4); nothing in a record says which
person made it.

## 6. Key strings, words, QR codes, links and files

What a person hands to another person is one key string, nothing else: the folder ID and every
secret the tier needs are in it or derive from it, and the ID checks the verification key that a
peer sends (§1.4), whose 1 952 bytes would not fit a QR code a phone reads easily. The string is
designed for QR codes and links, not for typing: a camera reads it in one go, and the checksum
catches a damaged scan or a stray edit. The write key can also be written down as words (§6.2).

Showing a write key in any of these forms, or exporting it, requires the operating system's own user
authentication on that device (`threat-model.md` TM-39), since it is full control of the folder: the
platform's prompt (the login password, Windows Hello, Touch ID or a phone's PIN or biometrics,
polkit on a Linux desktop), or, on a device that has no such prompt, such as a headless box, the key
store's passphrase (§8.2). The rule fails closed: the prompt or the passphrase is asked at that
moment, every time; an unlocked key store, a running daemon or a local process that holds the local
API's token does not count, so nothing exports a write key without the person, but for one case:
where the key store has no passphrase, and no prompt can be shown at that moment or a program can
take it away, a program with the command line's token can set the passphrase itself and use it
(`threat-model.md` TM-39). A device that has neither such a prompt nor a passphrase-protected key
store refuses to show or export a write key until the person sets one of them. A read or
sealed key is shown on the person's explicit action alone, since neither can change anything.

### 6.1 Key strings: Bech32m

```
payload_write  = be16(suite) || ws                     # 34 bytes
payload_read   = be16(suite) || folder_id || dk        # 66 bytes
payload_sealed = be16(suite) || folder_id || ak        # 66 bytes
key_string     = Bech32m(hrp, to_5bit(payload))        # BIP-350; hrp "lsw" write, "lsr" read, "lss" sealed
```

- Bech32m, with one prefix per tier, chosen over z-base-32,
  Base58Check and Crockford base32. QR alphanumeric mode packs 45 symbols at 5.5 bits each, so any
  base-32 alphabet written in upper case fits it, while Base58's mixed case forces byte mode. Its
  alphabet omits the confusable `1`, `b`, `i` and `o`, its checksum is a 30-bit BCH code chosen for
  error detection rather than a truncated hash, and its human-readable prefix makes a pasted string
  recognisable and names its tier. z-base-32 has no checksum and Crockford's is one symbol.
- Lengths: a write key is `lsw` (3) + `1` (1) + 55 data characters + 6 checksum = **65 characters**;
  a read or sealed key is 3 + 1 + 106 + 6 = **116 characters**. By the capacity table of ISO/IEC
  18004 (table 7), 65 alphanumeric characters fit a version 3 code at error-correction level L (77)
  or a version 4 at level M (90), and 116 fit a version 5 at level M (122); the app generates
  level M.
- BIP-173 establishes its four-error detection guarantee only for strings up to 89 characters: the
  write key string has it; at 116 the code still detects every single-character error (a polynomial
  code with a non-zero constant term always does) and any other error with probability
  `1 - 2^-30`, which is what a damaged scan or a stray edit needs. Decoders accept up to 116
  characters (the `bech32` crate's 90-character default limit is lifted). A damaged string is
  refused, never repaired: the crate's error-correction API is not used (`suites.md` §3.2).
- Case: entirely lower-case in text and links; entirely upper-case in QR codes (which is what
  alphanumeric mode needs); mixed case is rejected. A QR code carries the upper-case key string and
  nothing else by default.
- Decoding, in this order, the first failure deciding: (1) the Bech32m string: a prefix other than
  the three, a bad checksum, a Bech32 (non-m) checksum, mixed case or a non-zero padding bit is
  malformed; (2) a payload shorter than 2 bytes is malformed; (3) the suite, `be16` of the first two
  bytes: suite 0 is malformed, and a suite this release does not implement is refused with "this key
  needs a newer release of LicketySync", or, for another test version's number (`suites.md` §1.1),
  with "another test version of LicketySync made this key", whatever the payload's length; (4) the
  length, under that suite: for suite 1, 34 bytes for `lsw` and 66 for `lsr` and `lss`, and any
  other is malformed. A folder ID has no further check: a wrong one names a folder no peer has.
- The secret parts of a decoded string are zeroised as soon as the key is stored (§8.2).
- The drafts' single `lsk` prefix, whose payload was a folder ID and an issued key's seed, is gone.

### 6.2 The write key as words

- The write key can also be shown and entered as 24 words:
  the BIP39 encoding of `ws` with the English word list. Checksum =
  `SHA-256(ws)[0..1]` (8 bits), appended to the 256 bits, split into 24 groups of 11 bits, each an
  index into the list. BIP39's PBKDF2 "seed" step is **not** used: the words are the secret itself.
- **Display**: lower case, numbered 1 to 24.
- **Entry**: the text is split at runs of whitespace (spaces, tabs, line breaks; leading and
  trailing whitespace ignored) into tokens, and letters are compared without regard to case. The
  checks run in this order, and the first that fails refuses the words:
  1. The number of tokens is 24; otherwise the refusal names the count ("23 words; a write key has
     24").
  2. Each token is a word of the list, or a prefix of at least four letters of exactly one word of
     the list (the English list's first four letters are unique, so four letters always suffice);
     otherwise the refusal names the position, 1 to 24, of the first token that is neither.
  3. The checksum matches; otherwise the refusal names no position, since any word may be the wrong
     one.
  Nothing is ever corrected or guessed.
- The words are another encoding of the same secret, not an owner key: whoever has them has the
  write key of that one folder and nothing else. They look like a cryptocurrency wallet's recovery
  phrase (the same list and length), which the threat model notes (TM-39).
- The words carry no suite: 24 words always mean a suite 1 write secret. A later suite defines its
  own word form (`suites.md` §5). A test version's keys are not under suite 1, so it has no words
  (`suites.md` §1.1): it shows none, and refuses good ones as it does any suite 1 key.
- Only the write key has words: read and sealed keys are 66 bytes, beyond what BIP39 encodes.

### 6.3 Link form

A link carries a key string after `#`, where browsers never send it, and may add, by the sender's
choice, current addresses:

```
https://licketysync.app/join#k=<key_string>[&a=<multiaddr>]...[&c=<base64url(cert_hash)>]
```

Rules: a link begins with exactly `https://licketysync.app/join#`, on a domain that serves nothing
but the plain page behind join links (and, in a version that has it, the browser client), and any
other beginning, whatever its host, is refused (TM-18). A secret appears **only after `#`**, never
in the path or query, and no page on that domain puts the fragment into a request, referrer or log.
The plain page never reads it; the browser client removes it from the page's address whenever the
page has one, a refused link's included (TM-18). `a` is appended only when the sender chooses. In
1.0 no program writes `c` (base64url without padding), and one that reads a link with it checks its
form and otherwise ignores it.

The rest of this paragraph is for a version with the browser client. A **browser invite**, whose
addresses and `c` are appended without a further choice, is a link made for someone to open in the
browser client, which cannot use LAN discovery or the DHT and so must be told where to dial: a
native device makes one when its person says, as they make the link, that it is for a browser, and
appends then the addresses at which a browser can reach it at that moment (its WebTransport
listener's) and, in `c`, the hash of the certificate that listener serves, which lasts at most 14
days (`suites.md`, transport). That listener is a setting of the device, off until its person turns
it on (`threat-model.md` TM-25), and making a browser invite asks to turn it on, saying what it
shows (`threat-model.md` §5, "To a network observer"). The link reaches the device only while that
certificate and one of those addresses hold, but that is no expiry: its key string is the folder's
key, and a leaked browser invite gives the folder away like any other key (`threat-model.md` §3.5).
The app or the CLI says, as it makes a browser invite, that the link carries the device's addresses
(`threat-model.md` TM-37). The browser client that opens a browser invite dials only that invite's
addresses, and relays only as its own settings allow; its own setup is still to be designed.

The folder is the one the key string names: its ID derives from the key, and `a` is a hint for
dialling, never an identity. In a version with hole-punch coordinators an `a` may be an address
through one, which names the sender's libp2p peer ID and the coordinator's, and only one that the
folder's own settings allow a punch through, never one that is a peer of one of the sender's
folders, which travels only in the peer exchange of the folders open between the two, whatever its
mode; an invite and the peer exchange of a folder's peers are the only places the sender's
coordinators travel (`threat-model.md` TM-25). The drafts' `g=` (a grant chain) is gone with grants.

### 6.4 File form

A key file is the link text, UTF-8, one line, with the extension `.lskey`. The app registers the
extension. The same rules apply as for the link; the recipient's app deletes or shreds the file
after import on request.

## 7. Making, unlinking and sharing again

There is no re-key feature and nothing in the protocol for it. These are local actions on one
device; peers see only their effects.

### 7.1 Making a folder (a new share)

A device draws a fresh write secret (§1.1), so a new folder ID and new keys at every tier. The
folder starts empty or over an existing directory (§7.2). Nothing is announced to anyone until the
device announces the folder (discovery) or gives out a key.

### 7.2 Sharing an existing directory

A new folder (§7.1) made over a directory that already holds files: the engine indexes the files
already there as the folder's first records, so they are not copied anywhere, and no history comes
with them (every first record has an empty vector and covers nothing). A device that joins the new
folder over its own copy of the same files, such as the directory of a folder it has just unlinked
(§7.3), adopts every file that already matches a record without downloading it (plan, Sync engine:
"identical content is not a change") and treats a local file that differs from the record for its
path as a concurrent version, kept as a conflict copy, never as a silent overwrite in either
direction (an engine rule, phase 1). One directory belongs to at most one folder on a
device, so a device unlinks the old folder before it shares or joins the new one over the same
directory.

### 7.3 Unlinking a folder while keeping its files

The device erases the folder's key from its key store (§8.2), stops announcing and syncing the
folder and stops proving it to peers, and leaves the folder's files in place as ordinary files.
It also keeps the folder's archive (the replaced and deleted files, `threat-model.md` TM-35) as
ordinary files outside the folder's hidden directory, so that whatever was changed or deleted before
the unlink can still be restored afterwards; where they go and how the app shows them is the app's
design (phase 3). Nothing is sent to anyone: peers simply stop seeing the device prove the folder.

### 7.4 Removing someone

Removing a person, or a device that was lost or taken, means the people who stay move to a new
folder by hand: every device that stays unlinks the old folder (§7.3); one of them shares its copy
as a new folder (§7.2); the new key is given to the others outside the client; and each joins over
its own copy. Before any of this the app advises pausing the folder, so that nothing more arrives
from the person being removed, and restoring from the archive whatever they changed or deleted,
since deletions are applied without asking, and only the archive and what is kept of a large change
(TM-35) can bring back what they took.
It states plainly:

- the removed person keeps the old folder, its key and every copy they already had;
- any device still using the old key keeps syncing with them, so every device that stays must
  unlink, and a device that misses the message keeps the old folder alive;
- sealed peers store the new folder from scratch, since its data key is new, and their copy of the
  old folder is removed only by unlinking it there;
- the old folder's history (versions, archive) does not move to the new one; the archive stays on
  each device as ordinary files (§7.3).

No record, message or protocol change supports any of this, and nothing in the old folder changes.

## 8. Keys on a device

### 8.1 Device keys

Each device draws a 32-byte **device seed** through the runtime's randomness trait at first run and
keeps it in its key store (§8.2). From it:

- The **device key**: the ML-DSA-65 key pair whose seed is
  `derive_key("licketysync/v1/key/device-ml-dsa-65", device_seed)`. It signs only the DeviceProof
  (`protocol.md` §3.4). **Device ID** = `H("licketysync/v1/hash/id/device", be16(suite) || device_pk)`
  (§0.3); Hello carries `be16(suite) || device_pk`, 1 954 bytes, so a peer always has the full key
  and computes the ID itself.
- The device's **libp2p identity**, a separate Ed25519 key,
  `Ed25519.FromSeed(derive_key("licketysync/v1/key/libp2p-identity", device_seed))`, used for
  nothing but the transport. The DeviceProof binds the two: the transcript it signs covers both
  sides' libp2p identity keys exactly as the Hellos carry them, and the transport session's own
  binding where the path has one (`protocol.md` §3.3), so a device key cannot be presented over
  another device's channel. The libp2p peer ID is stable for the life of the device seed and is
  therefore a handle by which one observer can recognise the same device across folders and
  networks; the threat model lists it as a leak.
- The device's **DHT key** (phase 2), a second Ed25519 key,
  `Ed25519.FromSeed(derive_key("licketysync/v1/key/dht-bep44", device_seed))`, which signs nothing
  but the BEP 44 mutable items the device publishes in the Mainline DHT (§2.2). It is separate from
  the libp2p identity so that a DHT crawler cannot tie an announcement to a peer ID by key equality;
  it is itself stable for the life of the device seed and so a handle for linking that device's
  announcements across days and folders, which the threat model lists ("What stays visible").

The device ID is proven only at the handshake (the DeviceProof). Inside a
folder, records carry a writer ID instead (§5.3; to come), so they do not tell which device ID wrote
them. A device seed belongs to one device: two devices with one seed (a disk image cloned with its
key store, or one seed given to machines that can run at the same time) are one device to their
peers. Cloned with the index store too, they write under one writer ID until either holds a record
of the other's (to come; for good until then), and an edit made from what either wrote meanwhile can
replace a concurrent edit of the other at the same path, the replaced file going to the archive
(`protocol.md` §4.4, "Why it is safe" 8b). A seed may pass from one machine to its successor only
when the two never run at once. The engine raises a hint when a record shows that another store
wrote under its writer ID (`protocol.md` §4.5, "Durability before transmission"), and an image meant
for cloning carries no key store. A device's counters
follow its clock and rise past every counter it has seen; one whose next counter would pass
`MAX_COUNTER`, the fixed ceiling 10 000 years after 1970 (`protocol.md` §4.4, "The counter
ceiling"), can write nothing more in that folder, and a new device seed
would not help, so the folder is shared again (§7). A browser client would keep one
device seed per installation, so that clearing a session does not make it a new device to its peers.

### 8.2 The local key store

A device keeps its device seed and, per folder, the one key it holds (its tier byte and that tier's
key string payload, §6.1). Nothing derived is stored: every key in §1.2 is recomputed from the
stored key when needed, and lives in memory only in zeroised types. A read or sealed holder also
keeps here a second copy of `folder_vk`, which is public, beside the one in the folder's index store
(§1.4).

- **With a platform keystore** (Keychain, Credential Manager, Secret Service, Android Keystore), the
  keystore holds a random 32-byte store key, made at the first start, or when a keystore that was
  locked then is unlocked.
- **Without one** (a headless Linux box, a NAS, a container), the store key is Argon2id over a
  passphrase the person sets, with `suites.md` §2.5's parameters and a fresh 16-byte salt. The
  passphrase is taken in Unicode's composed form (NFC) as UTF-8, since keyboards differ in how they
  write one accented letter.
- Setting a passphrase where the platform held the store key puts it in the platform's place, and
  the platform's copy is removed once the new file is durable; the platform may ask the person for
  that. If it is not certain to be gone, the passphrase stands and the person is told that the old
  key may still be there and how to delete it, because it opens every earlier copy of the file. It is
  certain only when every collection of the keyring is unlocked and none has it. Until then the file
  names it (`left`): each unlock tries again in silence, once the file is durable, and setting a
  passphrase again tries again and may ask.
- A device erases a folder's key from the store when the folder is unlinked (§7.3) or lowered
  (§1.3, replaced by the lower key); unlinking also removes the copy of `folder_vk` here. The file is
  written anew without it; what an SSD, a snapshot or a backup keeps of old files is out of its
  reach, and still encrypted.
- `licketysync forget-this-computer` (`local-api.md` §7.1.2) erases the platform's copy of the store
  key, then the file, unless the person's usual data directory names the same one, as a copy of it
  does. With a passphrase, a store key that the platform may still have is named only
  in the locked file (`left`), so the command says what the entry is called and that the person can
  remove it.
- A new folder's key is stored before the folder is listed. If the device stops between the two, or
  the disk then takes no more writes, the key stays without a folder. Nothing uses it, and joining
  the folder again replaces it.
- **Old copies still open** with the store key or passphrase of their time. Whoever can write the
  data directory can put one back, and an unlinked or lowered key returns with it. No file can
  prevent that. After a leaked passphrase the remedy is to share the folders again (TM-42).
- **On Linux the Secret Service's session is `plain`**: the store key crosses the person's session bus
  unencrypted. An encrypted session would hide it from a listener on that bus, but not from a program
  that asks: while the keyring is unlocked, any program of the same user gets the key without a
  prompt, and with the file the device seed and every folder key (TM-39's residuals).

**The file.** `keys`, in the service's data directory, readable by the user alone:

```
head     = "licketysync-keys" || be16(version) || u8(source) || name (16)
           || be32(memory) || be32(passes) || be32(lanes)                              # 47 bytes
contents = device_seed (32) || be32(n) || folder_1 || … || folder_n || left
folder   = be16(length) || u8(tier) || payload || u8(0)                      # no copy of folder_vk
         | be16(length) || u8(tier) || payload || u8(1) || folder_vk (1952)  # a read or sealed key's
left     = u8(0) | u8(1) || name (16)               # a store key the platform may still have
body     = nonce (24) || XChaCha(derive_key("licketysync/v1/key/key-store", store_key),
                                 nonce, aad = head, contents)
file     = head || body || H("licketysync/v1/hash/key-store", head || body)
```

- `source` 1: the platform holds the store key under `name`, 16 random bytes, and the three numbers
  are 0. `source` 2: `name` is the salt, and the numbers are Argon2id's m in KiB, t and p. `version`
  is 1.0's own, from 2 on, or a test version's number (`suites.md` §1.1). `length` counts the tier
  byte and the payload (§6.1).
- The nonce is fresh and random on every write.
- Reading, in this order: another magic is damage; another test version's number, or any other
  version, is refused as such, the latter as a newer release's; then the checksum, the source and
  the parameters (`suites.md` §2.5). So a damaged file is told from a wrong passphrase, which only
  the tag shows. The checksum is no protection: whoever changes the file can mend it, and the tag
  then refuses. In the contents, a folder twice, an unknown tier, a wrong length or a byte too many
  is damage, and a suite this release does not have is refused as in §6.1. A `folder_vk` that does
  not fit its folder ID is dropped, and asked for again (§1.4).
- A file that is damaged, newer, a link or another user's is never replaced or changed: the service
  says what is wrong and does not start. A good file that others may read keeps its contents and is
  closed to them.
- It is written whole beside the old one, made durable, and renamed over it, by the service that
  holds the lock on its data directory (`local-api.md` §2). If the disk does not confirm the rename,
  the change counts, the person is told that a power cut could undo it, and a store key that the old
  file needs is kept.
- A new store key is read back from the platform before a file depends on it, and removed if it does
  not come back right. A platform that is locked or has lost the key leaves the store locked. The two
  are told apart, since unlocking helps only the first: a lost key takes a backup of the keyring, or
  a new store and each folder's key from another device. The platform never asks the person at the
  start, only when they unlock, add a key or set a passphrase. While a keyring keeps the store
  locked, the service looks again by itself, every 12 s, and at most every 5 s while somebody asks
  for its state: a service that starts at sign-in can be there before the keyring is open.
- The file's size shows about how many folders there are, and of which tiers.

### 8.3 Linked devices (removed)

A device joins a folder by one of the folder's keys being entered there, in any form of §6. No other
device approves it, and the protocol carries no secret key.

### 8.4 Where secrets rest

| Secret | Devices | At rest |
| --- | --- | --- |
| Device seed | That device | Key store (§8.2) |
| Folder keys (one per folder, at the device's tier) | Devices that hold the folder | Key store (§8.2) |
| Keys derived from a folder key | — | Never stored; derived when needed |

All of these live in `zeroize`d types in memory and never reach logs (`suites.md` §4.1).

### 8.5 To come: format 2 of the key store

Not built; the change that builds it fixes the bytes in §8.2 and the labels in §10. Format 2 adds two
things to §8.2's file. A store that needs neither is written in format 1, which older releases read.

**A start-up key**, for a service that the computer starts when nobody can type a passphrase:

- It is 32 random bytes that the system keeps outside the data directory and gives to that
  service: on Linux an encrypted credential of the system's unit, tied to the security chip where there
  is one; in a container a file that an option names. It is never shown or printed.
- The file then holds the store key a second time, sealed under the start-up key and bound to the
  file's head. Only a store with a passphrase can have it, since a keyring is locked at that moment
  anyway.
- It is added only at an unlock where the person agreed (`local-api.md` §11.2). Finding a start-up key
  at hand is no agreement.
- When the store key changes (a new passphrase or a higher cost), it is sealed again if the start-up
  key is at hand. Otherwise the second copy is dropped and the person is told.
- When the second copy is dropped or replaced, the next unlock draws a new salt and writes the file
  under the new store key. Otherwise an old copy of the file with the old start-up key would open
  every later file. Old copies still open, as §8.2 says.
- Who can open the keys then: whoever has the computer, which opens them by itself; whoever has a full
  copy of its disk, where no chip holds the key; and any program running as the person
  (`threat-model.md` TM-39). A copy of the data directory or the home directory does not open them.

**More than one device seed**, for a portable copy: one for the folders on its own disk, and one for
each computer where its folders have places. What an index knows of the files on one disk says
nothing of another, and §8.1's rule holds: two places that can change apart are two devices. Each
seed is drawn at random and has its own index stores; folder keys are shared.

A portable copy never uses the computer's keyring. Its disk may have no permissions, so the list of
folders, computers and places and the last right settings carry a tag under a key derived from the
seed of the device for its own disk, written in the same transaction as what it covers. Before the
passphrase is given and the tag checked, nothing opens and nothing is contacted; if the tag is wrong,
nothing opens. An older copy of the whole store has a right tag, and the index stores are not covered
(`threat-model.md` §3.4).

## 9. Test vectors the keys crate must publish

The crate author generates these with the reference implementation and checks them in as data files
under `crates/keys/tests/vectors/`; reviewers re-derive them independently where a second
implementation exists (BLAKE3, ML-DSA-65, Ed25519, XChaCha20-Poly1305 and BIP39 have official
vectors, which the crate also checks, `suites.md` §4.4).

Signatures in vectors are made with the deterministic variant and must verify under both ML-DSA
crates; the production signer's are hedged, so a test checks that they verify, not their bytes.

1. **Folder derivations**: for a fixed 32-byte `ws`: the folder signing seed, `folder_vk`,
   `folder_id`, `dk`, `ak`, the hint key, the payload key, `ck`, `nk`, `hk`, `ctk`, `cck`, `rk` and
   `tk`; and, for that `ws`, the read and sealed keys' payloads.
2. **Key strings**: the three strings for the fixed `ws` in lower and upper case, and the payloads
   they decode to; rejected variants: mixed case, one flipped character, a prefix other than the
   three, a Bech32 (non-m) checksum, a write payload under `lsr` and a read payload under `lsw`
   (wrong length), payloads one byte short and one byte long, a payload of 1 byte (malformed), a
   non-zero padding bit, suite 0, a suite this release does not implement with suite 1's length and
   with another length (both refused with the newer-release message, the suite judged first), suite 1
   in a test version, and another test version's number; and
   the verification key (§1.4): the folder's own accepted, and refused with one bit flipped, one
   byte short, one byte long, under another suite number, and as a device key's hash would have it
   (the `hash/id/device` label).
3. **Words**: the 24 words for the fixed `ws`; accepted entries of them in upper and in mixed case,
   with tabs, line breaks and repeated spaces between them, and as four-letter prefixes; and
   refusals: 23 and 25 tokens (each naming its count), a token in the list's alphabet that is no
   word (naming its position), a three-letter prefix of a longer word (naming its position), and the
   right count of valid words with a bad checksum (naming no position).
4. **Device**: a fixed device seed, its device public key, the 1 954-byte Hello form
   `be16(suite) || device_pk`, its device ID, its libp2p identity public key and the libp2p peer ID
   of that key, its DHT key, and the DeviceProof signature for a fixed transcript hash `th` (32
   bytes) in both roles.
5. **Discovery**: `peer_tag` and `lan_id` for a fixed salt, folder, announcer key and minute; for a
   listener whose own minute is that minute `m`, the 11 `lan_id`s it tries (minutes `m - 5` to
   `m + 5`), among which the `lan_id` of a beacon made at `m - 5` or at `m + 5` is found and that of
   one made at `m - 6` or at `m + 6` is not (refused); a peer tag that does not match the
   authenticated identity, refused; `dht_id` for a fixed day and the two neighbours. The beacon's
   encoding is `protocol.md` §8 item 16's.
6. **Chunk**: a fixed raw chunk with compression 0: `plain_hash`, padded length, nonce, `stored`
   bytes and `cipher_hash`; one corrupt variant per failure path (bad tag, non-zero padding, payload
   length over L', empty payload, a compression code this release does not implement, a stored
   length that is not a Padmé length, a stored length over the bound, bad plain hash), and the same
   chunk under another folder's keys (a different `stored`). The chunker for the fixed `ws`, every
   value computed by an independent implementation in the test and every cut checked against the
   chunker: entries 0, 127 and 255 of `T0` and `T1`; `d_0`, `d_1`, the block AES encrypts, `c` and
   the decision for 64 zero bytes, for the bytes 0 to 63, for those with only the oldest byte
   changed, and for the window that ends the first chunk below (a cut); and the chunks' end
   offsets in 8 MiB of SplitMix64
   output from seed 0 (little-endian words), in its first 0, 1, `MIN - 1`, `MIN`, `MAX` and
   `MAX + 1` bytes, in 9 MiB of zeros, in `MIN - 64` zero bytes followed by that cutting window and
   `MIN` zero bytes (a cut at a chunk's first evaluated position, `MIN - 1`), and in the 8 MiB
   under another folder's keys (no cut in common).
7. **Padmé**: the six values in §3.3 plus 1 000 random lengths against a reference.
8. **Index record and cleanup signing and sealing**: a canonical body with two names and a
   `SealedMeta` holding a vector of two entries, its `record_hash` and signature; the `SealedMeta`
   sealed with a fixed nonce and opened with the 64-byte aad rebuilt from the record; the seal
   failing when moved to another `path_tag` or folder, or into a cleanup; a cleanup of two groups,
   its `CleanupMeta`, with a watermark, sealed under the 32-byte aad, its record hash and its
   signature under `sig/cleanup`, and the same body signed under `sig/index` (fails); a cleanup with
   no group whose `CleanupMeta` carries only a watermark, sealed, signed and verified alike;
   non-zero padding (refused); a 300-byte metadata padded to 512 (accepted), padded to 400
   (malformed) and padded to 1 024 (a writer fault: past the least power of two that holds it);
   `sealed` of 295, 297 and 2^21 + 41 bytes (malformed); a body with one bit flipped inside a bytes
   field, so that it still parses, whose signature then fails (forged); a signature by another
   folder's key (forged); two records with one dot, both verifying; and the set digests
   (`protocol.md` §4.5) of an empty subtree, of a leaf of three fixed record hashes and of a node
   over sixteen fixed child digests.
9. **Handshake inputs** (shared with the protocol crate's vectors, `protocol.md` §8): for a fixed
   transcript hash `th` (32 bytes) and the fixed folder: the hint for both roles, the proof key, and
   the sealed payload in both roles under a fixed nonce, opened again, for each reported tier with
   each `folder_key` value an honest holder sends (write: 1; read and sealed: 1 and 2); the
   same payload failing to open under another `th` and under the other role's hint; and a sealed
   key made from the halves of two folders, whose hint matches neither folder's.
10. **Labels**: for every `derive_key` label in section 10, a fixed 32-byte input and its output,
    named after the label (`suites.md` §4.4). The other modes are covered by the vectors above that
    use them.
11. **Links and files** (phase 1): a link with `k`, two `a` and a `c`, its `.lskey` file, and a
    link with the key string in the query (refused).
12. Removed.
13. **Path tags** (§3.5; shared with `protocol.md` §8 items 7 and 12): for the fixed `ws`, the file
    IDs of `docs`, `docs/notes` and `docs/notes/a.txt`, of `Docs`, and of `docs/notés` spelled with
    a composed `é` (NFC, U+00E9) and with a decomposed one (NFD, `e` and U+0301) (all different);
    the same paths under another folder's keys (other tags).
14. **Key store** (§8.2): Argon2id's store key for a fixed passphrase and salt, under the current
    parameters and the least accepted (made with OpenSSL); for a fixed store key, nonce, head and
    contents, the body and the checksum.

## 10. Label registry

Every label in use, in one place. Adding a label is a change to this table.

The modes are the ones `suites.md` §2.4 fixes: `derive_key` only from uniformly random key
material; the labelled hash `H` for identifiers over public data, the identity hashes of §0.3
included; keyed BLAKE3 where the output must mean nothing without the key, always under a key that
a `derive_key` label below made for that one use, so keyed uses have no labels of their own (the
local API's session proof alone has a random key, made for that one use, `local-api.md` §3.4); the
signature prefix `M`; and the one label given to the TLS exporter, not to BLAKE3. Removed with the
issued-keys model:
every `identity/`, `epoch/` and `wrap/` label, `folder/root-seed`, `folder/chunk-hash-key` (now
`data/chunk-hash-key`), `key/ml-dsa-65`, `key/x-wing`, `hash/id/identity`, `hash/id/key`, the keyed
`handshake/folder-hint` and `handshake/proof-key` (now the derived hint key and payload key), and
the `sig/` labels `folder`, `folder-proof`, `grant`, `grant-pop`, `rotation`, `wrap`, `revocation`,
`suspension`, `lift` and `root-rotation`. Removed with the drafts' per-writer cursors:
`hash/writer-digest`; and with an earlier draft's chains of path tags (§3.5): `hash/path-tag`.
Removed with the gear table, before any release: `data/chunk-gear-key`; added with the chunker that
replaced it: `data/chunk-table-key` and `data/chunk-cut-key`. Removed with linked devices, before
any release: `link/discovery`, `link/confirm` and `link/seal`. Replaced when signatures moved from
Ed25519 to ML-DSA-65, so that no seed serves two algorithms: `folder/signing-key` by
`folder/ml-dsa-65`, and `key/ed25519` by `key/device-ml-dsa-65`.

| Label | Mode | Material / input | Output |
| --- | --- | --- | --- |
| `licketysync/v1/folder/ml-dsa-65` | derive_key | write secret | ML-DSA-65 seed of the folder signing key (§1.2) |
| `licketysync/v1/folder/data-key` | derive_key | write secret | data key `dk` (§1.2) |
| `licketysync/v1/data/access-key` | derive_key | data key | access key `ak` (§3.1) |
| `licketysync/v1/data/chunk-key` | derive_key | data key | `ck` (§3.1) |
| `licketysync/v1/data/chunk-nonce-key` | derive_key | data key | `nk` (§3.1) |
| `licketysync/v1/data/chunk-hash-key` | derive_key | data key | `hk` (§3.1) |
| `licketysync/v1/data/chunk-table-key` | derive_key | data key | `ctk` (§3.1), the keyed-BLAKE3 key of the chunker's tables (§3.2) |
| `licketysync/v1/data/chunk-cut-key` | derive_key | data key | `cck` (§3.1), whose first 16 bytes are the chunker's AES-128 key (§3.2) |
| `licketysync/v1/data/record-key` | derive_key | data key | `rk` (§3.1) |
| `licketysync/v1/data/path-tag-key` | derive_key | data key | `tk` (§3.1), the keyed-BLAKE3 key of path tags, the file IDs (§3.5) |
| `licketysync/v1/handshake/hint-key` | derive_key | access key | keyed-BLAKE3 key of the folder hint (§4) |
| `licketysync/v1/handshake/payload-key` | derive_key | access key | keyed-BLAKE3 key that gives each connection's proof key (§4) |
| `licketysync/v1/handshake/channel-binding` | TLS exporter | empty context, 32 bytes | channel binding (`protocol.md` §3.3) |
| `licketysync/v1/key/device-ml-dsa-65` | derive_key | device seed | ML-DSA-65 seed of the device key (§8.1) |
| `licketysync/v1/key/libp2p-identity` | derive_key | device seed | Ed25519 seed of the libp2p identity (§8.1) |
| `licketysync/v1/key/dht-bep44` | derive_key | device seed | Ed25519 seed of the BEP 44 DHT signing key (§8.1, phase 2) |
| `licketysync/v1/key/key-store` | derive_key | store key | key that seals the key store's file (§8.2) |
| `licketysync/v1/hash/id/folder` | `H` | be16(suite) \|\| folder verification key | folder ID (§0.3) |
| `licketysync/v1/hash/id/device` | `H` | be16(suite) \|\| device public key | device ID (§0.3) |
| `licketysync/v1/hash/record` | `H` | record body | record hash |
| `licketysync/v1/hash/chunk` | `H` | stored chunk blob | `cipher_hash` |
| `licketysync/v1/hash/set-leaf` | `H` | be32(count) \|\| record hashes, ascending | set digest, leaf form (`protocol.md` §4.5) |
| `licketysync/v1/hash/set-node` | `H` | 16 child digests (32 each) | set digest, node form (`protocol.md` §4.5) |
| `licketysync/v1/hash/discovery-peer` | `H` | salt (16) \|\| announcer libp2p identity key (32) | peer tag (16) in the LAN beacon (§2.2) |
| `licketysync/v1/hash/discovery-lan` | `H` | salt \|\| folder ID \|\| peer tag \|\| be64(minute) | LAN beacon ID (16) |
| `licketysync/v1/hash/discovery-dht` | `H` | folder ID \|\| be64(day) | DHT ID (20) |
| `licketysync/v1/hash/transcript` | `H` | protocol ID, channel kind, channel binding, both libp2p identity keys, both Hellos | transcript hash (`protocol.md` §3.3) |
| `licketysync/v1/hash/key-store` | `H` | key store file before its checksum | checksum (§8.2) |
| `licketysync/v1/hash/page` | `H` | be64(length) \|\| bytes of each file's path, then of its contents, in order | web page digest (`local-api.md` §8) |
| `licketysync/v1/sig/index` | prefix of `M` | index record body | signed message (§5) |
| `licketysync/v1/sig/cleanup` | prefix of `M` | cleanup record body | signed message (§5) |
| `licketysync/v1/sig/device-proof` | prefix of `M` | transcript hash \|\| role | signed message (`protocol.md` §3.4) |

## 11. Phase map

| Section | Phase |
| --- | --- |
| 0, 1, 2.1, 3 (3.5 included), 4, 5, 6.1, 6.2, 8.1 (device key and libp2p identity) | 0 |
| 2.2 LAN, 6.3 link, 6.4 file, 7 (making, unlinking, sharing an existing directory), 8.2 key store and Argon2id | 1 |
| 2.2 DHT, 8.1 DHT key; sealed tier in real use | 2 |
| 6 showing and exporting keys in the app, with the operating system's authentication for a write key | 3 (the CLI's export in phase 1) |
| 6.3 `c` and browser invites | with the browser client, not in 1.0 |

The keys crate implements the encodings of 6.1 and 6.2 in phase 0, with their vectors, since it
already has both; the app's entry and display of them are phase 1 and phase 3.
