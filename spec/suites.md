# LicketySync cryptographic suites

Version 3. This file names
every algorithm, parameter and crate that may perform cryptography in this workspace, the apps and
any browser client. It is normative: first-party code uses nothing that is not listed here, and a
change that needs something else adds it here first, with the reason, and is reviewed as a change to
the key model. `threat-model.md` says what these choices must achieve (TM-5, TM-11, TM-12, TM-30,
TM-33); `keys.md` says which key is derived from which and holds the label registry and every
associated-data layout; `protocol.md` says where each primitive appears on the wire. This file
refers to both by topic, never by section number, so that they can be reorganised without breaking
it.

The plan's Security paragraph lists the approved crates by name and its Encrypted connections
section lists the algorithms; this file pins versions, fixes parameters and encodings, and records
what was checked on 2026-10-14.

## 1. The rule: suites are whole sets

A suite is one complete set of algorithms that work together, identified by one number. There is no
negotiation of individual parts, because a menu of parts is what let SSL's cipher-suite lists be
downgraded (FREAK, Logjam, POODLE) and what TLS 1.3 fixed by shrinking the menu to a handful of whole
suites.

- **Every record and every key carries a suite number.** It is an unsigned 16-bit integer. 0 is
  invalid and never appears on the wire or on disk. 1 is the suite in section 2, and 65 280 to
  65 535 are test versions' (section 1.1). A record, key,
  signature or encrypted blob is entirely under one suite; its suite number is inside the signed or
  authenticated bytes, so it cannot be changed without detection.
- **A suite is a whole set, never a menu.** It fixes the signature, the data cipher, the hash, the
  key derivation and the passphrase function together. Code never combines a part of one suite with
  a part of another, and no message offers a choice of parts.
- **Suite lists in Hello are bound to the transcript.** Each side's Hello lists the suites it
  supports, preferred first. Both lists are included in the handshake transcript that the session
  keys authenticate, so if either side sees a list other than the one its peer sent, the handshake
  fails and the connection is dropped (TM-30). A downgrade is therefore detected, not negotiated.
  `protocol.md` specifies the transcript.
- **A folder's suite is fixed by its keys.** Every key string of a folder
  carries its suite and the folder ID hashes it, so every key and every record of a folder is under
  that one suite, and a record that names another is malformed. There is no per-folder minimum suite
  and nothing moves a folder to another suite: a folder under a newer suite is a new folder, made by
  unlinking and sharing again (`keys.md`, making, unlinking and sharing again). This replaces the
  drafts' rotation to a new suite and their root-rotation record.
- **Retiring an algorithm drops its suite.** A release that retires a weak algorithm stops making
  folders under its suite, and a later release removes the suite from the set the code will use at
  all; the app offers to share again, under a current suite, every folder still under the retired
  one.
- **Where a suite pairs two algorithms, both are required.** A later suite that pairs a classical
  and a post-quantum algorithm uses both, and both must succeed; there is no mode that accepts one
  of the two (TM-33). Suite 1 pairs none: its signature is ML-DSA-65 alone (section 2.2 says why).

### 1.1 Test versions

Versions before 1.0 owe nothing to each other or to 1.0: each may change what is sent and stored,
and none reads what another wrote. So that none of it is ever taken for 1.0's, they use names and
numbers of their own, which all carry one number N (`Suite::TEST_VERSION`, 1 to 255, now 1):

- **Folders** are under suite 65 280 + N in place of suite 1, with the same algorithms, sizes and
  labels. The number is in the folder's key strings and records and hashed into its ID, so the same
  secret names another folder in every version. Hello lists it. 65 280 to 65 535 are kept for this
  and never become a real suite.
- **The sync protocol** is `/licketysync/sync/0.N`, and every other protocol name a test version adds,
  such as the relay's, ends in `0.N` too.
- **The daemon's store and its key store** carry 65 280 + N as their format number.
- **The write key's 24 words are not offered**, shown or read, since they name no suite (`keys.md`
  §6.2).
- **The device key stays under suite 1**: it opens no folder, and the protocol's name is in the
  transcript that it signs.

N is no release number. It rises with every change after which a version cannot work with, or
read the data of, the one before. Whatever is of another N is refused as "another test version's"
and left alone; the folder's files stay, and it is shared again under a new key: a secret never
moves to another suite number, since the data key does not depend on it and one nonce would then
come with two folder IDs (`keys.md` §3.2).

Beacons and mDNS names keep one form: they carry a hash of the folder ID, so they match no folder
of another version.

1.0 uses `/licketysync/sync/1`, suite 1 and format numbers of its own, from 2 on, since 1 was used
before test versions had numbers. It offers the words, and refuses a test version's keys and data as
such.

## 2. Suite 1

Suite 1 is ML-DSA-65 for signatures, XChaCha20-Poly1305 for data, BLAKE3 for hashing and key
derivation, AES-128 for where chunks end, Argon2id for passphrases (the local key store),
and TLS 1.3 or Noise on the transport. The 256-bit symmetric parts survive a quantum computer
(Grover halves them to 128 bits); AES-128's key, which Grover would bring to about 64 bits of work,
guards only where chunks end (section 2.7). ML-DSA-65 is designed to resist one (NIST security
category 3). Ed25519 remains only where libp2p and BEP 44 fix it, for the transport identity and the
DHT key (section 2.6); `threat-model.md` TM-33 states what a quantum forger could do there. The
record layer has no public-key encryption at all: no key is ever wrapped to anyone.

| Role | Algorithm | Crate (pinned range) | Sizes |
| --- | --- | --- | --- |
| Signature | ML-DSA-65 (FIPS 204), pure, hedged, empty context | `aws-lc-rs` 1; `ml-dsa` 0.1 in the browser client and the simulator | public key 1 952, signature 3 309, secret a 32-byte seed |
| Transport identity and DHT key | Ed25519 (RFC 8032) | `ed25519-dalek` 3 | public key 32, signature 64, secret a 32-byte seed |
| Data encryption | XChaCha20-Poly1305 | `chacha20poly1305` 0.11 | key 32, nonce 24, tag 16 |
| Hash and key derivation | BLAKE3: hash, keyed hash, derive_key | `blake3` 1 | output 32, key 32 |
| Chunk boundaries | A pair of tabulated Toeplitz hashes, then AES-128 (section 2.7) | `aes` 0.9 | window 64, digest 16, key 16, 20 bits read |
| Passphrase | Argon2id v1.3, m = 64 MiB, t = 3, p = 4 | `argon2` 0.6 | salt 16, output 32 |
| Transport | TLS 1.3 with X25519MLKEM768 over QUIC and TCP (only that group on every QUIC and TCP connection and native circuit before 1.0); Noise XX inside WebSocket, WebTransport and WebRTC (the WebSocket path is classical end to end as `libp2p-websocket` ships; its outer TLS is made post-quantum, or WebSocket left out, before 1.0; no WebSocket is plain, section 2.6) | `rustls` 0.23 on `aws-lc-rs` 1; `libp2p-tls`, `quinn` 0.11, `libp2p-noise`, `libp2p-websocket`, `libp2p-identity` | as the transports specify |

### 2.1 Key encapsulation (removed)

Suite 1 has no key encapsulation. The drafts wrapped the folder's data key to every
issued key with X-Wing (X25519 + ML-KEM-768) through HPKE, so that sealed peers could store wrapped
keys for years; with three shared folder keys there is nobody to wrap to, and no wrapped key is
stored anywhere. Folder keys move only as key strings or words, outside the protocol. The `hpke`,
`x-wing` and `ml-kem` crates leave the approved list (section 3.1), and `deny.toml` carries no
entries for them.

### 2.2 Signatures: ML-DSA-65

Index records and cleanup records are signed with the folder's signing key, and the handshake's
DeviceProof with the device key; a forged signature is a forged change or a forged identity. Nothing
else is signed in suite 1: the folder proof is a sealed payload, not a signature (`keys.md`,
handshake proofs).

- **The algorithm.** ML-DSA-65 as FIPS 204 defines it, `ML-DSA.Sign` and `ML-DSA.Verify` (pure, not
  HashML-DSA). Public key 1 952 bytes, signature 3 309 bytes, secret a 32-byte seed. There is no
  Ed25519 half: a hybrid would guard against a break of ML-DSA by classical means, at the price of
  two algorithms in every check, and was rejected, as was SLH-DSA-128s, whose signing takes seconds
  on a Raspberry Pi 4.
- **Domain separation.** Every signed layout has a label. The bytes signed are `M = label || 0x00 ||
  body`, where `label` is the ASCII string `licketysync/v1/sig/<type>` and `<type>` one of the names
  `keys.md` registers (`index`, `cleanup`, `device-proof`, and any the browser bundle manifest
  adds). No label holds a zero byte, so `M` parses one way only and no message of one type is a
  message of another. For a record, `body` is its canonical encoding, which already contains the
  suite number. A label is never reused for two layouts from the first release on; a layout change
  is a new label.
- **The context string is empty.** FIPS 204's `ctx` would do the label's work, but `aws-lc-rs`
  offers it only behind its `unstable` feature. The label in `M` separates as well, since ML-DSA
  signs all of `M`, and it is the same construction whatever a later suite signs with.
- **Signing is hedged.** FIPS 204's default: each signature mixes 32 fresh random bytes with the key
  and the message, which protects the key against faults and some side channels that repeat a
  computation. The security does not rest on that randomness: with a constant in its place it is the
  deterministic variant, which is as unforgeable, so a weak generator cannot leak the key as it does
  with ECDSA. `aws-lc-rs` signs only this way and draws the bytes itself (section 4.3). One body
  signed twice therefore has two valid signatures; a record is identified by the hash of its body,
  never of its signature. Signing can return an error; the write or handshake then stops and the
  cause is raised, with nothing sent unsigned.
- **The deterministic variant** (32 zero bytes for the random ones) is for test vectors and the
  simulator, whose runs must replay to the byte. It is `ml-dsa`'s, behind the keys crate's feature
  `deterministic-signing`. The runtime chooses the signer, as it supplies randomness, so building
  the feature in never changes what a production runtime signs with, and `daemon`, `cli`, `decrypt`
  and `net` never turn it on: `ci/no-test-signer.sh`, which `gate.sh` and CI run, fails if `cargo
  tree -e no-dev` finds `ml-dsa` beneath any of them.
- **Strict decoding.** A public key is exactly 1 952 bytes and a signature exactly 3 309; anything
  else is malformed and refused before any crate parses it. The length check on the key is
  first-party code, because `aws-lc-rs` also accepts a key as DER; and it tries DER first, so a raw
  key whose first bytes read as DER would be refused. The keys crate therefore hands it every key
  inside the fixed 22-byte SPKI header of an ML-DSA-65 key. Every 1 952-byte string is one
  valid key (`keys.md` §0.3). In a signature, FIPS 204's decoding fixes one encoding: hint positions
  strictly ascending in each polynomial, unused hint bytes zero, and `z` within its bound; the
  verifier refuses the rest, and vectors pin each case.
- **No strict mode is needed.** Ed25519's strict verification answers three weaknesses that ML-DSA
  does not have. *Malleability*: ML-DSA is designed to be strongly unforgeable, so nobody without
  the key can turn one valid signature into another. *Small-order keys*, under which one signature
  verifies for many messages: there are none, and the message hash covers the hash of the public
  key, so a signature belongs to one key. *Two encodings of one key*: there is one. Verification has
  no lenient mode to avoid.
- **IDs.** Where a folder or device is identified, the ID is the 32-byte labelled hash
  `H("licketysync/v1/hash/id/<kind>", be16(suite) || public_key)` of section 2.4, with `<kind>`
  `folder` over the folder's verification key or `device` over a device key. Key strings carry the
  folder ID and not the key, which a peer supplies and the ID checks (`keys.md` §1.4).
- **Keys from seeds.** The folder's signing key comes from
  `derive_key("licketysync/v1/folder/ml-dsa-65", write secret)` and a device's from
  `derive_key("licketysync/v1/key/device-ml-dsa-65", device seed)`: each is the seed `ξ` of FIPS
  204's `ML-DSA.KeyGen_internal`, loaded with `PqdsaKeyPair::from_seed`. Only the write secret and
  the device seed are stored.
- **Cost.** On one core of a laptop (Intel i5-1145G7, `aws-lc-rs` 1.20.0 with AVX2, a 530-byte
  message, on a machine shared with other work): key generation 42 µs, signing 135 µs on average
  (signing retries at random, so single signatures vary), verifying 43 µs, against 41 µs for
  Ed25519's strict verification there. `ml-dsa` 0.1.3 signs in 0.56 ms and verifies in 59 µs. A
  Raspberry Pi 4, a phone and WebAssembly are still to be measured, before 1.0. What signatures cost
  is bytes, about 3.2 KB a record, not time (`protocol.md` §2).
- **Not now.** One signature over the root of a batch of records would cut both the bytes and the
  signing; it is a later optimisation.

### 2.3 Data encryption: XChaCha20-Poly1305

The plan allows XChaCha20-Poly1305 or AES-256-GCM; suite 1 uses XChaCha20-Poly1305.
Its 192-bit nonce makes the content-derived nonces that sealed-peer deduplication needs safe, since
the space is far too large for a derived nonce to collide with any random one, and it has no hardware
dependence, so the browser build and old ARM devices run it at full speed and without the timing side
channels of software AES. AES-256-GCM, with its 96-bit nonce, may become a later suite.

**Definition.** XChaCha20-Poly1305 as in draft-irtf-cfrg-xchacha-03: HChaCha20 derives a subkey
from the key and the first 16 bytes of the nonce, then ChaCha20-Poly1305 (RFC 8439) runs with the
remaining 8 nonce bytes. Key 32 bytes, nonce 24 bytes, tag 16 bytes, ciphertext length = plaintext
length + 16. It is a CFRG draft rather than an RFC, and the most widely deployed AEAD in libsodium
and its ports; its construction is a thin, standard extension of RFC 8439. Crate `chacha20poly1305`
0.11, type `XChaCha20Poly1305`; this crate has had one security audit (NCC Group, 2020, no
significant findings).

**Nonce rules (TM-12).**

1. **Chunks: content-derived.** The nonce of a chunk is the first 24 bytes of BLAKE3 in keyed mode,
   keyed with the folder's chunk-nonce key (derived from its data key under its own label,
   `keys.md`, keys derived from the data key), over the plaintext chunk exactly as it is encrypted,
   header and Padmé padding included. The same plaintext under the folder's key therefore yields the
   same ciphertext, which lets a sealed peer verify and deduplicate; two different plaintexts cannot
   share a nonce under one key unless BLAKE3 collides. This is the plan's sealed-peer rule, and its
   cost is stated in `threat-model.md` section 5: identical chunks look identical.
2. **Everything else: random.** Every other encryption (the sealed metadata of index records, the
   handshake's proof payload, the local key store) uses 24 bytes drawn through the runtime's
   randomness trait, which the operating system's generator backs in production (section 4.3),
   fresh for every encryption and never stored for reuse.
3. **Never reuse on re-encryption.** A (key, nonce) pair is used twice only when the plaintext
   **and** the associated data are both byte-identical, because the Poly1305 key is the first block
   of the keystream for that (key, nonce) and a second message under it with different bytes forges
   or leaks. Rule 1 makes this true for chunks: the nonce is a function of the padded plaintext, and
   the chunk associated data, the folder ID, is a function of the key and the suite, and a key is
   used under one suite only (1.1), so identical plaintext under one key always meets identical
   associated data. A folder's keys never change, and a folder that needs new keys is a new folder
   with all-new keys, so no (key, nonce) pair crosses folders.
4. **One key, bounded use.** No counter is kept, and none is needed: a chunk is at most 4 MiB
   (`MAX_CHUNK_PLAINTEXT`), far below the 2^38-byte message bound; derived chunk nonces collide only
   if BLAKE3 does; and a 192-bit random nonce stays collision-free far beyond any number of records
   a folder will hold (2^64 random nonces under one key collide with probability below 2^-64).

**Compression before encryption.** A chunk may be compressed before it is padded and encrypted
(`keys.md`, chunk encryption; the code sits inside the ciphertext). Compression under encryption is a
CRIME-style length channel: when bytes an attacker can influence share a chunk with secrets, the
padded ciphertext size reveals how well the two compressed together. Padmé blunts the channel (2 KiB
granularity at 64 KiB, 128 KiB at 4 MiB) and does not remove it. Phase 0 uses no compression; the
release that enables one states the channel in `threat-model.md` section 5 and on the site before it
ships.

**Associated data.** Always present and never empty. The caller's specification names it: `keys.md`
for chunks and sealed metadata, `protocol.md` for the handshake payload. Every layout binds at least
the folder and whatever identifies the place (a chunk's `folder_id`; an index record's sealed
metadata `folder_id || path_tag`, 64 bytes, and a cleanup's `folder_id`, 32 bytes, `keys.md` §3.4;
the proof payload's hint, which is keyed with a key derived from the folder's access key and covers
the folder ID, the transcript and the prover's role), so a ciphertext cannot be moved to another
folder, file ID, kind of record or connection; the signature over the record that holds a sealed
part binds it to the rest of that record, and the suite is bound by the key, which exists under one
suite only.

**Padding.** Chunks are padded before encryption with Padmé (Nikitin et al., PURBs 2019),
exactly as `keys.md` defines it (Padmé padding). A chunk's padded size is the one size a sealed peer
reads (`protocol.md` §4.4), so this is the padding scheme for chunk sizes: each size is shown to
within about 3 % from 64 KiB, about 6 % from 256 bytes to 64 KiB and about 12 % below that, at a
cost of at most as much, 3 % on average, plus the 40 bytes of nonce and tag (`keys.md` §3.3
tabulates it). Sealed metadata is padded to a power of two of
at least 256 bytes, exactly the least one that holds it (`keys.md` §3.4), so that
its length shows a sealed peer only a size class, not
how long the path is nor how many devices wrote the file; it costs up to half of the sealed part,
about a quarter on average, some 50 bytes of a typical index record's 3.8 KB (`protocol.md` §2).
Both are written in this workspace, in the `keys` crate, because no approved
crate provides them; `threat-model.md` TM-5 permits them by name. Neither is a cryptographic
primitive: a mistake in either leaks sizes, never contents.

### 2.4 Hashing and key derivation: BLAKE3

BLAKE3 has three modes that are domain-separated from each other by construction: plain hashing,
keyed hashing, and key derivation from a context string. Suite 1 uses them for four jobs, each with
its own rule, so no two jobs can produce the same output from the same input. `keys.md`'s label
registry lists every label in use and is the one place a label is added; the table below copies it
and must stay identical to it. Output is always 32 bytes, truncated only where `keys.md` says so (a
16-byte LAN beacon ID and peer tag, a 20-byte DHT ID, the 24-byte chunk nonce, the two 8-byte halves
of each entry of the chunker's tables, and the 16-byte AES key taken from the chunk cut key) and in
a conflict copy's name, which shows the first 4 bytes of its record hash, or 16 when shortened
(`protocol.md` §4.4); the extendable-output mode is not used. Crate `blake3` 1 in its default build,
which is not pure Rust: on x86-64 its build script compiles the upstream assembly with `cc`, and on
little-endian AArch64 the C NEON code (the `pure` feature would turn both off); WebAssembly gets
SIMD only through the `wasm32_simd` feature, which is not enabled, so the browser build runs the
portable Rust code. Its unsafe and foreign code is accepted and shows in cargo-geiger's report. The
`rayon` feature may be used for large files, nothing else.

- **The labelled hash `H` for every identifier and link over public data.** `H(label, x) =
  BLAKE3(label || 0x00 || x)`, with `label` an ASCII label under `licketysync/v1/hash/`. It names
  folders and devices, records and stored chunks, the discovery hashes, the handshake transcript,
  the set digests that reconcile index records, and the web page's files. Plain
  `BLAKE3(x)` without a label appears nowhere in first-party code: the label is part of the hashed
  bytes, so a hash of one kind can never equal a hash of another kind over the same bytes. The
  identity rule is `H("licketysync/v1/hash/id/<kind>", be16(suite) || public_key)` with `<kind>`
  `folder` (over the folder's verification key) or `device`, as `keys.md` fixes them, so a device
  key misused as a folder key, or the reverse, cannot produce a matching ID.
- **The keyed hash where the output must mean nothing without the key.** `BLAKE3_keyed(k, x)` with a
  32-byte key `k` that a `derive_key` label made for that one use, so the keyed input carries no
  label of its own: the plaintext chunk hash `plain_hash` under the folder's chunk-hash key (TM-14);
  chunk nonces under the chunk-nonce key (section 2.3); the handshake's folder hint under the hint
  key and its proof key under the payload key, both derived from the folder's access key; the path
  tag, a file's ID, under the path-tag key, so that nobody without a key can compute one (`keys.md`
  §3.5, TM-14); and the chunker's two tables under the chunk-table key (`keys.md` §3.2, section
  2.7). Every key holder at every tier derives the access key and nobody else can, so the hint and
  the proof key are secret from everyone without a key to the folder (a network observer, a relay, a
  connected peer with no key), from whom they hide which folder the other side is proving; the
  sealed payload that opens under the proof key is what admits a peer. The drafts keyed both with
  the folder ID, which every person who ever saw a key string knew. One key is random instead of
  derived, made for its one use: the key of the local API's session proof (`local-api.md` §3.4).
- **`derive_key` for every purpose key, from uniformly random key material only.**
  `derive_key(label, material)` with a registered label and 32 bytes of uniformly random material: a
  write secret, a data key, an access key, a device seed, a store key (random, or Argon2id's output,
  section 2.5). Every key in the system comes from its parent this way, so no key serves two
  purposes (TM-11). The material is never public data, which is `H`'s job, and never a passphrase
  (section 2.5).
- **The signature prefix** `M = label || 0x00 || body` under `licketysync/v1/sig/` (section 2.2) is
  the fourth labelled use; it is signed, not hashed.
- **The TLS exporter label**, `licketysync/v1/handshake/channel-binding`, is given to TLS 1.3's
  exporter (HKDF, inside rustls), not to BLAKE3; it is registered so that no other use takes it.

**Who may call BLAKE3.** Only the `keys` crate, which owns all of the workspace's cryptography,
identifiers and hashes, and inside it only its labels module (`crates/keys/src/labels.rs`), so that
every hash in the workspace is one of the four jobs above under its label. The one exception is the
local API's session proof (`local-api.md` §3.4), a keyed hash without a label under a random key
that serves nothing else: it is `crates/api/src/proof.rs`, since the web GUI computes it too and has
no use for the rest of `keys`. On main `protocol` and `index` are stubs with no dependencies.
`protocol` is to depend on `keys`, take the folder hint and the proof key from it, and build the
transcript hash with its labelled hash (`labels::labelled_hash`); it computes no hash itself and
never sees plaintext. `index` uses `keys`'s record hash, its path-tag helper and its set-digest
helper. `keys` depends on neither. The control is cargo-deny: `deny.toml`'s `blake3` and
`chacha20poly1305` entries list `licketysync-keys` as their only wrapper, and `blake3`'s
`licketysync-api` too, so that no other crate may depend on either. In `keys`, `protocol` and `api`,
a Semgrep tripwire (`.semgrep/project.yml`) flags every call into `blake3` (`hash`, `keyed_hash`,
`derive_key`, and a `Hasher` from `new`, `default`, `new_keyed` or `new_derive_key`) and every `use`
or `extern crate` of it, except in `keys`'s labels module, which it excludes by path (as it does
`api`'s `proof.rs` for calls, never for imports), in the crates' integration tests and out-of-line
`tests.rs` modules, and inside a `mod tests`; so the qualified paths the first rule matches are the
only way to reach the crate. It catches mistakes, not intent: Semgrep does not resolve paths, so a
call it cannot parse, such as one inside a macro, passes. The cases it must and must not flag are in
`.semgrep/tests/project.rs`, which CI runs with `semgrep --test` before the scan; the exclusion by
path is exercised by the scan itself.

**Label format.** A label is ASCII, lowercase, from `a-z`, `0-9`, `-` and `/`, and reads
`licketysync/v1/<area>/<purpose>`: `<area>` groups labels by what they derive from or serve
(`folder`, `data`, `key`, `handshake`, `hash`, `sig`), and `<purpose>` is one or more
`/`-separated words. The prefix `licketysync/v1/` is reserved for suite 1; suite 2 uses
`licketysync/v2/`. Every label is a `const` in `keys`'s label registry
(`crates/keys/src/labels.rs`), which the other crates import; every `derive_key` label has a test
vector of its own (section 4.4), and every other label is exercised by the vectors of the
construction that uses it, so a changed label fails a test. The table below is `keys.md`'s registry,
copied row for row and byte for byte so that the two can be compared mechanically; the section
pointers inside it are the registry's own and refer to `keys.md` and `protocol.md`, the one place
this file carries a section number of either. Removed from the drafts: `hash/writer-digest`, the
`identity/`, `epoch/` and
`wrap/` labels, `folder/root-seed`, `folder/chunk-hash-key`, `key/ml-dsa-65`, `key/x-wing`,
`hash/id/identity`, `hash/id/key`, the keyed `handshake/folder-hint` and `handshake/proof-key`, and
the `sig/` labels of the drafts' key records, the Folder record, the folder proof and the grant
proof of possession. Removed with the gear table, before any release: `data/chunk-gear-key`;
added with the chunker that replaced it: `data/chunk-table-key` and `data/chunk-cut-key`. Removed
with linked devices, before any release: `link/discovery`, `link/confirm` and `link/seal`. Replaced
with the signature: `folder/signing-key` by `folder/ml-dsa-65`, and `key/ed25519` by
`key/device-ml-dsa-65`. Since the drafts never shipped, the rule that a label is never reused
applies from the first release on.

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

BLAKE3's own guidance for `derive_key` contexts is "[application] [commit timestamp] [purpose]"; the
format above drops the timestamp in favour of the registry and the version segment, which give the
same global uniqueness.

### 2.5 Passphrases: Argon2id

A passphrase protects a key store on a device with no platform keystore (a headless Linux box, a NAS,
a container) and any other place `keys.md` names where a human-chosen secret unlocks key material. It
is never used to stretch a write secret or the write key's words, which already hold 256 bits of
entropy. `crates/keys/src/key_store.rs` is the one place that calls Argon2id.

**Parameters.** Argon2id, version 0x13 (1.3), memory m = 65536 KiB (64 MiB), iterations t = 3,
parallelism p = 4, salt 16 bytes through the runtime's randomness trait, output 32 bytes.
These are RFC 9106 section 4's second recommended option, chosen over the first
(2 GiB, t = 1) because phones and the browser build must run it. Crate `argon2` 0.6 with the
`zeroize` feature; the parameters are passed explicitly, never the crate's defaults.

**Minimum accepted.** m ≥ 19456 KiB, t ≥ 2, p ≥ 1, salt ≥ 16 bytes: the memory floor equals OWASP's
19 MiB option, and its lower-memory options are refused. A key store that asks for less is refused as
corrupt rather than derived with weak parameters. **Maximum accepted:** m ≤ 1048576 KiB (1 GiB),
t ≤ 16, p ≤ 16, so that a file someone else changed cannot ask for memory without limit or for hours.
1 GiB can still be more than a small device has: unlocking then fails, or the system ends the service.

**Raising them later.** The parameters and salt are stored in clear beside the ciphertext, in the
key-store format (`keys.md`, the local key store), so a newer release derives with whatever the stored parameters say. When a release raises
the defaults, the store is re-encrypted under the new parameters the next time the person unlocks it,
which is the only time the passphrase is available; a release never changes them silently.

**The exported root file (removed).** The drafts exported the owner key as an age file
whose passphrase recipient is scrypt, the one passphrase not under Argon2id. There is no owner key,
so there is no such file, and the `age` crate leaves the approved list (section 3.1).

### 2.6 Transport

The transport suite is separate from the record suite and is negotiated by libp2p (protocol
identifiers in multistream-select), because the transport protects the path and the record suite
protects the data: content, names and structure are encrypted under the folder's keys before they
reach any transport, so the transport adds forward secrecy for the session and hides from a network
observer what a sealed peer would otherwise see (threat model section 5).

**One security protocol per transport.** Each transport offers exactly one security protocol, so
multistream-select has nothing to choose between before either side is authenticated: TLS 1.3 on
QUIC and on TCP; Noise only inside WebSocket, WebTransport and WebRTC, where TLS is not offered (a
circuit in a version with the browser client is the one exception, and only on the listening side:
"Circuits", below). On TCP, a listener offered any other security protocol answers `na`
(multistream-select) and the connection ends without being established, when the dialer gives up or
the handshake timeout passes (`net` tests the Noise and plaintext refusals and the handshake
timeout); on QUIC nothing is offered, TLS being part of QUIC. This qualifies the plan's "nothing is
negotiated before the secure channel exists": libp2p does negotiate the security protocol, so the
sentence is made true by giving it one candidate per transport (threat model, section 3.1 and TM-1).
What the rule does not prevent is the choice of transport: an attacker who blocks UDP and raw TCP
steers a dialer onto the WebSocket path, whose Noise handshake is classical, and whose outer TLS is
classical too: `libp2p-websocket` 0.46.0 builds its rustls configuration on rustls's `ring`
provider, which offers X25519, P-256 and P-384 and no post-quantum group, and has no way to be given
another provider. A WebSocket session is therefore classical end to end. It is still encrypted and
authenticated, so nothing the record layer protects is weakened, but a recording of it is readable
by a future quantum computer up to what a sealed peer sees, as the threat model's quantum entry (its
section 5) states **(deviation from the plan's post-quantum transport; required before 1.0: a
reviewed patch to, or an upstream change in, `libp2p-websocket` that accepts a provider, so that its
outer TLS is built on `aws-lc-rs` and offers X25519MLKEM768, a native dialer offering it alone; if
neither is ready, 1.0 ships without the WebSocket transport)**. The Noise inside stays classical
even then, so what the person's own reverse proxy sees after it ends the outer TLS, or a recording
made beyond it, is open to a future quantum computer up to what a sealed peer sees; any other device
that ends the outer TLS is refused (the binding, below). It also builds with
`with_safe_default_protocol_versions()`, so its outer TLS accepts TLS 1.2 whenever rustls's `tls12`
feature is on, and in rustls 0.23 `tls12` is a default feature, on unless every crate that depends
on rustls disables default features; the change that adds `net` checks `cargo tree -e features -i
rustls` for that and keeps it off.

**TLS on every WebSocket.** Every WebSocket runs inside TLS (`/tls/ws` or `/wss`); a plain WebSocket
(`/ws` or `/x-parity-ws`) is never dialed, listened on, accepted or advertised, on a local network
or anywhere else, and a reverse proxy in front of a listener speaks TLS to it as well. A listener's
certificate is the person's own, Let's Encrypt's through `rustls-acme` when turned on, or otherwise
a self-signed one it makes when it starts: ECDSA P-256 through `rcgen` on `aws-lc-rs`, valid at most
14 days, naming no peer, host or device, its key never stored; like the WebTransport certificate's
key (section 4.1) it may stay in memory after use, so a reader of that memory could end that
listener's outer TLS unseen, for at most 14 days. A WebSocket dial always names the peer ID it
expects, and a native dialer accepts any certificate on the outer TLS, a self-signed one included,
because the Noise handshake inside authenticates the peer by that peer ID; its verifier skips the
chain and name checks and still verifies the TLS 1.3 CertificateVerify signature through
`aws-lc-rs`. All of this arrives with the `libp2p-websocket` change required before 1.0 above: as it
ships, it builds its TLS on `ring` and checks a server's certificate against the web PKI, so until
then a native dialer reaches only a publicly trusted certificate; from that change every WebSocket
listener serves TLS 1.3 on `aws-lc-rs` with X25519MLKEM768 first. Browsers refuse a self-signed
certificate on `wss` unless the person accepts it, so a browser client reaches a device through
WebTransport with certificate hashes or a publicly trusted certificate; the self-signed certificate
serves native peers and a reverse proxy, whose own public TLS this file does not govern.

**The outer certificate is bound to the Noise handshake**, so a device in the middle cannot end a
native dialer's outer TLS unseen. The listener, the Noise responder, reports in its handshake
payload's extensions (`webtransport_certhashes`, the field `libp2p-noise` already carries for
WebTransport, in message 2, encrypted and authenticated by the handshake) the SHA-256 multihash of
every certificate a dialer may see in front of it: the one it serves and, behind a reverse proxy,
the proxy's public certificate, which the person gives the listener and which it reads again when it
changes; it keeps reporting the previous certificate's hash until that certificate expires, so a
renewal does not break dials, unless the person marks the change as a replacement of a compromised
certificate, which drops it at once. The native dialer, the initiator, builds the Noise
configuration for each connection from the certificate that connection's outer TLS presented, never
one shared across dials, and requires its hash to be among those reported; a dial with no
certificate hash fails, since `libp2p-noise` skips the check for an empty set. On a mismatch
`libp2p-noise` fails the handshake (`UnknownWebTransportCerthashes`) as it finishes, after the
dialer has sent message 3 and before it opens or accepts any stream, and the connection closes. Only
the listener reports a hash: the outer TLS carries no client certificate, and the dialer's identity
is proved inside Noise. An attacker that ends the outer TLS and relays to the listener, or a
corporate proxy that inspects and re-signs it, therefore gets a failed handshake; such a proxy
cannot carry a native dialer's WebSocket, a cost accepted. What it records is the handshake under
classical Noise keys, message 3 with the dialer's identity among it, and no Hello, since only the
dialer opens the sync stream (`protocol.md` section 1), which it never does here; an attacker that
answers in the listener's place instead reads the dialer's identity at once, as on TLS (section
3.1), and checking the listener before message 3 would need a change to `libp2p-noise`, not made. So
between native ends, once the outer TLS is post-quantum, an active attacker, such as one who forces
a dialer onto WebSocket by blocking UDP and raw TCP, reads no more of the classical Noise, beyond
the handshake, than a passive one (`threat-model.md` TM-1, section 5). Behind a reverse proxy the
leg from the proxy to the listener is not bound, since the proxy cannot pin a certificate that
changes at every start: whoever can end that leg sees the Noise as the proxy does, and it is
post-quantum only if the proxy offers the hybrid, so that leg should be loopback or a link the
person controls. Anyone who dials the listener learns the hashes it reports, a proxy's among them,
which Certificate Transparency logs can tie to the person's domain name. A browser cannot read the
outer certificate, so a browser dialer does not check the binding and relies on the web PKI; a
re-signing proxy whose root the browser trusts passes it, and can record that session's classical
Noise for a future quantum computer. The binding needs nothing new in `libp2p-noise` 0.47; the
`libp2p-websocket` change gives each connection's upgrade the certificate its dialer saw and the
listener's hashes, and a hash in the address, like WebTransport's `/certhash`, is not needed. With
that change, `net`'s tests must refuse a `/ws` dial, listen and advertisement, and show a listener
with no certificate configured serving a self-signed one that a native dialer connects through,
refusing a wrong peer ID and a dial that names none; a dialer refusing, before it opens or accepts
any stream, a connection through a device that ends the outer TLS, and a dial with no certificate
hash; two concurrent dials, one through such a device, each checked against its own certificate; and
a dialer reaching a listener through a reverse proxy over TLS when the listener is given the proxy's
certificate, and refused when it is not.

- **TLS 1.3 only**, through `libp2p-tls`, which builds the rustls 0.23
  configurations of TCP and of `net`'s own QUIC transport on the `aws-lc-rs` provider. Its default
  groups, from rustls 0.23.48, are X25519MLKEM768 (the hybrid the plan names, pre-standard but
  deployed by Chrome and Cloudflare) first, then secp384r1, X25519 and secp256r1 for peers that lack
  it. A dialer's every handshake sends key shares for X25519MLKEM768 and secp384r1. A listener takes
  X25519MLKEM768 whenever the dialer lists it, whatever the dialer's order and shares, after a
  HelloRetryRequest if no share for it came (rustls 0.23.49 ranks post-quantum groups first, then
  secp384r1, then X25519 and secp256r1, and follows the dialer's order only within a rank); `net`'s
  tests against `libp2p-tls`'s listener configuration,
  over TLS records and rustls's QUIC interface, show this, and that a dialer offering only X25519
  gets X25519. Checked 2026-10-14: `libp2p-tls` 0.7.0 depends on rustls with the `aws-lc-rs` and
  `prefer-post-quantum` features (the second does nothing in 0.23.49), builds on
  `aws_lc_rs::default_provider()`, and carries a test that X25519MLKEM768 is preferred; the phase 2
  gate's packet capture confirms the group in the ClientHello. **Required before 1.0: post-quantum
  only on QUIC, TCP and, in a version that has them, native circuits.** Every QUIC and TCP
  connection, inbound and outbound, in such a version the hops to relays and coordinators included,
  and there the TLS inside every circuit between two native ends, offers and accepts X25519MLKEM768
  alone, with no classical fallback, through the post-quantum-only option of `libp2p-tls` on the
  configurations it builds for `net`, on QUIC and TCP alike (rust-libp2p pull request 6854, expected
  in `libp2p-tls` 0.8, the libp2p 0.58 series), taken once those releases qualify under the
  dependency rules. A node cannot tell a LicketySync peer from a foreign libp2p peer before the
  handshake, so any peer that does not support the hybrid fails it; one that sends an X25519 share
  first but lists the hybrid gets a HelloRetryRequest and then the hybrid (TM-1, TM-33). `net`'s
  tests must show a classical-only client and a classical-only listener refused on TCP and QUIC (and
  on a circuit, in a version that has them), and an X25519-first client given the hybrid; the phase
  2 gate's packet capture must show X25519MLKEM768 as the only group offered. Cipher suites:
  `libp2p-tls`'s list is `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_256_GCM_SHA384` and
  `TLS13_AES_128_GCM_SHA256`, in that order of preference, and suite 1 accepts that list as it ships
  **(deviation from the plan's "256-bit symmetric everywhere")**: two LicketySync peers share the
  list, so the suite chosen between them is the first one, and AES-128 is negotiated only with a
  foreign libp2p peer that offers nothing else (which from 1.0 must also offer the hybrid);
  transport session keys are ephemeral and the record layer is 256-bit throughout, so dropping the
  128-bit suite would buy little, and removing it means `net` building its own crypto provider,
  which is deferred until some other need forces it. Certificates follow the libp2p TLS
  specification: each side's certificate is self-signed by its own freshly generated P-256 key and
  carries the libp2p extension, in which the libp2p identity key signs the certificate's public key.
  The certificate key is not a LicketySync key: `rcgen` generates it on `ring` for each of the TLS
  configurations a node builds, two per transport: four on QUIC and TCP, and, in a version with
  circuits ("Circuits", below), two more, six in all; it is neither derived from the seed nor
  stored, and it reaches rustls as PKCS#8 bytes that `ring` writes and `aws-lc-rs` reads (and signs
  the CertificateVerify with), with no `pkcs8`, `der` or `spki` crate, which `deny.toml` bans
  because no first-party key is encoded so; inside `libp2p-tls`, `ring` verifies the certificate's
  own self-signature (P-256 for the certificates we generate) and the TLS 1.3 CertificateVerify
  signature, and the extension's Ed25519 signature is verified by `libp2p-identity` on
  `ed25519-dalek`, with its non-strict `verify` and no check against small-order keys
  **(deviation)**: under the identity point, say, a forged extension verifies, so `net` refuses a
  peer whose identity key is not canonical or is of small order before any stream is opened or
  accepted (the keys crate's check of a received Ed25519 key; the Hello's own check of the libp2p
  identity key is phase 1). `ring`'s other roles are listed under section 3.1. **Providers are
  passed explicitly.** `libp2p-tls` builds on `aws_lc_rs::default_provider()`, for QUIC too, and
  `libp2p-websocket` on `ring`, each passing its provider rather than using a process default.
  First-party code builds every rustls configuration with `builder_with_provider` and
  `rustls::crypto::aws_lc_rs::default_provider()` and never calls the default builders
  (`ClientConfig::builder()`, `ServerConfig::builder()`), which, with both providers compiled in,
  panic unless a process default is installed. `net` also installs `aws_lc_rs::default_provider()`
  as the process default at startup, so a dependency that uses the default builders gets it; an
  `Err` from `install_default` (a default already installed) is a startup error unless the installed
  default lists X25519MLKEM768 first, and a test checks the installed default.
- **Channel binding** (`protocol.md`, the transcript hash; TM-33). The handshake transcript covers
  32 bytes from the session's TLS 1.3 exporter (RFC 8446 §7.5), so a DeviceProof made over one
  session does not verify over another, whatever Ed25519 identities were forged. On TCP, `net` runs
  the TLS handshake itself (`futures-rustls`, with `libp2p-tls`'s configurations) and reads rustls's
  `export_keying_material` as it completes; on QUIC it reads quinn's, which is the same. A session
  that exports nothing is closed. Every stream is handed over with its connection's binding, or not
  at all. Native circuits do the same, in a version that has them. The certificates are not used: a
  forger makes its own. On the Noise paths (WebSocket, WebTransport, WebRTC, browser-end circuits),
  native devices on WebSocket included, no session value is reachable or used: each has a kind of
  its own and binds only the dialer's libp2p identity, a stated residual (TM-33).
- **QUIC** version 1 through `net`'s own transport on quinn, with the same rustls configuration. A
  dialer's address is validated by a Retry, and the swarm's limits asked, before its handshake;
  QUIC's three-to-one anti-amplification limit stays at its default (TM-22). The stateless-reset key
  is random and each socket's own (a dialing socket gives out the reset token of any connection ID it
  does not know, so with a shared key it would give out a listener's), and the key of the Retry
  tokens is random and the transport's; none is stored, so no reset outlives a restart: after a
  crash a peer notices by its idle timeout (30 s).
- **TCP** through `futures-rustls` with the same configuration.
- **The expected peer**, on QUIC and TCP. `libp2p-tls`'s verifier is private and takes a peer ID
  alone, so a dialer verifies the listener's certificate with `net`'s own: the same checks, made by
  `libp2p-tls`'s public functions, and that the identity is the one the dial expects, a peer ID or a
  LAN beacon's peer tag (`threat-model.md` section 3.1).
- **No session is resumed**, on QUIC or TCP. A listener chooses the bytes of its tickets, and a
  dialer would show them in later dials to any peer, in the clear on TCP and under keys anyone can
  derive on QUIC, so a ticket could mark a device and tell it from others on another network
  (`threat-model.md` section 5). A dialer keeps no ticket, and no listener gives one, the
  WebTransport one included.
- **Noise** `Noise_XX_25519_ChaChaPoly_SHA256` through `libp2p-noise` (the `snow` crate underneath,
  whose cipher and hash come from `ring` on native targets and from the RustCrypto crates on
  wasm32), which is the only pattern libp2p guarantees interoperable, inside WebSocket (locked-down
  networks), WebTransport and WebRTC only, where the libp2p specifications run Noise over the
  browser-grade outer layer because libp2p TLS is not available there. Noise is classical: the plan
  keeps it where a path needs it because the second layer protects content and names regardless. A
  recorded Noise session is readable by a future quantum computer, and what it reveals is what a
  sealed peer sees; `threat-model.md` section 5 states it.
- **Browser paths** (not in 1.0; WebTransport with certificate hashes, secure WebSocket to the HTTPS
  listener) use the browser's own TLS stack, which this file does not govern, with the libp2p Noise
  handshake above inside it. Chrome offers X25519MLKEM768, but the outer layer is post-quantum only
  if the native end accepts it: the secure WebSocket listener is `libp2p-websocket` on `ring`, so it
  does not (above), and the native WebTransport stack is checked below. A browser accepts the HTTPS
  listener only with a publicly trusted certificate, the user's own or Let's Encrypt's through
  `rustls-acme` when turned on, not the self-signed one (above). `aws-lc-rs` does not
  build for wasm32-unknown-unknown, which is harmless because the browser build uses no rustls at
  all.
- **WebTransport, the native end (spike B; proposed; for review).** Checked 2026-11-03 and
  2026-11-04 with headless Chrome 156.0.8078.79 and Chrome for Testing 156.0.8078.80 on 127.0.0.1
  (`ci/webtransport-chrome.sh`, nightly in CI). It works: a page given only the multiaddr
  `/ip4/…/udp/…/quic-v1/webtransport/certhash/…/p2p/…` (what an invite's `a` and `c` carry,
  `keys.md`) opens WebTransport to `net`'s listener (feature `webtransport`, off by default:
  `wtransport` 0.7.2 on `aws-lc-rs`), runs `libp2p-noise` XX on the first stream with the
  certificate hashes bound (the listener, as responder, reports the hash of the certificate it
  serves; the browser refuses a listener whose reported set lacks a hash it dialed), each side
  checks the other's peer ID, and a stream chosen by multistream-select carries
  the sync protocol. **The listener takes the hybrid whenever the dialer offers it**, whatever
  order the dialer lists its groups in, after a HelloRetryRequest if it sent no share for it (rustls
  0.23.49; the QUIC and TCP listeners do the same). `KxPolicy::PreferPq`, the listener's setting,
  permits X25519MLKEM768 and X25519, so only a dialer that does not offer the hybrid gets X25519;
  `KxPolicy::PqOnly` refuses that dialer; `net`'s tests show all of this. Chrome 156
  offers X25519MLKEM768, X25519, secp256r1 and secp384r1, in that order, so it gets
  **X25519MLKEM768** under either (recorded on the native side by rustls and in Chrome's net log,
  whose ServerHello carries group 0x11EC; TM-33), with TLS 1.3 and
  `TLS13_CHACHA20_POLY1305_SHA256`: the listener's order decides, since it puts
  `libp2p-tls`'s suite order ahead of Chrome's (Chrome lists AES-128-GCM first;
  `TLS13_AES_128_GCM_SHA256` stays in the list, last, because QUIC's Initial packets need it). A
  native end that offered only X25519 would get X25519. Limits found: the certificate must be
  valid for at most 14 days (a 15-day one is refused; `net` binds from 1 to 14) and is ECDSA
  P-256 (other key types not tested); the listener has a UDP port of its own (sharing
  the QUIC transport's port is not tried); the certificate's `not_before` is the moment it is made,
  with no allowance for clock skew; a page on a public origin dialing a private address meets
  Chrome's local-network permission prompt, which a loopback test cannot show; headless Chrome's own
  background requests are kept off the network by the test's flags and checked from its net log.
  Inside the outer layer, Noise is classical as for every browser path (above). `wtransport` and
  the browser-only crates are in section 3.1 (proposed).
- **Circuits** (relayed connections through a hole-punch coordinator or a public relay; 1.0 has
  neither, and no circuits). A circuit relay v2 circuit is a byte stream through the device in the
  middle, and libp2p upgrades it with a security protocol of its own, end to end between the two
  peers; the middle sees only that channel's ciphertext. Between two native ends it is **TLS 1.3**
  through `libp2p-tls`, with the same rustls configuration as on QUIC and TCP, so its key exchange
  offers X25519MLKEM768 first (alone, before 1.0) and a recording of it stays closed to a future
  quantum computer. **Noise** XX through `libp2p-noise`, classical, is used only where a browser
  client is one end, so never in 1.0, since `libp2p-tls` does not build for the browser. A native
  dialer offers exactly one of the two on a circuit: TLS, or Noise to a peer whose addresses mark it
  as a browser client, a mark that must come only from sources the device in the middle cannot
  alter, an invite or the peer exchange of a folder's peers over an end-to-end channel, never from
  the circuit or from anything the device in the middle says, so that no relay or coordinator can
  make a native dialer offer Noise to a native peer. So a device in the middle that rewrites the
  negotiation gets a failed handshake, never a weaker one between two native ends. A native listener
  accepts TLS on a circuit, and Noise too only in a version with the browser client, for browser
  dialers: the one exception to "one security protocol per transport", which a downgrade cannot use
  against a native dialer, since that dialer never offers Noise to a native peer. What a recorded
  Noise circuit reveals to a future quantum computer is what a sealed peer sees, the folder ID among
  it (threat model, section 5's quantum entry). The relay hop between each peer and the device in
  the middle is an ordinary QUIC or TCP connection, under the rules above.

**The libp2p identity key.** The transport authenticates each side's libp2p identity, an
Ed25519 key. It is not the device key, which signs only the DeviceProof, because no key serves two
protocols (TM-11), and is ML-DSA-65. libp2p has no post-quantum identity key, so the identity stays
Ed25519. It is derived under `licketysync/v1/key/libp2p-identity` from the device seed, used for
nothing but what the libp2p TLS and Noise specifications require
(signing the libp2p extension in the certificate; signing the Noise static key). The identity is
bound to the device key by the DeviceProof: the device key's ML-DSA-65 signature over the handshake
transcript, which includes both libp2p identity public keys (32 bytes each, as the Hellos carry
them) and the channel binding (above). A verifier therefore knows that the device whose identity the
transport authenticated is the device whose key signed the proof. `keys.md` defines the derivation
and `protocol.md` the proof. The same pattern
gives the Mainline DHT its signing key: `licketysync/v1/key/dht-bep44` derives another
single-purpose Ed25519 key (BEP 44 fixes the algorithm) from the device seed, which signs only the
BEP 44 mutable items the device publishes (phase 2) and, like the identity, is a stable per-device
identifier (threat model, section 5).

The identity is one per device, so its peer ID is a stable handle across folders, days and addresses
for anyone the device connects to and anyone who reads its DHT records (threat model, section 5).
**Considered alternative, not adopted.** A libp2p identity per folder, or one
rotated on a schedule, would remove that handle. Its cost: one connection per shared folder instead
of one per peer, with the matching multiplication of handshakes, NAT traversal and relay
reservations; a rotating identity would also defeat a LAN discovery dial's check of the peer it
reaches against the beacon's peer tag, and any peer that pins an identity. Suite 1 keeps one
identity per device and documents the handle instead.

### 2.7 Chunk boundaries: a Toeplitz hash, then AES-128

The chunker decides whether a chunk ends after a byte from the 64 bytes that end at it, by the
universal-hash-then-PRF construction of Truong, Merz, Scarlata, Günther and Paterson (CCS 2025,
ePrint 2025/558, Theorem 4.5) **(decision)**: a keyed universal hash compresses the window to 128
bits, AES-128 under an independent key encrypts them, and a chunk ends where the first 20 bits of
the ciphertext are zero. `keys.md` (chunk encryption) fixes the rule, the sizes and the vectors.

- **The hash.** A pair of tabulated Toeplitz hashes (Krawczyk, CRYPTO 1994) over GF(2)[x] modulo
  the public irreducible x^64 + x^4 + x^3 + x + 1: each byte of the window looks up a secret table
  of 256 64-bit entries and is multiplied by a power of x by its position; two tables, from the
  chunk-table key. The digests of two different windows differ by a sum of table entries with
  nonzero coefficients, so the windows collide with probability exactly 2^-64 per table and 2^-128
  for the pair, over the tables; the paper's proof needs only that (its section 4.3). The hash and
  the cut loop are written in this workspace, in `keys`, because no approved crate provides them;
  `threat-model.md` TM-5 permits them by name. The hash's output reaches no one: only AES's verdict
  on it leaves, as chunk lengths, so a mistake in either leaks where chunks end, never contents.
- **Cache timing.** The table loads are indexed by the window's bytes, the one memory access
  between reading a file and sealing its chunks (with compression off, the default; the coders of
  `keys.md` §3.2 are table-driven too) whose address the file's content chooses: entries
  are 16 bytes, about four to a 64-byte line, so a process that shares the core's cache can learn
  by prime and probe about the top six bits of the bytes evaluated (`threat-model.md` §5). A
  polynomial hash by carry-less multiplication (PCLMULQDQ on x86, PMULL on ARM) has no
  content-indexed loads, but where that instruction is missing (WebAssembly, older processors) a
  constant-time carry-less multiply costs far more than a table load, and every device of a folder
  runs the one rule.
- **The PRF.** AES-128 under the first 16 bytes of the chunk-cut key, one block per evaluated
  position, through the `aes` crate's batched encryption, of which 20 bits are read. Theorem 4.5
  bounds what a party that asks for the cuts of q windows of its choice can tell them from coins of
  bias λ^-1, measured as its chance of guessing which it is shown less 1/2, by Adv^PRF_AES +
  q²·ε/(2λ), where ε is the hash's collision probability (the paper's (w−1)/|F|): with ε = 2^-128
  and λ = 2^20, Adv^PRF_AES + q²·2^-149 (as a distinguishing advantage, twice that). Its proof
  takes two independent decisions to differ with probability λ^-1(1−λ^-1), half the true value,
  but its games differ only when the hidden bit picks the chunker, which halves the term back, so
  the bound stands. The tables and the AES key are BLAKE3 outputs (section 2.4), so BLAKE3's
  advantage as a PRF adds to it. AES is a permutation; as a PRF it costs at most q²/2^129 more
  (2^-29 after 2^50 windows), and reading fewer bits costs nothing. Theorem 4.3 carries the bound
  from cut decisions to chunk lengths for content whose evaluated windows do not repeat; identical
  windows always decide alike (`keys.md`, chunk encryption). No proven construction calls its PRF
  less often: a prefilter on the digest would give an attacker linear equations in the tables, the
  structure of the published attacks.
- **Why AES.** The PRF runs once per byte after each chunk's first 512 KiB, about two bytes in
  three. With AES instructions, AES-128 costs under a nanosecond per window, at least 15 times less
  than SipHash-2-4, ChaCha or keyed BLAKE3. Without them, its constant-time bitsliced code costs
  tens of nanoseconds per window: 26 MB/s of input on a laptop core (measured; 510 MB/s
  with AES-NI), an estimated 16 MB/s in WebAssembly (from AES and hash timings measured in V8) and
  an estimated 4 to 5 MB/s on a Raspberry Pi 4, where SipHash-2-4 would be about five times faster.
  Every device of a folder must cut alike (`keys.md`, chunk encryption) and most have AES
  instructions, so the folder's one rule uses AES. A faster AES for the browser, RustCrypto's
  proposed WebAssembly SIMD backend, needs no change. WebCrypto has no ECB mode: AES-CBC with a
  zero IV encrypts one block per call, and only decryption batches (with CBC's chaining undone), so
  cutting at WebCrypto's speed would mean defining the cut on AES-128 decryption, a change to the
  rule before 1.0 and an entry here.
- **Quantum.** AES-128's 128-bit key, which Grover's search would bring to about 64 bits of work,
  guards only where chunks end: recovering it would bring back the test by chunk lengths of
  `threat-model.md` TM-14, never contents, names or keys.

## 3. Approved crates

These tables are exhaustive for two things: any crate that performs cryptography (a cipher, hash,
KDF, signature, password function, random source or TLS stack) and any crate that encodes secrets for
people to carry (the write key's words, key strings), with `base64`, which encodes the public part of
the same links and the local API's tokens, codes and proofs. No such crate enters first-party code
until a reviewed change adds it here, in `deny.toml` and in `supply-chain/`, with the reason in the
changelog.
Ordinary dependencies (`prost`, `tokio`, SQLite bindings and the like) are governed by TM-8, not by
this file. "May be used for" is exhaustive; "may not" names the tempting misuse.

Versions are the range `Cargo.toml` pins (caret ranges within the stated minor); the exact version
checked on 2026-10-14 is in parentheses. A crate the plan names that this table omits (`x25519-dalek`,
`ml-kem`) is never a direct dependency: it is reached, if at all, only through a listed crate
that wraps it.

### 3.1 Cryptography

The audit-status column is what the crate's own documentation says as of 2026-10-14; "none named"
means the crate names no independent audit. Removed: `hpke`,
`x-wing`, `ml-kem` and `age`, whose roles (key wrapping, the exported root file) no longer exist.

**Two ML-DSA-65 crates.** `aws-lc-rs` signs and verifies on every native platform: its ML-DSA API is
stable since 1.18.0, takes a 32-byte seed, hedges, and has had no ML-DSA advisory, and the crate is
in the build already, beneath rustls. It does not build for the browser, so there `ml-dsa` does
both. `ml-dsa` states that it has never been audited **(deviation from the plan's "audited
crates")**, and its record says the same: before 0.1.0 it accepted signatures with repeated hint
indices (CVE-2026-24850), could refuse valid ones through an error in `UseHint`
(GHSA-h37v-hp6w-2pp8) and leaked timing in signing (RUSTSEC-2025-0144), and 0.1.2 and 0.1.3 fixed
further constant-time issues. So no native production build signs or verifies with it. A browser
client would hold write keys and sign with it; before one ships, it is audited, or a better crate is
chosen, or the threat model accepts it anew. Both crates must pass the same vectors (section 4.4):
two verifiers that disagree on one signature would split a folder's peers.

| Crate | Pin | Checked | Audit status | May be used for | May not be used for |
| --- | --- | --- | --- | --- | --- |
| `ed25519-dalek` | `3` | 3.0.0, 2026-07-06 | none named | The device's libp2p identity key and, from phase 2, its BEP 44 DHT signing key, which signs only BEP 44 mutable items (section 2.6): `SigningKey::from_bytes` on a derived seed; the canonical-encoding and small-order checks on a received libp2p identity key; `verify_strict` for BEP 44 items; inside `libp2p-identity` only, the non-strict `verify` of the libp2p TLS extension's signature, which `libp2p-identity` 0.3.1 calls (deviation; section 2.6: `net` refuses a peer whose identity key is not canonical or of small order) | Any signature on a record or a DeviceProof; `verify` (non-strict) in first-party code; `hazmat`, `legacy_compatibility`, `pkcs8` |
| `ml-dsa` | `0.1` (0.1.3 or later; default features off, `alloc` and `zeroize` on, and `rand_core` in the browser build) | 0.1.3, 2026-12-09 | never audited, says its README | ML-DSA-65 in the browser build, hedged (`sign_randomized`, on the runtime's randomness) and verified (`verify_with_context`, empty context); the deterministic variant (`sign_deterministic`) in tests and the simulator, behind the keys crate's `deterministic-signing` feature | Signing or verifying in a native production build; `sign_internal`, the `mu` functions, `MultipartSigner`; `pkcs8`; ML-DSA-44 and ML-DSA-87 |
| `libp2p-identity` | `0.3` (`net` depends on it directly, beside `libp2p-core` `0.44`) | 0.3.1, 2026-10-27 (0.3.0 is dated 2026-07-28 on crates.io, not 2026-09-11) | none named; its Ed25519 is `ed25519-dalek` | The libp2p identity key of section 2.6 with the `ed25519` and `peerid` features only (`peerid` is the `PeerId` type): an `ed25519::SecretKey` from the derived 32-byte seed, its `Keypair` and `PeerId`; its non-strict verification of the TLS extension's Ed25519 signature, which accepts small-order keys (deviation: `net` refuses such a peer, section 2.6; the Hello's check of the libp2p identity key is phase 1) | Its `secp256k1`, `ecdsa`, `rsa` and `rand` features; generating an identity from randomness instead of the derived seed; signing anything the libp2p TLS and Noise specifications do not; `derive_secret` |
| `chacha20poly1305` | `0.11` | 0.11.0, 2026-06-28 | NCC Group 2020, no significant findings | `XChaCha20Poly1305` as section 2.3 | `ChaCha20Poly1305` (96-bit nonce) directly; the stream cipher without the MAC |
| `aes` | `0.9` (0.9.4 or later, `zeroize` feature) | 0.9.4, 2026-11-02 | NCC Group 2020 (an earlier version), no significant findings | `Aes128Enc` block encryption, batched, as the chunker's PRF (section 2.7), under the first 16 bytes of the chunk cut key and no other key; its runtime choice of AES-NI, VAES, the ARMv8 AES instructions or the constant-time bitsliced software backend. `cpufeatures` finds the ARMv8 instructions on Linux, Android and Apple platforms but not on Windows, so a Windows-on-ARM build passes `-C target-feature=+aes` (every such processor has them) or runs the bitsliced code | Decryption; any mode of operation; any other key; the `hazmat` feature; the `aes_backend` and `aes_backend_soft` cfg flags in a shipped build |
| `blake3` | `1` | 1.8.9, 2026-12-01 | none named; the designers' reference implementation | The labelled hash `H`, `keyed_hash`, `derive_key` under a registered label; `Hasher` for streaming; `rayon` feature for large files | Extendable output; as a password hash; as a MAC without the keyed mode; plain `hash` without a label |
| `argon2` | `0.6` | 0.6.0, 2026-08-27 | none named | Argon2id with the parameters of section 2.5, default features off and `zeroize` on, in memory the caller allocates and wipes; `blake2` beneath it | Argon2i or Argon2d; the crate's defaults; the `password-hash` PHC API as a verifier |
| `zeroize` | `1` | 1.9.2, 2026-11-17 (clears with a fill and an inline-asm barrier on x86, x86_64, arm, aarch64, arm64ec, riscv, loongarch64 and s390x; with volatile writes elsewhere, wasm32 included) | none named; small, widely reviewed | Every secret type: `Zeroize`, `ZeroizeOnDrop`, `Zeroizing<T>`, the `derive` feature | — |
| `subtle` | `2` | 2.6.1, 2024-06-24 | none named; small, widely reviewed | Constant-time comparison of secrets and tags: `ConstantTimeEq`, `Choice`, `CtOption` | — |
| `rustls` | `0.23` | 0.23.49, 2026-12-11 (its server takes a post-quantum group whenever the dialer lists one; a QUIC server's provider must include `TLS13_AES_128_GCM_SHA256`, which the suite list keeps) | Cure53 2020 | TLS 1.3 for QUIC and TCP, and, in a version with circuits, inside those between native ends, as section 2.6, through `libp2p-tls`: `aws-lc-rs` provider, X25519MLKEM768 first, and before 1.0 the post-quantum-only option (section 2.6); first-party configurations only through `builder_with_provider` with `aws_lc_rs::default_provider()`; `net` installs that provider as the process default at startup; `export_keying_material` for the channel binding (section 2.6; on QUIC through quinn); the `ring` provider only as `libp2p-websocket` ships it | TLS 1.2; the default builders in first-party code; the `ring` provider in first-party code or as the installed default; its HPKE module |
| `aws-lc-rs` | `1` (1.20.0 in `Cargo.lock`) | 1.20.0, 2026-12-12 (AWS-LC 5.16.0) | AWS-LC's FIPS build is FIPS 140-3 validated (not the build used here); none named for its ML-DSA | In the `keys` crate, ML-DSA-65 on native targets (section 2.2): `PqdsaKeyPair::from_seed`, `sign` and `public_key`, and verification with `ML_DSA_65`, all in its `signature` module (stable; 1.18.0 or later; AWS-LC takes its ML-DSA from mldsa-native). Beneath rustls, its crypto provider, so the TLS 1.3 handshake on both transports and QUIC's packet protection, Initial keys included, which `quinn-proto` takes from rustls's QUIC API on the configuration's provider; beneath it, `rustls-webpki`'s signature verification. `quinn-proto`'s own primitives run on it too, through quinn's `rustls-aws-lc-rs` feature with `ring`'s off (`quinn-proto` 0.11.19): the stateless-reset HMAC-SHA256, the address-validation token keys (HKDF-SHA256, then AES-256-GCM) and the AES-128-GCM integrity tag of Retry packets. On Windows, AWS-LC's assembly comes as the prebuilt NASM objects that `aws-lc-sys` ships (rustls's `aws_lc_rs` feature turns on `prebuilt-nasm`), assembled by AWS, not here (recorded 2026-11-03; an item before any Windows release: build them with a pinned NASM instead) | Direct calls to any other primitive in first-party code; its `unstable` feature outside tests; `PqdsaKeyPair::generate`, `from_pkcs8`, `from_raw_private_key` and every export of a private key |
| `libp2p-tls`, `libp2p-noise` | `0.7`, `0.47` (`net` depends on `libp2p-tls` directly, not through the `libp2p` facade, whose weak `tokio` feature would put DNS, mDNS and UPnP crates in `Cargo.lock`; `libp2p-noise` directly only under the `webtransport` feature, proposed; for review, in a version with the browser client for circuits with a browser end, and with the WebSocket transport for its certificate binding) | 0.7.0, 0.47.0, 2026-09-11 | none named | The transports of section 2.6: `make_client_config` and `make_server_config` as `libp2p-tls` builds them (both on QUIC and TCP and, in a version with circuits, inside those between native ends, with session resumption off), and before 1.0 with the post-quantum-only option (section 2.6); in a version with the browser client, `libp2p-noise` XX inside a circuit with one at one end, a native listener accepting it there beside TLS ("Circuits"); `libp2p-noise` XX inside a WebSocket, configured per connection with the outer certificate's hashes (section 2.6) | Noise patterns other than XX; Noise on QUIC or TCP; Noise inside a circuit between two native ends, or offered by a native dialer to a native peer anywhere but inside a WebSocket, and inside any circuit in a version without the browser client; TLS inside WebSocket, WebTransport or WebRTC; building a node while `SSLKEYLOGFILE` is set (both configurations carry rustls's `KeyLogFile`, which writes session secrets to that file; `net` refuses, TM-6); a 1.0 release whose QUIC, TCP or native-circuit TLS accepts a classical group |
| `futures-rustls` | `0.26` (`default-features = false`) | 0.26.0 | none named; the rustls project's | TCP's TLS handshake over `libp2p-tls`'s configurations, and its exporter (section 2.6) | early data |
| `libp2p-websocket` | with `libp2p` `0.57` | 0.46.0, read 2026-10-17 | none named | The WebSocket transport of section 2.6, its outer TLS classical as shipped (rustls on `ring`); after the change section 2.6 requires before 1.0, its outer TLS on `aws-lc-rs`, a dialer verifier that skips the chain and name checks and verifies the TLS 1.3 CertificateVerify signature, a listener's self-signed certificate through `rcgen` on `aws-lc-rs`, and the outer certificate's hash bound into the Noise handshake through `libp2p-noise`'s certhash extension (section 2.6) | Any claim that its outer TLS is post-quantum until the change section 2.6 requires before 1.0 lands; a 1.0 release with this transport while its outer TLS is classical; a plain WebSocket (`/ws` or `/x-parity-ws`) dialed, listened on, accepted or advertised (section 2.6); that verifier anywhere but a WebSocket's outer TLS, or without the Noise binding |
| `quinn` | `0.11` (`default-features = false`, features `futures-io`, `runtime-tokio` and `rustls-aws-lc-rs`) | 0.11.12, with `quinn-proto` 0.11.19 | none named | `net`'s own QUIC transport (section 2.6), with rustls configurations that `libp2p-tls` builds; its Retry; its random stateless-reset and token keys | Its `ring`, `rustls-ring`, `bloom` and `platform-verifier` features; 0-RTT; tokens for later connections; a stateless-reset or token key derived from any LicketySync key |
| `wtransport` (proposed; for review) | `0.7` (`default-features = false`, features `aws-lc-rs`, `self-signed` and `quinn`, the last only exposing quinn's transport configuration; optional, `net`'s feature `webtransport`, off by default) | 0.7.2, 2026-08-11 | none named; a small project, so TM-8's active-upstream check applies | The device-side WebTransport listener of section 2.6 (spike B): its server endpoint on quinn with `net`'s QUIC windows and stream limit and a rustls `ServerConfig` that `net` builds itself through `builder_with_provider` on `aws_lc_rs::default_provider()` with its groups and suites replaced (TLS 1.3 only, X25519MLKEM768 and X25519 permitted, X25519MLKEM768 chosen whenever the dialer offers it, `libp2p-tls`'s suite order winning, 0-RTT off). In that configuration two pieces of first-party code: a key-exchange group that delegates every call to `aws-lc-rs`'s X25519MLKEM768 or X25519 and records which one rustls chose, computing nothing itself, and a resolver that serves the one certificate and records the groups the `ClientHello` offered. Its `self-signed` builder, `rcgen` 0.14 on `aws-lc-rs`, for the ECDSA P-256 certificate valid at most 14 days; `Certificate::hash`, SHA-256 of the DER through `sha2`, for the certhash; its client and `ServerHashVerification` in tests only. Beneath it `quinn-proto` runs on `aws-lc-rs`, as for `net`'s QUIC | Its `ring` and `dangerous-configuration` features; its default TLS configurations (`with_identity` and the client's defaults, which use its own provider choice); `with_no_cert_validation`; `with_native_certs` and its DNS resolver; a certificate valid more than 14 days; first-party key-exchange code that computes anything |
| `libp2p-webtransport-websys` (browser only; proposed; for review) | `0.6` (wasm32 only, in `browser-tests/webtransport`, a workspace of its own; the published 0.6.0 source vendored with only `wasm-bindgen-futures = "=0.4.58"` relaxed to `0.4.79` until a release without the pin has been out 7 days; `ci/check-vendored.sh` holds the copy to its `SHA256SUMS`) | 0.6.0, 2026-09-11 | none named | The browser half of spike B's test, and of a browser client: the browser's own WebTransport with `serverCertificateHashes` (Chrome's TLS, which this file does not govern) and `libp2p-noise` as initiator with the dialed certhashes. `libp2p-noise` 0.47 does all of Noise's Diffie-Hellman, ephemeral and static, with its own keypair on `x25519-dalek` 3.0.0 (`curve25519-dalek` 5.1.0), there and on native targets; on wasm32 `snow` 0.10.3's RustCrypto resolver supplies ChaChaPoly (`chacha20poly1305` 0.11) and SHA-256 (`sha2` 0.11), and its own X25519, BLAKE2 and AES-GCM (on `curve25519-dalek` 5.1.0, `blake2`, and `aes-gcm` with `ctr` and `aes`) are built into it there only and never selected; `curve25519-dalek` and `aes` themselves also build natively, beneath `keys` and `x25519-dalek`; all `deny.toml`-wrapped. `wasm-bindgen` 0.2.129, `js-sys` and `web-sys` 0.3.106 beneath it | Native builds; changes to the vendored source beyond that one requirement |
| `tauri` (the app's phone shell only; with it `tauri-utils` 2.10.2 and its `aes-gcm` 0.10.3, and `tauri-codegen` 2.7.4's and `wry` 0.57.1's `sha2` 0.10.9; not suite 1; re-read at each Tauri bump) | `2.12` (app's `mobile/`, Android and iOS only; features `wry`, `isolation` and `custom-protocol`) | 2.12.5, 2026-10-21 | none named | Tauri's protection of IPC inside the app's own process, never the network or the disk: the isolation pattern's AES-256-GCM over a message's arguments from the isolation frame to the shell, which the frame's WebCrypto encrypts with random 96-bit nonces and `aes-gcm` only decrypts, under a key `tauri-utils` draws when the app starts; SHA-256 of the scripts and styles the content security policy lists by hash, the isolation frame's script and style among them, in `tauri-codegen` at build time and in `wry` on Android. Tauri draws that key, its invoke key and the policy's nonces with `getrandom` 0.3.4, not the approved 0.4 line (section 4.3), and panics if it fails. It authenticates the arguments, not the command name: the capability's command list is the boundary (TM-27) | Any first-party use of these primitives or of `getrandom` 0.3; Tauri's `rustls-tls`, `native-tls` and `native-tls-vendored` features (its HTTP client's TLS); anything that protects a folder's data, a key or a connection to a peer |

Transitive dependencies these crates pull in, among them `curve25519-dalek`, `sha2`, `p256`, `snow`,
`ring`, `rcgen`, `webpki`, `quinn`, `chacha20`, `poly1305`, `aead`, and `rand` beneath the `libp2p-*`
crates and `quinn` (the list is illustrative; the tree decides), are allowed as dependencies of the
listed crates only; first-party code never names them in `Cargo.toml` or `use`s them. The rule
governs what a build ships, so a path to a cryptography crate that runs only through
dev-dependencies is outside it: for example `chacha20`, which `proptest`, the property-test tool,
depends on for its test generator. The check is
`cargo tree --workspace --all-features --target all -e no-dev -i <crate>`, which leaves
dev-dependencies out and keeps build-dependencies in, since those run at build time, and must show
every path to the crate running through a listed crate; a crate that only test tooling reaches is in
no production build. `deny.toml`'s ban entries with `wrappers` make cargo-deny enforce this for the
crates on the graph today, and a change that adds another adds its entry. Because cargo-deny's graph
includes dev-dependencies, an entry for a crate that test tooling also reaches lists that tool among
its wrappers (`proptest` for `chacha20`), and a second configuration, `deny-production.toml`, with
`[graph] exclude-dev = true` and the same entry without the tool, which `gate.sh` and CI also run,
keeps the test-only path out of production builds, as the `cargo tree` check does.
`ring` has four roles, all beneath listed crates, two of them in the graph by default: (1) in
`libp2p-tls`, verifying the certificate's self-signature and the TLS 1.3 CertificateVerify
signature; (2) in `rcgen`, generating the certificate's P-256 key and its self-signature; (3) in
`snow` via `libp2p-noise`, the Noise cipher and hash on native targets, in the graph only under
`net`'s `webtransport` feature (proposed; for review; `snow` added to `ring`'s wrappers); and, not
in the graph yet, (4) in `libp2p-websocket`, the whole outer TLS (rustls's `ring` provider, which
also turns on `webpki`'s `ring` feature). `ring`'s `deny.toml` wrappers are what `cargo tree -e
no-dev -i ring` shows on native targets **(`deny.toml` bans `openssl`, `openssl-sys`,
`md5`, `sha1`, `rust-crypto`, `pkcs8`, `der` and `spki` outright, restricts the crates `keys` and
`net` use, and the primitives beneath them, to listed wrappers, and confines `rand` beneath the
libp2p crates and `quinn-proto` and, with `rand_xorshift`, beneath `proptest`; `deny-production.toml`
gives `rand` the same wrappers without `proptest` and bans `rand_xorshift` outright; it has no
entries for `hpke`, `x-wing` or `ml-kem`, which no crate depends on; `aws-lc-rs` and `ml-dsa` list
`licketysync-keys` as a wrapper from the change that adds the ML-DSA-65 code; under `net`'s
`webtransport` feature, proposed, it confines `x25519-dalek` beneath `libp2p-noise`, and each crate
it admits as a wrapper there, from `wtransport` and `libp2p-noise` down to `aes-gcm`, `polyval` and
`blake2`, beneath the one crate that needs it)**. Expect `multiple-versions` warnings, which `deny.toml` sets to `warn`, wherever
two listed crates require different lines of a shared dependency; each is read when it appears.

### 3.2 Encodings and non-cryptographic helpers

| Crate | Pin | Checked | May be used for | May not be used for |
| --- | --- | --- | --- | --- |
| `bip39` | `3` | 3.0.0, 2026-09-17 (rust-bitcoin/rust-bip39) | Encoding the 32-byte write secret as 24 English words with its checksum, and decoding and checksum-verifying the words back to the 32 bytes (`keys.md`, the write key as words); `zeroize` feature. Its SHA-256 checksum (via `bitcoin_hashes`) is allowed inside this crate only | Its seed function (PBKDF2); languages other than English; passphrase-extended mnemonics; any secret other than a write secret |
| `bech32` | `0.12` | 0.12.0, 2024-10-27 (rust-bitcoin/rust-bech32), read 2026-10-22 | Bech32m (BIP-350) encoding and checksum-verifying decoding of key strings with the `lsw`, `lsr` and `lss` prefixes (`keys.md`, key strings) | Bech32 (non-m); the error-correction API (`primitives::correction`): a damaged key string is refused, never repaired; anything that is not a key string |
| `base64` | `0.23` | 0.23.1 (marshallpierce/rust-base64), read 2026-10-22 | As base64url without padding (`URL_SAFE_NO_PAD`): the certificate hash in a link's `c` parameter (`keys.md`, link form), and the local API's tokens, sign-in codes, proof keys, challenges and proofs (`local-api.md` §3), in `api`'s `Secret` and into wiped buffers of full size; with default features off and `alloc` only, so none of the SIMD engines and their unsafe code | Any other secret: folder keys travel only as key strings and words; the `simd-unsafe` engines |
| `getrandom` | `0.4` | 0.4.4, 2026-12-07 | The operating system's generator: `getrandom::fill`, whose failure stops the process (`std::process::exit` with a distinct exit code in the daemon's handler, section 4.3), never `abort()`, whose SIGABRT can write a core dump holding keys, never a panic and never a weaker source; the `wasm_js` feature enabled by the browser binary crate only | Any user-space generator; `rand_core::UnwrapErr` (it panics); `std::process::abort()` on a failure |
| `rand_core` | `0.10` | 0.10.x, the line the listed crypto crates require | The `CryptoRng` and `TryCryptoRng` traits where a listed crate's API asks for a generator, always backed by `getrandom` | Seeding anything from any other source |

`rand` is not on the list: no first-party crate names or uses it. It appears in the dependency tree
only beneath listed crates (the `libp2p-*` crates, `quinn`), where section 3.1's transitive-wrapper
rule names it, and beneath test tooling such as `proptest`, a dev-only path that rule leaves outside.
The simulator's reproducible randomness comes from its own seeded statistical generator, SplitMix64
in the `sim` crate, which feeds the runtime's randomness trait in simulator runs only and is not
cryptography; TM-5 permits exactly that generator and nothing else written here (section 4.3).

**The write key's words.** The words encode 256 bits of entropy per BIP39: 24 words from
the English word list, the last 8 bits a checksum. The write secret is that entropy itself, the 32
bytes the words encode, and nothing else (`keys.md`, the write key as words). BIP39's PBKDF2 seed
function, and its optional passphrase, are not used: the write secret is a uniformly random 256-bit
secret and needs no stretching, and tying derivation to BIP39's seed function would import PBKDF2 and
HMAC-SHA512 for no gain. Entry is case-insensitive and whitespace-separated, accepts a unique prefix
of four letters or more for any word, and refuses, in this order: a count other than 24, naming the
count; a token that is neither a word nor such a prefix, naming its position; a failed checksum,
naming no position. Nothing is ever corrected (`keys.md`, the write key as words). A later suite
defines its own word form. The word list is the BIP39 English list, which the crate
embeds and whose hash a test pins. The drafts used the same encoding for the owner's recovery phrase,
which is gone.

## 4. Secret handling

### 4.1 Zeroization

Every secret (write secrets, data keys, access keys and every key derived from them, signing keys,
device seeds, store keys, session keys, passphrases, the local API token, and the
decoded parts of key strings and words) lives in a type that implements `ZeroizeOnDrop`, either a
newtype over `Zeroizing<[u8; 32]>` or a struct deriving `Zeroize, ZeroizeOnDrop`. Rules:

- The type's `Debug` prints the type name and `[redacted]`; it has no `Display`.
- It implements no `Serialize`; export paths (TM-39) are explicit functions that return a
  `Zeroizing` buffer.
- It is `Clone` only if a caller needs two copies, and never `Copy`.
- Intermediate buffers that held secret bytes (`Vec<u8>`, arrays, `String`s of words or of a key
  string) are `Zeroizing` too; a secret never passes through a plain `String` or `format!`.
- A secret is never a `HashMap` key, never indexed by, and never compared with `==` (section 4.2).
- Secrets are never logged, never placed in error values, never in panic payloads. An error value
  may carry the folder ID or device ID, which grant no access, and never the material; a folder ID
  does let its holder confirm and track the folder, so logs, where errors end up, redact it by
  default (`threat-model.md` TM-6).
- Memory locking (`mlock`) and swap are the operating system's concern and are not promised.

**The local API's `Secret`.** The secrets a client and the service send each other (`local-api.md`)
have to be JSON, so the `api` crate's `Secret` does implement `Serialize`. It is written only into a
body, by that crate's `body::write`, whose buffer is `Zeroizing` and allocated at its full size at
once. Its `==` is section 4.2's `ct_eq`. One copy can stay unwiped: `serde_json` unescapes a string
whose JSON holds a backslash, such as a passphrase with one or the 24 words over several lines, in a
buffer of its own. So clients send a key with its line breaks turned into spaces.

**ML-DSA-65 keys in AWS-LC.** The seed reaches `PqdsaKeyPair::from_seed` from a zeroizing buffer.
The expanded key then lives in AWS-LC's own heap, outside the types above, and is wiped when freed,
since `OPENSSL_free` clears every block. The keys crate keeps the key pair private behind a type
with a redacted `Debug`, and never clones or exports it.

**Argon2id.** Its memory is a zeroizing buffer of the keys crate's, and `argon2` wipes its first and
last hashes. The state of `blake2`'s hasher, which absorbed the passphrase, stays on the stack
unwiped until it is overwritten, and `unicode-normalization` leaves the few characters of the
passphrase that it composes in a buffer of its own.

**Deviation: the libp2p identity's seed beneath `libp2p-identity` (to raise upstream).**
`net` hands the identity's 32-byte seed to `libp2p-identity` 0.3.1 from the keys crate's
zeroizing buffer, which `ed25519::SecretKey::try_from_bytes` wipes, but beyond that point the rules
above do not hold: its `ed25519::SecretKey` is a plain array that is `Clone` and is not wiped on drop,
`Keypair::secret` leaves copies of the secret, and `libp2p-tls` keeps clones of the `Keypair` in its
configurations. Copies of the identity's secret key may therefore stay in
memory after use. The key authenticates the transport only (no folder key or device key passes
through these crates), so what a memory read could take is the device's transport identity. Raising
it upstream (an issue or a change to `libp2p-identity`) needs the owner's approval to post; until
then it is recorded here, in the threat model's TM-6, and in the changelog.

**Deviation: secrets in requests to the local API beneath `hyper`.** The service reads a request
through a buffer of its own, which is wiped, and collects its body in another, also wiped. Between
the two `hyper` 1.13.1 holds the bytes in its read buffer (`bytes`' `BytesMut`), of which the body's
pieces and the header map's values are parts, and wipes none of it. So copies of what a client sends
may stay in the service's memory after use: the API's token, session tokens, sign-in codes, folder
keys on joining and the key store's passphrase. (An answer goes out from a wiped buffer.) A folder
key and the store's passphrase are worth more than the transport keys of the deviations around this
one; what stands against it is that only an administrator can read the process's memory and that
its core dumps are off (section 4.3). Wiping the copies needs a change in `hyper` or another HTTP parser;
until then it is recorded here, in TM-6 and in the changelog. The command line's own half is the
same: `hyper`'s client buffers hold the token, what is sent and a key it is given, and std's buffer
of standard output holds a key it shows. That process ends with the command, and its core dumps are
off too.

**Deviation: the WebTransport certificate's key (spike B, feature `webtransport`; proposed, for
review).** The listener's self-signed P-256 key is made by `wtransport`'s builder (`rcgen` on
`aws-lc-rs`) and copied, as PKCS#8 DER, into `wtransport`'s `PrivateKey`, into a plain `Vec` and
into rustls's `PrivateKeyDer`, which `CertifiedKey::from_der` consumes; none of these is wiped on
drop (`rustls-pki-types` implements `Zeroize` for the key but not on drop, and the rustls call
takes it by value), so copies of a listener's key may stay in memory. The key authenticates only
the outer TLS of one listener for at most 14 days, the browser binds the session to it by hash and
the libp2p identity is proved inside Noise, so what a memory read could take is the ability to
impersonate that listener's outer layer, not its identity. Wiping it needs a change in
`wtransport` or rustls's key-loading interface; until then it is recorded here, in TM-6 and in the
changelog.

### 4.2 Constant-time comparison

Any comparison in which one side is secret or derived from a secret (keys, seeds, tokens,
passphrase-derived keys, AEAD outputs compared by hand, the local API token) uses
`subtle::ConstantTimeEq::ct_eq` and branches on the resulting `Choice` through `subtle`'s API; `==`,
`assert_eq!` and `cmp` on such values do not appear outside tests. AEAD tags and signatures are
verified by their crates, which do this internally; first-party code never reimplements tag or
signature comparison. Comparisons of public values (hashes of public data, IDs, lengths, path tags,
set digests) may use `==`.

### 4.3 Randomness

Every random value first-party code draws in a production build (write secrets, device seeds,
nonces, salts, tokens) comes from the operating system's generator through `getrandom::fill`, or
through a `rand_core::CryptoRng` that is itself backed by `getrandom` where a listed crate's API
requires one. First-party code writes no user-space PRNG for production, seeds nothing from time,
PIDs or addresses, and caches no random bytes for later; what listed crates do internally is theirs.
That covers the 32 bytes `aws-lc-rs` draws from AWS-LC's generator for each hedged signature, which
no API lets first-party code supply and on which the signature's security does not rest (section
2.2). AWS-LC calls `abort()` when its generator fails, against the rule below, as it already does
beneath TLS; the daemon's switched-off core dumps cover it. Every generator first-party code hands
to the engine or to a listed crate is infallible, the runtime's `Randomness::fill_random` included;
the daemon's `getrandom`-backed implementation is the one place a failure is handled, and it stops
the process with `std::process::exit` and a distinct exit code, never a panic and never
`std::process::abort()`, whose SIGABRT can write a core dump holding keys (TM-6); the daemon also
switches core dumps off at startup (a phase 1 item); and nothing ever falls back to a weaker source;
the operating system is out of scope (`threat-model.md` section 3.12). The browser build enables the
`wasm_js` feature in the binary crate only, so a library crate never decides the backend. The engine
draws randomness through its runtime trait; in a simulator run that trait is backed by the
simulator's own seeded statistical generator, SplitMix64 in the `sim` crate, so that a failure
replays exactly, and secrets, nonces and salts in such a run come from it. It is not cryptography
and it is the one generator TM-5 permits to be written in this workspace: `sim` is never a
normal or build dependency of `daemon`, `cli` or `decrypt` (reviewed on every `Cargo.toml` change,
and `ci/no-test-signer.sh` refuses the signer that it would bring; `daemon`'s tests use it), so no
production build contains it.

### 4.4 Test vectors

Every primitive and every derivation has a test vector in the crate that implements it, committed
under `crates/<crate>/tests/vectors/`, and the test fails if the output changes by one bit:

- Primitives: ML-DSA-65 (below); Ed25519 (RFC 8032 section 7.1 vectors); XChaCha20-Poly1305
  (draft-irtf-cfrg-xchacha-03 Appendix A vectors); BLAKE3 (the official test vector file, all three
  modes); AES-128 (FIPS 197 Appendix C.1 and NIST SP 800-38A F.1.1, one block and batched); BIP39
  (the Trezor reference vectors, English, the 256-bit entries); and Argon2id (RFC 9106 section 5.3,
  and OpenSSL's outputs under section 2.5's parameters).
- Derivations: for every `derive_key` label in `keys.md`'s registry (section 2.4's table), a fixed
  32-byte input and the expected 32-byte output, generated once and committed, so that a changed
  label, a changed order of derivation or a changed parent fails a test with the label's name in the
  test name. Labels of the other modes are covered by the vectors of what they compute (identifiers,
  digests, the transcript, signatures), which `keys.md` and `protocol.md` list; the exporter label
  is covered by `net`'s tests of the channel binding.
- Encodings: a public key and a signature over a fixed message under a fixed seed, each as bytes;
  the three key strings and the 24 words for a fixed write secret (`keys.md`, test vectors).
- **ML-DSA-65, both crates, the same files.** NIST's ACVP vectors for FIPS 204, ML-DSA-65 only, as
  the `usnistgov/ACVP-Server` repository publishes them, pinned by commit: key generation (seed to
  public key), signature verification (the external interface, pure, passing and failing cases) and,
  for `ml-dsa`, deterministic signature generation. All but one of ACVP's pure cases in each group
  use a context, so the tests, and only they, turn on `aws-lc-rs`'s `unstable` feature, in
  `[dev-dependencies]`. HashML-DSA, the internal interface and hedged signature generation (its
  pure cases are group `tgId` 15), whose randomness `aws-lc-rs` takes from no caller, are skipped by
  name, not silently.
  Wycheproof's ML-DSA-65 verification cases add the malformed encodings: hint positions repeated or
  descending, non-zero unused hint bytes, `z` at its bound. Both crates must give the same verdict
  on every case.
- **Across the crates**: each verifies what the other signs, over random seeds and bodies, and both
  derive the same public key from a seed.
- **Hedging**: one body signed twice through the production path gives two different signatures,
  both valid, and one record hash. Committed signatures are made with the deterministic variant.

Vectors are data files, not constants in code, so a reviewer can diff them, and the test that reads
them is named after the primitive or label (`fn vector_derive_key_folder_data_key()`).

## 5. Suite 2 (placeholder)

Suite 2 does not exist. It will when a flaw is found in
ML-DSA-65, XChaCha20-Poly1305 or BLAKE3, or when a preference for AES-256-GCM on hardware with AES
instructions is judged worth a second cipher. A folder never moves between suites: a folder under
suite 2 is a new folder, made by unlinking and sharing again (`keys.md`, making, unlinking and
sharing again). Suite 2 would use the label prefix `licketysync/v2/` and, if its write secret is not
32 bytes, a word form of its own. Nothing about it is specified here, deliberately: a suite is a
whole set and is written down whole.

## Appendix: what was checked on 2026-10-14

Versions and statements above come from docs.rs and the crates' READMEs as read on 2026-10-14;
rustls's post-quantum notes from its manual's defaults page; the `libp2p-tls` 0.7.0 facts (rustls
with the `aws-lc-rs` and `prefer-post-quantum` features, configurations built on
`aws_lc_rs::default_provider()`, a test that X25519MLKEM768 is preferred, the cipher-suite list
ChaCha20-Poly1305 then AES-256-GCM then AES-128-GCM, `ring` used to verify the certificate
self-signature) from its manifest and source; `ring`'s other roles (snow's resolver in
`libp2p-noise` on native targets, and `libp2p-websocket` enabling rustls's `ring` provider feature)
from those crates' manifests and source; that `libp2p-websocket` 0.46.0 builds its outer TLS on the
`ring` provider with no way to pass another, that `libp2p-tls` passes `aws-lc-rs` explicitly, and
that `ring` also verifies the CertificateVerify signature in `libp2p-tls`, as of 2026-10-17;
`bech32` 0.12.0 (its changelog: the release adds the error-correction API this file bars) and
`base64` 0.23.1 (its release notes: SIMD engines behind the default `simd-unsafe` feature, which
stays off) from the crates as published, read on 2026-10-22.
The ML-DSA facts were read on 2026-12-23: `aws-lc-rs` 1.20.0's and `ml-dsa` 0.1.3's source,
changelog and README, and the OSV database for the advisories.
The crate pins are to be confirmed against `cargo search` when the first of these dependencies is
added to `Cargo.toml`, in the change that adds it.
