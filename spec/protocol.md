# LicketySync sync protocol, major version 1

Status: draft. This file is what `licketysync-protocol`, `licketysync-index` and
`licketysync-engine` implement on the wire, and
what reviewers check them against. `keys.md` defines every key, record and derivation this file
uses; `suites.md` the algorithms; `threat-model.md` the adversaries. Each section says in plain
words what it is for, then defines it exactly. "Phase N" marks what phase 0 ("simulated peers
converge") may leave out; the formats are fixed now.

Every byte that arrives from a peer is untrusted: lengths are checked before anything is allocated,
every collection a peer can grow is bounded, every decoder is fuzzed, and nothing is ever silently
skipped: section 5's table says, for every failure, whether it closes the connection (malformed or
forged input, the sender's fault), is set aside while the connection stays open (a difference in
what the two peers hold), or is raised under Issues against the record a valid signature covers. A
record in this device's own index store that fails its check when a folder opens involves no
connection: it is dropped and reported (4.4, "Opening a folder"; `threat-model.md` TM-9).
**Issues** is the list of problems a device shows its person (the plan's Issues panel); every
outcome in section 5 that says "issue" adds one that names its cause.

Nothing has been released, so no type number, field number or enum value carries a compatibility
duty: a `reserved` marker here is only a reading aid.

## 1. Protocol identifier and major versions

The protocol name carries its major version, and libp2p's protocol negotiation picks the newest one
both sides list. Within a major, everything new is optional: a new message type with the critical
bit clear, a new field, a new feature flag. A major changes only when the handshake or the meaning
of index records changes.

- Identifier: `/licketysync/sync/1`. A device may list several majors (`/licketysync/sync/2`,
  `/licketysync/sync/1`); the dialer lists them newest first and multistream-select picks the first
  one the listener also supports.
- Two devices with no major in common get a negotiation failure, which only the side that opens the
  stream sees. It says under Issues that the two run versions that cannot talk to each other
  (`update-needed`, `local-api.md` §7.5), and so does a device that a peer with a proven device key
  lets go with `UPDATE_NEEDED` (4.2). It says so only of a device found through a folder both have,
  or that proved a key to one before: once for each device it knows, by its name, and once for each
  folder for all others, which anyone who knows the folder's ID could be. Once a folder has opened on
  the connection, the reason says nothing. It does not try again with less.
- This document is major 1. Minor evolution is by feature flags in Hello (section 4.2) and by
  Protocol Buffers' own rule that unknown fields are skipped.
- **Test versions**, all those before 1.0, use `/licketysync/sync/0.N` instead, and a folder suite
  of their own (`suites.md` §1.1). Two of different N have no major in common, nor a folder to find
  each other by.
- Phase 0: the simulator's transport hands each connection that string;
  nothing else is negotiated.

## 2. Framing

Every message is a length, a type and a Protocol Buffers body. The length comes first so the
receiver can refuse an oversized frame before it reads or allocates anything for it; the type
carries a critical bit so that a receiver that does not know a type knows whether it may ignore it.

```
+----------------+----------------+------------------------+
| length  u32 BE | type  u16 BE   | body (length - 2 bytes)|
+----------------+----------------+------------------------+
length  = 2 + len(body)
type    = critical (bit 15) | number (bits 0..14)         # 0x8000 | n for critical types
```

Receiving, in this order and with no allocation for a frame before step 3 (the bytes arrive in
pieces of any size, 3.1; the frame decoder works through them):

1. Read exactly 4 bytes; `length` is the value.
2. If `length < 2`: send `Close(PROTOCOL_ERROR)` and close. If `length > limit` (defined below):
   send `Close(MESSAGE_TOO_LARGE)` and close without reading further.
3. Read `length` bytes, growing the frame's buffer as they arrive and never past `length`; when the
   frame is complete, split off the type.
4. Dispatch on the type: known type → decode the body with that type's schema; decode failure →
   `Close(PROTOCOL_ERROR)`. Unknown type with the critical bit set →
   `Close(UNSUPPORTED_CRITICAL_TYPE)`. Unknown type with the bit clear → send
   `Unsupported { message_type }`, at most once per type per connection (later frames of that type
   are ignored with a log line), and continue. The first frame on a connection must be a Hello or a
   Close; any other type first, known or unknown, is `Close(PROTOCOL_ERROR)`. Until the peer's
   DeviceProof has verified, the only frames accepted are that one Hello, that one DeviceProof and
   Close: any other frame, an unknown non-critical type included, is `Close(PROTOCOL_ERROR)`, not
   `Unsupported` (section 3.2 takes precedence here). Frames are decoded and dispatched one at a
   time, each dispatched before the next is decoded, and nothing after a Close, sent or received, is
   processed.

Limits:

| Name | Value | Meaning |
| --- | --- | --- |
| `PRE_HELLO_LIMIT` | 65 536 | Applies to every frame received on a connection until the peer's DeviceProof has verified (its Hello, its DeviceProof or a Close), and to anything sent before the peer's Hello has arrived. The largest Hello sent is a frame of 4 506 bytes (length field included, 4 510; 2 fewer once the only suite is 1) and a DeviceProof one of 3 314 (3 318), so both fit |
| `MIN_MESSAGE_SIZE` | 8 388 608 (8 MiB) | The smallest `max_message_size` a Hello may advertise; a smaller one is `Close(LIMIT_TOO_SMALL)` |
| `DEFAULT_MESSAGE_SIZE` | 16 777 216 (16 MiB) | What a device advertises unless configured otherwise |
| `MAX_MESSAGE_SIZE` | 67 108 864 (64 MiB) | The largest value a Hello may advertise; larger is treated as this value |
| `MAX_INDEX_RECORD_BYTES` | 4 000 000 | The largest encoded `SignedRecord`; a larger one is malformed at parse, before any duplicate check |
| `MAX_REQUESTS_IN_FLIGHT` | 1 024 | The largest `max_requests_in_flight` a Hello may advertise; larger is treated as this value, so that a requester never keeps more chunk requests outstanding on a connection, whatever the holder advertises (4.6) |

- The limit for **incoming** frames is the receiver's own advertised `max_message_size` (what it
  told the peer it accepts), except that every frame received before the peer's DeviceProof has
  verified is also bounded by `PRE_HELLO_LIMIT`. The limit for **outgoing** frames is the peer's
  advertised value; a sender never emits a frame larger than that, and before the peer's Hello
  arrives it sends only Hello and Close.
- `MIN_MESSAGE_SIZE` is set so that one `ChunkReply` carrying the largest chunk
  (`MAX_CHUNK_PLAINTEXT` = 4 MiB plus Padmé and framing, `keys.md` §3.2) and one index record with
  the most chunks (section 4.4: 32 768 chunk references of about 41 encoded bytes each, a sealed
  part of at most 2 MiB, at most 64 names (2 176 bytes), the path tag and the signature, about 3.5
  MB in all) each always fit. The record cap makes that hold for any record a peer accepts, unknown
  fields included: a record at `MAX_INDEX_RECORD_BYTES` fits one page of `MIN_MESSAGE_SIZE`, so no
  peer can be handed a record that another peer's advertised limit cannot carry, and a field that
  would let records grow past the cap needs a new major (section 6). Every message that carries a
  list is additionally bounded by the peer's `max_message_size`: a sender pages before it reaches
  it.
- **Index record sizes.** A record is about 3.4 KB in the clear (its 3 309-byte signature, and about
  120 bytes of fixed fields, file ID and one name) plus about 40 per chunk reference and 35 per
  further name, and a sealed part
  of 40 bytes plus a power of two of at least 256 (`keys.md` §3.4), which holds the path, the dot,
  the vector (46 bytes an entry), a plaintext hash per chunk (34 bytes) and the times. So, for a
  path of about 90 bytes: a one-chunk file whose record names one or two devices (its writer, and at
  most one entry in its vector) is about 3.8 KB; with three to seven devices named, or a few more
  chunks, its sealed part doubles to 512 and the record is about 4.0 KB; with eight to eighteen
  devices about 4.5 KB; and with nineteen or more, up to a full vector, about 5.6 KB. A shorter path
  moves each boundary up by about one device for every 46 bytes. Each further chunk adds about 40
  bytes in the clear and 34 inside the seal, so a file's chunk list, not its vector, dominates a
  large file's record (a 1 MB file in 64 KiB chunks, written by one device: about 5.1 KB). The
  power-of-two padding (so that sealed peers cannot read the number of writers or the path length
  from the sealed part) costs up
  to half the sealed part, about a quarter on average, against Padmé's 3 %. The budget is "typically
  about 4 KB per file; files written by many devices up to about 5.6 KB": 100 000 small files take
  about 380 MB of index at every peer, and as much on the wire at a first sync. A page of
  `MIN_MESSAGE_SIZE` holds about 2 200 typical records, so there the message size ends a page; at
  the default `max_message_size`, `MAX_PAGE_RECORDS` does.
- The body of every message is proto3 (`syntax = "proto3"`), package `licketysync.v1`. The protocol
  crate mirrors the schemas in section 4 with prost derives; the `.proto` text in this file is
  normative, the crate's generated types are the implementation. A field number marked `reserved`
  belonged to the drafts and reads as an unknown field; from the first release on, no number that a
  release has used is ever given a new meaning in major 1.
- **Every decoder judges a body the same way.** A field number above 2^29 − 1 (536 870 911) is
  malformed, and so is a field, known or unknown, with a group wire type (3 or 4); every other
  unknown field is skipped (and, inside a signed body, kept and forwarded, `keys.md` §5.2). Both
  rules are fixed because a signed body must be accepted or refused alike by every implementation: a
  record that one decoder skipped over and another refused would split peers. For the same reason a
  field that is not repeated and occurs more than once in a body is malformed (proto3 would keep the
  last occurrence; a verifier here refuses, so that a record carrying two counters means nothing
  to anyone), while a repeated scalar field is accepted packed or unpacked, as proto3 allows
  (producers pack, `keys.md` §5.2), or partly each, the values concatenated in the order they
  appear. Every fixed-size field (hashes, device IDs, nonces, public keys, signatures, digests) must
  be present at its exact size, unless its field says it may be empty; an absent field reads as
  empty, which is then the wrong size, so it is malformed. A `bool` whose varint is neither 0 nor 1,
  and a `uint32` whose varint is 2^32 or more, are malformed too, rather than truncated as proto3
  decoders may, for the same reason.

## 3. The handshake

Seven steps, as the plan draws them. Steps 1 and 2 belong to libp2p: the encrypted channel, with
exactly one security protocol per transport so that nothing is chosen before either side is
authenticated (TLS 1.3 on QUIC and on TCP, and inside a circuit between native ends; Noise inside
WebSocket, WebRTC and WebTransport, where TLS is not offered, and inside a circuit with a browser
client at one end; `suites.md` §2.6), then protocol negotiation; phase 0 simulates them. Steps 3 to
7 are this protocol; on the local network, beacons say whom to dial (3.7). The folder proof in step
4 is the heart of it: each side shows it holds a key to the folder (any of the three, since each
holds the folder's access key) without sending the key, in a way that only a holder of a key to that
folder can even open, and that cannot be replayed into another connection. Nothing about a folder
leaves a device until the peer has proven it holds a key to that folder, and a failed proof is
answered with the same result whether the folder is unknown here or the proof was bad.

```
A (role 0x01)                                            B (role 0x02)
 1. encrypted channel  ──────────────── (libp2p: TLS on QUIC or TCP; Noise inside WebSocket, WebRTC, WebTransport)
                       (inside a circuit, 3.1: TLS between native ends; Noise with a browser end)
 2. identify           ─── /licketysync/sync/1 ──────▶ newest common major
 3. Hello ───────────────────────────────────────────▶
    ◀──────────────────────────────────────────── Hello     roles are now known (3.2)
    DeviceProof ─────────────────────────────────────▶
    ◀─────────────────────────────────────── DeviceProof
 4. FolderProof(X) ──────────────────────────────────▶ verify; if X is here and the proof holds:
    ◀────────────────────────── ProofResult(X, ACCEPTED), FolderProof(X)
    ProofResult(X, ACCEPTED) ────────────────────────▶ X is open on this connection
    FolderKey(X, folder_vk) ◀───────────────────────▶ only to a side whose proof asked for it, before any record (3.5)
 5. IndexRequest(X, epoch, since) ◀─────────────────▶ IndexRequest(X, epoch, since)
    IndexRecords(X, …, more) ◀──────────────────────▶ IndexRecords(X, …)        (replies, and pushes from now on)
    ReconcileRequest(X, prefix, digest) ◀───────────▶ ReconcileReply(X, …)      (the round's check, and what differs)
 6. ChunkRequest(X, cipher_hash) ────────────────────▶
 7. ◀──────────────────────────────── ChunkReply(X, cipher_hash, data)
    Status ◀────────────────────────────────────────▶ Status   (periodic, non-critical)
```

### 3.1 Steps 1 and 2: channel, identity and version

**Transport contract.** This protocol runs over one reliable, ordered byte stream per connection (a
QUIC stream, a TCP connection, a WebTransport or WebRTC stream, or the simulator's channel). The
transport carries bytes, not frames: sending appends bytes, and delivery hands over the next bytes
with arbitrary chunk boundaries (at most 64 KiB at a time), so the engine's frame decoder, the
protocol crate's, assembles frames and enforces every size limit of section 2 (`PRE_HELLO_LIMIT`,
`max_message_size`), and nothing is allocated for an oversized frame. While a connection lasts its
bytes are never lost, duplicated or reordered; when it ends, whatever the other side had not yet
received may be lost, and neither side can tell which. Loss therefore shows itself only as the
connection ending (`on_disconnected`), after which every per-connection table is freed and a new
connection starts from Hello. Across connections nothing is ordered. The runtime may end a
connection whose unsent bytes pass `MAX_SEND_QUEUE` (128 MiB), and it reports a connection's unsent
bytes (`Transport::unsent`) so that senders pace below that. Every frame but Close counts: a side
sends its next frame only while the unsent bytes plus that frame stay below `MAX_SEND_QUEUE`, and the
requests it is answering wait meanwhile (a chunk request that the holder dispatches while its
unsent bytes are at least half of `MAX_SEND_QUEUE` is answered `CHUNK_BUSY` instead, 4.6). A push
that does not fit is
dropped, and the sender then owes the receiver one empty push for that folder, which makes the
receiver owe itself a round (4.5); replies, `FolderKey`s and empty pushes wait in order and are
never dropped.
While unsent bytes remain, a connection whose delivered bytes (bytes sent minus `Transport::unsent`)
have not grown for `IDLE_TIMEOUT` is closed with `TIMEOUT`, and the next connection's exchange
fetches what was waiting; that bounds what waits without cutting a long transfer whose paced queue
never empties.

**Relayed connections and hole punches** (`threat-model.md` TM-25). A **relayed connection** is one
the transport reports as passing through a circuit (libp2p's circuit relay v2). Version 1.0 has
neither public relays nor hole-punch coordinators (`threat-model.md`, its start), so it has no
circuits: a 1.0 device registers no protocol of circuit relay v2 or DCUtR, so that a peer which asks
for one is answered `na` and nothing else changes; it dials no address that runs through another
device (one with `/p2p-circuit` anywhere in it) and skips such an address whole, never dialing the
part before it. What is said here of circuits, relays and coordinators binds a later version that
adds them. The device in the middle, a public relay or a hole-punch coordinator, is never a party to
this protocol in that role: a side runs `/licketysync/sync/1` only end to end through a circuit,
never to the device in the middle, over the circuit or with it as relay or coordinator, so that in
that role it receives no Hello and learns no device key from one (relay control is the relay
protocol's own, TM-25); a device in the middle that is also a peer of a shared folder runs this
protocol with each side as any peer does, over a connection of its own. A side runs this protocol
over a relayed connection to sync only when all of these hold, each judged by the side itself:

1. It reserved with, or dialed through, the device in the middle as a public relay its person turned
   on, and the protocol serves only the folders whose public-relays switch is on (the folder's own
   setting, or the device-wide default, TM-25): there it treats every other folder as paused (3.5,
   step 2) and sends no FolderProof for one, and with no such folder it does not run the protocol
   over that connection at all.
2. The circuit is not **punch-only**. A circuit through a device it reserved with, or dialed
   through, only for a hole punch is punch-only, whatever the switches say, so that no device is
   used as a relay without its person's consent; so is any circuit whose stated limit (circuit relay
   v2's `Limit`, in the reservation or in the status that opens the circuit) is a duration of at
   most 60 s or data of at most 64 KiB, a coordinator's bounds (TM-25), whatever the device in the
   middle says it is.
3. Nothing the device in the middle says of itself marks the circuit punch-only: what it says can
   turn sync off, never on.

So a coordinator never carries file data, even when both sides would take it for a public relay. On
every circuit, whatever either side takes it for, only the side the circuit reached, the one that
holds the reservation and to which circuit relay v2's STOP came, opens a stream of this protocol,
and it refuses one that the side that dialed through the device in the middle opens: on a circuit it
takes for a public relay's, it opens one when it has a folder whose public-relays switch is on (the
first condition above), and on a punch-only one only for the admission handshake (below). On a
circuit that the side that dialed through the device in the middle takes for a public relay's, it
closes the circuit, with no Close, when no stream of this protocol has come within `HELLO_TIMEOUT`
of the channel's set-up, and counts the session as refused for the backoff below: the side the
circuit reached may take it for punch-only or have no folder to prove, and the dialing side opens
none. On a punch-only circuit a side runs this protocol only for the admission handshake (below),
whatever its folders' public-relays switches say; the circuit carries nothing else but the two
sides' channel set-up, libp2p's identify and the punch's own messages (DCUtR), within the
coordinator's bounds of
64 KiB and 60 s, and the two sync once the direct connection the punch brings exists. While a
relayed connection lasts:

- a side whose person turns a folder's public-relays switch off while that folder is open on the
  connection closes the connection with `Close(SHUTDOWN)`, as for a paused folder, and may connect
  again through the relay for the folders whose switch is still on;
- a side whose relayed session to a peer is refused (no folder opened) or cut (the connection ended
  before a round with the peer completed) opens no new relayed session to that peer for a backoff:
  1 minute, doubled after each refused or cut session up to 1 hour, and back to 1 minute after a
  session that completed a round;
- once a direct connection to the same peer is open on a bound path (3.3), brought by a punch or
  found otherwise, and the relayed connection's folders are open on it, the side closes the
  relayed connection with `Close(SHUTDOWN)`.

**Admitting a punch's requester**, in a version with coordinators. A device coordinates punches for
others only if its person turned that on, for anyone, or only for the devices of its own folders:
those with one of its folders open on the connection that carries the reservation or the request, a
bound one (3.3), the only connections where it offers the punch's relay protocol, and only two
devices that have the same one of its folders open with it; and it takes part in one only as its
folders' settings allow (TM-25). At admission only the folders whose own settings allow a punch
through the coordinator in the middle count, on each side: the folder's direct-connections switch on
and its hole-punch level allowing that coordinator (both must allow). The device to be reached takes
a punch only from a requester that is a **peer of** such a folder (a device that has opened that
folder with it, as the folder's per-peer state shows by the requester's libp2p peer ID, 4.5), or
from one that first proves, over the coordinator's circuit between two native ends (a bound path,
3.3), that it holds a key to such a folder; in that proof every other folder is treated as paused
(3.5, step 2), and the public-relays switches play no part in it. The proof is this protocol's
handshake up to the folder proof, as 3.2 to 3.5 define it, on a stream that only the device to be
reached opens, and only for a requester it does not know: Hello and DeviceProof each way, then the
requester's FolderProofs, of which the device to be reached, on a circuit it takes for punch-only,
looks at 4 and answers each one past the fourth REJECTED, unexamined and up to
`MAX_PROOFS_PER_CONNECTION` as on any connection, so that a requester that takes the circuit for a
public relay's and proves more folders is not closed for it, and the answering ProofResults. One
ACCEPTED admits the requester. No folder opens on the circuit: the device to be reached sends no
FolderProof of its own there (3.5, step 6); the requester answers any FolderProof there REJECTED, up
to `MAX_PROOFS_PER_CONNECTION` as on any connection, treating every folder as paused for the other
side's proofs (3.5, step 2); any message that names a folder is `Close(PROTOCOL_ERROR)` (3.5); and
`PROOF_TIMEOUT` does not apply there, the punch attempt's 10 s bounding the admission and the punch
together (TM-25), so that a requester not admitted within them is refused. These are at most about
16 KB of Hellos and DeviceProofs, both sides together, about 130 bytes a proof with its answer, and
no record: within the circuit's 64 KiB unless the requester takes the circuit for a public relay's
and proves some 200 folders or more (the channel's own set-up, identify and the transport's framing
take their share), when the circuit may close first and the punch fails. The
requester, which dialed through the device
in the middle, opens no stream of this protocol on the circuit (above), so it runs Hello there,
before the punch, only when the device to be reached opens that stream, and it proves only folders
whose own settings allow the punch through that coordinator; a requester the device to be reached
knows runs no handshake, the punch starting at once. The device to be reached knows who asks: the
circuit relay v2 STOP message by which the coordinator opens the circuit names the initiator's peer
ID, and the channel inside the circuit authenticates it; a requester whose authenticated peer ID
differs from the one the STOP named is refused. Until the requester is admitted, the device to be
reached sends it no address (its identify on the circuit lists none) and does not start the punch,
which, as the side the circuit reached, it starts (DCUtR). A requester that it refuses once it has
opened the stream for the handshake gets `Close(NO_COMMON_FOLDER)`, as on a connection where nothing
opened, before the circuit is closed; one refused before that (its peer ID not the STOP's, or past
the caps of TM-25) gets no Close, its circuit closed. The caps in all (TM-25) are checked at the
moment of admission, counting the attempts already admitted: a requester whose admission, by an
ACCEPTED proof or as a known peer, would bring them above 4 at once or 20 in the minute is refused,
so that attempts that began below the caps cannot all finish above them, and it gets
`Close(NO_COMMON_FOLDER)` if the stream is open and no Close if not; that refusal counts toward the
caps through its coordinator only. It takes a STOP only from a device in the middle that it holds a
reservation with, and answers any other circuit relay v2's NO_RESERVATION (TM-25). On the direct
connection a punch brings, this protocol starts afresh from Hello, and each side treats as paused
(3.5, step 2), sending no FolderProof for it, every folder whose own settings do not allow that
punch: its direct-connections switch off, or its hole-punch level not allowing the coordinator that
timed it
(both must allow, TM-25). Coordinating needs no proof of a key
to any folder, and the direct connection a punch brings is like any other: nothing of a folder
crosses it before both sides' folder proofs (3.5). `threat-model.md` TM-25 has the details (the
levels' names and meanings, how a coordinator announces itself,
how a coordinator for the devices of its own folders admits, how many reservations a device keeps,
which addresses a punch accepts, and the bounds).

**Identity.** The transport authenticates each side's **libp2p identity**, the separate Ed25519 key
of `keys.md` §8.1. Each Hello carries that key (`libp2p_identity`), and the transcript (3.3) covers
both, with a value taken from the channel's own session, so the DeviceProof binds the device key to
the channel. The runtime reports the transport-authenticated key with the channel, and a side checks
that it equals the peer's `libp2p_identity`, closing with `PROTOCOL_ERROR` otherwise; a connection
for which the runtime reports no channel or no such key is ended before any Hello. The simulator
alone has no authenticated transport identity: on its channel the check is a no-op, and the Hello
field alone is what the transcript binds. The protocol identifier chosen in step 2 is bound into the
transcript as well. A dialer expects one peer, named by its peer ID or, on a LAN discovery dial, by
the peer tags of the beacons it dialed for (3.7), and checks on QUIC and TCP that the listener is
that peer within the TLS handshake, before its own certificate, which carries its identity, goes out
(`threat-model.md` §3.1). It makes no dial that expects nobody.

### 3.2 Step 3: Hello, roles and DeviceProof

Both sides send Hello at once, without waiting; neither side's Hello depends on the other's. On
receiving the peer's Hello a side checks it, determines the roles, computes the transcript hash, and
sends DeviceProof. A side accepts nothing else until it has the peer's valid Hello and DeviceProof:
before the DeviceProof has verified, any frame other than that DeviceProof or a Close, known or
unknown, critical or not, is `Close(PROTOCOL_ERROR)`; a second Hello or a second DeviceProof, at any
time, is too. A Close may arrive at any time.

**Roles.** The side whose device public key is byte-wise smaller, comparing the ML-DSA-65 keys
(`device_public_key[2..1954]`), is **A** with role byte `0x01`; the other is **B**, `0x02`. The rule
depends only on the two Hellos, so it is the same on both sides whoever dialled, simultaneous dials
included; who dialled enters only the binding of the Noise paths (3.3). Equal keys mean a device
connected to itself: `Close(PROTOCOL_ERROR)`.

Hello checks, each a `Close(PROTOCOL_ERROR)` unless noted: `device_public_key` is exactly
`be16(suite) || device_pk` (1 954 bytes under suite 1) for suite 1, which is all there
is to check, since every ML-DSA-65 key has one encoding and so one device ID (`keys.md` §0.3; a key
of another length, the 34 bytes of an Ed25519 key included, is malformed);
`libp2p_identity` is 32 bytes (and equals the transport-authenticated key, 3.1);
`suites` is non-empty, has no duplicates, each entry is 1 to 65 535, and it shares at least one
folder suite this release opens with ours (else `Close(NO_COMMON_SUITE)`); `compressions` contains `"none"`;
`hashes` contains `"blake3"`; `max_message_size ≥ MIN_MESSAGE_SIZE` (else `Close(LIMIT_TOO_SMALL)`);
`max_requests_in_flight ≥ 1`; `nonce` is 32 bytes; list lengths and the feature grammar (section 5)
are within section 4.2's bounds. Hello carries no device name: field 2 is reserved, and the name
travels only once a folder is open, in Status (4.5). Nor does it carry a clock: field 11, once the
clock rule's reading, is reserved, and no side compares its clock with a peer's (4.4,
"Expiry by the watermark").

### 3.3 The transcript hash

```
th = H("licketysync/v1/hash/transcript",                      # H(label, x) = BLAKE3(label || 0x00 || x), keys.md §0
        be32(len(protocol_id)) || protocol_id                  # section 1
     || be32(len(channel_kind)) || channel_kind                # ASCII, the table below
     || be32(32) || binding                                    # the table below
     || be32(32) || libp2p_identity_A                          # A's libp2p identity key, as A's Hello carries it
     || be32(32) || libp2p_identity_B                          # B's
     || be32(len(hello_A))     || hello_A                      # A's Hello frame: type || body, exactly as sent
     || be32(len(hello_B))     || hello_B )                    # B's
```

Both Hellos are in it byte for byte, so the suite lists, limits, features, device keys, identities
and nonces each side saw are the ones each side signs over. A peer that was shown a different list
from the one the other side sent, by anything able to alter frames, gets a proof that does not
verify: a downgrade is detected, not negotiated. The protocol identifier binds the proof to this
major, the two libp2p identities to the identities the transport authenticated (3.1), and
the **channel binding** to the transport's session itself, so that someone who forges both
identities and sits between the two devices, with a session to each, cannot pass their proofs
through: the two sessions give two bindings. The Noise paths have no session value to bind, only
who dialled, which stops less.

| `channel_kind` | Paths | `binding` |
| --- | --- | --- |
| `tls-exporter` | TCP, circuits between two native ends, and QUIC | 32 bytes from the connection's TLS 1.3 exporter |
| `noise-websocket` | WebSocket | the dialer's 32-byte libp2p identity |
| `noise-webtransport` | WebTransport | the same |
| `noise-webrtc` | WebRTC | the same |
| `noise-circuit` | circuits with a browser client at one end | the same |
| `simulator` | the simulator's channel | 32 bytes of 0x01 |

- The exporter value is RFC 8446 §7.5's, with the label `licketysync/v1/handshake/channel-binding`,
  an empty context and a length of 32 bytes, taken from the TLS session of this connection once its
  handshake has completed, never from early data. On a circuit that is the session between the two
  ends, not a hop's. The value is never sent or logged.
- On the Noise paths the binding is no session secret, so a residual stays (`threat-model.md`
  TM-33): it makes two sessions differ when a forger dialled both devices or both dialled it, and
  the kind when their paths differ. The dialer is the side that dialled as each side's own
  transport reports it, not whichever starts the Noise handshake: its own identity there, the
  authenticated remote identity at the listener. Simultaneous dials make two connections, each with
  its own dialer and `th`; where a hole punch makes one connection of two dials, the dialer is the
  side that takes the dialer's role in the security upgrade.
- **Only a bound path names a device.** On a `tls-exporter` path, and on the simulator's channel,
  which nothing can relay and no build but the simulator's reports, the DeviceProof ties everything
  after it to the device that signed it. On any other path, the Noise paths today, someone who holds
  both devices' libp2p identities can pass the proofs through and then speak for either side: with
  any key to a folder it can send its own FolderProof as the other device's, and with no key it can
  answer ACCEPTED, and the rounds after it, for a peer that never opened the folder
  (`threat-model.md` TM-33). So a connection on such a path is from an **unattributed peer**. Its
  folders open and sync as usual, since every record is signed and every chunk checked, but it is
  never taken as the device's, which means exactly this: its per-peer state (4.5) is kept apart from
  that of the device's bound connections and holds no libp2p peer ID; it keeps no address for later
  dials (3.7); it counts as no direct connection to the device (3.1, relayed connections; 3.7, which
  folders a discovery dial proves); a coordinator counts no folder open on it (3.1); it proves no
  key for a punch (3.1: on a `noise-circuit` the device to be reached opens no admission stream, and
  the requester is not admitted); the device's name, when it was first and last seen, what it keeps
  and which folders it holds are not recorded from it; nothing it reports counts in a status shown
  about the device or about where a file is kept; and, in a version with "Free up space", no hold
  message (asking whether it keeps a file, or asking for, answering or releasing a promise to keep a
  copy) is sent or honoured on it, so it carries no promise to keep one, on which "Free up space"
  deletes.
- Each side derives `channel_kind` and `binding` from its own transport and never from anything the
  peer says; no message carries either. Two sides that differ compute different `th`, and the
  DeviceProof fails (`Close(PROOF_REJECTED)`).
- Every kind goes with exactly 32 bytes. A `tls-exporter` path whose exporter fails, or gives
  anything else, ends the connection before Hello: it never falls back to an empty binding or to
  another kind. `suites.md`, transport, says how `net` reaches the exporter.

### 3.4 DeviceProof

```
device_signature = Sign(device_sk, "licketysync/v1/sig/device-proof", th || u8(role))     # ML-DSA-65, 3 309 bytes, keys.md §0.2
```

The verifier uses the `device_public_key` from the peer's Hello and the peer's role. This proves the
device key and, through `th`, binds it to the libp2p identity the transport authenticated: device
IDs are proven, device names only reported. The device key travels whole in Hello, so the peer's
device ID is the hash of the key that verified, never a claim. Someone who forges only the peer's
Ed25519 libp2p identity, with a future quantum computer, still cannot sign `th`, so the DeviceProof
fails; one who forges both sides' identities is stopped by the channel binding, except on the paths
that have none (3.3, `threat-model.md` TM-33). Failure:
`Close(PROOF_REJECTED)`. A FolderProof that arrives before a valid DeviceProof is an ordering
violation: `Close(PROTOCOL_ERROR)`.

### 3.5 Step 4: FolderProof and ProofResult

A prover sends one FolderProof per folder it wants to sync on this connection: the folder it
discovered the peer by, or every folder it shares with a device it already knows; at most one per
folder per connection, since a device holds one key per folder (`keys.md` §1.3). It may send one at
any time after the DeviceProofs, also once other folders are open there (LAN discovery proves a
folder on an open connection, 3.7); `PROOF_TIMEOUT` bounds only the wait for the first folder to
open. There is one proof
for every tier: the payload is sealed under a key that only a holder of the folder's
access key can derive, and every tier holds that key, and its hint is computed under the same access
key (`keys.md` §4). What that hides, and from whom: a peer that holds no key to the folder, a relay,
and anyone who knows only the folder ID learn neither which folder was meant nor the tier the prover
reports; they see only that a proof was attempted. The timing of the answer differs between a hint
miss and a hit that then fails, which tells only a prover that already holds a key to the folder
that this device holds it too, which an honest proof would have told it anyway.

```
hint      = BLAKE3_keyed(hint_key, folder_id || th || u8(role))        # keys.md §4; hint_key derives from ak
proof_key = BLAKE3_keyed(payload_key, folder_id || th)                 # keys.md §4; payload_key derives from ak
nonce     = 24 bytes through the runtime's randomness trait            # fresh for every FolderProof
payload   = ProofPayload { tier, folder_key }                          # section 4.3: the tier the prover reports, and whether it needs the folder's verification key
sealed    = XChaCha(proof_key, nonce, aad = hint, payload)
```

The payload that opens is the proof: it shows that the prover holds the access key, bound to this
connection by `th` in the proof key and to the prover's role by the hint it is sealed under. A full
payload is 4 bytes, 20 sealed, whatever it says, within the 1 024-byte bound on `sealed`, which
leaves room for fields
a later release adds. The hint covers the role, so a proof reflected back to its sender matches none
of the sender's hints; the transcript hash covers both sides' fresh nonces, so a proof replayed from
another connection opens nowhere; and the per-proof nonce keeps every proof on a connection under a
distinct `(key, nonce)` pair. Deviation from the plan ("Capabilities": the Hello "carries the
device's ID", with "the key IDs it presents per folder" inside the folder proof): there are no key
IDs any more, and the proof carries only the reported tier and whether the prover needs the folder's
verification key.

Verification by the receiver, for each FolderProof, in order:

1. The peer's DeviceProof has verified; otherwise `Close(PROTOCOL_ERROR)` (3.4). The envelope is
   well formed: `hint` is 32 bytes, `nonce` 24, `sealed` at least 16 and at most 1 024 bytes; the
   `hint` differs from that of every earlier FolderProof on this connection; and this is at most
   the `MAX_PROOFS_PER_CONNECTION`th (256th) FolderProof on the connection. Otherwise
   `Close(PROTOCOL_ERROR)` (malformed, the sender's doing). Every failure from step 2 on is answered
   REJECTED.
2. For every folder this device holds and has not paused, nor treats as paused on this connection
   (3.1: on a relayed connection through a public relay, each folder whose public-relays switch is
   off; on a punch-only circuit, at the device to be reached each folder whose own settings do not
   allow a punch through the coordinator in the middle, and at the requester every folder; on a
   direct connection a punch brought, each folder whose own settings do not allow that punch; on any
   other direct connection whose peer's address is on-link (3.7), as on every connection LAN
   discovery makes, each folder whose LAN discovery switch and direct-connections switch are both
   off; on any other direct connection (an off-link peer, or one over an interface that carries no
   beacons), each folder whose direct-connections switch is off; each switch the folder's own
   setting or the device default, `threat-model.md` TM-25), compute `hint` with the peer's role; no
   match → `ProofResult { hint, REJECTED }` and stop. (A device with many folders caches the
   per-folder hints once per connection.)
3. Derive `proof_key`, open `sealed` with the message's `nonce` and `aad = hint`; failure →
   REJECTED.
4. Parse `ProofPayload`: `tier` is 1, 2 or 3 and `folder_key` 1 or 2; failure → REJECTED. Nothing
   checks the tier: it is the
   prover's report, shown, and relied on only to tell how soon a change of the greatest watermark,
   or, to come, a record with an entry in `given_up`, owes a round on the connection (below; 4.5,
   "Round owed").
5. The peer's Hello `suites` includes the folder's suite; otherwise REJECTED.
6. A proof that would open more than `MAX_OPEN_FOLDERS_PER_CONNECTION` (64) folders on this
   connection is answered REJECTED (the prover opens the rest on another connection). Otherwise
   `ProofResult { hint, ACCEPTED }`. Record the peer's device ID and reported tier for this folder
   on this connection; the tier is shown marked "reported", like a device name. If this side has not
   yet sent its own FolderProof for the folder, send it now, except on a punch-only circuit, where
   the device to be reached sends none (3.1).

A folder is **open** on a connection when both sides have sent ACCEPTED for each other's proof. Only
then do any of the folder's records, chunks or status cross the connection; a message that names a
folder not open on the connection is `Close(PROTOCOL_ERROR)`. A
connection on which no folder is open within `PROOF_TIMEOUT` (30 s) of the DeviceProofs is closed
with `NO_COMMON_FOLDER` (on a punch-only circuit, where no folder opens, the punch attempt's bound
applies instead, 3.1). A ProofResult that answers no FolderProof this side sent and has not yet had
answered (a stray one), a second ProofResult for one proof, or a `status` other than 1 or 2, is
`Close(PROTOCOL_ERROR)`.

**The folder's verification key.** A read or sealed key carries the folder ID, not the 1 952-byte
key it hashes (`keys.md` §1.4), so a new holder needs the key before it can verify a record. Its
FolderProof says so (`folder_key` = 2), and then:

- *Sending.* A side that holds the key, at any tier, sends one `FolderKey` (4.3) as soon as the
  folder is open on a connection where the peer said it needs the key, before any `IndexRecords`
  with a record there. A side that comes to hold the key later sends it then, before any record, on
  every connection where the folder is open and the peer needs it. The need is as the proof stated
  it, whatever the peer has learned since.
- *Receiving.* In this order: the folder is open here, this side's proof on this connection said it
  needs the key, and this is the first `FolderKey` for the folder on it, else
  `Close(PROTOCOL_ERROR)`; `folder_vk` is 1 952 bytes, else malformed; its hash is the folder ID,
  else **forged**, `Close(VERIFICATION_FAILED)`, and the folder still needs the key. A key already
  held by then, from another connection, is checked the same way and changes nothing.
- *Taking it.* The key is committed to the folder's index store, with a second copy in the key store
  (`keys.md` §1.4); the folder then opens its stored records, if it has any (4.4, "Opening a
  folder"), and owes a round on every connection where it is open. A key the index store cannot take
  is a store failure (section 5): the folder pauses, the checked key stays in memory, and it is
  committed before anything else when the folder resumes, since no peer sends it again on the same
  connection.
- *Before it arrives*, the side holds nothing as far as its peers can tell: it starts no round,
  answers an `IndexRequest` or `ReconcileRequest` as a side with no records does, and asks for no
  chunk. Nothing is buffered for later: an `IndexRecords` with a record, on a connection where its
  proof said it needs the key and no `FolderKey` has come, is `Close(PROTOCOL_ERROR)`, since no
  honest peer sends one. If the side had stored records (both stored copies of its key were lost or
  failed their check), it draws a new index epoch when they open, so that no peer keeps a cursor
  from before.

A peer without the key sends none, which is not a fault: it offers no records either. One that
withholds the key does what withholding every record does: the folder shows as waiting until any
other peer sends it. Asking without need brings a holder of a folder key 2 KB, once per folder per
connection.

What each side learns on failure: a `REJECTED` result says only that this proof did not open this
folder here; it is the same whether the folder is absent or paused, the hint did not match, the seal
did not open, the payload was malformed, the peer did not list the folder's suite, or the
open-folder bound was reached. The prover does not try the folder again on that connection. The
reported tier is shown, and relied on for one thing only: a read or write holder whose greatest
watermark rises and expires a record, or falls, owes a round at once on each connection where the
folder is open to a peer that reports the read or write tier, and toward one that reports the
sealed tier at most once per `WATERMARK_INTERVAL`; so, to come, does one whose record with an entry
in `given_up` drops another (4.5, "Round owed"). Nothing else in
this protocol gives a peer more for a higher tier, since index records and chunks are verified by
signature and hash whoever sends them, and only a key holder can open what it receives. A read or
sealed holder may report write, and a write holder sealed: a false report changes what the other
side displays, and otherwise gains a peer nothing it could not have by other means, since one that
reports the sealed tier is owed such rounds later, which delays, by a day at most, only records it
could as well withhold, and one that reports another is owed rounds it could have by opening the
folder again on a new connection.

### 3.6 Steps 5 to 7

Once a folder is open, and a side holds its verification key (3.5), that side runs a round: an
`IndexRequest` for what the peer came to hold
since the last exchange, when it remembers one, then a comparison of set digests that finds and
exchanges whatever still differs; from then on it pushes every index record it comes to hold. The
peer answers each request with `IndexRecords` in pages, or with a `ReconcileReply`. Chunks are
requested by ciphertext hash and returned whole. Status messages report progress periodically.
Section 4 defines each message; section 4.5 the exchange.

### 3.7 LAN discovery

On the local network a device learns whom to dial from **beacons** (`keys.md` §2.2 fixes their
bytes), sent by two carriers, IPv4 broadcast and DNS-SD over multicast DNS, and checked by a
listener that runs its cheapest checks first and whose memory is fixed. A folder is announced and
matched only while it syncs with its LAN discovery switch on (its own setting or the device default,
`threat-model.md` TM-25); the service, with its sockets and group memberships, starts with the first
such folder and stops with the last. The announcer and the listener are the `protocol` crate's, with
no I/O; the carriers' sockets are `net`'s; both decoders, of beacons and of DNS messages, are fuzzed
(`threat-model.md` TM-3). `SYNC_PORT`, `BEACON_PORT` and `BEACON_INTERVAL` are in section 5.

**Interfaces.** A **beacon interface** is up, not loopback and not point-to-point, and can broadcast
(for the broadcast carrier) or multicast (for mDNS). Only beacon interfaces send or take beacons, so
no tunnel does (WireGuard, Tailscale and most VPNs are point-to-point); a virtual network that
presents an Ethernet segment, a ZeroTier network or a container bridge, counts as a LAN
(`threat-model.md` §2). An address is **on-link** for a beacon interface when it lies inside the
prefix of an address that interface holds, a prefix shorter than /16 (IPv4) or /64 (IPv6) counting
only as that /16 or /64 (a very short prefix, behind a proxy-ARP gateway say, is not trusted
further), or is an IPv6 link-local address that arrived on that interface; and is none of the
device's own addresses, nor loopback, multicast, unspecified, the limited broadcast, or a prefix's
network or broadcast address. Nothing else is on-link, on any other interface.

**Rounds.** A device sends a round on each beacon interface when the service starts, when the
interface's link comes up (its carrier, so that joining another Wi-Fi network counts even with no
change of address), when its addresses change, when the folders it announces or the ports it listens
on change, when the device resumes from sleep (which counts as each link going down and coming up),
and otherwise every `BEACON_INTERVAL` ± 20 %. Each interface draws its own randomness, through the
runtime's randomness trait: that interval, and a delay of 0 to 2 s before a round an event triggers,
so that the rounds of two interfaces do not line up in time. A round is one beacon for each 64
announced folders or part of 64, each under a fresh salt, each sent by both carriers of the
interface. Every beacon on an interface goes at least 6 s after the one before, triggered rounds
included, so that the mDNS carrier updates its TXT record at most ten times in any minute (RFC 6762
§8.4) and a listener's per-source bucket (below) passes them all; from 257 announced folders (5
beacons a round) a round can outlast the interval, which then stretches.

**Broadcast carrier** (IPv4; desktops). The beacon's bytes in one UDP datagram to the interface's
directed broadcast address, computed from its IPv4 address and prefix (none on a /31 or /32, and
never 255.255.255.255), port `BEACON_PORT`, IP TTL 255, from a socket that sends nothing else and is
the only one with SO_BROADCAST (no socket a punch uses has it, `threat-model.md` TM-25). An
interface with several IPv4 prefixes sends the beacon once to each distinct broadcast address, from
an address of that prefix; a listener that holds more than one of the prefixes takes the first and
drops the others as replays, since they come from other addresses. The listener's socket on
`BEACON_PORT` uses address reuse, so that every process on the machine hears the beacons.

**mDNS carrier** (DNS-SD over multicast DNS, RFC 6762 and RFC 6763; IPv4 and IPv6). On each beacon
interface the device joins 224.0.0.251 and ff02::fb on port 5353, which it shares by address reuse
with the system's own responder (Avahi, mDNSResponder, Windows'; Avahi then logs a warning about
another mDNS stack, which `licketysync doctor` explains; on Windows, where no socket can be bound to
a group, a unicast reply to a program there may reach another program's socket), and publishes one
service instance, every record of class IN with a TTL of 120 s and the cache-flush bit set on all
but the PTR, all of them in every unsolicited response, in its Answer section (RFC 6762 §8.3), and
in every answer to a query, the answer in the Answer section and the rest as Additional records:

- PTR `_licketysync._udp.local` naming `<instance>._licketysync._udp.local`;
- the instance's SRV: priority 0, weight 0, the QUIC port, or 0 when the device does not listen on
  QUIC (the `_udp` type names no TCP port), target `<host>.local`; a listener takes the ports from
  the beacon;
- the instance's TXT: the beacon's bytes in pieces of 250 bytes, the last shorter, piece `i` as the
  string `b<i>=` followed by the piece (`b0` to at most `b4`; RFC 6763 §6.5 allows binary values),
  and no other string: at most 1 085 bytes, under the 1 300 of RFC 6763 §6.2;
- the A and AAAA records of `<host>.local`: at most one IPv4 address of the interface, the lowest
  that is not link-local or else the lowest (devices on the prefix of another one alone find it by
  broadcast only), and four of its temporary IPv6 addresses (RFC 8981), never a stable one, so that
  a response fits one 1 500-byte frame.

`<instance>` and `<host>` are 16 characters each, drawn for each interface through the runtime's
randomness trait from `a` to `z` and `0` to `9`, so never a device's or a person's name; they are
drawn again, probed and announced (RFC 6762 §8) when the service starts, when the interface's link
comes up, when its addresses change and after a probe conflict.

A name is probed three times, 250 ms apart, each probe a query of type ANY for both names from the
group's port, and only then announced. Its Authority section is empty, though RFC 6762 §8.2 puts the
proposed records there: it would show the ports and addresses of names not yet taken, and names of
16 random characters need no tie-break. An on-link response that names either while they are probed
is a conflict: other names are drawn and probed 1 s later. Later conflicts are ignored, since anyone
on the link can forge one and chance makes none. A goodbye (TTL 0) for the old names goes only on
the link where they were announced: after an address change that leaves the interface inside every
prefix it was in (IPv4 and IPv6 link-local ones, the same on every network, say nothing and do not
count), and when the service stops; after the link went down or moved to another network, or where
the system's reports leave that in doubt, none, so that no record ties the two networks. It repeats
no beacon: its TXT record is empty. It goes as soon as the interfaces have been read again and, on
Linux, the count of carrier changes asked for then has come (within 1 s of being asked, or none
goes), only for names that were announced.

Each beacon is an update of the TXT record (RFC 6762 §8.4), announced twice, 1 s apart: its data
changes, so it is not the periodic announcement of unchanged records that §8.3 forbids. Every packet
goes from port 5353 with IP TTL or hop limit 255 (§11), and no record goes out on an interface
within 1 s of its last sending there, announcements and answers together (§6), but for a goodbye. An
interface with only IPv6 link-local addresses, which phase 1 cannot dial, takes no part; one with
neither an IPv4 address nor a temporary IPv6 address, which has nothing to list, asks and listens
but publishes nothing. A temporary address is listed while the system still prefers it, and no
address is used while the system checks it for a duplicate.

The device answers a query for `_licketysync._udp.local` or for its own records by multicast only,
with its latest beacon only (of a round of several, the last; none between a change of the folders
or ports and the round it triggers, so that a folder turned off is in no later answer), after a
random 20 to 120 ms when the query asks for the shared PTR (§6), and only a query that passes the
listener's steps 1 and 2 as a query would (on a beacon interface, to the group, from port 5353, at
most 9 000 bytes, from an on-link source with hop limit 255), so that no off-link or unicast query
makes it multicast. Known-answer suppression (§7.1) leaves out an answer only when the query lists
it with at least half its true TTL, and never the records that go with an answer sent; answers that
a truncated query (TC) says are still to come are not waited for. It answers no query for the list
of service types (RFC 6763 §9) and sends no NSEC record.

It sends a query (never with the unicast-response bit) for `_licketysync._udp.local` on each beacon
interface when the service starts, when the interface's link comes up and when its addresses change,
and again 1 s and 3 s later (§5.2), so that it hears the devices already there before their next
round. Departures from the RFCs, on purpose: a query from a port other than 5353 (a legacy unicast
query, §6.7) and a query's unicast-response bit get no unicast answer, since an answer to a forged
source would be aimed at a third party; a response to the group is taken, and a query answered, only
from an on-link source with hop limit 255, where §11 deems every such packet local; a name that
another device probes is defended no sooner than 1 s after its records went, where §6 has 250 ms;
and TXT keys are exact in case, and a repeated key makes the record malformed (RFC 6763 §6.4 ignores
case and keeps the first), so that a beacon has one encoding.

Phones (phase 4) use this carrier alone, through the platform's service API, which reports the
addresses it resolves for an instance rather than a response's source: there the resolved address
stands for the source and passes every check below. Phase 4 must set the SRV host name, which such
an API may otherwise take from the device's name; check that the platform responders send TTL 255
and that Android's `NsdServiceInfo` takes binary TXT values on the versions phase 4 supports, before
this TXT format is final for phones; and say what replaces the hop-limit and destination checks
there, which such an API does not report.

**The listener.** Steps 1 to 4 run on every datagram, each a decode of bounded cost (at most 9 000
bytes, and step 3's bounds on names), and a lookup per beacon; the buckets of steps 5 and 6 bound
all that follows. Dropping a beacon raises no issue, since anyone on the network can send one: the
listener counts its drops by step, copies apart from replays, which `licketysync doctor` shows,
naming a clock more than 5 minutes off among the causes when no LAN peer is found.

1. **Datagram.** It arrived on a beacon interface, addressed to that interface's directed broadcast
   address (broadcast) or to the mDNS group (mDNS): a unicast datagram is dropped. The socket
   reports both, through IP_PKTINFO or its equivalent, or by one socket per interface, and on Linux
   with IP_MULTICAST_ALL off, so that it hears only the groups it joined. A broadcast datagram is
   one of the five beacon lengths. An mDNS datagram comes from port 5353, is at most 9 000 bytes
   with its IP and UDP headers (RFC 6762 §17), and is a response (QR 1, opcode 0, rcode 0) whose
   four counts add up to at most 64; a query, a probe among them, is dropped whatever its sections
   hold.
2. **Source.** The source address is on-link for that interface, and the IP TTL or hop limit is 255
   (RFC 6762 §11), which every desktop system reports and the listener requires: a beacon from
   beyond the link has passed a router. So no beacon makes the device contact a host off its link.
   A datagram from one of the device's own addresses, as its own broadcasts are, is counted apart.
3. **Form.** A broadcast datagram decodes as a beacon (`keys.md` §2.2). Of an mDNS response the
   listener reads only the Answer and Additional sections, names of at most 255 bytes whose
   compression pointers point backwards, at most 16 for a name and 256 for the message, all its
   names together at most 4 096 bytes written out; at most one TXT record under
   `_licketysync._udp.local` has a TTL above 0 (one of 0 is a goodbye), and it holds exactly the
   strings `b0` to `bk`, each once, each piece 250 bytes but the last, together a beacon; the
   instance's SRV names its host, whose A and AAAA records the same response carries. From an IPv6
   link-local source a beacon needs at least one **dial address** in its response: its A record if
   on-link, and the first two of its AAAA records that are on-link and not link-local; without one
   it is dropped here, unremembered. The listener sends no query to complete a response and keeps no
   cache.
4. **Salt.** A beacon's hashes match until the listener's minute passes the beacon's minute plus 5:
   up to 11 minutes after it is made, about 6 where the clocks agree. So a beacon that passes steps
   5 and 6 is remembered for 11 minutes, by its salt, its source and its dial addresses (step 3), at
   most four addresses; at most 21 184 beacons (what step 6 lets through in 11 minutes), the oldest
   forgotten first. A remembered salt is dropped: as a copy when the beacon came from, or names as a
   dial address, an address remembered with it (the same beacon by another carrier, over IPv4 and
   IPv6, or a query's answer); otherwise as a replay. Salts are forgotten by monotonic time, so a
   wall clock set back can make an older beacon match again, however old. It then causes at most a
   proof on an open connection or a dial, under the caps and the tag check below, which shows the
   replayer what any replay's dial does ("What remains").
5. **Per source.** A token bucket for each source address: 1 beacon per 5 s, a burst of 3; a table
   of 512 addresses, the least recently seen evicted.
6. **In all.** One token bucket: 32 beacons a second, a burst of 64.
7. **Known peers.** The beacon's peer tag is compared with the listener's own under the salt (its
   own beacon, replayed: dropped) and with that of each peer it has a connection open with,
   `H("licketysync/v1/hash/discovery-peer", salt || p)[0..16]` for the peer's authenticated identity
   `p`. Of the folders step 8 finds for such a peer, one open on an on-link direct connection with
   it needs nothing; one for which no FolderProof has crossed such a connection, in either
   direction, and that 3.5 step 2 allows there, is proven there while that connection is below its
   proof and folder caps; any other makes the peer a candidate like any other. The caps are judged
   as they stand when the beacon arrives: folders that no longer fit once others are proven wait for
   a later beacon, which finds the caps reached.
8. **Folders.** For each folder with LAN discovery on and each minute `m` within 5 of the listener's
   own (11 minutes), `lan_id(salt, folder_id, peer_tag, m)` is looked up among the beacon's IDs. The
   folders found, with the beacon's salt, peer tag and ports, make its source a **candidate**.

So each beacon past step 6 costs at most `C + 1 + 11 × F` hashes, for `C` peers connected and `F`
folders with LAN discovery on (`threat-model.md` TM-22).

**Dials.** A candidate is dialed only at addresses on-link for the interface the beacon came on: its
source; or, where that is an IPv6 link-local address, which phase 1 cannot dial (`net`'s QUIC takes
no address with a zone and `libp2p-tcp` drops the zone), its dial addresses (step 3). An address is
dialed only when the system's route to it is that interface's own prefix, with no gateway, looked up
at the moment of the dial with the dial socket's own selectors (its source address and, where the
platform has them, its mark or user), so that policy routing, a VPN's rules say, counts. Phase 1's
transports cannot bind one dial to one interface (`libp2p-tcp` makes its dial socket itself, and
`net`'s QUIC dials from the listener's shared endpoint), so phase 1 relies on that check; binding
each dial to its interface (`SO_BINDTODEVICE` or `IP_UNICAST_IF` on Linux, `IP_BOUND_IF` on macOS,
`IP_UNICAST_IF` on Windows) comes with dial sockets of `net`'s own. Since AAAA records carry only
temporary addresses, an IPv6-only link whose devices have link-local addresses alone, or have
temporary addresses turned off, finds no one in phase 1, until `net` dials with a zone; its QUIC
listener takes link-local sources already (`threat-model.md` TM-22 (a)). Candidates, dials and
backoffs are keyed by IP address. A candidate keeps the salt, peer tag, ports and folders of at most
4 beacons, the oldest dropped; at most 16 candidates wait, the oldest dropped for a new one; at most
4 discovery dials run at once, one per address, and at most 16 start in any minute, each after a
random 0 to 1 s, which spreads the dials of many listeners and hides how many folders the listener
checked. A dial goes to the ports of the candidate's newest beacon, QUIC first, then TCP, skipping a
port of 0, each for at most 10 s, and names no peer ID. Within the TLS handshake, before the
dialer's own certificate goes out (3.1), and again once the transport has authenticated the peer's
identity `p`, before any stream opens on the connection (identify's and this protocol's alike), the
dialer computes `H("licketysync/v1/hash/discovery-peer", salt || p)[0..16]` for each beacon the
candidate keeps (in the handshake, each it kept when the attempt began); it proves the folders of
every beacon whose tag matches (3.5), and if none does it ends the handshake or the connection,
sending nothing of its own but the transport's close, and the dial with it: a replayed beacon cannot
steer the dial to another device, nor have the dial tell another device who dialed. To a peer it is
already connected with, it proves only the folders not open on an on-link direct connection with it
on a bound path (3.3);
`net` allows at most two established connections per peer (`max_established_per_peer`), which bounds
such second connections. The folder proof, not the beacon, decides whether a folder opens
(`threat-model.md` TM-32). An address whose discovery dial fails to connect, matches no tag or opens
no folder is not dialed by discovery again for 30 s, doubled after each such dial up to 10 min, in a
table of 256 addresses, the least recently used evicted; a dial that opens a folder clears its
address, and a change of the device's own addresses clears them all. A link that goes down drops the
candidates heard on it and ends the dials that run on it, so that no address heard on one network is
dialed on the next, once the change is seen (`threat-model.md` TM-22). A dial the device gives up
itself, because its link went down or its last folder was turned off, leaves its address's backoff
as it was, but counts among the 16 of its minute, and among the 4 until its attempt under way ends.
A device keeps a peer's address for later dials only once a folder has opened on a connection to it
on a bound path (3.3), so a beacon alone never adds one.

**Which folders open.** A side cannot tell a connection that a LAN discovery dial made from another
direct connection whose peer address is on-link, by the test above for the interface the connection
runs over, so each side applies one rule to every such connection (3.5, step 2): a folder may open
there only if its LAN discovery switch or its direct-connections switch is on, and is treated as
paused otherwise. On any other direct connection (an off-link peer, or one over an interface that
carries no beacons) a folder may open only if its direct-connections switch is on.

**A device that only dials** (to come). Where the system would let nothing in, as Windows does without
a rule for the program, or would ask the person at the first listening socket, the device opens none
but the local API's, on loopback. It sends no beacon, since nobody could use it, and hears none. It
dials addresses that the person typed, that came in a link, or that internet discovery gives once it
is built, and everything after the dial is as for any connection. Two such
devices cannot connect to each other on a LAN, and the page says so.

**What remains** (`threat-model.md` §3.1, §5):

- A flood of beacons from many forged on-link sources spends the budget in all, so honest beacons
  are dropped while it lasts: a denial of LAN discovery, which an attacker on the LAN has by other
  means. The same budget, 32 beacons a second, drops honest beacons on a LAN of more than about 900
  announcing devices, and a hash costs more on slow hardware than TM-22's estimate.
- A replay of a genuine beacon, to listeners that did not hear the original, makes every one of them
  on the segment that holds a folder it names dial a target the replayer picks: a forged on-link
  source, or, without forging one, the dial addresses of an mDNS response from a link-local source;
  and, while `lan_id` does not cover the ports, at ports it picks too. Each dial sends several KB on
  QUIC, a TLS client hello carrying an X25519MLKEM768 share, which takes two Initials padded to at
  least 1 200 bytes each, sent again until the handshake ends or 10 s pass; on TCP, to a target that
  does not speak multistream-select, only its plaintext header and `/tls/1.0.0` (`net` uses its
  version 1, which waits for the answer). It tells the replayer that the dialer holds a folder the
  beacon named, though not which (`keys.md` §2.2).
- One forged beacon every 5 s from a device's address keeps that address's bucket empty, so
  listeners drop the device's genuine beacons unremembered, and anyone elsewhere on the LAN can then
  replay them.
- A beacon that matches, replayed or forged with an honest device's address as its source, fails the
  tag check at that device and keeps listeners from dialing it for 30 s, and, repeated, for up to 10
  minutes at a time: a targeted denial of LAN discovery of that device.
- A device on the link can answer every probe with a conflict, so that no name is ever announced: a
  denial of the mDNS carrier, and so of all LAN discovery on a link without IPv4. And one small
  query a second makes every device there multicast a response of at most 1 500 bytes a second,
  which stays on the link.
- The queries and probes at the start, and the goodbyes at the end, go on all interfaces within a
  quarter of a second, so that whoever listens on two of the device's networks can match its names
  by their time.
- Whoever knows a folder ID can take a listener's dials and stall them, each holding one of the four
  slots for up to 60 s (10 s for each transport, then `HELLO_TIMEOUT` and `PROOF_TIMEOUT`), so that
  from four on-link addresses it holds them all for that long, and from more for longer; whoever can
  only replay beacons holds one for up to 20 s with each beacon the listener has not heard. Either
  denies LAN discovery alone.
- Whoever holds a folder ID can forge beacons that name it, from its own address with its own peer
  tag and any ports, and every device that holds the folder with LAN discovery on dials it and sends
  its certificate, Hello and FolderProofs, which only a key holder opens (`keys.md` §2.2).
- A router that forwards a port and masquerades the connection as its own LAN address (a port
  forward with source NAT, or hairpin NAT) makes a peer from elsewhere look on-link to the device it
  forwards to: the hop limit stops such beacons, but not such connections, so a folder with LAN
  discovery on and direct connections off can open with that peer, which still has to prove a key.
- An mDNS reflector or repeater (Avahi's reflector, a router's mDNS gateway) that carries a beacon
  to another network makes listeners there dial the reflector, which fails the tag check and is
  backed off.
- Turning a folder's LAN discovery off, or a link going down, ends the dials it leaves without a
  reason: no further attempt starts, and one under way is refused if it connects. The swarm cannot
  stop an attempt it is making, though, so for at most the handshake timeout (5 s) that one goes on
  sending, and its certificate can still reach the device it was for.
- Two devices that hear each other's beacons at once may both dial, and both connections open: a
  harmless duplicate, since a peer may have several connections (4.6), bounded by the dial caps and
  by `net`'s two connections per peer, and not repeated, since a folder open on an on-link direct
  connection with a peer needs no dial (step 7).
- A VPN that routes the LAN's own prefix through its tunnel (a full tunnel with no exception for the
  LAN) stops LAN discovery's dials, since the route check refuses them; `licketysync doctor` names
  it.

## 4. Messages

### 4.1 Type numbers

| Number | Critical | Name | Direction | Purpose |
| --- | --- | --- | --- | --- |
| 0x8001 | yes | Hello | both, first | Identity, capabilities, limits |
| 0x8002 | yes | Close | both, last | Reason for closing |
| 0x8003 | yes | DeviceProof | both | Signature over the transcript with the device key |
| 0x8004 | yes | FolderProof | both | Sealed proof of holding a key to one folder |
| 0x8005 | yes | ProofResult | both | Answer to one FolderProof |
| 0x8006 | yes | FolderKey | both | The folder's verification key, to a peer that needs it (3.5) |
| 0x8007 | yes | IndexRequest | both | "Send what you came to hold since", by epoch and local sequence |
| 0x8008 | yes | IndexRecords | both | Signed index records, paged or pushed |
| 0x8009 | yes | ChunkRequest | requester → holder | One chunk by ciphertext hash |
| 0x800A | yes | ChunkReply | holder → requester | The chunk, or why not |
| 0x800B | yes | ReconcileRequest | both | "Here is my digest of this subtree" (the drafts' key records) |
| 0x800C | yes | ReconcileReply | both | Equal, the subtree's 16 child digests, or its records |
| 0x0001 | no | Status | both | Progress per open folder; the reported device name once a folder is open |
| 0x0002 | no | Unsupported | both | "I do not know that non-critical type" |
| 0x0003–0x000F, 0x800D–0x800F | | reserved | | Major 1 additions (0x800D carried a `Covered` message in an earlier draft) |
| 0x8010–0x801F | | reserved | | Unassigned |
| 0x0010–0x001F | | reserved | | Questions and promises about copies, for selective sync in a later version; relay control is not here: it is the relay protocol's own (`threat-model.md` TM-25) |

Types 0x0000 and 0x8000 are never used. Every v1 message a v1 peer must understand is critical except
Status and Unsupported, which a peer may lack without harm.

### 4.2 Hello, Close, Unsupported

```proto
syntax = "proto3";
package licketysync.v1;

message Hello {
  bytes  device_public_key      = 1;  // be16(suite) || ML-DSA-65 public key; 1 954 bytes under suite 1; device_id = H("licketysync/v1/hash/id/device", this), keys.md §0.3
  reserved 2;                         // was device_name, which now travels in Status once a folder is open (section 4.5); a receiver ignores the field
  repeated uint32 suites        = 3;  // implemented suites, preferred first; 1 to 16 entries, each 1 ..= 65 535, no duplicates; must share one with the peer
  repeated string compressions  = 4;  // chunk compressions this device can decode: "none" always; "deflate", "zstd", "lz4" as built; <= 32 entries, each [a-z0-9-]{1,20} so that compression:<c> fits the feature grammar
  repeated string hashes        = 5;  // "blake3" required in major 1; <= 32, each [a-z0-9-]{1,20}
  repeated string features      = 6;  // optional feature names this device supports; <= 32; the feature set (section 5) is this list plus compression:<c> and hash:<h> for every entry above
  uint32 max_message_size       = 7;  // frames this device accepts, bytes; MIN_MESSAGE_SIZE ..= MAX_MESSAGE_SIZE
  uint32 max_requests_in_flight = 8;  // chunk requests this device will hold open per connection; >= 1; default 64; a value above MAX_REQUESTS_IN_FLIGHT (1 024) is treated as that
  bytes  nonce                  = 9;  // 32 random bytes; makes the transcript unique to this connection
  bytes  libp2p_identity        = 10; // 32: Ed25519 public key of the libp2p identity (keys.md §8.1); must equal the transport-authenticated key (3.1)
  reserved 11;                        // was clock_days, the clock rule's reading (4.4, "Expiry by the watermark"); a receiver skips the field as unknown
}

message Close {
  uint32 reason = 1;   // CloseReason
  string detail = 2;   // <= 256 bytes, optional; UTF-8 with no control characters (otherwise malformed: not shown, the connection closes all the same); rendered as text only, never as markup; never carries a folder ID, record hash, path or name
}

enum CloseReason {
  CLOSE_UNSPECIFIED            = 0;
  SHUTDOWN                     = 1;   // orderly: the device is stopping or the folder was paused
  PROTOCOL_ERROR               = 2;   // a frame or body could not be parsed, broke a bound, or arrived out of order (section 5)
  MESSAGE_TOO_LARGE            = 3;   // a frame exceeded the limit; nothing was allocated
  UNSUPPORTED_CRITICAL_TYPE    = 4;
  NO_COMMON_SUITE              = 5;
  LIMIT_TOO_SMALL              = 6;
  PROOF_REJECTED               = 7;   // the DeviceProof did not verify
  NO_COMMON_FOLDER             = 8;   // nothing opened within PROOF_TIMEOUT, or a punch's requester refused after the admission handshake started (3.1)
  VERIFICATION_FAILED          = 9;   // this peer forwarded a record whose signature fails, a folder key whose hash fails or a chunk whose ciphertext hash fails: forged or corrupted in its hands
  TOO_MANY_CONNECTIONS         = 10;  // this device's connection limit is reached (libp2p limits, phase 1)
  TIMEOUT                      = 11;  // HELLO_TIMEOUT, IDLE_TIMEOUT or REPLY_PAGE_TIMEOUT (4.5) elapsed, or, while unsent bytes remained, none was delivered for IDLE_TIMEOUT (3.1); PROOF_TIMEOUT closes with NO_COMMON_FOLDER
  UPDATE_NEEDED                = 12;  // this device does not talk to the peer's version, for a hole that cannot be closed otherwise; sent after its own DeviceProof, and heeded only from a peer whose DeviceProof verified (section 1)
  reserved 13;                        // was CLOCK_OUT_OF_RANGE, with the clock rule (4.4, "Expiry by the watermark")
}

message Unsupported {
  uint32 message_type = 1;   // the full 16-bit type that was not understood
}
```

A side that receives Close stops sending, frees every per-connection table and closes the
transport. A side that sends Close sends nothing after it, and its engine asks the runtime to close
the connection when the engine's own 1 s timer fires (through the clock trait) or when the peer
disconnects, whichever comes first; the Close, and anything sent before it, may still be lost if the
connection ends before the peer has received it (3.1). When a device stops, its runtime flushes what
the stopping engine sent for up to 1 s and then closes, so a peer may receive `Close(SHUTDOWN)`, or
may see only the connection end.

### 4.3 DeviceProof, FolderProof, ProofResult, FolderKey

```proto
message DeviceProof {
  bytes signature = 1;   // Sign(device key, "licketysync/v1/sig/device-proof", th || role); ML-DSA-65, 3 309 bytes
}

message FolderProof {
  bytes hint   = 1;      // 32 bytes, section 3.5; never repeated on a connection
  bytes sealed = 2;      // XChaCha(proof_key, nonce, aad = hint, ProofPayload); 16 ..= 1 024 bytes (a full payload seals to 20)
  bytes nonce  = 3;      // 24 random bytes, fresh for every FolderProof
}

message ProofPayload {
  reserved 1, 2, 3;      // were key_id, the tier's proof and the grant chain
  uint32 tier  = 4;      // the tier the prover reports (3.5): 1 write, 2 read, 3 sealed;
                         // any other value: REJECTED
  uint32 folder_key = 5; // 1 the prover holds the folder's verification key, 2 it needs it (3.5);
                         // any other value: REJECTED; a write holder always says 1
}

message ProofResult {
  bytes hint    = 1;     // echoes the FolderProof
  uint32 status = 2;     // ProofStatus
  reserved 3, 4;         // were missing_features and evidence
}

enum ProofStatus { PROOF_UNSPECIFIED = 0; ACCEPTED = 1; REJECTED = 2; }   // any other value: Close(PROTOCOL_ERROR)

message FolderKey {
  bytes folder_id = 1;   // 32; the folder is open on this connection
  bytes folder_vk = 2;   // 1 952: the ML-DSA-65 verification key; H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk) must be folder_id, with the folder's suite
}
```

A `FolderKey` frame is 1 991 bytes (length field included, 1 995).

### 4.4 The index record on the wire

An index record is one signed statement about one version of one path: what it is, which chunks
hold it, and which versions of that path it replaces. A device keeps, per path, only the records
that nothing it holds replaces (**latest only**). The two kinds of holder see a record differently:

- **Read and write holders** open the record's sealed part and order versions by the **version
  vector** inside it (below): they find which version replaces which, keep concurrent versions as a
  conflict, apply deletions and forget them by the watermark (below).
- **Sealed peers** read only four things: the path's opaque **file ID** (its keyed path tag), the
  **fingerprints** (record hashes) of the versions the record names as replaced, the chunk IDs with
  their padded sizes, and the signature. (A relay forwards a connection's encrypted bytes and reads
  no record at all, `threat-model.md` TM-25, §5.) A sealed peer replaces a version only when
  a signed record or a signed cleanup (below) names it; otherwise it keeps both. The index is
  read-only to it: it resolves no conflict and changes nothing.

Every write holder signs with the same folder key (`keys.md` §5.3), so a record names its writer
only by the device ID the signer claims, inside the seal. The record is a `SignedRecord` (`keys.md`
§5.1) whose body is:

```proto
message IndexRecord {
  uint32 suite        = 1;   // the folder's suite
  uint32 record_type  = 2;   // 16
  bytes  folder_id    = 3;   // 32
  reserved 4, 7, 8, 10, 14;  // were writer_key_id, previous, supersedes, epoch and resumes
  reserved 5, 6, 9, 11, 16;  // were device_id, counter, vector, deleted and tree in the clear; the seal holds them
  repeated ChunkRef chunks = 12;   // in file order; <= 32 768; empty for directories, tombstones, tree deletes and empty files
  bytes  sealed       = 13;  // nonce (24) || XChaCha(rk, nonce, aad, padded SealedMeta), keys.md §3.4; 40 bytes plus a power of two from 256 to 2^21, so 296 ..= MAX_SEALED_BYTES (2 097 192)
  bytes  path_tag     = 15;  // 32: the file ID (below)
  repeated bytes replaces = 17;  // 32 each: the record hashes of the versions this record replaces (below); 0 ..= MAX_REPLACES (64), ascending, no repeats
}

message ChunkRef {
  bytes  cipher_hash = 1;    // 32: the chunk ID, H("licketysync/v1/hash/chunk", stored), keys.md §3.2
  uint32 stored_len  = 2;    // bytes of the stored blob, its padded size; 46 ..= padme(MAX_CHUNK_PLAINTEXT + 5) + 40 = 4 325 416, and itself a Padmé length plus 40 (keys.md §3.3)
  reserved 3;                // was epoch
}

// Inside `sealed`, visible to write and read holders only.
message SealedMeta {
  string path                 = 1;   // UTF-8, '/' separated, relative, no empty, "." or ".." component, no NUL, no backslash; <= 4096 bytes; writers normalise every component to NFC, and readers do not check it (step 7); for a tree delete, the deleted directory
  uint32 kind                 = 2;   // 1 file, 2 directory; others reserved
  uint64 size                 = 3;   // bytes of plaintext content; 0 for an empty file, which has no chunks
  int64  mtime_ns             = 4;   // modification time, nanoseconds since the Unix epoch
  uint32 mode                 = 5;   // Unix permission bits; 0 when the writer has none
  repeated bytes plain_hashes = 6;   // keyed BLAKE3 per chunk (keys.md §3.2), same order and count as `chunks`
  uint64 written_at           = 7;   // writer's wall clock in microseconds since the Unix epoch, the unit of clock_us (0 for a clock before 1970); informational only, never used for ordering or forgetting; the write time a key holder's views show (4.7), never the counter
  bytes  device_id            = 8;   // 32: the writer's device ID, as the signer claims it; with `counter`, the record's dot (below); never shown as an author (keys.md §5.3)
  uint64 counter              = 9;   // the writer's counter (below): 1 ..= MAX_COUNTER (315 569 520 000 000 000, 10 000 years after 1970)
  repeated VectorEntry vector = 10;  // the version vector: 0 ..= MAX_VECTOR_ENTRIES (32) entries, ascending by device_id, no device twice, every counter below `counter`
  bool   deleted              = 11;  // a tombstone, or with `tree` a tree delete; the record then has no chunks
  bool   tree                 = 12;  // a tree delete of the path and of everything beneath it (below); requires deleted, kind 2 and size 0
  repeated GivenUp given_up   = 13;  // to come; the versions of this path that are set aside, which it does not cover ("Giving up a version", below): 0 ..= MAX_GIVEN_UP (32) entries, ascending by device_id, then counter, no device and counter twice, every counter below `counter`; empty in a tree delete
}

message VectorEntry {
  bytes  device_id = 1;      // 32
  uint64 counter   = 2;      // 1 ..= MAX_COUNTER
}

message GivenUp {            // to come
  bytes  device_id = 1;      // 32; with `counter`, the dot of the version set aside
  uint64 floor     = 2;      // below `counter`; 0 is allowed
  uint64 counter   = 3;      // 1 ..= MAX_COUNTER
}
```

- **Sealing**: `keys.md` §3.4: `SealedMeta` padded to the least power of two that holds it, at least
  256 bytes, under the record key `rk`, a random 24-byte nonce, and `aad = folder_id || path_tag`
  (64 bytes), so a sealed part cannot be moved to a record of another folder or path; the signature
  over the whole body binds it to everything else.
- **Record hash**: `record_hash = H("licketysync/v1/hash/record", body)` over the body bytes as
  received (`keys.md` §5.1): the record's **fingerprint**, which duplicates are found by, set
  digests cover (4.5) and `replaces` and cleanups name.
- **Cleanup records**, the second kind of signed record (`record_type` 17), are defined below
  ("Cleanup"); every rule here that speaks of records covers them unless it says otherwise.

**File IDs (path tags).** Read and write holders derive the path-tag key `tk` from the data key
(`keys.md` §3.1, §3.5), and a path's **file ID** is `path_tag = BLAKE3_keyed(tk, path)`, over the
path's UTF-8 bytes as `SealedMeta.path` holds them.

- One path has one tag, so every version of a path carries the same tag on every device, whoever
  wrote it; two paths share a tag only by a BLAKE3 collision. Paths are compared byte for byte, as
  everywhere, so a name that is not NFC has a tag of its own (step 7).
- Without `tk` nobody can compute a tag, so a sealed peer cannot test whether a guessed path is in
  the folder (TM-14), and tags say nothing about which paths share a directory. A read or write
  holder finds which tags lie **at or beneath** a directory `P` from paths: a record lies beneath
  `P` when its path begins with `P` and a separator, and at `P` when its path is `P`.
- An earlier draft built tags as chains of hashes, so that sealed peers could check that
  one tag lay beneath another; with cleanups (below) no sealed peer needs to, and the chains, the
  `Covered` message that carried them and `MAX_PROOF_COMPONENTS` are gone.

**Dots and counters.** These live inside the seal and only read and write holders see them. A
record's **dot** is the pair `(device_id, counter)`: which device wrote it, and its place among that
device's records in the folder. Its **vector** lists, for other records, the dots its writer had
seen: a version or tombstone's vector names the versions of its path that it replaces, and a tree
delete's the records beneath its directory that it deletes (below). The dot is kept apart from the
vector, as in dotted version vectors (Preguiça, Baquero, Almeida, Fonte and Gonçalves 2010, the
scheme Riak recommends from release 2.0), so that a record's own counter says nothing about other
records of its device that its writer never saw.

- **The writer's rule.** Each device keeps, per folder, a **high-water mark** `hw`: the greatest
  counter of every applied record (step 7) it has held or written in the folder, never decreasing,
  persisted with its index store and raised before any record that raises it is used. Its **next
  counter** is `max(hw + 1, min(clock_us, CLOCK_FLOOR_MAX))`, where `clock_us` is the device's wall
  clock in microseconds since the Unix epoch (0 for a clock that reads before 1970) and
  `CLOCK_FLOOR_MAX` is 157 784 760 000 000 000, 5 000 years after 1970 (the counter ceiling, below),
  and a record it writes takes it; then `hw = counter`. The records of one commit (4.7) take
  consecutive counters from one reading of the clock, in this order: versions, then tree deletes,
  then tombstones, then cleanups, and within each kind by ascending path tag (cleanups in the order
  they are paged); so a rename's version comes before its tombstone, and the tombstones a pruned
  tree delete leaves to write come after it (below). So a device's counters rise with every record
  it writes in the folder, whatever the path; every counter is greater than every counter its
  writer had seen in the folder (a Lamport clock: Lamport 1978); and counters follow the writers'
  clocks, which ranks vector entries by how recently they advanced (pruning, below) and keeps a
  device restored from a backup from reusing them (the clock floor, below). No rule reads a counter
  as a date: no record or peer is refused, kept or forgotten for how a counter compares with a
  clock, and the write time a key holder's views show for a
  version is its `written_at` (4.7), never its counter, which runs ahead of real time once it is
  carried forward past a fast clock (below). The counters are microseconds, so read and write
  holders learn when each version was written to about the microsecond, besides `written_at`
  (`threat-model.md` §5); sealed peers see neither. Microseconds rather than minutes, since a person
  can work on files in several places nearly at once and a minute does not tell their versions
  apart.
- **Why the clock floor.** A device whose index store is restored from a backup, rebuilt or lost has
  a lower `hw` than before. Without the floor its next counters would repeat those of records it
  wrote before, which peers still hold. With the floor its next counters lie above every counter it
  used before, unless its clock reads earlier than the last of them (the residual, "Why it is
  safe" 8c). Syncthing's version counters take the same floor, `max(value + 1, now)` in seconds
  (`lib/protocol/vector.go`, `Vector.Update`); microseconds here let a device write a million
  records in a second without running ahead of its clock by more than a second. The floor is a
  protection of the writing device's own, which no other device checks. The cap keeps a clock that
  is wildly wrong from bringing honest counters near
  `MAX_COUNTER`: past `CLOCK_FLOOR_MAX` a device still has `MAX_COUNTER − CLOCK_FLOOR_MAX`, 5 000
  years of microseconds, to write with.
- **A fast clock carries forward.** A device whose clock runs ahead writes counters ahead of real
  time, and since every later counter in the folder must exceed every counter its writer has seen,
  every device that comes to hold such a record writes just above it until its own clock passes it:
  the folder's counters stay ahead by as much for as long as the fast device keeps writing, and once
  it stops the lead runs out over as much real time, since a counter carried forward rises by only
  one per record. Nothing orders versions by it (TM-40) and nothing refuses it. What it moves is the
  ranking of entries when vectors are pruned, and the counters at which watermarks are signed, which
  run ahead with the folder's counters (expiry, below): a deletion written by a device that has not
  yet held a record of the lead, its counters still following real time, can then lie below a
  watermark when it arrives, and is forgotten at once, early by up to the lead; the file comes back,
  never lost. No rule measures the lead, and no issue reports it.
- **The counter ceiling.** `MAX_COUNTER` is 315 569 520 000 000 000: 10 000 years of 365.2425 days,
  in microseconds, after 1970 (the year 11 970; `CLOCK_FLOOR_MAX` is half of it). Step 7 judges a
  record whose counter is 0 or above it a writer fault, so that every read and write holder refuses
  it alike, the bound being a constant that reads no clock: such a record covers nothing, is covered
  by nothing and raises no high-water mark. No honest clock trips it, not even one that reads 1970
  or the year 100 000, since the floor never passes `CLOCK_FLOOR_MAX`. A device whose next counter
  would pass `MAX_COUNTER` writes nothing more
  in the folder and raises an issue saying that the folder must be shared again (`keys.md` §7).
  Only a record that a write holder signed with a counter at or just below `MAX_COUNTER` brings that
  about, since honest counters stay below `CLOCK_FLOOR_MAX` plus the records written: the ceiling
  refuses a counter above it and does not reach one below it, which every read and write holder
  applies and every later counter must pass. That is a stated residual of a dishonest writer
  (`threat-model.md` §3.6): no rule that reads no clock can bound a counter jump below the ceiling.
- What a reader checks (step 7) is only what one record shows: its counter is 1 to `MAX_COUNTER`,
  every counter in its vector is below its own counter, and a cleanup's watermark is below the
  cleanup's own counter (expiry, below). Nothing in this design relies on more than that and the
  writer's rule.

**Coverage.** Record `V` **covers** record `U` when `V`'s vector gives `U`'s device a counter at
least `U`'s counter: `V.vector[U.device_id] ≥ U.counter`, a device absent from a vector counting 0,
and no entry of `V`'s `given_up` for that device has `floor < U.counter ≤ counter` (to come; "Giving
up a version", below).
Two records **conflict**, or are **concurrent**, when neither covers the other. Coverage reads the
seal, so only read and write holders judge it; sealed peers judge by names instead (below). It holds
only between applied records (step 7): a record whose seal does not open or fails a check of step 7
covers nothing and is covered by nothing, and goes only by a name. Read and write holders run step
7's checks on a seal at step 3, before using its dot or vector, so that coverage never reads a
vector that has not been checked, and no record is ignored as obsolete on one device and held opaque
on another: whether such a record arrives before or after any other changes nothing.

- Coverage looks at one entry, the covered record's own dot, as dotted version vectors do. Comparing
  whole vectors, as Syncthing's `Compare` does, would make a pruned vector fail to replace the very
  version it was written from.
- No record covers its own dot, since every counter in its vector is below its own (step 7); so two
  records with one dot never cover each other, whatever their vectors, and are concurrent: both are
  kept and ordered like any other heads (the display order, below, ends with the record hash). One
  dot stands for two records only when two devices write under one device ID, a write holder signs
  twice under one dot, or a restored device's clock reads early ("Why it is safe" 13). Two records
  are equal only when their bodies are, and then they are one record.
- `V` covers `U` only when `U`'s counter is below `V`'s, so coverage has no cycle.
- Every read and write holder that opens the same records finds the same coverage between them,
  whatever release it runs, short of a record one release cannot read (step 7).

**Names.** A record **names** the records whose fingerprints its `replaces` lists, and a cleanup
names the records its groups list (below). Names are in the clear and signed, so every tier reads
them. A write holder names only records whose signatures it has verified and that it has judged
replaced by vectors or forgotten: the bases, twins and archived versions its write replaces, stale
copies its write covers, and, in cleanups, what the cleanup cases list (below). So for read and
write holders a name says no more than coverage and expiry already do ("Why it is safe" 10); for
sealed peers it is the only thing that replaces a version.

**Bases.** A read or write holder that puts versions on its disk keeps, for each path, its
**bases**: the records whose content it has on disk there, that is the version the file at the path
holds and the version each of its conflict copies holds (below), or, for a path it has removed from
disk, the tombstone or tree delete it applied there. The engine names the bases (4.7): a record
becomes a base when the engine has applied it to the disk (its content in place, or the path
removed) or when this device wrote it from the disk, and stops being one when another record becomes
the base of that path or copy. The index keeps every base record, its dot and vector included, even
after it is replaced and dropped from the live set, until the engine reports a newer version applied
there: so a base can be a live record or a record kept only as a base. A base kept only as a base is
local state: it is not held in the sense of the live set, not served, not counted in any set digest
and not pushed; it is persisted, as its signed envelope, with the index store and checked again when
the folder opens, like any record. A device keeps at most one base per path and per conflict copy on
its disk. Bases are kept per file ID, each with the place it stands for (the path itself, or one of
its conflict copies on the disk), and persisted with the index store's metadata, in the commit of
the change that makes them (4.7). A record is **applied to the disk** when the engine has written
that version there, or removed the path for a deletion; in phase 0 the disk is the simulator's. A
conflict copy counts once it is on the disk: the engine names, as a base of the path's file ID, the
record whose content it wrote beside the path as that copy, beside the base at the path itself; when
a write over the conflict turns the copy into a version at its own path ("What becomes of a conflict
copy"), that version becomes the base of the copy's own path, and the copy is no longer a base of
the original one. When a path loses its heads to records this release cannot read and the engine
moves its file and conflict copies to the archive, the index keeps the bases it had there as
**archived versions** of the path, in the slots they held ("A path with no heads"), beside the base
each slot takes later: so a slot can hold a base and archived versions, more of them each time
records this release cannot read take the path's heads again, a number bounded by such records that
write holders sign (`threat-model.md` §3.6). No record is both a base and an archived version: an
archived version is dropped when the same record is held again or becomes a base again. Sealed
holders put nothing on disk and keep no bases.

A base's **twins** are the other live heads at its path that hold its content and are concurrent
with it: their content does not differ from the base's (below, "Heads": two directories, two files
with the same `plain_hashes`, or two tombstones whatever their kinds; a tree delete is no one's
twin); their vector does not cover the base's dot, so a later version of the base, one that changed
only its mode or time say, is never its twin; for the base at the path itself, they come after it in
display order (below); and a twin is never the first head in display order at its path, the record
the engine puts there, which counts only once it is a base. So a twin is never the head the engine
has yet to put at the path, whose time and mode are not yet on the disk, even when the base at the
path is no longer the first head (a later version of it still arriving replaced it) or the twin
matches a conflict copy's base. Neither the second condition nor the third implies the other: a
concurrent version with a later `mtime_ns` comes first, and a later version with the same `mtime_ns`
can come after. A conflict copy's base has twins by all but the third, its place being beside the
path whatever the display order. The display order shows a base and its twins as one file with no
conflict copy, and the engine names only one of them as the base, but the content of each is on the
disk as much as the base's is, so a write counts the twins with the bases (below). Between a base
and its twins, concurrent, times and modes are not compared: the time and mode on the disk are the
base's, which at the path comes first of them in display order. Twins are common: two devices that
create the same file apart make a pair, and a folder linked on two devices that already hold it
makes every file a pair. A write counts the twins with the bases, since one that counted the bases
alone would cover one twin and leave the others live on every device: a conflict copy of the old
content after an edit, the old file back after a delete or a rename, a deleted directory back. A
twin is concurrent with its base, not ahead of the base at the path, and never the first head, so
that a version still arriving whose only change is its mode or time stays a conflict (4.7 item 6).

**The vector and names of a new record.**

- **A version or a tombstone** that device `d` writes at path `p`, from what it finds on its disk:
  let `S` be `d`'s bases at `p` (above), their twins there and the versions `d` archived at `p`
  ("A path with no heads"), never a tree delete, a set in which each record counts once, at most
  `MAX_VECTOR_ENTRIES` (32) of them: the
  bases first, then the twins, then the archived versions, its own records first within each, then
  the first in display order (below) when there are more (so a twin never takes a place a
  base would have had, and records signed under `d`'s own device ID, "Why it is safe" 8b, cannot
  push its base out; the archived versions come last, ranked among themselves by the display order's
  rule). `S` is built from what is on `d`'s disk, or, for the archived versions, what was on it
  until records this release cannot read
  took the path's heads, and never from what it holds: a version `d` holds whose content is not yet
  on its disk is not in `S`, so the write does
  not cover it, and it stays a head beside the write, a conflict (an edit is
  never silently replaced; "Why it is safe" 9; the one exception, to come, is a file that the person
  puts back, 4.7 item 9). A twin's content is a base's, on the disk, and a
  time or mode in which a twin differs from its base was never there, the base's being shown in its
  place, so covering it replaces no content the person has not seen. Every live record at `p` that
  is not in `S` stays a head until a later write covers it. So do the twins past 32, the last in
  that order: beside the write they are conflict copies of the old content after an edit, or the old
  file back after a delete, until the next write there, made with them on the disk, covers them (40
  twins take two writes); archived versions past 32 stay archived versions, for the next write
  there. The vector is the **join** of the dots and vectors
  of `S` (for each device, the greatest counter that any record of `S` gives it, in its vector or as
  its own dot), then pruned. A write therefore covers every record in `S`, and every record that
  those covered, unless pruning took that record's entry out. An edit, a delete and a write that
  resolves a conflict (`d` holding the conflict's heads on its disk, at the path and as conflict
  copies) are all this one rule; a path new to `d` has `S` empty and an empty vector.
- **Its names.** The record's `replaces` lists, first, the fingerprint of every record in `S` (at
  most 32); then the fingerprint of every record held at `p`'s tag that `d` judges a **shared writer
  fault**, one whose seal fails a check of step 7 other than the check of `kind`: those checks are
  fixed for major 1 (section 6), so every release judges such a record a fault and none applies it;
  and then, up to `MAX_REPLACES` (64) in all, the fingerprints of the **stale copies** at `p`'s tag
  that `d` knows of and that the new record covers: records that a peer offered `d` in an exchange
  and that `d` found replaced by what it holds (4.5, "Stale copies"). Shared writer faults that do
  not fit go, in the same commit, into a cleanup group `because` the new record (case (a), below),
  and a stale copy left over into the cleanup at the round's end. The rule that a write holder names
  nothing that a cleanup it holds names in any group (case (b), below) covers shared writer faults
  too: one that a held cleanup names waits, held opaque, until the writer forgets that cleanup. One
  named only in an earlier write's `replaces` can be replayed after the path's next write and is
  named again by the write after it, one name per fault per write, bounded by the faulty records
  write holders have signed (`threat-model.md` §3.6). So a sealed peer that holds the version `d`
  wrote over, a stale copy `d` has learned of, or a record no release can apply, drops it when the
  new record arrives, and a shared writer fault lasts only until its path is next written. A record
  that is opaque here only because its `kind` is one this release does not know is not named: it may
  be a newer release's version ("Latest only, as read and write holders keep it", below).
- **Pruning.** When the join has more than `MAX_VECTOR_ENTRIES` (32) entries, the record keeps its
  **mandatory** entries, those of the devices of the records in `S` (for a tree delete, of the
  records it names at its own path, below), and fills the remaining places with the other entries of
  greatest counter, the smaller device ID first between equal counters; the rest are dropped. Since
  counters follow writes, the entries dropped are those whose devices wrote least recently on that
  path's line of versions: the least recently active writer goes first, as Riak prunes its vector
  clocks (Sheehy, "Why Vector Clocks Are Hard", 2010). The mandatory entries are at most 32, one per
  record of `S` or of those a tree delete names, so they always fit.
- **A rename** from `p` to `q` is two records, written in this order: a version at `q` (with `S` the
  bases at `q` and their twins), then a tombstone at `p` (with `S` the bases at `p` and their
  twins). Written in that order and pushed in it (4.5), a peer that receives both from one device
  over one connection sees at worst both paths for a moment, never neither; from two devices, or
  through a reconciliation, the tombstone may arrive first. A directory moved with what it holds is
  a version at every new path, then the old directory's deletion (a tree delete, below). A copy is a
  version at the new path.
- **A tree delete** of directory `P` that `d` writes when its disk no longer holds `P`: its vector
  is the join of the dots and vectors of every base `d` keeps at or beneath `P` (the versions on its
  disk there, and the tombstones and tree deletes it applied there), of their twins and of the
  versions it archived there ("A path with no heads"), pruned with the devices of the records it
  names at `P`'s own tag mandatory; its `replaces` names, first, the bases at `P`'s own tag, their
  twins and the versions it archived there, at most 32 of them, in `S`'s order (above), then the
  shared writer faults held there (as above). So its vector covers every record it names ("Names"),
  and its names stay within `MAX_REPLACES` however many conflict copies sit at `P`'s own path
  (were it to name every base there, a write with 64 or more would be refused, and `d` could not
  delete the directory). A record at `P`'s own tag past those 32 goes if
  the vector covers it, and otherwise stays a head until the next delete there: when more than 32
  device IDs made `P` alike, apart, the directory comes back, until it is deleted again, made with
  them on the disk (a stated residual, section 9; `threat-model.md` TM-43). Like `S`, the join is
  built from the disk: a version `d` holds beneath `P` whose content never reached its disk is not
  in it, yet the vector covers that version once the join reaches a later record of its device
  beneath `P` ("Why it is safe" 8a). So **`d` writes no tree delete whose join covers a live version
  that `d` holds at or beneath its path and that is neither a base nor the twin of one**: a file
  still arriving, the newer version of one it has, a conflict copy with no place on its disk; nor
  one whose join is over `MAX_VECTOR_ENTRIES` while it holds such a version, since the tombstones
  that go with it (below) could; nor, to come, one while a base or a live record there has an
  entry in `given_up`, since a tree delete carries no list ("Giving up a version", below). It
  writes a tombstone at `P` instead, and deletes what is gone from its disk beneath `P` path by
  path, by the same rule. Each covers only what was on the disk at its own path or directory, so the
  version that had not arrived stays live, and its file comes with the directories it needs. A
  subdirectory that the arriving file brings back before `d` has looked at it stays too. The rest of
  the deletion does not wait for the version, with one exception. A path at which a version `d`
  wrote is not on its disk refuses a tombstone ("What becomes of a conflict copy"). `d` deletes it
  by a tree delete of that path instead, be it a file's: a tree delete is in no `S`, so its dot goes
  into no later write at the path. Where the rule above forbids that tree delete too, the path stays
  on the other devices until the refusal ends, and what is gone beneath it is deleted path by path.

  Opaque records are never bases or twins, so they are in neither. When the pruned vector leaves
  some base or twin beneath `P` uncovered, `d` then writes a tombstone at its path (as above, `S`
  holding that path's bases and twins), after the tree delete, so that `d` holds nothing of its own
  beneath `P` but tombstones; this happens when more than 32 device IDs wrote at
  or beneath `P`, and the files of the devices pruned out each get a tombstone. An archived version
  beneath `P` that the pruned vector leaves uncovered gets no such tombstone, no version of it being
  held here to write over: the tree delete does not take it, the cleanup does not name it, and it
  stays an archived version, for the next write at its path, with its copy kept (a stated residual,
  which needs more than 32 device IDs at or beneath `P`; the
  record this release cannot read that took it, which no tree delete names below its own directory's
  path, goes on replacing that version on every device that holds it). In the same commit
  `d` writes a cleanup, `because` the tree delete, naming every record beneath `P` that it held,
  kept as a base or kept as an archived version and that the tree delete covers (below), so that
  sealed peers forget them. The
  vector is that of the tree `d` deletes, not of the whole folder (a folder-wide vector
  would cover more versions that `d` never held, "Why it is safe", and would fill its 32 places with
  devices that never wrote beneath `P`).

**Latest only, as read and write holders keep it.** For each file ID, a read or write holder holds
that tag's **live** records: those not **replaced**, where a record is replaced when a record held
at its tag covers it, when a record held at its tag names it, when a held tree delete covers it
(below), or when a held cleanup names it in a group that applies (below). It also holds every tree
delete until a later tree delete covers it or the watermark passes it, and every cleanup until the
watermark passes it (expiry, below). A new record `R` that arrives or is written (step 6): every
live record that `R` replaces is dropped, and `R` is held unless something held replaces it. So a
device holds, per path, its current heads, normally one; a path changed a million times by a few
devices holds one record whose vector has a few entries. Names in a record's `replaces` count only
at the record's own tag.

- A record this release cannot read (opaque, step 7) has no vector it can judge, so it covers
  nothing and is replaced only by a name, as at a sealed peer. A shared writer fault is named by the
  next write at its path ("Its names").
- **A newer release's version.** A record opaque here only because its `kind` is unknown is held,
  served and relayed like any record, shown after the heads as an update this release cannot read
  (Heads, below), and kept until a name drops it, which a release that can read it gives it when it
  writes over that version, as for any version. No release silently replaces such a version. This
  release never names it: it is no shared writer fault, never a base and never covered here, so it
  is neither in `S`, nor among the shared faults, nor a stale copy, and no cleanup case reaches it.
  And at a release that can read it, a write made here covers it only through an entry that a
  record of `S` brought (its vector is the join of `S`, this device's bases and their twins), that
  is through a base or twin that already covered it or was a later record of its own device at the
  path, so a version that came after it ("Why it is safe" 3 and 9); otherwise the newer release
  holds the write and the newer version side by side, a conflict, and loses neither. Tree deletes
  and cleanups written here are built the same way, from bases, their twins and what this release
  can judge.
- Nothing else drops a record: what replaces it is a signed record or cleanup that the device holds,
  and expiry drops only tombstones, tree deletes and cleanups. A base kept only as a base (above) is
  no held record, and goes when the engine names a newer base. No peer's say-so and no clock drops a
  live version (TM-17).
- A dropped record is gone from this device. It comes back only if it arrives again and nothing held
  replaces it then, which pruning and expiry make possible ("Why it is safe").

**Latest only, as a sealed peer keeps it (the sealed-peer rule).** A sealed peer holds, per file ID,
every record that no record it holds at that tag names and no held cleanup names in a group that
applies. A new record `R` at tag `t`: every record held at `t` that `R` names is dropped, and `R` is
held unless a record held at `t` names it or a held cleanup does. So a sealed peer replaces a
version only when an incoming signed record or cleanup names it, keeps both versions otherwise
(concurrent versions, or a stale copy replayed to it), and never drops a version that no signed
record or cleanup names. It never expires anything and never applies a tree delete by itself: a tree
delete is to it one more record at its directory's file ID, and what lay beneath the directory goes
only when a cleanup names it. It reads no seal, so it sees no vector, counter, device ID, deletion
mark or time. What it holds, and what it refuses, depends only on the records it holds, as at a read
or write holder (Cleanup, below). Beside what a read or write holder holds that has seen the same
records, it holds stale copies, which a write holder names when it meets it, or, for one that a
cleanup the write holder holds already names, once it has forgotten that cleanup (4.5), and it can
lack, for a while, a version that came back after its deletion was forgotten and that a replayed old
deletion took away again ("Stale copies at a sealed peer", below).

**Tree deletes.** A record whose seal sets `tree` (and `deleted`, with no chunks) deletes the
directory whose tag it carries and everything beneath it. For read and write holders it **covers**
every record `U` whose path lies at or beneath its own and to whose device its vector gives a
counter at least `U`'s, an earlier tree delete included; it is no head, and is held until a later
tree delete covers it or the watermark passes it (expiry, below). Sealed peers learn what it deleted
only from the cleanup its writer issues with it.

- **An edit beats a delete.** A version written beneath `P` by a device that had not seen the
  delete, nor anything the delete's writer had seen of that version, keeps a dot the delete's vector
  does not cover, and stays live ("Why it is safe"). Its directories have no version any more; the
  engine creates on disk the directories an applied live record needs (phase 1), and none for a
  record this release cannot read ("A path with no heads").
- **Nested deletes.** A tree delete of `P` covers every earlier tree delete at or beneath `P` whose
  dot its vector covers, since its writer's join includes the tree deletes it applied there: so a
  directory deleted again and again (a build directory) keeps one tree delete, not one per deletion.
  What the earlier one covered, the later one covers as well, through the entries its join took
  from the earlier one's vector, except where pruning dropped them; there a version the earlier one
  covered can be live again, the spurious survival of "Why it is safe" 7, never a wrong deletion.
  The later one's vector obeys the same bound of 32 entries, and its cleanup names the earlier one.
- A read or write holder applies a tree delete to the records whose paths it can read; a record
  beneath it that it cannot read stays until a cleanup names it.
- One tree delete takes the place of a tombstone per file while at most 32 device IDs wrote what
  lies beneath the directory; past 32 device IDs, each file of a device pruned out of the vector
  gets a tombstone as well ("The vector and names of a new record"). Its cleanup, which read and
  write holders hold until the watermark passes it and sealed peers until a later cleanup names it,
  names each record beneath (below).
- **Judging a tree delete without a walk.** A read or write holder keeps, per device ID, the applied
  records it holds (live versions and tombstones, and tree deletes; not opaque records, which
  nothing covers, nor cleanups, nor
  bases kept only as bases), ordered by path bytewise in a search tree whose every node also keeps
  the least counter in its subtree: one entry per held record, changed in the commit that holds or
  drops the record. In that order the records at or beneath `P` are those at `P` itself and the run
  from `P` followed by `/` up to, not including, `P` followed by `0`, the byte after `/`. So a tree
  delete `T` of `P` covers some held record exactly when, for some entry `(d, c)` of its vector, the
  least counter of device `d`'s records in those two runs is at most `c`. That is the definition of
  coverage beneath a tree delete, not an approximation: `T` covers `U` when `U`'s path is at or
  beneath `P` and `T.vector[U.device_id] ≥ U.counter`; a device absent from the vector counts 0 and
  no counter is below 1, so only the vector's entries can qualify, and for each the least counter
  decides. An earlier tree delete at or beneath `P` is in the index under its own dot, so nested
  deletes are judged by the same rule; and what an earlier tree delete covers is no longer held and
  so not in the index, as "replaces nothing held" requires. The records `T` covers, which step 6
  drops, are found by descending only into the parts of each run whose least counter is at most `c`.
  Costs, with `n` the records held: judging an arriving tree delete costs at most two queries per
  entry of its vector (at most 32 entries, so at most 64 queries), each `O(L log n)` for paths of at
  most `L` bytes (`L` ≤ 4 096), since each of its `O(log n)` steps compares paths that can share a
  long prefix, plus a lookup per ancestor directory of `P` for a held tree delete above it, `O(L)`
  work for a path of `L` bytes (step 3), and a look at its own tag, whatever lies beneath `P`;
  holding it costs `O(L log n)` more per record it drops, and a record is dropped once; keeping the
  index costs `O(L log n)` per record held or dropped, and one entry per record. A walk over every
  record beneath `P` took 17 to 48 ms per tree delete at 20 000 files, before any signature was
  checked; the index bounds the judgement by the record, not by the directory. Verifying a tree
  delete's signature before a walk, with a memory of those already judged and a budget of walks, was
  weighed and not chosen: it would bound the cost only per connection and window, and make an
  obsolete tree delete the one obsolete record that costs a verification.

**Cleanup.** A **cleanup** is a signed record (`record_type` 17) by which a write holder tells every
peer "forget these records": its fingerprints name records the write holder has found replaced, or
forgotten, and the chunks that only those records named are then freed wherever they were held. It
is how deletions and stale copies reach sealed peers, which cannot judge them, and it takes the
place of the drafts' sealed-peer expiry and `Covered` chains. Its body:

```proto
message CleanupRecord {
  uint32 suite       = 1;   // the folder's suite
  uint32 record_type = 2;   // 17
  bytes  folder_id   = 3;   // 32
  repeated CleanupGroup groups = 4;  // 0 ..= MAX_CLEANUP_GROUPS (1 024); none in a cleanup that only carries a watermark (case (d), below)
  bytes  sealed      = 5;   // nonce (24) || XChaCha(rk, nonce, aad = folder_id, padded CleanupMeta); 40 bytes plus 256, 512 or 1 024
}

message CleanupGroup {
  bytes because = 1;        // empty, or 32: the fingerprint of the record that replaces those named
  repeated bytes forget = 2;  // 32 each: fingerprints of the records to forget; 1 ..= MAX_CLEANUP_ENTRIES (16 384) across the record's groups when it has any; ascending within a group, no repeats
}

// Inside a cleanup's `sealed`, visible to write and read holders only.
message CleanupMeta {
  bytes  device_id     = 1; // 32: the issuer's device ID, as the signer claims it
  uint64 counter       = 2; // the issuer's counter, by the writer's rule
  uint64 forget_before = 3; // the watermark it carries (expiry, below): 0 for none, else below `counter`
}
```

- It is signed with `Sign(folder_sk, "licketysync/v1/sig/cleanup", body)` (`keys.md` §5), so only a
  write holder can issue one, and every tier verifies it. Its fingerprint, `record_hash` over its
  body like any record's, is also its key in the set digests (4.5), where a version's key is its
  path tag. It takes a counter from the writer's rule, so that a watermark can pass it (expiry,
  below), and it carries the greatest watermark its issuer held when it wrote it, or one it signed
  then.
- **A group applies** while its `because` is empty or names a record the device holds (live, a tree
  delete, or a cleanup), and only then, on every tier. While a group applies, every record it names
  is dropped, at whatever file ID it lies, and a named record that arrives is refused as obsolete
  (step 3). A group whose `because` is not held waits, held with its cleanup, and applies when that
  record comes to be held, so that a sealed peer never forgets a version before it holds what
  replaced it. Once its `because` record is dropped (replaced by a later version, or forgotten), the
  group no longer applies: the records it dropped stay dropped, and one that arrives again is judged
  without it. No device remembers that a group once applied, so what each tier holds and refuses
  depends only on the records it holds, never on the order in which they came (with an "applied" bit
  per group, two devices holding the same records could refuse different ones and still
  end their rounds caught up). The cost: at a sealed peer, a stale copy that a group named can come
  back once the group's `because` has been replaced, offered again by any peer that kept it, and
  stays until a write holder names it again (case (b), below); a read or write holder judges such a
  copy by coverage and expiry, which the group never changed for it ("Why it is safe" 10). The names
  are exact fingerprints, never file IDs: a cleanup replayed at any later time can remove only the
  very records it named, never a later version of the same file.
- **When a write holder issues one.** (a) With every tree delete, in the same commit, `because` the
  tree delete, naming every record at or beneath its directory that it held, kept as a base or kept
  as an archived version ("A path with no heads") and that the tree delete covers; and with every
  write whose shared writer faults do not fit its `replaces`, in the same commit, `because` that
  write, naming the rest. (b) At the end of a round with a peer, for the stale copies it has noted
  (4.5, "Stale copies") that no write of its has named yet: each judged again when the cleanup is
  written, since the record noted with it may have been dropped since, and named in a group
  `because` the held record that replaces it then, a record at its file ID that covers it or a tree
  delete above it that covers it; a note that nothing held replaces any more is dropped, unnamed.
  (c) At the end of a round, for the forgotten records it has noted, tombstones, tree deletes and
  cleanups that a peer offered it after its watermark had expired them: each judged again when the
  cleanup is written, against the watermark that cleanup carries, the greatest its issuer then holds
  (expiry, below), and named in a group with `because` empty, so that the peer forgets it too, only
  when its counter is at most that watermark; a note above it, noted under a watermark whose cleanup
  a dishonest write holder's cleanup has named away since, is dropped, unnamed. So every record a
  case-(c) group names lies at or below the watermark of the cleanup that names it. (d) When it
  signs a watermark (expiry, below), which it does only in a commit that writes no other cleanup: a
  cleanup with no group, which carries only the watermark (rather than a record type of its own: a
  cleanup already has a sealed part that only read
  and write holders open, a counter, a signature that every tier checks and a place in the set
  digests). A cleanup with no
  group and no watermark (`forget_before` 0) is valid and changes nothing: it is held, served and
  counted in the set digests like any cleanup until a watermark passes its counter or, at a sealed
  peer, a case-(c) cleanup names it, and no honest write holder writes one (rather than a writer
  fault, which a sealed peer could not see). In (b) and (c) it names only records whose signatures
  it has verified and that no record it holds at their file ID names and no cleanup it holds names
  in any of its groups, whether or not that group applies (a rule of the write holder's own, which
  changes nothing any device holds): so a record is named again only once the write holder has
  forgotten the cleanup that named it, when a watermark expires that cleanup,
  at least a year after it arrived at the write holder that signs that watermark (sooner while a
  write holder's clock is wrong or faked, `threat-model.md` TM-40; later while forgetting is held
  back, expiry below), however often its file is written meanwhile, and the cost is that a stale
  copy offered again after its group stopped applying stays at the sealed peer until then. A
  watermark goes by its signer's calendar, but a write holder signs only when a deletion, or a
  cleanup with a `because`, is old enough to pass, so a folder in which nothing is deleted any more
  keeps the cleanups of its last year until the next deletion's watermark (expiry, "When a write
  holder signs one"): storage, never a file. And it names, of the records one peer offered (by the
  device ID its DeviceProof proved), at most `MAX_PEER_NAMES` (1 048 576) in any
  `PEER_NAMES_WINDOW` (30 days) as its own wall clock counts, in writes and cleanups together (the
  cap is enough for a NAS back from a long absence over a folder of a million files, little enough
  that one peer identity costs at most about 36 MB of cleanups a month); past that, the peer's
  copies wait for the next window, with a log line (4.5, "Stale copies"). Read holders cannot sign,
  so they issue none; they hold and relay cleanups like any record. A write holder issues at most
  one cleanup per tree delete, one per write whose faults do
  not fit, one per round per connection, and one watermark per `WATERMARK_INTERVAL` at most, and one
  more per open where its wall clock steps between opens (expiry, "How many"), each paged into as
  many records as `MAX_CLEANUP_ENTRIES` and `MAX_CLEANUP_GROUPS` require (each page carrying the
  same watermark).
- **How it travels.** A cleanup is a record: pushed when held, served in replies and reconciled by
  the set digests like any other, held by read, write and sealed holders alike. A sealed peer that
  missed one gets it from any peer that still holds it. Once the read and write holders have
  forgotten it, a sealed peer that holds, or holds again, a stale copy it named, or records beneath
  a tree delete it named, meets the next write holder as before: the write holder finds those
  records again, and issues a new cleanup.
- **How it is forgotten.** Read and write holders forget a cleanup as they forget a deletion, once
  the greatest watermark they hold passes its counter (expiry, below): what a
  lost cleanup costs is only that a write holder finds the same records again. A sealed peer forgets
  a cleanup only when a later cleanup names it, which happens by case (c) when a write holder meets
  it. So a sealed peer holds the cleanups that read and write holders still hold, case-(c) and
  case-(d) ones included, and those they have forgotten since a write holder last met it, and case
  (c) has an ongoing cost, which is bounded: a write holder issues at most one cleanup per round per
  connection, naming the records it has forgotten since that the peer still holds (a few hundred
  bytes when they are a few cleanups), never one naming what a cleanup it holds already names, and a
  change of `H` owes a round toward a sealed peer at most once per `WATERMARK_INTERVAL` on each
  connection (4.5, "Round owed"); each such cleanup is itself forgotten once a later watermark
  passes it, a year or more later (sooner while a write holder's clock is wrong or faked,
  `threat-model.md` TM-40), and then named in turn. With watermarks signed as often as daily
  (expiry, below), records are forgotten, and named so, as often (the cost: expiry, "How many"). A
  case-(c) cleanup, whose groups have an empty `because`, never makes a write holder sign, nor does
  a cleanup with no group (expiry, "When a write holder signs one"): so in a folder in which nothing
  is deleted any more, the last case-(c) and watermark-only cleanups stay held at every tier until a
  watermark that a deletion, or
  a cleanup with a `because`, brings, and no case-(c) cleanup follows them.
- **A folder of 100 000 files deleted**, every version on the disk. The deleting device writes one
  tree delete (a few hundred bytes) and, in the same commit, 7 cleanup records naming the 100 000
  fingerprints `because` the
  tree delete, about 3.4 MB in all (34 bytes per name, 16 384 names per record). Every peer receives
  them once, by push or by reconciliation. A sealed peer holds the tree delete, applies the groups,
  drops the 100 000 records and frees every chunk they alone named, 30 days
  later unless its archive is off (4.7 item 9); a read or write holder has
  already dropped them by the tree delete and only relays the cleanups. Read and write holders keep
  the tree delete and its cleanups until a watermark expires them, at least a year after they
  arrived at the write holder that signs it (the 3.4 MB of cleanups for a year or more); a sealed
  peer keeps each until a later cleanup names it.

**Stale copies at a sealed peer, and their bound.** A **stale copy** is a record that a sealed peer
holds and that read and write holders hold replaced: the sealed peer missed the records that named
it. The common case: a sealed NAS offline while a file goes V1 → V2 → V3 holds V1, and receives V3,
which names V2; it keeps V1 and V3. The next write holder to exchange with it finds V1 replaced by
V3 (4.5, "Stale copies") and, once V1's signature has verified, names V1, in its next write of the
file or in the cleanup at the end of the round, `because` V3; the NAS then drops V1. Nothing is lost
meanwhile: V1 is an old version, and V3 is held everywhere.

- Under honest use a sealed peer holds at most one stale copy per run of versions it missed, until a
  write holder meets it; read holders alone cannot clear them. A stale copy spreads to every sealed
  peer that meets one holding it, and comes back to a peer that a cleanup cleared once that
  cleanup's `because` record has been replaced there, or the cleanup itself named away (above, "A
  group applies"), until a write holder names it again, which a write holder that still holds the
  cleanup does only once it has forgotten it (below).
- A hostile holder of the sealed or read key that kept the folder's whole history can replay every
  genuine old version to a sealed peer, which cannot tell them from concurrent versions and keeps
  them all, fetching and storing their chunks: its storage grows by up to the folder's whole past,
  content included. A write holder that meets it verifies each such record once and names it in a
  cleanup, unless a record it holds at the file ID names it or a cleanup it holds names it in any
  group, and names at most `MAX_PEER_NAMES` records a `PEER_NAMES_WINDOW` for any one peer identity
  (4.5, "Stale copies"). So each old version costs write holders one verification and one name per
  life of the cleanup that names it, until a watermark expires that cleanup, at least a year
  (sooner while a write holder's clock is wrong or faked, `threat-model.md` TM-40), however often
  the file is written meanwhile. Without the rule that a name in any group of a held cleanup
  counts, every edit of a file, which replaces the `because` of the groups that named its old
  versions, would let its whole history be replayed and named again (a file edited hourly with
  40 000 old versions: about 1.4 MB of cleanups an edit, sent to every peer), and every repeated
  deletion of a directory would reopen the generations before it. What an edit still costs is
  storage: once the group's `because` has been replaced at the sealed peer, the same old versions
  can be replayed to it and stay there, fetched and stored, until the write holders forget the
  cleanup that named them and name them again. No per-file bound is set: a sealed peer cannot tell
  which of its records are stale, so refusing or evicting records past a bound could make it drop a
  live concurrent version that it
  alone holds, and nothing is ever lost this way. The growth has a bound, though not a constant: the
  folder's history, chunks included, once per life of the cleanup that names each record, at least
  a year (sooner while a write holder's clock is wrong or faked, `threat-model.md` TM-40: a clock
  faked forward again each day shortens that life to a day). Every replayed record is a genuine
  signed version, and once a write holder's cleanup names it, the sealed peer refuses it while it
  holds that cleanup and the group's `because`, so the stale copies a sealed peer holds at one time
  never exceed the versions the folder has ever had (TM-22).
  A holder of any key can use any number of device identities, so `MAX_PEER_NAMES` bounds the names
  one connection costs, and the history bounds the total. A sealed peer counts the records it holds
  beyond one per file ID, its stale copies and the folder's real conflicts together, since it cannot
  tell them apart, and shows the count in its Status (`extra_versions`, 4.5), so that its person can
  see it grow.
- **A replay can also take a version away from a sealed peer, for a while.** A version that came
  back after its deletion was forgotten (expiry, below) is live at read and write holders. Once the
  case-(c) cleanup that named that deletion has itself been named away, a holder that kept the old
  tombstone, or the tree delete and its cleanup, can offer them to a sealed peer again; the sealed
  peer holds them, drops the version they name, and refuses it until a write holder meets it, finds
  the replayed deletion forgotten and names it again (case (c)), after which the next round brings
  the version back. Read and write holders, which judge the replayed deletion by the watermark,
  ignore it, so the version is not lost; a sealed peer that only read holders visit lacks it for as
  long as no write holder comes (TM-22).

**Expiry by the watermark.** Only read and write holders expire anything, and only by a signed
decision: a write holder that has held
deletions for a year signs a **watermark**, a counter, and every read and write holder that comes to
hold it forgets every tombstone, tree delete and cleanup at or below it. A write holder's clock
decides only when it signs; no rule that judges a record or a peer reads a clock.

- **The watermark** is the `forget_before` of a cleanup's sealed part (`CleanupMeta` field 3), 0
  for none. Read and write holders check it with the rest of the seal (step 7): a `forget_before` at
  or above the cleanup's own counter is a writer fault, so no watermark ever expires the cleanup
  that carries it, and a cleanup that is a writer fault carries none. Sealed peers verify a
  cleanup's signature as for any cleanup, and cannot read its
  watermark. Every cleanup a write holder writes carries the greatest watermark the writer holds
  then; a new watermark goes only in a cleanup with no group (case (d), above). The field, and
  cleanups with no group, belong to major 1 from its first release, so every
  release of major 1 reads them (section 6).
- **The greatest watermark** a device holds, `H`, is the greatest `forget_before` of the applied
  cleanups it holds, 0 when none. An opaque cleanup (step 7) counts for nothing, whatever its seal
  may carry: every release of major 1 judges a seal by the same checks (section 6), so every release
  that syncs a folder finds the same cleanups opaque and computes the same `H`. A tombstone, tree
  delete or cleanup whose counter is at most `H` **expires**: it is forgotten. Expiry is checked
  whenever `H` rises, in the commit of the cleanup that raised it, at every open, and for a record
  that arrives (step 3). An expired record is dropped, with any base that is that deletion (so that
  the bases of removed paths do not pile up), and one that arrives is ignored without verifying it,
  so that a replayed old deletion or cleanup is refused for as long as `H` stands. Nothing else
  expires: no version of a file or directory, whether live, archived (archived versions have no
  horizon, "A path with no heads") or kept only as a base, which goes as
  "Bases" says. A commit that raises `H` and so expires a record owes a round on every connection
  where the folder is open to a peer that reports the read or write tier (3.5; 4.5, "Round owed"): a
  version that an expired deletion replaced, which such a peer pushed and this device ignored as
  obsolete while it held the deletion, is no longer replaced, and the round has the peer offer it
  again (a cleanup's expiry owes one too, for a group `because` it, which only a dishonest write
  holder signs). Toward a peer that reports the sealed tier, such a commit owes a round at most once
  per `WATERMARK_INTERVAL`: a sealed peer judges by names alone, so that divergence arises only
  between read and write holders, and what a change of `H` leaves at
  a sealed peer, a version it offered or a forgotten record it still holds, which the round names
  (case (c)), waits at most about a day, while those rounds, and so what case (c) costs, stay
  bounded ("How many", below).
- `H` depends only on the records a device holds, and never falls while the device holds the
  cleanup that carries it: that cleanup's counter is above its own watermark, so no watermark at
  most `H` expires it, and no cleanup case of an honest write holder names it (cases (a) to (d) name
  records that something held replaces, shared writer faults at a path, and expired records). `H`
  falls only when the device's own store loses that cleanup at rest, until index sync brings it
  back, or when a dishonest write holder's cleanup names it, which keeps it refused, and `H` lower,
  for as long as the device holds the naming cleanup, until a later watermark passes that cleanup's
  counter; meanwhile a deletion that the higher `H` had expired is held again if it is offered,
  which a dishonest write holder could bring about as well by writing the deletion again. The
  commit that lowers `H` owes a round on every connection where the folder is open to a peer that
  reports the read or write tier, as a rise does (4.5, "Round owed"): a deletion that such a peer
  pushed and this device ignored as expired is expired no longer, and the round has the peer offer
  it again. So two read or write
  holders that hold the same records have expired the same ones, whatever their clocks: expiry
  depends on no device's clock, and exchanges converge with it (4.5, "Why it converges").
- **Finding what expires.** A read or write holder keeps the applied tombstones, tree deletes and
  cleanups it holds in an index ordered by counter, then by record hash, one entry per record,
  changed in the commit that holds or drops the record; on a write holder each entry carries the
  record's arrival (below). Every entry lies above `H`, so a rise of `H` drops entries from the
  index's low end, `O(log n)` per record dropped for `n` records held, and looks at nothing else; a
  record that arrives is judged against `H` by its counter alone. A write holder's check (below)
  walks the index up from its low end and stops at the first record that is not old, or at its end:
  the candidate is the greatest counter, below the stopping record's, of the old records it passed.
  So a check costs `O(log n)`, and `O(log n)` more per record it passes, each of which its watermark
  then expires, short of any that shares the stopping record's counter; a check made before
  `WATERMARK_INTERVAL` has passed (below) walks nothing, and one that signs nothing because every
  record it passed is a cleanup without a `because` (below) passes them again at its next check, at
  most the cleanups without a `because` held.
- **Arrival.** A write holder keeps, with each applied tombstone, tree delete and cleanup it holds,
  its **arrival**: the reading of its wall clock (the clock trait; microseconds since the Unix
  epoch, 0 for a clock before 1970) taken for the commit that first held the record here, or, for a
  record it wrote, for the commit that wrote it. It is local state, persisted with the record in the
  index store, outside its signed envelope, and never sent, served or counted in a set digest. A
  record dropped and held again arrives again; one held again at open keeps the arrival it was
  stored with (below). Only write holders keep arrivals, since only they sign: the device that signs
  is any write-key device that has held a deletion for 365 days.
- **When a write holder signs one.** A write holder **checks** a folder when the folder opens, once
  the open's check of the store is done ("Opening a folder"), when the device resumes from sleep
  while the folder is open, and at least once per `WATERMARK_CHECK_INTERVAL` (1 hour) of monotonic
  time while the folder stays open. A check computes its **candidate**: the greatest counter of a
  tombstone, tree delete or cleanup that it holds and that is **old**, having arrived at least
  `TOMBSTONE_HORIZON` (365 days, the **deletion horizon**) before the clock's reading now, below the
  counter of every one it holds that is **young**, not old; there is none when no record qualifies.
  A record is old when its arrival is at most the reading and the reading minus its arrival is at
  least `TOMBSTONE_HORIZON`, computed so that nothing overflows: an arrival later than the reading,
  whatever its value, is young. The check signs the candidate when (1) it is above `H`; (2) it
  passes at least one tombstone, tree delete or **cleanup with a `because`**, one with at least one
  group whose `because` is not empty (cases (a) and (b)), not only cleanups **without a `because`**:
  with no group (case (d), or the one with no watermark either), or whose groups all have an empty
  `because` (case (c)); and (3) at least `WATERMARK_INTERVAL`, a day, has passed since the last
  watermark this write holder signed in the folder, so that it signs at most once per
  `WATERMARK_INTERVAL`. It checks last in a commit, after every record that commit holds, and signs
  in that commit, so that the candidate and the watermark see the same records, in a cleanup with no
  group (case (d)), pushed like any record. A commit that writes another cleanup makes no check: the
  check waits for a commit of its own, made at once, since putting the watermark in that other
  cleanup would mean computing the candidate before the commit's records are held, or signing that
  cleanup again.
  Without (2), each watermark-only cleanup, once old, would be the next candidate, so that a write
  holder that had signed daily would go on signing daily for ever after the deletions stopped; and
  each case-(c) cleanup, once old, would be signed past and forgotten at read and write holders
  while a sealed peer still held it, and so named in a new case-(c) cleanup, for ever wherever a
  write holder meets a sealed peer. With it, a check never signs only to forget earlier cleanups
  without a `because`, which wait for the next watermark that a deletion, or a cleanup with a
  `because`, brings ("How many", below). The interval of (3) is counted, when that last signing was
  made since the folder last opened, by the monotonic clock alone, whatever the wall clock reads;
  when it was made before, by the wall clock, from the reading kept with the folder's metadata when
  it signed, a reading earlier than that one counting as passed; and, when it has signed none in the
  folder, as passed. The interval uses a monotonic clock that keeps counting while the device
  sleeps: `CLOCK_BOOTTIME` on Linux and Android, `mach_continuous_time` on macOS and iOS, and
  `QueryInterruptTime` on Windows (which includes time asleep, unlike `QueryUnbiasedInterruptTime`),
  so that a device that sleeps with the folder open signs on time, at the check it makes when it
  resumes. Where no such clock exists (a browser client: `performance.now()` may pause while the
  device sleeps), signing after a sleep can come late, which costs storage only. So a deletion is
  forgotten once some write holder has held it for 365 days by its own calendar, counted from when
  it arrived there, and holds no young one dated below it, whether or not that device was online all
  year, and then on every device together, as each comes to hold the watermark. An honest watermark
  passes no tombstone, tree delete or cleanup that its signer had held for less than the deletion
  horizon by its clock. It does pass every one dated below it that its signer never held: one
  written before the newest it
  forgets, in the order of counters, and delivered late, or dated so by a clock behind on a device
  that had held little of the folder (below); such a deletion is forgotten with the rest, or ignored
  where it arrives later, and its file comes back wherever a copy survives.
- **What holds forgetting back.** A deletion that arrives late at a write holder, dated
  below others it holds, holds back that write holder's forgetting of every record dated above it
  until the late one, too, is old there; a write holder that holds it old, or never held it, may
  sign meanwhile. So nothing promises that a deletion is forgotten within a year, and forgetting can
  be delayed without bound: (a) a dishonest write holder can sign, again and again, a tombstone
  dated just above `H`, which every write holder then holds young, so that no candidate passes `H`
  for as long as it goes on (`threat-model.md` §3.6); (b) a peer that is a write holder's only
  link, a sealed peer or a holder of the read key, can release the folder's deletions to it slowly,
  each young when it arrives, in any order, since it need read no counter for that
  (`threat-model.md` §3.3); (c) a network attacker can cut a write holder off and later let
  through, together, the deletions it missed (`threat-model.md` §3.1); (d) any peer that kept a
  copy of a tombstone or tree delete above `H` that the records held no longer cover, since pruning
  left it out of their vectors, can offer it again: it is held again with a fresh arrival, young,
  and holds back forgetting above it for another year. (b), (c) and (d) delay forgetting where no
  other write holder signs. Each costs storage, deletions kept that could have been forgotten and a
  verification each at every open, and never a file: a deletion forgotten late has dropped nothing
  more.
- **Two watermarks** signed apart, by write holders that had not seen each other's, are both held,
  and the greater counts; the lesser expires once the greater, or a later one, passes its counter. A
  write holder whose candidate is at most `H` signs nothing, so a watermark that reaches the other
  write holders before their next check spares them theirs; one signed below the folder's `H`,
  before index sync has brought its signer the later watermarks (after a restore, say), costs a
  small cleanup and changes nothing.
- **How many.** A write holder signs at most once per `WATERMARK_INTERVAL`, counted by the monotonic
  clock within one opening and by its wall clock across openings: up to one watermark a day per
  write holder, since each signs when its own candidate passes `H`, and another's watermark spares
  it only when it arrives first. A watermark-only cleanup is about 3.6 KB, most of it the signature,
  which every read and
  write holder keeps until a later watermark passes it, a year or more, and verifies at every open:
  in a folder where deletions arrive every day, 64 write holders can sign about 23 000 a year, about
  84 MB held and about 1 s of one core more at each open (`threat-model.md` TM-9, TM-22). A wall
  clock that steps, set back or set forward between opens, lets a write holder sign at most once
  more per open; within one opening, no wall clock changes how often it signs. A folder in which
  nothing more is deleted signs nothing more, since a check whose candidate passes only cleanups
  without a `because` signs none (above): the watermark-only cleanups of about the last year in
  which it had deletions stay held, at most one per write holder per day, and one more per open
  where a wall clock steps between opens (up to about 23 000, 84 MB, at 64 write holders, without
  steps), and with them that year's case-(c) cleanups (below), until the watermark that the next
  deletion, or cleanup with a `because`, brings forgets them all. Case (c) adds the cleanups that
  name, for sealed peers, the records that read and write holders have forgotten: at most one per
  write holder per round with a sealed peer, and only when it has since forgotten something that the
  peer still holds. A change of `H` owes such a round at most once per `WATERMARK_INTERVAL` on each
  connection (4.5, "Round owed"), and other rounds come only when a folder opens on a connection or
  a round is owed for another reason. So in a folder whose watermarks rise daily, 64 write holders,
  each with a connection to a sealed peer, add at most 64 a day through the rounds a change of `H`
  owes, about 23 000 a year, each about 3.6 KB and 34 bytes a name: about 84 MB more held and
  about 1 s more of one core at
  each open, as much again as the watermarks, and at most one more per other round; once nothing
  more is deleted, none after the round that follows the last watermark. A step, signing only when
  the candidate passes `H` by some margin, would cut the cost of many write holders, at the price of
  one more constant and later forgetting; it is not taken.
- **What forgetting costs.** A deletion forgotten makes the version it replaced live again wherever
  a device or sealed peer still holds that version and offers it: the file comes back, as the file
  or as a conflict copy beside a newer version, and is never lost (the plan's rule that a returning
  device treats them as deleted is not adopted). The devices that applied the deletion dropped that
  version, so it comes back only from one that kept it: a device that never saw the deletion, a
  sealed peer, or a holder of any key that saved the old record and offers it again
  (`threat-model.md` §3.3).
- **A wrong clock, or a faked one** (no guard against either, and this file says so plainly) costs
  at most deletions forgotten early, never a
  version. A write holder's clock decides when it signs, and the arrivals it counts from were read
  from the same clock, so a clock that is ahead or behind by the same amount all year counts the
  year right; one that gains time between a deletion's arrival and a check, running fast or set
  forward, forgets early by as much as it gained, and one that loses time signs late. **The worst
  case**: a write holder whose clock jumps a year or more ahead finds, at its next check, every
  record it holds old, and signs the greatest counter it holds, then or, as the interval allows,
  within a day; every read and write holder that
  comes to hold that watermark forgets every tombstone, tree delete and cleanup in the folder at
  once, and every deletion still on its way, dated below that counter, expires on arrival and is
  undone. What those deletions removed comes back wherever a copy survives (above), and nothing is
  lost. A clock gets there by, among other ways: a mistyped year; a new device first synced with a
  wrong clock, a 1970 one say, which recorded its first arrivals by it, and then corrected, which at
  its next check signs the greatest counter it held before the correction that lies below every
  record that arrived since; a machine back after a year or more that boots with a wrong clock and
  receives records before its time is synced, holding nothing young to hold it back; and an outsider
  with no key who sets a write holder's date through unauthenticated network time (NTP or SNTP, or
  a time server a DHCP server names) or a fake cell tower's time (NITZ), after which the device
  signs a genuine watermark (`threat-model.md` §3.1, TM-40). A device whose clock reads behind and
  that has held little of the folder (its high-water mark low: a new device that wrote over its own
  copy of the files, say, `keys.md` §7.2) dates its deletions by its clock, and so can date them
  below a watermark already signed: they expire on arrival at every device that holds that
  watermark, the deletion is undone and the file comes back to it. A fast clock's lead, carried
  forward by the Lamport rule ("A fast clock carries forward", above), moves the counters at which
  watermarks are signed ahead by as much, so a deletion written by a device that had not yet held a
  record of the lead can expire on arrival too. A clock that reads before 1970, or past
  `CLOCK_FLOOR_MAX`, changes no verdict.
- **Arrivals when a folder opens.** The open reads each stored arrival as it was stored and checks
  none against the clock: no signature covers it, and this device's store is trusted to keep what
  it writes, not for authenticity (`threat-model.md` TM-9). An arrival missing from the store takes
  the open's clock reading, and one later than the clock is kept as it is, so that a clock set back
  after a record arrived delays the watermark rather than bring it forward. A store changed at rest
  can make arrivals earlier, so that this device signs early: deletions forgotten early, never a
  loss (`threat-model.md` §3.12).
- **A device restored from a backup** keeps the arrivals its backup holds, which are when those
  records arrived at that store, and gives each record it fetches again from its peers a new
  arrival, so its candidates come no earlier than they would have without the restore. Its `H` can
  be lower than its peers' until index sync brings it the later watermarks, and meanwhile it holds
  deletions they have forgotten, which costs
  storage, and a file that came back at its peers after such a deletion was forgotten is missing
  here, the deletion replacing it, until the watermark arrives: the commit that holds the watermark
  expires the deletion and owes a round toward each read or write holder, which brings the file
  back (from a sealed peer, within about a day). Its counters stay above those
  it used before by the clock floor ("Why the clock floor", above; the residual of "Why it is safe"
  8c).
- Sealed peers expire nothing and read no watermark: they forget a deletion or cleanup only when a
  write holder's cleanup names it (case (c), above), and hold a cleanup with no group, like any
  other, until a later cleanup names it.
- **Back after a long time** (to come). A device that was away while a deletion was forgotten still
  has the file, and would bring it back everywhere. So the device stores, for each folder and index
  store, when the folder was last open by its clock; a paused folder is not open. If that is more
  than 11 months ago, a month less than a deletion is kept at least, the folder opens paused:
  nothing is sent, fetched or announced until the person chooses a fresh copy, with the files here
  kept beside it, or to open the folder as it is. Only the person is asked by this; no record or
  peer is judged by it, so a wrong clock costs a needless question or a missing one, never a file.
- The deletion horizon is a protocol constant, 365 days for every write holder (in place of the
  plan's "configurable, zero meaning never"): one with a shorter horizon would make every device
  forget early. The constant keeps its name, `TOMBSTONE_HORIZON`, in this meaning.
- A device that comes back after a deletion was forgotten may still hold the version it deleted.
  Nothing held replaces that version any more, so it is live again, here and on every peer the
  device exchanges with: the deleted file reappears, as the file or as a conflict copy beside a
  newer version, and is never lost.
- The same holds the other way: a deletion made offline and delivered after a watermark has passed
  its counter arrives expired and is ignored, and the deleted file, which peers still hold, comes
  back to the device that deleted it. An offline deletion is undone when it is dated at or below the
  greatest watermark when it arrives,
  which, while clocks are right, lags the present by a year or more.
- A sealed peer that kept a version a deletion replaced can bring it back at will once the
  deletion has been forgotten, by offering it again; a path re-created since then gets the old
  version beside its new one, as a conflict copy, since a version written after the deletion was
  forgotten names nothing of the old path (`threat-model.md` §3.3). It cannot make a read or write
  holder hold the forgotten deletion again, which every one that holds `H` ignores, nor read, forge
  or withdraw a watermark; it can withhold watermarks from a device that meets no one else, which
  only delays forgetting there, and, as a write holder's only link, release deletions to it slowly
  (above, "What holds forgetting back").

**Heads, display order and conflicts.** Read and write holders compute heads after step 7 of the
verification below.

- A **version** of a path is an applied record (step 7) live at the path's tag. The **heads** of a
  path are its versions. Opaque records (writer faults, step 7) are held, and replaced only by a
  name (above), but they are no versions and never bases. Where live records are listed or ordered
  together (the views, 4.7), opaque ones come after every head, by ascending record hash (a reader
  can compare nothing else of them).
- **A path with no heads**: one whose versions a tree delete took, the tree delete's own directory,
  or a path all of whose live records are opaque. Its one base is at the path itself: the greatest,
  by record hash, of the tree deletes held at its tag, or none; it has no conflict copies. That is a
  function of the records held, so every device on one release that holds the same records keeps the
  same disk there, in whatever order they came (a release that reads a record this one cannot shows
  its version). So a device that held a version at the path, and then a record it cannot read that
  replaces it (a
  newer release's version, which names the version it was written over, or a shared writer fault
  whose writer named it), takes its outdated copy off its disk, with each conflict copy of it that
  has not become a version at its own path (one still a base of the path, "Bases"), to the archive
  (TM-35, phase 1), rather than show a version that every holder of those records has replaced. A
  twin that the record does not name is still a live head, and so is a head of a conflict that it
  does not name: then the path has heads and keeps its file. The file comes back when the device
  can read the record (a release that knows its `kind`), or when someone writes the path again.
  Directories that applied live records beneath the path need stay, as beneath a tree delete (4.7
  item 6); a record this release cannot read is put on no disk and keeps no directory, so a
  directory that the person deleted, or that such a record replaced, stays off the disk.
- **What a device remembers of a path whose heads it lost.** When the engine moves those copies to
  the archive, the index keeps each base it had at the path, the version at the path and the version
  of each conflict copy moved, as
  an **archived version** of the path, in the slot that base held ("Bases"): its signed envelope,
  dot and vector, as a base is kept (local state, never held, served, counted in a digest or pushed;
  persisted with the index store and checked again when the folder opens, "Opening a folder"). This
  device's next write at the path covers them: they join `S`, after the bases and twins ("The vector
  and names of a new record"), so the write's vector covers them and its `replaces` names them, and
  a tree delete it writes at or above the path takes them too. The device had them on its disk, so
  "Why it is safe" 9 holds, and the write names nothing it does not cover (10). An archived version
  is dropped once a write of this device covers it; once an applied record held at the path covers
  or names it (someone saved over it with it in view, or this release came to read the record that
  took the path's heads), or an applied tree delete held at or above it covers it; or once the same
  record is held here again or becomes a base again. A head that does not cover it, a concurrent
  edit made elsewhere say, leaves it in place. Archived versions stay beside the base their slot
  takes later, so a second loss of the path's heads adds the versions then on the disk beside the
  earlier ones: their number at a path is bounded by the records this release cannot read that write
  holders sign (`threat-model.md` §3.6). So a device that missed the unreadable record and kept the
  old version, a sealed peer among them, meets that write and drops the old version as replaced,
  rather than
  bring it back beside the write. The remaining residual, by design: a version this device never
  had, an edit made elsewhere while it was off say, is no archived version of it, and stays a head
  beside the write, a conflict copy, as any version a write was not made from does ("Why it is safe"
  9).
- **The archived copies and the warning.** The copies the engine moves to the archive because a
  path's records became unreadable are kept past the archive's retention (a setting, 30 days by
  default, TM-35), and on a device whose versioning is off too, each until the fault is fixed for
  it: until a record this release reads, held here, covers or names its version (this device's own
  next save at the path, which covers it as an archived version; a save made elsewhere over it; the
  record that took it,
  once a release here reads it), until that version is a base here again, its content back on the
  disk, or, for a copy whose archived version failed its check at open ("Opening a folder"), until
  this device next saves at the path. The fault is fixed for a copy only so, and not by just any
  head; a tree delete held at or above the path that covers the version ends the keep too. A head
  that does not cover the version, a concurrent edit made elsewhere say,
  goes on the disk and leaves the copy and the warning in place; a device that still holds that
  version as a head shows the two as a conflict, as usual, and this device's next save there covers
  both. Once the keep ends, the
  copy is kept as any file the archive takes at that moment, for its retention, or not at all with
  versioning off. While a copy is kept so, the engine raises a **warning** issue for the path (how a
  warning shows is the plan's: on a desktop
  with a graphical interface, a status-bar indication and a system notification) that names the
  records this release cannot read held at the path and says what this device can and cannot do:
  that its copy is in the archive, kept until a save covers it; on a write holder, that saving a
  file at the path again clears the shared writer faults, since every write there names them ("Its
  names"), and ends the keep of each copy the save covers, which then goes as the archive's
  retention says, at once with versioning off, so that whatever the person wants of the old file is
  to be restored from the archive before that save; on a read holder, that this device cannot save,
  since it holds the read key, and that a device with the write key must save the file again; and,
  for a record opaque only for its `kind`, that this release cannot read it, which a newer release
  may (updating then shows it) or no release may (a faulty record), and that saving the file again
  on a device with the write key puts beside it a version this release reads (phase 1). Once no
  record this release cannot read is held at the path, as after a save made elsewhere that names the
  fault without covering the version, the warning names none and says that the copy in the archive
  is a version that the file now at the path was not made from, kept until a save covers it, so
  restore first.
- The stated residuals of a path with no heads: (i) the archived copy is the only copy, on each
  device that had the version on its disk: sealed peers drop the version, and free its chunks (4.7
  item 9 says when), once the record that names it arrives, and nothing else keeps it; it stays in
  the archive until a save covers it (above), and goes only if its person removes it by hand or the
  device is lost. (ii) A record of a `kind` that no release knows looks here like a newer release's
  version: it takes the file off the disk of every device that held the version it names, until
  someone saves the file again, and stays for good, shown as an update this release cannot read,
  beside any later version; the issue says it may be either. (iii) A read holder cannot clear a
  fault: its copy stays in its archive until a device with the write key saves over that version,
  which one that had it on its disk does with its next save there, and for good if none does. And a
  shared writer fault at a file ID that nobody writes again, and a cleanup that is itself a writer
  fault, stay on every tier.
- One head is the path's current version; a tombstone head means the path is deleted. Two or more
  heads are a **conflict**, and every head is kept until a write covers them; a write covers every
  head whose content is on its writer's disk, at the path, as a conflict copy, or as a twin of
  either ("Bases"), up to 32, so writing the path resolves its conflict, and contents are never
  merged.
  The **display order** of a path's heads is: heads that are not tombstones first, and among those
  directories before files (a directory's children need it at the path); then versions set aside
  ("Giving up a version", below); tombstones last,
  whose kind is not compared; then, within each of these groups, the greater `mtime_ns` first; then
  the smaller `record_hash` first (so tombstones too have one order). The first head in
  display order sits at the path; when every head is a tombstone, the path is deleted. Every other
  head that is not a tombstone and whose content differs from the first becomes a conflict copy
  (TM-40): the engine puts its content on disk beside the path, under a name of its own (phase 1),
  and that content is then one of the path's bases. Content differs when the kinds
  differ or, between two files, when their `plain_hashes` lists differ; two directories never
  differ, and nor do two files with the same `plain_hashes`, whatever their times or modes. So: one
  file and one tombstone show the file and make no copy (an edit beats a delete); a file and a
  directory show the directory and make the file a conflict copy; two files with different content
  show the one first in display order and copy the other; two identical files or two directories
  show the first and copy nothing, twins that the next write covers together.
- **What becomes of a conflict copy.** Until some device writes the path, a copy is the index's
  second head, which every device shows the same way. The device that writes the path over a
  conflict, holding the heads on its disk, first writes each conflict copy it has on disk as a
  version at the copy's own path (the same chunks, `S` empty), in the same commit: from then on the
  copy is an ordinary live file, synced like any other and kept until a person deletes it, and the
  path's own heads are covered. A copy's own path, the same on every device, is the path with
  ` (conflict `, the first four bytes of its record hash in lowercase hex and `)` added. Where that
  would pass 4 096 bytes in all or `MAX_NAME_BYTES` (255) in its last component (the least name
  limit of common file systems), the first 16 bytes of the record hash, in lowercase hex, go there
  instead, and the last component's stem (what precedes its last `.`, or the whole component when it
  has none) is cut on a code point (Unicode scalar value) boundary to the longest prefix with which
  that component is at most `MAX_NAME_BYTES` and shorter than the path's own; when not one character
  of the stem fits beside the extension, the whole component is cut instead. So a copy's name is
  never its own path, and the copies of two paths share a name only if their record hashes collide
  in 128 bits. A copy has no place on the disk where not one character of its name fits, or where a
  copy before it in display order has its name (two copies of one path kept whole share one when
  their record hashes share their first four bytes): another device's write leaves it a head, a
  conflict. A device does not write or rename a path, nor delete it by a tombstone, while a version
  it wrote at the path is
  a head that is not on its disk: one that is the record of no base there and is not set aside
  ("Giving up a version", below), unless it is a twin of the version shown (holding that version's
  content, which a write covers with that version's base) and that one is on the disk; a copy with
  no place, or a version whose content it lacks, is such a version while it is the record of no base
  there. That write's dot would let every record built on it cover the version unseen ("Coverage";
  "Why it is safe" 3). The refusal lasts until the content arrives, this device gives the version up
  ("Giving up a version", below), another device with the version on its disk writes, deletes or
  renames over it, or another device puts it at the path (by a delete or rename of the path, or a
  write there with an earlier modification time) or frees its name (a write over a shared name
  promotes the copy that holds it). For a version whose content no device has (every copy of it
  lost, or a record forged under the device's ID with its content withheld), no other honest
  device's write, delete or rename ends it, since a version beats a tombstone and no device's `S`
  holds it: only its content arriving, a write holder's record that covers or names it (the forger
  relenting, for example), a tree delete above the path by a device that never held its record ("Why
  it is safe" 8a), the folder shared again, or giving the version up does. A device that holds the
  record writes no tree delete that covers the version while it is not on its disk ("A tree delete",
  above), so a copy with no place outlives the directory and comes to the path. Contents are never
  merged, so every overlap of two concurrent edits leaves one such file, and the index grows with
  these live files, one record each, never with history.
- So a device restored from an old backup, which still holds an old head, makes its next edit cover
  that old head and not the later versions it never held: every peer that holds the later versions
  then holds two heads, a conflict, and nothing is lost silently. A version it wrote and no longer
  holds on its disk, coming back from a peer as a head, keeps it from writing that path until the
  content arrives or another device acts, as above.
- Sealed peers compute no heads, since they cannot read paths, vectors or deletion marks; they hold
  records by the sealed-peer rule, which is all they need to store, serve and garbage-collect: a
  chunk that no held record names is freed (4.6; 4.7 item 9 says when).

**Giving up a version** (to come). A version can lose its content: the device that wrote it was
restored from a backup, or its disk failed, before any other device had fetched it. Its record stays
a head that every device waits for, and the device that wrote it may not write the path ("What
becomes of a conflict copy"). No device can find out that nobody has the content: one that is
switched off says nothing, and one that answers can be wrong or lie. So giving a version up claims
only that this folder stops waiting for it. **The version is set aside, never replaced**: its record
stays held, no record written to give it up, or built on that one, covers or names it, and it comes
back if its content does.

- **What can be given up.** A version `V` of a file, with chunks, live at its path `p`, whose
  content this device does not have. A device **has the content** of a version when every chunk its
  record names is here, stored or in a file on its disk, and all of them, with the size, were
  checked against that record: a chunk that serves another record can be wrong for this one (4.6).
  Any write holder can give up any such version, whoever wrote it. A read holder cannot, since it
  cannot sign.
- **By itself, to let a save through.** Nobody is asked. When a version `V` that this device wrote
  keeps it from writing `p`, and its disk shows a change at `p` that it has not recorded (a save, a
  deletion or a rename waits), the file at `p` is compared with `V` as it is read for the save: one
  that is `V` gives the device the content, and there is nothing to give up. Otherwise the device
  gives `V` up once:
  1. `GIVE_UP_DELAY` (1 day) has passed since it first held `V`'s record without its content and
     since a chunk of `V` last arrived;
  2. a round has ended caught up (4.5), since the folder opened, on a connection that is still open;
  3. nothing else holds the write back ("What is written", below);
  4. looked for once 1 to 3 hold, none of the files that its archive took from `p`, or as a conflict
     copy of it, is `V` (one that is gives the device the content). Each file of a fitting size is
     read once for all the versions sought, up to the first chunk that fits none, and not again for
     the same version while it is unchanged and the folder is open; one that cannot be read counts
     as not `V`;
  5. then a **last ask** (4.6) for `V` has ended without a chunk of it. It is left out when `V`
     lacks no chunk that a peer could send, those it has being wrong for its record.
  Several versions of its own that keep it from writing `p` each have to meet these, share one last
  ask and are given up with the one write. An ask serves only the write made as it ends: when that
  cannot be made, its result is dropped, and the path is asked for again no sooner than
  `GIVE_UP_WAIT` later. The path's status says that a save waits for `V`, and afterwards that `V` is
  set aside. Where `V` holds back no save, the device goes on waiting for it, without an issue.
- **By hand.** Once `GIVE_UP_DELAY` has passed since `V`'s record was first held without its
  content, the path's status, on any write holder, offers to give `V` up, except under (a) below. It
  says that `V` comes back if a device turns up that has it, and names the devices that may still
  have it: those that have not answered `CHUNK_NOT_FOUND` for a chunk of it on a bound connection
  (3.3) since then, as far as this device remembers: it keeps such answers only while the folder is
  open, at most `MAX_PEER_STATES` of them in all for the folder, the oldest forgotten first. An
  unattributed peer's answer counts for no device here, nor does anything a Status says.
- **When an issue asks.** In two cases only, both while a save waits at `p`. (a) The versions of
  this device's own live at `p` that its disk does not show, set aside or not, are more than
  `MAX_GIVEN_UP`: no write can list them all, so nothing is offered, and the issue names what helps,
  saving the file under another name or sharing the folder again. (b) The save has waited
  `GIVE_UP_ISSUE` (7 days) all the same, and the folder has been open on a connection for twice
  `GIVE_UP_WAIT` in all since the save's first wait (so that a device back from a week away tries
  first), as when a peer sends `V` a chunk a day: the issue names each version that holds the save
  back, and offers to give up those whose content is not here.
- **The readings** these spans run from are of the wall clock, and are stored: when `V` was first
  held without its content; when a chunk of it last arrived, for a version of this device's own; and
  the save's first wait, with the time connected since, both dropped when the change at `p` is
  recorded or gone. A reading that is ahead of the clock is set to the clock's time, and its span
  starts again. `GIVE_UP_WAIT` and the time connected run on the monotonic clock.
- **What this rests on.** Not on the answers or the spans, which only make it unlikely that a
  version is set aside which could simply have been fetched ("Why it is safe" 15 (iv)). So the last
  ask goes to connections, attributed or not, and claims nothing about any device. A chunk that
  arrives counts whoever sent it, since its hash is checked.
- **What is written.** After checking again that the content is not here, the device writes `p` as
  its disk shows it, by the rules for any write: a version when a file or directory is there, even
  if its content is unchanged, and a tombstone when nothing is. The record lists `V` in `given_up`.
  One write gives up at most `MAX_GIVEN_UP` (32) versions, counting this device's own versions live
  at `p` that it has to list; the others wait for a later write. In the same commit `V`, if it is a
  base here, its file gone, stops being one, so that it is not in `S`. Giving up waits while the
  disk does not show what is at `p` (it is hidden, unreadable or ignored),
  and while another version that keeps this device from writing `p` is neither set aside nor given
  up with it.
- **What every record lists.** An entry of `given_up` is a version's dot, `device_id` and `counter`,
  and a `floor`: the record covers nothing that device wrote above the floor, up to and including
  that counter. A record **accounts for** a dot when it has that dot or covers it (by the rule under
  "Coverage", which needs only the dot, so the version's own record need not be held). The floor,
  worked out afresh for every entry, new or carried on, is the greatest counter below the version's
  that a record in `S` accounts for, for that device, or 0: a write covers what is in its `S` and
  what that covered, and no version between those and the one given up. The writer may never have
  had such a version, and another device may have it. A version or tombstone written at `p` lists,
  never a dot that a record in its `S`, or a tombstone held live at `p`, accounts for:
  1. the versions given up with it;
  2. every dot that a record in its `S` lists;
  3. every version held live at `p`, not a tombstone, that its vector would cover if it listed
     nothing;
  4. of this device's own dots: (a) those of every version held live at `p`, tombstones apart; (b)
     those that a version given up with it, or set aside at `p`, gives in its vector, except one
     that an entry above already keeps the record from covering. A dot of kind (b) stands for a
     version that this device wrote, lost in its restore, and another device may have;
  5. as far as there is room, the other dots that records held live at `p` list: first those of this
     device, then those its vector would cover if it listed nothing, then the rest, each in the
     order of `given_up`.

  When 1 to 4 are more than `MAX_GIVEN_UP` (32), those whose version is not held live at `p` are
  left out first, from the last in the order of `given_up`, as many as must be. If the rest are
  still too many, `S` takes fewer records, the last in its order left out first, down to none, and
  the list is worked out again each time; a record left out stays a head beside the write. So no
  list keeps a device from writing a path but one of its own versions, more than 32 of them, as when
  a version of its own is missing. A new record can drop one that covered an older version which an
  entry keeps the new one from covering: that version is then live again wherever it is offered, and
  the commit owes a round (4.5, "Round owed").
- **Set aside.** A version is **set aside** while an applied record held live at its path lists its
  dot. An entry whose dot is not that of a live version of a file with chunks there sets nothing
  aside. So which versions are set aside, what covers what, and the display order depend on the
  records held alone. By 3, an ordinary save can set a version aside too, one that nobody gave up: a
  version that a restored device wrote before its restore, when the save is made from what that
  device wrote after it (8d). Without the entry the save would replace it unseen. Seldom, one can be
  a version that nobody lost: a tree delete is in no `S`, so a version written after one does not
  show what it was made after. It returns to its place, or is replaced, with the next save made with
  it on the disk. The entry can outlast it, and then costs only that the directory is deleted path
  by path.
- **While the content is not here**, the version stays a head in the index and its views, marked set
  aside. The engine passes over it: the first other head sits at the path (with none but tombstones,
  the path is empty), and it waits for nothing, shows no conflict for it, keeps no file or directory
  for it, and leaves it out of `bytes_needed` (4.5). The path's status on every read and write
  holder says that a version is set aside and not here, whoever listed it. A device keeps the record
  and the chunks it has of it, since several devices may each hold a part, serves them, and goes on
  asking its peers for the rest (4.6). No tree delete takes it from a device that holds it or a
  record that lists it ("A tree delete", above): what is beneath the directory is deleted path by
  path.
- **The file on the disk may be the newest there is.** A device can hold `V` while its disk still
  shows the version `B` that `V` replaced, and the device that gave `V` up may have had an older
  one, or none. So where `B` is a base, no live record, and nothing held covers or names it but
  versions set aside whose content is not here, and cleanup groups `because` of one, a write holder
  writes the file as a version before anything takes its place, unless a head that is not set aside
  has the same content. The `S` of that write is `B` and its twins alone, so it replaces no other
  head. That version is one more head, a conflict copy or the file, and several devices that write
  it write twins. Where a version of the device's own that `B` does not account for is live at the
  path, that write could replace or hide the other version; the device writes the file instead as a
  version at the path it has, or would have, as a conflict copy, with `S` empty, an ordinary file
  from then on ("What becomes of a conflict copy"). A read holder cannot write, nor can a write
  holder where the copy has no place, or where it may not write that path either: the file then goes
  to the archive, even where that is off, and is kept there, with a warning, as under "The archived
  copies and the warning", until something held other than those covers or names `B`.
- **When the content is here**, on any device, by a peer that returns or a file restored, the
  version is a head like any other, last before the tombstones: a conflict copy beside the file at
  the path, or, at a deleted path, the file again. The next write made with it on the disk covers
  it, and that ends it.
- **What it costs.** `V`'s record, about 4 KB, more for a large file, and the chunks of it that
  devices have, are kept for as long as its content does not turn up. A sealed peer cannot read
  `given_up`: it goes on asking for `V`'s chunks and counts them in its `bytes_needed`; and it freed
  the version that `V` replaced when `V`'s record came, as for any version. A tombstone that lists
  `V` is forgotten like any other, a year or more later (expiry, above), and `V` is then waited for
  again until it is given up again. An older version of `V`'s device above the floor, already
  replaced through `V`, can come back as a conflict copy when a device returns with it.

**Why it is safe.** These are the proofs that the rules above keep their promises; the index crate's
property tests check each (section 8, item 7). Items 1 to 9 are about read and write holders, which
judge by vectors; items 10 to 13 about names, cleanups and sealed peers; item 14 about the
watermark; item 15 about giving up a version. A record `R` **knows** a record `U` when `R`'s writer,
as it wrote `R`, held `U`, kept it as a base, or held a record that knew `U` (at any time before, so
records since dropped count). Two assumptions, which honest devices meet and whose failures are
stated at the end: **A1**, each device ID is used by one device, which writes one record at a time;
**A2**, a device's high-water mark never falls below a counter it has used, or held as an applied
record. Under A1 and A2 a dot names one record, and a device's records are ordered by their
counters. Write holders are trusted to build vectors by the rules above (`threat-model.md` §3.6);
one that does not can make its records cover anything, which a write holder can do anyway by writing
over it.

1. *A record's counter is above that of every record it knows.* If `R` knows `U`, `R`'s writer held
   `U` or a record `W` that knows `U`, so its `hw` was at least `U.counter`, or at least
   `W.counter`, which by induction along the finite chain of records is above `U.counter`; and
   `R.counter > hw`. This needs the writer's rule and A2, since a high-water mark that fell could
   forget what its device knew.
2. *Every entry of a vector names a record that the vector's record knows.* Each entry `(e, c)` of a
   version or tombstone's vector is the dot of a record that `e` wrote at the same tag and that the
   record knows; for a tree delete, at or beneath its tag. By induction on writes: the entries come
   from the dots of the records in `S`, or in a tree delete's join (bases, which the writer kept,
   and their twins, which it held), and from their vectors, whose entries name records they knew; a
   join keeps one of the counters it compares, and pruning only removes.
3. *Coverage means "after".* If `V` covers `U`, then `V` knows `U`, or `V` knows a record that `U`'s
   device wrote after `U`: at `U`'s tag, or, for a tree delete `V`, at or beneath its tag. For
   `V.vector[U.device_id] = c ≥ U.counter` names, by 2, a record `U'` of `U`'s device that `V`
   knows; if `c = U.counter`, `U'` is `U` (A1, A2); otherwise `U'` came after `U` on its device (A1,
   the writer's rule). For a version, `U'` was written by `U`'s own device at `U`'s path after `U`,
   from its bases there and their twins, which put the bases first and its own records first among
   them: so `U` was in that `S` (a device does not write a path while a version it wrote at the path
   is a head that is not on its disk, "What becomes of a conflict copy"), or had been replaced there
   by an applied version that `U'`'s `S` held, through a chain of records each covering the one
   before, or deleted there. `V` replacing `U` follows the path's own history.
4. *An older version never replaces a newer one.* If `V` knows `U`, then `U` does not cover `V`: `U`
   covering `V` needs `V.counter ≤ U.vector[V.device_id] < U.counter`, and `V` knowing `U` needs
   `U.counter < V.counter` (1). This looks at no entry but dots, so it holds however much either
   vector was pruned; it needs A2, through 1, and not A1.
5. *Pruning costs spurious conflicts only.* Pruning takes entries out and never adds or raises one,
   so a pruned vector covers a subset of what the full join covers, and every record dropped with
   pruning is dropped without it. What pruning can do is leave a record live that the full join
   would have dropped: an older version `U`, still held by some device, beside a newer `V` that its
   device receives. Both are kept as heads, a conflict, ordered by the display order, and the one
   not at the path becomes a conflict copy if their contents differ; nothing is replaced. It never
   happens between a version and the one written from it, whose dot is mandatory. It needs more than
   32 entries with counters above `U`'s to have entered the line of versions between `U` and `V`,
   while a device held `U` and none of the versions between: more than 32 devices writing that path,
   or fewer devices together with concurrent heads whose mandatory entries filled the 32 places.
6. *Nothing is lost silently.* At a read or write holder a version is dropped only by a held record
   that covers it (step 6), by a held tree delete that covers it (steps 6 and 8), or by a name
   (10); expiry, by the watermark, drops tombstones, tree deletes and cleanups only (14), and a base
   kept only as a base is dropped only when the engine names a newer one, which drops nothing live.
   By 3 the record that drops a version came after it, from a writer that knew it or a later record
   of the same device on that path or beneath that directory. So every version that disappears was
   replaced or deleted by a later record that a write holder signed, and the engine moves the file
   replaced or deleted to the archive (TM-35).
7. *An edit beats a delete, and a pruned tree delete costs spurious survival only.* If, when a tree
   delete `D` was written, its writer knew neither a version `U` beneath `D`'s directory nor any
   later record of `U`'s device at or beneath it, `D` does not cover `U` (3): `U` stays live.
   Pruning removes entries from `D`'s vector, so a pruned `D` covers a subset of what the full join
   covers, and can only leave live a version the full join would have deleted: the deleted file
   reappears, as in expiry, and is never lost. The same holds when `D` covers a tombstone or an
   earlier tree delete beneath it without covering everything those covered: a file deleted earlier
   that a stale peer still holds can come back, and nothing is deleted that `D`'s join did not
   reach.
8. *Stated residuals.* (a) By 3's second case, a tree delete also covers a version beneath its
   directory that its writer never held, or held but could not read (a newer release's version,
   judged at a release that reads it), when its join reached
   a later record that the version's device wrote at or beneath that directory, as the dot of a
   base or twin there or through one's vector: the version's device wrote it, then wrote something
   else in the same tree, and only the second reached the deleter's disk before the delete. The
   commonest case is a rename within the directory: a version at `P/b` and then a tombstone at
   `P/a`, of which the deleter received only the tombstone, so that deleting `P` also deletes `P/b`,
   which it never saw. A version whose record the deleter held, its content still arriving, is
   spared: no tree delete that covers it is written ("The vector and names of a new record").
   Arrival
   order makes it, so a sealed peer that withholds the version, or a reconciliation that happens to
   deliver the tombstone's subtree first, can bring it about (`threat-model.md` §3.3). That version
   was written before the delete in the order the folder's devices saw events (Lamport 1978); it is
   deleted, and the engine moves it to the archive wherever it was on a disk. A tombstone per file
   would spare it; it is the price of one record per tree, and a folder-wide vector would widen it
   to the whole folder ("The vector and names of a new record"). (b) A1 fails when two devices write
   under one device ID: a cloned disk image that carries the device seed, or a write holder that
   writes under another's ID. Records with one dot stay concurrent, but a record can cover a
   concurrent record of the other device at the same path when its vector gives their shared ID a
   counter at least the other's: one that either clone wrote over its own earlier record of that
   path at such a counter, or one a third device wrote from such a record. The covered record is
   replaced, and its file goes to the archive. (c) A2 fails when a device's index store is restored,
   rebuilt or lost and its clock reads earlier than its last write before: its next records may take
   counters below ones it had used. Any record that carries one of those earlier counters for this
   device then covers a new record of its at the same path: another device's later version as much
   as its own, so a single write of that path after the backup suffices, and a tree delete whose
   vector carries such a counter deletes the new record beneath its directory. The new record is
   replaced as by a later edit, and its file goes to the archive. Once the device holds any record
   carrying its later counters, which index sync brings at once, its high-water mark is past them
   and the residual is closed. (d) A device restored from a backup, its clock right, writes a path
   before it has met a peer that holds the record of a version `V` it wrote there after that backup.
   It does not know `V`, so nothing refuses the write, whose counter is above `V`'s; nor does
   anything where it holds a version made from `V` whose content is not on its disk. A record that a
   device that does not know `V` either writes over that write then covers `V`, unseen, and `V`'s
   file goes to the archive. A device that holds `V`'s record, or one that lists it, lists it in
   what it writes instead, unless 32 others fill the list ("Giving up a version", to come).
9. *A local write never replaces a version whose content its device has not had on its disk,
   short of 8a for a tree delete.* `S`, and a tree delete's join, are built from bases, their twins
   and archived versions alone (above), and a twin's content is its base's: the display order showed
   the two as one file, and the person changed or deleted what they saw. An archived version's
   content was on the disk until records this release cannot read took the path's heads, and it is
   in the archive since ("A path with no heads"). A twin is concurrent with its base, never
   the first head at its path and, at the path, comes after its base, so neither a later version of
   the base still arriving, whatever its content, nor a version the engine has yet to put at the
   path is one. A held version `V` outside them is covered by the write only through an entry that
   some record `B` in them brings: `B`
   covers `V`, or `B` is a later record of `V`'s own device at that path; either way, by 3, the disk
   held the content of a version that came after `V` (for an archived version, until the path lost
   its heads). For a tree delete, `B` can also be a
   later record of `V`'s device at another path beneath its directory, which is why none that
   covers such a `V` is written; a `V` not held yet is the residual of 8a. Its names are the
   fingerprints of `S` (for a tree delete, of records at its own path that its vector covers) and of
   stale copies the new
   record covers, so they add nothing. So a version that arrived but whose content had not reached
   the disk when the person changed or deleted the file stays live beside the write: a conflict, or,
   against a delete, a file that comes back. The old file stays on disk until the new content is in
   place (4.7), so the base and the disk agree. This needs A1 and A2, as 3 does: two records under
   one dot are covered together by a write made from either (13), so a write made from the one on
   the disk also replaces the other, which never reached it. A record this release cannot read
   covers nothing here, whoever wrote it, this device included (under a newer release, before a
   downgrade); it drops a version only by a name, which a write holder gives only to a record whose
   signature it has verified (10). A path then has no heads only when no live version is left there,
   twins and the other heads of a conflict included (one that the record does not name is a head, so
   the path has heads and keeps its file), so
   what leaves the disk, to the archive ("A path with no heads"), is a copy whose version, and
   every live version beside it, a signed name has replaced; and this device's next write there
   covers that version as an archived version, one it had on its disk.
10. *A name says no more than coverage.* A write holder names only records whose signatures it has
    verified: in `replaces`, the bases, twins and archived versions its write covers (a tree
    delete's at its own path among them, their devices mandatory in its prune) and stale copies its
    new record covers; in a cleanup, records that a held record at their file ID covers or a held
    tree delete covers (`because` that record), or tombstones, tree deletes and cleanups at or below
    the watermark that the cleanup itself carries (`because` empty, case (c)). A group applies only
    while its `because` record is held, or is empty, and then every applied record it names is
    covered by that `because` record, or has expired at every device that holds the cleanup, since
    the cleanup carries a watermark at least the named record's counter, and so the greatest
    watermark wherever the cleanup is held is at least that (14). So at read and write holders a
    name or a cleanup drops no applied record that coverage or expiry would not drop at the same
    moment, and by 3 every record named was written before the record that names or explains it. An
    opaque record, which nothing covers, goes only by a name. The one name that coverage does not
    explain is that of a shared writer fault, which every write at its path names ("Its names"):
    every release judges it a fault and none applies it, so the name drops nothing any device shows
    as a version; and a record opaque only for its `kind` is never named this way ("A newer
    release's version"). The names that a record this release cannot read gives are judged by the
    release that can: a newer release's version names what its write covers there, by these same
    rules, and a writer fault's names are its signer's doing, as below; here such a name drops the
    version it names all the same (step 6), which then leaves the disk if no head is left ("A path
    with no heads"). Only a dishonest write holder can name more, which it could do as well by
    writing over the file (`threat-model.md` §3.6).
11. *A sealed peer loses nothing silently.* It drops a record only when a record it holds at that
    file ID names it, or a cleanup it holds names it in a group whose `because` it holds or is
    empty. In the first two cases it holds what replaced the dropped record, and by 10 that is a
    later version, or a deletion, of the same file; in the third, the dropped record is a deletion
    or a cleanup at or below a watermark that a write holder signed. It drops no version that no
    signed record or cleanup names, keeps concurrent versions and stale copies alike, and never
    decides anything a seal holds. Since no group acts once its `because` record is gone, what it
    holds and refuses is a function of the records it holds. The one drop that read and write
    holders would not make at the same moment is a version that came back after its deletion was
    forgotten, taken away again by a replay of that genuine deletion; the read and write holders
    still hold it, and the next write holder to meet the sealed peer names the replayed deletion,
    after which the version returns ("Stale copies at a sealed peer").
12. *A replayed cleanup removes no later version.* A cleanup names exact fingerprints. A later
    version of a file has a fingerprint of its own, so no cleanup issued before it was written can
    name it, however often or late it is replayed; a replayed record that a held cleanup names, in a
    group that applies, is refused as obsolete, which is what the cleanup meant. What a replay can
    do at a sealed peer is remove again a version that came back after its deletion was forgotten,
    until a write holder names the replayed deletion (11); read and write holders, which judge a
    replayed deletion by the watermark, ignore it (14).
13. *Equivocation is a conflict, and reconciliation finds it.* Two different records with one dot,
    from a write holder signing twice under one device ID or from two devices that share one, are
    two records with two fingerprints. Read and write holders hold both, since neither covers the
    other (no record covers its own dot): a conflict, ordered by the display order, whose heads a
    later write covers; two identical contents make no copy. A write made from either covers both,
    since coverage reads only the dot, so the conflict lasts until the next write of the path, and a
    device that had applied only one of them replaces the other with its next write, unseen (the A1
    failure of 8b). A sealed peer holds both, since neither names the other. Two devices that each
    hold one of them have different set digests over the subtree of that file ID (4.5), so
    reconciliation finds the difference and gives each the record it lacks: no two devices believe
    they agree while they hold different records, the property per-writer sequence numbers and
    version vectors alone lack (Kleppmann 2022). The index keeps both until a write covers both.
14. *Forgetting is a signed decision, and costs reappearance only.* (i) At a read or write holder a
    record expires only when it is a tombstone, tree delete or cleanup whose counter is at most `H`,
    the greatest watermark among the applied cleanups it holds, each signed under the folder key by
    a write holder; no clock, no peer's say-so and no state of the device's own decides it. (ii) `H`
    is a function of the records held, and never falls while its cleanup is held ("Expiry by the
    watermark"), so expiry is a function of the records held, in any arrival order, and two
    watermarks signed apart leave the greater; two read or write holders that hold the same records
    expire the same ones (4.5, "Why it converges"). Arrival order changes what a device comes to
    hold only as it does for any record that replaces another: a watermark that arrives before a
    deletion it passes has the deletion ignored, so the versions the deletion would have replaced
    stay; one that arrives after drops the deletion, and the versions that the deletion replaced
    meanwhile stay dropped until a peer that still holds them offers them, when nothing held
    replaces them any more and they are held again. The commit that drops the deletion owes a round
    on every connection where the folder is open to a peer that reports the read or write tier
    (4.5, "Round owed"), so a read or write holder that pushed such a version, which this device
    then ignored as obsolete, offers it again, and two such devices end alike once that round has
    run; a commit that lowers `H` owes the same, for a deletion ignored as expired. (iii) Expiry
    drops no version of a file or directory, live,
    archived or kept only as a base, and, of the bases, only the deletions it drops: a version that
    a deletion replaced was dropped by that deletion (6), never by forgetting it, so forgetting can
    only leave live, where a device or a sealed peer still holds it, or a key holder kept it, and
    offers it, a version that the deletion would have replaced. The file comes back, and is never
    lost (TM-43). (iv) It costs no lost update: a watermark adds no entry to any vector and covers
    nothing, so 3 to 5 and 9 are unchanged; and a deletion dropped with its base leaves its path
    without a base, so that the next local write there covers nothing and is concurrent with every
    version held there, a conflict rather than a guess. (v) An honest write holder signs no
    watermark that passes a tombstone, tree delete or cleanup that it has held for less than the
    deletion horizon by its own clock since it arrived there; what else a
    watermark passes is what its signer never held, dated below one it held that long. A wrong or
    faked clock moves when a watermark is signed and how a deletion is dated, never what a watermark
    can drop, which is deletions and cleanups only; a clock that jumps a year or more ahead makes
    its write holder sign the greatest counter it holds, so that every deletion is forgotten at
    once, the stated worst case ("A wrong clock, or a faked one"). (vi) A replayed tombstone, tree
    delete or cleanup at or below `H` is ignored, unverified, at every read or write holder that
    holds the cleanup carrying `H`, which no watermark at most `H` expires; a sealed peer, which
    reads no watermark, keeps what 11 and 12 say. Only a dishonest write holder can sign a watermark
    that its holding does not justify, and what that forgets comes back wherever a copy survives, as
    a deleted file, never as a lost one (`threat-model.md` §3.6).
15. *Giving up a version takes it from no device.* Let `V`, with the dot `(i, c)`, be given up at
    path `p` by the record `W`. (i) *`W` neither covers nor names `V`.* It lists `V`, which ends
    coverage, and names only records in its `S`, where `V` is not, and records it covers (10). (ii)
    *Nor does a record built on `W` without `V`'s content.* First, a record accounts for every dot
    that a record in its `S` accounts for, pruning apart: an entry is left out when `S` accounts for
    its dot, and otherwise its floor is at or above every counter below it that `S` accounts for. So
    a write replaces what it was made from, and items 3 to 7 stand. Now let `R` be a version or
    tombstone at `p` that covers `V`. If a record in its `S` accounts for `V`, take that record and
    repeat: the line ends at `V` itself, whose content, or that of a version made from it, was then
    on a writer's disk, an ordinary later write (3), or at a record whose `S` does not account for
    `V`. Let that one be `R`. If it lists nothing for `V` because a tombstone held at `p` accounts
    for `V`, that deletion replaced `V`: take it as the record and repeat. Otherwise no record in
    its `S` lists `V`, or `R` would (rule 2), short of a full list, below, so some `B` in its `S` is
    itself a record of `i` with a counter above `c` that neither covers nor lists `V`. An honest `i`
    that held `V` live writes no such record, since rule 4 lists `V` unless `S` accounts for it. So
    `i` did not hold `V`, restored from a backup (8d); and `R`'s writer did not hold `V` live, or
    `R` would list it (rule 3), nor a live record that lists it, unless there was no room (rule 5).
    That is 8d, and it needs no giving up. Pruning only removes entries of the vector, and a smaller
    `S` only covers less. A full list leaves out only versions that its writer does not hold live,
    and takes 32 others there: given up, lost by restored devices, or listed by a dishonest write
    holder, which could as well replace `V` itself. (iii) *So every device that has `V` keeps it.* A
    read or write holder drops a version only for a record that covers or names it (6), and a sealed
    peer only for a name (11), which says no more than coverage (10). While `V` is held its chunks
    are kept (4.7 item 1), and a device that has `V` on its disk moves it at most from the path to a
    conflict copy. A device that lacked `V`'s record takes it when offered, since nothing held
    replaces it. (iv) *This rests on no answer and no clock.* What peers said, how long the device
    waited and what its clock showed decide only when `V` is given up, never what the record then
    covers; (i) to (iii) hold for a version given up at any moment, by any write holder, by several
    at once, each for versions of its own or the same one, and again after every restore. A wrong
    clock, a restart or a lie can make it come too early, and `V` is then a conflict copy where it
    could have been fetched first. A device that is away, however long, a peer that says it lacks
    what it has, and a file that cannot be read cost nothing but the wait: when one of them serves
    the content, `V` is a head with content everywhere. A device restored from a backup that holds
    `V` offers it like any other. (v) *Nor does it take the versions before `V`.* Let `B` be a
    version that `V` replaced, on the disk of a device that was away. If `i` wrote `B`, and nothing
    in the `S` of `W` accounts for it, its counter is above the floor, and by (ii), read for `B`'s
    dot, a record built on `W` covers `B` only when it is made from `B` or from something that
    replaced it. If `W`'s own device wrote `B`, before its restore, `V`'s vector gives a dot of that
    device at or above `B`'s, and `W` lists it (rule 4), short of a full list. If a third device
    wrote `B`, `W`'s vector covers it only through what was in `W`'s `S`, or by 8d. So only `V`, or
    a cleanup group `because` of it, can drop `B`'s record, and then the file is written again, or
    written at a path of its own, or kept in the archive with a warning, before another head takes
    its place ("The file on the disk may be the newest there is"). (vi) *What can still take `V`* is
    what can take any version: a later write by someone who had it, a tree delete whose writer held
    neither its record nor one that lists it (8a), the failures of A1 and A2 (8b, 8c), 8d, and a
    dishonest write holder (`threat-model.md` §3.6). An entry only takes records out of what its
    record covers, so 10 stands too, and coverage stays a function of the two records. An entry for
    a version nobody lost moves it behind the other heads and stops the wait for it, and drops
    nothing.

- **Signature**: `Sign(folder_sk, "licketysync/v1/sig/index", body)` for an index record and
  `Sign(folder_sk, "licketysync/v1/sig/cleanup", body)` for a cleanup (`keys.md` §0.2), by any write
  holder; every peer verifies with `folder_vk`.
- **Device ID**: `device_id`, inside the seal, is the signer's claim, attested by the folder key's
  signature and by nothing else; a write holder may write under any device ID it likes. Device IDs
  are proven only at the handshake (3.4); in a record the ID is the key of a counter, used to order
  versions, and is never shown as the record's author.
- **Chunk references** appear twice on purpose: `cipher_hash` in the clear, so that a sealed peer
  can fetch, verify and deduplicate by it, and `plain_hash` under the seal, so that only key holders
  can tell which plaintext a chunk is. A key holder maps between them by computing both when it
  writes (encryption is deterministic) and by decrypting when it reads; a sealed peer never can.
- **What a sealed peer sees** (stated here in full; `threat-model.md` §5, TM-15; a relay sees no
  record, only what `threat-model.md` §5 lists for it): of a record, its file ID, so that it
  can group the versions of a file and count how often each file changes; the fingerprints it names,
  which show where a file's history forked into concurrent versions and joined again; its chunk IDs
  with their padded sizes, so that it can tell which chunks are identical across files and versions
  (and so a copy or a rename, a new file ID with the chunks of a file just deleted) and the
  approximate size of each version, and from the sequence of chunk sizes only what identical
  64-byte windows show, since the chunker's cuts are otherwise pseudorandom to it: a window decides
  alike wherever it recurs, so repeated content cuts predictably and a lightly edited copy of a
  known file can show by its chunk lengths (`keys.md` §3.2);
  that a record with no chunks is a deletion, a tree delete, a directory or an empty file, without
  telling which; the size class of the sealed part, a power of two from 256 bytes, which grows with
  the path's length, the number of chunks, the number of devices in the vector and, to come, the
  number of versions in `given_up`, coarsely; and of
  a cleanup, which records went together, at a deletion or a cleanup, and, from a group with an
  empty `because` (case (c)), which names only records a watermark has expired, that the index
  records it names were deletions, tombstones or tree deletes, dated below a watermark (not that
  any write holder held them a year: a watermark also passes deletions its signer never held), and,
  since a group's `because` whose named records lie at other file IDs can only be a tree delete,
  which records are tree deletes; and, from a cleanup with no group (case (d)), that a write holder
  signed a watermark then, and so,
  when that write holder's clock is right, that some deletion or cleanup had reached it at least a
  year before, which the sealed peer may have seen arrive itself (the cost of case (d)). Of the
  exchange: when each record arrives and from which
  peer, which usually shows which device wrote it, since a new record reaches a sealed peer first
  from its writer or from a peer close to it; and everything a relay sees. It does not see a path, a
  directory's contents, a kind, a true size, a time, a mode, plaintext hashes, `written_at`, a
  device ID inside a record, a counter, a vector, or whether a record is a tombstone, short of the
  old deletions a cleanup group with an empty `because` names and the tree deletes that cleanup
  groups are issued `because` of.
- **What a read or write holder sees**, besides contents and names: every record's dot, so which
  device ID wrote each version and, from the counter, when to about the microsecond, offline edits
  included (a counter follows its writer's clock unless carried forward past it, and `written_at`
  says what that clock read); its vector, so which devices wrote the path before; deletion marks and
  tree deletes; each cleanup's watermark, so roughly when deletions were forgotten; and the exact
  sizes, times and modes. The times are microseconds so that versions made in several places nearly
  at once are told apart ("The writer's rule").
- **Bounds** that make the largest record fit `MIN_MESSAGE_SIZE`: 32 768 chunks per record and 4 MiB
  per chunk, so a file in major 1 is at most 128 GiB, and in practice about 47 GiB, 32 768 times the
  chunker's average of about 1.47 MiB (16 GiB at worst, when every cut lands at its minimum;
  `keys.md` §3.2); larger files are refused with an
  issue (continuation records are a phase 7 addition). At most `MAX_VECTOR_ENTRIES` (32) vector
  entries of at most 46 encoded bytes each (1 472 bytes), and counters at most `MAX_COUNTER` (10 000
  years of microseconds, below 2^59), so that no arithmetic on counters can overflow. At most
  `MAX_REPLACES` (64) names per record, and `MAX_CLEANUP_ENTRIES` (16 384) per cleanup record in at
  most `MAX_CLEANUP_GROUPS` (1 024) groups, so that the largest cleanup is about 600 KB. An empty
  file has `size = 0`, `kind = 1`, no chunks and `deleted = false`.

Verification of an index record or cleanup, in order. Sealed peers take steps 1, 2, 3, 5 and 6; read
and write holders take every step. The action on each failure is the one section 5's table gives for
its cause; the causes are named here in **bold**.

1. **Parse** the body; the encoded `SignedRecord` is at most `MAX_INDEX_RECORD_BYTES` (4 000 000)
   bytes; `suite` is the folder's suite; `record_type` is 16 or 17; `folder_id` is the open folder;
   sizes and bounds above, every fixed-size field present at its exact size. For an index record:
   `path_tag` 32 bytes; at most `MAX_REPLACES` names in `replaces`, ascending with no repeats, each
   32 bytes; `sealed` 40 bytes plus a power of two from 256 to 2^21; each chunk's `cipher_hash` 32
   bytes and `stored_len` in range and a Padmé length plus 40. For a cleanup: 0 to
   `MAX_CLEANUP_GROUPS` groups (none in a cleanup that only carries a watermark, case (d)), each
   `because` empty or 32 bytes, and, when it has a group, 1 to `MAX_CLEANUP_ENTRIES` names in all,
   ascending within each group with no repeats, each 32 bytes; `sealed` 40 bytes plus 256, 512 or
   1 024. The `SignedRecord`'s `signature` 3 309 bytes. Failure: **malformed**.
2. **Duplicate**: compute `record_hash`. A record with this hash is already held for the folder: a
   **duplicate**; ignore it without verifying its signature, since it is the record held, whatever
   its signature bytes say.
3. **Obsolete or expired**, judged on what the device already holds: a record that a record held at
   its file ID names, or that a held cleanup names in a group that applies, and that itself replaces
   nothing held, is **obsolete**; ignore it without verifying it, since holding it would change
   nothing. Read and write holders open the seal here, before the signature, and run on it every
   check of step 7, charging no one yet. When it passes them they add: a record that a record held
   at its tag covers, or that lies beneath a held tree delete that covers it (a lookup per ancestor
   directory of its path: the ancestor tags of a path of `L` bytes are computed in one pass over it,
   with one keyed BLAKE3 hasher under `tk` finalized before each `/` is fed in (finalizing does not
   consume the hasher; `keys.md` §3.5), or the held tree deletes are kept in a trie by path, so the
   lookup costs `O(L)` work, stopping at the first ancestor whose held tree delete covers the
   record), and that replaces nothing held (for a tree delete, judged with the index of "Judging a
   tree delete without a walk",
   never by a walk), is obsolete too; and a tombstone, tree delete or cleanup whose counter is at
   most the greatest watermark held (`H`, "Expiry by the watermark") is **expired**, ignored without
   verifying it. A seal that will not open or fails a check is judged at step 7, after the
   signature, and its record covers nothing and is covered by nothing (Coverage, above), so no
   record is obsolete here by coverage on one device and held opaque on another. A write holder that
   would note an obsolete or expired record from a peer as a stale copy or a forgotten record (4.5,
   "Stale copies": no note of it exists, no record or cleanup it holds names it, the peer is within
   `MAX_PEER_NAMES` and the connection within its `MAX_NOTE_VERIFICATIONS`) verifies its signature
   first and notes it only if it verifies; a forged one closes the connection as step 5 says.
4. (None. This was the clock rule's check, which refused a record whose counter lay more than a year
   ahead of this device's clock as **from the future**; no record is judged by a clock. The steps
   after it keep their numbers, which code, tests and reviews cite.)
5. **Signature**: `Verify(folder_vk, label, body, signature)`, with the label of its record type and
   the key that hashed to the folder ID (3.5, "The folder's verification key"; a side without it
   never gets here); failure: **forged**. Nothing below may be charged to anyone unless the folder
   key signed it, and
   every signature a peer verifies stores a record it did not hold, drops a record it held, notes a
   stale copy or forgotten record that a write holder will name (step 3), or closes the connection
   (TM-22), short of a **store failure**, when this device's own index store cannot take the change
   and the folder pauses (section 5). (The check of this device's own store when a folder opens,
   below, verifies records already stored, one verification each. No peer can make it run directly,
   but a write holder that floods the folder with records makes every later open longer by one
   verification per record held, the cost class of `threat-model.md` §3.6; and a peer that fills
   this device's disk until a store failure makes the resume of a store that cannot stage atomically
   run it, once per failure. Resuming after a store failure reopens the index only for a store that
   cannot stage atomically (4.7 item 1), whose failed commit may have left part of a change written,
   which the open repairs; an atomic store left the failed change absent (whole, if the process ends
   before a later commit writes, which the next open checks) and resumes without the check.)
6. **Store**: drop every record held at the record's file ID that it names, and, for a cleanup,
   every held record named in a group that applies; read and write holders also drop every live
   record at its tag that it covers, and, for a tree delete, every live record beneath it that it
   covers. Then hold the record, unless something held replaces it (it replaced something, or step 3
   would have ignored it). Once it is held, every held cleanup group whose `because` it is applies,
   and drops what it names. An applied record (step 3 has judged its seal) that raises this device's
   high-water mark raises it, and one whose device ID is this device's own and whose counter is
   above the high-water mark (`counter > hw`) raises the informational issue of 4.5 ("Durability
   before transmission"). A cleanup whose watermark raises `H` drops, in the same commit, every
   tombstone, tree delete and cleanup held at or below the new `H`, and, when it drops any, owes a
   round on every connection where the folder is open to a peer that reports the read or write
   tier, and toward one that reports the sealed tier at most once per `WATERMARK_INTERVAL`, as
   does a commit that lowers `H` ("Expiry by the watermark"; 4.5, "Round owed") and, to come, one
   whose record with an entry in `given_up` drops another ("Round owed" says when); a write holder
   keeps, with each tombstone, tree delete and cleanup it comes to hold, its arrival.
   An opaque record moves neither the high-water mark nor `H`.
7. **Seal** (read and write holders): open `sealed` (`keys.md` §3.4). A seal that will not open,
   non-zero padding, a sealed part longer than the least power of two of at least 256 bytes that
   holds its metadata (`keys.md` §3.4: so that every release judges padding alike), metadata that
   does not parse, a path outside the grammar above (a name that is merely invalid on some platform
   is the path resolver's concern, TM-4, not a writer fault), a path whose tag is not `path_tag`, a
   `device_id` that is not 32 bytes, a counter of 0 or above `MAX_COUNTER`, a cleanup's
   `forget_before` that is not below its counter, a vector of more than 32
   entries, not ascending, with a device twice or with a counter that is not below the record's,
   more than `MAX_GIVEN_UP` entries in `given_up`, or any in a tree delete, or one not ascending or
   repeated, with a `device_id` that is not 32 bytes, a floor not below its counter or a counter not
   below the record's,
   `tree` without `deleted`, `deleted` with chunks, a tree delete whose `kind` is not 2 or whose
   `size` is not 0, a `kind` this release does not know, a directory (`kind` 2) with chunks, a file
   (`kind` 1) that is not a tombstone with `size > 0` and no chunks, or a `plain_hashes` count
   different from `chunks` is the signer's doing, since the body already verified under the folder
   key: **writer fault**; the record is held **opaque** (held, counted, served, replaced only by a
   name, covering nothing, and applied by no one; the next write at its path names it, unless its
   only fault is a `kind` this release does not know, "Its names"), and an issue names the record by
   its hash, never a device, and, unless its only fault is an unknown `kind`, says that
   saving the file again on a device with the write key clears it (on a read holder, that this
   device cannot; "A path with no heads" gives the warning for a path left with no heads).
   Otherwise the record is **applied**. NFC is the writer's duty
   only: readers check the rest of the path grammar and not normalisation, so no difference between
   releases' Unicode tables can split peers. The stated residual: a write holder can write a name
   that is not NFC, which is then a path distinct from its NFC form, with a tag of its own (a
   trusted writer's doing, `threat-model.md` §3.6); where a file system treats the two as one name,
   the path resolver handles them as any collision (TM-4).
8. **Beneath** (read and write holders): if a held tree delete covers an applied record by its path,
   drop it, as step 6 would have (step 3 has already ignored such a record when it replaced nothing
   held); a write holder that dropped it because a peer offered it notes it as a stale copy (4.5,
   "Stale copies"), its signature verified at step 5. A record still held after this step gets the
   next local sequence number and is pushed (4.5); a record dropped here gets neither, and its
   change commits as one with the rest of step 6's.
9. **Heads**: read and write holders bring the heads of the record's path up to date, and, for a
   tree delete or a cleanup, of every path whose records it dropped.

**Nothing moves backwards.** A device drops a record only as steps 6 and 8 say, by a held record,
tree delete or cleanup that the folder key signed, or, at a read or write holder, when a watermark
that a write holder signed passes a tombstone, tree delete or cleanup; nothing a peer says without
such a record drops anything. A stale snapshot from a sealed peer offers versions that what a
read or write holder holds covers: they are obsolete (step 3), and a peer that offers them is simply
behind. A sealed peer that receives a stale snapshot keeps the stale copies until a write holder
names them, and loses nothing it held, short of a version that came back after its deletion was
forgotten, which a replayed copy of that deletion takes away until a write holder meets it ("Stale
copies at a sealed peer"). Each device persists its records, so a stale snapshot can
never be mistaken for the present; a device that holds nothing for a path accepts what it is first
shown (TM-17). The one way a device loses records otherwise is its own store losing or corrupting
them at rest (below); nothing a peer sends causes it, and index sync fetches them again (4.5).

**Opening a folder.** This device's own index store is trusted
to keep the records written to it, not for their authenticity (`threat-model.md` TM-9). When a
folder opens, every record its store returns gets the checks a record from a peer gets before it is
held: step 1 against the folder, its `folder_id` included, and step 5, its signature under the
folder's verification key, at every tier, a sealed holder's included; the signatures are verified
across the processor's cores, and the result does not depend on how many. A read or sealed holder
first checks the stored verification key against the folder ID; when it is missing or fails, the key
store's copy (`keys.md` §1.4), checked the same way, replaces it. When neither passes, no record is
judged or dropped, and the folder asks its peers for the key (3.5).

- A record that fails (corrupted or edited at rest, or not this folder's) is **dropped**: nothing of
  it is applied, held, counted in a digest, or served, and the open reports it by record hash (of
  the body as stored). A failing copy beside a copy of the same record hash that passes is dropped
  without a report, since the record itself is there.
- The records that pass are held again as steps 6 to 9 would hold them, in their stored local
  sequence order, with their stored local sequence numbers: the live sets, tree deletes, cleanups
  and their waiting groups, heads and set digests are rebuilt from them, exactly as the same records
  accepted from peers would give. A record that another stored record replaces (a crash between
  holding a record and dropping what it replaces) is dropped as step 6 says, and, at a read or write
  holder, an expired record as "Expiry by the watermark" says, both without a report. No stored
  record is judged by its counter against this device's clock, so a store whose records lie far
  ahead of the clock, after the clock was set back, opens like any other: nothing is removed for
  it, the high-water mark never falls, and the next write takes a counter above every one held. A
  write holder's stored arrivals are read back as "Expiry by the watermark" says, and once the open
  is done the write holder checks for a watermark (there, "When a write holder signs one"). Bases
  kept only as bases, and archived versions ("A path with no heads"), get the same two checks as
  records and are dropped and reported alike; a path that loses its base has none until the engine
  applies a version there again, so that its next local write covers nothing and makes a conflict
  rather than a guess, and an archived version that fails is one that the next write there does not
  cover, its copy kept until that write ("A path with no heads"). Applying the tree deletes uses the
  index of "Judging a tree delete without a walk", at open as on arrival, and builds it as the
  records are held again, as it builds the index by counter of "Finding what expires".
- The **high-water mark** stored is accepted only up to the greater of the greatest counter held
  (bases and archived versions included) and the clock floor, plus `MARK_SLACK` (one day of
  microseconds, 86 400 000 000); a stored mark above that, or above `MAX_COUNTER`, is reported as
  corrupt and replaced by that greater value, so that a mark changed at rest can neither lock the
  folder nor carry the device's counters far into the future. A mark at `MAX_COUNTER` is accepted
  like any other mark within `MARK_SLACK` of what the records held justify, whether a record held
  carries that counter or the greatest held lies up to `MARK_SLACK` below it, and the device then
  writes nothing more in the folder ("The counter ceiling"). (`MARK_SLACK` is a check of this
  device's own store, never of a peer's record.) A mark below the
  greatest counter held is raised to it. So this device's next write takes a counter above that of
  every archived version, whose dots its vector carries: a dot at or above its own counter would
  make that write a writer fault on every device (step 7). Sealed peers keep no mark, since they
  write nothing.
- So a dropped record is one this device lacks, and index sync fetches every genuine one again from
  any peer that holds it: the device draws a new index epoch (4.5), at most once per open, whenever
  the open dropped anything, so every peer reconciles with it, and the digests of the subtrees that
  held the dropped records differ from those of every peer that holds them (4.5, "Why it
  converges").
- A record changed at rest under a new record hash stays in the store and is dropped and reported
  again at each open; one changed under the same hash (its signature bytes) is replaced in the store
  by the good copy when that arrives, since a store keeps the envelope written last under a hash.
- Stated residuals, of a store that lost records or had them withheld at rest: a record that no peer
  holds stays missing; a record that a missing one replaced may be live again here, and is replaced
  again when the missing one returns from a peer; withholding this device's own records lowers its
  high-water mark at most to the clock floor, the case A2 of "Why it is safe", 8c; and records that
  only this device held are lost with the store.
- For the engine (when it lands): it shows the folder as **Checking** in its folder state (the
  engine's own, which the Status message does not carry) while the index opens, and runs the open
  off any asynchronous executor, since the open blocks its thread for the whole check; it raises one
  issue for what was dropped (records and bases) and for a corrupt high-water mark, with the counts
  and at most 16 of the record hashes (a fixed engine constant), never a device; when the store
  returned records and none of them passed (a store of another folder, or under another key), which
  it tells by an index that holds nothing and a non-empty dropped list, it treats the folder as
  misconfigured and shows an error rather than scanning the disk into an empty index; and a folder
  re-keyed under a new write key starts with a fresh store.
- A phase 1 store that keeps bytes decodes each envelope when it loads; bytes that no longer decode
  it drops and reports, as the open does for a record that fails its checks, and it never fails the
  whole load for them or loses them without trace; `Store::load` will need a way to report them, for
  example into the open's report.
- Opening costs one signature verification per stored record (`threat-model.md` TM-9 gives the
  measured cost), and, at a read or write holder, one seal opened per record; a labelled keyed
  checksum per stored record replaces the verification only if measurements on a phone or NAS show
  start-up too slow. With latest only, a store holds far fewer records than the history it
  replaces, so the check costs less than it did when every record was kept.

What this layer guarantees is that every read or write holder that holds the same records holds the
same live records, applies the same ones, has expired the same ones (by the same greatest
watermark), refuses the same ones and computes the same heads, in any arrival order, whatever
records it held and dropped before, and whatever its clock; that two read or write holders that
exchange come to hold the same records; and that a sealed peer holds what they hold plus the stale
copies no write holder has yet named, less, for a while, a version that came back after its deletion
was forgotten and that a replayed deletion took away again, and holds what a write holder holds once
that write holder has met it and the rounds its cleanups owe have run, short of stale copies that
wait for the write holder to forget a cleanup (4.5, "Why it converges"). Release skew splits what
read and write holders hold only for records one release cannot read: an older release holds such a
record opaque, replaced only by a name, where a newer one judges it by its vector. A `kind` added
before 1.0 therefore joins major 1's baseline, and one added after 1.0 needs a folder-level
requirement first, like a compression code (`keys.md` §3.2; section 6).

### 4.5 Index exchange and Status

Two devices bring their indexes together in two ways. The quick way asks a peer for what it has come
to hold since the last exchange, by the peer's own numbering, as Syncthing's index exchange does
(BEP v1: an index ID and a maximum sequence per device). The thorough way compares hashes of the two
sets of records, subtree by subtree of the path tags, and sends only what differs; it serves a
device that is new, that lost its state, or whose peer's numbering changed, and it ends every round,
so that whatever the quick way missed is found. Sets are compared by hashes of records, never by
vectors or counters: a writer that signs two records with one dot cannot make two devices believe
they hold the same records (Kleppmann 2022; TM-41). Read and write holders end an exchange holding
the same records; a sealed peer, which judges only by names, may hold more, the stale copies that
the next write holder to meet it names in a cleanup, or, after a replay, lack a version for a while
(4.4, "Stale copies at a sealed peer").

```proto
message IndexRequest {
  bytes   folder_id   = 1;
  reserved 2;                 // was have (the drafts' cursors)
  uint32  max_records = 3;    // per reply page (Pages, below); 0, or above MAX_PAGE_RECORDS (4096), means 4096; below 64 means 64
  uint32  request_id  = 4;    // >= 1, chosen by the requester, unique among its requests outstanding on the connection (IndexRequest and ReconcileRequest alike); every page of the reply echoes it
  reserved 5, 6, 7;           // were after, through and listed
  fixed64 epoch       = 8;    // the responder's index epoch the requester's cursor belongs to; never 0
  uint64  since       = 9;    // the requester's cursor: the responder's local sequence through which it holds what the responder held; <= MAX_LOCAL_SEQ
}

message IndexRecords {
  bytes   folder_id              = 1;
  repeated SignedRecord records  = 2;   // <= MAX_PAGE_RECORDS (4096), more is malformed
  bool    more                   = 3;   // another page of the same reply follows; never on a push, nor on a page without records (both malformed)
  uint32  request_id             = 4;   // the request this page answers; 0 = a push
  fixed64 epoch                  = 5;   // the sender's index epoch; never 0
  uint64  through                = 6;   // a local sequence of the sender's that the receiver may count through (Cursors, below), or 0; <= MAX_LOCAL_SEQ
  bool    reset                  = 7;   // a reply to an IndexRequest whose epoch is not the sender's, or whose since is above the sender's local sequence: one page with no records, more and through not set; the requester reconciles
}

message ReconcileRequest {
  bytes  folder_id  = 1;
  uint32 request_id = 2;   // as in IndexRequest
  bytes  prefix     = 3;   // 0 ..= 128 bytes, each 0 ..= 15: the leading nibbles of a record's key (Set digests, below), high nibble first, naming a subtree; empty: the root
  bytes  digest     = 4;   // 32: the requester's digest of that subtree
}

message ReconcileReply {
  bytes   folder_id  = 1;
  uint32  request_id = 2;
  uint32  outcome    = 3;   // ReconcileOutcome
  repeated bytes children = 4;  // CHILDREN only, and then exactly 16 digests of 32 bytes: the subtrees at the prefix followed by 0, 1 … 15
  fixed64 epoch      = 5;   // the responder's index epoch; never 0
  uint64  through    = 6;   // for the root: the responder's local sequence when it answered; for any other prefix, not set
}

enum ReconcileOutcome { RECONCILE_UNSPECIFIED = 0; EQUAL = 1; CHILDREN = 2; RECORDS = 3; }   // any other value: malformed

message Status {
  repeated FolderStatus folders = 1;   // open folders only; <= 1024
  string device_name            = 2;   // self-reported; <= 64 bytes of UTF-8, no control characters (else the Status is malformed); set in the first Status after the first folder opens on the connection, and again when the name changes; shown as text only, marked "reported"
}

message FolderStatus {
  bytes  folder_id       = 1;
  uint64 index_records   = 2;   // index records held for the folder (the "index version"): live records, tree deletes and cleanups
  uint64 bytes_needed    = 3;   // ciphertext bytes still to fetch
  bool   paused          = 4;
  uint64 free_disk_bytes = 5;
  uint64 chunks_stored   = 6;   // the chunks this device has stored for the folder since the folder opened on this connection: 0 in the first Status, one more with each chunk stored, never falling, even when chunks are freed (4.6)
  uint64 extra_versions  = 7;   // records it holds beyond one per file ID: at a sealed peer its stale copies and the folder's real conflicts together, which it cannot tell apart; at a read or write holder the extra heads of its conflicts (4.4, "Stale copies at a sealed peer")
}
```

- **Local sequence and epoch.** Every device numbers the records it holds for a folder, live
  records, tree deletes and cleanups alike, in the order it came to hold them: its **local
  sequence**, 1, 2, 3 …, at most `MAX_LOCAL_SEQ` (2^62), persisted with each record; a dropped
  record's number is never given to another. A device whose next local sequence number would pass
  `MAX_LOCAL_SEQ` numbers every record it holds afresh from 1, in its present order, and draws a new
  epoch, so that every peer reconciles with it once; no device comes near it in practice. Its
  **index epoch** is a random non-zero 64-bit number, drawn through the runtime's randomness trait
  when its store is made, and drawn again whenever its local sequence may have gone back or lost
  records: when opening the folder dropped records (4.4), when stored records open
  only after a peer sent the verification key (3.5), when it comes to hold a record under its
  own device ID with a counter above its high-water mark ("Durability before transmission", below),
  and when a peer asks with this epoch and a `since` above its local sequence. A peer's request
  forces this at most once per connection, and an open at most once, so that no peer can make a
  device change its epoch at the rate it can send requests. The pair (epoch, local sequence) names a
  point in that device's index.
- **Per-peer state.** For each folder and each peer, by the device ID its DeviceProof proved (3.4),
  a device keeps the peer's epoch, its **cursor** (the peer's local sequence through which this
  device holds what the peer held, or a record covering it), when the two last ended a round, caught
  up or not, and, at a write holder, how many of the peer's records it has named in the current
  window of `MAX_PEER_NAMES` (Stale copies, below); and, in a version with coordinators, the libp2p
  peer ID that the peer's DeviceProof bound to that device ID (3.3, 3.4), the latest seen, by which
  hole punching tells a peer of a shared folder from a stranger (3.1; `threat-model.md` TM-25: a
  lookup by peer ID across the folders' per-peer states, one entry per state); persisted. It drops a
  peer's state after `PEER_STATE_HORIZON` (90 days) without a round that ended, and, when the folder
  already holds `MAX_PEER_STATES` (4 096) of them, the one longest without a round, to admit
  another. Without state for a peer a round starts by reconciling, and, in a version with
  coordinators, a punch through one no longer knows the peer by its peer ID, so it is admitted only
  once it proves a key (3.1); that is the whole cost of dropping it. An unattributed peer's state
  (3.3) is kept apart from that of the device's bound connections, by device ID, holds no peer ID,
  and counts toward the same limits.
- **Rounds.** A side that holds the folder's verification key sends a round when the folder opens on
  the connection and when it owes one (below); one that lacks the key starts none until it arrives
  (3.5); no round of a folder paused for a store failure starts, and resuming owes one on every
  connection where the folder is open (section 5). A round is, in order:
  1. **Since**, when this side holds state for the peer: an `IndexRequest` with the peer's epoch and
     its cursor as `since`. The responder answers with every record it holds whose local sequence is
     above `since`, or with a reset.
  2. **Check**: a `ReconcileRequest` for the root with this side's root digest. `EQUAL` ends the
     round. Otherwise the side **reconciles** (below): one **pass** descends to every subtree whose
     digests differ and exchanges its records, and when the pass ends the side sends the root
     request again, at most `MAX_RECONCILE_PASSES` (4) passes in a round. The round also ends after
     a **quiet** pass: one that ran to its end, not cut short at `MAX_PASS_REQUESTS`, skipped no
     record, and brought this side no record it then held. A record is **skipped** when this side
     received it and could not judge it: its index store refused the change (a store failure,
     section 5) or the folder was paused meanwhile. What the peer still holds beyond this side's
     records is then only what this side holds replaced or has expired (stale copies and forgotten
     records, at a sealed peer). A round ends **caught up** at `EQUAL` or after a quiet pass; that
     is the one meaning of "caught up" in this file. A round that ends otherwise, after
     `MAX_RECONCILE_PASSES` passes none of which was quiet, ends all the same, with a log line, and
     the side owes a round, which waits its interval (below) and whose records will differ less; a
     caught-up round owes none unless its side issued a cleanup at its end, or a commit of its
     raised `H` and expired a record or lowered `H`, or, to come, dropped a record for one with an
     entry in `given_up`, toward a peer that reports the sealed tier at most once per
     `WATERMARK_INTERVAL` (Round owed, below), so a peer's stale copies or forgotten
     records cost one re-sending per round and never a storm of rounds. When the round ends, unless
     it skipped a record (in which case the cursor stays where it was, and the round, never caught
     up, owes another), the cursor becomes the `through` of the last page of the Since reply, or,
     after a reset or without Since, the `through` of the first root `ReconcileReply` of the Check,
     and the epoch the one that reply carried; pushes move it on from there (Cursors, below).
- **Serving an `IndexRequest`.** When `epoch` is the responder's and `since` is at most its local
  sequence: every record it holds whose local sequence is above `since`, in ascending local
  sequence, in pages; each page's `through` is the local sequence of its last record, and the last
  page's is the responder's local sequence when it began to serve the request (so a reply with
  nothing to send is one empty page whose `through` is that). Otherwise one page with `reset` set
  and nothing else; a `since` above its local sequence also draws a new epoch, at most once per
  connection (above). A responder keeps no state between requests.
- **Set digests.** Over the records a device holds for a folder (live records, tree deletes and
  cleanups, opaque ones included; nothing else), each has a 64-byte **key**: an index record's path
  tag followed by its record hash, and a cleanup's record hash twice. The **subtree** at a prefix of
  `k` nibbles (`0 ≤ k ≤ 128`, high nibble first) holds the records whose key begins with those
  nibbles; a key is unique, so a subtree at 128 nibbles holds at most one record. (Keyed by the path
  tag alone, a file ID holding many records would be one leaf at 64 nibbles, collected, sorted and
  hashed whole on each change, which makes replaying one file's history at a sealed peer cost the
  square of that history: 8 000 copies of one file took 17 s to hold.) Its **digest** is: 32 zero
  bytes when it holds no record; when it holds at most `RECONCILE_LEAF_MAX` (64) records, or `k =
  128`, the **leaf form** `H("licketysync/v1/hash/set-leaf", be32(n) || h_1 || … || h_n)`, the
  record hashes ascending; otherwise the **node form** `H("licketysync/v1/hash/set-node", d_0 || d_1
  || … || d_15)`, `d_i` being the digest of the subtree at the prefix followed by `i`. Equal digests
  mean
  the same records, short of a BLAKE3 collision, and the two labels keep the forms apart. A device
  caches the digest of every subtree in node form and of every leaf, and keeps them current as
  records come and go. The leaf form begins at the shortest prefix whose subtree holds at most 64
  records, wherever that falls: above 64 nibbles for a file ID that holds few records, and beneath
  it, by the record-hash nibbles of the key, for one that holds more; every record lies in exactly
  one leaf, and no leaf holds more than 64 records. So a change rehashes one leaf of at most 64
  record hashes and the node-form subtrees above it, at most 128 and in practice about `log16(n /
  64)`, plus `log16(m / 64)` beneath a file ID that holds `m` records, since record hashes are
  uniform and a write holder that ground them to share more nibbles would pay about 16 hash attempts
  per record for each nibble more (the record hash covers the body, not the signature, so grinding
  needs no signing), which the cap of 128 nibbles makes harmless. Serving reads the cache and
  computes no digest (TM-22). A requester whose own subtree at a prefix is in leaf form computes its
  16 child digests from those at most 64 records when a `CHILDREN` reply asks for them.
- **Serving a `ReconcileRequest`** for prefix `p` and digest `D`: when its own digest of `p` is `D`,
  `EQUAL`. Otherwise, when `D` is 32 zero bytes (the requester holds nothing there), or `p` has 128
  nibbles, or its own subtree at `p` is empty or in leaf form, `RECORDS`, followed by every record
  it holds in that subtree, in ascending key order (Set digests, above), as `IndexRecords` pages
  that carry the request's `request_id` and no `through` (one empty page when it holds none), the
  last with `more` clear. A subtree is a contiguous range of keys, so the responder builds each page
  from where the last key it sent left off, in `O(page · log n)` work and with only that key kept
  for the reply in progress, and never sorts the subtree. Otherwise, that is when `D` is not zero,
  `p` is shorter than 128 nibbles and its subtree holds more than `RECONCILE_LEAF_MAX` records,
  `CHILDREN`, with its 16 child
  digests. Each of those three conditions is checked by the requester: `CHILDREN` for a 128-nibble
  prefix or answering a zero digest, and `RECORDS` carrying more than `RECONCILE_LEAF_MAX` records
  for a prefix shorter than 128 nibbles answering a non-zero digest, are **sender violations**. A
  reply to the root carries the responder's local sequence as `through`.
- **Reconciling.** The requester keeps a **work list** of prefixes, depth first and ascending, which
  starts with the root. On `CHILDREN` it compares each child digest with its own digest of that
  child and puts every child that differs on the list; on `RECORDS`, once the last page has come, it
  pushes every record it holds in that subtree that the reply did not carry (when the reply carried
  more than `RECONCILE_LEAF_MAX` records, every record it holds there; duplicates cost the peer a
  hash each), with `through` not set. It sends the next prefix's request once the current reply is
  complete, and the pass ends when the list is empty, or after `MAX_PASS_REQUESTS` (65 536)
  requests, with a log line: the next pass, from the root again, goes on where this one stopped,
  since what was exchanged is held and its subtrees answer `EQUAL`, and a pass cut short is never
  quiet. A requester's pass therefore costs it at most that many requests whatever the responder
  answers. Between devices that differ in every subtree, a pass over a folder of up to about 262 000
  records takes at most 4 369 requests; a larger one needs the next level of the trie, about 70 000
  requests at a million records, and so takes two passes. The list holds at most 1 921 prefixes (15
  unvisited siblings at each of 128 levels, and the one being visited), and nothing else is kept
  between requests but the record hashes of the current `RECORDS` reply, at most
  `RECONCILE_LEAF_MAX` of them. A record in a `RECORDS` reply whose key in the set digests (its path
  tag and record hash, or a cleanup's record hash twice) does not begin with the request's prefix is
  a **sender violation**.
- **Stale copies.** When a write holder receives from a peer a record that it does not hold because
  something it holds replaces it, by coverage or as a record beneath a tree delete it holds (4.4
  steps 3, 6 and 8), the peer holds a **stale copy**; a tombstone, tree delete or cleanup that the
  write holder's watermark has expired is a **forgotten record** the peer still holds. The
  write holder notes either, with the record that replaces it (none for a forgotten one; judged
  again when it is named, 4.4 "Cleanup", case (b)), only when all of these hold, checked in this
  order:
  - no note with its fingerprint exists: a record noted once is never verified again while its note
    lasts;
  - no record it holds at the file ID names it, and no cleanup it holds names it in any group,
    whether or not that group applies (4.4, "When a write holder issues one"). When the naming group
    applies, the peer holds the copy only because it lacks that cleanup or the group's `because`,
    which lies in a subtree whose digests differ and which reconciliation therefore sends it, in
    this round or the next, and the copy goes when it arrives. When the group no longer applies (its
    `because` replaced or forgotten here), the copy stays at the peer until this write holder
    forgets the cleanup, when a watermark expires it, at least a year after it arrived at the write
    holder that signs that watermark (sooner while a write holder's clock is wrong or faked,
    `threat-model.md` TM-40; later while forgetting is held back, 4.4, "What holds forgetting
    back"), and then notes it as any stale copy;
  - the peer, by the device ID its DeviceProof proved, has not had `MAX_PEER_NAMES` (1 048 576) of
    its records named in the current window of `PEER_NAMES_WINDOW` (30 days, by this device's wall
    clock; the count is kept with the per-peer state). Past it, the copies wait for the next window,
    with a log line;
  - this connection has verified fewer than `MAX_NOTE_VERIFICATIONS` (4 096) records for notes in
    the current window of `INDEX_RESYNC_INTERVAL` (10 s, by monotonic time): one budget per
    connection, shared by every folder open on it. Past it, the rest wait for the next window, with
    a log line. 4 096 verifications take about 0.18 s of one core (about 43
    µs each, TM-9), and the budget is refilled at most every `INDEX_RESYNC_INTERVAL` (10 s), so a
    connection costs at most about 1.8 % of one core in such checks, however many folders are open
    on it, on average: the window is fixed, so a peer can spend up to two windows' budget in a short
    burst across a
    window's boundary. The bound is per connection opened: a peer that reconnects starts a new
    connection, and with it a new budget,
    so what bounds the total is the rate of connections (a phase 1 connection limit);
  - its signature verifies (one verification per note; a forged record closes the connection with
    `VERIFICATION_FAILED`, as a forged record always does, 4.4 step 3).

  Notes are at most `MAX_STALE_KNOWN` (65 536) per folder, kept across connections in memory (not
  persisted: a restart forgets them, and a later round verifies those copies again), the oldest
  dropped first: they are the memory of records verified and not yet named. Each is named in the
  write holder's next write of that path or in the cleanup it issues at the end of a round (4.4,
  "Cleanup", cases (b) and (c)), whichever comes first, and goes once its record is named, or once
  the cleanup, judging it again, finds it no longer to name; a note dropped as the oldest costs only
  that a later round verifies the copy again, within that round's limit. The stated residual: the
  notes of a folder are shared by every connection and dropped oldest first, so a hostile peer with
  several connections and genuine
  old records can push an honest peer's notes out before they are named; that costs an honest sealed
  peer a slower cleanup, never a loss. Per-peer shares of the notes are a phase 1 follow-up. Read
  holders note nothing, since they cannot sign: a sealed peer that meets only read holders keeps its
  stale copies. The stated residual: a holder of any key that kept genuine old records can make
  write holders verify and name each of them once per life of the cleanup that names it, until a
  watermark expires that cleanup, at least a year (sooner while a write holder's clock is wrong or
  faked, `threat-model.md` TM-40), however often the file is written meanwhile (4.4, "Stale copies
  at a sealed peer, and their bound"), at most `MAX_PEER_NAMES` names a window for each device
  identity it connects under and at most `MAX_NOTE_VERIFICATIONS` verifications for notes per
  connection per `INDEX_RESYNC_INTERVAL`, whatever the number of folders; it can make up identities
  and connections, so what bounds the names is the folder's history, and what bounds the
  verifications is the number and rate of connections (TM-22).
- **Pushes.** From the moment a folder opens on a connection, a device pushes every
  record it comes to hold (4.4 step 6), tree deletes and cleanups included, to every connection
  where the folder is open except the one the record arrived on, in the order of its local sequence,
  at most `MAX_PAGE_RECORDS` records per push, each push's `through` the local sequence of its last
  record. A push that the send queue cannot take is dropped, and the sender then owes the receiver
  one empty push for the folder (one flag per folder per connection), which waits in order like a
  reply and is never dropped (3.1); it queues no other push for the folder on that connection before
  it. Records sent in a reconciliation (above) are pushes with `through` not set, built page by page
  as the queue takes them; the first that is dropped ends them, since the round that the empty push
  makes the receiver owe brings the rest. So one `RECORDS` reply, which a peer can give to any
  `ReconcileRequest`, costs its receiver memory for what the queue takes and one page more, not for
  a copy of the whole folder.
- **Cursors.** A side **counts** a peer's pushes from the end of a round of its own on the
  connection, unless an empty push from the peer arrived after that round began, and until the next
  empty push arrives; while it counts, a push with `through` set raises its cursor for the peer to
  that `through`, unless this side skipped a record of that push or of an earlier one since it began
  counting, which stops the counting until the next round, as an empty push does. This is sound
  because the peer pushes, in order and over an ordered stream, every record it comes to hold after
  the folder opened, other than those that came from this side, and sends an empty push in the place
  of any it dropped: when a push with `through` `s` arrives while the side counts, the side holds,
  or holds something that replaces or has expired, every record the peer held with a local sequence
  at most `s`. A record it judged replaced by a deletion that later expires is no longer replaced,
  and a deletion it ignored as expired by an `H` that later falls is expired no longer: the commit
  that expires the deletion, or lowers `H`, owes a round, as does, to come, one whose record with an
  entry in `given_up` drops the record it judged by (Round owed, below; toward a peer that
  reports the sealed tier, within `WATERMARK_INTERVAL`), which finds the record whatever the cursor
  says, since every round ends with the check of the digests. A push whose epoch is not the epoch of
  this side's cursor for the peer is not counted, stops the counting until the next round, and owes
  a round; a cursor that the peer's epoch does not match is no cursor, and that round reconciles.
- **Round owed.** Each side keeps one flag per folder per connection: it owes a
  round. The flag is set when an empty push arrives, when the folder's
  verification key arrives (3.5), when a round of its own ends not caught up
  (Rounds, above), when it is a write holder that issued a cleanup at the end of its round, so that
  the next round finds what that cleanup's paging, `MAX_STALE_KNOWN` or `MAX_PEER_NAMES` left over
  and ends at `EQUAL` once the cleanups have done their work, and, on every connection where the
  folder is open to a peer that reports the read or write tier (3.5), when a commit of its, at a
  read or write holder, raises `H` and expires a record, or lowers `H` (4.4, "Expiry by the
  watermark"): a version that the expired deletion replaced, which the peer offered and this side
  ignored as obsolete, is no longer replaced, and a deletion that the peer offered and this side
  ignored as expired is expired no longer, and the next round's check finds either, since the two
  sides' digests differ where the peer holds it. So does, to come, a commit at a read or write
  holder in which a record with an entry in `given_up` (4.4, "Giving up a version") drops one that
  accounts for a counter of the entry's device above its floor and up to its counter: a version that
  the dropped record covered, and this side ignored, may be replaced no longer. On a connection to a
  peer that reports the sealed tier, any such commit sets the flag at most once per
  `WATERMARK_INTERVAL`: the side keeps, per folder per such connection, the monotonic time at which
  one last set the flag there, and a change within `WATERMARK_INTERVAL` of it sets the
  flag once that interval has passed. A sealed peer judges by names alone, so what such a round
  mends arises only between read and write holders; toward a sealed peer the round names, in a
  case-(c) cleanup (4.4, "Cleanup"), the records the peer still holds that this side has expired,
  and brings any version it offered that this side ignored and such a commit has left live, each
  within about a day, while one such round a day bounds what case (c) costs (4.4, "How many"). Once
  no request of its own is outstanding for the folder, no round of its own is under way (a round
  under way runs to its end first, so that every round finishes however often the flag is set), and
  no sooner than `INDEX_RESYNC_INTERVAL` after the previous owed round began for the folder on the
  connection, a side whose flag is set clears it and starts a round. The flag is one bit, so any
  number of empty pushes owe one round, and one set while an owed round runs owes the next; nothing
  a peer dropped is ever left unasked for.
- **One request at a time.** At most one request, an `IndexRequest` or a `ReconcileRequest`, per
  folder is outstanding on a connection: the requester sends the next only after the current reply
  is complete, which is its last `IndexRecords` page (`more = false`), or a `ReconcileReply` that is
  `EQUAL` or `CHILDREN`, or a `RECORDS` reply's last page. A responder that receives a second
  request for a folder before it has queued the current reply's end closes with `PROTOCOL_ERROR`.
  Pushes (`request_id = 0`) are not requests and are unaffected. A responder serves a folder's
  `IndexRequest`s, and its `ReconcileRequest`s for the root, on one connection at most once per
  `INDEX_REQUEST_MIN_INTERVAL` (1 s), counted from when it began serving the previous one, and
  delays a later one until then, never refusing it; a `ReconcileRequest` for any other prefix it
  serves at once, since it costs at most 16 cached digests or the records of one subtree, and the
  requester waits for each reply before it sends the next. A fair share of upload per peer, across
  folders and against chunk requests, is a phase 1 engine item.
- **Reply deadline.** A requester closes with `TIMEOUT` when the reply to its outstanding request
  has brought nothing for `REPLY_PAGE_TIMEOUT` (10 min). The count starts when the request has left
  the requester's send queue (`Transport::unsent` has fallen past it, 3.1) and restarts on every
  `ReconcileReply` and every page of a reply to any of the requester's own requests on the
  connection, on a `ChunkReply` with `CHUNK_OK` to one of its own chunk requests (4.6), and on a
  push that brings at least one record this side then holds, since an honest reply may wait behind
  any of those in the peer's send queue (3.1). A `ChunkReply` with `CHUNK_BUSY` or
  `CHUNK_NOT_FOUND`, a Status, an empty push, a push of duplicates only and an `Unsupported` do not
  restart it. So a responder that sets `more = true` and never sends the last page, or answers only
  `CHUNK_BUSY`, or pushes only what the requester already holds, cannot hold the one outstanding
  request slot past the deadline; the next connection asks again. The stated residual: a responder
  that keeps delivering new records or chunks can delay its reply on that one connection; other
  connections recover. Every page of the reply restarts the count, whatever its records, and a page
  with `more = true` holds at least one (Pages, below), so the residual includes a responder that
  keeps sending pages of records the requester already holds: it holds the request slot on that
  connection for as long as it keeps sending such pages, and pays for each of them.
- **Pages.** The page limit of an `IndexRequest`'s reply is its `max_records` held between 64 and
  `MAX_PAGE_RECORDS` (4096): 0 or a value above 4096 means 4096, and a value below 64 means 64, so
  that no requester can pin a responder's processor with one-record pages; a `RECORDS` reply's limit
  is `MAX_PAGE_RECORDS`. The responder fills each page record by record in the order above and ends
  the page before a record when the page already holds one and the record would take it past the
  page limit, or would take the encoded `IndexRecords` frame past the requester's
  `max_message_size`. A page never holds more than the page limit, and never more than
  `MAX_PAGE_RECORDS`, the receiver's bound; every record fits a page on its own (section 2). A reply
  with nothing to send is one empty page with `more = false`; `more` is set on every page but the
  last. Since a page ends before a record only when it already holds one, a page with `more = true`
  holds at least one record: one without any is malformed.
- **Replies and pushes.** A **reply** is what a sender produces for a request it received on this
  connection: for an `IndexRequest`, its `IndexRecords` pages, up to and including the one with
  `more = false`; for a `ReconcileRequest`, its `ReconcileReply` and, after `RECORDS`, its pages. A
  **push** is an unsolicited `IndexRecords` with `request_id = 0` and `more = false`; it carries
  records the pusher came to hold, or records a reconciliation found the receiver lacking, and may
  arrive between two pages of a reply. An **empty push** says that the sender dropped pushes for the
  folder (3.1): the receiver stops counting pushes and owes a round (above). An `IndexRecords` push
  with `more = true` or `reset`, a reply page with `more = true` and no records, a page with `reset`
  and records, `more` or `through`, a page with `reset` in a reply to a `ReconcileRequest`, pages
  for a `ReconcileRequest` whose reply was not `RECORDS`, a `ReconcileReply` for an `IndexRequest`,
  and a page or reply whose `request_id` names no request outstanding on the connection, are
  malformed.
- **Why it converges.** Three statements, each short of records that arrive or are written
  meanwhile, which the pushes and the next round bring.
  - *Read and write holders.* Two read or write holders that each end a caught-up round with the
    other hold the same records, whatever each held before, in whatever order records arrived and
    whatever their clocks. (i) What a device holds never includes a record
    that another record it holds replaces (4.4 step 6), and whether a record is replaced, at any
    tier, is a function of the records the device holds and of nothing it remembers: no cleanup
    group acts once its `because` record is gone (4.4, "Cleanup"). (ii) A pass that runs to its end
    gives each side every record the other holds in every subtree where their digests differ: the
    `RECORDS` reply carries the responder's, and the requester pushes its own. (iii) A side that
    receives a record and does not hold it either holds something that replaces it, or has expired
    it by the greatest watermark it holds. In the first case the replacing
    record (a covering or naming record at the same file ID, a tree delete above it, or a cleanup
    together with its group's `because`), which by (i) the sender does not hold in full, lies in a
    subtree where their digests differ, so it reaches the sender in the same pass and drops the
    record there too, or is itself replaced there, by a record that reaches this side the same way.
    In the second, the cleanup that carries this side's greatest watermark, which the sender lacks
    since it holds the record, reaches the sender the same way and expires the record there too,
    since expiry depends on the records held and on nothing else (4.4, "Why it is safe" 14). So
    each pass that ends neither equal nor quiet either lowers the number of records the two hold
    between them or raises the number both hold, and neither can go on for ever: the passes end with
    equal roots, that is equal records. Since live records, expiry and heads are functions of the
    records held (4.4), the two then compute the same heads (TM-41). There is no exception: no side
    refuses a record for its clock. Between rounds, a rise of `H` can leave live again at one side a
    version that the other pushed and it ignored while it held the deletion that the rise expired,
    and a fall of `H` (a dishonest write holder's name, 4.4) can leave one side without a deletion
    that the other pushed and it ignored as expired; and, to come, a record with an entry in
    `given_up` can drop one that covered a version the entry keeps it from covering, and leave that
    version live again likewise; each owes a round (Round owed), which brings
    the record, at once toward a peer that reports the read or write tier, and within
    `WATERMARK_INTERVAL` toward one that reports the sealed tier, as a read or write holder may
    falsely do.
  - *A sealed peer and a write holder.* Let a write holder `W` end a caught-up round with a sealed
    peer `S`. (1) Everything `S` holds beyond `W`'s records reached `W` in the round and is replaced
    or forgotten at `W`. Either `W` holds a record or a cleanup group that
    applies that names it, which `S` lacks (with the group's `because`) and receives by
    reconciliation; or `W` holds a cleanup that names it in a group that no longer applies, and then
    it waits at `S` until `W` has forgotten that cleanup, when a watermark expires it (4.5, "Stale
    copies"); or `W` notes it, once its signature verifies, and names it in its
    cleanup at the round's end, `because` a record that replaces it, which `S` then holds or
    receives in the next round, or with `because` empty. In the first and last cases `S` drops it in
    that round or the next. A rise of `H` at `W` between rounds owes a round toward `S` at most
    once per `WATERMARK_INTERVAL` (Round owed): what `W` then forgets that `S` still holds waits at
    `S` at most about a day, for that round or one that comes sooner, at whose end `W` names it
    (case (c)). (2) Everything `W` holds that `S` lacks reached
    `S` in the round. `S`
    refuses it only while a record it holds names it, or a cleanup group it holds together with the
    group's `because`. `W` holds the named record, so `W` lacks that naming record, or lacks the
    cleanup or its `because`; whichever `W` lacks is one of `S`'s extra records, which (1) removes,
    and the next round then gives `S` the record it refused. A round at whose end `W` issued a
    cleanup owes another (Round owed), and each such round removes at least one of `S`'s extra
    records or gives it one it lacked, so the rounds end, and then `S` holds what `W` holds, short
    of stale copies waiting for `W` to forget the cleanup that named them: in random runs of a model
    of these rules with replays, tree deletes, pruning and expiry,
    within four rounds, and within two rounds of `W` forgetting such a cleanup (section 8, item 7,
    property (g)). A read holder and a sealed peer end caught up with the same result less the
    cleanups: the sealed peer keeps its stale copies, which cost one re-sending per round, until a
    write holder meets it. So a sealed peer converges with the read and write holders once a write
    holder has met it and the rounds its cleanups owe have run, and the copies that a held cleanup
    names in a group that no longer applies once that cleanup is forgotten. Until then it holds
    their records plus its stale copies, less any version that a replayed old deletion took from it
    (4.4, "Stale copies at a sealed peer"), and every record it dropped is one that a signed record
    or cleanup replaced or forgot (4.4, "Why it is safe" 11).
  - *Cost.* A round between two devices that already agree costs one `IndexRequest` reply and one
    root `ReconcileRequest` answered `EQUAL`; a reconciliation costs, per subtree that differs, one
    request at each level above it, about `log16(n / 64)`, and the records of the subtree.
  - *Across long separations.* Nothing in this exchange expires but per-peer state, whose loss costs
    one reconciliation; a device that returns after months reconciles subtree by subtree and sends
    and receives only what differs. Versions it wrote meanwhile are concurrent with what others
    wrote and become heads beside theirs, never lost; versions others replaced meanwhile are covered
    and dropped, or, past 32 writers on one path or once a watermark forgot the deletion that
    replaced them, kept as heads (4.4, "Why it is safe", 5, 7 and 14). A device whose clock is
    wrong, by any amount, syncs like any other: at most it signs a watermark early, every deletion
    in the folder at once if it is a write holder whose clock jumped a year or more ahead, or dates
    its deletions below one, and the files those deletions replaced come back (4.4, "A wrong clock,
    or a faked one").
  - *Through sealed peers.* A sealed peer holds and digests records by their fingerprints and
    judges them by names alone. It can withhold records from a device that meets no one else, and it
    can offer stale copies and old versions whose deletion has been forgotten; it cannot make two
    read or write holders that exchange with each other disagree, nor make a read or write holder
    drop a version, since every drop needs a signed record or cleanup (TM-17, TM-41). By replaying a
    genuine old deletion it can take a version that came back after that deletion was forgotten from
    another sealed peer, until a write holder meets that peer (4.4).
  - *Against junk.* A forged record or cleanup closes the connection before it drops anything (4.4
    step 5), and so does one a write holder verifies before noting it as a stale copy (step 3); a
    record outside the subtree a `RECORDS` reply was for closes it as a sender violation. A peer
    that offers genuine old records makes a write holder verify and name each once per life of the
    cleanup that names it, and at most `MAX_PEER_NAMES` a window (Stale copies, above). A peer that
    lies about its digests or withholds records can keep a round with itself from ending equal, and
    so make its partner owe rounds at `INDEX_RESYNC_INTERVAL` when it hands it new records; it
    cannot make two honest devices that exchange disagree, nor grow any per-connection table past
    its bound (section 5, TM-22).
- **Durability before transmission.** A writer commits a new record, its local sequence number and
  its high-water mark to its own index before any peer may receive the record, so a crash can never
  make it reuse a counter; a peer forwards only records it has itself verified and committed, opaque
  ones (4.4 step 7) included. A device that comes to hold a record under its own device ID with a
  counter above its high-water mark (`counter > hw`: it was restored from a backup of its index, its
  store lost or corrupted records of its own at rest, or another device writes under its ID) has its
  high-water mark raised to it by 4.4 step 6, draws a new index epoch, and raises an informational
  issue that names no one, which the engine words as a hint that the device was restored or cloned
  and that a cloned disk image must not run beside the device it was cloned from (`keys.md` §8.1).
  Its edits cover the bases on its disk, which makes a conflict rather than a silent loss when
  others hold later versions (4.4, "Why it is safe" 9), short of the residual 8d there.
- Status is sent every `STATUS_INTERVAL` (30 s, through the clock trait) and on change, for open
  folders only; a change in `chunks_stored` alone sends at most one Status per second per folder per
  connection. It is advisory and never changes what a peer will accept. A Status that the send queue
  cannot take (3.1) is skipped rather than queued behind other frames; the next is due within
  `STATUS_INTERVAL`.
- **Device name.** A device's self-chosen name travels only in Status, so only after a folder has
  opened on the connection (both ProofResults ACCEPTED): the first Status a side sends after its
  first open carries `device_name`, later ones carry it only when it changes, and the receiver shows
  the latest as reported, never proven. It is not in Hello (field 2 there is reserved), which any
  peer that completes the transport handshake reads, nor in the folder proof, so that only a peer
  that has opened a folder with the device learns its name. A name that breaks the grammar makes the
  Status malformed (`Close(PROTOCOL_ERROR)`). Deviation from the plan ("Capabilities": "The Hello
  message carries the device's ID and name"): the name moved from Hello to the first Status after a
  folder opens.

### 4.6 Chunks

```proto
message ChunkRequest {
  bytes folder_id   = 1;
  bytes cipher_hash = 2;   // 32; absent or any other size is malformed
}

message ChunkReply {
  bytes  folder_id   = 1;
  bytes  cipher_hash = 2;   // 32, as requested
  uint32 status      = 3;   // ChunkStatus
  bytes  data        = 4;   // the stored blob (nonce || ciphertext), present iff status = CHUNK_OK; <= 4 325 416 bytes, the largest stored chunk (keys.md §3.2), which an honest holder never exceeds: longer is malformed
}

enum ChunkStatus { CHUNK_UNSPECIFIED = 0; CHUNK_OK = 1; CHUNK_NOT_FOUND = 2; CHUNK_BUSY = 3; }
```

- The chunk is sent exactly as stored; it is ciphertext, so no wire compression is applied or
  negotiated. The compression that was applied before encryption is inside the ciphertext
  (`keys.md` §3.2): a reader decodes every code its release implements and treats any other as a
  writer fault, and a writer uses only codes that every supported release of major 1 reads. Hello's
  `compressions` list says what a device can decode; it is negotiated per connection
  and governs nothing a writer stores. Deviation from the plan (steps 6 and 7: "chunk request naming
  the compressions A can decode; chunk reply with the compression used or none"): ciphertext does
  not compress, so compression is chosen at write time and the reply carries the stored bytes
  verbatim.
- **Who may ask.** Any peer with the folder open may request any `cipher_hash`,
  whatever tier it reports: a sealed peer fetches ciphertext to hold and serve. A device **holds a
  chunk for the folder** when it has the stored blob and holds a record of the folder that names its
  `cipher_hash`, or, to come, when it keeps the content of a version it lost (4.7 item 9), as a blob
  or in a file of its archive, whose bytes it checks and seals again before it sends them. The
  holder sends the chunk when it holds it for the folder and answers `CHUNK_NOT_FOUND` otherwise;
  `CHUNK_NOT_FOUND` is an ordinary answer and never closes the connection. Requests are bounded only
  by the in-flight limit: the requester keeps at most the holder's `max_requests_in_flight` requests
  outstanding on a connection, a value above `MAX_REQUESTS_IN_FLIGHT` (1 024, section 2) taken as
  that, and a holder that receives more than it advertised closes with `PROTOCOL_ERROR`.
- **Busy.** A holder answers `CHUNK_BUSY` exactly when its unsent bytes on the connection (3.1),
  counting the frames it holds back until the transport has room for them, are at least
  `MAX_SEND_QUEUE / 2` (64 MiB) as it dispatches the request; otherwise it queues the request,
  which holds only the hash until the chunk is read from storage, as it is sent, and then waits for
  room like any frame. (The fair share of upload, a phase 1 engine item, may add a second condition,
  stated with it.) After a `CHUNK_BUSY` the requester sends no chunk request on that connection
  until `CHUNK_BUSY_BACKOFF` has passed: 1 s at first; a `CHUNK_BUSY` for a request sent after the
  current backoff ended doubles it, up to 64 s, while busy answers to requests sent before then do
  not; a `CHUNK_OK` sets it back to 1 s; all through the clock trait. It is one timer per
  connection, since the holder's queue is per connection, and the requester may ask other peers
  meanwhile.
- **Passes** (no state per hash). A requester asks a peer for a folder's chunks in **passes**: in
  ascending `cipher_hash` order over the chunks it still lacks, keeping only its position, the last
  hash it asked that peer for; a pass ends when no lacking hash lies above the position. A
  `CHUNK_NOT_FOUND` does not pause the pass, which goes on with the next hash, and the requester
  asks other peers that have the folder open for the missing chunk. After a pass that got no
  `CHUNK_NOT_FOUND`, the next pass to that peer starts whenever the requester lacks chunks again.
  After a pass that got any, the next pass to that peer for the folder starts only once a trigger
  has fired, a Status from the peer showing a `chunks_stored` greater than in its last Status before
  the latest `CHUNK_NOT_FOUND`, a completed round with that peer, or a freed hash, after a pass that
  skipped a hash for another connection's request or turn (below, "Several connections"), and no
  sooner than 1 s (`CHUNK_BUSY_BACKOFF`'s minimum) after the latest `CHUNK_NOT_FOUND`. The requester
  acts on the triggers that fired in two windows, each at most once per `STATUS_INTERVAL`: when a
  freed hash has fired, in a window of its own while that is open, whatever else fired; otherwise in
  the first, the only one a Status or a completed round uses; so a waiting pass restarts at most
  twice per `STATUS_INTERVAL`. A trigger that comes while every window it may use is spent is
  deferred, by one pending bit, and acted on, on the peer's latest `chunks_stored`, when the first
  of them ends, never dropped. Per folder per connection the state is fixed, whatever the number of
  hashes: the pass's position and whether it got a `CHUNK_NOT_FOUND`, or, while it waits, when it
  may start once a trigger has fired; the peer's latest `chunks_stored`, and its value at the latest
  `CHUNK_NOT_FOUND`, with that answer's time; when a trigger was last acted on in each window, and
  the pending bit; one bit each for a completed round and a freed hash since that answer; and one
  for a hash the latest pass skipped.
  Status comes at least every `STATUS_INTERVAL` (4.5), so a peer that fetches a chunk it lacked is
  asked again within about twice that.
- **Several connections** (the requester's own rule; nothing on the wire). A hash asked of one
  connection is asked of no other until every connection still holding the request was asked at
  least the chunk patience ago, twice `STATUS_INTERVAL` (60 s), or a chunk for it arrived, whether
  or not that chunk left the hash lacking; a `CHUNK_NOT_FOUND`, a `CHUNK_BUSY` or the end of a
  connection ends only that connection's request, and a late chunk is dropped. A hash free again
  goes round the connections that may ask now (room in flight, no backoff, the pass not waiting) in
  the order the requester made them, starting after the connection asked last for it: one made
  since the round began, or asked already in it, waits for the next round, and one that cannot ask
  when its turn comes (its room full, backing off, or its pass, past the hash, waiting without
  having skipped one as below) is passed over. The requester keeps that place (the connection asked
  last, and where the round ends) for each hash it still lacks once the hash's requests have ended,
  until the hash is stored or no longer wanted. A connection whose pass waits, with room in flight
  and no backoff, and whose latest pass, from its first request on, skipped a hash the requester
  lacked for another connection's request or turn (not its own; the hashes passed over while looking
  for a pass's first request count for that pass), counts in line with those that may ask. When it
  stands first for a free hash the requester lacks, and another connection was asked for that hash
  last, the hash is kept for it, as many such hashes, in hash order, as it may send requests once
  its trigger acts: its peer's `max_requests_in_flight`, at most `MAX_REQUESTS_IN_FLIGHT`, less
  its requests outstanding and the hashes kept for it already; the rest go on to the next in line,
  as past a connection whose room is full. For a hash kept for it, the requester gives it the
  freed-hash trigger (above), again whenever it runs the passes while the hash is kept (a
  `CHUNK_NOT_FOUND` spends every trigger fired before it), and asks no other connection for the hash
  until this one asks for it, its connection ends, or `STATUS_INTERVAL` and 1 s (31 s, the hold)
  have passed, when its turn ends. The trigger acts at once, and the pass starts then or 1 s after
  the connection's latest `CHUNK_NOT_FOUND`, unless both windows it may use are spent (above); the
  hold covers that case and a peer that keeps its own trigger from acting. The requester looks for
  such hashes before, between and after its runs of the passes, which run again until the
  connections that may ask and those that wait stay the same. A request for a hash kept for the
  connection counts its patience from when the hash was kept, so that a turn lasts at most the
  patience. So a peer that holds a request and never answers, refuses it or disconnects delays the
  hash by its turn, and cannot keep it from a peer that holds it, whether that peer's pass waits or
  has filled its room, short of the residuals threat model TM-22 states.
- **The last ask** (to come; the requester's own rule; nothing on the wire). Passes may not reach a
  chunk for days in a large download, and one that waits is not started by a new record. So before a
  device gives versions up by itself (4.4), it asks for them outside the passes, one ask for each
  path: for each version to be given up there, the first chunk it lacks, in `cipher_hash` order, of
  every connection the folder is open on, those opened meanwhile included. Such a request goes ahead
  of the connection's pass, as soon as there is room in flight and no backoff; it is asked again
  after a `CHUNK_BUSY`; it changes no pass's position or state; and other connections' requests for
  the hash, and hashes kept, do not hold it back. A connection has one request for a hash
  outstanding at most: one already sent by a pass, or by another path's ask, serves the ask too, and
  a pass skips a hash that an ask has outstanding there. The ask ends when every connection now open
  has answered `CHUNK_NOT_FOUND` for each version, and at the latest `GIVE_UP_WAIT` (1 h) after it
  began, whatever connection opened since. Later asks wait for a connection that let one run out so
  only for twice the chunk patience (120 s, longer than any backoff), until it sends a chunk this
  device lacked. So a silent peer delays a long queue of saves by an hour once for each connection
  it makes, and for each such chunk it sends, and one that was only busy can still send what it has.
  A chunk that arrives for one of its versions ends it with nothing given up, since `GIVE_UP_DELAY`
  then runs again; so does the last open connection's end. A folder asks for at most `MAX_LAST_ASK`
  (64) versions at a time, the save that has waited longest first.
- On receipt the requester first checks that `data` is at most 4 325 416 bytes (longer is
  **malformed**, before any hash is computed), then `H("licketysync/v1/hash/chunk", data) = cipher_hash`.
  A mismatch is **forged** (section 5): the sender delivered bytes that are not the chunk it named.
  With the hash correct, the sender delivered exactly what the writer stored, so every later failure
  is a **writer fault** and leaves the connection open: `len(data) ≠ stored_len` in the record that
  names the hash, a seal that will not open, bad padding, a compression code this release does not
  implement, a decompression that overruns the bound or yields nothing, or a `plain_hash` mismatch;
  the chunk is marked corrupt under Issues for that record, naming the record (and its path, which a
  read holder knows), never a device. When several records name one `cipher_hash` (deduplication),
  each is judged on its own: a record whose `stored_len`, seal, padding or `plain_hash` the chunk
  fails is a writer fault of that record and the chunk is corrupt for that record only; a record it
  satisfies stays good.
- A `ChunkReply` for a hash the receiver has no request outstanding for on the connection is
  unsolicited: `Close(PROTOCOL_ERROR)`.

### 4.7 What the engine needs

What 4.4 to 4.6 ask of the engine, answered one question at a time for its index-sync boundary
(`crates/engine/src/sync/`). Where this section names a type or key, it describes what is needed,
not the only way to build it.

1. **Latest-only storage.** One change, a record this device writes or accepts (or a batch of them,
   4.4 "The writer's rule"), is one commit: the record held (`e/r/<f>/<record hash>`, its envelope
   as received, with its local sequence number), every record it drops removed, the bases that
   change (4.4, "Bases"), the folder's metadata (high-water mark, next local sequence number, index
   epoch), any cleanup written with it, and the chunks it leaves unnamed added to a pending-free
   list, all staged together; nothing that carries the record is sent before that commit (4.5,
   "Durability before transmission"). Removing what a record covers is never staged without the
   record that covers it. A store that cannot stage atomically writes, in this order, the record,
   then the next local sequence number, the high-water mark and the base slots, then the removals;
   the next open drops whatever a stored record covers and numbers on from the greatest stored local
   sequence number, whatever the stored metadata says (4.4, "Opening a folder"). The order
   guarantees that a base never points at a removed record, since the removals come last. A crash
   between the record and the metadata leaves the record stored and the path's base slot as it was,
   so the next scan can find the file on disk different from its base and write a spurious head with
   the same content, which as identical content makes no conflict copy. Such a store is reopened,
   its records checked as at open, before its folder resumes after a store failure, since the failed
   commit may have stopped between those writes. The file on disk that a change replaces or removes
   stays in place, and its record stays a base, until the commit that applies the new content has
   succeeded; a key holder moves the old file to the archive from its disk as it does so, since the
   archive holds files, not chunks (TM-35). **Chunks.** A device keeps a chunk while a record it
   holds, or a listed loss whose content it keeps (item 9), names its `cipher_hash` (4.6). The index
   counts, per `cipher_hash`, the held records that name it, and
   reports with each change the hashes whose count fell to zero. The engine puts those on a durable
   pending-free list in the same commit, and frees them at the end of the next round on any
   connection where the folder is open, or, when no connection is open, once a minute: each hash
   whose count is still zero then, and that neither such a loss nor a put-back under way (item 9)
   names, is deleted, blob and marker, and one whose count rose again stays
   (a record dropped early in a round can be named again by one later in it, and its chunk
   need not travel twice). The list holds at most the chunks of the records dropped since the last
   free, and an open finishes whatever it lists before the folder syncs. A chunk request that
   arrives after the free is answered `CHUNK_NOT_FOUND`, and a download of a version that was
   dropped is abandoned.
2. **The exchange shape.** Paged replies, per-page judgements and reply deadlines stay: an
   `IndexRequest`'s reply and a `RECORDS` reply are `IndexRecords` pages, judged record by record,
   stopping at the first refusal that closes; `REPLY_PAGE_TIMEOUT` counts `ReconcileReply`s and
   pages alike (4.5). The judgements are now: duplicate, expired and obsolete (ignored unverified; a
   write holder notes an obsolete or expired record from a peer, after verifying it, unless it is
   noted already or something it holds names it, 4.5 "Stale copies"); held (with the records it
   dropped, those a watermark it carries expired among them, and the chunk hashes left
   unnamed); held opaque (an issue names the record); dropped at once because a tree delete covers
   it (step 8, noted as a stale copy); the forged and malformed closes; and store failure. There are
   no gaps, marks or listed requests, and no record is held back to land later: latest only decides
   every record when it arrives. What waits is a cleanup group whose `because` record has not
   arrived, held with its cleanup (4.4, "Cleanup").
3. **Requests.** The cursor is per folder per peer device: the peer's epoch and local sequence
   number, persisted with when the two last ended a round (4.5, "Per-peer state"). An `IndexRequest`
   carries them; its reply lists every record the peer holds with a greater local sequence number,
   in ascending local sequence. A page ends before a record when it already holds one and the record
   would pass the page limit or the requester's `max_message_size`; each page's `through` is its
   last record's local sequence number, and the last page's the responder's local sequence number
   when it began serving. The responder builds pages lazily from its committed state, keeping only
   the request's starting point and the last number sent; a record dropped meanwhile is skipped, and
   one held meanwhile has a greater number and goes by push. A `RECORDS` reply pages the subtree's
   records in ascending key order, the key of 4.5 "Set digests" (path tag then record hash), keeping
   only the last key sent, and its pages carry no `through`.
4. **Rounds.** A round ends with the root check (4.5, "Rounds"), caught up or not in the one sense
   4.5 gives the words: at `EQUAL`, or after a quiet pass, which ran to its end, skipped no record
   and brought this side no record it then held. A round that ends otherwise, or one at whose end
   this side issued a cleanup, owes another, as does a commit that raises `H` and expires a record
   or lowers `H`, or, to come, drops a record for one with an entry in `given_up` (toward a peer
   that reports the sealed tier, at most once per `WATERMARK_INTERVAL`; 4.5, "Round owed"), and a
   round that skipped a record (the folder paused,
   or a store failure) moves no cursor and has no quiet pass, so that the engine can treat a reply
   whose records it skipped as void. The protocol crate's `RoundCompleted` carries which; "a round
   completed on every connection" becomes "the last round on every connection where the folder is
   open is caught up". No round of a folder paused for a store failure starts; resuming owes a round
   on every such connection, as today; and while the store refuses, the side stops counting that
   folder's pushes on every connection (as after an empty push), so no cursor passes a record that
   was refused, and the owed round's `IndexRequest` asks for it again.
5. **Sealed holders.** A sealed holder fetches and keeps the chunks of every record it holds by the
   sealed-peer rule (4.4): every record that no record it holds at its file ID names and no held
   cleanup names in a group that applies. It cannot tell a tombstone from an empty file, so a record
   with no chunks simply costs no chunks. A stale copy is fetched and kept like a live version until
   a write holder names it, and then its chunks are freed with it; a cleanup frees, when item 9
   says, the chunks of every record it names that no other held record names. Key holders fetch the
   same set: the chunks of every live record they hold, every head of a conflict included, and of
   opaque records too, which they keep so that they can serve them to a release that reads them, and
   whose chunks they can check only against the ciphertext hash and `stored_len`, since their
   plaintext hashes are not to be trusted (selective sync, in a later version, chooses among this
   set). The chunks of a version set aside stay in this set, but not in a key holder's
   `bytes_needed` (4.4, "Giving up a version").
6. **Writing.**
   - *Bases.* The engine names a path's bases to the index (4.4, "Bases"): the record it applies
     when it puts a version's content in place or removes the path, each conflict copy's record when
     it writes the copy's content beside the path, and the record the index writes from the disk.
     The index keeps a base it has dropped from the live set until the engine names a newer one.
     When the engine moves a path's file and conflict copies to the archive because the path's live
     records are all opaque, it tells the index so, and the index keeps those bases as the path's
     archived versions until a write covers them, an applied record covers or names them or an
     applied tree delete covers them, or the same record is held again or becomes a base again (4.4,
     "A path with no heads").
     Before the engine applies a record from a peer to a path, it compares the disk with that path's
     base and, if the person changed the file meanwhile, writes that change first; the record from
     the peer and the new write are then concurrent, a conflict, never one over the other.
   - *What was seen of each file.* Beside each base whose version is live, the engine keeps, in the
     same commit, an entry of the file it is for: the stamp by which the disk names the state the
     file was in when it was known to hold that version, and whether something hid it since. While
     the disk gives that stamp the file is not read again, after a restart either. A path that a
     symbolic link or another thing no record can hold took, or that is beneath one, is hidden until
     the disk shows a file or directory there again. If it shows nothing there instead, nobody is
     known to have deleted it: the version is put back, for its owner alone (file mode 0600,
     directory 0700; on Windows a list for this user alone, TM-35) since the permissions it had are
     not known, no tombstone is written for it, and no tree delete that would cover it. A file put
     where a hidden directory was replaces it, with what was beneath. An entry that is missing or
     cannot be read counts as hidden, and so does every entry once a folder that held records has
     waited for its verification key (3.5), after a restart too, since what was hidden meanwhile was
     not kept. No stamp is believed after a start that finds another boot of
     the system than the one the engine last ran in, if it did not stop in order, or that cannot
     tell; nor after the folder's drive went away while in use: a file being saved as the power
     failed can have new content under its old stamp, so each is read once more. The entries are the
     device's own and never sent.
   - *What is gone.* One scan misses a file that is moved while it runs, and a program that saves a
     file can leave its path empty for a moment. So the engine writes a deletion found on the disk
     only once two listings in a row missed the path, both begun after its base was committed and
     the second at least 2 s after the first ended, and a look then finds nothing there. A path
     that a listing could not see is not missed by it, and anything found at the path or beneath it
     in between starts the count again; so does a version the engine is about to put there. A later
     version that arrives with the content of the missing file, once the engine knows that the file is
     missing, is not on the disk for that: the deletion does not cover it. It does cover a concurrent
     one that is a twin (4.4, "Bases"), a stated residual: the other device's file then goes to its
     archive. What proves a directory gone, or a file in its place, proves it of everything beneath. A
     watcher's or scanner's word that a file is gone is only a hint to look for it. After a start, and
     once a folder that was gone is back, the engine lists the whole folder.
   - *The current version.* The engine does not build vectors: it hands the index a change found on
     the disk and the index builds the vector from `S`, the path's bases, their twins (the heads
     of a base's content, concurrent with it and, at the path, after it in display order, never the
     first head) and its archived versions, never from records it holds whose content is not on the
     disk, nor from a later
     version of a base or one the engine has yet to put at the path (4.4, "Bases", "The vector and
     names of a new record"; "Why it is safe" 9). What the engine still
     needs of the current version, for a rename's content, is the base at the path (`Current`:
     kind, size, chunks, plaintext hashes). An edit, a delete (a tombstone) and a write that
     resolves a conflict are one change, a put at the path; a rename is a put at the new path, then
     a tombstone at the old, two records in that order and one commit; a copy is a put.
   - *The counter.* A written record's counter is the next counter, `max(hw + 1, min(clock_us,
     CLOCK_FLOOR_MAX))`, from the folder's high-water mark and the clock trait, and the records of
     one commit take consecutive counters from one reading of the clock, in the order of 4.4 "The
     writer's rule" (versions, tree deletes, tombstones, cleanups, each kind by ascending path tag);
     the new `hw` is staged in the records' own commit, and so is every rise that an accepted record
     brings. A record whose commit failed was never sent, so its counter being used again harms no
     one. At open, the stored mark is checked as 4.4 "Opening a folder" says.
   - *Conflicts.* A path's heads are its applied live records in display order; the views list them
     by record hash, the first sitting at the path and every other head whose content differs being
     a conflict copy (4.4), and `read_file` reads any head by its record hash, as today; opaque live
     records come last, by record hash, marked as an update this release cannot read; a path with
     only such records has no heads, and the engine moves its file, and each conflict copy that is
     still a base of the path rather than a version at its own path, to the archive, keeps each
     there until a record it reads covers or names its version or that version is a base again, a
     head that does not cover it leaving it there, and raises the warning while it does (4.4, "A
     path with no heads"). A write over a conflict first writes each conflict copy on the disk as a
     version at its own path, in the same commit, so that it becomes an ordinary live file the
     person deletes when they no longer want it (4.4, "What becomes of a conflict copy"). The state
     digest the simulator compares becomes the root set digest (4.5), equal on every tier for equal
     records, followed, for a key holder, by each path's heads by hash in display order.
   - *Tree deletes.* A directory found gone (as "What is gone" says), with everything beneath it,
     gets one tree delete, unless that would cover a live
     version whose content is not on the disk, or, to come, a base or live record there has an entry
     in `given_up`: then a tombstone at the directory, and what is gone beneath it path by path
     (4.4, "A tree delete"). The tree delete has as its vector the join of
     the bases
     beneath it, their twins and the archived versions there, its names the first 32 of those at the
     directory's own path (4.4, "The vector and names of a new record"); the index then writes a
     tombstone for each base or twin beneath it that the pruned vector leaves uncovered (an archived
     version left uncovered gets none, a stated residual, 4.4 "A tree delete"), and the
     cleanup that names, `because` the tree delete, every record beneath it that it covers, paged by
     `MAX_CLEANUP_ENTRIES` and `MAX_CLEANUP_GROUPS`, all in one commit. Files that vanished from a
     directory that remains get a tombstone each. A directory renamed with what it holds is a put
     at every new path, then the old directory's deletion, as above. A tree delete
     received makes the engine move to the archive every file beneath it that has no live version
     left, and remove each directory beneath it with no applied live record left beneath it (a
     record this release cannot read keeps no directory, 4.4 "A path with no heads"); a file that a
     tree delete did not cover stays, with the directories it needs.
   - *Names and cleanups.* The index fills a record's `replaces` (`S`, its bases, their twins and
     its archived versions, then the shared writer faults held at the path, then the stale copies
     noted for that path, the
     faults that do not fit going into a cleanup in the same commit) and writes the cleanups of 4.4
     "Cleanup" (with tree deletes, and at the end of each round for the stale copies and forgotten
     records noted, 4.5); the engine only commits and pushes them. Sealed holders and read holders
     write neither.
   - *The watermark.* On a read or write holder, the index keeps its held tombstones, tree deletes
     and cleanups ordered by counter (4.4, "Finding what expires"), and tells the engine when a
     commit raised `H` and expired a record, or lowered `H`, or, to come, dropped a record for one
     with an entry in `given_up` (4.5, "Round owed"), so that the engine owes a round on every
     connection where the folder is open, toward a peer that reports the sealed tier at most once
     per `WATERMARK_INTERVAL` (4.5, "Round owed").
     On a write holder, each entry also keeps the
     record's arrival, from the clock reading the engine hands the index with each commit, as it
     hands the clock for counters, and the index keeps the wall-clock reading of the last watermark
     it signed with the folder's metadata, the engine the monotonic reading of one signed since the
     folder opened, on the monotonic clock that counts time asleep (4.4). That clock is not
     `std::time::Instant` on Linux (`CLOCK_MONOTONIC`) or macOS (`CLOCK_UPTIME_RAW`), which stop
     while the device sleeps, so phase 1 reads it through a platform dependency that enters by a
     reviewed change (`threat-model.md` TM-8), or through a platform-FFI crate under TM-7's
     exception. When the folder opens, once the open is done, when the device resumes from sleep,
     and at least once per `WATERMARK_CHECK_INTERVAL` of monotonic time while it stays open, the
     engine asks the index to check, handing it the wall clock's reading and, when it signed since
     the folder opened, the monotonic time since then: last in a commit that writes no other cleanup
     (one that does makes
     no check, which waits for a commit of its own, made at once), the index computes the candidate
     and, when it is above the greatest watermark held, passes a tombstone, tree delete or cleanup
     with a `because`, and the interval since the last signing has passed (counted as 4.4 says),
     writes a cleanup with no group that carries it; the engine commits it and pushes it like any
     record (4.4, "When a write holder signs one"). The index fills every cleanup's
     `forget_before` with the greatest watermark it holds, or the one being signed. No
     Hello carries a clock, no peer or record is refused for one, and no folder is kept closed for
     one. Wherever a key holder's views show when a version was written, they show its `written_at`,
     never its counter.
7. **Informational issues.** "Still waiting" is gone: no index record waits for another; only a
   cleanup group waits for its `because` record, held with its cleanup (4.4, "Cleanup"), and that
   raises no issue. "Own sequence ahead" becomes "own counter ahead": a record under this device's
   own ID with a counter above its high-water mark (`counter > hw`) raises the mark to it, draws a
   new epoch, and raises the same informational issue, worded as a hint that the device was restored
   or cloned (4.5). The engine raises no fast-clock issue: no rule measures a counter against a
   clock (4.4, "A fast clock carries forward").
8. **The open-time report.** Every stored record, every base kept only as a base and every archived
   version is still verified at open (step 1 and the signature, at every tier, across the
   processor's cores). The
   report gives the record hashes dropped (ascending, each once), the count of undecodable entries a
   phase 1 store found, and whether the stored high-water mark was corrupt; there is no longer a
   list of records held back, since none are, and no folder is kept closed for its clock (4.4,
   "Opening a folder"). Records that another stored record covers, and tombstones, tree deletes and
   cleanups that the greatest watermark held has expired, are dropped at open without a report. An
   open that dropped anything draws a new index epoch, once.
9. **Large changes** (to come, TM-35). Nothing is held back and nobody is asked: a deletion or a
   rewrite is written, sent and applied like any other change, however many there are, once item 6
   has shown that it is one. Instead each device whose archive is on keeps what was lost, and
   every device says so when it was much, and offers to put it back. The rule is the same for
   changes found on this device's disk and for those from peers, and each device applies it to
   itself; nothing of it is sent.
   - *Losses.* A device **loses** a version when a commit drops the record of a file whose content
     was all here, for a deletion, a tree delete or another version. The store lists the loss in
     that commit: the dropped record as signed, the record that took its place, when, how long the
     content had been here, and where the file is in the archive.
   - *What counts.* A loss **counts** if its content had been in the folder here for `LARGE_WINDOW`
     (1 hour) or more, by the device's saved wall-clock times; a time that the clock contradicts is
     long ago, and content that was put back is as old as it was before. An empty file, a directory
     and a version whose content the next one at its path has too do not count.
   - *Moves.* A version with the same chunks that came to another path within the hour, before or
     after, excuses one loss, which then does not count, and takes over the age of its content. An
     empty file excuses none. The excuse ends if, within the hour,
     that version is itself lost, or dropped before its content came, unless another move excuses it
     in turn. Then the loss at the old path counts, from when it happened, and the one at the new
     path neither counts nor is taken in by a large change: so moving first and spoiling then is
     counted, once, and is put back at the old path. After the hour the loss at the new path counts,
     with the age it took over.
   - *What is large.* A change is **large** once the losses counted within `LARGE_WINDOW` number
     more than `min(⌈20 % of n⌉, 1 000)`, `n` being the folder's live files and those counted, and
     `n` is at least 10; for this number, not for what is kept, a path counts once an hour. It is
     also large, whatever `n` and whether they count or not, once losses leave the folder with no
     live file. The change takes in
     every loss of that hour that no move excuses, counted or not, and goes on until the count is at
     or below the threshold again; the next to pass it is another change. Of later losses it takes
     in only the first at each path that has none in it yet.
   - *What is kept, and how long.* A loss that a large change took in stays listed for `LARGE_KEEP`
     (30 days), or for the archive's days if they are more; another that counts for the archive's
     days (a setting of every device, sealed ones included, 30 by default); and one that does not
     count for `LARGE_WINDOW`. Its content is kept as long, unless the archive is off. A read or
     write holder has it as a file in its archive, which takes every file that a change from a peer
     replaces or deletes and keeps each for its days whether it counts or not. A sealed peer keeps
     the chunks. It counts as above, by the chunks each record names, and learns no path; a record
     that reached it after the one it was dropped for was a stale copy, and is no loss. When a
     listed loss goes, its chunks go on the pending-free list in the same commit (item 1). Where the
     change was made the old content is usually gone, and the list alone is kept.
   - *Where the archive is off* (its days are 0) a device keeps no content of what it loses, in a
     large change either: the file is deleted, or a sealed peer's chunks freed, as item 1 says. It
     lists every loss that counts for `LARGE_KEEP` all the same, without content, and tells of a
     large change, so that the files can be put back from a device that kept them. **If none did,
     they are gone**: an accidental mass deletion cannot be undone there. The notice says that this
     device keeps none, and every place that offers the setting says what 0 means. What nobody else
     may have goes to the archive even so, and stays 30 days: a file whose bytes, read right before,
     are not those of the record it is lost with (an edit that nobody saw), one that cannot be
     read or that a program is writing, one that a crash or an error left held, and one that an
     ignore rule covers. (The copies of 4.4 go when their keep ends.) Turning the archive off
     applies to what is lost from then on: what is kept already keeps the days it had, unless the
     person deletes it.
   - *How the time runs.* The hour has passed when the clock says so and the device has also run
     that long since. A day is counted when the clock shows a new date and the device has run for an
     hour since the last one counted. So one jump of the clock takes a day at most, and a month
     switched off as well. No limit on the archive's size, no newer change and no full disk ends the
     keep of a large change: a full disk stops what arrives (an issue says so), and only the person
     deletes kept files early, on each device for itself.
   - *The notice.* Each large change is shown for as long as it is kept, on every device that lost
     files by it. The person is told of it once, at the end of the round or 10 seconds after the
     last change outside one, so that a move's new path is known: how many files were deleted and
     how many changed, when it began, whether here or on other devices, never on which (`keys.md`
     §5.3), that it came while this device was away if it did, and until when they are kept.
     Dismissing it, or switching the notices of a folder off, leaves it shown and kept.
   - *Putting back* makes files what they were before one large change, all of its paths or chosen
     ones; any other listed loss can be put back in the same way by itself. Any write holder that
     lists it can do it. Of a path's losses in the change it takes the oldest that counted, or else
     the oldest, and the person can choose another. It **gets the content first and writes then**:
     from its archive, its store or another file of the folder, else from its peers, as chunks it
     lacks (4.6). The dropped record's signature and the content's hashes are checked. Only with all
     of it does it look at the path again, and it writes only if the path is as large changes left
     it: it has no live version, or one head, which is the version that took the place of a loss
     there while this change or a later one went on, or has the same content; and the disk shows
     that, or, where its content has not arrived, what was there before. The record is then an
     ordinary one of this device with the old content, time and mode, whose `S` (4.4) holds also the
     head it replaces when that has not reached the disk: here alone a write covers content that
     nobody here has seen, because the person asked for that. A path that **changed otherwise** is
     left as it is and named in the result, and is put back only if the person then asks for it,
     alone or with all such paths; a conflict is settled first, and a file where a directory is
     needed moved away. What no connected device has is waited for, over restarts, until the loss
     goes. Files that the change added stay. Two devices that put the same version back write twins
     (4.4), not a conflict.
   - *After it.* A version that arrives or is written with the content of a listed loss at its path
     makes no loss that counts; what it replaces is listed and kept for `LARGE_KEEP` from then, so
     that putting back by mistake loses nothing where the archive is on, and the loss itself stays
     listed until its day. So files that are put back and spoiled again can be put back again.
   - *Who can do what.* A read holder keeps and serves, and says that a device with the write key
     can put the files back; it can copy them out of its archive. A sealed peer keeps and serves,
     and its status says how many files and bytes it keeps.
   - *Stated residuals.* Not told, and kept only for the archive's days:
     up to the threshold each hour, for as long as it goes on; a change in a folder of fewer than 10
     files that leaves some; more when junk files were added first to raise `n`; content that a
     device has had for less than an hour, on that device. Not kept at all: a file of which no other
     device with its archive on had the content; and at a sealed peer after an hour, a version that
     stood for less than one. A device that joined, or whose list went, since the change takes the
     put-back itself for a large change, and offers to undo it. A file spoiled more than an hour
     after it was moved comes back under its new name. An edit made in the hour before a large
     change is not the version put back unless the person chooses it.

## 5. Rules

- **Unknown types**: non-critical → `Unsupported`, at most once per type per connection, continue;
  critical → `Close(UNSUPPORTED_CRITICAL_TYPE)`. Both only once the peer's DeviceProof has verified:
  before that every frame but that DeviceProof or a Close is `Close(PROTOCOL_ERROR)` (section 2,
  3.2).
- **Features and the feature set.** A feature name is `[a-z0-9:-]{1,32}`. A device's **feature
  set** is its Hello `features` plus `compression:<c>` for every entry of `compressions` and
  `hash:<h>` for every entry of `hashes`; so every device's set contains `compression:none` and
  `hash:blake3`. Features are negotiated per connection, in the Hello, and nothing folder-wide
  requires one. Major 1 defines no features beyond the compression and hash names; new
  ones are registered in this file.
- **Never use what the peer did not list**: a sender never relies on a suite, compression, hash or
  feature the receiver's Hello did not list, and may always fall back to `none` or `blake3`.
- **Limits are per connection**, and none grows with the number of writers or of records: every
  per-peer table (open folders, the hints of proofs received (at most
  `MAX_PROOFS_PER_CONNECTION`), per folder whether each side needs the verification key and whether
  it has been sent, the one outstanding index or reconcile request per folder and its
  reply in progress (a `RECORDS` reply keeps only the last key it sent), the reconciliation's work
  list (at most 1 921 prefixes per folder, each at most 65 bytes with two nibbles packed per byte,
  so about 125 KB per folder and 8 MB per connection at 64 open folders, which a peer that lies
  about its digests can keep filled while its pass lasts, until `REPLY_PAGE_TIMEOUT` after its last
  answer) and the record hashes of its current `RECORDS` reply (at most `RECONCILE_LEAF_MAX`), the
  count of records verified for notes in the current window (at most
  `MAX_NOTE_VERIFICATIONS` for the connection, shared by every folder open on it), outstanding chunk
  requests (at most `max_requests_in_flight`, itself at most `MAX_REQUESTS_IN_FLIGHT`), each holding
  only its hash, the one `CHUNK_BUSY` backoff timer, per folder the chunk pass's position, the
  peer's `chunks_stored` at the latest `CHUNK_NOT_FOUND`, that answer's time and the pending trigger
  bit, pending pages, the unknown types already answered with `Unsupported` (at most 32 768, a 4 KiB
  set), the empty push owed, the round owed, whether pushes are counted and the reconcile pass count
  per folder, resync timers, reply-page deadlines, rate-limit state) is bounded by the constants in
  this file and is freed when the connection closes. What outlives a connection is bounded too,
  though not by a constant: the per-peer state of 4.5 holds at most `MAX_PEER_STATES` entries per
  folder, each with its count of names against `MAX_PEER_NAMES` and, in a version with coordinators,
  its peer ID, looked up by peer ID with one entry per state (3.1), and a write holder's notes of
  stale copies at most `MAX_STALE_KNOWN`; a read or write holder's index of held records by device
  and path, one entry per record held, through which judging an arriving tree delete costs at most
  two queries per entry of its vector whatever lies beneath its directory, and holding it `O(log n)`
  more per record it drops (4.4, "Judging a tree delete without a walk"); the digest cache, whose
  leaves hold at most `RECONCILE_LEAF_MAX` records each, so that a change rehashes at most one leaf
  and the node-form subtrees above it, at most 128, however many records one file ID holds (4.5,
  "Set digests"); a read or write holder's index of its tombstones, tree deletes and cleanups by
  counter, one entry each, with, on a write holder, its arrival (4.4, "Finding what expires"); and a
  sealed peer's stale copies, which only a write holder's cleanup removes, are bounded only by the
  folder's history (4.4, "Stale copies at a sealed peer, and their bound"). The indexes and the
  digest cache grow
  only with the records held, one entry each; the stale copies grow
  with what any holder of the sealed or read key replays, and so do the cleanups write holders issue
  for them, at most `MAX_PEER_NAMES` names a window per peer identity (`threat-model.md` §3.3, §3.6,
  TM-22). Nothing a peer sends can grow a table past its bound; the next item is refused with
  `PROTOCOL_ERROR` where this file says so, and otherwise dropped as section 4.5 says.
- **Every decoder is fuzzed**: frames, every message body, every record body, cleanups, the sealed
  metadata, chunk blobs, key strings, words and links. A decoder never panics and never reads past a
  declared length.
- **Nothing is silently skipped.** Every failure on a connection has exactly one of three outcomes,
  and the table below is the complete mapping; its last two rows concern this device's own index
  store: a store failure, for a record that arrived on a connection and that the store cannot take,
  and a stored record that fails its check when a folder opens, which involves no connection
  (`threat-model.md` TM-9). *Close* is for what only the sender can be blamed for: it forwarded
  bytes that do not parse or do not verify, or broke the protocol's order or bounds. *Set aside and
  keep* (the item is not acted on, and the connection stays open) is for differences in what two
  peers hold, and is the only sense of "set aside" in this section (a *version* set aside is 4.4's):
  a duplicate, an obsolete or expired record (one that a watermark held has passed), a stale copy, a
  cleanup group waiting for its `because`, a cursor of another epoch, a digest that differs, a proof
  for a folder that is not here, a chunk the holder lacks. *Issue against the record* is for what a
  valid signature covers: the body is what a write holder signed, the sender merely carried it, so
  the issue names the record (by hash, and by path where the seal opened), never a device, the item
  is kept opaque or marked corrupt, and the connection stays open. Every outcome raises an issue or
  a log line that names the cause; none drops the item without trace.
- **No blame before a signature.** No writer-fault outcome may be reached on a record whose
  signature has not verified; a signature failure is always forged. Every procedure in this file and
  in `keys.md` verifies the signature before any step whose failure is charged to the signer, and
  before any held record is dropped because of the record; until then every failure is malformed,
  forged or a sender violation, which is the sender's whatever the signature, and a record ignored
  unverified (a duplicate, an expired or an obsolete record, 4.4) is charged to no one and changes
  nothing; a write holder verifies one before it notes it as a stale copy to name (4.5).

| Cause | Outcome |
| --- | --- |
| **Malformed**: frame length below 2, body that does not parse, a field number above 2^29 − 1 or a group wire type, a size or bound or grammar violated, a fixed-size field absent or of another size, a `bool` other than 0 or 1, a `uint32` of 2^32 or more, a field that is not repeated occurring twice in a body, a Hello that fails a check of 3.2 (a device key of another size included) other than the two rows below, a FolderProof envelope with a wrong `hint` or `nonce` size or a `sealed` outside 16 to 1 024 bytes, a FolderProof whose `hint` repeats one already received on the connection, more than `MAX_PROOFS_PER_CONNECTION` FolderProofs, a message for a folder not open here, a message before Hello or DeviceProof, a known type where only Hello or Close may come, any frame but DeviceProof or Close before the peer's DeviceProof verified, a second Hello or DeviceProof, a list past its bound, more chunk requests than allowed, a stray or second `ProofResult` or one whose `status` is not 1 or 2, a record whose `suite` is not its folder's or whose `record_type` is neither 16 nor 17, a `path_tag` not 32 bytes, more than `MAX_REPLACES` names or names not ascending, repeated or not 32 bytes, a `sealed` part whose length less 40 is not a power of two from 256 to 2^21 (for a cleanup, 256, 512 or 1 024), a cleanup with more than `MAX_CLEANUP_GROUPS` groups, with a group but no name, or with more than `MAX_CLEANUP_ENTRIES` names, with names not ascending within a group, repeated or not 32 bytes, or a `because` neither empty nor 32 bytes, a signature that is not 3 309 bytes, a `FolderKey` that this side did not ask for, a second one for a folder on the connection, one whose `folder_vk` is not 1 952 bytes, an `IndexRecords` with a record before the `FolderKey` this side asked for there (3.5), an encoded `SignedRecord` over `MAX_INDEX_RECORD_BYTES`, an `IndexRequest` whose `epoch` is 0 or whose `since` is above `MAX_LOCAL_SEQ`, an `IndexRecords` or `ReconcileReply` whose `epoch` is 0 or whose `through` is above `MAX_LOCAL_SEQ`, an `IndexRequest` or `ReconcileRequest` whose `request_id` is 0, an `IndexRecords` page of more than `MAX_PAGE_RECORDS` records, an `IndexRecords` push with `more` or `reset` set, an `IndexRecords` page with `more` set and no records, a page with `reset` and records, `more` or `through`, a `ReconcileRequest` whose `prefix` is over 128 bytes or holds a value above 15, a `ReconcileReply` whose `outcome` is not 1 to 3, whose `children` are not exactly 16 digests of 32 bytes on `CHILDREN` or are present on another outcome, or that sets `through` for a prefix other than the root, a reply part of the wrong kind for its request (4.5, "Replies and pushes"), a second request for a folder before the reply to the first has queued its end, a page or reply whose `request_id` names no outstanding request, a `ChunkReply` for no outstanding request or with `data` over 4 325 416 bytes, a Status whose `device_name` breaks its grammar | `Close(PROTOCOL_ERROR)` |
| Frame over the limit | `Close(MESSAGE_TOO_LARGE)`, nothing allocated |
| Unknown critical type | `Close(UNSUPPORTED_CRITICAL_TYPE)` |
| Unknown non-critical type | `Unsupported`, at most once per type per connection (later frames of that type ignored with a log line); continue |
| No common suite; `max_message_size` below the floor | `Close(NO_COMMON_SUITE)`; `Close(LIMIT_TOO_SMALL)` |
| DeviceProof does not verify | `Close(PROOF_REJECTED)` |
| `HELLO_TIMEOUT`, `IDLE_TIMEOUT` or `REPLY_PAGE_TIMEOUT` (an outstanding reply brought nothing, 4.5) elapsed; `PROOF_TIMEOUT` elapsed with nothing opened, or, on a punch-only circuit, a requester refused after the admission handshake started (3.1) | `Close(TIMEOUT)`; `Close(NO_COMMON_FOLDER)` |
| **Forged**: an index record or cleanup that is neither a duplicate, nor expired, nor obsolete, or that a write holder verifies before noting it as a stale copy or forgotten record, and whose signature does not verify under the folder key with its record type's label (4.4 steps 3 to 5); a `FolderKey` whose key does not hash to the folder ID (3.5), after which the folder still needs the key; a chunk whose ciphertext hash fails | `Close(VERIFICATION_FAILED)`; issue naming the peer |
| **Sender violation**: a record in a `RECORDS` reply whose key in the set digests (its path tag and record hash, or a cleanup's record hash twice) does not begin with the request's prefix; a `CHILDREN` reply for a 128-nibble prefix or to a request whose digest was 32 zero bytes; a `RECORDS` reply carrying more than `RECONCILE_LEAF_MAX` records for a prefix shorter than 128 nibbles to a request whose digest was not zero (4.5, "Serving a `ReconcileRequest`") | `Close(PROTOCOL_ERROR)`, before and whatever the signature |
| FolderProof fails for any reason (hint, seal, payload, the folder's suite missing from the peer's Hello, the open-folder bound; at a device to be reached that takes the circuit for punch-only, any proof past the fourth, unexamined, 3.1) | `ProofResult(REJECTED)`, keep; nothing of any folder is sent before it is open |
| **Duplicate** (an index record whose `record_hash` is already held) | Ignore without verifying, keep |
| **Expired** (at a read or write holder, a tombstone, tree delete or cleanup whose counter is at most the greatest watermark it holds, 4.4 "Expiry by the watermark") | Ignore without verifying, keep; a log line; a write holder that would note it as a forgotten record (no note of it, nothing it holds names it, the peer within `MAX_PEER_NAMES`, the connection within `MAX_NOTE_VERIFICATIONS`) verifies it first, notes it if it verifies, and names it in its cleanup at the round's end (4.5, "Stale copies") |
| **Obsolete** (a record that something held replaces, by a name or a cleanup group that applies on every tier, by coverage or a tree delete above it at a read or write holder, and that replaces nothing held, 4.4 step 3) | Ignore without verifying, keep; a write holder that would note it as a stale copy (no note of it, nothing it holds names it, the peer within `MAX_PEER_NAMES`, the connection within `MAX_NOTE_VERIFICATIONS`) verifies it first, notes it if it verifies, and names it in its next write of the path or its cleanup at the round's end (4.5, "Stale copies") |
| **Replaces held records** (a record that names or covers records held, a tree delete that covers records held, or a cleanup whose groups apply to records held, 4.4 step 6) | Verify; drop what it replaces; hold it unless something held replaces it; keep; no issue, no blame |
| **Cleanup group waiting** (a cleanup group whose `because` names a record not held, 4.4 "Cleanup": not yet, or no longer) | Hold the cleanup; the group applies while that record is held, and not otherwise; keep |
| **Reset** (an `IndexRequest` whose `epoch` is not this side's, or whose `since` is above its local sequence, 4.5) | Answer one page with `reset`; when `since` was above the local sequence, draw a new epoch; the requester reconciles; keep |
| **Digest differs** (a `ReconcileRequest` whose digest is not this side's, 4.5) | Answer `CHILDREN` or `RECORDS`; the requester descends; keep |
| **Empty push** (the sender dropped pushes, 3.1) | Stop counting the peer's pushes; owe a round: it starts once no round is under way and no sooner than `INDEX_RESYNC_INTERVAL` after the previous owed round (4.5); keep |
| **Writer fault**: a seal that will not open, bad padding (non-zero, or past the least power of two that holds the metadata), malformed path, a path whose tag is not the record's `path_tag`, unknown kind, a directory with chunks, a file that is not a tombstone with `size > 0` and no chunks, a counter of 0 or above `MAX_COUNTER` (the counter ceiling), a cleanup's `forget_before` not below its counter, or hash-count mismatch (step 7 lists every check); a chunk with a correct ciphertext hash whose length, seal, padding, compression or plaintext hash fails, judged per record that names it | Issue naming the record, never a device; hold the record opaque (not applied; it covers nothing, goes only by a name, which the next write at its path gives it unless the fault is only an unknown kind, and moves neither the high-water mark nor the greatest watermark) or mark the chunk corrupt for that record; keep |
| `CHUNK_BUSY` | An ordinary answer: the requester sends no chunk request on that connection for `CHUNK_BUSY_BACKOFF` (one timer per connection) and may ask other peers (4.6); keep |
| `CHUNK_NOT_FOUND` | An ordinary answer: no state is kept for the hash (to come: while the folder is open, which devices so answered for a version still lacking, 4.4, "Giving up a version"); the pass to that peer goes on, and the requester asks other peers for the chunk; the next pass to that peer waits for a greater `chunks_stored` in its Status or a completed round with it, and at least 1 s (4.6); keep |
| A record under this device's own device ID with a counter above its high-water mark (`counter > hw`; 4.5, "Durability before transmission") | Hold and apply as any record; the high-water mark rises to it; a new index epoch; informational issue naming no one; keep |
| A device's next counter would pass `MAX_COUNTER` (4.4, "The counter ceiling") | Write nothing more in the folder; issue saying the folder must be shared again; keep syncing what others write |
| **Library failure**: this device's own cryptography library cannot hold the peer's key or a folder's (3.5), or sign (it is out of memory) | In the handshake, and for the key of a `FolderKey`, `Close(UNSPECIFIED)`. In a write, a round's end or a watermark, nothing of it is kept: everything is signed before anything is staged, the write reports the failure, and the cleanups are tried again at the next round's end. A log line, naming no peer |
| **Store failure**: this device's own index store cannot take a change whose record's signature verified, or a `FolderKey` that passed its check (3.5) (the disk is full, an I/O error) | Nothing of the change is kept (4.7 item 1: a store that cannot stage atomically may hold part of it until it is reopened, which repairs it; an atomic store's failed batch may be found whole at the next open, which checks it like any other); the folder pauses until its store takes records again (the engine's to detect), accepting none of its records meanwhile (each of them skipped: no cursor moves past it and no pass that skipped one is quiet, 4.5), so that no peer can make this device verify the same record again and again (TM-22); no round of the folder starts while it is paused; a store that cannot stage atomically is reopened before the folder resumes (4.7 item 1); on resuming, the device commits a verification key it was holding in memory (3.5), then owes each connection where the folder is open a round, which brings back the records it refused; issue naming the cause; keep |
| **Stored verification key missing or failing its check** when the folder opens, at a read or sealed holder (4.4, "Opening a folder") | One good copy of the two: it replaces the other, with a log line and no issue; when the index store cannot take it, the folder opens with the key store's copy from memory and the repair is tried again at the next open. Neither good: drop no record, open none, and ask the peers for the key (3.5), the folder showing as waiting for a peer; when the store holds records of the folder, also one issue naming the folder, cleared when the key arrives (a new holder with no records gets none); a store that cannot be read gets one that says so |
| **Stored record fails its check** when the folder opens: a record in this device's own index store that fails step 1 against the folder or whose signature does not verify under the folder key, or a base kept only as a base that fails the same checks (4.4, "Opening a folder") | Drop it: nothing of it is applied, held, counted or served (a failing copy beside a passing copy of the same record hash is dropped without a report); the open reports it by record hash and draws a new index epoch; the engine's folder state (not the Status message) shows the count, and one issue gives the count and at most 16 of the hashes (a fixed engine constant), never a device; index sync fetches the genuine ones again from peers; no connection is involved |

- **Time** comes from a clock trait (wall time, as the device believes it, for the LAN beacon
  window, the clock floor of new counters, a write holder's arrivals and the interval since the last
  watermark it signed in an earlier opening of the folder, the age of per-peer state, the window of
  `MAX_PEER_NAMES` and informational fields; monotonic time for intervals, a write holder's
  watermark checks among them, and, for the interval since a watermark it signed in the same
  opening, a monotonic clock that keeps counting while the device sleeps; no verdict on a record or
  a peer reads a clock, and expiry goes by the greatest watermark held, 4.4) and the network from a
  transport trait, so every rule here is testable without sleeping. The constants are fixed by this
  protocol, since a peer enforces some of them (the intervals, the bounds, the counter ceiling) and
  every write holder must use others alike (the deletion horizon, since the first to sign forgets
  for all); the simulator may scale them, all peers alike. Each is defined once, in the protocol
  crate, and the engine and the runtime import it rather than define their own; `MAX_SEND_QUEUE`,
  which the runtime enforces (3.1), included.

| Constant | Default |
| --- | --- |
| `HELLO_TIMEOUT` (channel up → peer's Hello and DeviceProof) | 10 s |
| `PROOF_TIMEOUT` (DeviceProofs → first open folder; not on a punch-only circuit, where the punch attempt's 10 s bounds the admission handshake, 3.1) | 30 s |
| `IDLE_TIMEOUT` (no frame in either direction, Status counting; also, while unsent bytes remain, the longest a connection may go without delivering one, 3.1) | 5 min |
| `STATUS_INTERVAL` | 30 s |
| `REPLY_PAGE_TIMEOUT` (the longest a requester waits for the next part of the reply to its outstanding request, counted from when the request left its send queue and restarted by every part of a reply to its own requests, every `CHUNK_OK` reply to its own chunk requests and every push that brings a record it holds; past it, `Close(TIMEOUT)`, 4.5) | 10 min |
| `INDEX_RESYNC_INTERVAL` (minimum gap between the starts of owed rounds, per folder per connection, 4.5) | 10 s |
| `INDEX_REQUEST_MIN_INTERVAL` (a responder serves a folder's `IndexRequest`s and root `ReconcileRequest`s on a connection at most this often, delaying, never refusing, the rest; 4.5) | 1 s |
| `MAX_SEND_QUEUE` (unsent bytes per connection; the runtime may end a connection past it, senders pace below it, and a chunk request the holder dispatches with half of it unsent is answered `CHUNK_BUSY`, 3.1, 4.6) | 128 MiB |
| `CHUNK_BUSY_BACKOFF` (how long a requester sends no chunk request on a connection after a `CHUNK_BUSY`; doubled, up to 64 s, by a `CHUNK_BUSY` for a request sent after the current backoff ended, back to 1 s after a `CHUNK_OK`; one timer per connection; also the least wait before the next chunk pass to a peer that answered `CHUNK_NOT_FOUND`, 4.6) | 1 s |
| `MAX_PAGE_RECORDS` (records per `IndexRecords` page or push; the cap on `max_records` and the receiver's bound, 4.5) | 4096 |
| `MAX_VECTOR_ENTRIES` (entries in a record's vector, and records a write covers at once, 4.4) | 32 |
| `MAX_COUNTER` (the counter ceiling: the largest counter, a fixed bound that reads no clock, 4.4) | 315 569 520 000 000 000 (10 000 years of microseconds after 1970) |
| `CLOCK_FLOOR_MAX` (the most the clock floor of a new counter may be, 4.4) | 157 784 760 000 000 000 (5 000 years) |
| `MARK_SLACK` (a stored high-water mark this far above what the records held and the clock floor justify is corrupt, 4.4 "Opening a folder") | 86 400 000 000 (1 day of microseconds) |
| `TOMBSTONE_HORIZON` (the deletion horizon: how long a write holder holds a tombstone, tree delete or cleanup, by its wall clock since it arrived there, before it signs a watermark that expires it, 4.4; the same for every write holder) | 365 days |
| `WATERMARK_CHECK_INTERVAL` (the longest a write holder goes between two checks for a watermark while a folder is open, by monotonic time; it also checks when the folder opens and when the device resumes from sleep, 4.4) | 1 hour |
| `WATERMARK_INTERVAL` (the least time between two watermarks a write holder signs in a folder: within one opening by monotonic time, which counts time asleep, whatever the wall clock reads; across openings by its wall clock, from the last signing's stored reading, a reading earlier than that one counting as passed, 4.4; also, by monotonic time, the least time between two rounds that a change of the greatest watermark, or, to come, a record with an entry in `given_up`, owes toward a peer that reports the sealed tier, 4.5) | 1 day |
| `PEER_NAMES_WINDOW` (the window of `MAX_PEER_NAMES`, by the write holder's wall clock, 4.4, 4.5) | 30 days |
| `MAX_REPLACES` (names in an index record's `replaces`, 4.4) | 64 |
| `MAX_GIVEN_UP` (versions a record lists as set aside, 4.4, "Giving up a version"; to come) | 32 |
| `GIVE_UP_DELAY` (how long a device lacks a version before it gives it up, or offers to, 4.4; to come) | 1 day |
| `GIVE_UP_WAIT` (how long a last ask waits for connections that do not answer, 4.6; to come) | 1 h |
| `MAX_LAST_ASK` (versions a folder asks for outside the passes at a time, 4.6; to come) | 64 |
| `GIVE_UP_ISSUE` (how long a save waits for a lost version before an issue asks, 4.4; to come) | 7 days |
| `MAX_NAME_BYTES` (the last component of a conflict copy's name, 4.4) | 255 |
| `MAX_CLEANUP_ENTRIES` (names in one cleanup record, 4.4) | 16 384 |
| `MAX_CLEANUP_GROUPS` (groups in one cleanup record, 4.4) | 1 024 |
| `MAX_STALE_KNOWN` (stale copies and forgotten records a write holder notes per folder, 4.5) | 65 536 |
| `MAX_NOTE_VERIFICATIONS` (records a write holder verifies for notes per connection per `INDEX_RESYNC_INTERVAL`, one budget shared by every folder open on the connection, 4.5) | 4 096 |
| `MAX_PEER_NAMES` (records of one peer's that a write holder names, in writes and cleanups, per `PEER_NAMES_WINDOW` by its wall clock, 4.4, 4.5) | 1 048 576 |
| `MAX_LOCAL_SEQ` (the largest local sequence number, 4.5) | 2^62 |
| `RECONCILE_LEAF_MAX` (the most records a subtree holds in leaf form, 4.5) | 64 |
| `MAX_RECONCILE_PASSES` (reconcile passes in one round, 4.5) | 4 |
| `MAX_PASS_REQUESTS` (`ReconcileRequest`s in one pass, 4.5) | 65 536 |
| `PEER_STATE_HORIZON` (per-peer state kept without a round that ended, 4.5) | 90 days |
| `MAX_PEER_STATES` (per-peer states kept per folder, 4.5) | 4096 |
| `MAX_PROOFS_PER_CONNECTION` (FolderProofs a verifier accepts on one connection, four times `MAX_OPEN_FOLDERS_PER_CONNECTION`, since a prover may hold folders the peer no longer holds; one more is malformed, 3.5 step 1) | 256 |
| `MAX_OPEN_FOLDERS_PER_CONNECTION` (a proof past it is REJECTED, 3.5 step 6) | 64 |
| Default `max_requests_in_flight` | 64 |
| `MAX_REQUESTS_IN_FLIGHT` (the largest `max_requests_in_flight` a Hello may advertise; larger is treated as this, 2, 4.6) | 1 024 |
| `MAX_CHUNK_PLAINTEXT` | 4 MiB |
| `SYNC_PORT` (the port a device listens on for sync over QUIC and TCP unless it is taken, `keys.md` §2.2; `1-SYNC` on a phone keypad) | 17962 |
| `BEACON_PORT` (the UDP port of LAN discovery's broadcast carrier, 3.7) | 17963 |
| `BEACON_INTERVAL` (between rounds of beacons on an interface, ± 20 %, 3.7) | 30 s |

The drafts' `KEY_RESYNC_INTERVAL`, `MAX_HELD_GRANTS_PER_CONNECTION`, `MAX_WRITERS_PER_FOLDER`,
`MAX_DEVICES_PER_KEY`, `MAX_KEY_RECORDS_PER_FOLDER`, `MAX_KEY_RECORD_BYTES_PER_FOLDER`,
`MAX_KEY_RECORDS_PER_SIGNER`, `MAX_REFUSED_REMEMBERED`, `MAX_KEY_RECORD_BYTES` and
`MAX_FOLDER_RECORD_BYTES`, and the 1 024-entry version vector, are gone; so are
`MAX_CURSORS_PER_REQUEST`, `MAX_MARKED_WRITERS`, `MAX_SUPERSEDES` and `MAX_SEQ`, with the cursors,
ranges, marks, `supersedes` and per-writer sequences they bounded, and `MAX_PROOF_COMPONENTS`, with
the chains and `Covered` messages of an earlier draft; and
`CLOCK_RULE_LIMIT`, `MAX_FUTURE_KNOWN` and `CLEANUP_HORIZON`, with the clock rule and the folder's
own time, and `CLOCK_AHEAD_WARNING`, whose check of a stored high-water mark is `MARK_SLACK`'s.

## 6. Compatibility

- The previous major stays supported for twelve months after its successor ships; a device speaks
  both and the dialer offers the newer first.
- CI runs the last two released binaries against each build (the protocol compatibility matrix in
  the integration suite) so that a change that breaks either fails before it merges.
- New optional messages (critical bit clear), new fields in any message or record, new feature
  names, new compressions and hashes, and new suites **never** bump the major. A new suite ships in a
  release that lists it in Hello; a folder never moves to it, since a folder's suite is the suite of
  its keys: a folder under the new suite is a new folder (`keys.md` §7). A new field whose absence
  would change the meaning of a record or message for an old peer is never added as optional: it
  needs a new major, or a folder-level requirement mechanism if a later phase adds one,
  so that old peers are refused rather than misread it. The same holds for a compression code added
  after 1.0 (`keys.md` §3.2).
- Index records follow the same optional-field rule: new metadata is a new field in `IndexRecord` or
  `SealedMeta` that old peers store and forward unread, because verifiers never re-encode a body
  (`keys.md` §5.2). A new value of `SealedMeta.kind` is different, since an older release treats a
  kind it does not know as a writer fault and holds the record opaque (4.4, release skew): such a
  record covers nothing and goes only by a name, where a newer release judges it by its vector, so
  the two can hold different records at that path, and the older shows no version for it; a kind
  added before 1.0 joins major 1's baseline, and one added after 1.0 needs a folder-level
  requirement first. A new clear field that changes what covers what, or what a record deletes,
  changes what peers hold and needs a new major.
- Step 7's checks other than the one on `kind` never change within major 1. Releases name each
  other's shared writer faults (4.4, "Its names"), so relaxing one of those checks would let an
  older release name, and every tier drop, a record that a newer release applies; relaxing one needs
  a new major. Making one stricter would split peers the same way, and needs a new major too. The
  compatibility matrix tests both directions (section 8, item 14).
- The watermark (4.4, "Expiry by the watermark") never changes within major 1: `CleanupMeta`'s
  `forget_before`, a cleanup with no group, and which records a watermark expires. A release that
  ignored the field would hold deletions that its peers have forgotten, and one that read it
  otherwise would expire others, so both would split peers; the field and the empty cleanup belong
  to major 1's baseline, from before any release, and a change to them needs a new major.
- `given_up` (4.4, "Giving up a version") belongs to major 1's baseline too: it is in place before
  1.0, read by a release before any writes it, since one that skipped it would replace what an entry
  protects; and what an entry keeps its record from covering, which versions it sets aside, and
  where they come in the display order, never change within major 1.
- The twin rule (4.4, "Bases") never changes within major 1: which records hold one content (the
  kinds and `plain_hashes`, tombstones of any kind, never a tree delete), and that a twin is
  concurrent with its base and, for the base at the path, not ahead of it in display order, and
  never the first head in display order. A write covers and names the twins of what is on its
  writer's disk, so a release that judged twins otherwise (counting the mode, or
  a new optional field of `SealedMeta`, as content, say) would have its writers silently cover what
  an older release shows as a conflict, or keep as a conflict what the older covers; changing it
  needs a new major.
- Retiring a suite is a release that stops making folders under it and, later, one that drops it;
  a folder under a retired suite is shared again as a new folder under a current one (`keys.md`
  §7.1, §7.2), and peers that still hold it are told so under Issues.

## 7. Phase 0 scope

The phase 0 gate is "simulated peers converge; spec published". The simulator (`licketysync-sim`)
provides a deterministic clock (monotonic time and a per-peer wall clock with injectable skew), a
transport that honours the contract of 3.1 (a reliable, ordered stream per connection, with seeded
delay, disconnects and partitions; loss is only ever a disconnect), seeded randomness, and peer
identities; over it the real `licketysync-protocol`, `licketysync-keys`, `licketysync-index` and
`licketysync-engine` code runs unchanged. Because the simulated transport has no authenticated
identity, the transport-identity check of 3.1 is a no-op in phase 0, the libp2p identity keys the
transcript binds are the ones the Hellos carry, and the channel is the `simulator` kind (3.3). In
phase 0 the following are exercised with real
cryptography:

- Framing (section 2) with every limit and failure path.
- Hello, roles and DeviceProof (3.2 to 3.4) with real ML-DSA-65 signatures over the transcript, made
  with the deterministic variant so that a run replays to the byte (`suites.md` §2.2).
- FolderProof and ProofResult (3.5) with folder keys from real write secrets (`keys.md` §1), by
  holders of each of the three keys: the sealed payload under a fresh nonce, the hint, the reported
  tier, the uniform rejection; and FolderKey for the holders that lack the key.
- Index records with file IDs, names and sealed counters, vectors and pruning, coverage, latest only
  on read and write holders and the sealed-peer rule on sealed ones, bases, tombstones, tree
  deletes, cleanups, stale copies, expiry by the signed watermark (4.4; the simulator's per-peer
  wall clocks with injectable skew and steps, and resumes from sleep); heads (a conflict is two
  heads; the conflict copies on disk are phase 1's); sealed metadata.
- `IndexRequest`, `IndexRecords`, `ReconcileRequest` and `ReconcileReply` with rounds,
  epochs, cursors and their counting, set digests and their cache, reconciliation passes, pages,
  pushes from open, empty pushes and the round owed; duplicates, expired and obsolete records
  ignored unverified; per-peer state and its horizon.
- `ChunkRequest` and `ChunkReply` with real convergent encryption, Padmé padding, ciphertext hashes,
  both attribution paths, `CHUNK_NOT_FOUND` and `CHUNK_BUSY`.
- Status and Unsupported; every row of section 5's table that phase 0 can reach.

Not in phase 0: QUIC, TLS, Noise, the DHT and everything else libp2p provides (phase 1 and 2); LAN
discovery (3.7, phase 1); links and files (phase 1); unlinking and sharing an existing directory
(phase 1, `keys.md` §7); compressions other than `none` (`keys.md` §3.2).

## 8. Test vectors

Generated by the reference implementation, checked in as data files in the protocol crate, shared
with `keys.md` §9 item 9 where the inputs overlap. Each vector names the section 5 row of every
outcome it reaches.

**Who checks what.** Each item says which crate's tests check it. The **protocol** crate checks
frames, message bodies and its handshake state machine: items 1 to 5 and 10, and the decoder vectors
of items 6, 8, 9, 11 and 12; and LAN discovery's codec, announcer and listener, in item 16. The
**index** crate checks what a record does to a store: in item 6 each record's outcome (duplicate,
expired, obsolete, held, replacing, opaque, a record under the device's own ID); item 7 (latest
only, coverage, tree deletes, expiry by the watermark, heads and the property tests), but for its
cases marked for the engine; in item 13 the candidate, the arrivals and the index by counter; in
item 8 the set digests, their cache and serving; and in item 12 the sealed-peer rule and every
cleanup outcome. The **engine** crate checks what a connection then does: the connection vectors of
items 6 (closes, issues), 8 (rounds, epochs and resets, the descent, cursors and counting, the round
owed, pushes, pages, per-peer state, intervals and timeouts), 9 (busy answers, the backoff, passes,
serving and attribution), 11 (`chunks_stored` and how often it is sent), 12 (when a cleanup is
written and sent) and 13 (when a write holder checks, and when a watermark is signed and sent); the
cases of item 7 marked for it (the archive's copies and the warning, phase 1); and, with `net` from
phase 2, item 15 (relayed connections); item 14 runs in the integration suite's compatibility
matrix. `net` checks item 16's carriers and dials, and the engine its folder rule. The **keys**
crate checks what `keys.md` §9 lists, the shared inputs included.

**Two shapes.** A **decoder vector** is a frame or body and its expected outcome (accepted, with the
decoded value, or the row that refuses it). A **connection vector** is a scenario run against one
side, the side under test, with the other side scripted: (1) the **starting state**: both sides'
keys and Hellos, the folders each holds and which are open, each side's records, local sequences,
epochs, high-water marks, per-peer state, stale-copy notes and flags, the unsent bytes, and the
monotonic and wall clocks; (2) the **frames in**, each with the monotonic time at which it arrives
(and, where it matters, how far the side's unsent bytes have fallen by then); (3) the **frames out**
the side under test must send, each with its time, and nothing else; (4) the section 5 **row** of
each outcome; and (5) the **end state**: records held, cursors, set digests, heads (for a side that
opens seals), stale-copy notes, the empty push and round owed, issues raised, and whether the
connection is open or closed and with which reason. Times are explicit so that every timeout and
interval in section 5's constants is a vector.

1. **Frames** (decoder; protocol): a valid frame; length 0 and 1; length one over each limit; an
   unknown critical and an unknown non-critical type; a first frame that is not Hello; an unknown
   non-critical type before the peer's DeviceProof (`Close(PROTOCOL_ERROR)`, not `Unsupported`); a
   frame between the peer's Hello and its DeviceProof one byte over `PRE_HELLO_LIMIT`
   (`Close(MESSAGE_TOO_LARGE)`); a body with a field number of 2^29 and one with a group wire type
   (malformed); a fixed-size field left absent (malformed) and one that may be empty left absent
   (accepted); a singular field occurring twice (malformed); a repeated scalar field packed, the
   same unpacked, and the same partly each (all accepted, the values concatenated in order, same
   meaning); a `bool` with varint 2 and a `uint32` with varint 2^32 (both malformed); a body
   carrying a reserved field number (read as an unknown field: skipped, and kept in a signed body);
   two frames of one unknown non-critical type (one `Unsupported`, the second ignored).
2. **Hello** (decoder; protocol): canonical bytes of two fixed Hellos (A and B by the role rule,
   including one pair where the dialer is B), the largest Hello (4 506-byte frame), a Hello that
   carries field 11, the removed `clock_days` (accepted, the field skipped as unknown, its bytes in
   the transcript as sent), and each failing variant (a device key of 1 953, of 1 955 and of 34
   bytes, the last the Ed25519 form; missing `none`, missing `blake3`, limit below the floor, no
   common suite, a suite entry of 0 and one of 65 536, 17 suites, bad identity length, bad feature
   grammar, equal device keys); a second Hello (`Close(PROTOCOL_ERROR)`).
3. **Transcript** (protocol): `th` for those Hellos and section 1's protocol name under each
   `channel_kind` of 3.3, with a fixed 32-byte binding for `tls-exporter` and, for each Noise kind,
   A and then B as the dialer; refused: each kind with a binding of the wrong length (0, 31 and 33
   bytes).
   `net` tests that the two ends of a TCP and of a QUIC connection export equal bindings, that two
   connections export different ones, and that a peer on rustls or quinn alone exports the same; a
   native circuit gets the same tests when circuits exist.
4. **DeviceProof** (protocol) for both roles, one that fails (`Close(PROOF_REJECTED)`), a signature
   of 3 308, of 3 310 and of 64 bytes (malformed), one by the right key for the other role (fails),
   one between two sides whose bindings differ and one whose kinds differ (both fail), and, on a
   Noise kind, both Hellos relayed between two listeners, then between two dialers, each side
   naming a different dialer (both fail),
   and a second DeviceProof (`Close(PROTOCOL_ERROR)`); `HELLO_TIMEOUT`
   elapsing after the peer's Hello with no DeviceProof (`Close(TIMEOUT)`).
5. **FolderProof** (protocol): for a fixed transcript hash (the inputs of `keys.md` §9 item 9), the
   hint, proof key and sealed payload under a fixed nonce for each reported tier and `folder_key`
   value of item 9, in both roles;
   `ProofResult` ACCEPTED for a proof by a holder of each of the three keys to a verifier holding
   each of the three (the reported tier recorded as sent, and a sealed holder reporting write
   accepted all the same); REJECTED for each numbered failure of 3.5 (a hint that matches no folder,
   a folder held but paused, a seal that does not open, tier 0 and tier 4, `folder_key` absent and
   3, a peer whose Hello does
   not list the folder's suite, the open-folder bound), a proof reflected back to its sender, a
   proof replayed from another connection and a proof by a key made from two folders' halves (all
   REJECTED); an envelope with a wrong nonce size, a `sealed` of 15 and of 1 025 bytes, a second
   proof with the same hint, and a 257th proof (all `Close(PROTOCOL_ERROR)`); a stray `ProofResult`,
   a second one for the same proof and one with `status = 3` (all `Close(PROTOCOL_ERROR)`);
   `PROOF_TIMEOUT` elapsing with nothing open (`Close(NO_COMMON_FOLDER)`).
   **FolderKey** (protocol for decoding, engine for the rest): a read and a sealed holder without
   the key that open the folder with one write holder, with one read holder and with one sealed
   holder that has it (`FolderKey` first, then the records, all held); two holders that both lack it
   (no `FolderKey`, no close, no record), then a third that has it joining one of them (the key and
   the records reach the other through it); the key from two connections (the second ignored); a key
   with one bit flipped (`Close(VERIFICATION_FAILED)`, nothing stored, and the right one then taken
   from another peer); a key of 1 951 bytes, one not asked for, a second one on a connection, one
   for a folder not open, and an `IndexRecords` with a record before it (all
   `Close(PROTOCOL_ERROR)`); a store that refuses the key (the folder pauses, and on resuming on the
   same connection commits it, runs a round and holds the records); a folder one of whose two stored
   copies fails its check at open (repaired from the other, no peer asked), and one with both
   failing (asked for again, one issue, its stored records then opened and none lost, a new epoch).
6. **IndexRecord** (protocol for bodies and decoding, index for each record's outcome, engine for
   what the connection does): canonical body, record hash, signature and sealed part (fixed nonce,
   the 64-byte aad) for a new file (empty vector, no names), an edit of it (one entry, one name), a
   directory, an empty file, a tombstone, a rename (the version at the new path, then the tombstone
   at the old), a tree delete, a record with 32 vector entries and one with 64 names, a cleanup
   of two groups (one with `because`, one without) carrying a watermark, a cleanup with no group
   that carries only a watermark (accepted on every tier), and one with no group and `forget_before`
   0 (accepted on every tier, held and applied, changing nothing until a watermark passes it);
   decoder variants for every row of section
   5's table that an index record or cleanup can reach: malformed (`suite` 0, a `suite` other than
   the folder's, `record_type` 1 and 18, a `path_tag` of 31 bytes, 65 names, names out of order, a
   repeated name, a name of 31 bytes, a chunk whose `stored_len` is not a Padmé length plus 40, a
   `sealed` of 295 bytes, one of 297 and one of 2^21 + 41, a cleanup with one group and no name,
   with 1 025 groups, with 16 385 names, with a `because` of 31 bytes, a signature of 3 310 bytes
   and one of 64, a
   record one byte over `MAX_INDEX_RECORD_BYTES`); writer faults inside the seal, each held opaque
   and named by an issue (`counter` 0 and `MAX_COUNTER` + 1, with `MAX_COUNTER` itself accepted, the
   same at the former ceiling's 2^62 and at 2^61, now above the ceiling (writer faults), a cleanup
   whose `forget_before` equals its counter (a writer fault, its watermark counting for nothing)
   with one just below it accepted, a `device_id` of 31 bytes, `deleted` with chunks, `tree` without
   `deleted`, 33 vector entries, a vector entry of 31 bytes, two entries for one device, entries out
   of order, an entry whose counter equals the record's `counter`, with one just below it accepted,
   and an entry with counter 0); forged (a bit flipped inside a bytes field of the body, so that it
   still parses; a record signed by another folder's key). Connection vectors: an exact duplicate
   whose signature bytes are garbage (ignored, not verified, the connection open); an obsolete
   record with a forged signature (ignored, not verified, open) and the same record covering a live
   record (verified: forged, closed); a tombstone at the greatest watermark held, with a forged
   signature (expired: ignored, open), and one a microsecond above it (verified: forged, closed); a
   writer fault in the seal (held opaque, counted in the digest, replaced only by a name, the issue
   naming the record); a cleanup signed under the index label (forged); writer faults in the
   metadata: a path whose tag is not `path_tag`, a directory with one chunk, a file with `size` 5
   and no chunks, and a path that is not NFC (accepted, not a fault: a distinct path with a tag of
   its own); a forged record that would also be a writer fault (forged wins); a record under the
   receiver's own device ID above its high-water mark (the mark raised to it, a new epoch, the
   informational issue) and one at it (nothing); records whose counters lie a day, a year and 9 000
   years ahead of the receiver's clock, and one dated 1970 against a present clock (each held and
   applied as any record, no issue, no refusal, the connection open: no rule reads the clock); a
   record whose vector fails step 7 (an entry equal to its counter) and that a held record would
   cover by that vector, in both arrival orders (verified and held opaque both times, covering
   nothing and covered by nothing); a sealed part padded one power of two past what its metadata
   needs (writer fault); the counters of a commit of a version, a tree delete, two tombstones and a
   cleanup (consecutive, in that order, each kind by ascending path tag); a tree delete of `kind` 1,
   and one of `size` 5 (shared writer faults, held opaque, named by the next write at its path).
7. **Latest only, coverage and heads** (index; on a read holder and a write holder unless named; one
   path each unless named): file IDs for three fixed paths (shared with `keys.md` §9); coverage: an
   edit covering the one head (one live record, the old one dropped); two edits of one head (two
   heads, a conflict: the greater `mtime_ns` at the path; on equal `mtime_ns`, the smaller record
   hash); a write covering both (one head again); two records with one dot and different bodies
   (both held, a conflict, no matter their vectors); a record whose vector gives a device a counter
   one below another record's (not covered) and equal to it (covered); arrival order: an edit
   arriving before the version it covers (the version, arriving after, is obsolete and ignored), and
   every order of a chain of three edits by three devices (one head at the end, the same on every
   order); each case of the display order and of "content differs": a file and a tombstone (the file
   shown, no copy), a file and a directory (the directory shown, the file a conflict copy, whatever
   their times), two files with different `plain_hashes` (one copy), two files with the same
   `plain_hashes` and different modes and times (no copy), two directories (no copy), only
   tombstones (the path deleted); pruning: a line of versions by 40 devices in turn (each vector at
   most 32 entries, the 40th's with the 7 smallest counters dropped, each version covering the one
   before), a device holding the 5th version receiving the 40th (both heads: the spurious conflict,
   nothing dropped) and one holding the 20th (covered, dropped), and a write over 33 heads (32
   covered, one left a head); 32 heads written over by one write (all covered: the mandatory entries
   fit); a restored device: D's index restored from before its edit R1, D edits again while its peer
   holds R1 (after the exchange both hold two heads, a conflict, nothing lost, and D's high-water
   mark has moved past R1's counter); **the lost update**: a device holds V2, which covers V1, but
   its disk still holds V1 (V1 its base), and the person edits the file: the edit W covers V1 only,
   V2 and W are both heads (a conflict), V1 is kept as a base until V2's content is applied and is
   never served or counted in a digest, and the file on disk stays V1 until the commit that applies
   new content; the same with a scan's tree delete of the directory holding the path (V2 survives
   the delete, a file that comes back); **twins**: two
   devices that write one file with the same `plain_hashes` apart, then a save by either, the one
   whose twin sits at the path or the other (the save names and covers both: one head, no copy, on
   both devices), the same with different `mtime_ns`, with three devices, with a delete and with a
   rename (nothing left at the path but the tombstone), two identical directories under a scan's
   tree delete (both covered, no head left), and two tombstones under a new version (both covered);
   40 twins and a conflict copy under one save by the device whose own twin is last in display
   order (`S` its two bases, then its own twin, then the next 29 twins in display order; the nine
   left are heads, conflict copies of the old content, until the next save, made with them on the
   disk, covers them), and 40 twins under a delete (32 covered, the file back until the next
   delete); what is no twin: a later version of the base with its content, still arriving, that
   changed only its mode, at the base's `mtime_ns`, a later one or an earlier one, under a save
   and under a delete (both heads, a conflict), a concurrent version of the base's content that
   comes first in display order and that the engine has yet to put at the path (both heads), the
   same coming after the base but first among the heads, the base replaced by a later version still
   arriving, of its content or other, under a save and under a tree delete (it and that version
   heads beside the write), and a concurrent version of a conflict copy's content first in display
   order (a head beside the save), a later
   version of a conflict copy's content (a head beside the save), a twin arriving after the write (a
   head, a conflict copy of the old content, on every device) and a tombstone beside a live base and
   its twin (a head beside the save); 32 records signed under the writer's own device ID with its
   base's content (the base, another device's, still in `S` and covered); 40 identical directories
   under a tree delete in three display orders (32 named, every one covered by its vector; the eight
   named nowhere left, the directory back, until the next delete takes them), a directory with 71
   conflict copies at its path (deleted, 32 names, the 40 copies past them left), and a folder
   deleted, by the index alone, while a file beneath it is still arriving, reached through a twin's
   dot or a base's (deleted, which is why the engine writes no such tree delete, 4.4 "A tree
   delete"); a conflict copy written beside the path (its
   record a base of the path's file ID; after a write over the conflict, the base of its own path,
   and no longer of the original); a store whose greatest counter lies years ahead of the clock at
   open, after the clock was set back (the folder opens, nothing is removed, no issue, the
   high-water mark kept, and the next write takes a counter above every one held); **an archived
   version from a fast clock**: V, written on a device whose
   clock was more than a day fast, its counter more than `MARK_SLACK` above every other counter held
   and the clock floor, archived on a fault F (at open the stored mark, at V's counter, is accepted,
   not reported corrupt; the next write's counter is above V's, so it covers and names V and names
   F, and every device holds it, no writer fault), and a store whose only counter years ahead of the
   clock is an archived version's (the folder opens; the same); **no heads from opaque records**: a
   version V on the disk, then a record N of an unknown `kind` that names V (V dropped, the path's
   base none, the file off the disk, to the archive, and V kept as an archived version) and the same
   two records in the other order (the same disk); a shared writer fault F that names V (the same,
   and the next write at the path, with `S` V's archived version, covers and names V and names F,
   which every tier then drops); a tree delete held at that path besides (the base is the greatest
   tree delete held there, by record hash); N naming V but not V's twin T (T a head: the file stays,
   nothing archived or remembered); N naming one head of a conflict, V1 at the path with V2 as its
   conflict copy (V2 the one head, at the path, no copy, V1's file to the archive as a replaced
   version, nothing remembered); N naming both heads, V1 at the path and V2, whose conflict copy a
   write over the conflict elsewhere has made a version Q at the copy's own path, delivered Q then N
   (the copy on the disk is Q's base at its own path and stays; only V1's file goes to the archive)
   and N then Q (the copy goes to the archive with V1's file, then Q is put at its own path: the
   same disk at the end of both orders); **the returning device**: D archives V on F, E missed F and
   holds V on its disk, and D's person restores V from the archive and saves it unchanged (D's write
   W covers and names V and names F; E, receiving
   W, drops V as covered and keeps W's content, with no conflict copy, and a sealed peer that held V
   drops it by W's name), the same with F reaching E before W (E archives V and keeps it as an
   archived version, its copy kept with the warning; W then covers V, which drops E's archived
   version and ends the keep: the same disk at the end), the same saved with changed content (the
   same, E's old file going to its archive), and E's own edit V2 of V, made while it was off (V2 a
   head beside W, a conflict copy: the stated residual); an archived version dropped when a version
   this release reads arrives at the path and covers it, when one arrives that names it, when this
   release comes to read N (a newer release reopening the store), and when an applied tree delete
   above the path covers it, and one that no watermark drops (past `TOMBSTONE_HORIZON` after its
   archiving, the next write there still covers it); **an archived version held again**: F dropped
   by a write Y made elsewhere that names F and does not cover V,
   then V offered again (V held, its archived version dropped, its copy kept until V is back on the
   disk as a base; the next write's `S` holds V once and its `replaces` names V once); **a second
   loss of heads**: after F took V, a concurrent version X that does not cover V arrives (X on the
   disk, V's copy and the warning kept, V still an archived version), then a fault F2 that names X
   (X archived beside V; the next write covers and names both, ending both keeps); a tree delete
   written over a directory with V's archived version beneath it (its vector covers V and its
   cleanup names V; V's archived version dropped and the keep ended; E, which missed F, drops V on
   receiving it, and a sealed peer by the cleanup), and the same with more than 32 device IDs
   beneath the directory, the pruned vector leaving V uncovered (no tombstone at V's path, no
   cleanup naming V, V still an archived version with its copy kept: the stated residual); an
   archived version that fails its check at open (dropped and reported; the next write at the path
   does not cover V, so E keeps V beside it, a conflict; the copy kept until that write); 40
   archived versions under one write (32 covered and named, the eight left for the next write); an
   old release's tree delete over a directory beneath which one path holds only N (the tree delete
   neither covers nor names N, nor does its cleanup; on the old release the directory leaves the
   disk, kept by no opaque record, and N stays opaque; on a release that knows the kind, N is a head
   and its file comes back with the directories it needs, unless the tree delete's join reached a
   later record of N's device beneath the directory, 4.4 "Why it is safe" 8a); for the engine (phase
   1): the copies archived on a fault, kept past the archive's retention, and with versioning off,
   while a head that does not cover their version is held at the path, until this device saves at
   the path (the keep ended, the copy then under the archive's retention, or gone at once with
   versioning off), until a version from elsewhere that covers theirs arrives, until this release
   reads N, or until their version is a base again; and the warning's text on a write holder (saving
   ends the keep, so restore first), on a read holder, for an unknown `kind`, and with no record
   this release cannot read left at the path (F named by a write Y made elsewhere that does not
   cover V: the warning names no record, and V's copy and the warning stay until a save covers V); a
   base that fails its check at open (dropped and reported, the next write covers nothing, a
   conflict); a rename (the old path's only head a tombstone, the new path one version)
   and the same two records delivered in the other order; an opaque record beside the one head (both
   kept; the next write at the path names it, a shared writer fault, and every tier drops it), 70
   shared writer faults at one path (the next write names its bases and as many as fit 64 names, and
   a cleanup `because` it, in the same commit, the rest), and a record opaque here only because its
   `kind` is unknown (the next write here neither names nor covers it; on a release that knows the
   kind, the two are heads, a conflict); tree deletes: one over a directory of three files and a
   subdirectory (every record beneath it dropped on a read holder, and the cleanup written with it
   naming the four), a version beneath it written concurrently (kept, a head), a version beneath it
   whose device's later record the deleter held (dropped: the residual of 4.4 "Why it is safe" 8a),
   the rename within the directory of that residual delivered tombstone first, nested tree deletes
   (a second tree delete of the same directory covering the first, which its cleanup names; a tree
   delete of a parent covering one of a child), a tree delete whose pruned vector misses a held
   record (the tombstone written after it), and a new file written beneath it afterwards (kept); a
   tree delete over a directory of 20 000 held files judged by the index (obsolete or not with at
   most two queries per vector entry and no walk, the same verdict as a walk), one at `d` beside
   held records at `d-x`, `d.x`, `d0` and `d/x` (only `d` itself and `d/x` beneath it), and one that
   covers only an earlier tree delete beneath its directory (not obsolete: it replaces that one);
   **expiry by the watermark**: a held watermark at `h`, and a tombstone, a tree delete and a
   cleanup at `h` (expired: dropped, with any
   base that is that deletion, and ignored unverified when offered again) and at `h` + 1 (kept); **a
   watermark arriving before the deletions it forgets** (each arriving after it ignored unverified,
   never held, and the version it would have replaced kept, the file staying on the disk) **and
   after them** (each applied, its version dropped and its file to the archive, then dropped in the
   commit that holds the watermark; the version held again once a peer that holds it offers it, the
   file back), the two devices ending with the same records and heads once they exchange; a tree
   delete and its case-(a) cleanup with the watermark between their counters (the tree delete
   expired, the cleanup's group no longer applying, and the cleanup expired by a later watermark);
   **two concurrent watermarks**, signed apart at `h1` < `h2` and delivered in both orders (both
   held, `H` = `h2`; the cleanup carrying `h1` expired once a watermark passes its counter, the one
   carrying the greatest never); a cleanup whose `forget_before` equals its counter (a writer fault,
   `H` unchanged); `H` unchanged when the cleanup carrying a lower watermark goes; **a replayed old
   deletion after a watermark**: the tombstone that `h` expired offered again by a sealed peer
   (ignored unverified on a read holder; on a write holder verified, noted and named in a case-(c)
   cleanup that carries the greatest watermark held), the version it had covered offered again
   (live again: the deleted file reappears), and the same version offered to a holder that has not
   yet held the watermark and still holds the tombstone (obsolete, ignored), the two ending alike
   once the watermark reaches the second; a live version, a base kept only as a base that is a
   version, and an archived version, each with a counter below `H` (none expired); the cleanup
   carrying `H` lost from the store at rest (`H` lower until it is fetched again, deletions the
   peers forgot held meanwhile, and the same records once it is back); a folder in which nobody
   writes, holding a deletion and then a watermark above it that a write holder signed earlier
   (the deletion expired all the same);
   and **the counter ceiling**: a record at `MAX_COUNTER` (applied; the device's next counter would
   pass it, so it writes nothing more and raises the issue that the folder must be shared again,
   the dishonest-writer residual of 4.4 "The counter ceiling") and one at `MAX_COUNTER` + 1 (a
   writer fault: covering nothing, raising no high-water mark), the same verdicts on two devices
   whose clocks differ by 10 000 years, and a device whose clock reads past `CLOCK_FLOOR_MAX` (its
   counters at `CLOCK_FLOOR_MAX`, or just above its high-water mark: applied everywhere). Property
   tests (`proptest`) over random histories of writes (some made while a version of the path is
   still arriving), directories made, deletes, tree deletes and renames by up to 64 devices, twins
   among them, with random pruning, arrival orders, exchanges, watermarks signed by random write
   holders at random times, their clocks random, cleanups and replays of old records: (a) no record
   is dropped except by a record that knows it or a later record of its device at its path or
   beneath the deleted directory (4.4 "Why it is safe" 3 and 6); (b) no record covers a record that
   knows it (4.4 "Why it is safe" 4); (c) with pruning on, the records dropped are a subset of those
   dropped with pruning off, on the same history (5 and 7); (d) the live records, the expired ones,
   the heads and the records refused depend only on the records held: not on their order, nor on
   records held and dropped before, nor on any device's clock (two devices fed the same records in
   different orders, one of them after holding and dropping a cleanup group's `because`, judge every
   further record alike); (e) any two read or write holders that end caught-up rounds with each
   other hold the same records and heads (4.5, "Why it converges"), within `MAX_RECONCILE_PASSES`
   passes or over the rounds owed after, those a rise or fall of the greatest watermark owes
   included, with each device's wall clock random, by any amount; (f) a
   sealed peer drops a record only when a held record or a held cleanup group that applies names it
   (4.4 "Why it is safe" 11); (g) once replays stop, a sealed peer that a write holder meets holds
   the same records as that write holder after the rounds its cleanups owe, short of stale copies
   that a cleanup the write holder holds names in a group that no longer applies, which follow once
   a watermark has expired that cleanup (in a model of these rules, with vectors pruned
   to 3 entries, at most four rounds, and two after such a cleanup is forgotten); (h) a cleanup
   replayed at any later point removes no record written after it (12); (i) two records with one dot
   are both held on every tier, and two devices that hold one each find the difference and end
   holding both (13); (j) a reopen of the store gives the same index; (k) no local write or scan's
   tree delete covers a held version whose content was not on the writing device's disk (a base
   there, a twin of one, or an archived version), unless a base or twin there covered it or is a
   later record of its device there, for a tree delete at or beneath its directory (4.4 "Why it is
   safe" 9 and 8a; this is the index's promise, and the engine first asks it whether a tree delete
   would cover such a version, 4.4 "A tree delete"); (l) for every tree delete, the index of 4.4
   "Judging a tree delete without a
   walk" finds the same held records covered as a walk over every record held beneath its directory
   does, nested tree deletes included (in a model: 135 470 tree deletes over paths that
   share prefixes, all alike); (m) a device's set digests equal those computed afresh from the
   records it holds, after any sequence of changes; (n) the greatest watermark held depends only on
   the records held, never falls while the cleanup that carries it is held, and expires the same
   tombstones, tree deletes and cleanups, and only those, in any arrival order (4.4 "Why it is safe"
   14); (o) no record but a tombstone, tree delete or cleanup is dropped by expiry, and every
   version that is live again after its deletion expired was held by some device or sealed peer, or
   replayed from a kept copy, when the watermark came (14); (p) the index by counter of 4.4 "Finding
   what expires" drops, at each rise of the greatest watermark, the same records as a scan of every
   record held, and a write holder's check finds the same candidate as a scan, never at or above the
   counter of a record that arrived less than `TOMBSTONE_HORIZON` before the check's clock reading,
   whatever the readings, and signs it only when, by that scan too, it passes
   a tombstone, tree delete or cleanup with a `because`; and, at open, a stored high-water mark
   above the greatest counter held (bases and archived versions included) and the clock floor by
   more than `MARK_SLACK` is reported corrupt and replaced, one of `MAX_COUNTER` beside a held
   record at `MAX_COUNTER` is accepted with no report, and so is one of `MAX_COUNTER` beside a
   greatest held counter of `MAX_COUNTER` − 5, within `MARK_SLACK` (the device writing nothing
   more), while one of `MAX_COUNTER` + 1 is reported corrupt (connection-free vectors).
   **Giving up a version** (to come; 4.4; the engine for what the disk shows and what is fetched): D
   writes V over V0, its record travels and its content does not, and D's disk is back at V0. D may
   not write the path; D gives V up (V listed, neither covered nor named, V0 covered); D saves
   again, and so do two other devices, one after the other (each lists V, none covers it); a device
   E that was away all the while with V on its disk returns (V a conflict copy on every device, no
   file of E's in its archive), the same with V only at a sealed peer, and with V in two parts at
   two peers; the next save made with the copy on the disk covers V. The same with nothing at the
   path (a tombstone that lists V; the path empty everywhere; the file back when E returns); with
   the directory above deleted afterwards (path by path, no tree delete, V still set aside); with V
   written by another device; with V a base whose file is gone (no longer a base, not covered); with
   V's content arriving just before the commit (nothing is given up); **with D having saved U over
   V0 after its restore, before it met V's record** (`S` is U, whose dot is above V's: V listed, not
   covered, E's file kept), and with U saved over by J, which holds V's record (J lists V) and by
   one that does not (V covered: 8d), and by one that holds, beside U, a tombstone listing V but not
   V's record (J lists V); D giving up V at one path while V' at another is missing too (that path
   still refused); D lacking two versions of its own at the path, one given up (refused until both
   are); D or J holding W but not yet V's record when it saves (V listed all the same); W a
   tombstone, a concurrent file edited beside it, then saved over (V listed throughout). **The
   version before**: J's disk shows V0 when W, made from an older version, or a tombstone, arrives
   (V0 written again, a head beside W), with two such devices (twins, one copy), on a read holder
   (in the archive with the warning, with the archive off too), on a write holder that lacks another
   version of its own there, or has it on the disk (V0 written as a file of its own beside, the
   other version neither covered nor listed; in the archive with the warning, with the archive off
   too, where the copy has no place or J lacks a version of its own at the copy's path as well),
   beside a live head X with V0 a conflict copy (X not covered), and where W covers V0 (nothing
   written); D's disk back at V00, older than V0, D giving V up and saving twice before J returns
   with V0 (V0 not covered by either save, a conflict copy); V0 by another device than V. V made
   elsewhere from D's own V0, D restored to V00 giving V up and another device saving over that
   before E returns with V0 (V0 kept); V0 named by a cleanup group `because` of V (V0 written again
   all the same, and a read holder's copy kept in the archive); V0 a stale copy when D gives V up
   and saves (neither save names V0). V made by K from D's V0 and given up by J, D restored to V00
   and saving, another device saving over that, V0 back (kept, by rule 4 (b) with V already set
   aside); 32 entries under D's own ID that name versions which do not exist, on a live record
   outside `S`, with D's V set aside (V listed, 4 before 5); more dots under 5 than places (its
   order). **Entries that end**: V edited into Y elsewhere, D then saving with W and Y on its disk
   (V not listed), the same with V's record held nowhere there, and F returning with V (nothing
   comes back); a commit that drops Y's record for one with an entry over V, and over a version
   older than V (a round owed at once toward a read or write holder, once per `WATERMARK_INTERVAL`
   toward a sealed peer); a file deleted on one device while saved on another, 40 times over (no
   tombstone listed, the path still written); the same with the deleter's file never saved over, a
   third device's concurrent file at the path, and the edit's content always late, 40 times over (no
   entry stays); two records with V's dot (both set aside); an entry's floor over a base with an
   entry of its own. A tombstone that lists V, expired (V waited for again). `given_up` naming the
   record of another path, a directory, a tombstone, a version replaced or one never held (nothing
   set aside); 32 entries, and 33, a device of 31 bytes, a floor at its counter, a counter at the
   record's, unsorted, repeated, or in a tree delete (writer faults); 32 entries naming versions
   that do not exist, on a live record outside `S` (the path still written); a conflict whose heads
   list 40 versions between them (those not held live left out first, from the last in the order of
   `given_up`; with all 40 held live, `S` smaller, exactly the last in its order left out and still
   a head); **a forged head shown at the path that lists 32 versions which do not exist, and a
   version of the same device below its counter, its content withheld** (every device writes,
   deletes and renames the path, the withheld version listed each time; the same with 33 withheld:
   written with `S` empty, the forged head a conflict copy); 33 versions of the device's own there,
   none on its disk (not written); 33 versions by other devices given up at once (32 with the first
   write, the last with the next). The display order of a file, a version set aside with a later
   `mtime_ns` and a tombstone with the latest; the first other head at the path on a device that
   lacks the version, the same heads in the index of one that has it; the status that says so;
   `bytes_needed` without V at a key holder, with it at a sealed peer; a directory deleted where
   only a base has an entry (path by path). **By itself**: a save over V goes out with V given up
   and no issue, a deletion and a rename too; nothing is written while the disk shows no change at
   the path, V keeps nobody from writing, or it is another device's; V's content in the file at the
   path (only the index was restored; used at once), in the archive, and in an archived conflict
   copy (used after the day, before any ask), nothing given up; in the archive a file of V's size
   that differs, and one that cannot be read; each condition failing alone: just before
   `GIVE_UP_DELAY` and just after, across a restart; a chunk of V having come since; no connection;
   none with a round caught up since the folder opened; the clock set back past each stored reading
   (its span again), V first held, and the save made, under a clock two years ahead (the save goes
   out a day after the clock is right, and with a peer that sends V a chunk a day the issue comes 7
   days after), and the clock a year ahead (2 and 5 still hold it back); the connection whose round
   ended caught up closed, another without such a round open (nothing asked). A version under the
   device's ID made of chunks it has, with a wrong size, or with a wrong `plain_hash`, and one whose
   last missing chunks arrived wrong for it (given up after a day, with no ask). The archive's reads
   counted: 32 versions that match one archived file but for the last chunk (one read of it, none
   again until it changes). **The last ask**: V's record pushed while the peer's pass waits after a
   `CHUNK_NOT_FOUND` (asked); a pass a million hashes from V's (asked at once); a peer that said it
   lacked the chunk before, and has fetched it since (sent, nothing given up); half of V at each of
   two peers; a peer that is silent, one always busy, and one that drops only this request (given up
   at `GIVE_UP_WAIT`, not before, the wall clock set a day ahead and back meanwhile), silent ones
   connecting one after another (no longer), and 128 paths with one silent peer (one `GIVE_UP_WAIT`
   and 120 s in all; as much again when it reconnects), a peer that was silent for one ask and has
   the next version, in a backoff of 64 s as the next ask begins (V sent, nothing given up), and one
   that has sent another chunk since and takes five minutes for V's (the same); one peer that
   answers `CHUNK_NOT_FOUND` at once while another sends V half an hour later (nothing given up), a
   peer that connects during the ask and has V, and one that has V and is busy at first (asked
   again, V sent); the only connection ending (nothing given up); 65 versions at 65 paths (64, then
   the last), and two at one path, one of them not past the delay (nothing written), then both (one
   write); a pass's position and state, and the order of what it asks, the same with the ask and
   without, but for the hash the ask has outstanding; a pass's request for the hash unanswered as
   the ask begins, and the reverse (one request, one reply, the connection open); 64 saves at
   paths that are hidden and a 65th free (the 65th goes out, the 64 are asked for only once shown);
   a path that is hidden as the ask ends (the answers dropped, asked again after
   `GIVE_UP_WAIT`, and V sent by a peer that has it by then). Two devices, each giving up its own
   version at the path, at the same time; a device restored and giving up 32 times over at one path
   (written each time), then a 33rd lost (issue (a) at once, no offer). **By hand**: the offer, none
   just before `GIVE_UP_DELAY`, one just after, for V by any device. **Issue (b)**: a folder open
   half an hour a day with a silent peer (it comes after 7 days, the time connected kept across
   restarts); a file saved again every day while the first save waits (7 days after the first); V
   lost for two months and then a save (none, the save goes out); one 7 days after the save for a
   peer that sends V a chunk a day; none then with no connection, nor for a save made just before 8
   days without one (it goes out within `GIVE_UP_WAIT` of a round, a silent peer connected too); one
   that names a version whose content is here but has no place, without offering to give it up. A
   peer that answers `CHUNK_NOT_FOUND` for chunks it has (V kept, and shown once it serves them),
   and an unattributed peer's `CHUNK_NOT_FOUND` (it answers the last ask, and the device is still
   named as one that may have V). Property tests (a) to (e) and (k) run with versions given up at
   random, by random devices, contents lost, devices away and restored; and (q): a device that has
   held a version listed in any `given_up` drops it only for a version or tombstone from which a
   chain of records, each in the `S` of the one before, leads back to it, a tree delete that covers
   it, or a cleanup `because` of either, short of 8a to 8d and of an entry pushed out of a full list
   (15 (ii)), which the test recognises from the generated history, not from the loss; (r) the
   content of a file on a disk leaves it only for a head linked to it by such a chain, to a conflict
   copy, or to the archive with the warning, short of the same; (s) a record accounts for all that
   the records in its `S` account for, pruning apart.
8. **Exchange** (index for digests and serving, protocol for the decoder vectors, engine for the
   rest; connection vectors unless noted): set digests of an empty subtree (zeros), a leaf of one
   and of 64 records, a node over 65, 65 records at one tag (node form at its 64-nibble prefix, its
   children split by the first nibble of each record hash), a cleanup's key (its record hash twice),
   and a 128-nibble prefix (at most one record, leaf form); 8 000 records at one tag held one at a
   time and then dropped by one cleanup (each change rehashes at most one leaf of at most 64 record
   hashes and at most 128 nodes, counted, not timed); the cached digests after a record joins and
   one leaves a leaf; serving an `IndexRequest` with a matching epoch and `since` (the records above
   it, in local sequence order, each page's `through`), with nothing to send (one empty page
   carrying `through`), with another epoch and with a `since` above the local sequence (one page
   with `reset`; the second also draws a new epoch); a round with state (since, then the root check
   `EQUAL`) and without (the root check, `CHILDREN`, the descent, `RECORDS`, the requester's pushes
   of what the reply lacked); a requester holding nothing (its root digest zeros: one `RECORDS`
   reply of every record); a responder holding nothing in a subtree (`RECORDS`, one empty page, the
   requester's pushes); a `RECORDS` reply over a subtree of more than one page, among them a file ID
   holding many records (pages in ascending key order, the responder keeping only the last key sent
   between pages); the work list's bound (128 levels, at most 1 921 prefixes); a round whose roots
   stay unequal for `MAX_RECONCILE_PASSES` passes against a responder that lies about its digests
   (the round ends, a round owed, started `INDEX_RESYNC_INTERVAL` later); two devices with different
   histories of one path and records each lacks (equal records after the round); decoder vectors: an
   `IndexRequest` with `epoch` 0 and one with `since` of `MAX_LOCAL_SEQ` + 1, a `ReconcileRequest`
   with a 129-byte prefix and one with a nibble of 16, a `ReconcileReply` with outcome 4, with 15
   children, with children on `EQUAL`, with `through` on a non-root prefix (all malformed); sender
   violations: a `RECORDS` reply carrying a record outside its prefix (closed, whatever the
   signature); paging at `max_records = 64` (a page never holds more than 64), `max_records = 1`
   served as 64, a page cut by `max_message_size`, `max_records = 0` and 5000 both served as 4096, a
   reply with nothing to send (one empty page); a page of 4097 records, an `IndexRecords` push with
   `more = true`, a page with `reset` and a record, a page with an unknown `request_id`, a
   `ReconcileReply` answering an `IndexRequest`, and a second request before the first reply's end
   (all `Close(PROTOCOL_ERROR)`); an `IndexRequest` and a root `ReconcileRequest` within
   `INDEX_REQUEST_MIN_INTERVAL` of the previous one, served once the interval has passed, and
   non-root `ReconcileRequest`s served at once; a push arriving between two pages and told apart by
   `request_id`; **a push during a round**: a record the responder comes to hold after the folder
   opened, while the requester's round is under way, pushed at once and held at the end;
   **cursors**: pushes counted
   after a round (the cursor at the last push's `through`), not counted after an empty push, and a
   reconnection that asks from the counted cursor and is sent nothing it already held; **a rise of
   the greatest watermark** (the round it owes, 4.5 "Round owed"): read or write holders Q and Z
   counting each other's pushes, Q holding a version V and a watermark W above the counter of a
   tombstone T that covers V, Z holding T and not W, each pushing what it holds: Z ignores V as
   obsolete, then holds W, which expires T, and owes a round, which brings V (both end holding V and
   W, and Q, which ignored T as expired, the same records as Z), on a read holder and on a write
   holder; the same rise when it expires only a cleanup with no group (a round owed, which ends at
   `EQUAL`); a watermark that raises `H` and expires nothing (no round owed); **the same rise and a
   sealed peer**: write holders A, B and C and a sealed holder N, the folder open on every
   connection between them, N holding a tombstone T and a cleanup with no group that a watermark W
   then expires: when each of A, B and C holds W, it owes a round at once toward the other two, and
   toward N too, the first such round on that connection; A's round with N ends first, and A names
   both in one case-(c) cleanup, which N applies and B and C hold before their rounds with N, which
   name neither again; an hour later a watermark W2 that expires a tombstone T2 that N holds (a
   round owed at once toward the other two, and toward N only once `WATERMARK_INTERVAL` has passed
   since W's, and that round names T2; N keeps T2 meanwhile); and the same with N reporting the
   write tier (each round owed at once); **a false report**: a read or write holder Q that reports
   the sealed tier to a write holder Z, Q pushing a version V that Z ignores as obsolete while it
   holds the tombstone T that covers V, and a watermark W2 that expires T coming to Z within
   `WATERMARK_INTERVAL` of an earlier change of `H` (no round owed toward Q until that interval has
   passed; then V comes, nothing is dropped, and both end holding the same records); **a fall of the
   greatest watermark** (4.4, "Expiry by the watermark"): read or write holders Q and Z counting
   each other's pushes, Z coming to hold a watermark W, and Q a tombstone T dated below it, each
   from a third peer, their pushes crossing (Z ignores T as expired); Q then holds, from the third
   peer, a cleanup C that a dishonest write holder signed, naming the cleanup that carries W, and
   pushes it, and refuses W as obsolete when it arrives; Z holds C, which lowers its `H` below T's
   counter, and owes a round toward Q, which brings T (both end holding T and C, and neither W), and
   toward a sealed peer at most one per `WATERMARK_INTERVAL`; **the empty push**:
   pushes dropped while the send queue is full, then the empty push, the round owed and the round; a
   second empty push within `INDEX_RESYNC_INTERVAL` of the first owed round's start (the flag kept,
   a second round started once the interval has passed, and the record dropped in between held at
   the end); an empty push arriving while an owed round runs (the next one after it); per-peer
   state: dropped after `PEER_STATE_HORIZON` on a fixed clock (the next round reconciles), and the 4
   097th peer evicting the one longest without a round; a request with the right epoch and `since`
   of `MAX_LOCAL_SEQ`, twice on one connection (a reset each time, a new epoch only the first time);
   a device whose next local sequence number would pass `MAX_LOCAL_SEQ` (renumbered from 1 under a
   new epoch, every peer reconciling once); a pass stopped at `MAX_PASS_REQUESTS` (never quiet, even
   when it brought nothing) and finished by the next one; a pass and a Since reply whose records
   were skipped because the store refused them, and the same while the folder was paused (not quiet,
   no cursor moved, a round owed); a cleanup taking a local sequence number (pushed with its
   `through`, and served in a Since reply); a `CHILDREN` reply for a 128-nibble prefix, one
   answering a zero digest, and a `RECORDS` reply of 65 records at a 3-nibble prefix answering a
   non-zero digest (each a sender violation, closed); a `RECORDS` page carrying `through` and
   requests with `request_id` 0 (malformed); timeouts: a connection whose unsent count has not
   fallen for `IDLE_TIMEOUT` (`Close(TIMEOUT)`), and a long paced transfer whose queue never empties
   but keeps falling (kept open); a reply whose next part has not come `REPLY_PAGE_TIMEOUT` after
   the previous one while Status frames and pushes of duplicates keep arriving (`Close(TIMEOUT)`),
   one whose responder answers every chunk request `CHUNK_BUSY` meanwhile (`Close(TIMEOUT)`), one
   whose next page waits behind `CHUNK_OK` replies to the requester's own requests (kept open), and
   one whose next page waits behind pushes that bring new records (kept open).
9. **Chunks** (protocol for the decoder vectors, engine for the rest): `ChunkRequest`, `ChunkReply`
   for the `keys.md` chunk vector, and the three statuses; a reply whose hash fails (forged), one
   whose length fails (writer fault, naming the record), one whose `data` is 4 325 417 bytes
   (malformed, no hash computed), a chunk named by two records of which only one it satisfies (one
   writer fault); `CHUNK_BUSY` for a request dispatched with exactly `MAX_SEND_QUEUE / 2` bytes
   unsent, and the request queued, holding only its hash, for one dispatched a byte below, the chunk
   read from storage only as it is sent; the requester's `CHUNK_BUSY_BACKOFF` on the connection: no
   chunk request there for 1 s after a busy answer, then 2 s, 4 s and so on up to 64 s for busy
   answers to requests sent after each backoff ended, while busy answers to requests already
   outstanding when it began leave it unchanged, back to 1 s after a `CHUNK_OK`; passes: a peer that
   lacks 1 of 100 chunks the requester needs serves the other 99 at once in one pass in ascending
   `cipher_hash` order (one `CHUNK_NOT_FOUND`, 99 `CHUNK_OK`), the missing hash asked of another
   open peer at once, and no next pass to that peer until its Status shows a greater `chunks_stored`
   or a round with it completes, and not before 1 s; a Status that comes inside the first window
   (deferred, then acted on when the window ends) and two that come inside it (one pass); a freed
   hash after a Status spent the first window (acted on in its own, 1 s after the latest
   `CHUNK_NOT_FOUND`) and one while both windows are spent (deferred to the end of the first of
   them); a peer that answered `CHUNK_NOT_FOUND`, then fetches the chunk from a
   third peer and sends a Status with a greater `chunks_stored`, asked again in the next pass and
   serving the chunk on the same connection (`CHUNK_OK`); a request with no `cipher_hash`
   (malformed); an unsolicited reply (`Close(PROTOCOL_ERROR)`); a request from a peer that reports
   the sealed tier (served); a request for a hash the holder does not hold (`CHUNK_NOT_FOUND`,
   connection kept), and `max_requests_in_flight` such requests at once, then as many again for
   other hashes (all `CHUNK_NOT_FOUND`, connection kept); one request more than
   `max_requests_in_flight` outstanding (`Close(PROTOCOL_ERROR)`).
10. **Close** (protocol) for every reason, with and without `detail`, and one whose `detail` holds a
    control character (not shown).
11. **Status** (protocol for decoding, engine for what is sent and when): one per open folder, the
    first after the first open carrying a `device_name`, and `chunks_stored` 0 in the first Status
    after the folder opens on the connection; one whose `chunks_stored` grows between two Statuses
    and stays put after a chunk is freed; fifty chunks stored within one second (one Status sent for
    them, not fifty); `extra_versions` on a sealed holder with two stale copies and one real
    conflict (3) and on a read holder with that conflict (1); and one whose name holds a control
    character (`Close(PROTOCOL_ERROR)`).
12. **Cleanups and the sealed-peer rule** (protocol for decoding, index for each outcome, engine for
    when a cleanup is written and sent; on a sealed holder unless named): a record that names the
    one version held at its file ID (the version dropped, the record held); one that names nothing
    held (both kept); a stale replay of an old version that no held record names (kept beside the
    head); a stale replay that the held head names (refused as obsolete); the NAS case: V1 held, V3
    arriving naming V2 (V1 and V3 held), then a write holder's round with it (V1 verified and noted
    as a stale copy, the cleanup at the round's end naming V1 `because` V3, V1 dropped and its
    chunks freed), and the same when the write holder writes V4 first (V4 names V3 and V1); a
    cleanup group whose `because` is not held (waiting; applied when that record arrives, and never
    before); a group with empty `because` naming an expired tombstone (dropped); a cleanup with no
    group (held like any record, its key in the digests its record hash twice, until a write
    holder's case-(c) cleanup names it once a watermark has expired it); a cleanup naming a
    record not held (nothing; the record refused when it arrives later); a cleanup replayed after a
    later version of a named file was written (the later version kept); a tree delete over 100 000
    records with its seven cleanup records (every record dropped and its chunks freed, the tree
    delete kept); a later cleanup naming an earlier one (the earlier dropped); on a read holder, a
    cleanup naming a record its vectors already replace (no change) and a cleanup naming an opaque
    record (dropped); a read holder that meets a sealed peer holding stale copies (a caught-up
    round, the copies kept, no round owed); two records with one dot reaching two sealed peers one
    each (their digests differ, and both end holding both); a group whose `because` record is then
    replaced by a later version (the group no longer applies: a named record offered again is held
    as a stale copy on a sealed holder until a write holder names it again, and judged by coverage
    and the watermark on a read holder); two read holders, one that held a group's `because` and the
    group, and one that received the cleanup after the `because` had expired, offered the record the
    group named (both hold it, or both refuse it, never one each); a replayed old tombstone, offered
    to a sealed holder after the case-(c) cleanup that named it was itself named away (the version
    it names, live at the read holders, dropped there until a write holder's round names the
    tombstone again, then held again); on a write holder (engine): a stale copy offered with a
    forged signature (verified before it is noted: closed), the same copy already named by a held
    cleanup whose group applies (not verified, not noted, no new cleanup, and the round's
    reconciliation sends the peer that cleanup), a peer past `MAX_PEER_NAMES` in the window (not
    noted, a log line), a round at whose end a cleanup was issued (a round owed, which ends at
    `EQUAL`), and a forgotten record noted in a round during which a cleanup a dishonest write
    holder signed names the cleanup that carries `H`, so that `H` falls below the noted record's
    counter (the note judged again against the watermark the round's cleanup carries, and dropped,
    unnamed: no case-(c) group names a record above its cleanup's watermark); file IDs for the fixed
    paths of `keys.md` §9 item 13.
13. **The watermark's policy** (index for the candidate, the arrivals and the index by counter,
    engine for when a write holder checks and when a watermark is sent; on a write holder unless
    named; the item's number, once the clock rule's at the handshake, is reused): the candidate,
    with a tombstone that arrived one microsecond less than `TOMBSTONE_HORIZON` before the clock
    (none) and one exactly that long before (its counter), a younger tombstone with a lower counter
    beside an older one (the candidate the greatest older counter below it, or none), a cleanup
    counted like a tombstone, and a tombstone this device never held, dated below the candidate
    (expired when it arrives, its file back); the test of an old record without
    overflow: a stored arrival of 2^64 − 1, one a microsecond later than the clock and one equal to
    it (none old, nothing overflows), and a clock reading of 2^64 − 1 beside an arrival of 0 (old);
    **what holds forgetting back**: a tombstone that arrives late, dated below three others held a
    year (no candidate passes it until it, too, is old here, a year later, and then one passes all
    four), the same while another write holder that held all four a year signs (every device forgets
    them then), and a tombstone dated `H` + 1 that a dishonest write holder signs anew every day, at
    a new path each time (no candidate above `H` on any write holder for as long as it goes on; no
    version dropped); a candidate above `H` (a cleanup with no group signed, its `forget_before` the
    candidate, computed in the commit that writes it, pushed on every connection where the folder is
    open), at `H` (nothing signed), and due in a commit that writes a round's case-(c) cleanup (no
    check there, that cleanup carrying `H`; the check, made at once in a commit of its own, signs
    the candidate in a cleanup with no group); **no echo**:
    a candidate above `H` that passes only cleanups without a `because`, one with no
    group carrying a watermark, one with no group and no watermark, and a case-(c) cleanup whose one
    group has an empty `because` (nothing signed), and the same with a tombstone among them, or a
    case-(b) cleanup (signed); a write holder that runs a round every day with a sealed holder,
    deletions arriving every day for a year and then none for two years (each round's case-(c)
    cleanup naming what the last watermark forgot, and nothing signed after the watermark that
    passes the last deletion, a year after it arrived: the last case-(c) and watermark-only
    cleanups held at both);
    a write holder that signed every day for a year, a deletion arriving each day, and then holds no
    new deletion for two years (nothing signed after the last watermark that passes a deletion; the
    watermark-only cleanups of that last year held, at most one a day), and the same with a deletion
    arriving after the first of those two years (once it is old, a year after it arrived, one
    watermark passes it and every watermark-only cleanup held, which every read and write holder
    then forgets); a folder in which nothing is deleted for three years after one deletion (one
    watermark, a year after the deletion arrived, and none after it, the cleanup carrying it held);
    **the checks**: one when the folder opens, after the open's check of the store, one when the
    device resumes from sleep with the folder open, and one at least every
    `WATERMARK_CHECK_INTERVAL` of monotonic time while it stays open; a device open from 9:00 to
    11:00, which signed at its 9:00 check, opening the next day from 8:30 to 10:30 (nothing signed
    at the open's check, 23.5 hours by the wall clock after a signing made in an earlier opening;
    signed at the 9:30 check, 24.5 hours after it: about once a day while the candidate rises); a
    device that keeps the folder open and sleeps 22 hours a day (a check each time it resumes, and a
    watermark at the first check a day or more after its last signing by the monotonic clock, which
    counts the time asleep: about once a day); two checks within `WATERMARK_INTERVAL` of the last
    watermark signed (one signed); a wall clock set back below the last signing made since the
    folder opened, and one set a day ahead of it (nothing signed until `WATERMARK_INTERVAL` of
    monotonic time has passed since that signing, whatever the wall clock reads), the same with the
    last signing made before the folder opened (signed at the open's check, the wall clock reading
    earlier than that signing's stored reading counting as passed), a clock set back, and one set a
    day forward, before every hourly check of one opening (one watermark per `WATERMARK_INTERVAL` of
    monotonic time), and a clock set a day forward before each of many opens in one day (one
    watermark at most per open); a device that has signed none in the folder (signed at its first
    check whose candidate passes `H` and a tombstone); every cleanup it writes carrying the greatest
    watermark it holds; a read holder and a sealed holder (no arrivals kept, nothing signed);
    arrivals kept across a reopen, missing at open (the open's reading), later than the clock at
    open (kept as stored), and for a record dropped and held again (a new arrival);
    **a device with a wrong clock**: a write
    holder whose clock is set forward six months after a deletion arrived (it signs six months
    early; every device forgets the deletion, and the file comes back from a device that held the
    old version and never saw the deletion, and from no other), one whose clock runs steadily ten
    years fast (it signs a year after arrival), one whose clock is set back a year (a year late),
    one whose clock is set a year further ahead before each day's first check (each cleanup it holds
    forgotten about a day after it arrived, so that an old version replayed to a sealed holder every
    day is named again every day or two: `threat-model.md` TM-22's shortened bound), a device whose
    clock reads 1970 and that holds little of the folder (its deletion dated below the
    watermark: expired on arrival, the file back on it), a deletion by a device that had not yet
    held a fast clock's lead (expired on arrival), and two peers whose clocks differ by 366 days and
    by ten years (they sync; no Hello carries a clock); **the worst case**: a write holder holding
    deletions that arrived over the past year whose clock jumps 366 days ahead, and one whose clock
    jumps 10 years ahead, whether a person or a faked network time set it (at its next check it
    signs the greatest counter it holds; every read and write holder that holds the watermark
    forgets every tombstone, tree delete and cleanup at once, and their versions held elsewhere come
    back; a tombstone dated a day before that counter, still on its way to a read holder, expires on
    arrival there and is undone, the version it would have replaced staying; no version dropped by
    expiry anywhere); **a new device first synced with a wrong clock**: a write holder whose first
    arrivals were recorded at 1970 (a clock reading of 0) and whose clock is then corrected, with no
    record arrived since (at its next check it signs the greatest counter it holds: every deletion
    forgotten at once), with one tombstone arrived since, correctly dated, whose counter lies among
    those it held before (it signs the greatest counter below that tombstone's: the deletions dated
    above it kept, those below forgotten), and with one arrived since whose counter is above every
    one it held before, as a new deletion's is (it signs the greatest counter it held before: every
    deletion it held then forgotten at once); **a machine back after a year**: a write holder
    holding nothing that arrived within the year, whose clock boots reading 1970 and that receives
    the folder's records before its time is synced (arrivals of 0; nothing signed while the clock
    reads 1970; at the first check after the sync it signs the greatest counter of them: every
    deletion forgotten at once); **a restored backup and the floor**: a write holder restored from a
    store a year old (its arrivals kept, records fetched again arriving anew, its candidate no
    earlier than without the restore, its `H` raised by index sync, and a watermark it signs below
    `H` changing nothing; a file that came back at its peers after a deletion the store still holds
    was forgotten is missing there until the watermark arrives, whose commit expires the deletion
    and owes a round that brings the file back), its next counter above every counter it used before
    the backup when its clock is right (the floor), and, with its clock behind its last write, the
    A2 residual of 4.4 "Why it is safe" 8c.
14. **Compatibility** (the integration suite's matrix of the last two released binaries against each
    build, section 6): a record of a `kind` the older binary does not know, written by the newer
    (the older holds it opaque, shows it as an update it cannot read, and its writes at that path
    neither name nor cover it; the newer holds both as a conflict, or drops the older's write's
    predecessor as usual); the same record written over a version the older had on its disk (the
    older archives its copy and keeps the version as an archived version, which its next write
    there covers; the newer holds that write and its own record as a conflict), and the older's
    tree delete over the directory holding that path (the newer keeps the record, with its
    directories); a shared writer fault at a path, met by both binaries (each binary's next
    write at the path names it, and both drop it); and every check of step 7 but the one on `kind`,
    run on the same fixed records by both binaries (the same verdicts).
15. **Relayed connections** (engine with `net`'s transport; connection vectors; 3.1). In 1.0: a peer
    that asks for circuit relay v2's HOP or STOP or for DCUtR (each answered `na`, the connection
    and its folders unaffected), and an address through another device in peer exchange, a DHT entry
    or an invite (skipped whole, the device in the middle not dialed, the others used); and, on the
    connection a meeting brought, a folder whose direct-connections, DHT or hole-punching switch is
    off, treated as paused (not proven; the peer's proof REJECTED), while the others open. In a
    version with coordinators or relays, those of relays only where it has them: on a circuit
    through a public relay, a folder whose public-relays switch is on opens and syncs, on the stream
    the side the circuit reached opens, and one whose switch is off is not proven (no FolderProof
    sent) and its proof is answered REJECTED; with no folder's switch on, no Hello is sent; a stream
    of this protocol opened by the side that dialed through the device in the middle, on a circuit
    either side takes for a public relay's or for punch-only (refused); a circuit through a device
    reserved with only for a punch, and one whose stated limit is 60 s or 64 KiB though the device
    in the middle presents itself as a public relay, are punch-only (the admission handshake only);
    the two sides judging one circuit differently, the device to be reached taking it for punch-only
    and the requester for a public relay's (the requester opening no stream, the admission handshake
    on the stream the device to be reached opens, no folder open on the circuit, then the punch),
    and the other way round (the requester opens no stream and answers the other side's FolderProofs
    REJECTED, so no folder opens on the circuit, and an ACCEPTED proof of its own admits it to the
    punch); on a punch-only circuit, with every public-relays switch off: a requester that is a peer
    of a folder whose settings allow a punch through that coordinator (no handshake: the punch
    starts at once), one that is a peer only of folders whose settings do not (at never, or at a
    level that does not allow that coordinator: not known, so the handshake, in which those folders
    are paused and its proofs for them REJECTED), an unknown one whose FolderProof is ACCEPTED
    (admitted: no FolderProof sent back, no folder open, and an `IndexRequest` after it
    `Close(PROTOCOL_ERROR)`), one whose proofs are all REJECTED (not admitted, no address sent,
    `Close(NO_COMMON_FOLDER)`, the circuit closed), one still not admitted when the attempt's 10 s
    run out (refused alike), a fifth and a sixth FolderProof from the requester (each answered
    REJECTED, the connection kept, the 257th `Close(PROTOCOL_ERROR)`), a requester that takes the
    circuit for a public relay's and proves five folders at a device to be reached that takes it for
    punch-only (the first four examined, the fifth REJECTED), more than four from a device to be
    reached that takes the circuit for a public relay's, at a requester that takes it for punch-only
    (each answered REJECTED, the connection kept), six requesters admitted at once against a cap of
    4 in all (the first four admitted, the fifth and sixth refused with `Close(NO_COMMON_FOLDER)`,
    counted toward the caps through their coordinators only), the 21st admission in a minute
    likewise, and, on a circuit the side that dialed takes for a public relay's, no stream within
    `HELLO_TIMEOUT` of the channel's set-up (the circuit closed with no Close, the session counted
    as refused: no new one for 1 minute), a requester whose channel's peer ID differs from the one
    the STOP named (refused, no Close), and a STOP from a device in the middle that the device holds
    no reservation with (answered NO_RESERVATION, counted toward no cap); the requester's side (it
    opens no stream of this protocol, runs the handshake only on the one the device to be reached
    opens, proves only folders whose settings allow the punch, and answers a FolderProof sent to it
    REJECTED); six circuits refused at admission within a minute through one coordinator (a seventh
    through it closed with no handshake, and one through another coordinator admitted); the peer
    exchange of a device's coordinators (one listed on a connection where a folder whose settings
    allow a punch through it is open, and not on one where only folders that do not allow it are
    open); a folder's public-relays switch turned off while it is open on a relayed connection
    (`Close(SHUTDOWN)`); a relayed session cut before a round completed, twice (no new one for 1
    minute, then 2), then a session that completes a round and one cut after it (back to 1 minute);
    a direct connection to the same peer opening with the same folders (the relayed one closed with
    `Close(SHUTDOWN)`); and, on the direct connection a punch brought, a folder whose
    direct-connections switch is off, and one whose hole-punch level does not allow the coordinator
    that timed it, treated as paused (not proven; the peer's proof REJECTED). `net`'s own tests
    carry the rest of `threat-model.md` TM-25, those of addresses, SO_BROADCAST and the counts in
    all (a fifth meeting at once and a 21st in a minute not started) from phase 2, for meetings, and
    the others with coordinators: the addresses a punch accepts, one test for each block it refuses
    and for each range that carries an IPv4 address, with an embedded address that passes and one
    that does not, among them fec0::1, ::192.168.1.1, ::808:808 and 1::1 (outside 2000::/3:
    refused), ::ffff:8.8.8.8 and ::ffff:192.168.1.1 (mapped: both refused), 64:ff9b::808:808
    (passes) and 64:ff9b::c0a8:101 (refused), 192.0.0.9, 192.0.0.10, 192.88.99.2, 2001:1::1,
    2001:1::2 and 2001:3::1 (refused whole with their blocks), an address under a NAT64 prefix of
    the device's own network that it knows, a /96 and a /64 one, carrying 8.8.8.8 (passes) and
    192.168.1.1 (refused), and the same two with no prefix known (both pass: the stated residual);
    an address of the side's own, global IPv6 or public IPv4, and the subnet-router anycast
    (interface identifier 0) and RFC 2526 anycast addresses in each of its own /64s (refused); no
    SO_BROADCAST on any socket a punch uses; the caps, an attempt counted toward the caps in all
    only once its requester is admitted (four circuits in admission at once through two
    coordinators, and a known peer's punch through a third still starts); a coordinator's bounds and
    answers; and a coordinator for the devices of its own folders: its relay protocol listed in
    identify and accepted in multistream-select only on a connection where one of its folders is
    open, and listed there once one opens; a reservation and a request accepted on such a
    connection; on one where none is open, where the only such folder is paused, or where the folder
    is open only on another connection to the same device, a reservation refused and a request
    answered NO_RESERVATION, alike for every target, before any table or cap, so that a stranger's
    eleventh request in a minute is still NO_RESERVATION, never busy, and a stranger's flood of
    requests leaves a peer's punch through it unaffected, a peer behind the stranger's own source
    address included (counted by peer ID at most); a reservation dropped once the last such folder
    closes on its connection; a device that wants a reservation there asking only once its folders'
    proofs on the connection are answered and identify lists the protocol there, in either order
    (the listing before the proof results, and after them), not asking while no folder is open (the
    protocol unlisted), and asking again, once, when one opens and the listing follows, and
    accepted; two devices that each share a folder with it, but not the same one, refused (the
    request answered NO_RESERVATION, as for a device with no reservation, before any cap, then
    counted only toward the requester's own caps, so that the eleventh such request in a minute is
    still NO_RESERVATION, never busy, and the reserved device's punches through it are unaffected),
    and two that share one joined; a device listing any coordinator that is a peer of one of its
    folders, whatever its mode, only in the peer exchange of the folders open between the two (not
    in that of another folder, nor in an invite), when identify lists the coordinator's relay
    protocol before that folder opens between them (listed nowhere until it opens, then only there)
    and after (listed there at once); and a requester refused there trying the next coordinator it
    read.
16. **LAN discovery** (3.7, `keys.md` §2.2; protocol for the codec, the announcer and the listener,
    as decoder vectors and as scenarios on a fake clock and a seeded randomness; `net` for the
    carriers and the dials, on a fake LAN and on two network namespaces; the engine for which
    folders open). **Codec**: for the inputs of `keys.md` §9 item 5, both ports `SYNC_PORT`, a
    beacon of one folder (its `lan_id` and three fillers, sorted: 105 bytes), of 5 (8 entries), of
    64 (1 065 bytes) and of 65 (two beacons of 64, under two salts), and each one's TXT strings;
    refused: each length one byte short and one byte long, an `n` of 0, 3, 5 and 128 with a length
    to match, another prefix, version 2, both ports 0, two equal IDs and two out of order, and TXT
    records with a piece missing, a piece of 249 bytes before the last, a key repeated, a key in
    upper case and another string. **mDNS decoder**: a forward compression pointer, a pointer loop,
    a name that takes 17 pointers and a message that takes 257, names of 4 096 bytes together and of
    more, 65 records, a 256-byte name, a datagram of 9 001 bytes with its headers, a source port
    other than 5353, a query with a beacon in its Answer section and a probe with one in its
    Authority section (both dropped), a goodbye (TTL 0: no beacon), an SRV of port 0, and a response
    with two beacons. **Announcer**: a round at
    start, when an interface's link comes up (another Wi-Fi network with the same address included),
    at an address change and at a change of the announced folders, then every 24 to 36 s; two
    interfaces' rounds drawn apart; a fresh salt per beacon and interface, one beacon by both
    carriers; every beacon on an interface at least 6 s after the one before, triggered rounds
    included, so that no minute holds more than ten TXT updates, and rounds that outlast the
    interval from 257 folders; nothing on a loopback or point-to-point interface, and nothing while
    no folder with LAN discovery on syncs; a folder turned off in no later answer; mDNS names drawn
    per interface and again after an address change within the prefix (a goodbye for the old ones),
    after the link went down and up or moved to another network (no goodbye) and after a probe
    conflict, but not after a conflict once probed; three probes with nothing in their Authority
    section before the first announcement; a goodbye when the last folder is turned off, without a
    beacon, and none where a sleep, a link or address change or a failed reading leaves the network
    in doubt; nothing by mDNS on an interface with link-local IPv6 addresses alone, and only queries
    on one with nothing to list; each TXT update announced twice, 1 s apart, and no record sent
    twice within 1 s, announcements and answers together; the cache-flush bit on all but the PTR;
    only temporary IPv6 addresses in AAAA records; every response and answer carrying PTR, SRV, TXT,
    A and AAAA, an announcement all in its Answer section and an answer the rest as Additional
    records; a query answered by multicast with the latest beacon, a PTR query 20 to 120 ms later, a
    known answer with at least half its TTL left out and one with less not, a known-answer query
    whose answer still carries the A and AAAA records, one with the unicast-response bit by
    multicast, and a legacy unicast query, an off-link one and one sent unicast not at all.
    **Listener**, each step in its order: a unicast beacon; a beacon on a /24 point-to-point
    interface; a beacon from the device's own address, from an off-link one, from one inside a /8
    prefix but outside its /16, and from a loopback, multicast, broadcast and unspecified one; a TTL
    of 254, and none reported; a salt heard before, from its first address (a copy) and from another
    (a replay), both dropped; a replay at 5 min 30 s with equal clocks and at 10 min with the
    listener 5 minutes behind (both dropped as replays); the same beacon by mDNS over IPv6 first,
    then by broadcast (a copy; dialed at the IPv4 address the response listed); a response with a
    TXT record alone from a link-local source (dropped unremembered), then the broadcast copy
    (dialed); the fourth beacon from one source within 5 s dropped, and the 513th source evicting
    the least recently seen; the 65th beacon of a burst dropped; the listener's own beacon replayed
    (dropped); a beacon from a peer connected on-link (no dial for a folder open there, nor for one
    open on a second on-link connection to the same peer, but a dial for one open only over a relay;
    a folder no FolderProof has crossed there proven on that connection; more than
    `MAX_OPEN_FOLDERS_PER_CONNECTION` shared folders, the one past it REJECTED there and then dialed
    on a second connection, as is a folder when the connection is at its proof cap; a folder paused,
    so REJECTED, then resumed: dialed on a second connection, where it opens); a peer first reached
    over a punched or off-link connection that then joins the LAN (dialed); a peer with a folder
    open over a public relay that joins the LAN (dialed, the folder opens on the direct connection,
    and the relayed connection is closed, 3.1); a beacon made at the listener's minute ± 5 (found)
    and ± 6 (not). **Dials**: a match, dialed after 0 to 1 s by QUIC, then by TCP when QUIC fails
    within 10 s, and by TCP alone when the QUIC port is 0; the caps (a fifth dial at once, a 17th in
    a minute and a second to one IP address at another port wait; a 17th candidate drops the oldest,
    and a fifth beacon for one candidate its oldest); two beacons kept for one address under
    different tags (the folders of the one that matches proven; when none matches, closed before any
    stream opens, then backed off); the backoff (30 s, 60 s and so on to 10 min, cleared by a folder
    opening and by an address change); an mDNS response from an IPv6 link-local source with on-link,
    off-link and link-local AAAA records (its on-link A record and the first two of its on-link AAAA
    records that are not link-local dialed); an address whose route runs through another interface
    or a gateway, by a more specific route, by a VPN that routes the LAN's prefix, or by a policy
    rule that matches the dial socket's mark (not dialed; `doctor` names the VPN); and a second
    discovery connection to a peer already connected, proving only the folders not open on an
    on-link direct connection with it, with a third refused by `net`'s two connections per peer.
    **Flood** (`threat-model.md` TM-22): 100 000 beacons from 10 000 forged sources with 1 000
    folders on: the hashes within the budget, every table at its cap, and an honest beacon
    afterwards found within one round. **Which folders open** (3.5, step 2): on a direct connection
    with an on-link peer, at both sides, a folder with LAN discovery on and direct connections off
    opens, one with LAN discovery off and direct connections on opens, and one with both off is not
    proven and its proof is answered REJECTED; and on an inbound connection over a tunnel (a
    point-to-point interface), and on an off-link direct connection, from a routed subnet or from an
    IPv6 address no firewall stops, a folder with direct connections off is not proven and its proof
    is answered REJECTED, whatever its LAN discovery switch, and one with direct connections on
    opens.
17. **Unattributed peers** (3.3; engine with `net`'s transport, for each Noise kind against
    `tls-exporter`): a folder opened on a Noise path syncs both ways; it leaves the per-peer state
    of the device's bound connections and its libp2p peer ID as they were, and a recorded peer ID is
    kept when the same device later opens the folder on a Noise path, then dropped when the bound
    state ages out; it adds no address for later dials, no device name, first or last time seen,
    what the device keeps, or folder it holds; it closes no relayed connection and a discovery dial
    still proves the folders open on it; a coordinator for its own folders refuses a reservation or
    a request on it; a requester known only from it is not admitted for a punch, and a key proof on
    a `noise-circuit` admits nobody; its state and bound states share one pool of `MAX_PEER_STATES`,
    the one longest without a round evicted first; nothing it reports counts in a status shown about
    the device or about where a file is kept; in a version with "Free up space", no hold message on
    it is sent or honoured. The simulator's channel counts as bound.

## 9. The index in plain words

This section explains 4.4 and 4.5 with examples, and relays and hole punching (`threat-model.md`
TM-25), and decides nothing. Counters are shown as small numbers; real ones are clock readings in
microseconds, or just above the greatest counter the device has seen.

**What a device keeps.** For each file, only its latest version, as one signed record. Each record
has a **fingerprint**, a 32-byte hash of the whole record that identifies it; in this section the
word means nothing else. Each record carries a short list, its version vector, of the earlier
versions it replaces: "the version that device L wrote at 1000". When a newer record arrives whose
list covers the version a device holds, the device drops the old record. When neither of two
records' lists covers the other, both are kept: that is a conflict, the file shows one of them and
the other becomes a conflict copy. Contents are never merged. Only devices that hold the read or
write key can read that list; devices that hold only the sealed key see far less (below). For them
each record also **names** the versions it replaces, by their fingerprints, in a part every device
can read; in this section "names" means only that. The list never holds more than 32 entries, about
1.5 KB at most, however often the file changes and however many devices change it. A record for a
small file written by one or two devices is about 3.8 KB, of which 3.3 KB is the signature, long
because it must hold against a future quantum computer. The part only key holders can read is
rounded up to 256, 512, 1 024 or 2 048 bytes and up, so that a NAS cannot tell from its size how
many devices wrote the file or how long its name is; that rounding costs up to half of that part,
about a quarter on average. So a small file takes about 4.0 KB with three to seven devices on its
list, 4.5 KB with eight to eighteen and 5.6 KB with more, and each piece (chunk) of a larger file
adds about 75 bytes: typically about 4 KB per file, and up to about 5.6 KB for a small file that
many devices wrote.

**A shared start, a long separation, edits on both sides.** A laptop L and a desktop D both hold
`report.txt` as L last wrote it: record V1, counter (L, 1000), list empty.

| Step | L holds | D holds |
| --- | --- | --- |
| Both start | V1 | V1 |
| Apart for six months, L edits: V2, counter (L, 2000), list "L at 1000" | V2 (V1 dropped: V2's list covers it) | V1 |
| D edits: V3, counter (D, 2500), list "L at 1000" | V2 | V3 (V1 dropped) |
| They meet; neither list covers the other | V2 and V3 | V2 and V3 |
| The person saves `report.txt` on L: V4, counter (L, 3000), list "L at 2000, D at 2500" | V4 | V4 (after the next exchange) |

While both V2 and V3 are held, `report.txt` shows the one with the later modification time and the
other appears as a conflict copy beside it; nothing is lost. When they meet after more than 90 days,
neither remembers where it stopped with the other, so they compare summary hashes (digests) of their
whole indexes, narrow down to the parts that differ, and swap only those: here, one file's records.

**An edit made while an update is still arriving.** D has received V2 from L but not yet its
content, so `report.txt` on D's disk is still V1, and the person edits it there. The list of D's new
version covers only V1, the version it was made from, and not V2, which the person never saw: so V2
and the new version are both kept, a conflict, and neither replaces the other. The same holds for a
delete: deleting a file or a folder deletes only what was on the deleting device's disk, and a newer
version still on its way comes back as a file.

**What becomes of a conflict copy.** Until someone saves the file again, the copy is the second
version the index keeps, shown the same way on every device. The device where the person saves the
file first turns each copy it has on its disk into an ordinary file of its own, beside the original,
which syncs like any other file and stays until the person deletes it; a copy whose name cannot fit
beside a very long path has no place on the disk, and stays a conflict. So every time two edits
overlap, one file is left over, and the index grows by that file's one record, never by history.

**Two devices create the same file independently.** L and D, apart, each create `notes.txt`: VL with
counter (L, 100) and VD with counter (D, 150), both with empty lists. When they meet, neither list
covers the other, so both are kept. If the two contents are identical, the file shows once and no
copy is made; if not, one is the file and the other a conflict copy. The next save covers both.

**A folder deleted.** Deleting a folder writes one record, "delete everything beneath `build/` that
I had on my disk", with a list, inside its sealed part, of what the deleting device had there. A
file someone else saved beneath `build/` without having seen the delete is not on that list, so it
survives: an edit beats a delete. While at most 32 devices wrote what lies beneath the folder,
deleting it adds one record, not one per file; past 32, each file of the devices that did not fit on
the list gets a record of its own as well. Deleting the same folder again later replaces the earlier
deletion record. Devices that cannot read the folder (below) cannot tell what lay beneath `build/`,
so the deleting device also sends a signed **cleanup**: "forget these records", one 34-byte
fingerprint per file. For 100 000 files that is about 3.4 MB in seven pieces, sent once to every
device; devices that can read the folder keep it, and the deletion record, a year or more (below),
and the others until a later cleanup replaces it.

**When a deletion is forgotten: a year or more after it arrived, together.** A deleted file's
record, and a deleted folder's, are forgotten a year or more after they arrived. Every device with
the write key notes, by its own calendar, when each deletion record reached it. Once such a device
has held deletions for 365 days, it signs a short message, a **watermark**: "forget the deletions up
to this point", the point being the newest deletion it has held that long, but never past one it has
held for less. It does not need to have been switched on for the whole year, only when it signs.
Every device that receives the watermark
then forgets the same deletions, whatever its own clock says, and ignores any of them that it is
sent again. Cleanup messages are forgotten the same way. So every device that holds the same records
forgets the same deletions. Each device with the write key can sign such a message once a day, about
3.6 KB, kept a year or more: in a folder
with 64 such devices, about 84 MB. A device signs only when the deletion, or the cleanup with a
`because`, that it passes is old enough, so once deletions stop, the devices stop signing: no device
signs only to forget earlier messages of this kind, its own or another device's, nor the cleanups
that tell a NAS to forget deletions already forgotten. So a folder in which nobody deletes any more
still holds the last year's such messages, at every device, until a watermark that the next
deletion, or a cleanup with a `because`, brings forgets them. That costs a little storage, never a
file.

Forgetting can come later than a year, and nothing promises otherwise. A deletion that reaches a
device late, dated before others it holds, holds back that device's forgetting of the later ones
until the late one, too, has been there a year. And someone who wants deletions kept can keep
holding forgetting back: a device with the write key that keeps signing deletions dated just past
the last watermark, a NAS or a device with the read key that is a device's only link and hands it
the folder's deletions slowly, or someone on the network who cuts a device off and lets the
deletions through late. That costs storage, never a file.

A device that comes back after more than a year, still holding an old copy of a deleted file, brings
that file back as a live file (or as a conflict copy beside a newer one), rather than treating it as
deleted. It is the price of forgetting, and never a loss. In the same way, a
file deleted on a device that then stayed offline for a year or more comes back when that device
reconnects, if a watermark has passed its deletion by then.

**Clocks.** No device refuses another, or a single version, for its clock. A wrong clock costs at
most deletions forgotten early, and the files then
come back; none is lost. Each record's **counter** (the number in "the version that device L wrote
at 1000", above) follows its writer's clock when it is written, or runs just above the greatest
counter the device has seen.

- **The worst case**: a device with the write key whose clock jumps a year or more ahead finds every
  deletion it holds a year old, and signs a watermark that makes every device forget every deletion
  in the folder at once; deletions still on their way when it does are undone when they arrive.
  Every deleted file of which a copy survives somewhere comes back. That can happen by a mistyped
  year; by a new device that first synced with a wrong clock and was then corrected; by a machine
  back after a year or more whose clock is wrong when it starts, before it has set its time from the
  network; and by someone with no key at all who fakes the time a device takes from the network
  (network time that is not authenticated, or a fake mobile phone mast). There is no guard against
  it, and nothing is lost.
- A device with the write key whose clock runs fast, or is set forward, after a deletion reached it
  signs the watermark early, by as much as the clock gained, and every device then forgets that
  deletion early. The file comes back only from a copy that survived: a device that was offline and
  never saw the deletion, a NAS that kept it, or someone with a key who saved the old version and
  sends it again; every device that applied the deletion has already dropped the old version.
- A clock that is ahead or behind by the same amount all year counts the year right, since the
  device counts from when the deletion reached it by the same clock. A clock set back forgets late.
- A device whose clock reads far behind (unset, like a Raspberry Pi that booted without a network)
  and that has seen little of the folder gives its deletions counters in the past, before the
  watermark: they are undone when they reach the others, and the files come back to it. Once it has
  synced, its counters follow the others', whatever its clock says.
- A device whose clock is ahead pushes every later counter in the folder ahead with it, for as long
  as it keeps writing and for as long again after it stops. The watermarks move ahead with the
  counters, so a deletion made by a device that has not synced since can be undone the same way. It
  cuts no one off.
- The time a device shows for a version is the writer's own clock reading, stored with the version,
  so a wrong clock shows wrong times for its own versions and changes nothing else.
- Counters stop at a fixed date, 10 000 years after 1970, the same on every device, and a version
  with a later counter is refused everywhere. A clock that reads later than 5 000 years after 1970
  gives counters no later than that, so the limit never refuses an honest device.

**What a device that cannot read the folder sees and keeps (a sealed peer, such as a NAS holding
an encrypted copy, not a backup against mistakes: changes and deletions reach it too, and what they
took is kept for 30 days only, or not at all if its archive is off).** It sees,
for each version: an opaque number standing for the file (it cannot tell the name), the fingerprints
of the versions it replaces, the IDs and rounded sizes of its pieces, and a signature. From those it
can tell how many files there are and how often each changes, where a file's history forked into a
conflict and joined again, which files share pieces (a copy, or a rename: a new number with the
pieces of a file just deleted), the approximate size of each version, and that a version without
pieces is a deletion, a folder deletion, a directory or an empty file, without telling which. It
also sees when each version arrives and from which device, which usually shows who wrote it; which
files were cleaned up together, and, from a cleanup that a device with the write key sends for
deletions it has forgotten, that those files were deleted, long enough ago for a watermark to have
passed them, and, from the record a cleanup names as the reason for forgetting files elsewhere, that
it deleted a folder; from a cleanup that names nothing, which only carries a watermark, that a
device with the write key forgot
deletions then, so, when that device's clock is right, that some deletion reached it a year or more
before; and the size class of each version's sealed part (256, 512, 1 024 or 2 048 bytes and up),
which says only whether its name, its pieces, the devices that wrote it and, to come, the versions
it sets aside together fit a small class or a large one. It does not see names, dates, device IDs
inside versions, sizes beyond the rounding, or whether a version is a deletion, short of those old
deletions and those folder deletions. From the sizes of a version's pieces, someone who already has
a copy of a file can try to tell whether that file is in the folder: the pieces are cut at places
only key holders can compute, which makes it harder, but published attacks show that this is no full
defence against someone who knows some of the folder's files (`keys.md` §3.2).

- It replaces a version only when a newer one names it, and otherwise keeps both. A NAS that was
  off while a file went V1 → V2 → V3 holds V1, receives V3, which names V2, and keeps both. The next
  time a device with the write key meets the NAS, it sees that V1 is old and sends a signed cleanup
  naming it; the NAS drops V1. Until then nothing is lost: V1 is an old version, and V3 is held
  everywhere. Devices that can only read the folder cannot sign, so they cannot clear such copies.
- Someone holding the NAS key, or the read key, who kept every old version can send them all to
  another NAS, which cannot tell old from new and keeps them all, contents included, until a device
  with the write key meets it and cleans up. Each old version costs that device one check and one
  name in a cleanup, and the same versions can be sent again, and named again, only once that
  cleanup has been forgotten, a year or more later (sooner while a write-key device's clock is
  wrong or faked), however often the file is written meanwhile; one device identity gets at most
  about a million names a month out of a write-key device. Sent again after the file has been
  written, they stay on the NAS until then: the cost is the NAS's storage, not more cleanups. No cap
  is set, since a cap could make a NAS drop the only copy of a real edit: the growth is bounded only
  by the folder's history, every
  version it ever had, because a version a cleanup has named is refused while the NAS holds that
  cleanup and the newer version it was named for. The NAS shows in its status how many extra
  versions it holds (old copies and real conflicts together, which it cannot tell apart), so its
  person can see it grow.
- The same person can take a file away from another NAS for a while: a file that came back after its
  deletion was forgotten is removed again there if they send that NAS the old deletion, until a
  device with the write key next meets it and the file returns. Devices that can read the folder
  ignore the old deletion, so the file is not lost.

**What a device that can read the folder sees.** Everything in the files and their names, and for
every version which device wrote it and when, to the microsecond, offline edits included, as the
writer's clock read it, and which devices wrote the file before; and when deletions were forgotten,
roughly, from the watermarks. The times are to the microsecond so that versions made in several
places nearly at once are told apart.

**The worst case asked about: short-lived machines appending to one log file, for years.** A server
A holds `log.txt`. Every hour four new machines join, each with a new device ID, take the log, add
lines and leave.

| When | What the index holds for `log.txt` |
| --- | --- |
| Start | One record: A's, list empty |
| Hour 1: machine E1 appends after taking A's version | One record: E1's, list "A at 1" |
| Hour 1: E2, E3 and E4 append at the same moment from A's version, without E1's | Up to four records, a conflict: one log shown, the others conflict copies (no merging) |
| Hour 2: E5 appends, holding all four | One record, its list covering A and E1 to E4; each copy becomes an ordinary file |
| After 32 machines | One record; its list is full at 32 entries, and each new machine's entry pushes out the oldest |
| After five years (175 200 machines) | Still one record for `log.txt` (up to four during an overlap), its list at most 32 entries, about 1.5 KB. But every overlap leaves conflict-copy files beside it: up to 3 an hour, about 26 000 a year, each a live file whose record is about 18 KB for a 10 MB log, so about 460 MB of index a year and 2.3 GB over five years, unless someone deletes the copies |

Besides the records, each device remembers, for each machine it exchanged with in the last 90 days,
where it stopped: about 60 bytes each, at most 4 096 per folder, about 240 KB for the server, which
meets about 8 600 machines in 90 days and so forgets the oldest early; forgetting one costs only a
comparison of digests if that machine returns. Under the design this replaces, all 175 200 records
would have been kept for ever, each carrying the log's chunk list (for a 10 MB log in 64 KB chunks,
about 18 KB a record): about 3.1 GB, and a table entry per machine for ever.

The cost of the cap: a device that was away while more than 32 other machines appended (eight hours
at four an hour) comes back with a log version whose entry has been pushed out of every newer list.
Nothing says that its version is old, so it becomes a conflict copy, on every device once the
exchange has spread it, and the next append covers it; the copy stays as a file until someone
deletes it. Nothing is lost. Two ways to avoid even that: give each machine slot a stable device
seed that only one machine at a time ever runs with (never one seed for machines that can run at
once: that makes them one device and lets one's edit replace the other's, below), so that each slot
keeps one entry; or let each machine write its own log file, which also avoids the conflict copies
that two machines appending at once make, at the cost of one live file per machine, 175 200 over
five years, which the person or a cleanup job must delete.

**A version this device cannot read.** A newer release of LicketySync may write a kind of entry
this release does not know, and a device with the write key may write a broken one. When such a
version replaces every version of a file this device has (the file shown, any identical copies of it
and any conflict copies), this device can neither show it nor tell whether it is newer, but it knows
the versions it has were replaced: every other device on its release that holds the same entries has
dropped them. So it takes its copy of the file off its disk, into the archive, and shows a warning
naming the entry it cannot read. When such a version replaces only some of them, the file stays,
showing one that is left. The device
also remembers the version it archived, so that when someone saves the file again on it, restored
from the archive or changed, that save replaces the old version everywhere: a device that was off,
and still has the old version, takes the save instead of keeping its old copy beside it as a
conflict copy. Only a version this device never had, an edit made on another device while this one
was off say, still shows as a conflict copy beside the save. The archived copy stays in the archive,
past the archive's usual 30 days, which are a setting, and even where versioning is off, until the
problem is fixed for it: until a save replaces that old version (the next save of the file on this
device does, and so does
one on a device that had the old version), or this device is updated to a release that reads the
entry. An edit made elsewhere without the old version brings the file back, but leaves the copy and
the warning. On a desktop the warning also shows in the status bar and as a system notification.
Saving the file on this device ends that keep, and the copy then goes as the archive's 30 days say,
or at once where versioning is off, so the warning says to restore from the archive first whatever
is wanted of the old file. The file comes back when this device is updated to a release that reads
the entry, or when someone saves the file again; a broken entry goes away when someone with the
write key saves that file again. The warning says what this device can
do: one with only the read key cannot save, and waits for one with the write key; and an entry of an
unknown kind may be a newer release's, which updating shows, or a faulty one that no release reads,
which stays beside the saved file. Every device on one release that holds the same entries shows the
same thing there.

**A version nobody has any more** (to come). A laptop saves `report.txt`, tells the others that
there is a new version, and is restored from an old backup before anyone fetched the content. Every
device now waits for a version that none of them can send, and the laptop may not save the file,
since its save would pass for one made from that version. When the person changes the file, the
laptop stops waiting by itself, once a day has passed and no computer it can reach sends the
content. It cannot know that the content is gone: a computer that is switched off may have it. So
stopping deletes nothing. The laptop saves the file as it stands, with a note, "version so-and-so is
set aside, and I had nothing newer than this one before it", and later saves carry the note on. The
devices then sync the file as if that version were not there, but remember it, and show that they
do. If a computer turns up that has it, even years later, it appears as a conflict copy beside the
file, or as the file itself if that was deleted. A device whose disk still shows the version before
the lost one, while the laptop went on from an even older one, keeps that too, as a file of its own.
The price is about 4 KB for each such version, more for a large file, and any part of its content
that was fetched. An encrypted NAS cannot read the note and shows that something is still missing.

**What can still go wrong, and how it shows.** Every case below keeps the file, as a conflict copy,
a reappearing file or a file in the archive; the few that can let one version replace another it
should not have, as if it were newer, say so, and the replaced file then goes to the archive:

- more than 32 writers on one file while a device was away (a conflict copy, above);
- a version given up as lost whose content turns up after all (a conflict copy, or, if the file was
  deleted since, the file again: "A version nobody has any more", above);
- a folder deleted while records at its own path from more than 32 devices are there (identical
  folders made apart, or conflict copies, files at its name): the deletion takes 32 of them, and the
  rest come back, as the folder, empty of what was deleted, or as a file and its conflict copies,
  until the next delete;
- a device back after a delete was forgotten, or a deletion made offline that arrives after a
  watermark has passed it, a year or more later (the file reappears, above);
- a sealed peer, or anyone with a key, that kept an old copy of a file whose deletion has been
  forgotten can bring it back whenever it likes, even beside a new file created at the same name
  since (as a conflict copy);
- a wrong or faked clock: a device with the write key whose clock was set forward forgets
  deletions early, by as much, every deletion in the folder at once when it jumped a year or more,
  whether by a mistake or by someone faking the time it takes from the network; and a device whose
  clock is far behind and that has seen little of the folder has its deletions undone (the files
  come back, above);
- two machines that share one device ID (cloned from one disk image), or a device restored from a
  backup while its clock reads too early, either of which can let one device's edit replace
  another's as if it were newer (the replaced file goes to the archive);
- a device restored from a backup that saves a file before it has met a device with the later
  version it once wrote itself: an edit made elsewhere from that save can replace that version (it
  goes to the archive);
- a NAS sent an old deletion on purpose drops a file that came back after the deletion was
  forgotten, until a device with the write key meets it; devices that can read the folder keep the
  file (above);
- a record that a device with the write key got wrong (it cannot be read, or breaks a rule every
  release checks) stays, with its pieces on every NAS, until someone saves that file again, which
  the warning about it says; meanwhile a device that had the version it replaced moves its copy of
  the file to the archive, where it stays until a save replaces that version, and from where it can
  be restored and saved; one at a file nobody saves again, or a cleanup message that is itself
  wrong, stays for good, and so do those archived copies; a device that can only read the folder
  cannot save, so its copy waits for one with the write key; and an entry of a kind that no release
  knows takes the file off the disks until someone saves it again, and then stays beside it for
  good;
- a deleted folder that also takes a file the deleting device had not yet received, or not yet put
  on its disk, when the device that wrote that file later wrote something else in that folder that
  the deleting device had. The usual case is a rename inside the folder: the new name and the
  removal of the old name travel separately, and if only the removal had arrived when the folder
  was deleted, the renamed file goes too (to the archive). Another is a folder linked on two
  devices that already hold it, deleted on one before a file only the other had has finished
  arriving (a folder delete takes what is inside it). A NAS
  that holds back the new name can make it happen.

And these lose nothing but limit the folder:

- a device whose clock is ahead pushes every later counter in the folder ahead with it, for as
  long as it keeps writing and for as long again after; it cuts no one off, and only lets deletions
  by devices that have not caught up with it be forgotten early (above);
- a deletion is kept for a year or more on every device that can read the folder, and so is a
  cleanup message: 3.4 MB for a folder of 100 000 files deleted; a late arrival, or someone holding
  forgetting back on purpose, keeps them longer, without limit (above); and each device with the
  write key can sign a watermark a day, 84 MB a year in a folder with 64 of them;
- every overlap of two edits leaves a conflict-copy file, which stays until someone deletes it: in
  the hourly-log case up to 3 an hour, about 26 000 a year and about 460 MB of index a year, close
  to the growth this design was chosen to avoid; deleting the copies, or giving each machine its own
  log file, avoids it;
- a NAS that only devices without the write key visit keeps its old copies, and one fed old versions
  on purpose keeps them all, until a device with the write key meets it, which then signs cleanups
  naming them that every device receives (above);
- a write-key holder who signs a record with a counter just before the fixed end of the range,
  10 000 years after 1970, makes the folder unwritable for everyone, and it must be shared again:
  the fixed limit refuses only what lies beyond it, the same on every device, and cannot refuse that
  record without reading a clock; only a write-key holder can do this, and one can already delete
  everything. One can also sign a watermark that forgets every deletion at once, which brings
  deleted files back wherever a copy
  survives, and loses nothing.

**Relays and hole punching** (`threat-model.md` TM-25). A relay passes the encrypted traffic of two
devices that cannot reach each other. Version 1.0 has none, and no helpers for hole punching either:
two devices behind home routers look each other up in the DHT and try to connect at moments both
work out for themselves. The first time can take a quarter of an hour or more, and with some routers
it never works. Two devices that cannot be joined so sync through a device of the folder that both
can reach; without one, they do not sync with each other until a direct connection is possible. A
later version may add public relays, anyone's computer whose person turned that on, and helpers, or
coordinators; what follows about helpers is that version's.

Hole punching carries no files. With helpers, two devices behind home routers ask a third device, a
coordinator, to pass their first few messages, so that each learns the other's public address and
both try to connect at the same moment, which most home routers then let through. Any computer can
be a coordinator, a friend's or a stranger's, once its person turns "allow acting as a hole-punch
coordinator" on, which helps anyone; a computer can instead help only two devices that share the
same one of its folders, which the recommended settings (below) turn on. Each of these starts
unconfirmed, acting as off, and a phone never coordinates, though it can be helped. A coordinator
needs no key to the folder.

Every way of connecting has a setting for the whole device that each folder may override: finding
devices on the local network, direct connections, the internet-wide DHT, and hole punching, on or
off, which with helpers becomes whom a folder may use to coordinate a punch: never; only devices it
shares a folder with; also devices it is directly connected to; or also any device it knows. Asking
the home router to open a port, with helpers coordinating, serving others in the DHT and the secure
WebSocket listener are settings of the whole device only. A punch serves a folder only if, on both
devices, that folder's direct connections are on and its hole punching allows it (in 1.0, on, with
the DHT on too; with coordinators, a setting that allows the one used); a folder whose settings do
not allow it does not sync over that connection, and the others do.

**The guided setup.** Every setting is in one of four states: on or off, which the person chose;
default, which follows its default, and the app always shows whether that is on or off; or
unconfirmed, which acts as off. A
device setting's default is its recommended default; a folder switch's is its device default, the
device's setting. A new folder's switches start at default unless the person changes them while
making or joining it, and confirming that confirms them, so a folder's switch is never unconfirmed
itself. Changing a setting makes it on or off, and one button puts every setting back to default;
the settings screen shows each default's value next to that button, and on the command line a reset
and `settings confirm` each print every setting they set and its value, since either can turn on a
later or raised default the person was never shown. A new device starts with every setting
unconfirmed, the secure WebSocket listener's among them, so it contacts nobody, and listens on no
network, until its person answers one question, which the setup asks before the first folder is made
or joined, explaining each setting. Closing the setup is no answer, and so is closing the settings
screen without confirming it; the setup then asks again, and no folder is made or joined until it
has an answer. Nothing is ever assumed. On the command line (the names here are examples only), the
setup is answered once no shown setting is unconfirmed: after a "yes" (`licketysync setup
--recommended`), which puts every shown setting at default; after `licketysync settings confirm`,
which confirms what the settings file says of each (`settings-file.md`); after a reset, which puts
every setting at default; or once every setting has been set. A "no" prints each setting with its
default and the command that sets it on, off or default, and sets nothing, so alone it is no answer.
Until the setup is answered, a command that would make or join a folder makes or joins nothing: at a
terminal it asks again, and without one it says which command answers. The command line lists the
settings still unconfirmed, with the command that sets each. The setup suggests the
recommended settings: finding devices on the local network; asking the home router to open a port;
the DHT, only to look up and announce, never serving others; direct connections and hole punching;
and, with helpers, on a computer, helping with punches, but only for two devices that share the same
one of its folders, and, for every folder, the most open helper setting, any device it knows. "Yes"
puts every setting it showed at default. "No" opens the settings with every setting at what the
settings file says, or else at default, each showing whether that is on or off, and nothing works
until the person confirms the screen. Either way, each setting, once on, starts working only when
the first folder that uses it starts to sync, and stops when the last one is paused or unlinked, and
no folder syncs before the setup is closed and its person has confirmed making or joining it. Before
a folder starts to sync, any of them can be turned off: the four above for the whole device or for
one folder, and the router's port, with helpers helping with punches, serving in the DHT and the
secure WebSocket listener for the whole device. A setting that a later release adds starts
unconfirmed; an app with a window asks about it once, explaining it and suggesting its recommended
value, which, if chosen, puts it at default, and the command line lists it as unconfirmed. A later
release that changes a recommended default so that it allows more (off to on, a more open helper
setting, helping more devices with punches) makes that setting unconfirmed on every device that
keeps it at default, and asks about it the same way (but hole punching that was on stays on, without
helpers, until its person allows more); one that allows less applies at once, and says so. The
recommended settings never make a device a server in the DHT or a helper for strangers.

What they show (`threat-model.md` §5, "What the recommended set shows"; `keys.md` §2.2): anyone on
the same network sees that the device runs LicketySync, its ports and how many folders it announces
only to within a bucket (up to 4, 8, 16, 32 or 64); someone who knows a folder's ID can confirm that
it is announced there and read the announcer's clock to the minute, someone the device has connected
to before can recognise it, and someone who replays an announcement can see which devices hold that
folder without knowing which folder it is; while the port is open, anyone on the internet can reach
it and learn that it runs LicketySync, which device it is and roughly how many folders it holds, and
every router it asks for a port, a café's included, sees the request; anyone who knows a folder's ID
can see which addresses announce it in the DHT, and the DHT computers a device asks see its address
and what it looks up; with hole punching, anyone who has or ever had a key to a folder can learn the
device's internet address and roughly when it is online, and can make it send a few packets to
addresses they choose; and, in a version with helpers, at the most open helper setting, every helper
a punch uses, a stranger's among them, learns that two devices are connecting, when, and their
addresses, and the one to three helpers a device keeps a standing connection with, strangers' among
them, learn which device it is, its public address as it changes, and when it is online; and a
computer that helps only two devices that share the same one of its folders learns only that two
devices of that folder connect, and when, and it shows no one a share they could not already see in
that folder. What remains is that "never strangers" holds only while its folders' keys stay secret.
None of them learns a file, a name or a key, or, without already knowing a folder's ID, which folder
is involved.

How the two find the same coordinator: the device that wants to be reachable chooses in advance, and
nothing is picked at random. It keeps a small standing connection with one to three coordinators its
settings allow (devices it is connected to that offer to help) and lists them as "reach me through
X", each only for the devices it shares a folder with whose settings allow that coordinator, and in
invites to such a folder that carry addresses; but a helper that shares one of its folders, whatever
kind of helper it is, it lists only to the devices of the folders it shares with that helper, and in
no invite, since it cannot tell which kind a helper is. It never puts them, or its own network ID,
in the public DHT (still to design is a changing alias that coordinators accept, so that the DHT can
carry them without the network ID). A device that wants to reach it picks one of those coordinators
that its own settings allow, at most three of them and two at a time, and connects to it, and the
coordinator joins the two just long enough to time the punch; if that one fails, it tries the next.

Who may punch through to a device: only a device that has shared with it a folder whose settings
allow a punch through that coordinator, or a new one that first proves, through the coordinator,
that it holds a key to such a folder, with a few small messages and no files. Anyone else gets no
punch and no address: a stranger, or a person removed from a folder, learns at most that the device
is online and which device it is, as trying an old address would tell them. In 1.0 too, a punch
tries only a few addresses, all public internet ones, so it cannot be aimed at a home network's
private addresses, short of a translator on its network whose prefix or mapping the device cannot
learn, or a public-looking network behind a non-default route, a split-tunnel VPN's
(`threat-model.md` TM-25), and each device limits how many punches it takes part in; a device it
admitted, or that admitted it, can still make it send a few short bursts of packets to public
addresses of its choosing, its own network's public ones among them, at most 160 a minute, which is
all a punch can be used to send at someone else.

What a coordinator learns: that the two are connecting, when, their public addresses and their
network IDs (libp2p peer IDs), which both devices' settings let it learn. It learns no folder, no
key and no file, and a punch opens nothing to the internet beyond each side's address to the other.
A computer that helps only the devices it shares folders with learns this only of those devices,
and so which of them connect to each other. The devices a device shares folders with, and whoever
gets an invite with its addresses, also learn which coordinators it uses. A coordinator passes at
most 64 KiB and 60 seconds of set-up for each
punch, limits how often each device may ask and how many punches reach one device, and accepts
requests only over direct connections; the two devices never sync through it, whatever their
settings, so it never becomes a relay, and a connection that states a
coordinator's limits is treated as one, whatever the device in the middle claims to be. A
coordinator that lies or stays silent only makes the punch fail: before anything is synced, the
connection the punch brings still proves which device is at the other end and that it holds a key to
the folder.

**Why this design, and what was rejected.** Each choice above, with the alternatives weighed against
it (sources read on 2026-10-25, listed in `threat-model.md`'s appendix):

- *Latest only*, against keeping every version and naming replaced ones by hash: an index that grows
  for ever is ruled out; and a bounded summary of what a version replaces is
  what makes dropping old versions possible.
- *Lists compared by the replaced version's own entry* (dotted version vectors, Preguiça et al.
  2010), against comparing whole lists entry by entry as Syncthing does (BEP v1; `Vector.Compare`):
  with a cap, comparing whole lists would make a version fail to replace the one it was written from
  as soon as that one's list was full.
- *A cap of 32 entries, the least recently updated dropped first* (as Riak prunes, Sheehy 2010),
  against no cap (Syncthing's lists grow with every device that ever wrote a file, which the hourly
  machines would make endless) and against 16 (two people's devices and a small team would already
  fill it; 32 entries cost at most 1 472 bytes, small beside a large file's chunk list). The ranking
  needs no timestamp per entry, as Riak's has, because counters follow the clock.
- *Interval tree clocks* (Almeida, Baquero and Fonte 2008), a scheme in which each device's identity
  is a share split off another device's and handed back when the device leaves, rejected: a device
  here joins from a key alone, with nobody to split a share from, the hourly machines vanish without
  handing theirs back, so the shares never return, and with one shared write key nothing could stop
  two devices claiming one share.
- *A summary of dropped entries*, rejected: a single "everything below this counter" would also
  cover an edit made offline long ago and never seen, and lose it; a compact probabilistic set of
  dropped entries (a Bloom filter, which sometimes says yes wrongly) would lose an edit on each
  wrong yes. Dropping entries that can only add conflicts was the condition. (The watermark is such
  a summary for deletions only, where forgetting too much brings a file back instead of losing one.)
- *A device-wide counter that always moves past every counter seen (a Lamport clock: Lamport 1978)
  and never falls behind the clock*, against a counter per file (Syncthing's): a tree delete has to
  compare versions across many paths with one list, which only a device-wide counter allows; the
  clock floor, Syncthing's own, keeps a restored device from reusing counters.
- *A tree delete's list over the tree it deletes*, against the folder-wide list first proposed: the
  folder-wide one would also cover versions beneath the directory written before unrelated writes
  elsewhere that the deleter had seen.
- *Edits and deletes built from what is on the disk*, against building them from what the index
  holds: the index may hold a version whose content has not arrived, and an edit built from the
  index would silently replace it.
- *Edits and deletes that cover every version of the content on the disk*, against covering only
  the one the device names as on its disk: when two devices write the same file apart, or a folder
  is linked on two devices that already hold it, each file has two versions of one content, shown as
  one file; an edit that covered only one would leave the other on every device, as a conflict copy
  of the old content, or as the deleted file back. The other
  version's content was on the disk all the same, so covering it loses nothing. A later version of
  the same content, a change of mode still arriving say, or one the device has yet to put at the
  path, is not such a version: it stays a conflict.
- *One tombstone per deleted file, one tree delete per deleted directory*, against tree deletes for
  single files too: a tombstone keeps a file's list exact, and sealed peers need no cleanup for it,
  since it names the version it replaces.
- *Sealed peers that judge only by names*, against showing them the vectors
  and counters: they then see no device IDs, no dates and no deletion marks, at the cost of keeping
  stale copies until a write holder names them, and of a signed cleanup message.
- *Cleanups that name exact fingerprints*, against telling sealed peers which files lie beneath a
  deleted folder (the earlier "chains"): a cleanup reveals only which records went together and, in
  a group with no `because`, that they were deletions more than a year old, and, naming exact
  records, can never remove a later version however late it is replayed.
- *Cleanup groups that act only while the record they were issued for is held*, against remembering
  that a group once acted (an earlier draft): with that memory, two devices holding the same records
  could refuse different ones, show different files and still believe they agree; without it a NAS
  can take back an old copy once the file has been written again, until a write-key device names it
  again.
- *Pieces cut where a universal hash, then AES-128, under the folder's keys says*, against
  FastCDC, with its published table (a NAS could cut a file it has and compare the sizes of its
  pieces with a record's) and with a keyed one (published attacks recover such keys from the cuts of
  known files): the cuts are provably pseudorandom to anyone without the key, at one AES block per
  byte after each piece's first 512 KiB, under a nanosecond each with AES instructions (`keys.md`
  §3.2).
- *Deletions forgotten by a signed watermark*, against each device's own clock and against the
  folder's own time, the greatest counter held: with each device's own clock, two devices could
  disagree for ever about which deletions exist; with the folder's own time, any write-key device's
  clock far ahead, even steadily, made every device forget every deletion at once, which needed the
  clock rule. A watermark is a decision a device with the write key signs, the same on every device
  that holds it; its signer counts the year from when each deletion arrived, by its own clock, so a
  clock wrong by
  the same amount all year counts the year right (its lead, carried forward, can still make
  deletions by devices that have not caught up with it expire on arrival, above), and a device
  without the write key cannot move it. What it keeps is the worst case for a clock that jumps: a
  write-key device whose clock jumps a year or more ahead, by a mistake or by an outsider faking its
  time, still makes every device forget every deletion at once, which is accepted, documented, with
  no guard. Against forgetting each deletion by name: a name protects against a replay only while
  the message that names it is kept, where a watermark refuses every older deletion for good. And
  against never forgetting: about 450 bytes per deleted path for ever, and a check of each at every
  start.
- *No clock rule*, against keeping it: it cost refused devices, partitions through correct ones and
  a remedy that started a device's index afresh. It would still have cut off a write-key device
  whose clock jumped a year or
  more ahead, before its watermark reached anyone; without it, that watermark is accepted
  everywhere, the worst case above, which is accepted. And *a fixed end of the range, 10 000 years
  after 1970*, against a limit measured from each device's clock: a fixed one gives the same verdict
  everywhere, at the cost that it cannot refuse a record to which a write-key holder gives a counter
  just before it.
- *Waiting for every deletion held less than a year*, against signing up to the newest deletion held
  a year whatever lies below it: a watermark never passes a deletion its signer has held less than a
  year, at the cost that a late
  arrival holds back forgetting for up to a year, and that someone who wants deletions kept can
  keep holding it back, which costs storage and never a file.
- *Reconciling by the fingerprints of the records themselves*, against comparing lists or counters:
  a writer that signs two records with one counter would make the lists of two devices that hold
  different records look equal (Kleppmann 2022). And *digests over sorted lists of fingerprints*,
  against combining fingerprints by XOR (an operation in which suitably chosen inputs cancel out): a
  write holder could craft records that cancel and so make two devices that differ look alike.
- *A fixed deletion horizon of a year*, against one that each device sets: a device with a shorter
  one would make every device forget early, since the first to sign a watermark forgets for all. And
  *a deleted file that comes back after the deletion horizon*, against the plan's rule that a device
  back after the horizon treats as deleted what the others lack: that rule needs to know when each
  pair last met, and would send live files to
  the archive on a device whose peer had lost records.
