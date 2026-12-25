# Formal model of the handshake and the folder keys

A ProVerif 2.05 model of what `spec/protocol.md` §3 and `spec/keys.md` §1, §4
and §5 say about who can open a folder, with which key, on which connection.
ProVerif proves each property for any number of devices and connections, with
four folders in fixed roles, in the symbolic (Dolev-Yao) model: the
cryptography is perfect and the attacker controls the network.

## Files

| File | Holds |
| --- | --- |
| `handshake.pv` | The model and its queries |
| `variants/<variant>.pvl` | What differs between channel kinds (§3.3) |
| `run.sh` | Runs every variant under a time and memory limit and compares the results with `expected/` |
| `expected/<variant>.txt` | The result each query must give |

`./run.sh /path/to/proverif` needs ProVerif 2.05 and 13 GB free. It writes
`out/<variant>.log` and `out/<variant>.txt` and exits non-zero if any result
differs. The bound variants take about ten minutes each, `unbound` about
twenty and `noise` under an hour.

## What is modelled

- **Devices.** Any number, each with an ML-DSA-65 device key and a libp2p
  identity, each running any number of connections. On each connection the
  attacker picks the device's role and whether it dialled, so the real rules
  are among its choices.
- **The transport.** A Diffie-Hellman exchange gives the session key and the
  TLS exporter. libp2p identities authenticate nothing: they are public values
  the attacker may claim, as the quantum forger of Ed25519 in
  `threat-model.md` TM-33 can.
- **Step 3.** Hello (device key, libp2p identity, suite list, unknown fields,
  fresh nonce) each way; the libp2p identity checked against the transport's;
  equal device keys refused; the transcript `th` over the protocol name,
  channel kind, binding, both identities and both Hellos in role order;
  DeviceProof `Sign(device_sk, (label, th, role))`, checked with the peer's
  role.
- **Step 4.** Each side sends its FolderProof: `hint = keyed(hint_key,
  (folder_id, th, role))`, the payload `(tier, needs-key)` sealed under
  `proof_key = keyed(payload_key, (folder_id, th))` with `aad = hint`; each
  checks the other's and answers ACCEPTED. Both send at once, where §3.5 has
  the second prover wait until it accepts the first proof: that gives the
  attacker more, so each proof holds for the spec's order too, but the
  promise that nothing about a folder leaves a device before the peer has
  proven a key is not checked. Then the verification key goes to a side
  whose proof said it needs it, and is taken only if it hashes to the folder
  ID (`keys.md` §1.4).
- **Keys.** The derivation tree of `keys.md` §1.2 from `ws` down to the folder
  key pair, `folder_id`, `dk`, `ak`, the hint and payload keys and the chunk
  key, each a one-way function.
- **Records.** A write holder signs records whose content is sealed under the
  chunk key, published to everyone; read and sealed holders verify each under
  the verification key they took.
- **Folders.** Every folder ID and verification key is public.

  | Folder | The attacker holds | Honest devices hold |
  | --- | --- | --- |
  | 1 | nothing | write (has the verification key) and sealed (needs it) |
  | 2 | the write key: it made the folder | read, needing the verification key |
  | 3 | the sealed key | write, and read needing the verification key |
  | 4 | the read key | write, and sealed needing the verification key |

## Variants

| Variant | Channel kinds | Binding in `th` | Session secrets |
| --- | --- | --- | --- |
| `tls-exporter` | `tls-exporter` | the exporter | kept |
| `recorded` | `tls-exporter` | the exporter | given to the attacker as each session starts |
| `compat` | `tls-exporter` | the exporter | kept; the attacker also picks each connection's protocol name and each Hello's unknown fields (compatibility design, CV1 and R3) |
| `unbound` | none: TCP or QUIC without the exporter, to show what it prevents | empty | kept |
| `noise` | `noise-*` | the dialer's libp2p identity | kept, so that a false result comes from the binding |

Handing over the session secrets as each session starts is stronger than
recording traffic and breaking it later: the attacker can also inject.
(Handing them over only after every session ends, with ProVerif's phases,
does not finish in an hour.)

In `unbound` and `noise` no device connects for folders 2 and 4 (their
writers and readers stay), so those variants test no connection for them:
with them the search does not fit in 9 GB. Leaving them out loses no attack
on folders 1 and 3. Their connections would give the attacker only
DeviceProofs, which name no folder and which folders 1 and 3's connections
give as well; everything else they send is under folder 2 or 4's keys,
which no check for another folder accepts.

`unbound` and `noise` give the attacker typed values (`set ignoreTypes =
false`): it cannot put a signature or a Hello where a Hello's nonce,
libp2p identity, suite list or unknown fields go. Untyped, the search does
not end there, because with no session value in `th` Hellos can nest in
Hellos without limit. This is an assumption, argued as follows rather than
proved: the receiver never takes those fields apart. It compares the
identity with the transport's and hashes all four into `th` at fixed
positions, so any value the attacker puts there acts as an opaque value of
its choosing; and the nonce and identity are 32 bytes, so the only other
values that fit them are hashes, which are opaque too. Typing also fixes
the device key, the key share and the dialer flag, and gives each message
shape its own type: a value that is not a device key never verifies, the
key share only enters the key derivation, and every message starts with
its own tag. The three bound variants keep the untyped attacker.

## Queries and results

| Query | tls-exporter, compat | recorded | unbound | noise |
| --- | --- | --- | --- | --- |
| Q1. No folder key, signing key or file content leaks beyond its tier (11 queries) | true | true | true | true |
| Q2a. An accepted DeviceProof of an honest device: signed by it, to this device, on this transcript (so both Hellos), in the checked role | true | true | true | true |
| Q2b. also on this transport session | true | true | **false** | **false** |
| Q2c. accepted once per signature (no replay) | true | true | true | true |
| Q3a. An accepted FolderProof for folder 1: from the device named, on this transcript, in the other role, with the tier it reported | true | true | true | true |
| Q3b. also on this transport session | true | true | **false** | **false** |
| Q3c. The same for folder 3, whose sealed key the attacker holds, for an honest device named as prover | true | **not proved** | **false** | **false** |
| Q3d. also on this transport session | true | **not proved** | **false** | **false** |
| Q3e. The same for any prover of folder 3 | false (expected) | false | false | false |
| Q3f. A folder is open with an honest peer only once the peer accepted this side's proof | true | **false** | **false** | **false** |
| Q4a. Only the folder's own verification key is taken | true | true | true | true |
| Q4b–d. Only the write key's signature makes a record accepted (folders 1, 3, 4) | true | true | true | true |
| Q5. Sanity: folder 1 opens, the verification key is sent (folder 3) and taken (folders 2, 3), a record is accepted (folders 1, 4) | reached | reached | reached, but folder 2 (no connections) | reached, but folder 2 (no connections) |
| Q5. Sanity: the verification key is taken in folder 1 | derivation only | reached | derivation only | derivation only |

"true" is a proof. "false" comes with an attack trace; in Q5 it shows the
event happens. "Not proved" means ProVerif could neither prove the property
nor rebuild an attack; the attack Q3c and Q3d describe in `unbound` works
here too, since the attacker holds both session keys. "Derivation only"
("cannot be proved") means ProVerif found a way to the event but no trace of
it: its fresh names are made before a session's first input, so one
session's names stand for both roles and the trace cannot be rebuilt. The
same key step is reached with a trace in folders 2 and 3, and folder 1 opens
between honest devices with a trace. No folder key is ever sent, but the
access key keys the hints and proof keys that are, and the verification key
and file content are sent encrypted, so Q1 catches a change that exposes a key.

## Findings

1. **With channel binding (`tls-exporter`), the handshake authenticates as
   `protocol.md` §3.3 to §3.5 and `keys.md` §4 claim**, against an attacker
   who forges every libp2p identity (TM-33): an accepted DeviceProof or
   FolderProof comes from the device it names, on this transcript, in the
   other role, on this very transport session, and a DeviceProof is accepted
   once (no query asks this of a FolderProof); no Hello field changes unseen
   (no downgrade); a proof cannot be reflected or moved to another connection
   or folder. This covers authentication and key secrecy; the privacy claims
   are not modelled (below).
2. **The bound handshake does not rest on the transport's secrecy for keys or
   device authentication.** In `recorded` the attacker has every session's
   secret from the start, stronger than recording traffic and breaking it
   later: still no key leaks, an accepted DeviceProof or folder-1 proof comes
   from the device it names on this session, and none is accepted twice. What
   does rest on it: with the session key, an attacker that holds a key to a
   folder can inject its own FolderProof into an honest connection (Q3c), and
   any attacker can forge ACCEPTED (Q3f), as in finding 3. An attacker who
   only decrypts later cannot inject, but the model does not run that weaker
   case, nor any leak on the Noise paths: there it rests on this argument,
   since key secrecy and device authentication here do not depend on the
   binding. A recording also shows what a sealed peer sees (the folder ID, the
   verification key, device names), as `threat-model.md` §5 says; the model
   has no query for those.
3. **Without the binding (`unbound`, and the Noise paths) the relay of TM-33
   works, and reaches past the DeviceProof.** ProVerif's trace has the
   attacker end one transport session with each of two honest devices, pass
   their Hellos and DeviceProofs across unchanged, and have each accept the
   other on a session the other never had. From then on the attacker reads and
   can inject frames on both sessions. Further: an attacker that also holds
   **any** key to a folder, even a sealed one, can send its own FolderProof
   for that folder under the relayed DeviceProof (Q3c). The device then
   records the other honest device as a holder of that folder, at any tier the
   attacker reports, though that device never proved it on this connection (in
   the model every honest device holds every folder's key, so that the same
   works for a device with no key to it is argued, not shown). Since the
   attacker holds both sessions' keys, it can also answer ACCEPTED for a peer
   that never accepted (Q3f). It gains no key, reads no file and forges no
   record. TCP, QUIC and native circuits are `tls-exporter`, where this fails.
   On the Noise paths TM-33 names both parts, and `protocol.md` §3.3 takes a
   connection there for an unattributed peer, which names no device: its
   folders sync, but it counts for nothing that relies on which device is at
   the other end, such as a hole punch or a promise to keep a copy. The model
   does not check that rule.
4. **The tier a peer reports is not checked**, as `keys.md` §4 says: the
   attacker opens folder 3 with its own device key and reports `write` (Q3e).
   An honest device's reported tier does reach its peer unchanged (Q3c) on a
   bound path whose session key the attacker lacks. The model reads the tier
   nowhere, so it does not check the one use the spec makes of it (rounds
   owed, §4.5).
5. **A lower key gives no higher power.** A sealed or read holder (folders 3
   and 4) learns neither the write secret nor the signing key, a sealed holder
   not the data key, and no record is accepted without the folder's signature
   at any tier, including in the attacker's own folder 2.
6. **The compatibility design changes nothing here.** With the protocol name
   and the unknown Hello fields in the attacker's hands every result holds,
   since the transcript covers the protocol name and both Hellos whole.
7. **No mismatch between the specs and the model was found**, within what is
   modelled. The unbound and Noise results rest on the typed-attacker
   assumption above.

## Not modelled

- **Privacy.** That someone without a key, a relay, or anyone knowing only a
  folder ID cannot tell which folder a proof is for or which tier it reports
  (§3.5, `keys.md` §4), cannot probe whether a device holds a folder (TM-32,
  TM-10), and that a relay learns no folder ID: equivalence properties, which
  need a separate diff-equivalence model. All folder IDs are public here.
- **The Noise residual's limits.** TM-33 says the relay needs one device to
  dial the attacker and the attacker to dial the other over the same kind of
  path. The model has one Noise kind and the attacker sets each side's dialer
  flag, so it shows the residual exists, not those limits.
- **Several folders on one connection**, proofs sent once others are open
  (§3.7), and `MAX_OPEN_FOLDERS_PER_CONNECTION`. Each connection here proves
  one folder; one device may hold different keys to one folder on different
  connections, which `keys.md` §1.3 does not allow.
- **Step 5's suite check** and the range checks on the tier and the
  needs-key flag.
- **Mismatched key strings** (`keys.md` §1.3, a hostile invite pairing a real
  folder ID with an access key the attacker made): every folder here pairs
  its own ID and access key.
- **A stolen device's device key**: every honest device key stays secret. The
  attacker's own folder keys are folders 2, 3 and 4.
- **Lengths, encodings and parsing**: the length prefixes of §3.3 and the
  canonical encoding of `keys.md` §5 are taken to make every tuple
  unambiguous. The labels (`L_DEVPROOF`, `L_INDEX`) are therefore not tested:
  device and folder keys never sign each other's messages here.
- **AEAD details.** XChaCha20-Poly1305 is perfect here: no nonce reuse, and it
  behaves as if key-committing. `th` in the proof key is defence in depth no
  query tests, since the hint, which covers `th`, is the associated data.
- **When the exporter is taken** (after the handshake, never from 0-RTT), and
  the newest-common-major rule (TM-30): there is one major here.
- **Frame limits, timeouts, ordering errors, closes** and denial of service
  (TM-22); a broken ML-DSA-65, BLAKE3 or XChaCha20-Poly1305; the LAN dial's
  identity check; device names; lowering and raising a device; key strings;
  watermarks; cleanups; the order of records (a record body is one opaque
  value); linked devices (`keys.md` §8.3).
- **Fresh names** are made before the attacker's first message on a
  connection, which is the same in meaning; ProVerif's abstraction of them
  is coarser than the protocol, so a true result holds, but a trace may be
  lost (folder 1's TookKey). With the names after the input ProVerif lost
  more traces.
