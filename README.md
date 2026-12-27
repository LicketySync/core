# LicketySync — core

The sync core: keys, protocol, index, engine, the disk, networking, service,
command line, simulator and the offline decrypt tool, as a Cargo workspace.
Rust only; compiles for Windows, macOS, Linux (x86 and ARM), Android, iOS and
WebAssembly.

LicketySync syncs folders between your own devices and the people you share
with, and contacts no server you did not turn on: there are no accounts and no
tracker, and no relay. Every connection is encrypted; only devices that hold one
of a folder's keys can join it, and anyone who holds a key can pass it on.
Licensed under the Mozilla Public License 2.0.

- Plan and design: "LicketySync: Project Plan" (the living document).
- Specification: [`spec/threat-model.md`](spec/threat-model.md) (adversaries and
  the numbered requirements TM-1 to TM-43 every change is reviewed against, of
  which TM-16, TM-19, TM-34, TM-36 and TM-38 are retired),
  [`spec/suites.md`](spec/suites.md) (algorithms, parameters and the approved
  crates), [`spec/keys.md`](spec/keys.md) (a folder's three shared keys and
  their derivations, key strings and words, signed records, encryption of
  contents and names, the handshake's folder proof, and unlinking and sharing
  again), [`spec/protocol.md`](spec/protocol.md) (wire protocol, handshake,
  messages, index records and how peers exchange them),
  [`spec/local-api.md`](spec/local-api.md) (how the command line and the web GUI
  talk to the service, and how a browser signs in),
  [`spec/settings-file.md`](spec/settings-file.md) (the file with a device's
  settings, and what happens when a person edits it) and
  [`spec/allowed-hosts.txt`](spec/allowed-hosts.txt) (the host allow-list).
- Formal model: [`formal/`](formal/README.md) (a ProVerif model of the handshake and
  the folder keys, what it proves and what it leaves out).
- Findings for work ahead: [`docs/ignore-files.md`](docs/ignore-files.md) (ignore files: rules
  and starter list).
- How work is done: [`CONTRIBUTING.md`](CONTRIBUTING.md) and the CI in `.github/workflows/`.
- Reporting a vulnerability: [`SECURITY.md`](SECURITY.md).

## Crates

| Crate | Holds |
| --- | --- |
| `licketysync-keys` | A folder's three shared keys and their derivations, signed records, chunk and metadata encryption, the keyed chunker, path tags and set digests, handshake proofs, key strings and words |
| `licketysync-protocol` | The sync wire protocol: framing and a bounded decoder for every message, the handshake and folder proof, index records and version vectors, the index exchange and chunk rules, and the sans-IO state machine of one connection |
| `licketysync-index` | One folder's index: the latest versions of each path, tree deletes and cleanups, expiry by a signed watermark, set digests and serving, every record verified before it is held and again at open |
| `licketysync-engine` | The sync engine on runtime traits (time, timers, transport, storage, randomness): a connection per peer and an index per folder, chunks, writes, conflicts, issues and status; reads and writes a folder's files through a disk interface; runs in the simulator and, in tests, on real directories; not yet on a real network |
| `licketysync-fs` | A folder's disk: the name policy for Linux, macOS and Windows, the one resolver beneath a folder's root, which never follows a symbolic link, the scan, and the writer that places, archives and recovers files; the engine's disk interface over them (Unix so far), which the daemon's runner drives but the service does not yet; and the listing of directories to choose a folder's place from |
| `licketysync-fs-windows` | The Windows calls beneath that resolver: opening, making, moving and removing one name in a directory held open, who may use a file, and what changes beneath a directory; with `unsafe` code of its own |
| `licketysync-net` | Networking on rust-libp2p: QUIC and TCP on TLS 1.3 with X25519MLKEM768 as the only key exchange, the device's libp2p identity, connection, stream and memory limits, the protocol's byte stream, and LAN discovery by broadcast (Linux and Windows); not yet wired to the engine |
| `licketysync-net-windows` | The Windows calls beneath that discovery: what an adapter is, changes of the links, where a datagram came from, and the route to an address; with `unsafe` code of its own |
| `licketysync-api` | The local API's types, route table, limits, error and issue codes, `openapi.json` and the words people read, shared by the service, the command line and the web GUI |
| `licketysync-daemon` | The service; today the device's store (the engine's storage on SQLite) and the local API's server on Linux and macOS, which makes, joins and unlinks folders with their real keys and shows the devices nearby that share them as connected, but syncs no files yet |
| `licketysync-cli` | The `licketysync` command: folders, keys, devices, settings and issues through the local API, and `licketysync serve`, which runs the service |
| `licketysync-sim` | Deterministic multi-peer simulator: seeded clock, network and storage with fault injection, and the engine's gate scenarios with the oracle that checks they converge |
| `licketysync-decrypt` | Placeholder: the offline decrypt and verify tool |

The web GUI is in `ui/`, a workspace of its own (Leptos, for WebAssembly).
`ui/build.sh` builds it into `ui/dist/`. `packaging/package.sh DIR` builds the
program with the page inside it, and puts it in the new directory `DIR`.
`DIR/licketysync` runs from anywhere; `DIR/licketysync open` shows the page
(Linux).
`DIR/share` has the manual pages (`man -l DIR/share/man/man1/licketysync.1`) and
the completions for bash, zsh and fish, all written from the commands
themselves. `packaging/linux/packages.sh DIR NEW` makes a `.deb` and an `.rpm`
of them, unsigned, in the new directory `NEW`: with the menu entry, the service
for the start at sign-in (off), the question for your password before a write
key is shown, and the ports by name for ufw, which stay closed. The packages of
a release also bring the address that apt and dnf take updates of LicketySync
from; `/etc/apt/sources.list.d/licketysync.sources` and
`/etc/yum.repos.d/licketysync.repo` say how to switch that off. There is no
release yet. They need the C
library of the system the program was built on, or a newer one.
`packaging/linux/in-container.sh`, in place of `packaging/package.sh` and with
docker, builds it for other systems than yours: for Ubuntu 22.04, RHEL 9 and
later, or with `--target` for 64-bit ARM (`aarch64-unknown-linux-gnu`) or as one
static file that runs on any distribution (`x86_64-unknown-linux-musl`,
`aarch64-unknown-linux-musl`, and `armv7-unknown-linux-musleabihf` for 32-bit
ARM from ARMv7 on, so not the first Raspberry Pi, the Pi Zero or the Pi Zero W).
On a 64-bit system install the 64-bit package: the start at sign-in does not
work there with the one for 32-bit ARM. Each needs its Rust target (`rustup
target add`), and the page needs `wasm32-unknown-unknown`. What is built and
packed is the last commit, and the same commit gives the same files on every
x86-64 Linux computer; `packaging/linux/archive.sh DIR FILE` packs `DIR` into a
`.tar.gz` that is the same everywhere too. A package that you built yourself is
unsigned. `sudo dnf install ./FILE` installs it without a warning, and would do the
same with an unsigned one from somebody else. Add `--setopt=localpkg_gpgcheck=1` to
refuse any package that no key your system trusts has signed.

While devices on your network may be found, `licketysync doctor` shows the
command that opens the ports in firewalld or, with the package installed, ufw:
17962, 17963, and 17964 to 17967 for more people who use LicketySync on the same
computer. Another program may use those that LicketySync does not.
Removing the package does not close them again. Before you remove it, run
`sudo ufw delete allow LicketySync`, or with firewalld the command that `doctor`
showed with each `--add-` changed to `--remove-` (leave `mdns` out if something
else needs it). Removing the package leaves your keys and settings in your home
folder. `licketysync forget-this-computer`, run first, erases them, and none of
your synced files.

To look at the page with made-up folders:

    cargo run -p licketysync-daemon --features stand-in --example stand_in -- \
      --data-dir "$(mktemp -d)" --page ui/dist

and open the link it prints. With `--real` after them, the page makes, joins
and unlinks real folders below `$HOME`, which sync nothing yet, apart from your
keyring. `ui/tests/browser.mjs` says how to run the tests
that need Chrome.

## Status

Now: phase 1, "LAN sync from the command line". Its gate: two Linux machines
pass the fault-test suite. Every gate scenario on the simulator ends with the
same records on every peer and the same files on every read and write peer. The
libp2p transports connect two peers, the daemon has its SQLite store and the
local API's server, finds the devices nearby that share a folder (by broadcast
and multicast DNS) and connects to them, and the fs crate has its resolver and
safe writes, through which the engine syncs real directories in tests; the
daemon does not sync files yet, and there is nothing to install.

Phase 1 builds, by the plan's roadmap: the folder keys in use, QUIC, scanning
and watching the disk, putting back large changes, the Trash can archive, conflicts and
ignore files on a real disk, and a per-path sync status. It also builds the
engine side of the unreadable-copy spec change, the guided setup's starting
values, the handling of device problems, the transport limits required before
1.0 and the mutation-testing mandate. The roadmap and the later phases' gates
are in the plan.
