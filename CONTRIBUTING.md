# Contributing

LicketySync is built by one owner and a set of agents under the rules in the
plan's "Engineering practice" section. The short version:

- There are no pull requests for our own changes. Every change is written by one
  agent, reviewed by other agents in fresh contexts that read every changed file
  in full, and then committed to `main`. The author never reviews their own
  change. Each reviewer has a role of its own ("Review checklist", below): one
  for correctness and one for tests and quality, on every change but those for
  which one is enough. Dependabot's weekly update pull requests are the one
  exception: CI runs on them, without its macOS jobs, and agents review the diff
  and the `supply-chain/` delta as the checklist says, then merge. When an
  update changes cargo-geiger's counts, the geiger job fails and prints the new
  lines; the reviewing agent reads the cause in the report, and only then
  commits those lines to `ci/geiger-baseline.txt` on the pull request's branch,
  so the change is in the merged diff. Known cost: OpenSSF Scorecard scores
  Code-Review and Branch-Protection low by design; the review record is the
  commit message and `CHANGELOG.md`. Codecov's per-change comments go with pull
  requests too (its dashboard still tracks main). gitleaks scans the full
  history in CI, and the working tree in `gate.sh` when it is installed;
  GitHub's push protection, enabled in the manual setup steps, is the pre-push
  control for secrets.
- Before tackling a problem, look into it, and compare how existing programs and
  libraries solve it where possible.
- A design stays short until its piece is built. The exact rules land in `spec/`
  together with the code and the tests that prove them. New spec text leaves out
  features planned for after 1.0, except what 1.0 must do to leave room for
  them.
- The program asks the person only when a mistake could not be put back.
  Otherwise it acts, keeps the old files, says what happened and offers to put
  them back. A mass deletion never asks: where the archive is off, the
  documentation says that an accidental one cannot be undone.
- A change carries tests that fail without it, passes `./gate.sh` before it is
  pushed, and keeps `.github/workflows/ci.yml` green. Two to four finished,
  reviewed changes may share one run of the gate, on the last of their commits.
  If it fails, none of them is pushed: the change at fault is taken out, or the
  bundle is split until it is found, and what is left passes the gate again. A
  red `main` is fixed forward before any other work.
- CI (`ci.yml` and `codeql.yml`) runs on `main` once a day until 1.0, and by
  hand on any branch (`gh workflow run ci.yml --ref <branch>`), not on each
  push. The push triggers return before 1.0: each reduced workflow has a
  `REDUCED-CI` comment, and `release.yml` refuses a tag of version 1.0 or later
  while one is left (`ci/release-ready.sh`).
- Anything touching keys, cryptography, the protocol, file paths or the local API
  also gets a security-reviewer pass against `spec/threat-model.md`, citing the
  TM numbers it touches, and cryptography is checked against `spec/suites.md`.
- Every review ends with a plain-language summary for the owner: what the
  change does, what it risks, how to try it by hand.
- No `unwrap`, `expect` or `panic` outside tests; no `TODO` without an issue
  link.
- Outside the platform-FFI crates, no `unsafe`, `no_mangle`, `export_name`,
  `link_section` or `global_asm`, not even as a word in a comment or a string,
  in any file under `crates/`, any Rust file, any `Cargo.toml`, the root's
  `clippy.toml` or the fuzz seeds; no `extern` keyword at all; no `include!` or
  `include_<name>!` (but `include_str!` and `include_bytes!`) and no path
  attribute, nor a macro that builds one from parts; no proc-macro crate, no
  build script, no manifest path but to a crate directory or a Rust file, and no
  backslash in a manifest; no symbolic link, no name with a control character,
  and no `.cargo/config.toml`. The Semgrep rules in `.semgrep/` and `ci/semgrep-scan.sh`
  enforce this, `nosemgrep` does not silence them, and `ci/check-dep-info.sh`
  checks what each build read (`spec/threat-model.md` TM-7 says why).
- Dead code is removed in the same change that orphans it.
- Every bug fix lands with a regression test named after the bug.
- Every change updates `CHANGELOG.md` and names its reviewers in the commit
  message.

## Review checklist

Each reviewer works in a fresh context with only the diff, every changed file in
full, the tests, and what the change touches of the threat model, the other
specs and the plan, and does not see another reviewer's report. The security
reviewer reads the whole threat model. Each has one role and walks that role's
list. Reviewers with the same instructions tend to miss the same things, so the
roles differ. Where two rows fit, the stricter one holds:

| Change | Reviewers |
| --- | --- |
| Any change not named below | correctness; tests and quality |
| Touches keys, cryptography, the protocol, file paths or the local API | the same two, and security |
| Cryptography, or code that can delete or overwrite a person's files | the reviewers above, and a second correctness reviewer with the same instructions |
| Small and low-risk, such as docs (never a change to what a spec requires, nor to code the two rows above name) | one, who walks the first two lists |
| A routine dependency update, or a script that builds, tests or packages (never code that the second and third rows name) | one, who walks the first two lists; for a cryptography crate, a download or release signing, security as well |

**Correctness** tries to break the change:

- Correct at the edges: empty, huge, concurrent, offline, clock skew.
- No crash: no panic reachable from untrusted input.
- Every peer byte treated as untrusted; no host contacted that
  `spec/allowed-hosts.txt` does not list.
- Checked against `spec/threat-model.md` (cite the TM numbers the diff touches);
  cryptography only as `spec/suites.md` allows.

**Tests and quality** checks that a mistake would be caught, and that the code
is worth keeping:

- Tests exercise behaviour, cover failure paths as fully as success, are
  deterministic, and fail if the change is reverted.
- Idiomatic Rust: typed errors; no `unwrap`/`expect` outside tests.
- Dead code gone, including branches no caller reaches and features that lost
  their last user.
- No duplicate code, across crates as well as within one; no needless slow
  spots; each piece in the crate and file that should own it.
- Docs and `CHANGELOG.md` updated.
- Touches keys, cryptography, the protocol, file paths or the local API? The
  security-reviewer pass is recorded in the commit message.

**Security** works from `spec/threat-model.md` sections 3 and 4, as its section 6
says, and checks cryptography against `spec/suites.md`.

A finding blocks the commit until it is fixed and re-reviewed, or the reviewer
agrees it is not one. The reviewer who raised a low finding confirms its fix;
that alone starts no new round for the others.

## Local checks

`./gate.sh` is the list. It runs, in order and stopping at the first that
fails, every CI check that can fail and fits on one machine (it needs the
network for the advisory database and Semgrep's community rules), and prints
`== <command>` before each check after the first group (the pins and the
toolchains print no such line) and `== took N s: <command>` after it, so from
there its output is the current list and its comments say why each is there.
This section names only the groups, in `gate.sh`'s order, and not every
command: when the two differ, `gate.sh` is right. A check is added to `gate.sh`
and to CI, and here only when it starts a group. The groups:

1. **The pins**, before anything is built: `ci/check-pins.sh` on
   `ci/pins.env`; every tool and toolchain at its pinned version, and every
   copy of a version in a workflow or in `ci/geiger-baseline.txt` (below, "Pins
   and the weekly refresh"); `ci/toolchains.sh`.
2. **Rust**: `cargo fmt`, clippy pedantic with `-D warnings` (all targets, all
   features; again as Windows, macOS and the static program for 32-bit ARM
   compile them, `ci/cross-clippy.sh`),
   nextest on every crate but the five of group 8, the engine scenarios over
   seeds 0 to 39 (`ci/engine-seeds.sh`, tested first by
   `ci/test-engine-seeds.sh`), the tests that race 50 times in a row
   (`ci/repeat-races.sh`, tested first by `ci/test-repeat-races.sh`; the gate runs it, and the Windows and macOS CI
   step follows after a trial run there), doc-tests, rustdoc with warnings
   denied.
3. **Dependencies**: `cargo deny` (and the production bans of
   `deny-production.toml`), `cargo audit` on core's lockfile and on `fuzz/`'s,
   `cargo machete`, `cargo vet --locked`.
4. **The web GUI**, `ui/`, a workspace of its own: `ci/check-wasm-bindgen.sh`
   (its wasm-bindgen is the pinned wasm-bindgen-cli's), then `ci/ui.sh`: its
   lockfile fetched `--locked`, audited, deny-checked and vetted against its own
   `supply-chain/`; its code formatted and clippy pedantic on wasm32 and the
   host; its tests, and its build. `ui/tests/browser.mjs`, its tests in
   a real Chrome, are run by hand. `ci/test-package.sh` then puts the program
   and that page together as a release does (`packaging/package.sh`), with the
   manual pages and shell completions, and runs the result; and on Linux x86-64
   makes the `.deb` and the `.rpm` of it (`packaging/linux/packages.sh`), and
   those for ARM from stand-ins for its programs, holds them against the list of
   what they are to have, and tries the scripts that they run.
   `ci/test-package-vms.py` holds the scripts that try the packages in virtual
   machines ("Trying the packages") to what they promise, on stand-ins, and
   `ci/test-release.py`, `ci/test-sign-release.py` and `ci/test-repository.py`
   those of "Making a release" and "The package repository".
5. **Unused dependencies and the fuzz targets**: `cargo udeps` on the pinned
   nightly; `fuzz/Cargo.lock` current (`cargo fetch --locked`), and every fuzz
   target compiles (`cargo check` on `fuzz/`).
6. **Scans**: typos; Semgrep (`ci/semgrep-scan.sh`, tested first by
   `ci/test-semgrep-scan.sh`): the project rules' own cases, then their scan
   and the community rules'; gitleaks over the working tree
   (`ci/gitleaks.sh tree`), only when gitleaks is installed.
7. **The CI scripts**, each check with the test that runs it on made-up
   inputs: cargo-geiger's counts against the baseline (`ci/test-geiger.sh`,
   `ci/geiger.sh`); no hostname beyond `spec/allowed-hosts.txt`
   (`ci/test-no-hostnames.sh`, `ci/no-hostnames.sh`); every tracked path one
   Windows can hold (`ci/test-windows-paths.sh`, `ci/windows-paths.py`);
   every action in the workflows pinned by commit
   (`ci/test-pinned-actions.sh`, `ci/pinned-actions.sh`); the tests of group
   1's two checks (`ci/test-toolchains.sh`, `ci/test-check-pins.sh`); the
   line-ending attributes (`ci/test-vector-line-endings.sh`); the scripts the
   weekly and nightly workflows run, on stand-ins for their tools
   (`ci/test-mutants.sh`, `ci/test-fuzz-targets.sh`); the test of group 4's
   first check (`ci/test-check-wasm-bindgen.sh`); and the
   download helper with the check that nothing downloads without it
   (`ci/test-download.sh`, `ci/check-downloads.sh`); the helper that picks
   sccache (`ci/test-rustc-wrapper.sh`); the script that reruns jobs GitHub
   cancelled for runner capacity (`ci/test-rerun-capacity.sh`); the check
   that `release.yml` runs first (`ci/test-release-ready.sh`); and the
   dep-info check on toy crates (`ci/test-check-dep-info.sh`).
8. **Coverage**: at least 90% of lines in each of the keys, protocol,
   index, engine and fs crates, measured per crate, after
   `cargo llvm-cov clean --workspace`. These are the gate's only runs of those
   crates' tests, but for the engine scenarios and the tests that race (the
   daemon store's and the fs race test) of group 2; CI runs them under nextest
   too.
9. **What the builds read**, last: a release `cargo check`, then every file
   rustc read for a workspace crate is one the Semgrep rules scan
   (`ci/check-dep-info.sh`; `ci/ui.sh` runs it for `ui/`). Locally a file named only by an older .d of a
   crate, from an earlier build, is skipped; if the newest names one that is
   gone, rebuild, or remove the stale files with `cargo clean -p <crate>`.

The coverage threshold is per crate: only that crate's own files count, so a
well-tested neighbour cannot mask an under-tested one (`gate.sh` has the exact
loop).

The clean comes first because `cargo llvm-cov` reports on every test binary
that belongs to a workspace crate in `target/llvm-cov-target`, but before a run
removes only the crate it measures. A binary of another crate left by an
earlier run, such as engine's, which links the index, then carries the index
code of that run, and its coverage map counts the old code against the new
files: the index measurement failed for no reason (twice).
`cargo llvm-cov clean --workspace` removes every workspace crate's artifacts
and the profile data there, and keeps the build of the dependencies. It takes
under a second and the measurements take about as long after it as before
(the four of keys to engine: 124 s against 119 s on the development machine,
half of it engine's tests); a plain `cargo llvm-cov clean`, which removes the
whole directory, adds about 30 s for the dependencies' rebuild. Run the clean
first before a coverage command of your own, too.

`ci/geiger.sh` prints the cargo-geiger report and fails when any of a crate's
five used unsafe counts differs from its line in `ci/geiger-baseline.txt`, up
or down, and prints the line to write. A change that moves them (usually a new
or updated dependency) writes that line in the same commit, so the reviewers
see the change; the baseline's header says how, and how to move to another
cargo-geiger. When its inputs are those of a scan that passed, it skips the
scan and says so; its header lists the inputs, and the stamp that records the
passing scan is in `$XDG_CACHE_HOME/licketysync/geiger` (else
`~/.cache/licketysync/geiger`). `LICKETYSYNC_GEIGER_FULL=1 ./gate.sh` scans
anyway; CI always scans.

Builds go through sccache when it is on `PATH` (`ci/rustc-wrapper.sh`, which
`gate.sh` and `ci/mutants.sh` source, says when and what it caches here). It
runs one server of its own, reached by the Unix socket `server.sock` in
`$XDG_CACHE_HOME/licketysync/sccache` (else `~/.cache/licketysync/sccache`; a
relative `XDG_CACHE_HOME` is ignored), with its cache in `cache/` there,
whatever `SCCACHE_DIR` says. The cache holds up to 10 GiB, or
`SCCACHE_CACHE_SIZE` (such as `2G`), and every cargo-mutants copy adds its own
entries. The server exits after an hour with nothing to do
(`SCCACHE_IDLE_TIMEOUT`, 3600 unless set). After an upgrade of sccache the
helper replaces a server of the old version when it can read the server's
report; otherwise it builds without sccache and prints the command that stops
the server. To see the server's statistics, to stop it (never while a gate or a
mutants run is building: its compilations would start servers of their own), to
clear the cache once it has stopped, and to find stray sccache servers, touching
neither any other sccache server nor your own `SCCACHE_DIR`:

```sh
case ${XDG_CACHE_HOME:-} in /*) d=$XDG_CACHE_HOME ;; *) d=$HOME/.cache ;; esac
d=$d/licketysync/sccache
SCCACHE_SERVER_UDS=$d/server.sock sccache --show-stats
SCCACHE_SERVER_UDS=$d/server.sock sccache --stop-server
rm -r -- "${d:?}/cache"
pgrep -a sccache
```

`LICKETYSYNC_SCCACHE=0` turns it off. CI uses none.

What worktrees share through this cache is in `ci/rustc-wrapper.sh`'s header.
One known limit: sccache 0.19.0 hashes a variable a crate reads as it compiles
the same whether it is unset or set to the empty string, so a crate that reads
one with `option_env!` can be given the other case's output. No crate here
does, and none may start to while that holds.

When `cargo vet --locked` fails after a dependency change: run `cargo vet` (it
refreshes `supply-chain/imports.lock` from the Mozilla and Google audits), then
`cargo vet suggest`, and either `cargo vet certify` after actually reading the
crate or `cargo vet add-exemption` with a reason; commit `supply-chain/` with the
change.

## Trying the packages

A change to the packages, the unit or how the service starts and updates itself
is tried on the systems of `packaging/linux/vm/images.txt`, by hand, since it
takes minutes and downloads about 5 GB the first time:

    packaging/linux/packages.sh BUILT OLD
    SOURCE_DATE_EPOCH=$(date +%s) packaging/linux/packages.sh BUILT NEW
    python3 -I packaging/linux/vm/try_packages.py OLD NEW

BUILT is from `packaging/linux/in-container.sh` (for ARM with
`--target aarch64-unknown-linux-gnu`), so that the program runs on the oldest of
them. Each system is a virtual machine that is made for the trial and thrown
away; it is online while the package is installed and reaches no network while
LicketySync runs. It has a software TPM, and `packaging/linux/vm/machine.py` can
clear it, leave it out and restart the machine, for whatever a container cannot
show. It needs an x86-64 or 64-bit ARM Linux computer with Python 3.11 or later,
QEMU, `qemu-img`, swtpm, the UEFI firmware (`ovmf`, for ARM `qemu-efi-aarch64`),
OpenSSH, curl and the right to use `/dev/kvm`, no root, and tries the packages for
that computer's own processor. On a computer that has other work, start it with
`nice` and `--disk-speed`. On Ubuntu, `TMPDIR` has to be unset or in `/tmp` or the
home directory: its AppArmor keeps swtpm out of all others.

## The same bytes from the same commit

`packaging/linux/in-container.sh`, `archive.sh` and `packages.sh` give the same
files for the same commit on every x86-64 Linux computer, so that anyone can
build a release again and compare. The archive and the manual pages are packed
with the computer's own gzip and tar (tried with gzip 1.10, 1.14 and 1.15, and
tar 1.34 and 1.35). After a change to them, to a dependency that compiles C, or
to a pin that they use, build each target on two computers, from checkouts in
different places, and compare the files' SHA-256:

    packaging/linux/in-container.sh --page-only PAGE
    packaging/linux/in-container.sh --parts-only PARTS
    packaging/linux/in-container.sh --page PAGE --target TARGET --auditable BUILT
    packaging/linux/archive.sh BUILT licketysync-TARGET.tar.gz
    packaging/linux/packages.sh BUILT PACKAGES

`SOURCE_DATE_EPOCH` must not be set, as the last two take it in place of the
commit's time. Where a program differs, `readelf --sections` and a hash of each
section show which part.

## Making a release

`.github/workflows/release.yml` builds a version when its tag is pushed and
leaves a draft on GitHub that only the repository's writers see. These scripts
in `packaging/` do the rest by hand, away from GitHub (TM-29), best each on a
computer of its own, with Python 3.11 or later:

| Script | Where | What it needs there |
| --- | --- | --- |
| `compare_release.py` | a computer that builds, without any signing key | what `in-container.sh` needs, and nfpm (`ci/nfpm-install.sh`) |
| `sign_release.py`, this one file | best one that runs nothing else of this project, offline while it signs; never the one that compares | Linux, the keys, `keepassxc-cli` (KeePassXC), minisign 2, gpg, `rpmsign` (package `rpm` on Debian, `rpm-sign` on Fedora) |
| `publish_release.py` | the clone that the tag was pushed from | gh, signed in as an administrator; minisign 2 |
| `sign_repository.py`, with `sign_release.py` beside it | where that one signs | the same, `apt-ftparchive` (package `apt-utils`) and `createrepo_c` (package `createrepo-c`; `createrepo_c` on Fedora) |
| `publish_repository.py` | the clone, as above | gpg, and git with the right to push |

Signing on the computer with the clone works too, but gives up what the
separation is for: whoever takes over that one computer then has the source, the
keys and the GitHub account, and can publish anything, which neither the
comparison nor the code stops. What still holds is that taking over GitHub alone
is not enough.

`ci/minisign-install.sh DIR` installs the pinned minisign for x86-64. For signing,
run it on the computer with the clone, put `sign_release.py` and
`sign_repository.py` from the clone into DIR as well, and bring DIR to the signing computer: whatever has another origin
could be made to take the keys. `KEYS` below is a file, and `DRAFT`, `COMPARED`,
`SIGNED` and `PUBLIC` are directories, all outside any checkout, which has to be as
it was committed.

**Once, before the first release:**

- On the signing computer, `python3 -I sign_release.py new-keys KEYS.kdbx PUBLIC`.
  It makes a KeePass database for these keys alone, so that the script never asks
  for the passphrase of anybody's other passwords. In it are three keys under one
  passphrase: minisign's Ed25519 and SLH-DSA keys for the checksums, since
  minisign before 2.0 knows only the first, and an OpenPGP key for the `.rpm`
  files, whose signature `dnf` checks in a repository, and in a downloaded file
  when it is told to. The passphrase is drawn at
  random and shown once. Keep it on paper, or in a password manager that is never
  opened on the signing computer. Every copy of `KEYS.kdbx`, however old, opens
  with it for good. Copy that file to a second place, and `PUBLIC` to
  `packaging/release-keys/` here. Swap on the signing computer has to be encrypted
  or off, as memory can end up there.
- Publish the last three lines that `sign_release.py fingerprints
  packaging/release-keys` prints as three TXT records of
  `release-keys.licketysync.com`: the GitHub account does not control the DNS.
- Make the keys of the package repository too (below): a tag is refused without
  them, since its packages could never be updated.
- On GitHub, turn on immutable releases (`publish_release.py` refuses to go on
  without them) and protect the tags `v*` from being moved or deleted.

**Each time:**

1. Raise the version in `Cargo.toml` and `ui/Cargo.toml`, and write
   `docs/releases/VERSION.md`: what is new, what is missing and, before 1.0,
   what `spec/threat-model.md` wants before 1.0 and this version lacks. The
   notes on GitHub get the warning of a test version above it (every 0.x, and a
   version with a suffix such as `1.0.0-rc.1`) and a table of the files below it.
2. Run the workflow by hand from `main` (`gh workflow run release.yml`): it does
   everything but the attestation and the draft. Try its packages ("Trying the
   packages") on both processors, over those of the last release.
3. On that commit, `ci/release-ready.sh refs/tags/vVERSION` and
   `python3 -I packaging/release.py ready refs/tags/vVERSION` must pass: the
   run by hand does not ask for the notes and the keys.
4. Push the tag `vVERSION` on that commit. A tag with another version, without
   notes or without the public keys is refused before anything is built.
5. **Compare.** Download the draft with `gh release download vVERSION --dir DRAFT`
   and bring it to the comparing computer. Push its tag and the last version's
   there from your own clone, not from GitHub, and `git checkout vVERSION`. Then
   `python3 -I packaging/compare_release.py VERSION DRAFT COMPARED`. It lists the
   commits since the last version: look through them, since a rebuild cannot find
   bad source. It builds all five programs again, which takes from ten minutes to
   an hour (a number at the end is how many at a time), and stops if a file is
   not the same. If all are, `COMPARED` has the files that were built there, and a
   code is shown; write it down.
6. **Sign.** Bring `COMPARED` to the signing computer, not by way of GitHub:
   `python3 -I sign_release.py sign KEYS.kdbx COMPARED SIGNED`, with the database
   not open in KeePassXC, which could write over the change. It asks for the
   passphrase and the code. It refuses to sign other files under a version that it
   has signed before, or when the commits were listed since one that it never
   signed: somebody else's tag could hide some. It knows that from the database,
   so an older copy of it forgets: before typing the code, see that "Signed before"
   names every version that was released, and copy the database to the second
   place afterwards.
7. **Upload.** In the clone, at `vVERSION`,
   `python3 -I packaging/publish_release.py upload VERSION SIGNED` puts the signed
   files into the draft. It refuses a draft with any other file.
8. **Try it.** Download the draft once more, as in step 5, and there
   `python3 -I packaging/sign_release.py check packaging/release-keys DRAFT` says
   whether it is what was signed. Install it on one more computer and use it.
9. **Publish.** In the clone, at `vVERSION`,
   `python3 -I packaging/publish_release.py publish VERSION SIGNED` asks for the
   version and publishes. From then on no file can be changed, and the version
   number is used up, even if the release is deleted.
10. **Offer it to apt and dnf** ("The package repository"). Keep `SIGNED` for the
    next time.

Steps 5 to 10 can be run again after a failure. A run of the workflow is not
repeated over a draft: delete the draft first.

The release holds the archives, the packages, a parts list (SBOM, CycloneDX) for
each program and for the page, `BUILD-SHA256SUMS` with their checksums as built,
and `SHA256SUMS` with its two signatures, `.minisig` and `.minisig2`. GitHub adds
archives of the source by itself, which nobody signs. The
attestations are for the files as built, so not for a signed `.rpm` file. A parts
list names exactly the crates that `cargo auditable` wrote into the program. It
does not name what comes with the tools: Rust's standard library and, in the
static programs, musl. In file names a test version of 1.0 has `-` where the
packages' own version has `~`, which GitHub would change.

After a change to signing, to the packages or to minisign's pin,
`packaging/try-signing.sh PACKAGES` signs packages with the real programs and
keys that it throws away, and has AlmaLinux, Fedora and openSUSE check them.

## The package repository

An installed `.deb` or `.rpm` gets its updates with the rest of the system, from
`https://packages.licketysync.com`: static files that GitHub Pages serves, the
newest version and the one before it. The packages bring its address and its keys
once `packaging/repository-keys/` is there; `packaging/linux/repository/` has the
files. Whoever switches it off in its file keeps it off through every update, though
a deleted file comes back with an `.rpm`, and an `.rpm` that is removed and
installed again starts anew. It may offer the package `licketysync` only. apt and
dnf ask there when they look for any update; the program never does (TM-31).

Its key is not a release's, so that signing the lists again does not take the keys
of the releases out. apt trusts the lists, which name each package's checksum; dnf
checks each package's own signature as well. openSUSE is not covered: zypper reads
another directory.

**Once, before the first release:**

- On the signing computer, `python3 -I sign_repository.py new-keys REPOSITORY.kdbx
  SPARE.kdbx PUBLIC`. It shows two passphrases, one after the other. Keep
  `SPARE.kdbx` and its passphrase in another place than `REPOSITORY.kdbx`: every
  package knows both keys, so with the spare one updates go on after the first is
  lost or stolen. Copy `PUBLIC` to `packaging/repository-keys/` here.
- Make a public repository on GitHub for the files and nothing else, such as
  `licketysync/packages`. After the first push, let GitHub Pages serve its branch
  `main` under `packages.licketysync.com`, with HTTPS enforced, and point a CNAME
  record of that name at `licketysync.github.io`.

**With each release,** once it is published:

1. On the signing computer, with `SIGNED` as `sign_release.py` made it and the last
   version's `BEFORE` made the same way. `RELEASE_KEYS` and `REPOSITORY_KEYS` are the
   two `PUBLIC` directories as they were made there, never brought from the clone,
   which could name another's keys:
   `python3 -I sign_repository.py sign REPOSITORY.kdbx REPOSITORY_KEYS RELEASE_KEYS
   OUT SIGNED BEFORE`. The first version has no `BEFORE`.
2. In the clone, at `vVERSION`, `python3 -I packaging/publish_repository.py
   git@github.com:licketysync/packages.git OUT`. It refuses an older version or
   older lists than are there. The branch holds one commit, so that old packages
   do not pile up. If it stops because of what is there already, somebody else has
   changed it. Find out how, then empty the branch and publish again:
   `git push --force REMOTE "$(git commit-tree -m empty $(git mktree < /dev/null)):refs/heads/main"`
3. See that a computer with the last version gets the new one.

**At least every five months** do both steps again with the same releases if there
was no new one. The lists are valid for 183 days; after that apt complains at every
update and takes nothing new from there. dnf knows no such end.

**If the key is lost or stolen:**

1. At once, sign the current releases again with `SPARE.kdbx` in the place of
   `REPOSITORY.kdbx`, and publish them from the current version's tag. Every
   installed version knows that key.
2. On the signing computer, `python3 -I sign_repository.py new-spare REPOSITORY_KEYS
   NEW_SPARE.kdbx NEW_PUBLIC`. In `NEW_PUBLIC` the spare key is the one in use, with a
   new spare. Copy it to `packaging/repository-keys/` here, in place of the old one.
3. Release a version with that, signed with `SPARE.kdbx` and `NEW_PUBLIC`. A computer
   that has it no longer takes lists that the lost key signed; until then it does.
4. After a theft, tell people with an `.rpm` that rpm may still know the stolen key,
   for packages of any repository: `rpm -q gpg-pubkey --qf '%{NAME}-%{VERSION}-%{RELEASE}
   %{SUMMARY}\n'` lists the keys, and `sudo rpm --erase` with the first word of a line
   removes one.

After a change to any of this, or to what the packages install,
`packaging/try-repository.sh` has the real apt and dnf of eight systems update from
such a repository on this computer, with keys that it throws away: a good one, and
others that are changed, old, signed by a stranger or with a key that was replaced,
or that offer more than LicketySync.

## Changing a format

`crates/daemon/tests/vectors/` keeps one sample of every format that LicketySync stores or sends, as
a build wrote it. `numbers.txt` beside them lists the numbers, names and limits of the formats, and
the source of what lays out a stored row, since a sample can hold the same bytes for a reader that
takes them for something else. The tests in `crates/daemon/src/samples/` read each sample as the
program does and compare the list with the program. The vectors of the other crates say how a value
is computed; these say what an earlier build left behind.

- **A new format** gets a sample, a test that reads it and a line in `ALL` (`samples/mod.rs`); its
  numbers and names go into `samples/numbers.rs`, but for the fields of the messages and records,
  which are found in the source. `LICKETYSYNC_WRITE_SAMPLES=1 cargo test -p licketysync-daemon --lib
  samples::` writes what is missing. It never writes over a sample.
- **A sample that is no longer read** means that this build cannot read what an earlier one wrote. If
  nobody meant that, the change is wrong, not the sample.
- **Replacing one on purpose** is for the test versions before 0.12 only. Delete the file, and no
  file that the change did not touch, and run the command above; an engine's store and the `.json`
  beside it go together. If a published version wrote the old one, raise the test version (below).
  The CHANGELOG says what can no longer be read.
- **A changed list** says which numbers and names came and went. Replace `numbers.txt` the same way,
  and read its diff line by line: a line that is added is no harm, one that goes or changes may mean
  that old data is misread, unless only the code around a layout was written anew.
- **The review** of a replaced sample is never the short one for small changes. The commit names the
  change behind each file, and a format that is sealed or signed, or that holds keys, has the
  security reviewer. A `.db` says nothing in a diff, and the secret scanner does not look into one:
  the reviewer looks at its rows.

From 0.12 on, whose formats are 1.0's, no sample is replaced: a new way of writing gets a sample of
its own, beside the old one, which is still read. Only `numbers.txt` still changes. No test checks
that yet; a review does.

## Raising the test version

A change after which this version cannot work with the one before, or read its data, raises the
number that `spec/suites.md` 1.1 gives test versions: a change to a message, a record, a key, a
derivation or what the store or key store holds. Raise it once between two published versions.

Before that, every kept sample must be read, or a change by accident would go with the number: the
samples of a change that was meant are replaced first, by themselves ("Changing a format").

1. Raise `Suite::TEST_VERSION` in `crates/keys/src/suite.rs` and N in `spec/suites.md` 1.1.
2. Change `PROTOCOL_ID` in `crates/protocol/src/lib.rs` to match, `SYNC` in
   `crates/net/tests/binding.rs` and the number in `crates/daemon/src/registry/tests.rs`.
3. Write the vectors and fuzz seeds again, keys first, since the others read its files:
   `LICKETYSYNC_REGENERATE_VECTORS=1 cargo test -p licketysync-keys vector_`, then the same for
   `licketysync-index` and `licketysync-protocol`.
4. The hash of every record has changed, and what a simulated run does goes by them. Find
   `OWN_MTIME` and `OTHER_MTIME` in `crates/engine/src/regressions.rs` again, with the ignored test
   beside them. Find the seeds again of
   `a_chunk_kept_for_a_waiting_connection_reaches_every_disk_by_35_s` in
   `crates/sim/src/scenarios/engine.rs`: with a freed hash given no window of its own
   (`FolderChunks::window`), the test must fail with each of them.
5. Write again the samples that hold the number or a folder ID ("Changing a format"). Delete only
   those that fail, and see that each fails for the number. The others, such as the settings file
   and the ignore file, stay as they are.

1.0 raises it once more, in its own way: `Suite::FOLDER` is `Suite::ONE`, the protocol has its own
name, and the formats of the store and the key store are constants of their own, from 2 on: builds
from before test versions had numbers used 1. Steps 2 to 5 follow. `KeyForm::is_offered` becomes
true for words, whose text on `folder join --help` comes back, with the field's label in
`ui/tests/browser.mjs`; and the largest Hello (`spec/protocol.md` 2) is 2 bytes shorter.

## Pins and the weekly refresh

Every version a workflow here, `gate.sh` or `bootstrap.sh` uses is written once,
in `ci/pins.env`, under a key named after the tool (`CARGO_NEXTEST`, `TYPOS`,
`SEMGREP`, `GITLEAKS`, ...) or the toolchain (`RUST_STABLE`, `RUST_NIGHTLY`);
the pinning rule is in `.github/workflows/ci.yml`'s header. Each reader runs
`ci/check-pins.sh` before sourcing the file, which refuses any line but a
comment or `KEY=value` with a key it lists (once) and a plain value, so the file
can set no other variable, such as `PATH`; a new key goes into both files.
`gate.sh` stops before its first step when an installed tool or toolchain is
not its `pins.env` version, printing the command that installs it, or when a
copy in a workflow or in `ci/geiger-baseline.txt` differs, naming the file and
the line it expects; `bootstrap.sh` installs every version from the file.
Three tools that `bootstrap.sh` installs are not checked by the gate on this
machine: cargo-auditable and cargo-cyclonedx
(`packaging/linux/in-container.sh` installs its own) and cargo-semver-checks; and
gitleaks, which `bootstrap.sh` does not install, only draws a warning from
`ci/gitleaks.sh` when it is another version than `GITLEAKS`.

The tools beyond cargo's, all required: the cargo tools of `pins.env`
(`cargo install --locked <crate> --version <version>`; cargo-geiger and
cargo-udeps with `--features vendored-openssl`), typos (crate `typos-cli`) and
semgrep (`pipx install semgrep==<SEMGREP>`), and on Linux x86-64 nfpm
(`ci/nfpm-install.sh ~/.local/bin`). cargo-mutants (the weekly
`mutants.yml`), cargo-fuzz and cargo-careful (`nightly.yml`) are not run by
the gate but are pinned the same way, so that a surviving mutant, a fuzz crash
or a careful finding reproduces locally with the same tool (`ci/mutants.sh
<k>/<n> <budget>` runs one shard of the mutants as the weekly job does: each
mutant's tests end at the first failure, a test that hangs fails after three
minutes, all of them have twice the unmutated tree's test time, at least 300 s,
and on Linux each test process under the job's caps on memory and file
size). Every cargo-mutants run in this tree, by hand too, caps rustc's lints
(`.cargo/mutants.toml` says why), so that a mutant that only leaves something
unused is tested, not counted unviable. `ci/test-mutants.sh` also needs
python3 (3.11 or later), prlimit and flock (util-linux), and
`ci/test-download.sh` python3, openssl and flock.
gitleaks is optional (`ci/gitleaks-install.sh ~/.local/bin` installs the
release CI pins). Every download in the CI scripts (gitleaks, nfpm and minisign) goes
through `ci/download.sh`, which retries any failure for about four minutes,
such as the HTTP 504 that failed CI run 42568260092 (so a failure no retry
cures, such as a 404 from a wrong pin, is reported only after those four
minutes); a new script calls it, not curl or wget, and `ci/check-downloads.sh`
(in the gate and CI) fails one that does. CI
adds the full-history gitleaks scan, the other operating systems, CodeQL and,
once configured, ClusterFuzzLite.

The Rust toolchains: `RUST_STABLE`, which `rust-toolchain.toml`'s
`channel = "stable"` must give the checkout, and `RUST_NIGHTLY`, a dated
nightly installed by name with miri and rust-src, for cargo-udeps and to
reproduce what `nightly.yml`'s fuzzing, cargo-careful and Miri jobs report.
`gate.sh` never downloads a toolchain. When stable moves past `RUST_STABLE`,
either the pin moves or `rustup toolchain install <RUST_STABLE>` and
`rustup override set <RUST_STABLE>` keep a checkout on it; an override holds
for one directory, so each worktree needs its own.

Every action in every workflow of core, site and web is pinned by full commit
SHA, with the release tag on that commit in a comment, which Dependabot
rewrites when it moves the pin. `ci/pinned-actions.sh` checks the form here,
and on site's or web's workflows when given their `.github/workflows`; whether
the tag names that commit is checked by hand
(`gh api repos/<owner>/<repo>/git/ref/tags/<tag>`, an annotated tag then
`git/tags/<sha>`). Dependabot opens its weekly pull requests only for releases
at least 7 days old (`cooldown` in `.github/dependabot.yml`; security updates
come at once).

**Which release.** The stay-current rule: every pin is the newest release that
has been out for at least 7 days, or a newer one at once when it fixes a
critical or high vulnerability. A crate's date is its crates.io publish date;
an action's, tool's or image's, its GitHub release's `published_at`
(`gh api repos/<owner>/<repo>/releases/tags/<tag>`) or the image tag's push
date; a stable Rust's, its release day (`rustup check` shows the newest); a
nightly's, its date. Any request to these services carries a User-Agent with no
personal data, such as `licketysync-ci-check (+https://github.com/LicketySync)`.

**Moving a pin**, the one procedure for every key: edit `ci/pins.env`; edit
the workflow copies, running `./gate.sh` until it no longer stops at one (each
stop names the file and the line it wants); then `git grep -n -F <old version>`
until only the CHANGELOG matches, apart from text about other software;
install the new version locally (the gate prints the command); and review it
as one change, with its CHANGELOG entry. Some keys need one more step:
`CARGO_GEIGER` moves only with `ci/geiger-baseline.txt`'s counts, re-measured
as the baseline's header says; `SEMGREP_IMAGE_DIGEST` is the new tag's index
digest on Docker Hub; `GITLEAKS_LINUX_X64_SHA256` is the linux_x64 line of the
release's checksums file (`ci/gitleaks-install.sh` says how to read it), and
`NFPM_LINUX_X86_64_SHA256` the same of nfpm's (`ci/nfpm-install.sh`);
`MINISIGN_LINUX_SHA256` is that of a tarball whose signatures were checked
(`ci/minisign-install.sh` says how);
`BUILD_IMAGE_DIGEST` is the index digest on Docker Hub of the newest dated tag
of Ubuntu 22.04 (`jammy-<date>`) that is old enough, and `BUILD_IMAGE_SNAPSHOT`,
which moves with it, a time at least 7 days ago, later when Ubuntu has since
mended a critical or high vulnerability in a tool that the image installs
(`in-container.sh` prints the new `BUILD_IMAGE_SNAPSHOT_SHA256` as it stops);
`CARGO_AUDITABLE_SHA256`, `CARGO_CYCLONEDX_SHA256` and
`WASM_BINDGEN_CLI_SHA256` move with their tools, from the `cksum` in the
crates.io index;
`RUST_NIGHTLY` must be a date whose nightly has miri and rust-src;
`ANDROID_NDK` and `XCODE`, which only `ci.yml`'s `net-cross` job uses, must be
versions the runner images carry (ubuntu-latest's `$ANDROID_HOME/ndk/<version>`,
macos-latest's `/Applications/Xcode_<version>.app`; their README files in
actions/runner-images list them), the NDK named by its full version.

**The weekly refresh.** At each weekly Dependabot review the agent applies the
rule to what Dependabot cannot see, and lands what it finds as one reviewed
change:

- every key in `ci/pins.env`: the Rust stable and dated nightly, the cargo
  tools, typos, semgrep and its image digest, gitleaks and its SHA-256, nfpm
  and its SHA-256, the image that the packages are built in, the Codecov CLI,
  `net-cross`'s Android NDK and Xcode, and wasm-bindgen-cli, which moves in the
  same change as `ui/`'s `wasm-bindgen`, `wasm-bindgen-futures`, `js-sys` and
  `web-sys`: Dependabot skips those crates there (`dependabot.yml`), since
  `wasm-bindgen` refuses a module built against another wasm-bindgen, and
  `ci/check-wasm-bindgen.sh` (gate.sh and CI's `deps` job) fails unless its
  `Cargo.toml` requires exactly the CLI's version of `wasm-bindgen` and its
  `Cargo.lock` holds it;
- cargo-geiger, which moves only with the baseline's counts;
- the systems that the packages are tried on, `packaging/linux/vm/images.txt`:
  the newest dated image of each, a system that is new, and none that its makers
  no longer support;
- musl, the C library inside the static Linux programs: it is part of the Rust
  toolchain, and no advisory check here knows it. Look for advisories on its
  mailing list; a fix comes with a Rust release that has it, and needs a release
  of ours;
- site's zola, in its `pages.yml` (site has no `pins.env`);
- the commit pins of `dtolnay/rust-toolchain` and `google/clusterfuzzlite`:
  each has a single tag, `v1`, and no version releases, so Dependabot has no
  newer release to move to; a bump pins the commit `v1` names that day;
- transitive crates, which Dependabot skips: `cargo update` here, in
  `fuzz/` (whose `Cargo.lock` the fuzz jobs build from with `--locked`
  checked) and in `ui/` (the web GUI), core and `ui/` each with its own
  `supply-chain/` store, taking back with `cargo update --precise` any version
  younger than 7 days, then `cargo deny`, `cargo audit` (and `cargo audit
  --file` on the other two lockfiles), `cargo vet` in both
  stores and the geiger baseline as for any dependency change. `cargo vet
  prune` runs in one store at a time: an exemption that only another
  workspace's graph uses looks unused to it, so prune no store from the other's
  workspace (`ui/` has a store of its own for that reason). One exception:
  `idna_adapter`, idna's back end chosen by its version, stays on its 1.0 line,
  the ASCII-only one (`crates/net/Cargo.toml` requires `~1.0`, `deny.toml` bans
  the ICU4X back end of later lines, and `dependabot.yml` skips them); a 1.0.*
  release is taken as usual. One hold-back that is no
  one's choice: `libp2p-swarm` 0.48.0 requires `wasm-bindgen-futures`
  `=0.4.58` on wasm targets only, which holds `wasm-bindgen` and its macro
  and shared crates at 0.2.108 and `js-sys` and `web-sys` at 0.3.85 in
  `Cargo.lock` (no native build compiles them), so a refresh leaves them until `libp2p-swarm` moves.

The same review reads the result of the last `codecov` job on `main`, since
that job may fail without turning the run red, so a broken upload shows only
there. Dependabot updates `fuzz/Cargo.lock` in pull requests of its own (the
`/fuzz` entry). A pull request for the root that changes a requirement in a
crate's `Cargo.toml` can leave `fuzz/Cargo.lock` behind; CI's deps job then
fails, and the reviewing agent updates `fuzz/Cargo.lock` on the pull request's
branch, as for the geiger baseline.

What stays unpinned, as residuals: the container images that pinned actions
name by tag (scorecard-action's on ghcr.io, ClusterFuzzLite's on gcr.io); the
toolchains that actions choose for themselves (CodeQL's Rust extractor sets its
own, which moves only with the codeql-action pin, and ClusterFuzzLite builds in
its own image); GitHub's runner images; and `fuzz/Cargo.lock` in part:
`fuzz/` is a workspace of its own, so cargo-deny and cargo-vet do not read its
lockfile, though `gate.sh`, `ci.yml` and `nightly.yml` audit it with
`cargo audit --file` and Dependabot updates it. `ci/pinned-actions.sh` and
`ci/toolchains.sh` read lines, not YAML; their headers list what they cannot
see.
