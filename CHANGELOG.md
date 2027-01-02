# Changelog

All notable changes to LicketySync are recorded here. Each entry says what
changed and why.

## Unreleased

- Service: a folder's directory is marked as its own when the folder is added, which it must be before
  files can sync, and the mark is removed when the folder is unlinked. Until now nothing was written
  there, so nothing told an empty place, such as that of a drive that is not plugged in, from a folder
  whose files are deleted.
  - Each marker says which device made it, so one that a crash, or an unlink while the drive was away,
    left behind is known wherever the directory is by then, and is removed when a folder is added there.
    One that the crash cut short gives way only in the directory itself, not above or in it.
    Nothing but a marker of this device's is ever removed: a hidden directory that holds anything else
    stays whole.
  - The marker goes in the directory that was checked, which is held open, and never where the path
    leads by then: another user of the computer could have put a link there. A directory that the
    service makes is held in the same way, and one of another user's in its place is refused; until now
    only the one above it was checked again.
  - A folder cannot be added inside another, or around one: the files would be in two folders.
    `local-api.md` allowed it, against `threat-model.md` TM-35. Nor can a place with a `.syncignore`,
    whose rules are not followed yet, or one that cannot be written. Each says why in words.
  - Before a folder is unlinked, the command line says that this device then forgets the folder's key.
- Page, command line and local API: when many of a folder's files are deleted or changed within an
  hour, one issue says so, and the files can be put back from there. The engine keeps what such a
  change took for 30 days, but nothing showed it, and the API still described changes that are held
  back until the person agrees, which LicketySync does not do. The service runs no engine yet, so
  this is tried on the stand-in service only.
  - The issue `many-files-changed` lists each large change: how many files, when, here or on other
    devices, until when this device keeps the files as they were, and how far putting them back has
    come. `GET /issues/{id}/taken` lists its files, those that need the person first.
  - `put-back` takes all files or some, and leaves alone what changed again since unless told
    otherwise, which it asks about when the archive is off. `delete-kept` deletes what is kept, after
    a question that says how many files are still on their way back. What an action does not use is
    refused: `delete-kept` with `paths` would delete more than was asked. `dismiss` ends the notice: the
    issue stays listed as long as its files are, but is no longer counted and no longer makes
    `licketysync doctor` fail. In the command line: `licketysync issues files` and
    `licketysync issues run`.
  - A folder's setting says whether large changes are told at all. It replaces the two limits above
    which changes were to be held back, `brake`.
  - Large numbers in the command line have their thousands apart, as on the page.
- Windows: a deleted or held file goes to the archive, or back, however deep its path is. A move is given
  up after a second, so that a program that holds a file cannot stop the folder; but with 2,047
  directories in the path some computers needed up to 1.2 s, and the file stayed held for good. The
  limit now grows with the depth, to about 5 s. Asking Windows whether a program is in the way was the
  other choice; it needs more calls, and those can wait too.
- Tests: what the network crate reads as its memory is measured in a process of its own. Under
  `cargo test`, which the nightly run uses, other tests in the process gave memory back meanwhile. And
  the test that a dropped connection is reset waits until its address is free: macOS can take a moment.
- Service: the runner finds changes in a folder by itself, with the disk's watcher on Linux and by the
  clock everywhere. Until now something had to ask for each scan. The service does not start the
  runner yet, so no files sync.
  - The whole folder is scanned every hour, for what no event tells of; every 10 minutes where nothing
    watches it or something is wrong with it; and once after sleep. A closed folder is tried again
    every minute, since its drive may be back. A scan that takes long is made more rarely, so that it
    never takes more than a small share of the time (`threat-model.md` 3.6). Syncthing scans every
    hour beside its watcher too, and every minute without one.
  - A thread that got no turn for a second no longer takes that for sleep of the computer, after which
    every folder is scanned.
  - A saved file no longer waits for a scan of the whole folder: of the areas that wait, the smallest
    comes first.
  - All folders share one watcher on a thread of its own, since Linux limits watches for all together.
    A disk that hangs can hold that thread up; then the folders are scanned every 10 minutes. A watcher
    for each folder was the other choice, but each takes one of the few that Linux allows a person's
    programs, 128 by default.
- Disk: a file that cannot be looked at for a moment is looked at again soon. Until now it was
  forgotten until a later scan, which may be an hour away once a folder is watched. `FolderDisk`
  says what is to be scanned again, directory by directory (`doubts`); before, only that something
  was, so each deletion would have cost another scan of the whole folder. `scan` returns what it found,
  for the watcher.
- Page and command line: before it can be answered, the setup now says that this is an early test
  version, only for folders that are backed up. Only the packages and the release notes said so,
  which nobody has to have read. The page has an About view, reached from the settings, with the
  same words, the version, the licence and where LicketySync comes from; the version and the device
  ID moved there from the settings. Its addresses are text, not links, so the page still leads
  nowhere else. The words go by the version number and end by themselves with 1.0.
- Docs: nobody should rely on Fedora to refuse an unsigned `.rpm`. `dnf install` checks no signature of
  a package given as a file or by address, unless `--setopt=localpkg_gpgcheck=1` says so. The README
  and `CONTRIBUTING.md` said that it did.
- Packages: a tool for the package repository from which apt and dnf will update LicketySync with the
  rest of the system, signed with keys of its own. Nothing is published yet, and there are no keys yet.
  - The packages of a release bring the address and the keys. The address is a settings file: whoever
    switches it off keeps it off in every update. It may offer the package `licketysync` only, by a
    rule for apt and one for dnf.
  - After the `.deb` is removed but not purged, apt neither asks there nor complains, and it does
    again once the package is back.
  - Every package knows a second key, kept elsewhere, for the day when the first is lost or stolen.
    Without it, everybody would have to install a package by hand once. The next version then
    replaces the lost key. dnf goes on trusting a key that it once took from an address, so the
    address in the `.rpm` has a part that changes with the keys.
  - The lists are valid for 183 days with apt, so that nobody can hold back a new version for longer.
    dnf knows no such limit (`threat-model.md` TM-29).
  - The lists are written by `apt-ftparchive` and `createrepo_c`. Writing them ourselves was the other
    choice, but every kind of apt and dnf has to read them. What they wrote is then checked against
    the signed releases, and anything in it that is not expected is refused.
  - A test version of 1.0 can only be called alpha, beta or rc, a dot and a number, such as
    `1.0.0-rc.1`: apt, rpm and our own scripts do not sort other names alike.
  - A tag is refused as long as the keys are missing (`packaging/release.py`).
- Service: a second person's LicketySync on one computer gets a port that a firewall's rules can name.
  When port 17962 is taken, it listens on the first free one of 17964 to 17967, and only then on one
  that the system picks. Until now it took the system's at once, which no rule covers, so two second
  persons behind firewalls could never connect.
  - The package's file for ufw and the command for firewalld that `doctor` shows open these ports too.
  - If all five are taken, an issue says so, and the service moves to a named port once one is free.
    Syncthing stops listening when its port is taken; Tailscale takes another without a word.
- Service: when devices nearby cannot be looked for, an issue says so, for example when a VPN or a
  firewall on this device blocks the local network. Until now only the log did. It comes when nothing
  could be sent on any network for a minute, so that a change of networks shows nothing.
- CI: the weekly mutation test finishes again. With 7,675 mutants, up from 4,037 a week before, and an
  engine whose tests take longer, all 16 shards ran out of their three hours, and only engine mutants
  had been tested.
  - The first failing test ends a mutant's run, and a test that hangs fails after three minutes: the
    tests run under nextest, with a profile of its own. Under `cargo test` 129 engine mutants hung for
    five minutes each, though 107 of them had failed a test already. nextest runs no doc-tests, so what
    only a doc-test catches now needs a test. Four tests run at once, so each may take 3 GiB of
    memory and no longer 6.
  - The number of shards follows from the number of mutants, at most 160 each. A larger fixed number was
    the other choice; it would be outgrown too.
  - One engine test waited without end for a step that a broken engine never takes. It gives up after 100.
- Repository: text files have LF on every system. Git for Windows gave them CRLF, and a test of the
  firewall commands that reads a packaging file failed there. The gate now checks a checkout as Windows
  makes it.
- Service, command line and page: when the service cannot use the network, an issue says so, with a way
  to try again at once. Until now only its log did, and a folder seemed to wait for other devices.
  - It is tried again by itself after 10 seconds and then ever more rarely, down to every 5 minutes;
    before, every 10 seconds for ever. The issue goes once the network has worked for a second, since
    some failures come only after the start.
  - `licketysync doctor` and the page's “Check now” work: they look at the settings file, try a
    failed network again and wait for the outcome. Until now both failed with “not supported”, and
    `doctor` showed a wrong settings file at most. As no files sync yet, they say that folders are
    not checked.
  - `licketysync issues run NUMBER retry` says whether it helped, and ends with exit code 1 if not.
- Service and packages: the web page is inside the program, so LicketySync on Linux is one file that
  runs from anywhere. Until now the page lay beside it in `licketysync-page/`, and a program that was
  copied without it, or with one from another version, had none.
  - The files are packed with gzip and served so, which every browser that runs WebAssembly takes:
    unpacked they are about four times as large. Unpacking them in the service was the other choice; it
    would have needed one more dependency.
  - The digest that tied the page to the program is gone with the label `hash/page`, and so are the
    messages for a page that is missing or another's. Nothing beside the program can change the page
    any more (`threat-model.md` TM-21).
  - `packaging/package.sh` alone builds a program with the page, by a `cfg`. A cargo feature was the
    other choice, but the checks build with every feature and without a page. Every other build still
    has none and says so. `ci/check-dep-info.sh` takes files packed with gzip under the target
    directory, which can hold no Rust source as they are not UTF-8 (TM-7).
- Engine: a version whose content nobody has holds nothing up any more, and takes no file away
  (`protocol.md` §4.4, "A version whose content is not here"). A device can lose its disk, or be put
  back from a backup, before anybody has fetched what it saved.
  - The path shows the next version that is here, and the status of the path says that another is
    not (`FileView::not_here`). Until now everybody waited for the missing one, for good, with the
    old file at the path and any other version unseen.
  - The file that the missing version replaced stays on the disk until something here replaces it:
    at the path, or beside it as a conflict copy when another version is shown there. The next save
    makes it a file of its own. Until now it went to the archive as soon as somebody without it
    saved another version.
  - The folder counts as up to date while another version, or a deletion, is shown instead of each
    such version, and goes on asking for them. Syncthing shows a folder as out of sync until
    somebody has the file or its changes are reverted by hand. Asking the person was the other
    choice, but no device can know that a file is gone for good, only that nobody who is here has
    it.
  - What was replaced stays in the list of losses until its file has left the disk, and its 30 days
    run from then.
  - Where the file that stays cannot be put beside its path, since no name fits there or a part of
    it is missing from the store, the version that is here waits, and the status of the path says
    so (`FileView::held_up`).
  - A conflict copy that is also the version to be shown stays where it is while the file at the
    path has to stay: what replaces that file is most often on its way.
  - A conflict copy on the disk becomes a file of its own at the next save also while the path's own
    file is still being replaced. It went to the archive when the save came between the two steps.
    The price: a file that a person deletes within seconds of another version's arrival can come
    back once, as a conflict file.
- Engine: a folder no longer keeps the disk busy without end after a link went together with what it
  hid. A file that was missed once, and then hidden, waited to be taken for deleted until its
  directory was, and the directory waited until nothing in it was hidden: the engine listed both
  again and again, at once, until the next start. Now what is hidden is forgotten with the link that
  hid it. Runs of the simulator that never came to rest showed it.
- Simulator: in the scenarios of random edits on failing disks, a conflict copy that the engine
  makes a file of its own no longer counts as one that holds other bytes than were written. Its
  bytes are still compared with all that was written, now also those of a version that is kept after
  a deletion.
- Engine, index, protocol: a device that was put back from a backup, or a copy of one, writes under a
  new random ID once it finds that out, and what it lost stands beside what it saves (`protocol.md`
  §4.4, "Writer IDs", TM-41). Until now it numbered its versions on, so that a file it saved could
  replace a version it no longer knew, on every device; and where it did notice, it refused to save
  that file as long as nobody had the lost version. No save is refused for that any more.
  - A record carries the ID that a device has in the folder, no longer its device ID. The store keeps
    it with the greatest counter written under it. A new one comes with a new store, one that lost or
    damaged records, a folder that goes on with the tag of another, a record or a cursor from a peer
    that this store cannot have led to, and before a write that would skip a version of its own.
  - After a start, a device that can write records nothing for up to a minute, until it has heard
    from a peer what there is (`FIRST_WRITE_WAIT`). What a person changes meanwhile stays as it is on
    the disk, and is recorded right after. A folder just added does not wait.
  - The metadata inside records names its fields `writer_id`, on the wire as before. The engine's
    store has the ID in `e/m/` and a new row, `e/n/<folder>/<record>`, for each record found damaged,
    so that only the first start after that draws an ID. No store or folder of before is read rightly
    by this build; the test version stays, since no version was published. The vectors, the kept
    samples of the engine's stores and the list of numbers are written anew.
  - A conflict copy whose permissions this device does not know is readable by its owner alone. Until
    now only a copy of the device's own version was, and after a restore it cannot tell which those are.
  - The simulator can put a device's store, files or both back from a backup, and the lost-file test
    does so at random (`engine-person-restored`). A property test judges by the history alone that no
    version is replaced by one that was not made from it. That one fails without the new IDs, and the
    lost-file test without the wait after a start.
- Releases: what is left to do by hand after GitHub's build has scripts, so that it is short and a
  slip stops it. Until now a draft could be neither compared, signed nor published (TM-29).
  - `packaging/compare_release.py` builds a version again on another computer and compares every file.
    What goes on to be signed is what was built there, never what GitHub holds.
  - `packaging/sign_release.py` signs it, best on a computer that is offline: the `.rpm` files, whose
    signature dnf checks in a repository, and `SHA256SUMS`, with minisign's Ed25519 key and its post-quantum SLH-DSA
    key. Older minisign knows only the first, so there are both. It asks for the code that the
    comparison showed, so that files changed on the way are not signed, and refuses a list of new
    commits that begins at a tag it has never signed, which could hide some.
  - The keys are in a KeePass database of their own, one file to copy and keep, which also notes what
    was signed. While they are used they are in `/dev/shm` only. An entry in a database with other
    passwords was the other choice: the script would have to be given the passphrase of them all.
  - `packaging/publish_release.py` puts the signed files into the draft and publishes it, and refuses a
    draft with another file, a tag that has moved, or a repository whose releases can be changed
    afterwards.
  - A tag is refused before the build while the public keys are not in `packaging/release-keys/`:
    nobody could check such a release. There are none yet.
  - Bitcoin Core signs what several people have built alike, and we have taken that over with two
    builds. Signing on GitHub without a key of one's own (Sigstore) was the other choice: whoever
    takes over the account could sign as well. The OpenPGP key is RSA, as rpm in RHEL's FIPS mode
    takes no Ed25519. OpenPGP for the checksums too would have been one more signature to explain.
- Service: a runner for the engine (`daemon`'s `runner`), with its thread, timers, clocks, store,
  connections and disks, on Linux and macOS (where it does not see yet that the computer slept). The
  service does not start it yet, so no files sync. Its tests sync directories made for them between
  two engines, over a stop and start and while another folder is opened.
  - Each folder has a thread for its disk, so that one that hangs holds up no other folder. The
    engine's own thread takes one event at a time from one bounded queue, so that a peer that floods
    it has to wait in line and cannot fill the memory. One lock around the engine, with a thread for
    each connection, was the other choice; there, whoever holds it while a disk hangs stops
    everything.
  - Opening or closing a folder ends the engine in order and starts it again on the same store, with
    new connections. Syncthing too closes its connections when its folders change. To open one folder
    beside the others, the engine needs a call for it.
  - Without random bytes from the system, nothing is stored or sent and the engine ends
    (`threat-model.md` TM-12): a nonce made from anything else could be guessed or used twice.
- Service, command line and page: the settings that version 1.0 does not have are gone: `tor`,
  `public-relays`, `relaying` and `coordinating`, and hole punching's levels. Hole punching is on or
  off, as `threat-model.md` TM-25 says, and its text tells of two devices that call each other at the
  same moment. A line of `settings.ini` for one of the four is now a mistake that is shown. Before,
  it was taken and did nothing, so that somebody who wrote `tor = on` could believe that it hid their
  address. Keeping the names reserved was the other choice; ssh and Tor's own program refuse a name
  they do not know too. A service's store that holds one of these settings or levels is not carried
  over: no published version could write one. The API's `relayed` and `tor` connections are gone as
  well, and the demo service (`serve --stand-in`) shows only what 1.0 will have.
- Releases: a version's tag now ends in a draft on GitHub with everything that a Linux release has.
  Until now the files stayed with the workflow's run, where GitHub deletes them after a while.
  Nothing is signed or published there: a draft is seen only by those who can write to the
  repository, and signing is done by hand on another computer (TM-29).
  - A tag whose version is not the workspace's, or that has no notes in `docs/releases/`, is refused
    before the build. Every 0.x is marked as a test version, and its notes begin with a warning to
    use it only for folders that are backed up, so that nobody has to remember that.
  - One parts list (SBOM) for each program and one for the page, in place of one for each crate and
    target. They are made in the build container and are the same each time, so that they can be
    compared too, and a build stops when its list has another crate than `cargo auditable` wrote into
    the program, or lacks one.
  - The files are put together by a script that is tested in the gate, and the two jobs that may
    attest and write to the repository take exactly what it made. The draft is downloaded once more
    and compared. In file names a `~` becomes a `-`, since GitHub changes it.
  - Release tools such as GoReleaser and cargo-dist were the other choice. They bring a build of their
    own, and ours has to stay in the container that gives everyone the same bytes.
- Fs: a file is no longer deleted on every device because its directory was away for a moment as the
  program started (TM-35). While the engine replaces or removes a file, the old one is held in
  `.licketysync/held/`, and after a crash the next start puts it back. If its directory was missing
  then, or a link had its place, as when a person moves it to another drive, the file went to the
  archive and the engine heard nothing of it: once the directory was back, its path could read as
  deleted. Now the engine hears that nobody deleted it, remembers that over restarts, and puts the
  path back, readable by its owner alone. Leaving the file held until its directory is back was the
  other choice, but that can be never, and it could then return to a directory that others can read.
  What remains is a second crash before the engine has saved that; the file is in the archive then.
- Fs: scans and Linux's watcher take much less time and memory for a deep tree. Each directory is
  opened from one still held above it, 16 at most, and not from the folder's root, and each name is
  kept once and not again in every path beneath it. On Windows only the one listed last is held, since
  a directory that is open keeps the person from renaming those above it. Every step still goes
  through the resolver, and what fails from a directory held is tried again from the root, as that one
  may have been moved. `find` and `fts` hold directories too, but go back up through `..`, which can
  lead elsewhere. A lower limit on the depth of a path was the other choice; it would refuse trees
  that people have.
- Fs: a file handling fault is fixed in what the next start does with a file that a crash left held.
  Its note, which now says more of where the file was, is still understood without that.
- Fs: a path left empty since another user's file could not go back takes new versions at once. Until
  now that took a restart of the program.
- Net: the WebTransport listener for browsers is gone, with its browser tests and the nightly job that
  dialed it from Chrome. No published build ever had it, it was behind a feature that is off, and
  1.0 has no browser client. Keeping it meant looking after 25 more crates in the lockfile, among them
  a Noise implementation and an HTTP/3 parser that fails on some input, a changed copy of a libp2p
  crate, a workspace of its own and a pinned Chrome. Leaving it unused in place was the other choice;
  whoever adds a browser client finds the code in the history before this change.
  - The setting `browser-connections` is gone. `browser-web-socket`, for the secure WebSocket, stays,
    and its text no longer speaks of browsers.
  - `threat-model.md` TM-22's residuals (e) to (g) and TM-23's (a), and the crates and the exception
    for a certificate's key in `suites.md`, described that listener. What the trial showed stays in a few
    lines. The channel kinds of `protocol.md` 3.3 keep their names.
  - No manifest may name a `vendor/` path any more, and the ban on the word for foreign code has one
    exception fewer.
- Packaging: the same commit gives the same bytes on every x86-64 Linux computer, for the five Linux
  programs, the page in them, the archives and the packages, so that anyone can build a release again
  and compare. The C libraries (aws-lc, SQLite) already did; three things did not.
  - The page depended on the directory it was built in, which goes into the names of the crates that
    its workspace takes from outside itself. Telling rustc other names for the directories did not
    help with that. It is now built in the container as well, where the path is always the same.
  - The container took its compilers from Ubuntu's archive as it was on the day. It takes them from
    Ubuntu's snapshot of a time that `ci/pins.env` names.
  - The list of crates in the program changed with the version of `cargo auditable` on the computer.
    The container builds the pinned one, and wasm-bindgen, itself, from sources with a pinned SHA-256.
  - Besides, the container gets a copy of the commit and no longer the checkout, and the packages are
    made from one: nothing that is not committed can end up in a release, and what is built cannot
    change the checkout.
- Engine, index: what a mass deletion or overwrite removes is kept (`protocol.md` §4.7 item 9,
  `threat-model.md` TM-35). Until now a file that was deleted or overwritten on one device was gone
  from the others' stores within minutes. Each device with a read or write key now lists every
  version of a file that a change removed while it had all of it, and keeps its content: for 30 days
  if it was there for an hour or more, or if it went with a large change, and for an hour otherwise.
  Nothing is held back or asked, and the old `brake` module, which nothing used, is gone.
  - Nobody can put files back yet, and nothing tells of a large change: that comes next, with the
    part of sealed peers and the setting of the days. Then a person gets back what is kept from now
    on.
  - A file that moves is no loss, also when it moves twice or back, so sorting many files into other
    folders is no large change. Only the same content counts as a move, checked in full: a record
    that names the same chunks with other plaintext hashes would else have hidden a loss.
  - A keep is counted by days on which the device ran, not by the clock alone. One wrong date, or a
    month switched off, would else have ended every keep at once.
  - The old content stays as encrypted chunks in the store. Moving the files to an archive folder at
    once was the other choice, and other programs do that; but a file that was changed here is no
    longer on the disk to be moved. The store needs room for it: up to the folder's size for each
    large change.
  - A few files deleted one by one are kept too, so a store grows by what is deleted in 30 days.
  - Content that is lost again and again at one path is listed once, so a program that switches a
    file back and forth does not fill the store.
  - Whoever has the write key cannot shorten a keep: not by adding copies of files and deleting them
    first, nor by sending again what was deleted. Nor can records of files that do not exist make a
    folder look so big that nobody is told of a mass deletion.
  - Putting files back by hand after more than an hour counts as a large change of its own. A rule
    to leave that out could be used to hide a mass overwrite, so it waits for the part that puts
    back.
  - `Index::live_files` counts the paths that have a file, not the files on this disk.
  - The engine's store has five new kinds of rows. An older build does not know them.
- Specs: version 1.0 has no public relays, hole-punch coordinators, selective sync or browser
  client, and links that send a single file are gone (`threat-model.md`, its start, TM-25, TM-28 and
  TM-37; `protocol.md` 3.1 and 9; `keys.md` 6.3; `suites.md` 2.6). None is needed to sync a person's
  own devices or a shared folder, and all are large to build and to keep safe: a relay needs limits
  and fair queues for strangers, a coordinator much the same, a browser client a second build of the
  cryptography and a host that every visitor must trust.
  - Of relays, coordinators and selective sync, the specs keep only what 1.0 needs so that they can be
    added later: no circuits, an address through another device skipped whole, reserved message types,
    and hole punching that stays on when a choice of helpers comes. The rest, over 600 lines that no
    1.0 device follows, made the rules that do bind it hard to find. It is in the history before this
    change; whoever adds one of these reviews it anew. What was worked out about the browser client
    stays in the specs.
  - Two devices behind home routers meet by dialing at times that each works out for itself, with no
    third device. A first meeting can take a quarter of an hour or more, and some routers never
    allow it. Such devices sync through a device of the folder that both can reach, or not at all
    until a direct connection is possible.
  - Hole punching is a switch, on in the recommended set, in place of four levels that say who may
    help. Nothing asks whether a computer helps others.
  - A device of 1.0 has no circuits at all, so a later one that tries to reach it through a relay or
    a coordinator is turned down and goes on to other ways.
  - licketysync.app serves one plain page behind join links, without a script. The specs now say
    what it may do, and that whoever takes over that site could read the key of a link opened in a
    browser (TM-18, section 3.8).
  - Choosing which files a device keeps, and freeing space, come after 1.0 too, so no device of 1.0
    can choose to keep only a part of a folder.
  - The setup asks about no relay. Each folder has four connectivity switches in place of five.
  - Secure WebSocket stays, for networks that let nothing else out, off until its person turns it
    on.
- Packaging: the `.deb` recommends `dbus-user-session`. A Debian without a desktop lacks it, and there the
  start at sign-in could not be turned on, since the program tells systemd over that bus. `apt` installs
  it along; it counts from the next sign-in. Speaking to systemd's private socket was the other choice,
  but systemd reserves that one for its own tools.
- Packaging: the packages can be tried on the systems that they are for, each a virtual machine that is
  thrown away (`packaging/linux/vm`): installing, the start at sign-in over a real sign-in and after a
  restart, an update while LicketySync runs, removing, and installing again. The systems are Ubuntu
  22.04, 24.04 and 26.04, Debian 12 and 13, Fedora, and AlmaLinux 9 and 10 in place of RHEL; on 64-bit ARM
  Debian 13, Fedora and AlmaLinux 9.
  - Each has a software TPM that can be cleared or left out, which the start with the computer will need.
    Containers were the other choice, but they show neither a restart nor a TPM.
  - A machine reaches no network while LicketySync runs in it, needs no root on the computer that runs it,
    and ends with the script, however that ends. It is run by hand; the gate holds the scripts to these
    promises on stand-ins.
- Spec: a mass deletion is no longer held back until someone answers. Every deletion and rewrite is
  applied at once, on this device and on all others. When more than 20% of a folder's files, or
  1 000, or its last one, go within an hour, each device whose archive is on keeps the old content
  for 30 days; every device says so once and offers to put it back
  (`protocol.md` §4.7 item 9, `threat-model.md` TM-35). What is built of it is
  named above.
  - The question came mostly after things done on purpose, such as deleting old photos or converting
    many files, and a server has nobody to answer it. One rule now covers changes made here and
    changes from other devices, which were never held.
  - The cost: ransomware's changes reach the other devices, which are out of order until the files
    are put back, where before they stayed on the device it ran on. TM-35 says what can be lost for
    good.
  - Where the archive is off nothing is kept, so if it is off on every device but the one the files
    were deleted on, an accidental mass deletion cannot be undone. Holding the deletion there would
    have been a question again, on servers above all, and keeping the files anyway would have made
    "off" untrue. The page, the command line and the settings file say what 0 days means, once a
    release has an archive.
  - Sealed peers keep old chunks for the archive's days too, where they would have dropped them in
    minutes: a folder whose only other device is one had nothing left after an attack, fast or slow.
    Versions that stood for less than an hour go sooner there, or a file saved every minute would
    fill the disk.
  - Putting back fetches a file's content first and writes its record only then, so it can run on
    the device where the files were deleted, and never names content that nobody has.
  - Changing or deleting a `.syncignore` with everything else no longer relies on that hold: what it
    left out stays unsent for an hour, and in a large change until the person agrees.
- Net: devices connect only with a post-quantum key exchange (`suites.md` 2.6, `threat-model.md`
  TM-1). QUIC and TCP offer and accept X25519MLKEM768 (RFC 10024) alone, dialing and dialed, so a
  recording of a connection stays closed to a future quantum computer whoever the peer is. Until now
  a peer that lacked it got a classical key exchange. Every earlier version of LicketySync has it, so
  this refuses only other programs.
  - `net` builds its TLS configurations itself, with the certificate, cipher suites and protocol name
    of `libp2p-tls`, whose released version cannot leave out the classical groups. Waiting for the
    version that can, and carrying a patched copy, were the other choices; this needs about a hundred
    lines, most of them a check of the dialer's certificate that `libp2p-tls` keeps private.
  - They no longer have the writer that puts session secrets in a file when `SSLKEYLOGFILE` is set. A
    node is still not built while it is (TM-6).
  - The Mainline DHT is not affected: its messages are plain UDP, with no TLS.
- Net's tests: the test that a node connects over TCP only with a post-quantum key exchange could wait
  a minute for a connection and fail (11 of 8,000 runs, 12 at a time). The node dialed from the port it
  listens on, which another program may have in use too; the dial then failed at once and nothing
  came. It dials from a new port now, as LAN discovery does. A longer deadline would not have helped.
- Specs: a device that was restored from a backup goes on under a new writer ID
  (`protocol.md` §4.4, "Writer IDs" and "Why it is safe" 3 and 8; TM-40, TM-41). It used to number
  its versions on under its old ID, so a file it saved could count as made after a version it no
  longer knew, and replace it. Where it noticed, it refused to save that file instead, for ever when
  nobody had the lost version any more.
  - The ID in a record is now random, one for each device and folder, and no longer the device ID. A
    device draws a new one with a new store, when the folder's files or its store came from a
    backup, when another device shows it a version it does not remember, and before a save that
    would skip a version of its own. A lost version then stands beside the new one, and is a
    conflict copy if it turns up. Files put back from a backup alone stand beside the newer versions
    in the same way.
  - Two other ways were weighed. A signed list of versions given up, in every later record of the
    file, needed five rules, a day's wait and two questions to the person. Listing a version only
    once its content had arrived still replaced some wrongly.
  - A version whose content is not here no longer holds up one that is, and the file it would
    replace stays on the disk until something that is here replaces it. Otherwise the last copy of
    what a lost version was made from could go.
  - After a start a device waits for up to a minute to hear from another one before it records
    changes. A whole computer put back from an image, files and store together, can learn only from
    another device that it went back. If it saves a file before it learns that, and had saved the
    same file between the backup and the restore, one of the two can still be replaced, and goes to
    the archive.
  - The software TPM keeps its state among the temporary files, since Ubuntu's AppArmor lets it use only
    `/tmp` and the home directory; with everything in one directory, a trial on another disk could not
    start. `--disk-speed` limits what each machine reads and writes, for a computer that serves others
    meanwhile: `ionice` does nothing on ZFS.
- Packaging: LicketySync is also built as one static file that runs on any Linux distribution, for
  x86-64, 64-bit ARM and 32-bit ARM (ARMv7), and the `.deb` and the `.rpm` are made for both kinds
  of ARM too. Nothing is signed or published yet.
  - The 64-bit packages keep the program that uses the system's C library. With a static one, which
    brings its own, musl, opening a folder of 20 000 files took 30% longer on a laptop with eight
    threads and 7% longer on a Raspberry Pi 500. The ARMv7 packages hold the static program, so
    there is one build for it.
  - One container of Ubuntu 22.04 on x86-64 builds all five programs, and QEMU tries those for ARM.
    Building each on its own processor was the other choice, but no runner has 32-bit ARM, and each
    would need its own old system. The release workflow then tries the 64-bit ARM files on an ARM
    runner.
  - Rust links a static ARM program to one fixed address, which helps whoever exploits a flaw. The
    linker is told otherwise, so these load at a random address as the x86-64 one does.
  - On 32-bit ARM a file dated after January 2038 could not have been written, since Rust's standard
    library keeps the seconds in 32 bits there. The time is set without it now, or left out where
    Linux is older than 5.1. Its clock has the same limit: the ARMv7 program stops working in 2038,
    unless a newer Rust has mended that by then.
  - Raspberry Pi OS calls the first Raspberry Pis, which are ARMv6, by the same name as ARMv7. The
    `.deb` refuses to install there and says why; the program would crash.
- Daemon: the start at sign-in works for an account that only a company's directory knows, also in the
  static program, whose C library knows only `/etc/passwd` and nscd. It then asks `/usr/bin/getent`,
  for five seconds at most.
- Engine, fs: a folder that another program has open, or that an ignore file closes, is told as that and
  not as gone, so that the person is not sent to look for a drive that is there. A peer's ignore file
  is refused as one and not as a name that this device cannot store. What is wrong with a folder is
  told only while it lasts: the notice stayed for ever.
- Engine, fs, sim: a folder or a database put back from a backup, a copy of the folder, and another
  directory in its place no longer read as deletions (`threat-model.md` TM-35). What such a folder
  lacked was deleted on every other device, and its older files went out as a person's edits. The
  tag in the folder's marker is now compared with the one in the store before anything syncs, and a
  folder with another is left alone: nothing in it is read, changed or put there, the person is
  told, and it goes on by itself once the right folder is back.
  - The tag changes at each start, after the folder was gone, and before a walk made because changes
    were lost. The store notes the new one before the marker gets it, so no crash pauses a folder.
    Changing it before every round of second looks as well was the other choice: it would tell a
    younger backup too, for two flushes of the disk every few minutes.
  - The disk changes nothing in a folder, not even what a crash left half done, before the engine
    has named the tag that is there. Comparing in the engine alone was the other choice, but by
    then a file set aside in a restored folder would have been moved over what the backup put back.
  - A full disk that refuses the new tag does not stop the folder, which goes on with the old one. A
    marker just made has zeros, and with those nothing goes on, since one made by hand has them too.
  - A folder of which the store has no file on the disk takes any tag: nothing can be deleted then.
  - The store has a new row for each folder, `e/u/<folder>`: its marker's tags. The kept samples of the
    engine's stores and the list of numbers are written anew.
- Cli: `licketysync forget-this-computer` erases the person's keys and settings here and turns the start
  at sign-in off, for use before you give a computer away (`local-api.md` §7.1.2). It first offers to show
  each key that gives full control of a folder, then says what goes and what stays, and for each such
  key when another device with full control was last connected, or that none is known: without one,
  nobody can change the folder for the others again. It asks before it erases.
  - The command does it itself, with the service stopped and its lock held. A request to the service was
    the other choice, but then any program with the service's token could have had it all erased.
  - It removes files by their names, and only what it recognises as LicketySync's; no synced file, no
    older version, and no settings file that is a link, is in a linked directory or syncs. Whatever
    else is in the data directory stays, and so does the entry in the system's keystore when it is a
    copy of the data directory that is erased. Cut short at any moment, it is finished by running it
    again.
  - The service writes down when another device with full control last had each folder open, at
    most once an hour.
- Daemon: a service that ends gives up its lock at once. It kept it a moment longer when another part
  of the program was just starting a program, which briefly holds every open file, so that the next
  service could find the data directory in use.
- Engine: a file saved in a directory that was a file for a while is sent. When a person replaced a
  directory that the engine had made for the files in it with a file, and later made it a directory
  again, the engine still took the new one for its own, as no report of the file corrected that. It
  tried to put the file back, and what was saved in the directory stayed on that disk alone, with no
  issue. A file reported where the engine made a directory is now looked at first. Trusting the
  report was the other choice, but it may be older than the directory, which would then be recorded
  as a person's and stay behind when its last file goes. Nor does a directory where a recorded file
  was pass for the engine's any more because another device's file was put in it before the disk
  told of it, or because the engine had put that file over a directory of its own.
- Packaging: LicketySync can be packed as a `.deb` and an `.rpm` for x86-64
  (`packaging/linux/packages.sh`), for Ubuntu 22.04, Debian 12, current Fedora and later. They are not
  signed and not published yet.
  - They hold the program with its page, the menu entry, manual pages, completions, the service for the
    start at sign-in and the polkit action, so that the system asks for the password before a write key
    is shown. Installing switches nothing on and runs no script. Removing stops every
    LicketySync that runs from the package, also one that an update has replaced, and leaves home
    folders alone; an update stops nothing, since the service starts over by itself.
  - nfpm writes both from one description. cargo-deb and Tauri's packager were the other choices: the
    one knows only the system's services, not a person's own, the other ignores a fixed build time. The same
    program gives the same bytes each time. A check of our own then reads both packages back: every
    file, its owner, mode and content, what is needed, and that there is no other script.
  - The release workflow builds the x86-64 program in a container of Ubuntu 22.04, pinned by digest: a
    program needs the C library it was linked against or a newer one, and the runner's is too new
    for the systems above.
- Cli: `licketysync doctor` names the firewall of a Linux computer, ufw or firewalld, and the one command
  that lets other devices find this one. The packages open no port. Opening them while installing was the
  other choice, but on Linux a rule opens a port to everyone who can reach the computer and for every
  program, which is the person's to decide. For ufw the package brings the ports by name. For firewalld
  it does not: once the package is removed, a zone that still names its service makes firewalld start
  without any of the person's settings, so the command names the ports themselves.
- Engine: opening a folder no longer reads every stored chunk (`threat-model.md` TM-10). The first
  thing a start did was to read, hash and decrypt all of them, about 5 s a gigabyte on a laptop,
  while nothing else ran. That reading protected no use of a chunk: each is checked again when it is
  served, put on the disk or found stored already when a file is written. It did find a chunk that
  had gone bad while nothing used it, so all are still read once after a start, but slowly and in
  the background. What the disk has already counts as verified, since it was put there only after it
  was; chunks of a version that still waits for the disk are read first, some 4 MB at a time, with
  everything else having its turn in between. The same limit, for all folders together, now holds
  when a record that arrives names many stored chunks, whatever lengths it names for them. Checking
  them only when they are used was the other choice; a chunk that went bad would then be found when
  the last good copy may be gone.
- Tests: two that failed on macOS alone expect what is right there. `licketysync restart` says that it
  cannot do so on that system yet, and the service runs on. A name that differs from an ignore file's
  only in case finds that file where the disk ignores case, so the test tries it while there is none.
- Tests: two that failed on macOS expect what is right there. `licketysync restart` says that it
  cannot do so on that system yet, and the service runs on. A name that differs from an ignore
  file's only in case finds that file where the disk ignores case, so the test tries it while there
  is none.
- Gate and CI: every crate is linted as Windows compiles it, not only the two that call Windows
  themselves. The daemon had stopped compiling there, and only CI's daily Windows job could tell.
  `ci/cross-clippy.sh` does it from Linux as it did for macOS (it was `ci/macos-clippy.sh`), with a
  stand-in for the C compiler: 226 s on a Raspberry Pi 500 with nothing built before.
- Daemon: it compiles on Windows again. The store reads the suite of this version from the keys
  crate, which was a dependency on Unix alone.
- Gate: `cargo udeps` and the build of the fuzz targets fail on a warning, as CI's do. CI's daily
  run failed on a dependency that only the daemon's `folder_open` example uses and its unit tests do
  not, where the gate had only warned. The unit tests now name it.
- Command line: `licketysync restart`, `stop` and `open` no longer fail now and then with "Something
  went wrong on this computer: Connection reset by peer", or what macOS says there. A service that
  stops or restarts closes its socket, with the connections it had not taken yet. That now counts as
  a service on its way out, as one that breaks off later did already: `stop` and `open` ask again, and
  so does `restart` once the service has agreed to it.
- Engine: tests for the mutants that its tests missed in how the files on the disk follow the records.
  - They show, for example, that no directory is asked to go while a file is in it, that a long file
    goes on where it was after another change, that a change the store could not take is kept, and that
    a second folder has a marker of its own.
- Tests: a change by accident to a format that LicketySync stores or sends now fails a test.
  `crates/daemon/tests/vectors/` keeps a sample of each format as a build wrote it: every message,
  the records and chunks, the keys as text, link and file, the discovery beacons, the stores of a
  write, a read and a sealed device, the key store, the service's store, the settings file, a
  folder's marker, a held file and an ignore file. Every later build must read them. `numbers.txt`
  beside them lists the numbers, names and limits of the formats, and the source of what lays out a
  stored row: two fields that change places leave a sample that is still read, but wrongly.
  - The vectors could not do this: they are written again with each reviewed change, so none of them
    says what an earlier build left on a disk.
  - Test versions need not read each other's data, so a sample can be replaced: its file is deleted
    by hand and written anew (`CONTRIBUTING.md`, "Changing a format"). Nothing writes over one, since
    a switch that did would also hide a change that nobody meant.
- Specs: Tor is no longer planned (`threat-model.md` TM-25, `protocol.md` 9, `suites.md` 2.6). It
  needed a second program with cryptography of its own that is not post-quantum, and it is slow for
  files; direct connections and hole punching connect most devices without it. It can come back if
  people ask for it. The code still knows a setting and a kind of connection named `tor`
  (`local-api.md` 7.4), which no version offers or uses.
- Daemon, cli: on Linux a write key can be shown where no program is there to ask for the person's
  password, as over SSH with nobody signed in to the desktop (`local-api.md` 5, TM-39). polkit then
  says that it would ask, so the passphrase was refused as if there were a prompt, and the key could
  not be shown at all. The prompt is now always tried first, and the passphrase counts only when
  nobody could be asked; a question that was refused, timed out or failed still ends the request.
  Keeping the passphrase out while polkit only says that it would ask was the other choice, but
  polkit cannot tell without asking. The cost: on a device whose key store has no passphrase, a
  program with the command line's token can set one and use it while nobody can be asked.
- Cli, packaging: a package has manual pages, one for `licketysync` and one for each command
  (`man licketysync-folder-add`), and completions for bash, zsh and fish, in `share/`. They are
  written from the commands themselves as the package is built, so they cannot fall behind them, and
  compared there with the program's own help. A command that prints them was the other
  choice; the program would then carry two more libraries for what only a package needs.
- Gate: three of its slow steps are shorter, with every check kept.
  - The race tests' stores are in memory on Linux. The daemon store syncs every commit, so on a
    machine with hard disks that other jobs use, the 50 runs took 1 469 s of a gate of 3 312 s; there
    8 runs now take 7 s. `ci/repeat-races.sh` mounts a tmpfs over the directory the tests make their
    stores in, in a mount namespace of its own, and says so. The tests race on open files and locks,
    which the kernel keeps the same way for any file system: on the store before f427bca's fix, 6 of
    6 loops still fail. nextest still runs them on the disk. Where no such mount can be made, the runs
    use the disk as before. A directory on another disk was the other choice; it needs a path set on
    each machine.
  - The coverage step runs the engine's scenarios on seed 0, not 0 to 4: `ci/engine-seeds.sh` has just
    run them on seeds 0 to 39. The engine's coverage takes 132 s instead of 261, for the same 97.81%.
    CI's coverage job keeps seeds 0 to 4.
  - Test builds compile the daemon, cli and net crates at opt-level 0, and the others at 1 as before:
    128 s instead of 248 on a Raspberry Pi 500, and their tests take as long as they did.
- Simulator: the oracle reads each file once a check, and makes the strict check, which says
  whether an excuse was needed, only where the scenario excuses something. It read every file head
  from the holder's store to check its chunks, then again to compare it with the disk, and
  decrypting them was most of what a scenario cost; where nothing is excused, the strict check only
  repeated the one just passed. The bytes are kept by peer, folder and record for one check alone,
  so one peer's never stand for another's, and one missing is an error. On a Raspberry Pi 500 the
  engine's scenarios over seeds 0 to 4 took 156 s instead of 204, on one thread; their traces are
  the same.
- Contributing: less is written, reviewed and checked twice. Half of all the lines ever written in the
  specs have been removed again, against a sixth of the program's code.
  - The exact rules of a piece land with its code and tests, not ahead of them, and new spec text
    leaves out what is planned for after 1.0.
  - Two to four finished changes may share one run of the gate, on the last of their commits. Nothing
    is pushed unless that one passed.
  - A routine dependency update, or a script that builds, tests or packages, needs one reviewer.
    Cryptography crates, downloads and release signing keep the security reviewer, and code that can
    lose a file or leak a key keeps every review it had, since those found real faults.
  - Reviewers read the parts of the threat model and the specs that a change touches. The security
    reviewer still reads the whole threat model.
  - A problem is looked into, and existing solutions compared, before it is tackled. The program asks
    the person only when a mistake could not be put back.
- Gate: the tests that race are again the only ones it repeats 50 times, and every step says how long
  it took. The filter for the daemon store's tests, `store::tests::`, matches anywhere in a name, so
  since the key store came it had also repeated the 31 tests of `keystore::tests::`, whose Argon2id is
  slow on purpose. They share no lock or file with the store's tests, and still run once in every gate.
  `ci/repeat-races.sh` now skips them: one run of the store's tests takes 1.9 s instead of 7.1 s on a
  Raspberry Pi 500. On a busier machine with slower disks, the 50 runs, the fs race's included, had
  taken 434 s of a gate of 1 564 s.
- Two devices whose versions of LicketySync cannot talk to each other are now an issue that says so,
  with the other device's name if it is known (`update-needed`, `local-api.md` 7.5). Before, the
  connection closed and nothing was said.
  - The side that opens the stream finds out (`protocol.md` 1). A device refused for its version with
    the new Close reason `UPDATE_NEEDED` says the same, once the other has proved its device key;
    nothing sends that reason yet.
  - Only a device found through a shared folder, or known from one, counts. Those that are not known
    are one issue for each folder, so that they cannot fill the list, and a device that opens a folder
    and then asks for an update does not bring back what the person dismissed.
  - `protocol.md` no longer promises to name the versions seen: libp2p does not tell them.
  - It shows from 1.0 on: two test versions of different numbers do not find each other, since the
    number is part of a folder's ID.
- Test versions, all those before 1.0, now have names and numbers of their own (`suites.md` 1.1). They
  used 1.0's: a key saved from a test would have opened the same folder in 1.0, and records from the
  test could have been played into it.
  - The sync protocol is `/licketysync/sync/0.1`, folders are under suite 65 281 in place of suite 1, and
    the store and the key store carry that number as their format. One constant,
    `Suite::TEST_VERSION`, rises with every change that breaks what an earlier version wrote or sent;
    `CONTRIBUTING.md` says how. Device keys stay under suite 1.
  - Folders and keys made with earlier builds do not open any more. The files stay; share the folder
    again. A key, store or key store of another test version is refused with a message that says so
    (`KeyProblem::TestVersion`, `KeyStoreError::TestVersion`) and is left as it is. What a build from
    before this change made has 1.0's number, so it is refused as a newer version's. Throw keys
    from such a build away: 1.0 could not tell them from its own.
  - The write key's 24 words come with 1.0. They say nothing of the version that made them, so test
    versions neither show nor read them.
  - All vectors and fuzz seeds that hold a folder's ID, key or record are written again.
- Index, protocol, engine: what a device sends after a peer's `RECORDS` reply no longer takes memory
  for the whole folder (`protocol.md` 4.5, "Pushes"; TM-22). It pushes every record that the reply
  did not carry, and it copied them all into pages before it sent the first. A peer with any key to
  the folder could cause that with one short reply, and an empty new device did at its first sync.
  Each page is now built when the send queue takes it (`Connection::push_pages`,
  `Index::subtree_pushes`). The first page without room ends them: the empty push owed for it makes
  the peer fetch the rest in a round of its own. Before, the pages after it were built and dropped
  too, with an empty push each. Keeping the rest until there is room was the other choice; it needs
  a list of what waits for each connection, and the round brings the same records.
- Net: a device takes and makes no connections where the system does not say how much memory the
  program uses, as on Linux without `/proc` (`BuildError::MemoryUnreadable`, TM-22). The limit that
  refuses connections above 1 GiB took a reading that failed for no memory in use, so there it would
  have refused nothing, and nobody would have known. The service says so in its log and tries again.
- Net tests: the test that a QUIC peer's small frames do not keep whole reads in memory no longer
  fails on a busy machine. Its peer opens no sync stream, so the node closed the connection after
  10 s; the test's node now waits longer. The program's limit is unchanged.
- Fs: a folder's disk stays closed where using it could do harm (TM-35).
  - It is locked while it is open, so that two processes never put back or tidy each other's
    half-made changes. The lock is on the hidden directory itself: a lock file could be removed and
    made anew while it is held, and could not be made on a full disk. Not on Windows yet, where a file
    held open would keep the person from renaming the folder.
  - A directory inside another folder, or with one inside it, cannot be made a folder.
  - A directory with a `.syncignore` anywhere in it cannot be made a folder either, and one that
    appears later closes the folder until it is gone: nothing follows its rules yet, and what they
    leave out would be sent to the others. So a folder is now scanned as it opens, before anything in
    it is told or a peer's change is made in it. A `.syncignore` that a peer sends is not
    placed. A look for one that fails closes the folder too.
  - `FolderDisk::barred` says why such a folder is closed, for the person, and at which path.
    `FolderDisk::is_bare` says that nothing at all is left in a folder, before a path is said to be
    gone. The engine does not hear of it, and deletes such a folder's files on the other devices.
- Protocol, engine: a device that joined a folder with a read or sealed key string now syncs. The
  string holds the folder's ID but not the 1 952-byte key that verifies its records, and the engine
  refused a folder without it.
  - The device asks for the key in its folder proof, and any holder of the folder, a sealed one
    included, sends it (`FolderKey`, 0x8006, `protocol.md` 3.5) before the first record. One that does
    not hash to the folder's ID closes the connection.
  - Until it comes the folder is shown as waiting for its key (`FolderState::WaitingForKey`): it starts
    no round, answers requests as a device that holds nothing, and asks its disk for nothing. What the
    disk reports meanwhile is kept, since it says each thing once: a directory of the person's stays
    theirs. In a folder that had records, no file counts as seen before once the wait is over, by a
    restart too, so one that is gone is put back.
  - The key is kept in the index store (`e/k/`). When it is lost or damaged there, the copy that comes
    with the folder's key replaces it. With neither, no record is dropped: an issue says so
    (`IssueKind::FolderKeyLost`) until a peer sends the key.
  - `Engine::verification_key` gives the key for the daemon to keep in its key store, which it does not
    do yet: the daemon does not run the engine.
- Daemon: a folder held by a key string alone is announced on the local network and proven to peers.
- Sim: `engine-new-holders`, in which the key and the records go down a chain of new holders while one
  has a full disk and another crashes.
- Engine: a file is deleted on the other devices only once it is proven gone on this one
  (`protocol.md` 4.7 item 6, TM-35). One look that found nothing was enough before, so a file caught
  between the two steps of a save, or missed by a scan while it was moved, could be deleted
  everywhere.
  - Two listings in a row must miss it, the second at least 2 s after the first ended, and a look must
    then find nothing. Whatever is found there meanwhile starts the count again. A deletion so
    reaches the other devices some 2 to 5 s later than it did.
  - The engine now lists the folder itself, a page at a time (`Action::List`): after a start, once a
    folder that was gone is back, and when more changes waited than it remembers. A start asked for
    each file by name before; files that did not change now cost no request of their own. To look for
    a missing file, only the directory it was in is listed.
  - `Action::Rescan` is gone. It made the disk report everything again, which a listing replaces.
  - A file that an event named is read again though its size and times are the same: a program can
    change a file and set its old times back.
  - A listing no longer counts a directory that went while it ran as hidden, on the real disk or the
    simulated one; the engine would have put back what a person deleted.
  - While a file or directory is looked for, nothing from another device is put beneath it: the
    directory made for it would have hidden the deletion.
  - A later version that another device puts at the path meanwhile stays, also with the content of the
    missing file. That was taken to be on the disk already, and the deletion took it from every
    device. One saved there without having seen the missing file's version can still go with it, as
    two files with the same content count as one (`protocol.md` 4.4, "Bases").
  - A file that a person puts back just after the engine took it away or replaced it is kept, also if
    the engine could not write its change down (a full disk). It was taken for what the engine had
    left there, and went to the Trash can.
- Net, daemon: strangers can no longer take every connection a device accepts, nor much of its
  memory over TCP (TM-22 (b), (c) and (i)).
  - Anyone can finish a handshake, and such a connection could be kept open for ever without a word
    of the protocol. One whose peer opens no sync stream within 10 s is now closed. Of the 20
    inbound connections, those from the local network and those from elsewhere may each have 6 whose
    peers have not proved a key to a folder.
  - yamux keeps every frame apart, so a peer that sent single bytes and was not read made the device
    hold 64 times as much, 64 MiB a connection. `net` now reads each frame's header first and ends a
    connection with more than 4 096 unread frames on a stream, or with a frame longer than the
    window: at most about 3.6 MiB a connection. Joining small frames within yamux was the other
    choice; it needs a changed copy of yamux.
  - While LAN discovery is off, the daemon reads the network interfaces itself, so that devices on
    the same network are still told from the internet's.
- Specs: the threat model names more known limits that can slow or block syncing (TM-22): who can
  hold the places for incoming connections, and some messages that cost more the more a folder
  holds. Whoever relies on LicketySync can then weigh them.
- Daemon: `examples/folder_open.rs` measures what opening a folder costs, with the signature checks
  timed apart (`cargo run --release -p licketysync-daemon --example folder_open -- make DIR 100000`,
  then `open` in place of `make`). TM-9's times came from Ed25519. Every open verifies every stored
  record again; for 100 000 files on all eight threads of a laptop that is 1.3 s of 7 s with
  ML-DSA-65. The rest rebuilds the folder's state in memory, and reads and checks every chunk
  stored. The open takes about 1.3 GB of memory at its peak.
- Fs, engine, sim: a folder's marker holds a tag, to be changed while the folder is in use (TM-35).
  After a backup of the folder is put back, the files deleted since are there again and the newer
  ones are missing, which looks like a person's changes; the same goes for a copy of the directory.
  - A disk says which tag it found (`DiskEvent::Folder`) and changes it when asked (`Action::Mark`).
    When it finds a tag it did not give, it says nothing more of the files it saw, but that the
    folder was gone and is back with that tag.
  - A request to change the tag names the one it replaces, and any other stays: a request that was
    waiting when a backup was put back would else remove the one thing that shows it.
  - The file changes in one step: a crash leaves the old marker or the new, on a file system with a
    journal. FAT and exFAT have none; a power cut there can leave no marker, and the folder is paused.
    On Windows it is a rename that replaces, also while a program that lets others delete the file
    has it open; while another has, the old marker stays and the change can be asked for again.
  - The engine asks for no change yet: every tag is still zeros, and a folder put back is still taken
    for the one it knew.
  - Folders marked by an earlier build are not recognised, since their markers have no tag.
- Fs: two tests no longer fail where the kernel moves the change times of files in steps of some
  milliseconds, as Linux before 6.13 does: they took a change made at once to show a new time. The
  program itself reads no file that changed less than 0.1 s ago.
- Specs: only a connection bound to its TLS session (`tls-exporter`) names the device at its other
  end (`protocol.md` §3.3; TM-33). A formal model of the handshake found that on a Noise path, where
  someone who forges both devices' libp2p identities can sit between them, the forger can answer
  ACCEPTED, and the rounds after it, for a peer that never opened a folder, and one that also holds
  any key to the folder can pass off its own folder proof as the other device's. A connection on
  such a path is now from an unattributed peer: its folders sync, but it records no peer ID or
  address, admits no punch, counts as no direct connection, records nothing about the device, and
  will carry no promise to keep a copy for "Free up space". TM-33 names both parts, and a test item
  lists what to check.
- Formal model: a ProVerif 2.05 model of the handshake and the folder keys (`formal/`), run in five
  variants by `formal/run.sh` against the expected results in `formal/expected/`. With the TLS
  exporter binding, an accepted DeviceProof or FolderProof comes from the device it names, on this
  connection, in the other role; no Hello field changes unseen; no key passes its tier; and no
  record is accepted without the folder's signature. What it leaves out, privacy first, is in its
  README.
- Specs: the threat model says that synced files carry no Mark of the Web on Windows and no
  quarantine mark on macOS, so neither warns before opening them as it does for a download, and that
  some Windows files act when Explorer only shows the folder (section 3.6).
- Engine: a file that a link had hidden is no longer deleted on every device when the link goes
  (`protocol.md` 4.7 item 6, TM-35). The disk then shows nothing where the file was, which looked like
  a person's deletion.
  - The engine now keeps, for every file on the disk, whether it was seen since something hid it, over
    restarts too. A hidden file that is gone is put back. So is a file whose entry is missing or damaged:
    a file that comes back can be deleted again, one deleted everywhere is only in the archives.
  - It comes back readable by its owner alone. The permissions it had are not kept, and the system's
    default could show a private file to other accounts on the computer. On Windows, which has no
    permission bits, bits that give no one else anything make a new file or directory this user's
    alone, with what is made in that directory later. An access list cannot be worked out from other
    bits, so those change nothing there. A conflict copy of the version that was at the path, or of
    one of this device's own, will be private there too, since the bits that the file had are not
    known.
  - With it is kept the state the file was in when its content was last known, so files that did not
    change are no longer read at every start, and one too large to be read can be replaced after a
    restart.
  - After a power cut every file is read once, since one that was being saved can have new content under
    its old times. So it is after a folder's drive went away in use. The runtime tells one boot from
    another (`Clock::boot`); without that, every stop out of order counts as a power cut.
  - The entries name files in plain text. Hiding the names there would protect little: the files are on
    the same disk, and the store is open to this user only.
- Engine: a directory that a file replaces is removed before the last file in it is recorded as gone. A
  crash between the two left the directory to be taken for a person's, and the file and the directory
  became a conflict.
- Engine: a change beneath a path that was a file is written down after that path's own change. A link
  that took the place in between left records of the file and of things in it, which no other device
  could put on its disk.
- Engine: a file refused where a directory was not empty yet is tried again once that is empty. It could
  wait for ever if the last thing in the directory was one whose deletion had been written down before.
- Engine: a directory made for a file that arrived goes when a person deletes that file. It stayed, empty,
  until the disk reported it again.
- Engine: a conflict copy that is put back has its own time, not 1970.
- Sim: a random run with links fails if a file that a link hid is deleted, and a power cut can leave other
  bytes under the stamp a file had.
- Index, engine: judging a chunk or a new version from a peer takes less work where much is held
  (TM-22).
  - A received chunk was decrypted once for each place that names it, so a chunk of zeros in a large
    file cost thousands of decryptions. It is now decrypted once to judge it.
  - Each record that arrived at a path was compared with every version there. Past 32 versions,
    those it covers and those that cover it are found by search. A cap on the versions of a path was
    the other choice; it would drop a version somebody wrote. The tree deletes at a directory above
    it are searched the same way, however few there are.
- Net: a dial shows who makes it only to the peer it means to reach (the threat model's 3.1;
  `protocol.md` 3.7). On QUIC and TCP a dialer sent its certificate, which carries its lasting
  network identity, to whoever answered at the address, and compared identities only afterwards. A
  stranger could so recognise a device by replaying a LAN beacon, or by taking an address the device
  dials.
  - The dialer now checks the listener within the TLS handshake, before its own certificate goes out:
    against the peer ID it dials or, for LAN discovery, against the beacons that led there.
  - `net` has a certificate verifier of its own for this. `libp2p-tls`'s takes a peer ID alone, and a
    LAN beacon names its device only by a salted hash.
  - A dial that names no peer, and is not LAN discovery's, is refused.
  - A dial that meets another peer fails as a transport error (`UnexpectedPeer`), no longer as the
    swarm's `WrongPeerId`.
- Daemon, command line, page, specs: LicketySync can start when you sign in, on Linux
  (`local-api.md` §7.1.1). It is the last question of the first-run setup, with yes chosen; nothing
  is registered before the answer. The page's settings and `licketysync start-at-sign-in on|off`
  change it later, and show when it was turned off in the system's own settings, which LicketySync
  never undoes by itself, or when another copy starts instead.
  - It is a systemd user unit, the package's or one written for a copy that no package installed, and
    an autostart entry on a desktop without systemd. The unit limits what a flaw could reach. It
    leaves out every limit that needs a user namespace, since the service could then not tell whose
    a connection from the browser is.
  - What starts is only ever the running program, and only while nobody else can change it and no
    folder holds it (TM-29). A unit that somebody else wrote is never changed.
  - The start uses the data directory that was in use, from a record in the person's home directory,
    since the system passes on none of the person's variables. A record that others could change stops
    the start.
  - `licketysync open` starts the unit where there is one, so that no second copy runs beside it.
  - `packaging/linux/` has the unit and the entry for the menu of apps that a package installs.
- Daemon: a keyring that opens after the service started is noticed though nobody asks. Until now
  only a question for the service's state had it looked at, so a service that started at sign-in
  would have stayed locked until somebody opened the page (`keys.md` §8.2).
- Daemon, command line, page: `licketysync stop` and `licketysync restart`, and the service notices that
  an update waits for it (`spec/local-api.md` 7.1; TM-21, TM-29). Until now it ran on as the old version
  until somebody killed it or the computer started again.
  - `status` and the page say when an update is ready, and the page has a button that restarts. On Linux
    the service does it by itself when nobody would notice: no page open, no request at work, no keys
    that only a passphrase opens again.
  - A restart starts only what lies in the program's own place, and only if nobody but the person and root
    can change it or a directory above it. So a folder can no longer hold the running program: its other
    devices could then choose what runs here. A program that cannot run leaves the old one running. The
    process stays the same, so whatever started the service still has hold of it.
  - The page cannot stop the service: whoever stole a browser's session could then end the syncing
    until the person notices.
  - On macOS a restart is refused for now, with what to do instead: nothing there makes sure that the
    file that was checked is the one that starts.
  - On Unix the service refuses to run as root.
- Specs: what installing, starting, updating, moving and removing LicketySync needs is written down before
  it is built, marked "to come" (`spec/local-api.md` 11, `spec/settings-file.md` 6 and 7,
  `spec/keys.md` 2.2 and 8.5, `spec/protocol.md` 3.7 and 4.4, `spec/threat-model.md` 3.4; TM-21, TM-25,
  TM-29, TM-39).
  - The service always runs as the person, also when the computer starts it. An account of its own could
    not reach the person's folders, and root would turn one flaw into the whole computer.
  - A computer that starts by itself keeps a start-up key outside the data directory. The threat model says
    who can open the folders then, a program running as the person among them.
  - A folder's own settings can never touch connections, the change brake or shorten the archive, since
    whoever has the write key sets them.
  - Before a portable copy opens anything, it checks that nobody made up its list of folders.
- Engine, index: deleting or moving a directory no longer deletes a file in it that had not arrived
  yet (`protocol.md` 4.4, "A tree delete"). One record deletes a directory and all in it, and it could
  cover such a file through a later change of the device it came from: with a full disk, say, the file
  went from every device, into the archive at best, and nowhere if a link had taken its place on the
  one device that had it.
  - When that record would cover a version that is not on the disk, the directory now gets a deletion of
    its own and what was in it is deleted path by path. The file that was still to come arrives, with the
    directories it needs. This costs a record for each file in a directory that holds such a version,
    instead of one for all.
  - Making the whole deletion wait for that file was the other choice. It would wait for ever for one
    whose content no device has any more.
  - A conflict copy that no name fits is kept the same way.
  - Deleting a file while another version of it, written on this device, is not on its disk is now
    a deletion for the other devices too, unless that would take the other version. It was refused, and
    waited until that version came.
- Daemon, command line, page: a settings file that is wrong, was changed or belongs to another program
  is now shown (`spec/settings-file.md`, `spec/local-api.md` 7.2; TM-25). Until now it showed only
  when a change was refused, and in the log.
  - The page, the setup, `status` and `doctor` name the line, what it says, what to do and which
    connections are off meanwhile. A line that may hold a folder's key is not repeated.
  - `licketysync settings reload`, or "Check again" on the page, takes an edit in without a restart.
  - "Put the last good settings back", or `settings reset --last-good`, replaces a wrong file, which is
    kept as `settings.ini.wrong`. Overwriting it would have lost what the person wrote.
    `settings reset` now works with a wrong file too, and keeps it the same way.
  - What was changed in the file is listed until the person has seen it, since a program may have
    changed it.
  - The setup offers what a file says that was there first, and `settings confirm` accepts that
    without a page. A file that only another program changes is confirmed as it is, or the setup names
    the lines it lacks; the page locks its settings.
- Page: on a small phone the words of a folder's state stay beside their icon where they need a second
  line; they began below it. The browser tests now cover a settings file that is wrong, was changed or
  belongs to another program, and the setup with one that was there first.
- Engine, fs, simulator: a disk lists what is in a folder or a directory (`Action::List`), a page at a
  time, on real files and on the simulated ones. The engine does not ask for it yet. It is what the
  engine needs to compare two walks of a folder before it believes that a file was deleted.
  - Of each path a page says that it was found, that something may be there which cannot be seen, or
    that the walk did not see it. A path whose file is moved aside for a moment, and a directory that
    could not be read, are of the second kind: they must never read as deleted.
  - Paths come in the order of their bytes, in which `a-b` sorts between `a` and `a/c`, so a page tells
    again of a hidden directory that an earlier page has passed.
  - Files whose names kept them out are told by their file ID, so that a rename to such a name can be
    told from a deletion.
  - The walk is finished before its first page is answered, and its pages are kept in memory. Walking on
    from page to page would keep less, but could not say what a directory hides until it is read.
- Engine, fs, simulator: a report says whether an event named that very file (`named`), and is then made
  even if the file's size and times are as before. Phones tell of such changes, and a comparison of
  stamps would drop them.
  - Such an event is not lost while its file cannot be seen, is refused, or the folder is gone. Past
    65,536 of them between scans, every file counts as named, so that they cannot fill the memory.
- Daemon: a device's settings are in a text file that people can read, edit and copy, no longer in the
  service's store (`spec/settings-file.md`; TM-25). On Linux it is `~/.config/licketysync/settings.ini`;
  on macOS and with `--data-dir` it is in the data directory.
  - A save changes only the lines concerned, so comments stay. The store keeps the old and the new text
    first: a save that a crash cuts short is finished, and is not taken for an edit.
  - An edit by hand also counts at the next start or the next change, which is then refused so that
    nobody overwrites what they have not seen.
  - A file with a mistake is not used: the last right settings stay, and a connection whose line does
    not clearly leave it on goes off, or a misspelled `off` would leave it on. Changes are refused with
    the line and the file (`settings-file`) until it is mended.
  - A file from another computer does not answer the setup, and one that others could change, by its
    permissions or in a synced folder, is not used; what it says of connections answers nothing even
    once that is mended. The file's directory cannot become a folder.
  - A link, or a file the person cannot write, belongs to a program that manages such files, so it is
    read and never replaced (`settings-managed`).
  - `default` stands for what it meant when it was chosen: a later release whose default allows more has
    to ask again.
- Fs: on Windows, the access control list of a new file or directory is marked as passed on from the
  directory above only where that directory's own list is marked, as Windows does. Ours was always marked,
  so it differed in a directory whose list was given as it was made, such as CI's temporary one. Who may
  open the file was the same.
- CI: `gate.sh` and CI lint every crate and its tests as macOS compiles them, on Linux
  (`ci/macos-clippy.sh`). Only the macOS test job compiled them, and it waits for a runner, so tests
  of the fs and daemon crates that did not compile there went unseen. They compile now.
- Fs: three Windows tests of the hidden directory's marker set who may write the files they look at. They
  passed only where the temporary directory lets other accounts in, which a person's own does not.
- Net: the test that a TCP socket dropped while a write waits is reset now checks on Linux and macOS that
  nothing of it is left. It waited for the peer to hear of the reset, which a peer on macOS may do
  only when it next sends something.
- Daemon: a folder's name is kept only if the person typed it. The name of the directory was kept as if
  they had, and would have hidden a name that syncs with the folder.
- Net, protocol, daemon: every QUIC and TCP connection is bound to its TLS session (`protocol.md` 3.3;
  TM-33). Both devices' proofs now cover 32 bytes that only this session has, so someone who forged
  the network identities of both, as a quantum computer could, and sits between them can no longer
  pass their proofs from one session to the other. Until now these connections said that they were
  unbound.
  - `net` reads the bytes from TLS's exporter, on QUIC through quinn and on TCP in a TLS step of its
    own, since `libp2p-tls`'s hides them. It ends a connection that gives none, and reports the
    channel with every stream it hands over.
  - The kinds `tls-unbound` and `quic-unbound` are gone, with their vectors. An earlier version and
    this one refuse each other's proofs.
  - Relayed connections between two devices get the same when they exist (phase 2).
- Net: no TLS session is resumed, on QUIC or TCP (`suites.md` 2.6). A computer that this device had
  dialed could give it session tickets of its choice, which the device showed in its next dials, to
  anyone and readable on the way: a mark by which it could be known again on another network. A
  dialer now keeps no ticket, and no listener gives one, the WebTransport one included. The cost is a
  full handshake each time, which a device that connects seldom and stays connected hardly notices.
- Fs: another account on the computer can no longer stop a folder for good, or turn its hidden directory
  against it (TM-35). It needed only to be able to write in the folder, or on Windows to open a file
  there. What it can still do on Windows, while it holds a file or directory open, is in
  `threat-model.md` §3.7.
  - Windows: a program that asked to be told before a file is moved, removed or given another access
    list (an oplock), and never answered, kept the folder's writer waiting for good. Such a call now ends
    after a second and the file counts as in use. Every call that can wait has a thread of its own, as
    only a thread's call can be ended.
  - Windows: a program that opened a new file before it was placed, and shared no removal, kept it from
    its place, and after a crash kept the whole folder from opening. The writer's own handle, on a new
    directory too, now refuses such programs, and a leftover that cannot be removed is tried again later
    (`Settled::left`) while the folder works.
  - Windows: while a program had a directory open and shared no writing, each file to be replaced in it
    vanished from its path, as neither the new one nor the old one could be put there. The writer now
    holds the directory open for writing before it moves the old file, or refuses the change.
  - Windows: each file that such programs kept held cost a wait at every attempt to settle them. Files
    that were refused before are now tried one at a time, until one is refused again.
  - The hidden directory could be given another name, and then its archive was synced as the person's
    files; or another directory given its name, and then that one's permissions were changed and the notes
    in it believed. The marker now also holds two values that only this device knows (`Marker`), one for
    all its folders and one for each. It is checked before anything is changed, and a directory that
    holds it under another name, or was moved there from another folder, is skipped. The folder's ID
    alone would not do: anyone with the folder's key knows it. Whoever could read the hidden directory
    before may know the values too (`threat-model.md` §3.7).
  - `Root::open` no longer makes the hidden directory: only `Root::mark` does, when the person chooses
    the folder.
- Fs, engine: the engine's changes go to real files (`fs::disk`, Unix so far; TM-4, TM-35). `FolderDisk`
  is the engine's disk interface over the writer, the resolver and the scan: it passes the same checks
  as the simulated disk, and two engines sync two directories through it in the tests. The daemon does
  not use it yet: deletions that come from another device must pass the change brake first.
  - A folder is told by a marker, the file `.licketysync/folder`, written when the person chooses the
    directory. Without its own marker, or once its path leads elsewhere, a folder is
    gone and nothing in it is reported or answered as deleted: an empty mount point would otherwise
    delete every file on every device. Such a directory is left as it is.
  - A deletion is reported only after two scans that agree and a look. A file that could not be put back
    after an error, or that the archive took for that reason, is not reported deleted.
  - What the engine writes down of a file is on the disk first. A file whose flush failed is not trusted
    until it changes, since Linux forgets the error; a file saved within the last 0.1 seconds (2 seconds
    where times are whole seconds) waits, since a second save could leave its times as they are.
  - A file with an access control list is recorded without group permissions: its group bits are the
    list's mask, which every other device would give to its own group. One of another group than new files
    there get is recorded with what that group and everyone else both have, or a conflict copy would open
    it to the other group.
  - A name that the disk holds in another spelling is not read as absent, nor as the file it reaches, or
    a change of the one would replace or remove the other: another case or Unicode form, `ß` for `ss`, an
    invisible hyphen, FAT's dots at the end and short names.
  - A folder that was away for a moment is said to have been gone, however short that was, so that the
    engine looks again at every path: a file deleted meanwhile would stay unnoticed.
  - Nothing is placed at a path of more than 128 levels: one small record could make 2 048 directories,
    and a scan costs their square (TM-22). Directories made for a file that then cannot be placed are
    taken away again, or they would pass for a person's.
  - A directory that vanished as the resolver opened it counted as a file, so that all beneath it read as
    gone. It is now looked for again.
- Engine: tests for nine statements that could be removed or changed unnoticed.
- Keys, specs: linked devices are removed (`keys.md` §8.3), as nothing used them. The keys crate
  held the link code, its secret, its proof and its sealing keys for a channel that was never built.
  Choosing what each device keeps does not need linking, and a stolen linked device could have seen
  and changed which folders the person's other devices hold.
  - A device joins a folder by its key being entered there, and no other device approves it.
  - Gone are the `lsl` prefix, the labels `link/discovery`, `link/confirm` and `link/seal`, test
    vector 12 and the fuzz target `link_code_parse`. An `lsl1...` string is refused like any unknown
    prefix. Message types 0x8010 to 0x801F are reserved with no purpose. No other label, format or
    vector changes.
- Web GUI: a folder's picture is grey while it is paused and red when it has stopped or waits for the
  person, such as with a full disk or many deletions held; otherwise it stays yellow, also with an
  issue about one file. Its face and the words beside it say the same. A folder that an issue paused
  looked as if the person had paused it.
- Daemon, command line, web GUI: lists that can be thousands long are cut short (`local-api.md` §4,
  §7.4, §7.5).
  - `GET /folders/{ref}/waiting` and `GET /issues` take `?top=`: the service then sends only that many,
    with the count of all, and what needs the person first: the files of a deletion that waits for an
    answer, and the issues that stop a folder. Neither conflicts, which come one for each file, nor
    what other devices cause can push those off the list.
  - The page shows 20 waiting files, issues and devices at first, with a button for more; a file
    names three devices at most, and the menu's badge stops at “99+”. It read every issue again at
    each change, and up to 500 waiting files.
  - `licketysync waiting`, `issues` and `doctor` list the first 20 and how many more there are; `--all`
    lists every one, and `--json` always does.
  - What was ticked in one conflict no longer goes away when another issue is dealt with.
  - A sealed key is said to store encrypted files that it cannot open. The words before did not say
    that the files are encrypted.
- Net: closing a TCP connection takes at most 2 s (`close_timeout`; TM-22 (i)). A close first sends
  what still waits, and had no limit, so a connection whose peer had stopped reading kept its slot
  long after the device closed it. It now ends with an error at the limit, which runs from the start
  of the close however much is sent meanwhile, and the slot is free. QUIC's close never waited.
  - The system goes on holding what a closed TCP connection had not sent, which counts in no limit,
    and Linux did so for minutes. A socket dropped while a write to it waits is now reset; Linux and
    Android give up any other once its peer has taken nothing for 2 s, usually within seconds, at
    most about 2 minutes later. Not bounded yet: a peer that takes a little now and then, and what
    fitted in the system's buffer on macOS and Windows.
  - The cost: a peer that is too slow to take everything within the 2 s, or whose network fails for
    longer than that just then, loses the rest, so what has to arrive must be acknowledged before a
    close. Nothing sent today depends on it. A longer wait would let more pile up.
- Daemon, command line, web GUI: the settings and the first-run setup show only what works in this
  version (`local-api.md` §7.2; TM-25).
  - How long replaced and deleted files are kept, and asking before many changes are sent, are left out
    of the API's answers, and a change to them is refused, until files sync. Shown, they promised a
    copy of a deleted file that nobody kept. What was set before is kept.
  - A folder's switch for a kind of connection this version does not have, such as Tor, was taken and
    kept where nobody could see it, and a later version would have turned it on without asking. It is
    refused now.
  - The settings page could show no choice at all after a setting went back to the recommended one:
    its radio buttons were renamed one by one, and turned each other off.
  - The page opens a new device with the setup, once, and shows it in place of the forms for adding and
    joining a folder until it is answered: those were filled in first and then refused.
  - `licketysync settings reset` puts every connection back at the recommended setting, as the page's
    button does, and prints what each now does.
  - The page no longer says that the setup's answer interrupts syncing, as nothing syncs before it.
- Net: a QUIC peer's small frames keep far less memory (part of TM-22 (h)). quinn frees a read only
  when nothing of it is kept, so one-byte frames wrapped in 64 KiB reads could keep about 500 MiB a
  connection. `net` now reads the socket itself, still many datagrams at a time, and hands quinn each
  in a buffer of its own, so such a frame keeps about 1.6 KiB; a datagram larger than QUIC told the
  peer to send is dropped. A bound on all that a connection holds is still required before 1.0.
  - A device now holds at most 32 connections, 20 of them inbound (48 and 32 before), and a QUIC peer
    may open 2 streams at once (4 before; the protocol uses one), so that fewer can hold memory. The
    totals were cut rather than the windows, which would have slowed every transfer over a long
    distance.
  - What a connection has sent and the peer has not acknowledged is held to 4 MiB (quinn's default
    is 10 MB), as much as a peer takes unread.
  - A device can connect from an IPv6 link-local address over QUIC, which was always refused: its
    interface now travels inside the address quinn sees, so its Retry token matches, on its own link
    alone. Nothing dials from one yet.
- Engine, index, daemon: two things the folder scanner needs, not used yet.
  - `Storage::scan_from` reads a folder's entries a page at a time, from any key on: the saved state of
    100 000 files is some 50 MB, too much to hold at once. Each store now implements only this, and
    `scan` is built on it.
  - `Index::live_files` says how many files a folder has here, for the change brake, whose limit is a
    share of them. Counted as it changes, not by a walk.
- Engine: the matcher for ignore files, `.syncignore` and a device's own list (`engine::ignore`;
  `docs/ignore-files.md`; TM-2, TM-3). Nothing loads or applies rules yet.
  - It follows git's syntax and is compared with `git check-ignore` on generated files. A matcher of our
    own, since the crates looked at differ from git or can be made to backtrack for long.
  - The rules come from other devices, so their size and number are limited, and the time for one path
    is at most the length of the patterns times that of the path.
  - A line that can match nothing, such as `secrets[` or `./build`, is reported; git skips it in silence.
- Sim: a test that nothing a person wrote is lost (TM-35), for the folder scanner's pieces to be checked
  by. The scenarios asked only whether the devices agree, which they also do when a file is gone from
  all of them.
  - `engine-person`: people save, move, delete and replace files on three devices at random, through
    crashes, power cuts, failing disks and stores, a watcher that loses, delays or repeats events, and
    lost connections. An oracle follows each saved content: it has to end at its path or in a conflict
    copy beside it, unless a person took it away on a device that showed it. Being only in an archive
    counts as lost. `engine-person-calm` makes one edit at a time and asks that every device then has
    just those files. A failing run is cut down to the fewest acts that still fail.
  - It found six faults of the engine. One is mended: a directory deleted on one device took files
    along that had never reached it. The others are not yet, each excused by a name of its own with
    a test that fails once it is mended: a file can be deleted in place of the newer one a person
    deleted, if the store failed or the program stopped just as that one came; a sealed device can
    keep the files of a nested directory deleted while it was away, or an old version of a file
    replaced while a store failed or changed on two devices within seconds; and an empty directory
    can stay behind. Two that the scripts leave out have such tests too: a conflict copy deleted by a
    person stays on the other devices, and a file being moved can have neither name for a moment.
  - Ignored files, a folder that comes back empty, older disks and databases, joining again, and the
    brake are not covered: the engine or the simulated disk has none of them yet.
- Daemon: devices that share a folder find each other on the local network and show as connected
  (`protocol.md` §3; TM-25, TM-31), on the command line and in the web GUI. No files sync yet, and
  those in the folders are not touched.
  - The service listens (UDP and TCP port 17962, or others if those are taken) and announces a folder
    only while it is active with LAN discovery on, and stops when no folder needs it. A pause, an
    unlink, a changed key or a switch turned off ends the connections that used the folder.
  - A device counts as connected for a folder only after it proved a key to that folder, and one from
    another network only where direct connections are on.
  - Such a folder has the new state `connected`, which says nothing of its files: it is not up to date.
  - Devices are found by broadcast and by multicast DNS, and connect over IPv4 alone for now. The
    service therefore gives out no IPv6 address.
- Net: a QUIC transport of its own (`net::quic`, on quinn), in place of `libp2p-quic` (TM-22 (a) and
  (b)). `libp2p-quic` began a TLS handshake for every first packet, before any limit was asked: 10 000
  of them, their sources forged, cost about 412 MB and seconds of CPU.
  - An attempt now has to bring back a Retry's token first, which only a real address can, and costs
    one small packet until it does. Then the connection limits are asked, and only then does TLS
    begin. So forged packets no longer take the pending slots of other devices, or of one chosen
    device. Every inbound connection takes one round trip more.
  - Attempts that wait are few and small: 64 a listener, 1 MiB beside their first packets.
  - QUIC's stateless-reset key is random and each socket's own, no longer derived from the identity's
    key, which so serves TLS and Noise alone. With the one key of all its sockets, a device's
    dialing socket told anyone who could see a connection of its listener how to end it. After a
    crash a peer notices by its idle timeout of 30 s.
  - quinn's own cryptography moves from `ring` to `aws-lc-rs`; five crates leave the lockfile.
  - Hole punching is left out until phase 2, which needs it. Still open before 1.0: the memory behind
    small frames (TM-22 (h)) and the channel binding on QUIC (TM-33), for which this is the base.
- Fs: the folder watcher on Windows (`WindowsWatcher`, TM-4, TM-7), behind the same interface as
  Linux's; not yet used by the daemon. A save, rename, move or removal names the directory to scan
  again.
  - One read for each folder reports all beneath its root (`ReadDirectoryChangesExW`), so there is no
    limit of watches to keep to. It is under way before the folder's first scan, so nothing falls
    between the two.
  - Of a directory moved in, Windows reports only its top, so it is named with all beneath it, once the
    listing of the one above has shown it.
  - When the system drops changes because too many came at once, or a report cannot be read, the whole
    folder is named.
  - A reported name is only a hint: it may be in another case, a short name (`PROGRA~1`), or lead
    elsewhere by now. Each of its names is looked up as its directory lists it and opened by the
    resolver, which follows no link.
  - A network disk, or a file system other than NTFS and ReFS, need not report every change, so such a
    folder is looked at whole on the timer and shows the problem `network-disk`, whose text no longer
    speaks of a network alone.
  - Left to the full scans, since Windows reports them late, not at all or like any other change: a
    write before the file is closed, one through a hard link elsewhere, and a junction that becomes a
    directory in its place. A rename of the folder's root is told with the next change or within ten
    minutes. Windows refuses to eject a drive while a folder on it is open.
  - What the watchers share, which areas to name and when, moved out of the Linux one into
    `watch/areas.rs`, and one rig tests both against random changes on a real disk.
- Fs: files are placed, replaced, archived and recovered on Windows as on Linux (TM-4, TM-35), by the
  same writer and tests; every write there was refused until now. Only the calls differ:
  - Windows has access control lists where Unix has a mode and a group. A new file gets the list of the
    one it replaces, with its read-only, hidden and system marks, or what its directory passes on, not
    what the hidden directory it was written in would have given it.
  - A list on a file lets people in whatever the directories above it say. So all that is made in the
    hidden directory is this user's alone from the start, each directory in it is checked when it is
    entered, and an archived file loses its list.
  - A note that others could write, or could until the hidden directory was closed again, does not say
    where a file goes back to. Closing it leaves a mark on such a file, since the list alone would no
    longer tell.
  - With versioning off, a file that a program has open to write goes to the archive all the same:
    Windows need not show the time of a write until the program closes the file, so it could be lost
    unseen.
  - A rename never replaces anything and is on the disk when it returns, as a removal is. What is moved
    or removed is the file that was opened, whatever its name leads to by then.
  - A path through a short name (`PROGRA~1`) is refused: it would lead into a directory that the folder
    knows under its own name.
- Fs: what the resolver does alike on Unix and Windows (the walk to a path, the bounds, a move and the
  look after an error) is in one file, `resolver/common.rs`, instead of one copy for each.
  - Hole punching is left out until phase 2, which needs it. Still open before 1.0: the memory a
    connection holds (TM-22 (h)) and the channel binding on QUIC (TM-33), for which this is the base.
- Net: LAN discovery by multicast DNS, beside the broadcast beacons, on Linux and Windows
  (`spec/protocol.md` 3.7; TM-22, TM-25, TM-31). It finds devices over IPv6 as well as IPv4, where a
  network drops broadcasts, and it is what phones will use. Both carriers feed one listener, so
  whom to trust and dial is decided in one place.
  - Each interface publishes one service, `_licketysync._udp`, under two names drawn at random, never
    the device's: probed, announced with each beacon, asked for by others and taken back at the end.
    The names change with the network, and no message ties two networks: a goodbye goes only where
    the device is surely still on the network that heard the names.
  - Left to choose by the RFCs or the spec, and decided for privacy: probes show no ports or
    addresses; a goodbye repeats no beacon; a folder turned off is in no later answer; the service is
    not listed among a device's service types; an interface with nothing to list only asks.
  - One message format decoder with fixed limits, written for this and fuzzed with both carriers:
    the DNS crates carry a resolver or a responder of their own.
  - Port 5353 is shared with the system's responder. On Linux the socket is bound to the group, so a
    unicast reply meant for Avahi still reaches it; Windows cannot do that. If a group cannot be
    joined, that is reported once, tried again every 10 s, and broadcasting goes on.
  - Interfaces: whether a link can multicast is now read on Linux, so a cellular link is no longer
    taken for a LAN, and IPv6 addresses say whether they are temporary; only those are listed.
  - `Event::Heard` names the carrier, and `examples/lan.rs --only broadcast|mdns` tries one alone.
    `net` depends on `socket2` on Linux too, at the version already in the lockfile.
  - A goodbye was dropped when a busy system took over 1 s to list the interfaces, since the wait
    for the links' answer counted that time; a test failed on it now and then. The wait starts once
    the question is sent, and stopping has a wait of its own. No goodbye goes on an answer that
    comes later, since the device may have changed networks meanwhile.
  - On Linux, a turn that read of a link going down could still send before it was told of it; the
    link is now down first.
- The web GUI is installed with the program, so `licketysync open` shows the page (`local-api.md` §8;
  TM-21). The page's files lie in `licketysync-page/` beside the program, which has their digest
  compiled in (`LICKETYSYNC_PAGE_DIGEST`, a labelled BLAKE3 hash, new label `hash/page`) and serves
  them only when they match, read once as the service starts: a page of another version, half
  installed or altered is never shown, and an update under a running service does not mix the two.
  Files beside the program were chosen over files inside it, which would need the page built before
  any crate compiles, or a build script.
  - Without a page, `POST /api/v1/sign-in-codes` answers the new `no-page` and opens no listener: it
    gave a code before, which stayed unspent in the address of a page of plain text.
  - `packaging/package.sh DIR` builds the program and the page and puts them together, and
    `packaging/check.py` runs the result: every file is served as it is on the disk, and a changed one
    is refused. The gate and CI run both (`ci/test-package.sh`). A malformed digest, and a stand-in
    service with a page, do not compile.
  - A release is one archive per target, `licketysync-<target>.tar.gz`, with the program and the page
    that every target shares; the program runs once more out of the archive before it is attested. The
    web GUI's SBOM is with the others.
  - The page's files are kept in memory once; before, each request copied them.
- Docs: `docs/ignore-files.md`, what the ignore files need decided before the scanner's rules are built:
  how git, Syncthing, Resilio Sync, Dropbox and others do it, and one rule for each question.
  - Letter case counts on every device alike. git follows the disk, so one shared list would ignore a file on
    Windows and sync it on Linux.
  - A list that cannot be read leaves the last good rules in force, and a file missing when its rule goes is not
    a deletion: a changed or broken rule must neither publish nor delete anyone's files.
  - Files that a peer's rule change stops ignoring stay held until the person here agrees; the other choice,
    announcing them at once, could publish what a device had held back. Ignored files beneath a folder that a
    peer deletes go to the archive, even where versioning is off, so that the delete completes and they can
    still be restored for the archive's usual time.
  - The starter list has only names that programs make by themselves. `*.tmp` and `*.part`, on other tools'
    lists, are off it, since people use them.
- Daemon: folders are made, joined, raised, inspected and unlinked with their real keys
  (`local-api.md` §7.3; TM-6, TM-42), from the command line and the web GUI. Nothing syncs yet, so a
  folder waits for peers, and the files in its directory are counted but not read or changed.
  - The directory is held open from the check on, and a missing one is made inside the one that was
    checked, so a path that is swapped meanwhile is refused.
  - Directories that already hold files are confirmed first, in words that say what becomes of the
    files for that key.
  - An unlinked folder's key is erased before the folder goes, so no crash leaves the key of a folder
    that is gone. A new folder's key is kept before the folder is listed: a crash there can leave a
    key without a folder, never the other way round. A folder whose key is missing all the same says
    so, and joining it again gives it its key back.
  - A read or sealed key without the folder's verification key is kept waiting, with the addresses of
    its link. What will sync the folders is told of every open one through one trait.
  - The list of folders is not locked while a disk is read: a network disk that no longer answers would
    have stopped every other request.
  - A higher key that does not hold the one here is refused. A folder's ID can be put beside any data
    key, and such a key would have taken the good one's place.
  - To try it by hand: the `stand_in` example takes `--real`, which puts the real service behind the
    page, away from the person's keyring.
- Daemon: a folder's key can be shown, as a string, words or a link (`local-api.md` §5; TM-39). A
  write key gives full control of the folder, so a program that can only reach the API must not get one.
  - The service asks the person itself, on Linux through polkit, and looks the key up only after they
    agreed. Each prompt serves one request, there is one at a time, it ends with its connection or
    session, and the next waits after a refusal.
  - A polkit that would allow it without asking, would remember the password or does not know the
    action counts as no prompt. The key store's passphrase then stands in, from the command line only.
    One that does not answer refuses, so that slowing it down does not lead to the passphrase.
  - `packaging/linux/` has the action file that the package installs.
- Daemon, fs: `POST /directories` lists the places a folder can go (`local-api.md` §7.3; TM-4). The
  listing is one file of `fs` beside the resolver, as no folder is there yet: it reads names only,
  follows no link among the entries and stops at a limit, and a Semgrep rule holds it to that. Each
  place that cannot be chosen says why, by the check that adding a folder makes. It starts at the home
  directory, the mounted disks and the whole computer, without waiting for network disks. A browser
  can list neither hidden directories nor where settings are kept, and nobody the service's own: the
  directory is judged by the descriptor the names are read from.
- Fs: replacing a file could change who may read it, or lose an edit made at that moment (TM-35).
  - A read error or a full disk while the new file's access control list was set counted as a refusal: the
    file was placed without the list, and the call answered that all was well. Only a refusal does now, and
    any other error is returned, with the old file left in place. Regression tests
    `an_error_while_a_list_is_set_does_not_lose_it` and `an_error_while_a_new_list_is_set_does_not_lose_it`.
  - Someone taken off a file's list while the note of its move was flushed was on it again in the new file.
    Mode, group and list are now compared once more when the old file is out of the way, and it goes back
    if they differ; so are the group and list that a directory passes on, just before something new appears
    in it. Regression tests `a_file_shared_anew_at_any_step_keeps_that`,
    `rights_taken_through_a_descriptor_at_any_step_stay_taken` and
    `what_is_new_has_the_list_its_directory_passes_on_by_then`.
  - An edit during that flush that kept the size and modification time was not seen, since the move hides
    the change time, and with versioning off it was lost, by a deletion too. The old file is now compared
    just before it moves. That also keeps another user's file, which could not go back where files move by
    hard links, at its path. Regression tests `an_edit_that_hides_itself_before_the_file_moves_is_seen` and
    `another_users_file_shared_anew_before_it_moves_stays`.
- Daemon: a missing data directory was made before anything looked at the directory it was made in
  (TM-21). Where another user could write there, they could put a directory of their own in its place,
  and the service's socket and token with it. The service now makes it as the store makes its own,
  with one copy of the checks: only in a directory that is the person's or root's and that no other
  user can write to, unless it is sticky as `/tmp` is; a refusal names the directory at fault.
  Regression test `tm_21_missing_data_directory`. In a sticky directory, another user could also swap
  a link of theirs for a directory between two looks at it; the owner is now checked whatever is there.
- Web GUI: the new `ui/` holds the page people use LicketySync with (Leptos, compiled to WebAssembly):
  sign-in, folders, setup, Add folder, Share, Join a folder, Issues and Settings
  (`spec/local-api.md`; TM-20, TM-21, TM-25, TM-39, TM-42).
  - Past signing in, the session's token is sent only after the service proves itself; while the
    connection is checked the page is hidden, keeps what is half typed and ends its requests, and when
    it ends nothing of it stays. A new sign-in link opened in the same tab signs in again.
  - Views live in the address's fragment and hold no name, path or key, since browsers keep addresses
    and titles in their history.
  - A key, its words or QR code is asked for only when a button says so, and leaves the page with
    the view, when its time is up, or when the page stops.
  - Names and paths from elsewhere are isolated from the words around them, and the characters that
    could turn those words or end the isolation are shown as a mark.
  - Changed settings wait for Apply, across views too, also when made or taken back while Apply is
    under way, and one button stages the recommended connections again. A number that does not fit
    holds Apply back.
  - Types, limits and words come from the `api` crate. Nothing is loaded from elsewhere, and nothing
    is inline: the page works under the service's strictest policy.
  - It is a workspace of its own, since it compiles only for the browser: `ui/build.sh` builds it. New
    there: Leptos, and `qrcodegen` for the QR codes, which has no dependencies.
  - The program does not carry the page yet: only the stand-in service shows it, from a directory.
  - The gate, CI (daily, by hand, on pull requests and before a release) and Dependabot cover `ui/`
    (`ci/ui.sh`), and the nightly audit reads its lockfile; tests in a real Chrome
    (`ui/tests/browser.mjs`) are run by hand. `ci/check-dep-info.sh` takes a workspace's directory, so
    that it checks what the GUI's builds read too, and refuses names that depend on rustc's own
    process (TM-7). `deny.toml` lets a build-time macro of Leptos use SHA-256, and `xxhash-rust` its
    Boost licence.
- Net: LAN discovery works on Windows too (`protocol.md` 3.7; TM-22, TM-31): the same service, dials and
  carrier as on Linux, over Windows' own interfaces, changes, control messages and routes.
  - The calls no crate has a safe form of are in a new crate, `licketysync-net-windows`, which may hold
    code the compiler does not check (TM-7). What Windows' numbers and bytes mean is read by plain
    code, tested on every platform. The gate and CI run clippy on that crate as Windows builds it, and
    Miri runs nightly what of it calls nothing of Windows. The community Semgrep rule against every use
    of unsafe code is off: the project's own rule bans the word in every other file.
  - Only Ethernet and Wi-Fi adapters, virtual ones included, are a LAN. `if-addrs` could not tell a VPN's
    Wintun adapter from one, so until now no Windows adapter counted, for admission's LAN prefixes
    either. Mobile broadband that presents itself as Ethernet is refused by what carries it.
  - Windows calls at every change of an interface or an address, and each call looks at once whether the
    link is down. It keeps no count of a link's changes as Linux does; a link that bounced shows by its
    address being checked for a duplicate again.
  - The service also takes 10 s without a turn of its own for a sleep, on every system: a Windows laptop
    in Modern Standby stands still without a sleep being counted, and may wake on another network.
  - Windows reports ICMP messages, which anyone on the network can forge, as errors of the receiving
    socket. They are counted as unreadable datagrams, so that they do not close the sockets (TM-22).
  - Windows is asked for a random source port for each datagram sent, since by itself it may count up,
    which would link the device's beacons.
  - A route bound to a source address of the other family is refused: Windows would ignore the source.
  - Windows reports the received IPv4 TTL that the listener requires.
  - `examples/lan.rs` runs on Windows. Dependencies: `windows-sys` 0.101 and `socket2` 0.6, both already
    in the lockfile, become direct on Windows.
- Net: LAN discovery's network side (`protocol.md` 3.7), in a new `lan` module: a device announces its
  folders on the local network by broadcast, hears the others and dials them. The daemon does not use
  it yet.
  - The broadcast carrier: one socket only receives, on the beacon port with address reuse, and gives
    each datagram's interface, source, destination and TTL. Each datagram sent leaves by a socket of its
    own, the only kind with `SO_BROADCAST`, out of the interface it is told, from that interface's
    address, with TTL 255: one socket kept for sending would show one source port on every network and
    link the device's beacons. A datagram cut short, or without one of the four, is dropped. On macOS no
    binding without unsafe code of our own reports the TTL the listener requires, so opening the carrier
    there is an "unsupported" error.
  - The service follows its folders (TM-25): with none no socket is open and nothing is read, and a dial
    whose last folder goes ends at once, and no event delivered after names it. Once 64 datagrams came
    within 10 ms it reads none for 10 ms, so a flood leaves the node its time (TM-22). A failure is
    reported once; sockets are opened again every 10 s. While it runs it alone sets admission's LAN
    prefixes; when it stops it leaves none and says so. Its folders and ports change without a restart.
  - The interfaces are read when the kernel reports a change of a link or an address, over `rtnetlink`,
    and every 3 s in any case. A link that went down and up between two readings, told by the kernel's
    event or by its count of carrier changes, may be on another network with the same addresses, so it
    counts as gone and come up: a new round, nothing heard before is dialed and the dials on it end
    (TM-31). So does every link after a sleep, told by the boot time running ahead of the monotonic time.
    The receiving socket is then replaced, since a beacon still unread in it would pass for one from the
    new network. A dial given up like this, or because its folders went, leaves its address's backoff
    alone (`DialEnd::GivenUp`): the address did nothing wrong, and waiting would delay a reconnection by
    30 s or more. It still counts among the four at once and the sixteen a minute.
  - Dials name no peer ID: QUIC, then TCP, 10 s each. Before each attempt Linux's routing tables are
    asked, policy rules included, and unless the answer is the interface's own prefix with no gateway,
    nothing is dialed (TM-31); where routes cannot be read, nothing is dialed either. The attempt goes to
    the swarm in the turn that has the answer. A peer that no beacon named is refused once the transport
    has authenticated it, before the connection is established, so no stream opens on either side
    (TM-32). A connected dial that opens nothing ends after 40 s.
  - `examples/lan.rs`, a test tool, does all of it between two machines with public test keys. Tests
    between two network namespaces run the real sockets, links and routes where unprivileged namespaces
    are allowed.
  - Dependencies: `nix` 0.30.1 and `rtnetlink` 0.20.0, both already beneath libp2p's `if-watch`, become
    direct on Linux; `nix`'s socket feature brings `memoffset` 0.9.1. `nix` 0.31 would be a second copy.
    cargo-geiger's count for `net` rises by one function, 777 expressions and 21 methods, all in
    `nix`: its sockets and its clocks.
- Disk: the fs crate places, replaces and deletes files safely (`writer`; TM-4, TM-35). Not used by
  the engine yet.
  - A new file is written out of sight, given its record's mode and time, flushed, and moved to its path
    without ever replacing anything there. The caller says what it expects at the path, and is told when
    something else is there.
  - The old file is first moved to `.licketysync/held/`, with a note of its path, and looked at again, so
    that a save made in that moment goes back. It then goes to `.licketysync/archive/` with the time in its
    name (`report~20261224-153012.txt`), or is removed when versioning is off and nothing wrote to it. Held
    files rather than a journal of steps: what is on the disk says all that recovery needs.
  - After a crash, a held file goes back if its path is empty, and to the archive if not, or if its
    replacement or deletion was already on the disk. A path has at most one: an older version could
    otherwise come back over a newer one and be sent to every device.
  - Every step is flushed before one that relies on it, directories on the way included: a power cut could
    otherwise empty a path, which the next scan reads as a deletion. What an earlier run or another program
    made is flushed at its first use, and a directory again when another has its name.
  - An error is not believed: after a failed move the disk is looked at, a file whose flush failed is
    written anew, and one that may be at its path already is never written to again.
  - A file and an empty directory take each other's place in the same steps. A directory with something in
    it stays.
  - A record with no mode (from Windows, say) keeps that of the file it replaces, and a new file gets the
    old one's group; where it cannot, the group and everyone else get only what both had. A directory gets
    its mode out of sight: set at the path, it could reach another account's directory put there in a shared
    folder. The root of another folder within this one is never changed.
  - A new file gets the old one's access control list (Linux), or the one its directory passes on, so that a
    shared folder stays shared; never the one that `.licketysync` inherits from the folder, which would let
    in people the old file kept out. Where the old list cannot be read or given, the group gets nothing: its
    bits are the list's mask.
  - `.licketysync` and the directories in it are narrowed to this user at each use, not only when the folder
    opens. A note there that is another user's counts as none.
  - Where a file system refuses a no-replace rename (ZFS before 2.2, NFS), a file is placed by a hard link
    and the removal of its hidden name; where it refuses those too, nothing is moved.
  - The tests stop, refuse, race and answer late every call that changes the disk, fail every flush once,
    and cut the power after every change, with what was not flushed by then missing in many combinations.
- Engine, simulator: the engine puts what other devices changed on the disk (`engine::place`;
  `protocol.md` 4.4 "Bases", 4.7; TM-35). Until now it only read a folder's files, and a version that
  arrived was in the store alone. Still in the simulator only: no real disk is behind the interface yet,
  and a peer's deletions pass no brake.
  - A file is written beside its place chunk by chunk, each checked again as it is opened, and then
    takes the place of the old one in one step. What it replaces, or a deletion takes away, goes to the
    archive.
  - A file changed by hand is never replaced unseen. The path is looked at first, each change names the
    state it expects, and a person's change is written down before anything takes its place; then both
    versions are kept as a conflict. A device whose key cannot write puts the new version there, and the
    person's file is in the archive.
  - A path's base moves only once its file is in place, so a crash, a power cut or a failed commit in
    between leaves something the next look settles. What the engine left at a path whose base could not
    follow is remembered, or it would be taken for a person's change, or stay after a deletion.
  - Conflict copies are files like any other: one deleted by hand stays gone, and one edited by hand
    becomes a file of its own. The copy of a private file is private too.
  - A directory the engine made for a file goes with the last file in it; one a person made is recorded
    and stays. A file that a person puts where a directory was deletes what was in it on every device:
    before, those files stayed there and kept the new one out.
  - A full disk raises an issue, what was half written goes, and a minute later it is tried again. A
    long file being written gives way to a person's changes, and one half written when its drive went is
    written from its start.
  - A path the disk refuses raises an issue and waits until the disk reports it again, which the
    interface now promises for a refused change as for a refused look or read. It holds up no other path.
  - The interface loses what nothing used, among it reading a temporary file back.
  - Every engine scenario now ends with each peer's files compared with what its engine says is there,
    byte for byte.
- Engine: after an error of the device's own store, a folder no longer forgets the chunks it holds, and
  no longer loses the queued work of other folders. The bugs:
  - After a failed commit the list of stored chunks was read again from the store, and an error of that
    read was taken for "nothing stored". Until a restart the device then answered "not found" for chunks
    it had and fetched them again; if it was the only holder, no one could get them. The engine now undoes
    exactly what the failed handler marked stored and reads nothing.
  - A handler stops at the first folder whose change cannot be stored. The ends of rounds and the cursors
    queued for the folders after it were dropped, though those folders were neither paused nor owed a
    round, and a reset could claim a new epoch that was never drawn. This work now waits for the next
    commit, and such a reset makes no claim.
  - A chunk that could be read again was not announced if another folder's commit failed at that moment,
    so a peer that had been told "not found" never asked for it again.
  - A version whose chunk could be read again was put in place only with some later commit; it now is at
    once.
  - A damaged chunk that had just been fetched again was deleted if reading it back failed. The engine
    now knows which chunks it stored and does not read them back.
- Daemon, keys: the key store of `keys.md` §8.2 (TM-6, TM-39), one encrypted file with the device seed
  and each folder's key, whose layout, labels and use of Argon2id the specification now fixes.
  - Its key is kept by the platform's keystore, or made from a passphrase by Argon2id. A new device
    makes its seed at the first start; where the platform cannot help, once a passphrase is set.
  - A checksum tells a damaged file from a wrong passphrase, which would otherwise look alike. A file
    that is damaged or of a later release is never replaced.
  - Setting a passphrase deletes the keyring's old key, which would still open earlier copies of the
    file. If it is not certain to be gone from all of the keyring's collections, the passphrase
    stands, the new error `keyring-entry-left` says what to delete, and each unlock tries again, also
    after a restart.
  - The file is written whole beside the old one and renamed over it, so a crash leaves one or the
    other. If the disk does not confirm the rename, the change counts, is reported as not certain to
    last, and no key that either file needs is removed.
  - A new store key is read back from the platform before a file depends on it.
  - A keyring that is locked, one that lost the key and one that is not there have different words,
    because unlocking helps only with the first. The keyring asks the person only when they act; the
    service notices by itself when it was unlocked, and `key_store_lock` says whether a keyring or a
    passphrase opens the store.
  - Passphrases are taken in Unicode's composed form, or one typed on another keyboard might not open
    the store.
  - A key is replaced by a lower one only by a call of its own.
  - A file may not ask for more than 1 GiB or 16 passes, or a changed one could stop the device.
  - On Linux the platform's keystore is the Secret Service, reached by a blocking D-Bus client of our
    own of about 500 lines: `zbus` would add some twenty crates and a runtime, and `rustbus` is no
    longer maintained. The client has a time limit on connecting and on every read, checks every
    length first, and takes replies from the service's own connection alone. Elsewhere it takes
    a passphrase for now.
  - The cryptography is a module of `keys`, which still owns all of it. New crate: `argon2`; `blake2`
    beneath it was in the browser build already.
- Fs: folders open on Windows. The resolver and the scan work there as on Linux and macOS (TM-4):
  each directory on the way is opened in the one before by its handle, one name at a time, so a
  path is never handed to Windows whole; a symbolic link, a junction or a volume's mount point is
  refused by what it is, never followed; and the hidden directory is known by its file ID under any
  name, its short one (`LICKET~1`) included. `openat2`'s place is taken by `NtCreateFile`, which std
  has no safe form of, so its use is in a new crate, `licketysync-fs-windows`, the first that may
  hold code the compiler does not check (TM-7). It takes handles and single names, never a path, and
  what Windows writes back is read as plain bytes by code that is tested on every platform.
  - Windows has no permission bits, so `Entry::mode` is 0 there, and access control lists say who may
    use the hidden directory: this user, the system and the administrators. On Windows a list on a
    directory does not close the files in it to someone who knows their paths, so a hidden directory
    that lets in anyone else is narrowed with what it holds, but for files that also have a name
    elsewhere, in an order that a crash in the middle leaves to be done again.
  - Another user of the computer cannot make an open wait: one that would (an oplock never given up) is
    refused. Nor can they lead it out by turning a directory that is held open into a junction.
    Both need Windows 10 1607 or later.
  - A network share or a drive that goes away is an error, never a file removed.
  - The root's hidden directory is not held open there, since Windows would then refuse to let the
    person rename the folder; its file ID is enough to notice another in its place.
  - `FileId::ino` is 128 bits, which `ReFS` needs. `OpenError::Unsupported` is gone.
  - FAT and exFAT drives, which have neither such lists nor such IDs, do not open. How the
    files of a cloud provider such as OneDrive look there is not settled: one that Windows shows as such
    is skipped, never read as deleted.
- Daemon: the service's local API server (`spec/local-api.md`; TM-4, TM-21, TM-25, TM-39), on Linux with
  both listeners and on macOS with the private one. Settings and the first-run setup are kept;
  everything that needs a running engine still answers `not-supported`.
  - The private listener is a Unix socket in `run/`, a directory only the person can enter, held by a
    lock; it takes only connections whose process runs as the same user.
  - The browser listener opens at a random loopback address while there is a session or an unused
    sign-in code, and closes with the last one. A connection is dropped unless the kernel's table says
    that the same user owns its other end; `Host`, `Origin` and `Sec-Fetch-Site` are checked before
    anything in the request is used.
  - Requests are dispatched from the `api` crate's route table, so a route cannot exist in one place
    only, and each limit is checked before the memory is taken.
  - Every answer has the security headers, also those hyper would give by itself to what is not HTTP:
    the connection is watched for them and they are replaced.
  - The Semgrep rule that bans the word `unsafe` lets the policy's keyword `'wasm-unsafe-eval'` pass,
    quotes included, which cannot be code.
  - A warning's confirm value is computed from what the warning said, so nothing is stored and it stops
    working when the consequences change.
  - A directory for a folder is judged by what it is and what holds it, not by its name, so a link does
    not lead a browser into a directory of settings, a hidden one or the service's own data.
  - Known gap: `hyper` does not wipe its read buffer, so copies of tokens, and of keys and passphrases
    once requests carry them, can stay in the service's memory (`suites.md` 4.1, TM-6).
  - A client that leaves an answer unread for 30 seconds loses its connection, which would otherwise
    hold one of the 64 places for good.
  - The feature `stand-in` adds made-up folders whose downloads move, to try the command line and the
    web GUI against; no release build has it.
  - New crates: `hyper` (HTTP/1 server only), with `http`, `http-body`, `httparse`, `httpdate` and
    `atomic-waker` beneath it. A framework or `hyper-util` would bring more code than the few lines they
    save.
  - SIGTERM and SIGINT are blocked and waited for by a thread, through `nix`, which `net` already builds
    on. `tokio`'s signals would add `signal-hook-registry`, whose handler is unsafe code that
    `cargo-geiger` cannot count: a type in it is written in the 2015 edition's syntax.
- Command line: `licketysync` talks to the service over the private listener (TM-20, TM-21, TM-25,
  TM-39, TM-42). Until now it printed its version.
  - Commands: `serve`, `open`, `status`, `folder` (`list`, `add`, `show`, `pause`, `resume`,
    `unlink`), `join`, `key show`, `key passphrase`, `unlock`, `peers`, `waiting`, `issues`, `issues
    run`, `doctor`, `setup` and `settings` (`list`, `set`, `apply`). `--json` prints the service's
    answer. Exit codes: 0 done, 1 not done or issues found, 2 not understood, 3 the service is not
    running.
  - Keys and passphrases are typed unseen or read from standard input, never arguments, which other
    users can read and shells keep. Arguments with a key string anywhere in them, or with a dozen words
    like a key's in a row, are refused without repeating them.
  - A key's 24 words may be pasted over several lines, numbered as `key show` prints them. What is
    pasted beyond an answer is dropped, so that it never runs in the shell or stays in its history;
    a signal at a hidden question restores the terminal first, and Ctrl-Z does not leave one.
  - `unlock` asks for a passphrase only where one is set; otherwise the keyring asks. A new passphrase
    whose old keyring entry may be left counts as set, with a warning, since it is.
  - The token goes only to a socket in a directory of this user's own, closed to others, with this
    user's program at the other end.
  - What a request will do is shown and asked about; `--yes` confirms it in a script. The setup asks
    once, and "no" sends nothing but what the person then picks.
  - Every line printed, usage errors included, loses control characters and the marks that reverse
    text, so a device or file name cannot drive the terminal; JSON has them as escapes.
  - It builds for Windows without warnings, which failed the check there; it still refuses to run there.
  - Known gap: `hyper`'s client and std's buffer of standard output are not wiped, so the token, what
    was typed and a key shown can stay in the command's memory until it ends (`suites.md` 4.1).
  - Core dumps are off for the command and the service it runs: on Linux by making the process not
    dumpable, since a size limit does not reach a program that collects the dumps.
  - `clap`, with `clap_builder`, `clap_lex` and `anstyle` beneath it, reads the arguments: hand-written
    help and errors for this many commands would drift from what is accepted, and the smaller parsers
    (`lexopt`, `pico-args`) write neither. Without its derive, colours and suggestions it brings no
    procedural macro. `hyper`'s client half brings `want` and `try-lock`.
- Fs: the Linux watcher (`watch/linux.rs`), the second part of watching the disk; not yet used by the
  engine. A `Watcher` names the parts of a folder to scan again (`Area`: one directory's names, or all
  beneath it) and never says what changed: the scan stays the truth, and a deletion still needs two
  scans that agree. The trait knows nothing of inotify, so that the engine can be tested on made-up
  notices and Windows can have its own.
  - No gap between a watch and a scan: the watcher learns of directories from the scan's result
    (`scanned`), places their watches, and only then names them again, so the last scan of a watched
    directory always begins after its watch was placed. Listing new directories itself would have
    repeated the scanner's rules. A directory made or moved in is named with everything beneath it;
    one renamed, removed or moved out loses its watch and those beneath it, since inotify's watch
    follows the directory and would go on reporting its old path. A property test on the real kernel
    makes changes, scans and dropped events in any order.
  - Changes to a directory within 250 ms are one notice, and one that never rests is named every 2
    seconds; more than 256 waiting directories, or events the kernel dropped, become the whole folder.
    After a batch of scans the next waits four times as long as they took, 10 minutes at most, so that
    a flood cannot keep the disk busy. The whole folder, subtrees and single directories are paced
    apart: a file saved during or after a long scan of a large directory, or of everything, is still
    named within seconds. The second scan after a folder opens follows the first at once, since only
    it finds what changed before the watches were placed.
  - `scanned` takes a scan's result, its failure included, and no area is forgotten until a scan has
    read it: what failed, was not handed back, could not be read (the new problem `unreadable`), or
    was left alone as another folder or file system is named again every 10 minutes, since no event
    says that it can be read now. A folder on a network or FUSE disk (NFS, SMB, FUSE, 9P) has no
    watches and is on that timer whole, which the new problem `network-disk` tells.
  - Within the budget, watches go to the shallowest directories first; none is taken back for a
    shallower one that comes later. The rest are named every 10 minutes and counted in `problems`. A
    refused watch gives back `give_back`'s share, the last placed first, and what it showed of the
    other programs' share holds for an hour. A refusal for another reason than a limit (no `/proc`,
    for one) is a new problem, `watch-refused`. `choose`, which gave out all watches at once, is gone.
  - A root that was removed, renamed or unmounted, or whose hidden directory was, is told once as lost
    and never named for a scan, so nothing in it reads as deleted. Since the root is held open, the
    system refuses an ordinary unmount until the folder is closed; a lazy one (`umount -l`) is not
    reported.
  - A watch is placed on the directory the resolver holds open, by its descriptor, never by a path
    (TM-4); the hidden directory and other folders inside this one have none.
- Fs: `scan_area` scans one directory's names or one subtree, as `scan` does the whole folder, and
  says nothing of what lies outside it.
- API: the new `api` crate holds the local API of `spec/local-api.md` as types, so that the service,
  the command line and the web GUI cannot disagree (TM-6, TM-21, TM-25, TM-39, TM-42). It does no I/O
  and also builds for WebAssembly.
  - One route table names each route's request and answer types, its listener, its credential and
    whether it asks for confirmation; `openapi.json` is generated from it.
  - A request with a field, a value or a number the program does not know is refused as it is read, so
    a misspelled setting is never dropped; an answer with one still reads.
  - Keys, codes, tokens and passphrases are one type that is wiped on drop, prints nothing and compares
    in constant time (`suites.md` 4.1 says why it can be serialised). Bodies are written into a buffer
    that never grows, and an unreadable one is `bad-request` without serde's text, which can repeat a
    key or passphrase put in the wrong place.
  - The words for settings, states, errors, issues and warnings live here once. Each connectivity
    setting says what it gives and what it shows, and to whom.
  - The service's proof to a page is computed here rather than in `keys`, whose other cryptography the
    page has no use for: the one call into BLAKE3 outside `keys` (`suites.md` 2.4, `deny.toml` and the
    Semgrep rule name it).
  - `serde_json`, with `itoa` and `zmij` beneath it, becomes a production dependency.
- Contributing: the two reviewers of a change now have different roles, correctness and tests and
  quality, since reviewers with the same list tend to miss the same things. Cryptography and code
  that can delete or overwrite a person's files get a second correctness reviewer; a small, low-risk
  change, such as docs, gets one reviewer. `CONTRIBUTING.md` has each role's list.
- Index: a tree delete written on this device is planned from the base slots at or beneath its
  directory, found by path, as the records a received one covers already are. It walked every base in
  the folder and copied each one's metadata, so deleting many directories at once cost the number of
  directories times the number of files. In a folder of 20 000 files, a batch of 100 tree deletes takes
  0.16 s where it took 0.83 s. What it writes is the same. The property tests now check that the base
  slots by path are the base slots.
- Index: code written more than once is written once, with nothing changed in what it does: how a write
  and a cleanup are held, the faults a record names, a write's report of what it dropped, and how a
  base kept only as a base is forgotten. The open no longer looks for a repeated record a second time.
  Two comments in the protocol crate were wrong: which rows of `protocol.md` section 5 `Cause` leaves
  out (three; its module named two), and that a draft's vector may be in any order (it is always
  ascending).
- Protocol: LAN discovery's logic, without sockets (`protocol.md` 3.7), in a new `lan` module.
  `lan::Discovery` is told the clocks, the interfaces, the folders with LAN
  discovery on and each datagram, and says which beacons to send, which addresses to dial and which
  folders to prove.
  - The beacon has one encoding and a decoder that refuses every other, as the broadcast carrier's
    datagram and as the strings of a DNS TXT record.
  - Each interface draws its own rounds: one within 2 s of an event, then every 24 to 36 s, never two
    beacons within 6 s, each under a fresh salt. A link that goes down and up keeps that spacing, and
    repeated events on a link that stays up do not put off the start of a round, though each starts
    one of more than 64 folders over.
  - The listener runs its eight steps in the spec's order (TM-22): only a broadcast on a beacon
    interface, from an on-link address, with hop limit 255, is decoded; copies and replays are
    dropped by salt for 11 minutes; one source gets 3 beacons and then one every 5 s, all sources
    together 64 and then 32 a second. Drops are counted by reason, for `licketysync doctor`, the
    device's own broadcasts, which it hears too, apart from strangers'.
  - Only on-link addresses are dialed (TM-31): 4 at once, 16 a minute, each after up to a second, QUIC
    before TCP. A dial proves only the folders of beacons whose tag matches the peer's authenticated
    identity (TM-32); one that opens nothing leaves its address alone for 30 s, doubling to 10
    minutes. A link that goes down takes its candidates with it, since it may come up on another
    network that uses the same addresses.
  - The default ports change, before anything uses them: `SYNC_PORT` from 23830 to 17962 (`1-SYNC` on a
    phone keypad) and `BEACON_PORT` from 23831 to 17963. Few people ever have to type or remember
    them, so round and patterned numbers are left to programs whose users do.
  - Two fuzz targets (TM-3), `lan_beacon` (the decoders) and `lan_discovery` (datagrams, interface and
    clock changes and dials in any order), and the vectors of `protocol.md` 8 item 16 for the codec.
  - Not here: the mDNS carrier's messages and answers.
- CI: a case of `ci/test-mutants.sh` hung on a loaded machine until its outer timeout, and failed: the
  budget's SIGINT could reach the stand-in for cargo-mutants before it had trapped it, and bash
  dropped the signal. The stand-in now notes an early SIGINT and acts on it once it blocks; a new
  case, where the budget always ends first, covers it.
- CI: until 1.0, CI on `main` runs once a day instead of on every push, since many pushes a day would
  each start the whole set of jobs. `ci.yml` runs at 01:23 UTC, before the nightly, and `codeql.yml`
  at 02:41, in place of its weekly run; both also run by hand and on pull requests. The cost: a break
  that only another system's job finds can sit on `main` for up to a day.
  - Pull requests leave out the two macOS jobs (the tests, and net's build for iOS), whose runners are
    few; the daily run has them.
  - A `REDUCED-CI` comment marks each reduced workflow. `release.yml` now starts with
    `ci/release-ready.sh`, which refuses a tag of version 1.0 or later while one is left, before
    anything is built, so they cannot be forgotten while the comments stand. Tested by
    `ci/test-release-ready.sh`, in the gate and CI's ci-scripts job.
  - `ci/rerun-capacity.sh` ignored scheduled runs and runs by hand, so a daily run whose macOS jobs
    found no runner would have stayed cancelled; it now reruns them as it did a push's. `ci.yml`'s
    concurrency group now names the event as well as the branch, so that neither kind of run
    supersedes the other.
  - The Codecov upload asked for a push event, so it would never have run again; it now runs for any
    run of this repository's `main` but a pull request's.
- Specs: index records, cleanup records and the handshake's DeviceProof are signed with ML-DSA-65
  (FIPS 204) alone, so that a future quantum computer cannot forge updates (TM-33). Suite 1 is
  redefined, since nothing is released; test keys and folders made before stop working (an old write
  key opens a new, empty folder, and an old read or sealed key one nobody has) and are made again.
  The code for all but the `FolderKey` message is in the next entry.
  - The write secret stays 32 bytes and yields ML-DSA's 32-byte seed, so the 24 words and all three
    key strings keep their lengths. New labels (`folder/ml-dsa-65`, `key/device-ml-dsa-65`) replace
    the Ed25519 ones, so no seed serves two algorithms.
  - Read and sealed key strings carry the folder ID, which is already the hash of the verification
    key, in place of the key, whose 1 952 bytes would make a QR code too dense to scan easily. A new
    `FolderKey` message (0x8006) brings the key from any peer that holds it, before any record; the
    folder proof says who needs it. It is checked against the ID before use, so a wrong key costs
    its sender the connection and the receiver one hash. Putting the key in every folder proof was
    simpler but sent 2 KB on every connection for ever.
  - Hello carries the full 1 952-byte device key, so a device ID is always the hash of a key that
    verified. The largest Hello grows from 2 587 to 4 508 bytes and a DeviceProof from 72 to 3 318.
  - Signatures are hedged, FIPS 204's default and all that `aws-lc-rs` offers; vectors and the
    simulator use the deterministic variant. The context string is empty, because `aws-lc-rs` has it
    only as unstable; the label inside the message separates signatures as before.
  - A small file's record grows from about 520 bytes to about 3.8 KB, and a watermark from about 400
    bytes to about 3.6 KB. Checking is as fast as Ed25519 was on a laptop (43 µs against 41 µs), so
    opening a folder takes about as long.
  - `aws-lc-rs` signs and verifies on native platforms. `ml-dsa`, never audited and with three past
    advisories, is for the browser client and the simulator only; both must pass the same NIST ACVP
    and Wycheproof vectors.
  - The libp2p identity and DHT keys stay Ed25519, since libp2p has no post-quantum identity key and
    BEP 44 fixes Ed25519. Someone who forged both ends' identities could sit between two devices
    and see what a sealed peer sees, so the handshake transcript now covers the kind of channel and
    32 bytes of the TLS session's exporter (`protocol.md` 3.3). TCP, QUIC and native circuits must
    supply them before 1.0; until then they say they are unbound. The Noise paths (WebSocket and
    browsers) cannot, and bind only which side dialled, so a forger between a device that dials and
    one that listens there remains, which TM-33 states. The linked-device channel (phase 5) requires
    the binding and also seals the key strings and the folder list it sends (`keys.md` 8.3).
  - A read or sealed holder keeps the verification key in its key store as well as beside the index,
    so a damaged index store does not leave the only surviving copy waiting for a peer.
  - SLH-DSA-128s was rejected for taking about 2.3 s a signature on a Raspberry Pi 4, and a hybrid
    for keeping a classical half.
- Keys, protocol, index, engine, simulator: ML-DSA-65 signs records and the DeviceProof, as the
  entry above specifies. A folder key read from a string names its folder but knows no verification
  key, so it proves nothing and opens no index until one is learned; the `FolderKey` message that
  brings it is not built yet.
  - `aws-lc-rs` signs (hedged) and verifies everywhere. `ml-dsa` signs the vectors and the
    simulator's runs, which must repeat to the byte, behind the keys crate's feature
    `deterministic-signing`; `ci/no-test-signer.sh` fails if the daemon, the command line, the
    decrypt tool or `net` would build it. The runtime chooses the signer (`EngineConfig.signing`, hedged
    unless set). NIST's ACVP and Wycheproof's vectors pass on both crates.
  - `aws-lc-rs` reads a public key as DER before it reads it as raw bytes, and ignores what follows
    the DER: a 1 952-byte key that begins like a smaller ML-DSA key's DER was refused, where `ml-dsa`
    took it. The keys crate wraps every key in the one DER header itself, so both crates agree on
    every key.
  - The handshake transcript covers the channel's kind and binding (`protocol.md` 3.3). The runtime
    reports the channel, and a connection whose transport reports none is dropped; nothing falls back
    to the simulator's.
  - cargo-geiger: `aws-lc-rs`, `aws-lc-sys` and `libc` now sit beneath the keys crate, so every crate
    on it counts five functions, 1 823 expressions, 49 impls and 39 methods more. The simulator adds
    `keccak` and `sponge-cursor`. `typos` skips `fuzz/seeds`, whose raw bytes can spell anything.
  - Signing can fail, so it returns an error. A write or a round's end signs every record and cleanup
    before it stages any, because the engine commits what a refused write leaves in its transaction:
    a failure partway keeps nothing. A write reports `WriteFailure::Signing`, the failures are counted
    apart from engine bugs, and the cleanups are tried again at the next round's end. In the handshake
    a failure closes the connection (`UNSPECIFIED`) with a log line; no peer is blamed.
  - The transport reports the peer's authenticated identity with the channel, and the Hello's identity
    is checked against it. On any channel but the simulator's a missing identity ends the connection
    before Hello; it used to skip the check.
  - `keys.md` 9 and `protocol.md` 8's vectors are generated again, with new ones for the
    verification key's check, the transcript under every kind of channel, bindings of a wrong length,
    pairs whose channels differ and Noise relayed between two listeners or two dialers (all refused).
- Specs: the local API for the command line and the web GUI (`spec/local-api.md`, new; TM-4, TM-21 and
  TM-39 follow). Nothing said how a browser first gets its token.
  - `licketysync open` hands the browser a one-time code in the link's fragment, exchanged for a
    session whose token goes in a header: browsers send a cookie to every port of an address.
  - The browser listener opens at a new random loopback address each time, because a page that another
    user's program had left in the browser at a reused one took the code. macOS has only 127.0.0.1, so
    it still needs an answer.
  - Only connections from the same user are accepted, since other users can read the code from the
    browser's command line.
  - A page that loses its connection waits for the service to prove itself, so that sleep alone signs
    nobody out and a program that took the port gets nothing typed.
  - A write key needs the operating system's prompt, or on the command line the passphrase; TM-39 and
    `keys.md` 6 now say what a program running as the person can still take.
  - A folder may not hold the service's own data or, from the browser, be the home directory or lie
    among settings and hidden files.
- Dependencies: the daemon's store moves to `rusqlite` 0.44.0 and `libsqlite3-sys` 0.41.0 (both
  2026-12-10), so to SQLite 3.55.0 from 3.54.1, and `net`'s interface list to `if-addrs` 0.16.0
  (2026-12-07).
  - SQLite 3.55.0 (2026-12-07): its release notes name no change to locking, the write-ahead log,
    syncing or the file format, and sqlite.org's list has no CVE fixed after 3.54.0. Unmentioned
    there, a row over SQLite's size limit (about 1 GB) now loses the whole transaction, as a full
    disk does, not only its own statement; the store already refuses every call from then until a
    rollback, and a test now shows it for this error. Its cap on memory-mapped reads rises from 2
    GiB to 64 GiB on 64-bit; mapping stays off unless asked for, and the store's settings test now
    states that, since a mapped read that fails kills the process instead of failing the call.
    `PRAGMA quick_check` now finds out-of-order keys in a `WITHOUT ROWID` table, which the store's
    one table is; nothing runs it yet. The options `libsqlite3-sys` compiles SQLite with do not
    change. The amalgamation's own diff was not read in full; its SHA3-256 is the one sqlite.org
    publishes.
  - `rusqlite` 0.44.0: values are bound through a new interface (`Assign`, in place of `ToSqlOutput`);
    SQLite still copies the blobs the store binds, and an empty one is still an empty blob, not NULL.
    An error's extended code is a `NonZeroI32`. The store needs no change.
  - `if-addrs` 0.16.0 reports addresses, prefixes, indexes and flags as before. It adds each
    interface's hardware address, which `net` never reads, and on Android below API level 24, which has
    no `getifaddrs`, a netlink reading. `if-watch` 3.2.2, its newest release, still asks for 0.15, so
    Android, macOS, iOS and Windows builds hold both versions until it moves (Linux's `if-watch` uses
    netlink instead).
  - cargo-geiger: the daemon's count rises by one function, 133 expressions and six methods, all in
    `rusqlite`; `net`'s by 21 expressions, all in `if-addrs` (reading the hardware address).
- Engine, simulator: the engine reads a folder's files through a disk interface (`engine::disk`), so a
  change made by hand on a disk becomes a record.
  - A path counts as deleted only when it is known to be gone. Replacing a folder by a link to another
    drive deletes nothing on any device: what lies beneath the link cannot be seen, which is an answer
    of its own. With the whole folder gone or unmounted nothing is said of its paths, and the engine
    asks for nothing until it is back.
  - A change is durable on the disk before it is written down, or a power cut just after a save could
    take the file back and have the next start delete it, or put its old content back, on every device.
  - The engine still does no I/O and waits for none: the answers, what a scan found and how a folder
    stands arrive through a new handler, `Peer::on_disk`. A request that changes a path names the
    state expected there and the disk checks it as part of the change, so a file saved in between is
    never replaced. A file and an empty directory change places in one step. A placed file whose record
    has no mode keeps that of the file it replaces, so a private file stays private. The interface
    names no system's types.
  - Each folder has one request outstanding and the device four, so a drive that hangs holds up no
    other folder; after a minute it raises an issue. A folder's paths take turns, so a file saved
    without end holds up no other, and at most 65 536 wait, the rest being asked for again.
  - A file is read by version, in pieces of at most 4 MiB; one that changes meanwhile is looked at again
    within 5 seconds. A deletion, a directory or an empty file is looked at again before it is written
    down, since a report can be older than what is there. Content the folder holds already writes no
    record, and is told by its hashes before anything is encrypted or refused: a forged version under
    this device's ID, whose content never comes, makes the device look at no file again and again.
  - A file over 256 MiB is refused before it is read, since it is held whole until it is written down;
    cutting it as it arrives will lift that. New issues say that something is not synced: a file the
    disk refuses, a file too large, a disk that does not answer, and a folder that is gone, not
    private, read-only or on a file system that can place no file safely. No mode is recorded yet.
  - Every simulated peer has files of its own, which take each change in single steps: an edit, a
    failure, a crash or a power cut that loses unsynced writes can fall between any two. A suite of
    checks (`sim::disk::conformance`) holds for this disk and will for the real one. The new scenario
    `engine-disk-edits` edits three peers' files through a crash, failing files, a power cut and a
    folder gone for a while, and ends with every file on every engine, byte for byte;
    `engine-disk-random` and `engine-disk-random-links` do so with random edits.
  - What the disk reports is measured against what the engine was last told, by a report or by an
    answer. Against the last report alone, a file deleted, made again, looked at and deleted again
    stayed on every other device, as did what a link had hidden and was gone when the link went.
- Dependencies, CI: the weekly stay-current refresh of 2026-12-24: the crates, actions and tools below
  move to their newest release published before 2026-12-17; what is held back or left is listed.
  - `rustls` 0.23.49 (2026-12-11), and `net`'s floor with it, changes who picks the key exchange. The
    server now takes a post-quantum group whenever the dialer lists one, whatever the dialer's order,
    and otherwise ranks secp384r1 above X25519 and secp256r1; until now it took the first of its groups
    the dialer listed. So a dialer that lists X25519 first and the hybrid later now gets X25519MLKEM768,
    after a HelloRetryRequest, on QUIC, TCP and WebTransport, where it used to get X25519 (TM-33). The
    default groups are X25519MLKEM768, secp384r1, X25519 and secp256r1 (secp384r1 was last), and our
    dialers' first handshake sends key shares for the first two (later ones only for the group the last
    one on that transport used). The four tests that stated the old order or outcome state the new; new
    tests against `libp2p-tls`'s listener configuration, over TLS records and rustls's QUIC interface,
    show an X25519-first dialer getting the hybrid and an X25519-only one getting X25519, and one on the
    WebTransport listener shows the latter under `PreferPq` (`PqOnly` still refuses it).
    `prefer-post-quantum` does nothing any more, so `net` no longer asks for it. `suites.md` 2.6 and 3.1
    and `KxPolicy` say so.
  - `block-buffer` 0.12.2 (2026-12-07) fixes GHSA-5pq6-3fh2-3h7f (low): `get_pos` could be called from
    outside the crate on an uninitialised block; the advisory says no input to its public `BlockBuffer`
    reaches it.
  - `aws-lc-rs` 1.20.0 and `aws-lc-sys` 0.48.0 (AWS-LC 5.12.0 to 5.16.0): AES-128 and AES-192 key
    schedules are fully initialised, and copies of HMAC, HKDF and AES key material are wiped.
  - `serde`, `serde_core` and `serde_derive` 1.0.230, past the yanked 1.0.229; the derive builds on
    `syn` 3. `cpufeatures` 0.3.2 has a build script and stricter checks that the processor and the
    system support what it reports. `rcgen` 0.14.12 generates P-384 keys by default; both callers here
    name P-256, so the certificates do not change. `getrandom` 0.4.4 leaves Linux as it was; the browser
    test crate's `=0.4.3` pin moves with it.
  - The rest of `cargo update`'s moves, in all three lockfiles: `autocfg` 1.5.2, `cc` 1.14.0, `ctutils`
    0.4.9, `find-msvc-tools` 0.1.18, `hashlink` 0.12.3, `hybrid-array` 0.4.16, `jobserver` 0.1.36,
    `memchr` 2.8.4, `mio` 1.2.6, `polling` 3.12.0, `r-efi` 7.2.0, `rand` 0.10.5, `rustc-hash` 2.1.5,
    `schannel` 0.1.31, `siphasher` 1.0.5, `socket2` 0.6.7, `tokio` 1.54.2 and `tracing` 0.1.45 with its
    core and attributes. New: `windows-sys` and `windows-link` 0.101.0, beneath `polling` on Windows.
    `fs_extra` leaves.
  - Held back as younger than 7 days, none fixing a critical or high vulnerability: `async-io` 2.7.0,
    `block-buffer` 0.12.3, `cc` 1.15.0, `cipher` 0.5.3, `libc` 0.2.192, `rustix` 1.1.7, `smallvec`
    1.16.7, `thiserror` 2.0.22 to 2.0.24 and `tokio` 1.55.0.
  - Left for a change of their own, since each needs its own reading: `rusqlite` 0.44.0 (its bundled
    SQLite goes from 3.54.1 to 3.55.0) and `if-addrs` 0.16.0. The hold on `wasm-bindgen` and its family
    (2026-12-09, below) still stands, and `RUST_NIGHTLY` and Chrome for Testing do not move here.
  - Actions: github/codeql-action v4.39.7 fixes GHSA-r4rr-x8p7-qv2x (high): registry and external
    repository tokens given to its `init` step could reach later steps, debug artifacts or the Actions
    cache; `codeql.yml` sets neither input. taiki-e/install-action v2.91.3 and rust-toolchain `v1`'s
    current commit. Tools: cargo-nextest 0.9.154, semgrep 1.189.0 and its image digest, cargo-llvm-cov
    0.9.4, cargo-deny 0.22.3 and cargo-vet 0.10.5.
  - cargo-vet: crates the imported audits covered get delta audits; every other exemption moves with its
    crate, its note saying what the diff holds, and `windows-sys` 0.101.0 gets one. `aws-lc-sys` (264
    000 lines) moved without its diff being read, and the notes of `r-efi`, `schannel` and `windows-sys`
    name the parts not read.
  - cargo-geiger: `cpufeatures` writes `feature_cfg.rs`, one macro without unsafe code, which the
    baseline now names. The counts move with the crates: every crate beneath `licketysync-keys`, `fs`
    and the daemon included, by nine unsafe expressions and two methods (`block-buffer`'s `get_pos` fix
    eight and two, `hybrid-array` one); net by four functions, 76 expressions and two methods, which
    adds `aws-lc-rs` (35 expressions; the functions `hmac_ctx_init` and `hmac_final`), `socket2` (20),
    `tokio` (11; the function `wake_join`), `tracing-core` (one) and an `aws-lc-sys` function.
- Specs: every WebSocket runs inside TLS; a plain WebSocket (`/ws`) is never dialed, listened on,
  accepted or advertised, on a local network or anywhere else (`suites.md` 2.6, TM-1). A listener
  with neither its own certificate nor Let's Encrypt's serves a self-signed one (P-256 through
  `rcgen`, made when it starts and never stored), and, with the `libp2p-websocket` change required
  before 1.0, a native dialer accepts it, since the Noise handshake inside authenticates the peer ID
  every WebSocket dial names. The outer certificate is bound to that handshake: the listener reports
  the hashes of the certificates a dialer may see (its own, and a reverse proxy's when it has one)
  in `libp2p-noise`'s certhash extension, and a native dialer drops, before it opens or accepts any
  stream, a connection whose outer TLS another device ended. Without the binding a device in the
  middle could end the outer TLS and record the classical Noise, so the post-quantum outer TLS would
  have stopped only passive recording; with it, it holds against an active attacker too, who records
  at most a failed handshake; behind a reverse proxy the leg from the proxy to the listener is not
  bound. Proxies that re-sign TLS fail for native dialers, a cost accepted. Browsers need
  WebTransport or a publicly trusted certificate, and a reverse proxy speaks TLS to the listener
  too. Nothing forbade `/ws` before, and a self-signed certificate makes TLS cheap enough to require
  everywhere.
- Specs: two post-quantum items are required before 1.0 (`suites.md` 2.6). Every QUIC and TCP
  connection, and the TLS inside every circuit between native ends, uses the hybrid X25519MLKEM768
  key exchange alone, so a peer that does not support it fails the handshake, through the
  post-quantum-only option rust-libp2p added in pull request 6854 (expected in `libp2p-tls` 0.8 and
  `libp2p-quic` 0.15, the libp2p 0.58 series); and the WebSocket path's outer TLS moves to
  `aws-lc-rs` with X25519MLKEM768, by a reviewed patch to or upstream change in `libp2p-websocket`,
  or 1.0 ships without WebSocket, the secure WebSocket listener for browsers included. The Noise
  inside WebSocket and on browser paths stays classical. Until now a native peer accepted classical
  X25519 from a peer without the hybrid, and an attacker who blocks UDP and TCP could force a dialer
  onto the classical WebSocket path, whose recording a future quantum computer could read (TM-1,
  TM-33).
- Simulator: an engine scenario also fails when a member that comes back (a restart or a resume) or
  a fault that ends (a cut healing, a disk with room again, commits working again) is not followed
  within 240 s by the files matching (with the member that came back running), or the member goes
  down again later than that without having matched. The bound on the first match let a member that
  restarted or rejoined later catch up as slowly as the 1200 s budget allowed. Over seeds 0 to 999
  (`engine-chaos` 0 to 7999, `engine-late-joiner` 0 to 299) the latest catch-up is 77 s
  (`engine-late-joiner`), 67 s in `engine-chaos` and 40 s or less elsewhere. A failure now gives its
  times in plain seconds, as the bound is written.
- Simulator: an engine scenario also fails when its files first match (the convergence predicate
  holds, whatever is in flight) later than a bound: 240 s, 360 s in `engine-reconnect` and 300 s in
  `engine-late-joiner`. The 1200 s budget each run has to find a quiet moment let an engine that
  synced slowly pass as long as it finished in time. Each bound is about three times the latest
  first match measured (`engine-reconnect` 117 s, `engine-late-joiner` 92 s, `engine-chaos` 73 s);
  in `engine-partition` and `engine-tree-delete` it is about twice their 116 s, some 125 s past a
  cut that heals at a fixed 115 s. The predicate is checked after every event until it first holds;
  each member keeps whether its folders are up to date until an event reaches its engine, which
  keeps that cheap and makes the nightly engine runs faster than before.
- Simulator: the engine scenarios get 1200 s of simulated time, and the recheck 1200 s to find its
  quiet moment, up from 600 s each. The nightly long runs failed in `engine-chaos` seed 200: its
  state had converged, but the five-peer mesh, a tenth of its pieces taking their connection down,
  kept reconnecting and never had an instant with nothing in flight. Of seeds 0 to 7999, nine failed
  so: eight not quiet within 600 s, before or after the recheck, and one whose content had
  converged by about 23 s but whose folders were not up to date at the 600 s instant, one syncing
  mid-reconnect. All nine pass at 1200 s, and a regression test runs them. This is the harness's
  budget, not an engine regression: the slow tail is the same before and after the week of engine
  changes that moved the scenario's random draws (21cdad4 to 287b972; over seeds 0 to 2999, 29
  seeds waited over 300 s for the recheck's quiet moment at both). A run still stops at its first
  quiet moment, so only slow seeds take longer.
- Engine: phase C's loops are bounded, so a call that kept reporting more work can no longer spin a
  handler for ever. `Engine::send` stops after 64 × (connections + 1) × (folders + 1) steps and
  counts an engine bug; the work it left (requests due, rounds owed, subtree pushes, statuses,
  pumps, `chunk_stored` notices and passes) is carried to a handler of its own after the send poll's
  delay, under a fresh bound (the delay doubling, up to a minute, while the carried work trips it
  again), so a connection that announced a request due once still sends it and its round completes
  without a reconnect. `Engine::pump` stops after its folders' held records and two for each reply
  being served, plus the chunk requests waiting, counts a bug and arms the connection's send poll,
  which serves the rest. No peer can reach either bound; only an engine bug trips one, and the
  simulator fails on any engine bug counted. Five mutants of the weekly mutation test that hung the
  engine's tests (`ChunkBook::refresh`, `send_next_sync`, `serve_page`, `serve_chunk` and
  `answer_not_found` made to report more work) now fail them instead; a test-only fault makes each
  loop spin.
- Fs: the inotify watch budget, the first part of watching the disk. Linux limits the watches all of
  one user's programs hold together (`fs.inotify.max_user_watches`) and the watchers they open
  (`max_user_instances`), and editors, IDEs and other sync programs draw on the same pool. Before a
  folder opens, `watch::usage` estimates what this user's other processes hold from the `inotify wd:`
  lines of their `/proc/<pid>/fdinfo`, counted as the bytes pass; a process or descriptor that cannot
  be read is counted as unknown, and one gone meanwhile (`ENOENT`, or `ESRCH` for a process that
  exited mid-read) as nothing, never a panic. `budget` gives the device, all its folders together
  (`Own`: the watches this process holds and whether it holds its watcher), at most half the watches
  the others leave free, and leaves max(min(8 192, half the limit), a tenth of the limit) free: a
  fixed minimum of 8 192 would leave nothing at a limit of 8 192, the default before Linux 5.11, so
  every folder would sync only on the timer. So a second folder gets only what the first left of
  that share, and a folder with very many directories, even one a writer filled on purpose, does not
  starve the person's editor while the estimate holds (threat-model §3.6). The device opens its
  watcher only while 8 more stay free beside it, so an editor started next can still watch; without
  one, the folder gets no watch. `choose` gives the watches to the root, then the shallowest
  directories, the most recently changed first at each depth, then by path, so the same folder
  always gets the same choice; the rest are scanned every 10 minutes, and the choice carries one
  `watch-limit` problem naming the setting to raise. `give_back` says how many watches to return
  when the kernel refuses one for a full pool (`ENOSPC`) while the device is inside its budget,
  because the estimate was low: enough, the last chosen first, that the headroom is free again,
  counting the others as holding at least what the device does not; those directories move to
  timed scans. Nothing raises a limit or changes a setting, and only counts are kept. The
  estimate's limits are stated in threat-model §3.10: it misses watchers with no watch, processes
  that may not be dumped and other PID namespaces, and counts a shared watcher descriptor once per
  descriptor; a low estimate of watchers is never corrected; and on Linux an unreadable limit means
  every directory is watched and the watcher opened until the watcher's fallback exists. All
  reading goes through a `Sys` trait; on Linux `System` reads `/proc` through `fs`'s `procfs.rs`,
  which Semgrep exempts from the disk rule and holds, by a new rule, to absolute paths under `/proc`
  (TM-4); elsewhere it knows no limit and every directory is watched. The watcher itself, and the
  daemon's and `doctor`'s use of the budget, come with the next changes; the watcher must keep the
  floor a refusal showed (the others hold at least the limit less what the device held) for later
  budgets, or the next budget grants the given-back watches again.
- Engine: the change brake's decisions (`brake`, new), not yet wired to a disk; `protocol.md` §4.7
  item 9 (new) states the rules and what they let through, and TM-35 follows. The deletion brake
  becomes one change brake: deletions and rewrites of files unchanged for an hour share one count,
  so ransomware or a runaway script is caught as a mass deletion is. Past the threshold only those
  changes are held, on the folder's brake list, and the rest of the folder keeps syncing, where
  TM-35 had the whole folder pause; the marker gone, the path unmounted or the folder empty still
  pause it. Each change is decided as of its own settle instant, so a device that sleeps through the
  settle time still brakes a mass event when it wakes, and a change always counts itself. Files this
  device made within the hour, and folders of fewer than 10 files, are exempt; a renamed or copied
  file keeps its original's times, so renaming first does not dodge the count. The scanner, the
  watcher, the store's copy of the list, the notices and the commands come next.
  - Tests: the threshold's bounds (9 and 10 files, 4 994 to 5 001) and off; a trickle at the
    threshold and one a nanosecond faster; a mass deletion polled after two hours' sleep; a late
    poll counting only what was found before each change settled; a path found again as its count
    expires or while it settles; the exemptions; a path counted again only after its window;
    confirm, undo and a quiet leave; no path in `Debug`; and property tests against a model of the
    window, polled at random late times, and of any sequence of findings, withdrawals, polls,
    confirms and undos at repeated paths.
- `net`: the node reads the device's interfaces and tells admission their prefixes (TM-22's
  residual (b)). Nothing called `set_link_prefixes`, so a home network's devices on global IPv6
  addresses shared one /64's 4 pending slots. A new `interfaces` module reads the interfaces through
  a trait (the system's with `if-addrs`, now a direct dependency: 69 more unsafe expressions in
  `net`'s geiger count), keeps the beacon interfaces of `protocol.md` §3.7 and their prefixes (at
  most 256, which admission also enforces), and says which interfaces came up, changed address or
  went down. `node::Behaviour::follow_interfaces` sets the prefixes from a reading; a failed reading
  keeps the last. A prefix now keeps only its network's bits. Still open, each to close before
  beacons or mDNS go out: Windows adapters count as no beacon interface, since `if-addrs` does not
  give the adapter type and a Wintun VPN adapter would pass for a LAN; elsewhere every link is taken
  to multicast, cellular ones included; a link that goes down and up between two readings is not
  seen; and nothing calls `follow_interfaces` yet.
- `net`: yamux's window on TCP is fixed at 256 KiB a stream (TM-22's residual (c)). `libp2p-yamux` left
  yamux's connection window at its 1 GiB ceiling and let each stream's window auto-tune from the round
  trip yamux measures with its pings, so a peer that answered them late could grow what it may send
  unread toward that ceiling. `net` now runs yamux 0.14 through an adapter of its own (`muxer`, the
  same glue as `libp2p-yamux` 0.48, adapted from it under its MIT notice) that sets the connection
  window to the stream count times 256 KiB, which leaves no room for any stream's window to grow, and
  so carries at most about 256 KiB a stream each round trip; `libp2p-yamux` leaves the graph. Still open: yamux
  keeps each frame as an allocation of its own, so unread one-byte frames hold about 64 times their
  bytes, 16 MiB a stream.
- `net`: inbound connections are admitted by source (TM-22's residuals (b) and (i)). One source could
  hold all 32 pending slots with connections that never finish their handshake, locking every
  inbound peer out, and could hold every established inbound slot with fresh identities. A new
  admission behaviour counts inbound connections by source: at most 4 pending and 4 established from
  one source, and at most 8 pending from one address class over one transport (QUIC or TCP). The LAN
  class is what is on-link (`protocol.md` §3.7: inside a prefix, at most /16 or /64, of an address
  one of the device's beacon interfaces holds, which the node is told through `set_link_prefixes`), plus
  loopback, the private ranges and link-local; there a source is the exact address, so that a home
  network's devices on global IPv6 addresses in one /64 are each their own source. Beyond the LAN a
  source is the address, an IPv6 address by its /64. An inbound address that is not IP over TCP or
  UDP is refused. Still open: sources are cheap (one LAN host can claim many addresses, an IPv6 host
  holds a /56 or /48), so a few hosts still fill a budget; QUIC sources are not validated until `net`
  sends Retry ((a)), so a host on the link, or one beyond it whose forged packets reach the device,
  can forge Initials from a LAN peer's address (an on-link global IPv6 one, say) and lock that peer
  out of QUIC, or from 8 such addresses and fill the LAN's QUIC budget; nothing yet tells the node
  its beacon interfaces' prefixes; and connections whose peer
  has proved no folder key have no budget of their own.
- Tests: test names that carried review-round labels now say what the case is, and the cleanups golden vector's `r1_b1` key is `cleanup_group_because_held`.
- Engine: every write is cut by the folder's keyed chunker (`keys.md` §3.2, `ChunkKeys::chunker`) in
  place of fixed-size chunks, so every key holder cuts identical content into identical chunks, and an
  insertion near a file's start changes only its first chunk instead of every chunk after it. Chunks
  are 512 KiB to `MAX_CHUNK_PLAINTEXT`; a file of more than `MAX_CHUNKS` of them is refused as before,
  counted as it is cut, which stops at the first chunk too many. Each open folder of the write or read
  tier keeps one chunker, built from its chunk keys when it opens, so a write builds no tables.
  `EngineConfig::chunk_size`,
  `DEFAULT_CHUNK_SIZE` and `ConfigError::ChunkSize` are gone: no device may cut by another rule. The
  engine's own unit tests still cut 1 KiB chunks, through a setting compiled only into them, since
  many need files of dozens of chunks; the simulator and every other build cut with the chunker.
  - Simulator: the default workload's larger file is given by its length: 4 MiB 64 KiB (`BIG_FILE`, more
    than the longest chunk, so two chunks or more under any key) in `engine-clean`, `engine-reconnect`
    (2 % of pieces dropped, each drop followed by a reconnect after 2 to 5 s), `engine-cross-reorder`,
    `engine-crash` and `engine-sealed-relay`, so that multi-chunk files cross faults, reordering, a
    crash and a sealed relay; 56 KiB elsewhere (`SMALL_FILE`, the same bytes as before, now one chunk).
    `engine-drops`, `engine-drops-stress` and `engine-chaos` drop a tenth or a fifth of the network's 64
    KiB pieces, and a chunk of 512 KiB or more spans eight pieces or more, so more than half its
    transfers fail: with a 3.5 MiB file, neither `engine-drops` nor `engine-chaos` converged within 600
    s on seeds 0 to 4. The other scenarios keep the small file for memory: every peer holds every
    writer's file, and with the larger file in all of them the converge tests under `cargo test`, as
    cargo-mutants runs them with each process capped at 6 GiB, peaked at 9.0 GiB on 16 threads, against
    4.0 GiB with these five. The adversary tests write the larger file too, so that a member with one
    request in flight still has hashes to ask a silent adversary for. A test checks that every writer's
    larger file and the 12 MiB pacing file cut into several chunks.
  - Tests: identical content cuts identically under one folder key at the write and read tiers; another
    folder key shares no cut but the end; chunks stay within 512 KiB and `MAX_CHUNK_PLAINTEXT`, a run of
    one byte value cutting at the longest; an 8-byte insertion near the start of 24 MiB changes only the
    first chunk; `MAX_CHUNKS` pieces are kept and one more is refused, cutting no further; a write of
    6 MiB reaches a peer as the chunks the chunker cuts; a folder's one chunker cuts alike again after a
    stream it left unfinished.
- Engine: tests for seven of the engine's mutants that its tests missed, and one they hung on. A
  storage read error while serving forgets the blob as stored until it is read again; a reset whose
  epoch draw fails to commit claims no redraw; `Issues::overflow_total` sums the classes' overflows;
  `ChunkBook::any_lacking` is false when every lacking hash waits elsewhere; the `Debug` output of an
  engine, a folder and a file view names their fields. A patience deadline past the clock's end now
  fails its test at once instead of waiting the clock out. Five mutants still hang the tests: each
  makes a call in the engine's phase C loop report more work forever (`ChunkBook::refresh`,
  `send_next_sync`, `serve_page`, `serve_chunk`, `answer_not_found`), a spin no test can stop without
  a bound in the loop itself.
- Fs: the scanner, the first part of scanning the disk. `scan` walks a folder beneath its root
  through the resolver and reads only stats: each directory is reached from the root again
  (`Root::dir`, new, which refuses a link, a mount point, another folder's root or the hidden
  directory at the last component as on the way; `Root::top` gives the root's own listing), so a
  scan holds one listing open however deep or wide the tree, and each name is examined without
  following it. It returns every file and directory with its stat (kind, file ID, size, times,
  mode, links), and every name it left alone with the reason: the folder's ignore rules (a trait,
  which the ignore-file work fills), a symbolic link, a FIFO, socket or device, a mount point,
  another folder's root, a name the device cannot store, two names that read as one, a name kept in
  a Unicode form it cannot be reached by, a name gone while the scan ran, or what could not be read.
  A path is gone only when `Scan::absent` says so: never when it, or a directory above it, was left
  alone or listed in part, so that an unreadable directory, a link or a mount point is never read as
  everything beneath it deleted. On a file system that keeps Unicode forms apart (exFAT, SMB or NFS
  on macOS), macOS's policy reads a decomposed name in NFC, by which the file cannot be reached: a
  lone one is skipped, and two forms of one name are a collision, neither standing for the other.
  On Linux a decomposed name is refused, since its NFC form names another file, but its NFC path
  is held unknown: a synced `é.txt` renamed to its decomposed form is not read as deleted, nor is
  what a directory of that name holds.
  A scan is not a snapshot: a name listed and then gone before it is examined, or a directory gone
  before it is listed, was renamed as often as removed, so it is skipped, not absent, until the next
  scan. A name made after its directory was listed is not seen, and a look at the path afterwards
  does not settle it: a file moved during the scan from a directory not yet listed into one already
  listed reads as absent at both its old and its new path, and a fresh look at the old path agrees.
  So one scan never decides a deletion; it needs two consecutive scans that agree. A directory is
  found with the stat of the directory listed (`Dir::entry`, new), not of what its name led to when
  its parent was listed. The hidden directory is checked as each directory is opened and once more
  at the end, so a scan during which it was removed or replaced fails with `RootChanged`, and one
  whose last check the system refuses fails with that error. `change` decides from two stats
  whether a file must be read again: a new kind, file ID or mode, or for a file a new size or
  modification time; a new change time or link count alone keeps the stat and reads nothing, as
  does a directory's size or modification time.
  Hashing, the scan state and observations in the engine come with the next changes, and with them
  the rule for a file with other hard links (perhaps outside the folder; `Entry::nlink` says so; it
  is read today) and the notice for an overlayfs or btrfs subvolume root, whose directories read
  as other file systems.
  - Tests: the scan's tests on real directories, which use the resolver tests' Unix-only scratch
    directory, are in their own module, built on Unix only, so that the crate's tests build on Windows
    again; the tests of `change` and of what a scan records still run everywhere. The Linux-only
    mount-point test's helper is imported on Linux and Android only, so that macOS builds the tests
    without an unused import.
- Dependencies, CI: the weekly stay-current refresh of 2026-12-09: every pin at its newest release
  published on or before 2026-12-02, younger ones held back; the one younger release in the lockfiles is
  `serde_json` 1.0.157, taken earlier as a security fix (below). It takes what Dependabot's #25 and #32
  to #38 proposed.
  - `blake3` 1.8.7 to 1.8.9 (2026-12-01): its AVX2 and AVX-512 assembly loaded 32 or 64 bytes where 16
    were meant and so read past the input. This was reachable: `licketysync-keys` hashes inputs of
    several chunks, which on x86_64 with AVX2 or AVX-512 runs that code, and a read past the end of a
    buffer that ends at a page boundary can crash the process; the hashes were never wrong.
  - `rusqlite` 0.41.1 to 0.43.0 (2026-11-15), for the daemon's store. 0.42 and 0.43 fix a
    use-after-free: when `sqlite3_set_clientdata` failed (out of memory) while a busy handler was set,
    SQLite freed the boxed callback, which stayed installed. Not reachable here: the store calls only
    `busy_timeout`, which passes no callback (the failure needs `busy_handler(Some(..))`); the other
    use-after-free and leak fixes are in features not built here (session, vtab, functions, column
    metadata). `prepare` and `prepare_cached` now refuse empty or comment-only SQL with `Error::Empty`;
    the store never prepares any, so it needs no change, and its tests pass as they were. The bundled
    SQLite does not move: `libsqlite3-sys` 0.40.0 bundles the same 3.54.1 amalgamation, bindings and
    build script as 0.39.1, byte for byte. No CVE on sqlite.org's list is fixed after 3.54.1; 3.55.0
    (2026-12-07) is in no `libsqlite3-sys` release yet.
  - `serde`, `serde_core` and `serde_derive` 1.0.229 to 1.0.228: 1.0.229 is yanked (its move to `syn` 3
    broke cargo's fallback resolver on older compilers, serde-rs/serde#3088), which `deny.toml` denies,
    and 1.0.230 is a day old. `serde_derive` builds on `syn` 2 again, already in the graph.
  - `rustls` 0.23.47 (2026-12-02), and `net`'s floor with it: its fixes are not in effect here. A write
    past a cipher suite's confidentiality limit now fails instead of being dropped, in TLS 1.2 only,
    which is not built; the refusal of a QUIC handshake message split across packet-number spaces is
    only in the new `read_hs_in_space`, and `quinn-proto` 0.11.19 calls the deprecated `read_hs`. A QUIC
    server's provider must now include TLS13_AES_128_GCM_SHA256, which the suite list keeps (`suites.md`
    2.6).
  - Other fixes in the lockfiles: `bumpalo` 3.20.4 (GHSA-j7wg-xg3h-2pr6, zero-sized allocations from
    several threads raced; beneath `wasm-bindgen`'s macro, which only wasm32 builds compile), `arrayvec`
    0.7.9 (undefined behaviour in `IntoIter::as_slice`), `rustls-pki-types` 1.16.0, `rustls-webpki`
    0.103.17, `aws-lc-rs` 1.19.0 and `aws-lc-sys` 0.47.0 (AWS-LC 5.11.0 to 5.12.0), `zeroize` 1.9.2
    (clears with a plain fill and an inline-asm barrier on x86, x86_64, arm, aarch64, arm64ec, riscv,
    loongarch64 and s390x, with volatile writes elsewhere, wasm32 included), `sha2` 0.11.3, `const-oid`
    0.10.3, `prost` 0.14.6 (its derive checks a map field's wire type), `ctutils` 0.4.8, `pin-project`
    1.2.0 (a soundness fix in its `Drop` check), `hashbrown` 0.17.2, `futures-lite` 2.7.0 and the rest
    of `cargo update`'s moves in `Cargo.lock`; `fuzz/Cargo.lock` and the browser test crate's lockfile
    move alike. New in the graph: `utf_types` 1.0.0 (beneath `utf8_iter` 1.1.0, beneath `idna`), and
    `constant_time_eq` 0.6.2 for 0.4.2, whose build script builds on `rustversion`, already in
    `Cargo.lock` and new in `fuzz/Cargo.lock`; `itertools` 0.15.0 replaces 0.14.0.
  - Held back as younger than 7 days, none fixing a critical or high vulnerability: `block-buffer`
    0.12.2, `cc` 1.13.0, `ctutils` 0.4.9, `find-msvc-tools` 0.1.17, `getrandom` 0.4.4, `hashlink`
    0.12.3, `hybrid-array` 0.4.16, `memchr` 2.8.4, `polling` 3.12.0, `rand` 0.10.5, `rcgen` 0.14.11 and
    0.14.12, `rustc-hash` 2.1.4, `rustls` 0.23.48, `schannel` 0.1.31 and `serde` 1.0.230. Every libp2p
    crate is at its newest release. Held by others: in `Cargo.lock`, `wasm-bindgen` 0.2.108 with its
    macro and shared crates, `wasm-bindgen-futures` 0.4.58, `js-sys` and `web-sys` 0.3.85, by
    `libp2p-swarm`'s `wasm-bindgen-futures = "=0.4.58"` on wasm targets; in the browser test crate,
    `minicov` 0.3.9, by `wasm-bindgen-test`'s `=0.3.8`; `idna_adapter` stays on its 1.0 line. Held by
    choice: the browser test crate's `wasm-bindgen` 0.2.130, `wasm-bindgen-futures` 0.4.80,
    `wasm-bindgen-test` 0.3.80, `js-sys` and `web-sys` 0.3.107 qualify, but one wasm build holds one
    `wasm-bindgen` (`CONTRIBUTING.md`), so they move with `WASM_BINDGEN_CLI` and the vendored
    `libp2p-webtransport-websys` (`vendor/README.md`). No manifest requirement has a newer major release
    but the browser test crate's `getrandom =0.3.4`, which is 0.3's newest.
  - Rust 1.99.1 to 1.100.1 (2026-11-27) and `nightly-2026-10-27` to `nightly-2026-12-02` (miri and
    rust-src present); clippy and the tests pass on them unchanged.
  - Tools: cargo-nextest 0.9.152, cargo-llvm-cov 0.9.2, cargo-deny 0.22.2, cargo-audit 0.23.0,
    cargo-machete 0.10.1, cargo-auditable 0.7.8, cargo-cyclonedx 0.5.10, cargo-semver-checks 0.52.0,
    typos 1.53.0, semgrep 1.188.0 and its image digest, and Chrome for Testing 158.0.8127.107 (the Linux
    Stable of 2026-12-01) with its zips' SHA-256 and size. cargo-deny 0.22 narrowed unmaintained
    advisories to the workspace's direct dependencies, so `deny.toml` sets them back to `all` (`paste`,
    deep in the graph, is still reported and its ignore still applies); unsound advisories are set to
    `all` too, wider than their default, always the workspace's direct dependencies, so an unsound crate
    anywhere in the graph now fails the check (TM-8). Held back: cargo-vet 0.10.4, cargo-llvm-cov 0.9.3
    and 0.9.4, cargo-deny 0.22.3 (too young; 0.10.4's fix, git credentials kept out of debug logs, does
    not reach the gate).
  - Actions: ossf/scorecard-action v2.6.0, github/codeql-action v4.39.5, taiki-e/install-action v2.90.12
    (its manifests list every tool version installed here). Unchanged, each the newest that qualifies:
    checkout, upload-artifact, download-artifact, attest-build-provenance, codecov-action, rust-cache,
    rust-toolchain `v1`, clusterfuzzlite `v1`, gitleaks 8.30.1, the Codecov CLI 11.3.2, cargo-udeps,
    cargo-mutants, cargo-fuzz, cargo-careful, cargo-geiger, the Android NDK and Xcode.
  - `suites.md`: the Checked column of `blake3`, `zeroize`, `rustls` and `aws-lc-rs` moves to the
    versions read here.
  - cargo-vet: in both stores every exemption moves with its crate, its note saying what the diff holds;
    crates the imported audits covered at the old version get delta audits of the diff, and `utf_types`
    an exemption.
  - cargo-geiger: `rustversion` writes `version.expr`, a struct literal of the compiler's version that
    it compiles in with `include!`; `ci/geiger.sh` now accepts a generated `.expr` file the baseline
    names, as it does a `.rs` one, with tests, and the baseline names this one. The counts rise with the
    moved crates: every crate beneath `licketysync-keys` by 27 unsafe expressions and one method, the
    daemon by 26 and one, net by 59 and six.
- Dependencies: the nightly audit failed on two `serde_json` advisories, both fixed in 1.0.157. RUSTSEC-2026-0649: a `RawValue` deserialized from a `Map<String, Value>` was not checked, so it could hold more than one JSON value (commas, newlines) and change the JSON it is later written into. RUSTSEC-2026-0650: a `Value` parsed from input that uses the `"$serde_json::private::RawValue"` key could nest past the depth limit of 128 and overflow the stack. Neither was reachable: `serde_json` is only a dev-dependency here (of `licketysync-keys`, `-protocol`, `-index` and `-net`, whose tests read the committed vector files) and, in the browser test crate, beneath `wasm-bindgen-test`, so nothing shipped builds it, and no build turns on its `raw_value` feature, which both flaws need. `serde_json` moves from 1.0.154 to 1.0.157 in `Cargo.lock` and the browser test crate's lockfile (`fuzz/Cargo.lock` has none); no other version moves, and cargo's resolution builds that lockfile's `data-encoding-macro-internal` 0.1.19, which takes `syn` 1 to 3, on `syn` 2.0.119 instead of 3.0.9, as `Cargo.lock` already does. cargo-vet: the exemptions move to 1.0.157 in both stores, and the root store's note records the diff; the browser store's `syn` notes follow the moved edge, and the `snow` and `inout` notes are reworded where they misled (`snow` wipes no key material in any build; `inout` 0.2.6 came alongside the `snow` fix, not in it). `gates/phase-0.md` names `deny.toml`'s `aes` entry instead of a line number that had moved. cargo-deny and the cargo-geiger baseline are unchanged (cargo-geiger counts normal dependencies only).
- Dependencies: the nightly audit failed on RUSTSEC-2026-0626: when a `snow` 0.10.0 `HandshakeState`'s `read_message` or `write_message` fails, it rolls back the handshake hash and chaining key but not the cipher's key and nonce, so a tampered, unauthenticated message can stall a handshake that is retried, and a retried `write_message` can reuse a key and nonce, which can expose part of an encrypted static key. Fixed in 0.10.2; `snow` moves to 0.10.3, which also makes `Builder` refuse a local private, fixed ephemeral or remote public key of the wrong length and keeps a P-256 remote static key whole in transport mode. Not reachable here: `snow` is only beneath `libp2p-noise` (net's `webtransport` feature, off by default, and the browser test crate), which gives up the handshake, and its `HandshakeState`, at the first error; it gives `Builder` no remote static key and always its 32-byte `SecretKey` as the local private key, and does not use P-256. 0.10.3 moves to the newer generation of the RustCrypto crates: `aes-gcm` 0.11.1, `blake2` 0.11.0, `ctr` 0.10.1, `ghash` 0.6.0 and `polyval` 0.7.3 replace their older versions, and `snow` takes `chacha20poly1305`, `sha2`, `curve25519-dalek` and `getrandom` at the versions `licketysync-keys` and the libp2p crates already lock; 18 older versions leave `Cargo.lock`, and the browser test crate's lockfile, `curve25519-dalek` 4.1.3 among them; that lockfile gains core's `aead` 0.6.1, `aes` 0.9.4, `chacha20poly1305` 0.11.0, `cipher` 0.5.2, `cpubits` 0.1.1, `inout` 0.2.6, `poly1305` 0.9.1 and `universal-hash` 0.6.1. `inout` moves from 0.2.5 to 0.2.6 in `Cargo.lock` and `fuzz/Cargo.lock` (the browser test crate's lockfile had only 0.1.4, among the 18 that leave), for its fix of a Stacked and Tree Borrows violation in `InOutBufReserved` (GHSA-2943-gp7x-qg39), which was not reachable: nothing built here calls `split_reserved`, and `into_padded_blocks` is compiled only with `inout`'s `block-padding` feature, which no build here can turn on, since no lockfile holds the `block-padding` crate it needs; its unsafe block in `split_reserved` now reads the buffer's pointer fields, so every cargo-geiger line that builds it counts five more unsafe expressions. With 4.1.3 go RUSTSEC-2026-0620's ignore (`.cargo/audit.toml`, removed, and `deny.toml`) and `ci/check-curve25519.sh` and its tests, which guarded that ignore; CI's audit of `fuzz/Cargo.lock` stays. On native targets `snow` now builds on `ring` alone: its `ring-resolver` feature no longer turns on `std`, which compiled `blake2`, `sha2` 0.10 and `getrandom` 0.3 beneath it there, unused. `deny.toml`'s `ctutils` entry admits `aes-gcm`, which now compares its tag with it. Also `pin-project-lite` 0.2.17 to 0.2.19: every release from 0.2.7 to 0.2.18 is yanked (its macro accepted a `PinnedDrop` together with `project_replace`, which breaks the drop guarantee, and a handwritten `Drop` beside a `PinnedDrop` that cfg turns off), so 0.2.19 is the only release `tokio`'s `^0.2.11` can take, and `deny.toml` denies yanked crates; net's cargo-geiger line rises by one unsafe impl and one unsafe trait, 0.2.19's new marker trait `GeneratedDrop` and its impl for `()`. cargo-vet: in both stores the new versions are exempted and the old ones' exemptions go; the root store's notes for `snow`, `pin-project-lite` and `inout` record their diffs, and the notes of the crates `snow` now shares with `licketysync-keys` name its use of them.
- Dependencies: the nightly audit failed on RUSTSEC-2026-0620: `curve25519-dalek`'s AVX-512 backend can compute a wrong scalar multiplication of an attacker-chosen point, on x86_64 only; 5.1.0 fixes it, no 4.x release does. 5.0.0, beneath `ed25519-dalek` and `x25519-dalek`, selects that backend only when built with its `avx512` cfg or the `avx512ifma` and `avx512vl` target features, and no build here is; it moves to 5.1.0 in all three lockfiles anyway. 4.1.3, beneath `snow` 0.10.0, was built for wasm32 only, where it has no such backend, and leaves with `snow` 0.10.3 (above). CI's deps job now audits `fuzz/Cargo.lock` too. cargo-vet: the 5.0.0 exemptions move to 5.1.0; the root store's note records the diff.
- Dependencies: cargo-vet's exemption for `form_urlencoded` 1.2.3 is replaced by a recorded delta audit from 1.2.2, `safe-to-deploy`, in both stores: the only code change makes `Serializer::for_suffix` clamp an out-of-range start position to the target's length instead of panicking.
- Dependencies: the nightly audit failed on RUSTSEC-2026-0592 (`url` 2.5.8 and earlier: stack overflow in `Url::origin()` on nested `blob:` URLs; fixed in 2.5.9). `url` is beneath `multiaddr`, beneath `libp2p-core`, and so beneath every libp2p crate in `licketysync-net`. No built code calls `Url::origin` or `url::quirks::origin`, and the daemon does not parse `blob:` URLs, so the flaw was not reachable; updated to `url` 2.5.9 (with `form_urlencoded` 1.2.3, which it requires) all the same, so that the audit is clean. cargo-vet: the `url` exemption moves to 2.5.9 (in `browser-tests/webtransport` too, whose lockfile is audited separately) and `form_urlencoded` 1.2.3, which the imported audits do not yet cover, gets one.
- Protocol: a chunk could wait about 30 s while a connected peer that held it sat idle. A hash a
  refusal frees is kept for the next connection in line whose pass waits (`protocol.md` §4.6,
  "Several connections"), and that connection's freed-hash trigger shared the one `STATUS_INTERVAL`
  window of its Status and round triggers, which its peer's own Statuses keep spent while chunks are
  being stored; so the hand-off waited out the window, up to the 31 s hold, even when the next
  connection in line held the chunk and could have asked at once. In `engine-partition`, P and Q
  reached the last disk at up to 62.25 s, in 697 of seeds 0 to 1 999 past 45 s. The freed-hash
  trigger now has a window of its own: it is acted on at most once per `STATUS_INTERVAL` there, or,
  while that is spent, in the first, the only one Status and round triggers use; a trigger
  that comes while every window it may use is spent waits for the first of them to end. A kept hash
  is asked within about a second unless both windows were spent, which the hold still covers. P and
  Q now reach every disk by 33.5 s in every seed of 0 to 11 999 (mean 31.7 s, was 42.6 s). The
  cost, stated in TM-22: a third party can restart a waiting peer's pass twice per
  `STATUS_INTERVAL` instead of once; a key holder that lets one held request go every 1, 2 or 5 s
  makes an honest peer that lacks 200 chunks receive 1 592 requests in 120 s, against 796 before
  (and, at one a second, 23 937 with a freed hash acted on outside any window, the option not
  taken). TM-22's delay bound is unchanged: a third party that spends both windows still meets the
  hold, which `one_peer_that_spends_both_of_the_holders_trigger_windows_with_decoys_never_keeps_a_chunk`
  shows (two decoys 5 to 25 s apart before the chunk; never fetched without the hold). No wire change;
  one more time per folder per connection. Regression tests
  `a_chunk_kept_for_a_peer_whose_status_spent_the_window_starts_its_pass_1_s_after_the_refusal`
  (protocol), `a_chunk_kept_for_a_waiting_peer_whose_status_spent_its_window_is_asked_within_a_second`
  (engine) and `a_chunk_kept_for_a_waiting_connection_reaches_every_disk_by_35_s` (simulator, seeds
  12, 29, 60, 77 and 91, at 61.5 to 62.25 s before); the bound is kept by a property test,
  `a_waiting_pass_restarts_at_most_twice_per_status_interval`, over any sequence of Statuses,
  rounds, freed hashes and refusals, and by
  `a_peer_that_lets_requests_go_restarts_a_waiting_peers_pass_at_most_twice_per_status_interval`.
  `a_chunk_kept_for_a_waiting_peer_that_asks_late_counts_its_patience_from_when_it_was_kept` now
  spends both of the waiting peer's windows to make its ask late: the Status spends the first
  window, then x's own trigger the freed one.
- Comments only: code, test and config comments no longer cite rulings, review rounds, owner answers, decision dates or the spec labels PUSH-1 and PUSH-2; each says the spec section, the TM number or the reason instead. The mutants notice says the backlog is cleared in phase 1, not at the end of phase 0, and a few test names and case labels say what the case is instead of naming a review item. `gates/phase-0.md` is a dated gate record and keeps its labels and dates.
- Index, engine: no change in behaviour. `Put::tombstone` and `Put::directory` replace the repeated
  tombstone literals, `plan_tree_delete` hands its tombstone paths and covered set to
  `tombstone_paths` and `covered_set`, and the engine's `changes` returns a named `Planned` instead
  of an unnamed triple.
- Index, engine: three mutants of the index that tests missed or hung on, and a store rule no test held.
  A tree delete is covered only by a later tree delete: one that arrives after a file at its own path
  whose vector covers its dot (a write-key holder can sign one) is held and drops what it covers
  beneath (`State::replacer`). A renumbering of the local sequence puts only the records whose number
  changed (`State::changes`). Making room for a note no longer loops until a removal succeeds: it
  picks the oldest notes first and removes those, so a removal that does nothing fails the bounds
  test instead of hanging it. The engine's `store::load` is tested to find a folder that holds only
  pending frees not to have existed (its frees kept), and one bad row of any other kind to have
  existed.
- Fs, tests: the `RACE_RAN` marker is compiled only where the race tests that print it are (Linux and Android); on macOS it was unused, and `-D warnings` failed the test build of `main`.
- Keys, spec: the keyed chunker. Where a file's chunks end is now decided by the construction of
  Truong, Merz, Scarlata, Günther and Paterson (CCS 2025, ePrint 2025/558, Theorem 4.5): a pair of
  tabulated Toeplitz hashes over GF(2)[x] mod x^64 + x^4 + x^3 + x + 1, under two secret tables,
  compresses the 64 bytes that end at a byte to 128 bits; AES-128 under the folder's chunk cut key
  encrypts them; and a chunk ends there when the first 20 bits are zero. Chunks are 512 KiB to
  `MAX_CHUNK_PLAINTEXT` (4 MiB), about 1.47 MiB on average, and only the bytes past a chunk's first
  512 KiB are evaluated. The keyed FastCDC gear table it replaces had no security argument: the
  paper and Alexeev, Percival and Zhang (ePrint 2025/532) recover such keys from the cuts of files an
  attacker knows or chose, and a sealed peer that can put files into a folder can find exact cuts by
  comparing cipher hashes, which strips Padmé's blur. Now the cuts are pseudorandom to anyone
  without the data key: by Theorem 4.5, one that asks for the cuts of q windows of its choice tells
  them from coins of bias 2^-20 with an advantage (its chance of guessing, less 1/2) of at most
  AES-128's and BLAKE3's advantages as PRFs plus q²·ε/(2·2^20) = q²·2^-149 for the pair of tables'
  ε = 2^-128, and by Theorem 4.3 a known file's chunk lengths then confirm only its approximate
  size and number of chunks, as long as its windows do not repeat. Identical 64-byte windows always
  decide alike, so repeated content cuts predictably and a lightly edited copy of a known file,
  whose cut windows stay, is recognisable by its chunk lengths with no chunk identical (`keys.md`
  §3.2, `suites.md` §2.7, TM-5, TM-14, TM-15).
  - `keys`: `chunker::Chunker`, from `ChunkKeys::chunker`. It is streaming: `next_cut` takes a
    stream's bytes in pieces of any size and says where the current chunk ends, `finish` gives the
    last chunk, `chunks` cuts a stream held in memory. It keeps the last 64 bytes in a state of
    about 10 KiB allocated once, rolls the digests, and encrypts 64 positions per AES call. The
    digests go to AES little-endian, as the processors that run it hold them: big-endian, the
    block's byte swap took about a third of the loop, since LLVM built the block in an SSE
    register and baseline x86-64 has no byte shuffle (ten SSE2 instructions where SSSE3's PSHUFB
    is one). AES is the `aes` crate's encrypt-only `Aes128Enc`, so no decryption round keys are
    made. The bounds' fields are private, so every chunker's bounds keep each window inside its
    chunk: the spec's are checked when the crate builds, a test's by their constructor. The labels
    `data/chunk-table-key` and `data/chunk-cut-key` replace `data/chunk-gear-key`; `GearTable`,
    `GEAR_ENTRIES` and `ChunkKeys::gear_table` are gone.
  - Every device of a folder cuts by this one rule, so identical files deduplicate across devices
    and a file read again finds the chunks its record names; a device without AES instructions runs
    the AES crate's constant-time bitsliced code. Measured on one core of an Intel i5-1145G7
    (`cargo run --release -p licketysync-keys --example chunker_speed`): 510 MB/s with AES-NI,
    26 MB/s on the bitsliced code; a Raspberry Pi 4 manages an estimated 4 to 5 MB/s.
  - No wire format or message bound changes: `MAX_CHUNK_PLAINTEXT` is the chunker's longest chunk.
    The engine still cuts fixed-size chunks and adopts the chunker with the disk layer.
  - Dependency (TM-8): `aes` 0.9.4 (RustCrypto, MIT or Apache-2.0; 2026-11-02, the newest release,
    which fixes 0.9.3's inlining regression), with `cpubits` 0.1.1 beneath it: AES-128 is the
    construction's PRF, and this is the RustCrypto crate beside the `chacha20poly1305` and `cipher`
    the workspace already builds on, with AES-NI, VAES, ARMv8 and constant-time software backends.
    `deny.toml` lets only `licketysync-keys` depend on it (and snow's unselected AES-GCM); cargo-vet
    exemptions for both; the cargo-geiger counts of `keys` and the crates above it rise by its
    intrinsics. Its MSRV is 1.89, so the workspace's `rust-version` moves from 1.88 to 1.89, and
    the daemon's own 1.89 (rusqlite 0.41's) gives way to the workspace's.
  - Tests: FIPS 197 C.1 and SP 800-38A F.1.1 through the chunker's AES calls, one block and batched;
    the irreducibility of `P` (Rabin's test); vectors (tables, the digests and ciphertexts of four
    windows, and the cuts of SplitMix64 output, of its prefixes at the bounds' edges, of zeros and
    under another folder's keys) computed by an independent implementation in the test and checked
    against the chunker, one of them a cut at a chunk's first evaluated position, `MIN - 1`;
    property tests with small bounds against that implementation, in pieces of any size, of rolling
    against direct digests, and of shift resistance; an insertion at the spec's bounds that changes
    only its own chunk; compile-time checks that the chunker's state and its cipher wipe themselves;
    and a fuzz target, `chunker`, whose streams are mostly short, since one of megabytes takes most
    of a second under the sanitizer.
  - Spec: `keys.md` §1.2, §1.3, §3.1, §3.2, §3.3, §9 and §10; `suites.md` §2, §2.4, §2.7, the `aes`
    row of §3.1 (with Windows on ARM's `+aes` target feature) and §4.4; `threat-model.md` TM-5,
    TM-14, TM-15, §3.2, §3.3, §3.7 and §5 (with the residual that the table loads, indexed by a
    file's bytes, show another user of the machine about their top six bits by cache timing; a
    polynomial hash by carry-less multiplication would not, but is slow where that instruction is
    missing); `protocol.md` §4.4 (what a sealed peer sees, and files of about 47 GiB in practice,
    16 GiB at worst) and §9.

- Gate and CI: the tests that race run many times in a row. Three races reached main past a gate
  that ran each test once (f427bca fixed them): the store's open race on Windows, which passed CI at
  aaa2d90 and failed it in run 43753618314; a child that one test spawned holding another test's
  open lock (6 of 150 runs of the nightly's `cargo careful test`); and the large crash test's kill
  (2 of 150). `ci/repeat-races.sh <runs>` runs the daemon store's tests and the fs resolver's
  symlink swap race (TM-4) that many times with no retries, stopping at the first failing run. Each
  run is `cargo test` of the crate's library tests, on threads of one process as `cargo test` and
  `cargo careful test` run them: only there does a child that one test spawns hold copies of
  another test's descriptors. A filter that selects no test where it must fails the script, so
  that a renamed test cannot drop out of the loop. `gate.sh` runs 50, after nextest, and is the only
  place that runs it; the script runs on Windows and macOS too, and CI's step there (10 runs) follows after a
  trial run on those systems, since the store's tests have never run threaded in one process
  there. On an 8-core machine a run takes 0.9 s for the store and 0.1 s for the fs race, and the
  two builds 11 s cold. On the store before f427bca's fix of the open lock
  (2f5fe15, and again with only that race left), 7 of 8 loops of 50 failed, each at
  `openers_at_once_are_not_all_refused_since_each_open_holds_the_open_lock` ("and let it go"),
  between runs 5 and 32; on today's store 4 of 4 passed. nextest's own `--stress-count 50`, one
  process per test, passed every iteration on the old store. Tested by `ci/test-repeat-races.sh`,
  on a stand-in cargo, in the gate and CI's ci-scripts job.
- Gate and CI: the engine scenarios over seeds 0 to 39, not only 0 to 4. After 0747475,
  `engine-partition` failed seeds 20, then 29, of the nightly long runs while every gate passed,
  since the gate ran seeds 0 to 4 (73a0240 fixed the scenario). `ci/engine-seeds.sh` runs
  `crates/engine/tests/converge.rs` with `LICKETYSYNC_ENGINE_SEEDS=40` in the test profile, debug
  assertions on, and reports every failing scenario and seed; `gate.sh` runs it after nextest, and
  CI's Linux test job after its nextest. On an 8-core machine it takes 140 s warm and 56 s more to
  build cold. Under the coverage loop the same 40 seeds took 382 s instead of 76, and in release
  112 s with debug assertions off. With 73a0240's scenario timing and its pinned seeds reverted,
  seeds 0 to 4 pass and the script fails `engine-partition` at seeds 29 and 34 ("1 writes refused,
  not 0"), as the nightly did. Tested by `ci/test-engine-seeds.sh`, on a stand-in cargo, which also
  fails when `converge.rs` no longer reads the variable the script sets.
- Daemon: on Windows, an open of the store failed with "Access is denied" when it met the store's
  log as another opener's SQLite was removing it
  (`openers_of_a_fresh_path_at_once_each_open_it_or_are_refused`, on Windows CI). Windows keeps the
  name of a file being removed, and refuses every open of it as access denied
  (`STATUS_DELETE_PENDING`), until its last handle closes. An opener looks at the `-wal` soon after
  it takes the open lock, just as the opener before it, having let the lock go, closes its store,
  and SQLite removes the `-wal` with `DeleteFileW`; a store whose log is empty closes in
  microseconds, so the two often meet. A look or open of one of the store's files refused as access
  denied is now tried again after a wait, 1 ms doubling, at most 10 times (1023 ms; SQLite's Windows
  code waits up to 1.4 s on the same refusal): a name gone by then is not there, as one removed is,
  and a refusal that outlasts the waits, as a real permission error does, fails the open as before.
  The same covers a removal that stays pending while another program holds the file open, where
  Windows removes a file only when its last handle closes (FAT and exFAT, for one). Regression
  tests, Windows only: `a_log_whose_removal_is_pending_as_it_is_opened_does_not_fail_the_open` and
  `a_log_refused_as_access_denied_past_every_wait_fails_the_open`. Each puts the log in that state
  for real (a handle opened with `FILE_FLAG_DELETE_ON_CLOSE` and closed while another stays open)
  and acts in place of the waits through a hook only tests have.
- Spec: `protocol.md` §9's plain-words account of what LAN discovery shows still said that anyone
  on the network sees how many folders a device announces and how far its clock is off. Since the
  beacon of `keys.md` §2.2 it carries no clock and shows the number of folders only to within a
  bucket (up to 4, 8, 16, 32 or 64), and only someone who knows a folder's ID can read the
  announcer's clock to the minute, as `keys.md` §2.2 and `threat-model.md` §5 say; §9 now agrees.
- Spec: the four specs say what is true, not who decided it or when, as the project's rule for
  specs asks. Gone: the dated version and status headers (now "Version 2." and "Status: draft."),
  the "What changed on …" paragraphs (this file and git keep that history), the owner's decisions
  and quoted answers, the coordinator's rulings and their labels (R-K1 to R-K6, S-1 to S-4, PUSH-1,
  PUSH-2, DUP and the rest), "the spec author's choice, for the owner's review", the "(decision)"
  markers and the trail of reviews and research. No rule changes. Where a removed phrase carried a
  rule or its reason, the sentence now states it plainly: microseconds, since a minute does not
  tell apart versions made in several places nearly at once; a punch-only circuit, so that no device
  is used as a relay without its person's consent; and, kept from a deleted paragraph, that nothing
  has been released, so a `reserved` marker is only a reading aid. `protocol.md` §8's test cases
  PUSH-1 and PUSH-2 are now "the empty push" and "a push during a round". Dates that say when an
  outside source was read, checked or measured stay, since without them the claim would read as
  timeless.
- Docs: the README's crate table gives each crate a line or two (the detail is in each crate's own
  documentation and the specs), and adds the fs crate and the daemon's SQLite store, which it
  called a placeholder; its status puts the deletion brake and the Trash can archive in phase 1, as
  the plan does, where it had the archive in phase 5 and the brake unplaced. The engine's crate
  documentation says the same. CONTRIBUTING said reviewers are named in this file; they are named
  in the commit message only, as is the security-reviewer pass; and it now lists the gate's build
  of every fuzz target. The index's `MemoryStore` is described as the tests' and fuzz targets'
  store (the engine persists through its runtime's storage, and the simulator never used it), and
  the index crate's description no longer waits for SQLite. Comments and docs no longer say who
  approved the `idna_adapter` exception or when, nor date the stay-current rule.
- Net: tighter transport limits, the first step on TM-22's residuals (b), (c), (h) and the new (i).
  A connection takes at most 4 streams at once (was 16) and 4 in negotiation (was 8), on QUIC and on
  TCP's yamux; a stream's negotiation ends after 5 s (was `libp2p-swarm`'s 10 s default, now
  `Limits::negotiation_timeout`, at most the idle timeout) and a connection's handshake after 5 s
  (was 10 s), on QUIC and TCP; and a node holds at most 48 established connections in all and 48
  outbound (was 128 each), of which at most 32 inbound (was 128), so that strangers who fill every
  inbound slot leave 16 for its own dials (`Limits::check` now requires fewer inbound than in all).
  The protocol runs one stream per connection and nothing else in `net` opens one (no identify or
  ping; the limit behaviours run no protocol; QUIC's keep-alive and yamux's pings are frames), so two
  streams are in use when each side opens one; on yamux one past the limit, opened by either side,
  ends the connection. With 4 streams a QUIC connection whose one-byte frames each end a 64 KiB read
  keeps 498 MiB alive in its streams, measured, where 16 kept about 2 GiB, and its CRYPTO stream
  about 125 MiB more, by reading quinn-proto, so about 625 MiB a connection; on TCP no stream waits
  unaccepted, but a stream in negotiation whose dialer never reads the answers still holds one-byte
  frames until the timeout: 16 MiB at yamux's starting window, more where the dialer grew the window
  first, so bounded today only by its send rate until yamux's window is fixed; a stalled stream's
  hold, renewed at once, and a stalled handshake's lockout of the pending slots are halved, not
  ended. The WebTransport listener (feature `webtransport`, off by default) shares the stream limit:
  4 bidirectional and 4 unidirectional streams.
  - The node's behaviour is written out instead of derived. The derive runs every behaviour's
    handler beside the others and gives an inbound stream the longest of their negotiation
    timeouts, and the limit behaviours' handlers, which run no protocol, carry `libp2p-swarm`'s
    10 s, so the sync handler's 5 s would have held only for outbound streams. A connection's one
    handler is now the sync behaviour's. `libp2p-swarm`'s `macros` feature goes with the derive, and
    with it `libp2p-swarm-derive`, whose supply-chain exemption goes too, and `heck`, which imported
    audits covered, leave the build.
  - Tests: `tests/stream_limits.rs` dials a node over raw QUIC and raw TCP with yamux and stalls
    each stream after multistream-select's header. At the defaults, four stalled streams are dropped
    at 5 s, not 10; a fifth QUIC stream gets no credit until they go; a fifth yamux stream ends the
    connection; and with five streams allowed, the fifth waits to negotiate until one of the four is
    dropped. At other values (2 yamux streams; 2 negotiating of 3) the same hold, so that a fixed
    number fails. The TCP handshake test runs at the defaults (5 s) and at 1 s. A node whose 32
    inbound slots strangers hold refuses a 33rd and still dials out. Unit tests check QUIC's
    configuration (5 s, 4 streams), that a connection's streams negotiate within 5 s both ways, the
    established limits, each by its own refusal, and the new rules of `Limits::check`.
  - TM-22's (a) to (c) and (h), (e)'s stream counts, the new (i) and section 3.10 state the values
    and figures, and what remains: an admission behaviour with budgets per source, address class and
    transport, and for established connections whose peer has proved no key; yamux configured by
    `net` with a fixed window, its memory test growing a negotiating stream's window before it
    stalls it, and small frames merged upstream or a negotiation's answers capped;
    `net`'s own QUIC transport with Retry, lazy accept and a socket that hands quinn one datagram a
    buffer; and the lockout, window and memory tests with their bounds, the last of which sets the
    established-connection limit or the process limit (48 connections at about 20 MiB each, by
    estimate, is too close to 1 GiB to rest on). TM-22 also says that the stream counts are derived
    again when phase 2 adds identify, DCUtR and relays.
- Spec: LAN discovery's beacon, carriers and listener are specified. Spec text only: `protocol`,
  `net`, `daemon` and `cli` implement it in phase 1. Until now the beacon was only its hashes, and
  what it carried in the clear linked a device's beacons: its port, its exact number of folders and
  its Unix minute, which showed how far its clock was off. `keys.md` §2.2, §8.3 and §9 item 5;
  `protocol.md` §3, §3.1, §3.5, §5, §7, §8 item 16 and a new §3.7; `threat-model.md` §1, §2, §3.1,
  §3.10, TM-22, TM-26, TM-31, TM-32, TM-40 and §5; `suites.md` §2.6; `spec/allowed-hosts.txt`'s
  header.
  - The beacon (`keys.md` §2.2): `lsb`, version 1, a salt, the peer tag, the QUIC and TCP ports and
    one `lan_id` per announced folder, padded with random fillers to 4, 8, 16, 32 or 64 and strictly
    ascending; 105 to 1 065 bytes. It carries no minute: a listener tries the 11 minutes within 5 of
    its own, so the issue "clock differs from LAN peers" is gone and `licketysync doctor` names the
    clock when no LAN peer is found. Every device listens on one default port, `SYNC_PORT` (23830),
    unless it is taken, and a port mapping asks the router for an external port drawn per network
    (TM-26), though a device reachable without a mapping shows `SYNC_PORT` in plain view. A salt is
    drawn for each beacon, so for each interface and each round. The hashes are unchanged; covering
    the ports in `lan_id` is a phase 1 item.
  - The carriers (`protocol.md` §3.7): IPv4 directed broadcast to `BEACON_PORT` (23831), and DNS-SD
    over mDNS as `_licketysync._udp`, the beacon in the TXT strings `b0` to `b4`, on beacon
    interfaces only (up, not loopback, not point-to-point, so no tunnel); rounds at start, at a
    change and every 30 s ± 20 %, each interface with its own jitter, every beacon at least 6 s
    after the one before, so at most ten TXT updates in any minute (RFC 6762 §8.4); every response
    carries PTR, SRV, TXT, A and AAAA; names drawn at random per interface and again on each
    network, with a goodbye only on the link that saw them; AAAA records carry only temporary
    addresses; answers by multicast only, so that none goes to a forged source. Deliberate
    departures from RFC 6762 and 6763 are listed. The carriers are in `protocol.md` because the
    `protocol` crate (announcer and listener, without I/O) and `net` (sockets) implement them, and a
    discovery dial is the handshake's step 1; `keys.md` keeps the bytes and the hashes.
  - The listener takes only datagrams that a beacon interface received at its directed broadcast
    address or the mDNS group, from an on-link source with a hop limit of 255, and decodes mDNS
    responses with bounded compression before any budget. A beacon is remembered for 11 minutes, as
    long as its hashes can match, by its salt and the addresses that sent or listed it, so a replay
    from another address is dropped and a copy by the other carrier or IP version is not counted as
    one. Then a bucket per source and one in all, its own and its peers' tags, and 11 hashes per
    folder. Dials go only to on-link addresses whose route, looked up at the moment of the dial with
    the socket's own selectors, is the beacon interface's own prefix (binding each dial to its
    interface comes with `net`'s own transports), keyed by IP, after 0 to 1 s, at most 4 at once and
    16 a minute, with a backoff per address; the dialer checks the peer tag of each beacon it kept
    for that address before any stream opens. A folder open on an on-link direct connection with the
    peer needs nothing; one no FolderProof has crossed such a connection is proven there (a
    FolderProof may come at any time after the DeviceProofs); otherwise the peer is dialed, at most
    two connections per peer, so a peer reached over a relay is dialed on the LAN.
  - Which folders open (`protocol.md` §3.5, step 2): on a direct connection with an on-link peer, a
    folder whose LAN discovery and direct-connections switches are both off is treated as paused,
    since the side dialed cannot tell a connection that LAN discovery made; on any other direct
    connection, one whose direct-connections switch is off.
  - Threat model: TM-22 bounds the listener (about 2 MiB of entries; about 7 % of a core at 1 000
    folders under a flood) and states its residuals, among them that it drops honest beacons on a
    LAN of more than about 900 announcing devices. TM-31 names 224.0.0.251, ff02::fb, the broadcast
    port and where dials go. §3.1 and §5 state what replays and forged beacons can do, what someone
    who knows a folder ID learns (which address announces it, and the announcer's clock), and what a
    dial sends; §3.1 widens the phase 1 verifier item to check the peer tag. §5 states the accepted
    residual that anyone on the LAN can connect and read the device's permanent peer ID, and names
    its mitigation, a setting planned before 1.0 by which a device discovers and listens only on
    networks its person marks as trusted.
  - `spec/allowed-hosts.txt` lists nothing new: no code names 224.0.0.251 yet, which the change
    adding the mDNS carrier lists, and broadcast addresses are computed, not written.
  - Vectors: `keys.md` §9 item 5 has the listener's 11 candidate IDs in place of the minute pair;
    `protocol.md` §8 item 16 is new. `keys::discovery` and its vectors follow with the code.

- Simulator: `engine-partition` failed the nightly long runs, in 8 of seeds 0 to 299 (29, 34, 42,
  99, 178, 184, 195 and 289): peer 0's delete of Q, made during the cut at 50 s, found nothing on
  its disk and was refused, and the oracle counted the refusal. The scenario took every peer to
  have P and Q on its disk by the cut at 45 s. Since a hash a refusal frees is kept for the next
  connection in line whose pass waits (`protocol.md` §4.6, "Several connections"), one such
  hand-off adds up to the hold: Q's chunk, refused to peer 0 by peer 4 at 32 s, was kept for its
  connection to peer 1, whose trigger could act only at 62 s, while its connection to Q's writer
  could have asked at once. P and Q reached the last disk at 61 to 62 s in about a third of the
  seeds (in 2 of 2 000 before that rule). The engine does what the spec says, and the refusal is
  right. In 71 of the 300 seeds an editor of P or Q lacked the version it edited, so its edit was
  concurrent with that version rather than over it, which the scenario's checks did not catch. The
  cut now runs from 95 to 115 s with the edits at 100 s, leaving room for one more hand-off (the
  latest arrival over seeds 0 to 11 999 was 62.25 s), and a probe at the cut checks that every peer
  has P and Q on its disk. `engine-tree-delete` shares these times, so its cut and edits moved the
  same way. Regression tests `the_partition_cut_waits_for_a_chunk_kept_for_a_waiting_connection`,
  in the scenario's tests and in the gate's, which pins seeds 20 and 29, the ones the nightly
  reported, and seed 12, the first with the latest arrival.
  `engine-commit-persists` was in the gate's list of engine scenarios but not the command line's,
  so the nightly, which runs every scenario `licketysync-sim list` prints, never ran it; it is
  listed now, and `the_command_line_and_the_nightly_run_every_engine_scenario` fails when the two
  lists differ. `nightly.yml` now gives the time the 30 engine scenarios take at its seed counts:
  about 14 minutes in one process on a 16-thread machine, about 22 on its runner.
- Daemon: the store's opens raced, and so did one of its crash tests.
  - Windows: eight threads opening one fresh path failed now and then with "The system cannot find
    the file specified" (`openers_of_a_fresh_path_at_once_each_open_it_or_are_refused`). An opener
    looks at the store's `-wal` before it opens it, and another opener's SQLite removes the `-wal`
    as it closes the store; a log removed between the look and the open is now not there, as on
    Unix. Regression test `a_log_removed_between_its_look_and_its_open_does_not_fail_the_open`,
    which removes the log at that point through a hook that only tests have.
  - Windows: with no file ID here, every file at a store's temporary name counted as a second name
    of the store and was removed, another program's included. There, a second name must now be a
    regular file with the store's size, creation time and last write time, which every name of one
    file shares; anything else is kept. Regression test
    `a_file_of_another_program_at_the_temporary_name_beside_a_store_is_kept`.
  - Unix: an open let the open lock go by closing its file, while a child that another thread was
    spawning held a copy of the descriptor, as a child does until it starts its program; the lock
    belongs to the open file, so it stayed held through the copy until then. A look at the lock just
    after an open found it held
    (`openers_at_once_are_not_all_refused_since_each_open_holds_the_open_lock`, under
    `cargo careful test`, which runs every test of a crate in one process), and another opener
    waited for the child. Dropping the lock now unlocks it before the file closes. Regression test
    `a_copy_of_the_open_lock_a_spawned_child_holds_does_not_keep_it_held`.
  - Tests: `a_writer_killed_with_a_batch_past_the_page_cache_leaves_none_of_it` killed its writer a
    moment after the writer said it had staged its batch, and a writer on a busy machine sometimes
    committed the batch first, so the test failed though the store was right (under
    `cargo careful test`: 2 of 150 runs of the daemon's whole suite in one process, and 5 of 240
    runs of the test alone under load). The writer now stops where it begins the commit and waits to
    be killed there, so the kill always lands with the whole batch staged.
- Fuzzing: the `handshake` target no longer compiled, and the nightly fuzz job failed from a1976b5
  on: it still passed `Config::new` the clock, which the signed watermark removed. It now calls
  `Config::new(identity)` and fuzzes the same code. Nothing built the fuzz targets before the
  nightly job, so `gate.sh` and CI's deps job now run `cargo check` over every fuzz target
  (about 8 s cold, under 1 s warm) and fail on a change that breaks one.
- Disk: the fs crate, as CI first ran it on macOS and Windows.
  - macOS: a root at `/dev`, and `/dev` beneath a root at `/`, failed with `EOVERFLOW` ("Value too
    large to be stored in data type") rather than opening, or being refused as another file system.
    macOS's `dev_t` is an `i32`, and devfs's device number is a 32-bit hash of a kernel address
    (XNU's `devfs_getattr`), negative as often as not, which the resolver refused as out of range.
    It is now sign-extended, as std's `MetadataExt::dev` reports it. Regression tests
    `a_negative_device_number_as_macos_devfs_has_is_widened_not_an_overflow` and
    `the_device_numbers_of_root_and_dev_are_the_ones_std_reports`.
  - Windows: no checkout could be made: the fuzz seed `fuzz/seeds/disk_names/nul` (a name holding
    NUL) is named for a device, which Windows cannot hold; it is now `nul-byte`.
    `ci/windows-paths.py`, run by `gate.sh` and a CI job of its own and tested by
    `ci/test-windows-paths.sh`, fails on any tracked path Windows cannot hold, by the Windows rules
    of `crates/fs/src/name.rs`: reserved and control characters, a trailing dot or space, and the
    device names with any extension.
- Disk: a new crate, `licketysync-fs` (`crates/fs`), for what phase 1 reads and writes on a folder's
  disk, with the name policy and the beneath-root path resolver (TM-4), the one way into the disk.
  - **The name policy:** which names a device can store, and how a name read from the disk becomes a
    component of an index path, for Linux, macOS and Windows, as pure functions that the tests check
    on every platform. A name it refuses cannot be stored here: the changes that use it keep such a
    file on the disk and never read it as deleted. Refused everywhere: a path `check_path` refuses,
    and a disk name that is not UTF-8 or holds a `/`; a component not in NFC (`protocol.md` §4.4
    step 7); a component over `MAX_NAME_BYTES`, counted in bytes on Linux and macOS (APFS counts
    bytes, stricter than HFS+'s UTF-16 units) and in UTF-16 units on Windows; and any component a
    file system that folds names could take for `.licketysync`, at any depth: one that, once every
    `Default_Ignorable_Code_Point` is removed (Linux's casefold directories and HFS+ ignore them;
    the table is Unicode 16.0's) and trailing dots and spaces are trimmed (vfat and exFAT drop
    them), is `.licketysync` in Unicode's upper or lower case (`.licketyſync` with the long s
    counts), or is Windows' short name for it, `LICKET~` and digits, as git refuses `.git`'s
    aliases. Without that fold, on a casefold directory a write holder could send
    `.lick\u{200C}etysync/tmp0/x` into the hidden directory, or freeze any subtree by making a
    nested folder's marker there. Refused on Windows also: `< > : " \ | ? *`, U+0001 to U+001F, a
    trailing dot or space, and the device names `CON`, `PRN`, `AUX`, `NUL`, `COM0` to `COM9` and
    `LPT0` to `LPT9` (with `¹`, `²` and `³` too), `CONIN$` and `CONOUT$`, in any case, with any
    extension and with spaces before it. On macOS, whose file systems take every Unicode form of a
    name for one name and may list it decomposed, a disk name is normalised to NFC (one over three
    times the limit, which cannot fit once composed, is refused first, to bound the work); on Linux
    and Windows a disk name not in NFC is refused instead: there its NFC form names another file, so
    a path made from it would not lead back to the file. A `Name` carries the policy that admitted
    it.
  - **The resolver:** `Root::open` opens the folder's root (its own path may lead through links,
    being the person's choice), makes its hidden directory `.licketysync` (mode `0o700`) when it is
    missing, wherever it is pointed, narrows one with a looser mode (a copy's `0o755`) to `0o700`,
    and holds it open by descriptor and file ID. A root this user cannot write does not open, and
    neither does one whose `.licketysync` is a link, a file or a mount point (`Hidden`), belongs to
    another user (`HiddenNotOwned`: a local user who can write the folder could otherwise swap in
    their own, where later changes keep temporary and archived files; this fails closed where a file
    system invents or remaps owners, such as an NFS export's `nobody`, or CIFS or FUSE mounted
    without `uid=`), or can still be written by group or others after narrowing (`HiddenWritable`:
    vfat and exFAT refuse `fchmod` and take modes from the mount). The root itself has no owner
    rule, since a folder a group shares is a person's choice. `Root::parent` first checks, by a
    no-follow look, that the hidden directory's name still leads to the directory it holds and that
    the one it holds is still linked (one removed, whose inode number a new directory took, is not),
    where its file system counted links when the root opened (some FUSE and network file systems
    report none); one removed or replaced makes the root refuse, `RootChanged`, until it is opened
    again, while a `Dir` handed out before keeps working. It then opens the directory that holds an
    index path's last component one component at a time, each in the descriptor of the one before,
    and refuses a symbolic link at any component (never followed, inside the root or out), a mount
    point (`OtherFileSystem`: one switch, `CROSSES_MOUNTS`, since places and renames need one mount
    and an unmounted disk must not read as mass deletion), a FIFO, socket or device (`Special`), a
    directory holding `.licketysync` (`NestedFolder`, another folder's root), and the hidden
    directory reached by another name, by its file ID (`HiddenDirectory`). A missing directory on
    the way is made with `mkdirat` when the caller asks. The last component is reached only through
    the parent's `Dir`: `Dir::stat` never follows it (kind, file ID, size, times, mode, link count),
    `Dir::open_file` opens it no-follow and non-blocking and must find the file `stat` found, else
    `Changed`, and `Dir::entries` lists raw names for `NamePolicy::from_disk`. A path or name
    admitted by another platform's policy is judged again by the root's.
  - **Mounts:** on Linux every look is `statx` (with `AT_NO_AUTOMOUNT`), and a component is on the
    root's mount when its mount ID (`STATX_MNT_ID`, 5.8 and later) is the root's, so a bind mount of
    the root's own file system is refused like any other mount, for a directory on the way, a last
    component and an opened file. Before 5.8, and on macOS, only devices are compared, which misses
    such a bind mount. Whether `statx` can be used is decided once for the process, by its first
    answer, as Rust's std decides: where the kernel lacks it (before 4.11) or a seccomp filter
    refuses it (`EPERM`), `stat` is used, with no mount ID; once it has worked, its `EPERM` is that
    look's refusal. Since a FUSE server can answer one look with `EPERM` or `ENOSYS`, such an answer
    turns `statx` off only once a `statx` of the same descriptor that asks the file system nothing
    (`AT_STATX_DONT_SYNC`) fails too, and never once another look found it working. A `statx` answer
    that leaves out the type, mode, inode, link count, owner, size or either time is refused, never
    read as zeros.
  - **The two ways on Linux:** each component is opened with `openat2` and `RESOLVE_BENEATH`,
    `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS` and `RESOLVE_NO_XDEV`, so that the kernel refuses
    a link or a mount in the call that opens the directory. `Root::open` decides the way once, by
    one `openat2` of the root: where it fails (`ENOSYS` before 5.6, `EPERM` under a seccomp filter)
    the root walks with `openat`, `O_DIRECTORY`, `O_NOFOLLOW` and `O_CLOEXEC`, checking each
    directory's mount itself; any other failure of that `openat2` fails the open. A later `EPERM` is
    that directory's refusal, and a component that meets `EAGAIN` three times is walked. macOS
    always walks. One component at a time on both rather than the whole parent in one `openat2`, so
    that every directory on the way is checked for a nested folder and the hidden directory's file
    ID. Windows has no resolver yet: `Root::open` returns `Unsupported` (phase 3, on a platform-FFI
    crate); its name policy runs as everywhere.
  - **What remains** (the module's documentation): a directory a local process moves out of the root
    while its descriptor is held takes the next call along; a FIFO any local user who can write in a
    directory swaps in between `stat` and `open_file` is opened without blocking before it is
    refused (a device needs `CAP_MKNOD`); a hard link to a file outside the root is read like any
    file, its link count saying so; naming an automount trigger beneath the root starts its mount
    before it is refused.
  - **Tests:** the name policy has one test per rule and per alias class, each on every policy, a
    test of the ignorable table's every range, the length boundaries, and two property tests: the
    policy admits no path that `check_path` refuses, and refuses it with `check_path`'s own reason;
    and a disk name it admits is one component that `check_path` admits, in NFC, admitted again
    unchanged. The resolver's run on real directories, on both Linux ways (a test-only switch,
    compiled only in the crate's own test build, `cfg(test)`, makes a root walk, and a test-only
    count shows that the other used `openat2`): `tm_4_symlink_then_directory` (`a` links outside;
    resolving `a/x`, making `a` and `a/b`, a deeper link, a link inside the root and a link to a
    file outside are refused, and nothing appears outside); its race on Linux, which swaps `a`
    between a directory and a link outside with `RENAME_EXCHANGE` while each root resolves `a/b/x`,
    making `b`, until each has gone through and been refused at least 20 times (bounded by counts:
    200 000 resolutions, 20 000 000 swaps), and nothing lands outside; a FIFO, a socket and
    `/dev/null`; `/dev` beneath a root at `/` (with a test-only root that makes no hidden
    directory); the hidden directory made, held, and removed, replaced, or moved away and back; a
    component checked for its mount and the hidden directory's ID; `..` and absolute components; the
    deepest path an index holds, 2 048 components in 4 095 bytes; a nested folder; files examined,
    opened, and refused once replaced, changed, linked again or turned into a link; and the rest of
    each call's refusals. Two run again in a child under a new user and mount namespace (`unshare
    -Urm`), where they may mount, and are skipped with the reason printed where none can be made: a
    bind mount beneath the root, refused on both ways; and a casefold tmpfs (Linux 6.13 and later;
    skipped too, saying why, without it or without `chattr`), where the policy refuses case variants
    and names with ignorable characters, a root whose hidden directory is made again refuses, and an
    oracle apart from the policy sweeps about 3 million names, each code point of U+0020 to U+2FFFF
    and U+E0000 to U+E0FFF put before, after, inside and in place of each character of
    `.licketysync`, and checks that every policy refuses each one the kernel folds onto the hidden
    directory (on Linux 7.0, 12 544 of 2 979 345 names; about 4 s in a test build). CI's Linux jobs
    that run these tests (the tests and coverage jobs, the weekly mutants and the nightly
    cargo-careful) first allow unprivileged user namespaces
    (`kernel.apparmor_restrict_unprivileged_userns=0`, where the setting exists), which Ubuntu's
    AppArmor restricts on GitHub's runners; the casefold test needs Linux 6.13, which those runners
    may not have, and then says so. A hidden directory of another user's is refused, on stub
    metadata (with the writability rule) and, in a namespace, with a directory of the host's root
    (`/usr`, which shows there as `nobody`) bound in as it. On Windows a test checks that no root
    opens. macOS's CI runs the rest on its walk.
  - **Fuzzing (TM-3):** `fuzz/fuzz_targets/disk_names.rs` makes names as a directory listing gives
    them into an index path by each policy, and takes the whole input as an index path, with an
    oracle for the hidden directory's aliases written apart from the policy's; 34 seeds in
    `fuzz/seeds/disk_names/`. It ran 120 s locally (103 745 inputs) without a crash.
  - **Semgrep:** `disk_by_path-only-in-resolver` flags, in `fs` and `engine` outside the resolver's
    files, the functions of `std::fs`, `std::process`, `std::os::{unix,windows,wasi}::fs`,
    `rustix::fs`, `rustix::net` and `rustix::process` (called, passed as values, raw identifiers and
    turbofishes included), `File::open`, `create`, `create_new` and `options` (also as
    `<std::fs::File>::open(...)` and as the value `<std::fs::File>::open`), `OpenOptions`,
    `DirBuilder`, rustix's `Dir`, `std::os::unix::net`'s sockets, `std::process::Command`,
    `std::env::set_current_dir`, the functions of `Path` and `PathBuf` that read the disk (on a
    value, by path such as `Path::exists(p)`, as a value, and through an alias whose `use` is in the
    file), type aliases of those types (a path type is free), every `use` item that names `std::fs`,
    `std::process`, `std::os` or one of its modules but `std::os::fd`, `rustix::fs`, `rustix::net`
    or `rustix::process` (re-exports included; `std::net` and an enum of one's own named `Command`
    are free), and the imports Semgrep cannot see through (a renamed `std`, a renamed, globbed or
    brace-renamed module of the way to the disk); and, as a text backstop for what Semgrep does not
    parse, the same calls in a macro's arguments (`assert!(std::fs::read(p).is_ok())`,
    `assert!(unix::fs::symlink(p, p).is_ok())`) and with raw identifiers in a path
    (`std::r#fs::read`). `resolver_re-exports-only-its-own-types` keeps the resolver's files from
    re-exporting anything but their own types, across line breaks too. Their cases are in
    `.semgrep/tests/project.rs`, and `ci/test-semgrep-scan.sh` checks their paths on a made-up tree.
    TM-4 names `fs` as its enforcer, says exactly what the rules flag and what is left to review and
    TM-8 (a macro that builds such a call from parts, a dependency that opens a path, a function of
    `std` outside those modules that takes a path), and says how a mount point is found.
  - **CI:** `gate.sh`, CI's coverage job and `codecov.yml` hold `fs` to 90% of lines, measured on
    its own files, as keys, protocol, index and engine are; `ci/mutants.sh` (the weekly
    `mutants.yml`) adds it to the crates whose mutants are tested, its survivors reported and not
    failing, as theirs are. `.cargo/mutants.toml` leaves out `resolver/other.rs` (Windows) and
    `resolver/walk.rs` (macOS), which no Linux build compiles, so that their every mutant is not
    counted missed. A cargo-mutants run on `fs` under `ci/mutants.sh`'s caps: 174 mutants, 135
    caught, 39 unviable, none missed.
  - **Dependencies (TM-8):** `unicode-normalization` 0.1.26 (tagged 2026-10-16, the newest release),
    for NFC's tables: the maintained crate for them that is not ICU4X, which `deny.toml` bans to
    keep `idna` ASCII-only; its one dependency, `tinyvec` 1.13.3, was already in `Cargo.lock`.
    `supply-chain/config.toml` exempts it, which no imported audit covers: the code the compiler
    cannot check is five `char::from_u32_unchecked` calls in the Hangul arithmetic, three of them in
    `decompose_hangul`, each read and in range. `rustix` 1.1.6 (tagged 2026-10-27, the newest
    release) with its `fs` and `process` features, on Unix only, already in `Cargo.lock` beneath
    `async-io`: safe `openat2`, `openat`, `mkdirat`, `statx`, `statat`, `fstat` and `fchmod`, and
    `geteuid` to refuse a hidden directory another user owns, so the crate keeps
    `forbid(unsafe_code)`; it and the crates beneath it were already vetted for `net`, and their
    notes now say that `fs` uses rustix directly. `fuzz/Cargo.lock` gains them all, with `errno`
    held at 0.3.14, as in `Cargo.lock` (0.3.15 is from 2026-11-12). `ci/geiger-baseline.txt` gets
    the line `fs 162 5797 32 3 111`: protocol's counts, unicode-normalization's, rustix's with its
    `fs` and `process` features, and linux-raw-sys's.

- Daemon: the store, as CI first ran it on macOS and Windows.
  - Openers of one fresh path in six processes at once could fail
    (`openers_in_other_processes_at_once_each_open_it_or_are_refused`): all refused as `Locked`,
    none opening it (Linux, now and then), or one refused as "not a file with one name" (macOS).
    Each opener's SQLite took the shared lock before any took the exclusive one, which then none
    could; and an opener that opened the store's `-journal` or `-wal` as another process's SQLite
    removed it (the `-journal` as it switches to the log, the `-wal` as it closes) looked at a file
    with no name left, which counted as another name. Every open, of an existing store too, now
    holds the lock that serialised creation (`.<name>.lock`) until SQLite holds the store (a file
    already at the path is judged by its header first, so nothing is made beside a file refused),
    and a file with no name left once opened is absent, as one removed before the open is.
    Regression tests `openers_at_once_are_not_all_refused_since_each_open_holds_the_open_lock` and
    `a_log_or_journal_removed_as_it_is_opened_is_absent_not_a_file_with_two_names`.
  - macOS and iOS: a volume without `RENAME_EXCL` answers the no-replace rename with `ENOTSUP`, not
    Linux's `EINVAL`, so no store could be made there; either answer now means the hard link.
    Regression test `a_macos_volume_without_rename_excl_gets_a_hard_link_not_an_error`.
  - Windows: the daemon did not compile (a `mut` that only Unix needs). Past that, no store could be
    made there: the new file was flushed through a handle opened to read, which `FlushFileBuffers`
    refuses. It is now flushed, on every platform, through the handle that created it. A directory
    at the store's path is refused as `NotAFile` before it is opened, as on Unix, rather than
    failing to open. Windows gives no device and inode here, so the check that the temporary file
    was not replaced before placement is tested on Unix only.
- Protocol: no surviving (missed) mutant is left in the seven files of the protocol crate that had
  them (`exchange.rs`, `frame.rs`, `parse.rs`, and `mod.rs`, `handshake.rs`, `chunks.rs` and
  `index.rs` of `connection/`): 42 before, none after (narrow cargo-mutants runs under
  `ci/mutants.sh`'s caps; the timed-out mutants are a later batch).
  - New tests, as `protocol.md` states the behaviour: the frame decoder's body buffer holds every
    byte that arrived and less than twice that, it is idle only between frames, and a stream that
    ends inside a length needs the rest of it; `Unsupported` carries type 0xffff; an unknown
    critical type before the DeviceProof closes with `PROTOCOL_ERROR`; each unknown non-critical
    type is answered once, types that share a word of the table or a bit of two words included;
    the proof this side would send in answer to the peer's is not sent past
    `MAX_PROOFS_PER_CONNECTION`; a folder joined after the first proof is matched once
    `refresh_folders` is called; a blob of the hash asked that is empty or past the largest stored
    length is refused; every chunk request is answered, a second for one hash too; a Status holds
    1 024 entries; a chunk trigger deferred to the window's end is judged on the peer's latest
    Status; a push of `MAX_PAGE_RECORDS` records goes; a page or reset for another request than
    the one served is refused; a push that would bring the unsent bytes to `MAX_SEND_QUEUE` is
    dropped for the empty push; an owed round waits for a round between its requests; a `RECORDS`
    reply of more than `RECONCILE_LEAF_MAX` records leaves every record to push; a reply goes on
    once its last page has come and every page is judged; a request that has left the send queue
    is no longer polled for; a stalled delivery closes at its deadline; a page's `is_empty`.
  - Code with the same behaviour, for the mutants that could not change it: `page_limit` clamps
    (4 096 was its own limit both ways); `Prefix::bounds` fills an odd prefix's last byte with `| 0x0f`, with which `^` agrees (skipped in `.cargo/mutants.toml`)
    (the low nibble is 0; filling the nibbles through `Prefix::set` instead made a caught mutant
    of `set` hang three tests); `on_unknown`
    indexes the table by the type (its critical bit is clear, so the mask did nothing); the idle
    deadline is the earlier of the last frame and the last delivery growth (`observe` sets the
    latter to `now` whenever nothing is unsent, so the `unsent > 0` guards did nothing; three
    timed-out mutants go with them); the work list is cut at `>=` its bound, so a broken invariant cannot
    grow it (it is never full when a child is pushed); the first root reply sets
    a round's cursor unless one is set (`root_answered` only kept later root replies from setting a
    cursor already set); `advance` sets the next request due whenever a round is under way (every
    caller has just had its request answered, so nothing is outstanding or due).
- Tests: `Suite::to_wire` is now checked on suites other than 1, so a replacement that always returns 1
  no longer passes the keys crate's mutation run. Two other survivors cannot change
  behaviour (`padme` at length 2, which pads to 2 either way; the separator before the first word in
  `WriteKey::from_words`, which the BIP-39 parser skips as whitespace) and are skipped in
  `.cargo/mutants.toml`.
- Protocol, index, engine, simulator: deletions are forgotten by a signed watermark, and the clock
  rule and expiry by the folder's own time are gone (`protocol.md` §4.4 "Expiry by the watermark"
  and "Cleanup" case (d), §4.5 "Round owed", §5; `threat-model.md` TM-17, TM-22, TM-40, TM-41,
  TM-43). Until now the code refused a peer whose Hello's clock was a year from this device's,
  refused records dated a year ahead, kept a folder closed whose store lay a year ahead of the
  clock, warned of a fast clock, and forgot a deletion once a later counter passed it by 365 days
  (a cleanup by 30): a clock decided what a device kept. Now only a write holder's signed decision
  forgets a deletion, and no peer, record or folder is refused for a clock.
  - Index: the greatest watermark held, `H`, is the greatest `forget_before` of the applied
    cleanups held. Every tombstone, tree delete and cleanup at or below it is dropped in the commit
    that raises it, at open once every stored record is in (so that what the open keeps does not
    depend on the stored order), and on arrival, unverified. A write holder keeps each such
    record's arrival, its wall clock's reading when it was first held, beside the record in the
    store, and `Txn::check_watermark` signs the greatest counter of the records held a year below
    every younger one ("Wait, never early") when it lies above `H`, passes a deletion or a cleanup
    with a `because`, and a day has passed since its last signing (by the monotonic clock within an
    opening, by the stored wall-clock reading across openings). Every cleanup carries `H`; a
    case-(c) cleanup names a forgotten record only at or below it. `Txn::watermark_moved` says when
    a commit raised `H` and expired a record, or lowered it. The stored high-water mark is checked
    against `MARK_SLACK`.
  - Where a watermark goes when its commit writes another cleanup: in a cleanup of its own (case
    (d)), the check waiting for a commit of its own, made at once, rather than in that other
    cleanup as the spec said. Carrying it on the other cleanup would mean computing the candidate
    before the commit's received records are held, so that a late deletion arriving in that commit
    would not hold it back, or signing cleanups again; the cost is at most one more small cleanup
    per write holder per day. The spec now says so (§4.4, §4.7 item 6, §8 item 13).
  - Protocol: `CleanupMeta.forget_before` (field 3), which step 7 requires below the cleanup's
    counter (`WriterFault::Watermark`); a cleanup may have no group. `MAX_COUNTER` is a fixed
    ceiling, 10 000 years in microseconds, and `CLOCK_FLOOR_MAX` half of it; `MARK_SLACK`,
    `PEER_NAMES_WINDOW`, `WATERMARK_CHECK_INTERVAL` and `WATERMARK_INTERVAL` are new. Hello's field
    11 and `CloseReason` 13 are reserved; a Hello that still carries field 11 is accepted.
    `Connection::watermark_moved` owes the round a change of `H` owes: at once toward a peer that
    reports the read or write tier, and toward one that reports the sealed tier at most once per
    `WATERMARK_INTERVAL` (two bits and one time per folder per connection). Removed: the clock rule
    in the handshake, `MAX_FUTURE_KNOWN` with its per-connection memory, `CLOCK_AHEAD_WARNING`,
    `CLEANUP_HORIZON` and their causes.
  - Engine: a write holder checks for a watermark when a folder opens, when the device resumes from
    sleep (`Peer::on_resumed`, a new handler) and every `WATERMARK_CHECK_INTERVAL`, last in the
    folder's transaction, and pushes what it signs; a committed change of `H` owes rounds on every
    connection where the folder is open. The store keeps the arrivals and the last signing. The
    daemon (phase 1) must hand the engine a monotonic clock that counts time asleep
    (`CLOCK_BOOTTIME` or its equivalent; `Clock::now`), and call `Peer::on_resumed` when the device
    resumes. Removed: the clock rule's issues, `FolderState::Closed` and the timer that reopened such
    a folder. New: the counters `watermarks_signed` and `watermark_rounds`, and the views'
    watermarks.
  - Simulator: `Fault::Resume`; `engine-expiry` forgets by a watermark; `engine-clock-ahead` runs a
    clock two years ahead with no issue; five new gate scenarios: a write holder offline most of
    the year, a late deletion that holds signing back, two write holders that sign different
    watermarks, a replay below `H`, and a sealed peer that keeps the deletion until the round owed
    toward it names it.
  - Spec: "What holds forgetting back" adds a tombstone or tree delete that pruning left uncovered,
    which any peer that kept it can offer again, held anew and young; `threat-model.md` §3.12 adds
    the stored reading of the last signing, which a store changed at rest can move to allow one more
    signing per open; section 2 gives the largest Hello as it is, 2 583 bytes.
  - Test vectors and fuzz seeds are regenerated; the fuzz targets cover field 11, the watermark
    below the counter, and checks for a watermark.
- Daemon: the device's store, `store::SqliteStorage`, the engine's `Storage` on SQLite. One
  key-value table of binary keys and values, `WITHOUT ROWID`, so a scan by prefix is a range of the
  key's B-tree; write-ahead logging with `synchronous = FULL` (and `fullfsync` and
  `checkpoint_fullfsync` for macOS), so a commit is on the disk when `commit` returns (`protocol.md`
  §4.5, "Durability before transmission"); exclusive locking, so a second connection or process is
  refused and no `-shm` file is made. A put or delete stages into an open transaction, which `get`
  and `scan` see; a full disk is `StorageError::Full`. When SQLite rolls the transaction back
  itself, as it does on a full disk, an I/O error (a failed read inside the transaction included) or
  a failed commit, every call fails until a rollback, so no read shows the committed state in place
  of staged writes and no later write commits on its own.
  - Opening: `SqliteStorage::open` takes the caller's path and decides no location. It reads the
    main file's first 100 bytes itself, not following a link, and hands SQLite only a file whose
    header says `SQLite format 3`, application ID `LkSy` and user version 1; anything else is
    refused unopened and unchanged, saying what it is (empty, not SQLite, another program's, another
    format), so another program's database is never recovered, checkpointed or written, its log and
    journal included. Once SQLite has read the file, its log included, the connection checks the IDs
    again and that the schema is the store's one table (`Foreign::OtherSchema`, judged after SQLite
    may have recovered the file's own log or journal), and that the path is still the file judged
    (device and inode); a connection refused then closes without a checkpoint
    (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`), so another log is never written into the file. A second
    open in the same process is refused by device and inode before it opens any of the store's
    files, since closing a handle to one would drop the first connection's POSIX lock.
  - Creating: openers create one at a time, under an exclusive lock on a hidden `.<name>.lock`
    beside the store (a file of its own, so the database's POSIX locks are never touched), and a
    store another made meanwhile is opened instead. A `-wal` or `-journal` left at the names of a
    store that is gone is refused, named and untouched (`OpenError::Leftover`), since SQLite would
    read it into the new store: starting over means removing them too. A temporary file a crash left
    (`.<name>.new`, empty or starting as an SQLite database does) is removed under the lock, and
    anything else there is refused. The store is built under that name, closed with its IDs,
    flushed, and renamed into place without replacing anything (`renameat2`'s `RENAME_NOREPLACE` on
    Linux and Android, `renameatx_np`'s `RENAME_EXCL` on macOS and iOS; a hard link, which fails
    rather than replace, on Windows, whose `MoveFileExW` needs the platform crate of phase 3, and on
    file systems that refuse the flag), once its device and inode show it is still the file built.
    So the path never holds half a store, and concurrent openers each open it or are refused as
    `Locked`.
  - Links and owners: the directories the caller gives may be reached through links (iOS's `/var`,
    Fedora Atomic's `/home`). From the first that exists on the way down, each must be the user's or
    root's and closed to writes by group and others unless sticky, and the store's own directory the
    user's and closed to group and others whatever its sticky bit, as one the store creates is (mode
    0700; a directory made under a user-private-group umask of 002 is 0775, and refused); nothing is
    created before these checks. A link on the way must be the user's or root's (in a sticky shared
    directory another user could plant one), and a directory the store makes must be one, not a link
    put there meanwhile. This module opens the database, `-wal`, `-journal`, temporary file and lock
    with `O_NOFOLLOW` and refuses a link at any of those names, its target untouched; SQLite opens
    the log and journal with `O_NOFOLLOW`, but would resolve a link at the database's own name,
    which the device and inode check after it opens catches. On Linux and Android a name is examined
    (`O_PATH`) before it is opened to read, so a device node is never opened, and a FIFO is refused
    without waiting for a writer. On Unix the database, `-wal` and `-journal` must be regular files
    of the user's with one name; their group and other bits are taken away (0600; a store its owner
    made read-only stays so, and is refused). On Windows SQLite follows links and the store checks
    no owner and sets no access list, until phase 3.
  - Defences: `SQLITE_DBCONFIG_DEFENSIVE`, `trusted_schema = OFF` and `cell_size_check = ON` before
    the first read; the open fails when the SQLite linked is not the bundled version or is built
    with `NO_SYNC` or `DISABLE_DIRSYNC`. `secure_delete = FAST`, and `auto_vacuum = INCREMENTAL`
    from creation, the incremental vacuum left to the daemon. The store holds no key; its module
    documentation says what a delete leaves on the disk, that nothing may open its files through
    another handle while it is open (POSIX locks), that the daemon never reopens it beneath a live
    engine (a failed commit's batch may be replayed then), that the format is read from the header
    and again through SQLite, and that a corrupt page fails the reads that meet it, so its folder
    does not open.
  - Tests: the conformance suite and its model test on the store; the settings and modes; a link
    planted at each of the store's names, refused with its target untouched; a directory reached
    through a link; directories above a new store open to others (refused, unless sticky) and the
    store's own (refused, sticky or not); files others could change; another program's files (a WAL
    database with frames in its log, one with a hot journal, an empty file, databases without the
    IDs) left byte for byte; a store whose log alone says another schema, format or program, refused
    with its log kept; a `-wal` and a `-journal` left at a missing store's names; a FIFO and a
    read-only store; creations cut short at each step; a placement only where nothing is and only as
    built; eight threads and six processes opening one fresh path at once, each opening it or
    refused; a second open in the same process, after which another process is still refused; a full
    disk (made by `max_page_count`, since a small file system needs root) and a failed commit (made
    by a commit hook), each refusing until a rollback; a second process refused; a writer killed
    with SIGKILL sixteen times at points that vary (staging, beginning a commit, after one), after
    which every batch it acknowledged is whole and none after it is there even in part (it fails
    when each write commits on its own); and one killed with a batch larger than SQLite's page cache
    staged, its pages already in the log, which leaves none of it. These prove atomicity across a
    process crash; durability across a power loss rests on `synchronous = FULL`.
  - New dependencies (TM-8): `rusqlite` 0.41.1, `bundled` and its statement cache only, the newest
    release at least 7 days old (0.42.0 came out on 2026-11-11). Its `libsqlite3-sys` 0.39.1
    compiles SQLite 3.54.1 from its own copy, so every platform runs the one version the lockfile
    pins; SQLite lists no open CVE against it, and cargo-audit none against either crate. With them
    come `fallible-iterator`, `fallible-streaming-iterator` and, at build time, `vcpkg`, which the
    imported audits cover; `rusqlite` and `libsqlite3-sys` are cargo-vet exemptions, their reasons
    in `supply-chain/config.toml`. On Unix, `rustix` (already beneath `async-io`, and exempted at
    this version) with `fs` and `process`, for `O_NOFOLLOW` and `O_NONBLOCK` and the effective user,
    which std does not offer. SQLite's C is outside cargo-geiger's count, and so are the
    declarations of its functions that `libsqlite3-sys`'s build script copies into its `OUT_DIR`
    (`bindgen.rs`, now a `generated` line of `ci/geiger-baseline.txt`, read: declarations, constants
    and types, no function body): TM-7 names both as a residual, and the build-environment inputs
    that shape that SQLite. The daemon's geiger line rises from nothing to `193 9366 77 5 237`,
    engine's counts, rusqlite's and rustix's. rusqlite needs Rust 1.89, so the daemon's
    `rust-version` is 1.89; the workspace's other crates keep 1.88.
- Engine: `Storage`'s contract is what the stores it runs on keep: after any error (a failed `get`
  or `scan` inside a transaction included), every staged write may be gone and every call may fail
  until `rollback`, and the caller rolls back; a failed commit leaves its batch absent, or, if the
  process ends before a later commit that writes succeeds, wholly durable at the next open, never in
  part. It said a failed commit kept the staged writes, which SQLite cannot keep, and that it left
  nothing, which a commit whose log reached the disk before its `fsync` failed does not; the engine
  already rolled back after every storage error and sent nothing before the next successful commit.
  `protocol.md` §4.4's note on resuming after a store failure and section 5's "Store failure" row,
  and the index's note on atomic stores, say the same in a few words.
- Engine: `runtime::conformance`, a suite every `Storage` must pass, for this crate's tests and,
  with the new `testkit` feature, other crates' (no shipped build has it): reads, scans by prefix in
  key order, staged visibility, rollback, durable and atomic commits across a restart, the empty key
  and value, binary keys with 0x00 and 0xff, prefix edges such as 0xff…, values up to the largest the
  engine stores (a chunk blob, 4 325 416 bytes), a full disk, a put after a failed commit, and a
  model test that replays a script of operations against a map with a staged overlay. It accepts
  each way a failure may leave a store under the contract and nothing else. The engine's unit-test
  double and the simulator's store pass it, and each check fails on a store with the flaw it names.
- Simulator: `SimStorage` fails in each way the contract allows (`FailureMode`): keeping its staged
  writes, dropping them and refusing every call until a rollback (SQLite's), or persisting a failed
  commit's batch for the next open unless a later commit that writes succeeds first (SQLite's when
  the log's `fsync` fails), with failing commits as a fault (`Fault::CommitsFail`). The new
  `engine-commit-persists` scenario fails peer 1's second write that way, crashes it a microsecond
  later and restarts it over the batch it was told had failed: it converges, no high-water mark
  falls and no counter is given twice. A member counts such a write as written when the next start
  finds it; only a `Write` step's, the one kind a scenario fails this way.

- Docs: phase 0 is complete; the addendum in `gates/phase-0.md` records the phone shell's evidence.
  The README describes phase 1. Code comments, READMEs, CONTRIBUTING and CI names no longer call
  current code a spike.
- Spec: Tauri's cryptography, which the app's phone shell brings, gets a row in `suites.md` 3.1:
  AES-256-GCM in `tauri-utils` for the isolation pattern's IPC, under a key drawn at each start,
  and SHA-256 in `tauri-codegen` and `wry` for the content security policy's hashes. It protects
  only IPC inside the app's process, is not suite 1, may not be used first-party, and Tauri's TLS
  features may not be on. TM-27 now says that the capability's command list is the boundary, since
  the isolation pattern authenticates a message's arguments and not its command name; TM-31 lists
  what the Android System WebView still contacts on the app's behalf (its fonts through Google Play
  services, which downloads any it lacks; its variations seed; Google Play services' binds; remote
  debugging in debug builds).
- Engine: a write refused because this device's next counter in the folder would pass
  `MAX_COUNTER` raises an issue, `IssueKind::CounterExhausted`, saying that the folder must be shared
  again (unlink it keeping its files, then share the same directory as a new folder with new keys),
  as `protocol.md` §4.4 ("The counter ceiling") and §5 say; it raised none. The issue names no one,
  and is one entry per folder however often it is raised. A local write so refused also counts the
  cause, as a write holder's cleanup at a round's end already did, and that cleanup raises the issue
  too; a test covers each. The local issues' bound grows by one kind per folder.

- Engine: remove by simpler code, with the same behaviour, the nine equivalent mutants that the
  engine's second batch of mutant tests left. `clock_days` caps at the protocol's `MAX_CLOCK_DAYS`
  instead of writing out its value. The build-time check that the close reasons' wire numbers are
  distinct is a `const fn`, `distinct`, which walks the list by slice patterns and which a unit test
  also calls on reasons that share a number. The check it replaces counted with `+=`, and its
  mutants `+=` with `*=` never finished building: with the lints capped (`.cargo/mutants.toml`),
  rustc's `long_running_const_eval` only warns, so the loop ran for ever and would have held a
  weekly shard until its budget ran out. `DRIVE_STEPS` is the literal 2 052 it was, checked at build
  time to exceed twice `MAX_REQUESTS_IN_FLIGHT`. Narrow cargo-mutants runs under `ci/mutants.sh`'s
  caps: the nine were missed before; none is generated now, and the changed functions' other
  mutants are caught or unviable.

- Engine: a reply page or chunk answer that the connection refuses because it holds no such request
  (`UnknownRequest`, `Unrequested`), or because the folder is not open on it (`FolderNotOpen`),
  counts an engine bug (`Counters::internal_errors`), where it counted nothing (`protocol.md` §5:
  nothing is silently skipped). Only a desync between the engine's replies or chunk queue and the
  connection's state reaches it, and no peer can bring one about: the connection keeps a request it
  handed over until its answer goes (a reply's last frame, a chunk's answer), a second request for
  a folder whose reply is still going out closes the connection, and no folder closes on a live
  connection. A refusal because the connection closed still counts nothing. The two tests that make
  such a desync by hand expect the count now, and the chunk test also covers a request for a chunk
  this device does not hold, answered not found.

- Build: the workspace, `fuzz/` and `browser-tests/webtransport` move from Rust edition 2021 to 2024,
  the current one. On 2024 an extern block needs `unsafe`, as do `std::env::set_var` and
  `remove_var`, so `forbid(unsafe_code)` now refuses them in the crates' own code (TM-7), where 2021
  let `#[link(...)] extern "C" {}` compile under it; it already refused `no_mangle`, `export_name`,
  `link_section` and `global_asm`. The Semgrep bans by spelling stay: a macro of a crate on edition
  2021 or earlier still writes an extern block and those attributes, and calls `set_var` and
  `remove_var`, without `unsafe`, and rustc lints nothing such a macro expands. TM-7 and the rules'
  notes say so; TM-7 leaves such a macro's calls to them to review with TM-8, since no text of the
  crates shows one.
  - `crates/net/tests/key_log.rs` no longer sets `SSLKEYLOGFILE` in its own process, which the lint
    now refuses: the test starts its own binary again with the variable set in the child's
    environment, and checks that the child ran the test and that `node::build` refused there. It
    fails with that refusal removed. The variable names a file under the target's temporary
    directory, so that a failing run leaves nothing in the source tree.
  - The migration, by hand where `cargo fix --edition` was more cautious than the code needs:
    - A return-position `impl Trait` captures every lifetime in scope. The index's `Trie::range`,
      which wrote `+ '_`, now writes nothing, and the engine's `in_line` now also captures `&self`.
      Four iterators of the index that wrote `+ 'a`, the public `Index::bases_beneath` among them,
      write `use<…>` instead, so that none holds its `dir` or `after` argument, as before: the
      server assigns `keys_after`'s `after` while it iterates.
    - `gen` is a reserved word: the simulator test's variable is `generation`.
    - The keys crate's macros keep their `expr` fragments, which on 2024 also match `const { … }`
      and `_`; no caller passes either.
    - A tail expression's temporaries drop before the block's locals. Each place rustc's migration
      lint names (tests, the spike example, two `protocol` test helpers, `net`'s WebTransport
      listener) drops memory, zeroizes a secret, closes a channel or aborts a finished task, in an
      order nothing depends on. No `if let` depended on its scrutinee living through `else`.
    - Clippy's `collapsible_if` asks for let chains on 2024: 56 nested `if`s with no `else` become
      `if let … && …`, by `cargo clippy --fix`, with the same conditions in the same order; and
      a `let` returned at once in a simulator test becomes the tail expression
      (`let_and_return`), which 2024's earlier drop of tail temporaries allows.
  - All three workspaces keep cargo's resolver 2: 3, edition 2024's default, prefers dependency
    versions whose `rust-version` fits the workspace's (1.88) to the newest.
  - `ci/mutants.sh`'s note on the caps' signs: on 2024 rustdoc merges a crate's doc-tests into one
    binary and runs it through cargo's runner as one process (rustdoc 1.99.1), so the caps hold for
    those doc-tests together, and one past the file cap leaves no sign: its mutant counts as caught,
    not capped. `ci/test-mutants.sh` says which of its doc-tests run on their own and pins that gap
    with a case of merged doc-tests past the file cap. `ci/test-check-dep-info.sh` builds its toy
    crate on 2024.
  - rustfmt formats in the 2024 style, which `rustfmt.toml`'s edition sets: names in a `use` list
    sort as versions (`Limits, LimitsError, has_memory_limit`), and a macro call such as `assert!`
    whose argument is a method chain wraps the chain inside the parentheses, and six `return`s get
    a `;`. 97 files change, in layout only; `fuzz/`'s targets, which nothing formats and only
    cargo-fuzz compiles (nightly, not the gate), are left as they are.

- Spec and CI: TM-22 states how long a withheld batch takes, `protocol.md` §4.4 states which of a
  device's own versions refuse its writes and everything that ends the refusal, and
  `ci/check-dep-info.sh` no longer fails on another tool's depfile.
  - TM-22 overstated how soon a withheld batch arrives. Its bound, (N + 1) × 60 + 31 s, covers about
    the first r hashes of a batch (r: the holder's room, in requests); when the connections ahead
    have room for the whole batch, a batch of B hashes takes up to about B / r rounds; the hashes
    beyond their room come as fast as the holder's own room lets it ask, not at once. A holder whose
    restarted pass does not reach the kept hash within the hold may get it only in a later round in
    which it does, and while as many lacking hashes stay below it, every later round can end the
    same way.
  - §4.4's example of a version not on the disk was broader than its rule: a copy with no place, or
    a version whose content the device lacks, is one only while it is the record of no base there (a
    copy whose place is the path's own base is on the disk). §4.4, TM-40 and
    `WriteFailure::OwnVersionNotOnDisk` add to what ends the refusal a write holder's record that
    covers or names the version (its `replaces`, or a cleanup group), as when the forger relents; no
    other honest device's write, delete or rename ends it.
  - `ci/check-dep-info.sh` took a .d file for a workspace crate's when it named a relative path,
    whether or not that file existed, so another tool's depfile in `deps/` naming a relative `foo.c`
    was held to rustc's form and failed. A .d file is now judged when it names a file in the
    repository outside the target directory that exists, or one that need not when rustc wrote the
    .d (a rule's target is the .d itself, as in every .d rustc writes and no other tool's depfile),
    so a deleted crate's .d is still judged and a missing file in it still fails. Taking every .d
    rustc wrote, with no file in the repository, would also judge each dependency's, which names
    registry sources. TM-7 says which .d files are judged. Tests, in `ci/test-check-dep-info.sh`:
    "another tool's depfile in deps/ naming relative files that do not exist", which fails without
    the change, and "a deleted crate's .d naming a file outside the repository, in CI" and "a
    deleted crate's .d naming its missing root, in CI", which fail with the existence check alone.

- Engine: a conflict copy with no place on the disk is never replaced unseen (severity Medium). Two
  conflict copies of one path whose names are kept whole share one name when their record hashes
  share their first four bytes, a 2^-32 chance between honest devices and one a write holder can
  grind for with about 2^32 signatures. They shared one copy slot, which `apply_path` gave to each
  in turn every time it applied the path again, since it read the slots once before naming them, so
  devices that held the same records could keep different disks there. And a device refused to write
  a path only while one of its own copies there had no name: while its own copy did not hold the
  shared slot, or while its content was not on the disk yet (its store lost, the copy coming back
  from a peer), its write covered the rest and left that copy a head beside its new dot, by which
  every record built on the write could cover the copy, lost then from every device without any
  having had it on a disk. The bug is older than the long-path fix.
  - Of the copies that share a name, the first in display order has the slot, on every device alike;
    the others have no place on the disk and are counted with the copies that no name fits
    (`Counters::copies_unplaced`, which was `copies_unnamed`).
  - A device refuses to write a path while a conflict copy it wrote there holds no copy slot,
    whatever the reason (`WriteFailure::NoPlaceForCopy`, which was `NoRoomForCopy`), and writes it
    again once that copy holds one or is no longer a conflict copy.
  - `protocol.md` §4.4, "What becomes of a conflict copy", says when a copy has no place on the disk
    and that its writer does not write the path then. TM-40 says what grinding for a shared name
    gains: the later copy has no place on any disk, and its writer is refused at the path until
    another device puts it there, which is within §3.6.
  - Regression tests, on records planted with real chunks:
    `a_copy_of_this_devices_that_shares_its_name_with_an_earlier_copy_is_never_replaced_unseen` and
    `every_device_gives_a_shared_copy_name_to_the_first_copy_in_display_order`, over two records
    whose hashes share their first four bytes, found by trying modification times; and
    `a_copy_of_this_devices_whose_content_is_not_on_the_disk_is_never_replaced_unseen`. With the old
    slots (the last copy applied holding the name) the first two fail, the first because its write
    is let through and the second on node 0's slot; with the old refusal (only for a copy with no
    name) the first and the third fail, each write let through.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, lints capped, every engine test):
    `apply_path` (`sync/disk.rs`), 13 caught; `Engine::promotions` (`write.rs`), 8 caught and 1
    unviable (a `Default` the type lacks). None missed or timed out.

- Engine: a version of this device's that is a head at a path but not on its disk is never replaced
  unseen (severity Medium), and a save while a newer version is still arriving is not refused. The
  refusal of the long-path fix looked only at conflict copies, and counted only copy slots as a
  place on the disk.
  - When this device's own version was the one shown at a path and its content was not on the disk
    (after a restored backup, or a chunk lost or unreadable at a restart, once another device
    deleted what had been shown), the path's base was another record: the device's write went
    through, left that version a head beside its new dot, and any record built on the write covered
    it unseen, on every device. The device now refuses to write, delete or rename a path while a
    version it wrote there is a head that is not on its disk: a conflict copy, or the version shown,
    that is the record of no base there, or a twin of the version shown while that one is the record
    of none (a twin holds the shown version's content, and a write covers it with that version's
    base, so it refuses nothing while that one is on the disk). A tombstone is always on the disk.
    `WriteFailure::NoPlaceForCopy` becomes `OwnVersionNotOnDisk`.
  - A version is on the disk when it is the record of any base, not only of a copy slot. Before,
    when a version later by its time arrived without its content and this device then saved the
    path, its save was a conflict copy whose place was the path's own base, and every later save
    there was refused until the other version's content arrived, which a peer that withholds it can
    put off without end (TM-22, §3.3).
  - The simulator's oracle (b′) gives a shared name's slot to the first copy in display order, as
    the engine does.
  - Specs: `protocol.md` §4.4 states the rule and what ends it, and what a restored device does;
    "Why it is safe" 3 cites it. TM-40 states the lockout as it is: one record signed under an
    honest device's ID at a path, its content withheld, makes that device refuse to write there,
    with no grinding, at the cost of one record per path, within §3.6.
  - Tests:
    `a_version_of_this_devices_shown_at_the_path_but_not_on_its_disk_is_never_replaced_unseen`
    (three nodes: node 0 loses its copy's chunk, node 2, which never had it, deletes the path, node
    0's version is then shown, node 0's write is refused, and node 2's next write leaves the version
    a head),
    `a_version_of_this_devices_shown_first_and_off_its_disk_is_never_replaced_unseen`
    (planted) and `a_save_while_a_newer_version_downloads_is_not_refused`;
    `a_version_of_this_devices_identical_to_the_one_shown_does_not_refuse_a_write` keeps the twin
    rule; and the oracle's `of_copies_that_share_a_name_only_the_first_has_the_slot`. With the
    refusal for conflict copies only, the first two fail, each write let through; with only copy
    slots counted as a place, the third fails, its second save refused; with a twin taken for a
    version with no place, the fourth fails, its write refused; and without the first-copy rule, the
    oracle's test finds both copies in one slot.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, lints capped, every engine test):
    `Engine::promotions` and `on_disk` (`write.rs`), 11 caught and 1 unviable (a `Default` the type
    lacks). None missed or timed out.

- Protocol and engine: a hash another connection withholds reaches an honest holder whose chunk pass
  waits, or has filled its room, after at most one turn of each connection ahead of it (severity
  Medium). After a `CHUNK_NOT_FOUND` a pass waited for a Status with more chunks stored or a
  completed round, which a quiet folder may never bring, so one key holder that took a request and
  never answered kept the hash from an honest holder whose pass waited (TM-22's residual: in a probe
  the requester never asked the holder in an hour). `protocol.md` §4.6 has a third trigger, a freed
  hash, for a pass that skipped a hash it lacked because another connection held it or had the turn,
  and states the requester's rule for a hash asked of several connections: the patience, the turns,
  and the hash kept for a waiting connection. Such a connection counts in line, and when it stands
  first for a free hash the requester lacks, last asked of another connection, the hash is kept for
  it, with the freed-hash trigger, until it asks, its connection ends or the hold passes
  (`STATUS_INTERVAL` and 1 s), at most as many such hashes, in hash order, as it may send requests
  once its trigger acts (`Connection::requests_free`, less the hashes kept for it already), the rest
  going on to the next in line. Kept whatever its room, two waiting peers that kept their triggers
  from acting held a whole batch by turns, and the holder got only its room's worth a round: 40
  chunks at room 4 took 287 s, 400 at room 64 more than TM-22's 212 s, and 65 536 would take about
  17.6 hours. The trigger alone missed whenever it could not act yet (its window spent, which a peer
  can do by letting go of another hash the holder is owed, or within 1 s of the latest
  `CHUNK_NOT_FOUND`): the hash went on, and the peer that withheld it asked again a second later; in
  probes the holder was never asked in 15 to 30 minutes, with one peer withholding or two, and one
  random swarm in 1 000 never fetched. The requester also keeps each lacking hash's place in line
  once its requests end, until it is stored or no longer wanted, and keeps hashes for waiting
  connections between and after its runs of the passes as well as before: forgetting the place at a
  refusal or a disconnect, and looking only before the passes, missed a holder whose pass had filled
  its room when the hash came free (never fetched in an hour, also when the other peer simply
  disconnected). The hold ends a hostile waiting peer's turn however it keeps its trigger from
  acting; the trigger is given again whenever the passes run while the hash is kept, since a
  `CHUNK_NOT_FOUND` spends every trigger fired before it; and a request for a kept hash counts its
  patience from when it was kept, so that a turn lasts at most the patience. TM-22 states the bound,
  (N + 1) × 60 + 31 s for N connections ahead of the holder, at least about r hashes of a larger
  batch a round for a holder with room for r and at once every hash beyond the room of the
  connections ahead, the condition the hold rests on (the holder's restarted pass reaches the kept
  hash within 31 s) (random swarms of one to three withholding peers: at most 204 s over 1 000
  seeds), and the costs: two bits per folder per connection (`Connection::pass_skipped`, cleared by
  a pass's first request and set only for the hashes a pass passes over looking for its requests,
  and the freed hash, set by `Connection::hash_freed`); at most one in-flight entry per lacking
  hash, about 80 bytes once its requests end, in proportion to what the chunk state already holds;
  and restarts a third party can cause at most once per `STATUS_INTERVAL` per folder per connection,
  each at worst one 74-byte request and one 76-byte `CHUNK_NOT_FOUND` per chunk the requester lacks,
  what an active folder already costs. Two residuals stay: a waiting peer whose pass skipped a hash
  still held elsewhere can be triggered for another free hash, within the same bound; and a peer
  whose latest pass never met a withheld hash is not counted in line for it. Considered and not
  taken: the trigger for any waiting connection first in line, with no skipped bit (it triggered a
  connection for the hash it had just refused, and two connections that both lack a hash triggered
  each other every 30 s for good); asking a restarted pass only for the hashes another connection
  held (one more bit per folder per connection, to save what an active folder already pays); asking
  the owed connection for that one hash outside its pass (a request outside any pass, which §4.6's
  waiting rule would have to allow); letting a restarted pass ask the hashes kept for it first (a
  pass asks in ascending order, so the hashes it jumped would wait for its next pass); and marking
  every connection's pass as having skipped a hash whenever the requester comes to lack one, which
  would close the second residual but let peers that lack a new hash take it ahead of its holder,
  whose window was then spent: 381 of 1 000 random swarms never fetched. With it: whose turn a hash
  is costs a binary search and the connections passed, not every connection that could ask (before,
  about 143 ms a run of the passes and 8 s a cascade at 65 536 hashes and 128 connections); the
  passes run again while the connections that may ask or that wait change; TM-22 says that an honest
  holder with room for r requests gets about r hashes of a larger batch a round. The test kit's gate
  drops what it held at a hang-up and at a restart, as at a disconnect, and holds what a hold's
  release brings. Regression tests, in the engine's `withheld` module:
  `one_peer_that_lets_go_of_a_chunk_while_the_holders_trigger_cannot_act_never_keeps_it`,
  `one_peer_never_keeps_a_chunk_from_a_holder_whose_own_status_spends_its_trigger_window`,
  `one_peer_that_aims_its_refusals_at_the_holders_spent_trigger_window_never_keeps_a_chunk`,
  `two_peers_that_aim_their_refusals_at_the_holders_spent_trigger_window_never_keep_a_chunk` and
  `random_swarms_of_peers_that_withhold_fetch_every_file_within_the_bound` (40 seeds and the two
  that failed; `LICKETYSYNC_SWARM_SEEDS` runs more);
  `a_holder_whose_pass_is_stalled_when_the_patience_runs_out_is_asked_once_its_pass_ends`,
  `a_holder_whose_pass_is_stalled_when_another_refuses_the_chunk_is_asked_once_its_pass_ends` and
  `a_holder_mid_pass_when_another_disconnects_is_asked_for_the_chunk_once_its_pass_ends`;
  `a_peer_that_keeps_its_trigger_from_acting_holds_a_chunk_kept_for_it_only_the_hold`,
  `a_chunk_kept_for_a_waiting_peer_that_asks_late_counts_its_patience_from_when_it_was_kept`,
  `a_late_refusal_from_a_waiting_peer_a_chunk_is_kept_for_never_spends_its_turn` and
  `a_waiting_peer_whose_pass_skipped_nothing_is_passed_over_for_one_whose_pass_did` and
  `waiting_peers_that_keep_their_triggers_from_acting_hold_no_more_of_a_batch_than_their_room`; in
  `regressions`, `one_silent_peer_never_keeps_a_chunk_from_an_honest_holder_whose_pass_waits` (the
  first probe, no longer ignored),
  `two_peers_that_both_lack_a_chunk_never_trigger_each_others_passes_for_it`,
  `a_peer_that_refuses_a_chunk_it_held_and_asks_again_never_keeps_it_from_a_waiting_holder` and
  `a_peer_that_holds_a_chunk_and_disconnects_frees_it_to_a_waiting_holder`; the protocol's
  `a_freed_hash_is_a_trigger_within_the_other_triggers_limits`,
  `a_freed_hash_counts_from_the_latest_not_found_and_while_the_pass_asks`,
  `a_freed_hash_is_a_trigger_only_for_a_pass_that_skipped_one` and
  `a_trigger_is_deferred_only_when_the_pass_waits_and_one_has_fired`; and the in-flight table's
  `a_hash_still_lacking_keeps_its_place_in_line_once_its_requests_end`,
  `a_hash_freed_for_a_waiting_connection_first_in_line_is_kept_for_it_until_the_hold`,
  `a_waiting_connection_is_kept_no_more_hashes_than_it_could_ask` and
  `whose_turn_a_hash_is_costs_a_search_and_the_connections_passed_not_every_connection`.

- CI: Semgrep rules ban, by spelling, the unsafe code that `forbid(unsafe_code)` misses when a macro
  defined in another crate expands it into a crate, and that cargo-geiger misses in a macro's body
  (TM-7); each allow-list is empty, and file names count in any case, as macOS and Windows read
  them.
  - In every file a build reads (under `crates/`, `.rs` files, manifests, the root's `clippy.toml`,
    the fuzz seeds; one definition in `ci/scope.py`): the words `unsafe`, `no_mangle`,
    `export_name`, `link_section` and `global_asm`, comments and strings included; and the keyword
    `extern`, since an extern block links native code that can run before `main` with no `unsafe` in
    edition 2021, and a macro can build one from the keyword wherever it is written (the vendored
    wasm-bindgen `bindings.rs` of `browser-tests` is left out, and no workspace crate may read its
    tree).
  - `ci/check-dep-info.sh`, after the gate's builds and each CI build that ships or tests (clippy
    and a release check on Linux, nextest on Linux, Windows and macOS, net for Android and iOS,
    `release.yml`'s release build), reads every rustc dep-info file under the target directory
    (other tools' depfiles are told apart and skipped), a workspace crate's line by line strictly,
    and fails when a workspace crate read, resolved as rustc resolved it, any file but one in that
    scope, an untracked compiled artifact under the target directory or a compiled crate outside the
    repository (each by its name and signature together, and by not being UTF-8), or names a file
    that is gone (in CI any; locally in its newest .d); git may list no file under the target
    directory, in any case. It is the backstop for a path attribute that a macro assembles from
    tokens passed one at a time, which no text rule sees. The gate's release check, with CI's `-D
    warnings`, costs 0 to 4 s warm (58 s cold).
  - Under `crates/` and in `.rs` files: `include!` and `include_<name>!` (but `include_str!` and
    `include_bytes!`), the path attribute, and the parts a macro could build one from; the protocol
    crate's two `include!`s of its handshake harness pass by their text, and the keys crate's two
    macros take doc comments as `#[doc = $doc:expr]`. In manifests: proc-macro crates, build scripts
    (`build` but `false`, `links`, any `build.rs`), backslashes, and paths to anything but a crate
    directory or a Rust file.
  - `ci/semgrep-scan.sh`, shared by `gate.sh` and CI, runs these rules with `nosemgrep` ignored, and
    fails when their scan skips a file in their scope; on a name with a control character, a
    symbolic link or a `.cargo/config.toml` anywhere; on a second `.semgrepignore`; and on a
    manifest path that resolves to no `.rs` file or crate git lists. The root's `.semgrepignore`
    turns off Semgrep's default skips (`tests/`, `vendor/`, `build/`), and flags let it scan large
    and binary-looking files and those on which rules time out.
  - `ci/test-semgrep-scan.sh` (about 35 s, its scans run at once) and `ci/test-check-dep-info.sh`
    probe each rule, flag and check on made-up trees and toy crates.
  - The community rules now reach integration tests, `tests/` modules and the vendored WebTransport
    crate, and find nothing there; `no-expect-on-remote-data` leaves out `protocol`'s and `net`'s
    integration tests.

- Engine: a version of this device's on its disk is never taken for one off it because the version
  shown is not (severity Low). The refusal of the change below judged a version of this device's
  that is no conflict copy by the version shown alone, even when its own version was the path's
  base. Two devices that wrote the same bytes apart were refused for about a second after they met,
  until the other's version was on the disk; and a write holder, under any device ID, could keep a
  device from writing a path for good with a version that claims that device's content, later by its
  time, naming a chunk that exists nowhere. A version's own base now counts first: a base is on the
  disk and in the write's `S`, so nothing is covered unseen.
  - How long the refusal lasts is stated as it is: when no device has the content of this device's
    own version (every copy of it lost, or a record forged under its ID with the content withheld),
    no other device's write, earlier or later, delete or rename ends it, since a version beats a
    tombstone and no device's `S` holds it. Only the content arriving, a tree delete above the path
    that covers it ("Why it is safe" 8a), or the folder shared again ends it, and at the folder's
    root only the content or a re-share. `protocol.md` §4.4 lists the honest ways out, then this
    case; TM-40 says why it is within §3.6 (a write holder can write over or delete the file anyway,
    other devices can still write the path, and counter exhaustion, already accepted, is worse); the
    error's doc says the same.
  - Tests: `a_twin_of_this_devices_on_its_disk_does_not_refuse_a_write_before_the_shown_one_is` and
    `a_version_that_claims_this_devices_content_with_no_chunk_does_not_refuse_its_writes`, each
    failing without the change with `Err(OwnVersionNotOnDisk)`;
    `a_version_of_this_devices_whose_content_no_device_has_keeps_its_writes_refused` pins the
    refusal after another device's later write, earlier write and delete.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, lints capped, every engine test):
    `on_disk` (`write.rs`), 6 caught; none missed or timed out.

- Engine: a conflict at a path of 4 077 bytes or more is resolved by a write. A conflict copy was
  named its path with ` (conflict `, eight hex digits and `)` added, 20 bytes, so at such a path the
  name passed the 4 096 bytes of the path grammar. A write over a conflict first writes each copy at
  its own path (`protocol.md` §4.4, "What becomes of a conflict copy"), so every write, delete,
  rename and mkdir of the path was refused with a misleading `WriteFailure::Path(TooLong)`, on every
  device that held the copy. Nothing was lost: every head stayed. Phase 1 would have made it far
  easier to hit, since a name must also fit the file system's 255-byte name limit (TM-4's resolver
  refuses names the platform cannot hold): any file name of about 236 bytes or more could have had
  no copy beside it. Found by the reviews of the engine's first batch of mutants.
  - `copy_name` keeps the name as it was, the path with ` (conflict `, the first four bytes of the
    record hash in lowercase hex and `)` added, where it fits 4 096 bytes in all and
    `MAX_NAME_BYTES` (255) in its last component. Where it does not, the name is shortened: the
    first 16 bytes of the record hash take the place of the four, and the last component's stem
    (what precedes its last `.`, or the whole component when it has none) is cut on a code point
    boundary until that component is at most 255 bytes and shorter than the path's own, the
    extension kept, or the whole component is cut when not one character of the stem fits beside the
    extension. So a copy's name is never its own path, which would make every write over the path
    write it twice (`DuplicatePath`): kept whole it is longer, shortened its last component is
    shorter; and a shortened name fits wherever its path does. The 16 bytes keep copies apart: a cut
    alone gave two long names in one directory that keep the same part one copy name whenever their
    records shared four bytes of hash, a 2^-32 chance for honest devices and one a write-key holder
    could grind for, which put two copy slots at one name and made a rename between the two paths
    reach `DuplicatePath`. Records at two paths are two records, so the copies of two paths now
    share a name only if two record hashes collide in 128 bits (about 2^64 hashes of work), and two
    shortened copies of one path stay apart too; a shortened name never equals a whole one, the 20th
    byte from its end being a hex digit where the other has a space. The path's keyed tag would have
    kept two paths apart as well, but needs the folder's keys and leaves two shortened copies of one
    path four bytes apart. The name depends on the path and the record alone, so every device names
    a copy alike, which `apply_path` relies on when it compares a slot's name with the copy's.
    `MAX_NAME_BYTES` is a protocol limit (`protocol.md` section 5), not a parameter for each
    device's file system: the name becomes the path of a record that every device syncs and shows
    the same way (§4.4), so it cannot depend on one device's limit.
  - Where not one character fits (the name kept whole would pass the limits, and fewer bytes than
    the first character needs are left beside the 44-byte suffix of a shortened name: for an ASCII
    first character, a last component of 45 bytes or fewer that does not fit whole, or directories
    of more than 4 051 bytes), the copy gets no slot on the disk, and each application of the path
    counts it (`Counters::copies_unnamed`). Another device's write over the conflict is not refused:
    it covers what is on its disk and leaves the copy a head, a conflict. The device that wrote the
    copy refuses to write the path (`WriteFailure::NoRoomForCopy`) while it is a conflict copy,
    whatever the write: its new record would carry a later dot of that device beside the copy it
    does not cover, and every record built on that one would then cover the copy by its dot (4.4,
    "Coverage") without any device having had it on a disk, a silent loss. With the refusal taken
    out, a test showed it: the copy's writer wrote the path, the other device then edited it, and
    the copy was gone from both. Another device's delete or rename of the path, or its write there
    with an earlier modification time, puts the copy at the path, and its writer can write there
    again. A tree delete of a directory above the path, by any device, takes such a copy once its
    join reaches a later record of the copy's writer beneath that directory (`protocol.md` §4.4,
    "Why it is safe" 8a), and then no device has it.
  - `write_error` maps the index's path refusal to `WriteFailure::Internal`, an engine bug counted:
    every path a write names is checked before the write is built, and a copy's name passes
    `check_path`, so a path the index refuses is one the engine built. `WriteFailure::Path` is only
    for a path the caller named.
  - Specs: `protocol.md` §4.4 states the copy's path, cut on code points, its hex in lowercase, and
    what becomes of a copy that no name fits, a directory above it deleted or moved included; "Why
    it is safe" 3 cites the refusal it now relies on; section 9 says such a copy stays a conflict;
    section 5 lists `MAX_NAME_BYTES`. `suites.md` §2.4 lists the record hash bytes a copy's name
    shows, and `threat-model.md` §5 says that whoever sees those names and a sealed peer's records
    can tell which record a copy is. The engine's property tests run from the fixed seed other
    crates use (`testkit::proptest_config`).
  - Tests: `a_conflict_at_a_path_of_4077_bytes_or_more_is_resolved_by_a_write` (4 077 and 4 096
    bytes, written over by the copy's own writer),
    `a_conflict_copy_that_no_name_fits_is_never_replaced_unseen` and
    `a_tree_delete_above_a_copy_with_no_name_takes_it_only_past_a_later_record_of_its_writer`; unit
    tests of `copy_name` at both limits, with two-, three- and four-byte characters at the cut, a
    long extension, a leading dot and no dot; `a_copy_name_is_never_its_own_path`;
    `two_paths_never_share_a_copy_name`, two long names that keep one part, with records that share
    four bytes of hash; and `every_copy_name_passes_check_path`, 1 024 paths of the grammar up to
    4 096 bytes, each with a longer name beside it, whose record shares four bytes of hash, that
    must get another copy name. With main's `copy_name` and `write_error` put back, eleven of these
    twelve fail, the regression test with `Err(Path(TooLong(4097)))`;
    `a_copy_name_is_never_its_own_path` passes there, main's names being the path and more. With
    four bytes of hash in a shortened name instead of 16, both distinctness tests find two equal
    copy names; with the bound that keeps a shortened component shorter than the path's taken out,
    the own-path test and the property test fail.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, lints capped, every engine test):
    `copy_name`, `suffix`, `prefix`, `apply` and `apply_path` (`sync/disk.rs`), 31 caught;
    `write_error`, `Engine::promotions` and `Engine::decide_write` (`write.rs`), 8 caught and 2
    unviable (a `Default` the type lacks); `conflict_copy_name` (`inspect.rs`, which the
    simulator's oracle calls), 3 caught. None missed or timed out.

- Engine: two peers can no longer keep a chunk from an honest holder by taking turns (severity
  Medium). The in-flight table kept one ask time per hash, which every ask reset and a refusal or a
  disconnect left in place, and whenever a hash was free the first connection in handle order with
  room took it. So two cooperating key holders of any tier (ruling S-3; device identities cost
  nothing, threat model §3.2) that sorted before an honest holder could keep a hash from it for as
  long as they liked: one took the request and never answered, and the other was asked first each
  time the patience ran out, answered `CHUNK_NOT_FOUND`, which left its ask time as the hash's, and
  made its pass ready to ask again before the next expiry, by reconnecting or by reporting more
  chunks stored in its Status. Each entry now keeps one ask time per connection the request is
  outstanding on, a refusal or a disconnect drops only its own, the hash goes to another connection
  once every one of them was asked at least the patience ago, and the patience timer is armed for
  the latest ask still outstanding. That alone, the shape first proposed, still let the two peers
  hand the hash back and forth, each before its patience ran out, by reconnecting or by refusing
  and raising its count, since the first connection free to ask still took it each time. So a free
  hash now also goes round the connections that could ask for it then, in the order the engine made
  them, from the one after the connection asked last; one made since the round began, a reconnect
  included, or passed by it waits for the next round. Whose turn each hash is is worked out once per
  run of a folder's passes, not for each hash a pass looks at. The reviews of the first version
  found that a connection whose turn it was kept it without asking when it could not ask after all:
  its one slot taken by another hash, its pass past the hash coming to wait, or room it got in
  another folder's handler. A peer with one slot that answered within the patience then let the
  requester fetch one chunk of a withheld batch per patience, an honest peer with one slot left the
  honest holder idle, and a pass that came to wait kept a hash from the honest holder for good.
  Within one handler a connection can only stop being able to ask, so the passes now run again over
  those still able, with the turns worked out again, until none drops out: a connection that can no
  longer ask is passed over. Each connection gets at most one turn a round, of at most about the
  patience, and an honest holder that can be asked when its turn comes is asked within one round. An
  entry whose requests all ended stays until the end of its handler, so that the passes the handler
  drives keep the round, and the engine drops it then; each entry adds two numbers, and each
  connection one, so the tables keep their bounds. The threat model states the requirement and its
  residual (TM-22, cited from §3.3): a holder whose pass waits for a trigger after a
  `CHUNK_NOT_FOUND` cannot be asked, so one peer that takes the request and never answers keeps the
  hash from it until a trigger comes, which a quiet folder may never bring. That residual predates
  this change; a third pass trigger is a phase 1 question (the engine entry's "For phase 1").
  Freeing the hash to every connection once any ask of it was a patience old was the other shape
  considered: it ends the turns but has every connection ask for the hash at each expiry, so a peer
  that withholds can make each honest holder send every chunk. Found and reproduced by a security
  review of the chunk patience fix; the turns were found while fixing it, and the turns kept without
  asking by this change's reviews. Regression tests, each timed:
  `two_peers_never_keep_a_chunk_from_an_honest_holder_by_reconnecting` and
  `..._by_raising_chunks_stored` (the review's probe: before this change, node 2 asked the refusing
  peer five times in five minutes and the honest holder never; now at the first expiry);
  `..._by_taking_turns_reconnecting` and `..._by_taking_turns_refusing` (before, and with
  per-connection times alone, the honest holder never asked; now at the second turn); the control
  `a_chunk_one_peer_withholds_is_asked_of_an_honest_holder_once_another_refuses_it` (before, a
  patience late); and, from the reviews, failing on the first version:
  `a_one_slot_peer_that_serves_slowly_keeps_no_batch_from_the_honest_holder` (one chunk every 59 s
  and the honest holder never asked; now all eight by 119 s),
  `a_one_slot_peer_next_in_line_leaves_the_rest_of_a_batch_to_the_honest_holder` (the honest holder
  asked for none; now for seven at 60 s) and
  `a_turn_passes_on_when_a_pass_past_the_hash_comes_to_wait` (two folders: not fetched in an hour;
  now within two patiences). The residual's probe,
  `one_silent_peer_keeps_a_chunk_from_an_honest_holder_whose_pass_waits`, is ignored until the third
  trigger, beside its control. The test kit's `Gate` holds chosen frames on a stream and delivers
  them in one handler.

- Docs: spell the product's name "LicketySync", one word, as its domains and the slug
  `licketysync` do, throughout core, including the message that refuses a key of a newer suite:
  "this key needs a newer release of LicketySync" (`keys.md` §0.1 and §6.1). The `key_string` test
  vector changes in that message only. `protocol.md` §9 no longer says whom it is written for.
  `clippy.toml` adds the name to `doc-valid-idents`, so doc comments write it as a word, not as
  code. No behaviour changes beyond that message.
- Protocol: the chunk vector of `protocol.md` §8 item 9 now follows the spec. It carries the
  `keys.md` §9 item 6 chunk vector: the same 300 raw bytes sealed under the same fixed folder.
  Before, it sealed a string of its own, which its comment misnamed as "chunk". Its test checks
  the folder ID, raw bytes, stored bytes and both hashes against the keys crate's committed
  vector, so an implementer can follow one chunk from the keys vector into the protocol's frames.
  Every value derived from the chunk changes with it: the stored chunk, its two hashes, the
  request, the three replies, the two records that name it, the frames that carry them, and the
  four `message_parse` chunk fuzz seeds; the vector's description now names the keys chunk.
  Nothing else in the vector changes.

- Gate: four measured speed-ups, and sccache on one server of its own when it is installed. On the
  development machine (8 cores), timed step by step, a warm `gate.sh` took 901 s; with the four
  changes and sccache it takes 237 s when cargo-geiger's inputs are unchanged and 421 s when they
  changed. The time went to every test run twice at opt-level 0 (by nextest, then by the coverage
  loop) and to a cargo-geiger scan that rebuilds and rescans every crate on every run. Each part
  stays correct with builds running at once in several worktrees: every worktree keeps its own
  target directory, and what is shared (the geiger stamps, sccache's cache) is keyed by content.
  - **Test builds at opt-level 1** (`[profile.test]` in `Cargo.toml`): the workspace's own crates in
    nextest, the coverage loop, doc-tests, cargo-mutants and cargo-careful. The dependencies stay at
    3, debug assertions and overflow checks stay on, and dev builds stay at 0 (checked in cargo's
    unit graph). nextest took 224 s and now 28 s; the coverage loop 283 s and now 141 s; every
    per-file coverage row of the four crates is unchanged, in every configuration measured. One
    cargo-mutants shard (one mutant of each crate) took 346 s and now 155 s: the unmutated tree
    builds in 103 s instead of 53 and tests in 24 s instead of 235, and each mutant's build takes
    about 4 s instead of 1. Its time limit is twice the baseline's test time and at least 300 s, so
    it falls to the 300 s floor (it was 471 s here).
  - **The gate tests each crate once**: its nextest step leaves out the keys, protocol, index and
    engine crates, whose tests the coverage loop runs (28 s to 1.5 s); one variable in `gate.sh`
    names the four for both. CI's nextest jobs, on Linux, Windows and macOS, still run every crate.
    The coverage loop builds each crate with `-p`, so with the features it and its dependencies ask
    for rather than the workspace's union, and under `cfg(coverage)`; `gate.sh`'s header says what
    the gate leaves to CI.
  - **`ci/geiger.sh` skips a scan whose inputs passed before** (324 to 359 s to under a second). A
    passing run writes a stamp, named by the SHA-256 of a listing of its inputs that ends with a
    fixed line, in `$XDG_CACHE_HOME/licketysync/geiger` (else `~/.cache/licketysync/geiger`), a
    directory of mode 700, through a temporary file and `mv`, dated from the scan's start, and only
    when the listing after the scan equals the one before. A run skips only on a stamp that holds
    exactly its listing, when the stamp and its directory are the user's and no one else may write
    them, and when no file in cargo's registry sources or git checkouts is newer than the stamp (an
    edit during the scan included); a listing without its last line is an error. The inputs:
    `Cargo.lock`, `Cargo.toml`, `crates/*/Cargo.toml` and every `build.rs` under `crates/`; the
    script and the baseline; `rustc -vV` and `cargo geiger --version`; every exported `CARGO_*` (but
    `CARGO_TARGET_DIR`), `RUSTC*`, `RUSTUP_*` and `*RUSTFLAGS` variable, one whose name says token,
    credential, secret or password by name alone; the cargo configuration files in the repository's
    directory, each above it and `CARGO_HOME` (`ci/cargo-configs.sh`); the files under `crates/` in
    no crate; and the files of some crates. A crate's files are listed when it may use unsafe code,
    and then every file under `crates/` is, since it can compile another crate's; and when one of
    its files, matched whole as Perl patterns so that no comment or line break between tokens hides
    them, names `unsafe` (cargo-geiger 0.14.0 counts unsafe code that `cfg` leaves out, which the
    lint never sees), `no_mangle`, `export_name`, `link_section` or `debugger_visualizer` (whose
    attribute compiles a file in); holds a word that begins with `include`, but `included`,
    `includes` and `including` (an invocation, an alias, a name passed to a macro, a bare `include`,
    the verb in prose); assigns to something named `path` (`path`, then only whitespace, bytes
    beyond ASCII such as U+200E or U+2028, or comments, then `=` but not `==`: a path attribute,
    alone or in `cfg_attr`, or any other assignment), but `let path =` and `let mut path =`; lets a
    macro build an attribute (`#[$`, `#![$`, or a `$` inside `cfg_attr(` at any depth of
    parentheses, so that `m!(path)` passes the name in) or a name (paste's `[<`, which can join
    `include_str` from pieces); or holds a NUL byte, at which the whole-file match would split it;
    or when it has a file other than Rust (an `include_str!` of one fails the scan). The triggers
    fail closed: what only looks like one lists the crate, which costs a scan and nothing more.
    Today they list index, keys, net, protocol and sim (a message in one of its tests says
    "include"), so a change to their files scans; cli, daemon, decrypt and engine are left out. A
    crate may use unsafe code unless its `[lints]` is only `workspace = true` under
    `[workspace.lints.rust]` `unsafe_code = "forbid"`, no flag or configuration file names
    `--cap-lints` (rustc 1.99.1 lets it lower a forbid, and no later `-A unsafe_code` does), and no
    compiler or wrapper other than the sccache on `PATH` is named. Every run scans when the layout
    is not the simple one the listing covers (a `Cargo.toml` under `crates/` other than
    `crates/*/Cargo.toml`; a manifest with a backslash or a multi-line string; a dependency path
    that is not a crate under `crates/`; a target or build path that is not a file in its own crate;
    a configuration file with a backslash, a `[source]` or `[[include]]` table, or a key that names
    a source, a registry, a compiler, a wrapper, a path or an `include` of another file), when `CI`
    is set (no stamp read or written), and with `LICKETYSYNC_GEIGER_FULL=1`. Not inputs, and said so
    in the header: registry and git sources, other variables (those build scripts read, such as
    `CC`), the files another crate's macro compiles in (`sqlx::migrate!`, say), the content of a
    file outside `crates/` that a crate compiles in (a trigger lists the crate's own files, not that
    one) or of one compiled in by means no trigger names, and unsafe code that another crate's macro
    expands into a crate that forbids it (a Semgrep rule comes next); deliberate obfuscation beyond
    the triggers is left to CI's full scan and to review. TM-7 now says that the gate catches a
    change when its listing covers it, and CI, which scans in full, catches it otherwise on main,
    where it is fixed forward. `ci/test-geiger.sh` gains 419 cases (4 s to about 75 s), among them:
    unsafe code `cfg` leaves out, `include_str!` and `include_bytes!` of another crate's file with
    no new file in the crate, aliases, `include_proto!`, a comment between `include_str` and its
    `!`, `include_str` and a bare `include` passed to a macro, a path attribute (inner too) and a
    `cfg_attr` path split over lines or with a comment before `path` or `=`, U+200E, U+2028 and
    U+0085 between `path` and `=`, a NUL byte in a comment, `#[$p = $f]` with `m!(path "…")` and
    with `m!(let path = "…")`, `cfg_attr(all(), $a = "…")` with `m!(path)`, `cfg_attr(all(unix,
    not(windows)), $a = $f)` with `at!(path, "…")`, paste's `[<inc lude_str>]!`,
    `debugger_visualizer` with `gdb_script_file` and with `natvis_file`, and, skipped, prose saying
    "included", "includes" and "including", `let path` and `let mut path`, a parameter named `path`
    compared with `==`, and a name that ends in `path`; a nested crate, vendored sources of both
    kinds, a wrapper a configuration file names, both forms of a configuration `include`, a crate
    compiling another crate's file, an escaped TOML key, the variables, a registry edit before and
    during a scan, a stamp or directory others may write, the listing's last line, and an input
    changed during the scan with the cache emptied first. Each rule was broken in turn in a copy of
    the script, and the tests failed for each but three, each of whose cases another rule catches as
    well: a dependency path inside another crate's folder (the nested-manifest rule), every file
    listed when a crate may use unsafe code (each crate's own files are listed then too), and the
    `[[include]]` table (its `path` key). So was each part of the include and path triggers,
    narrowed and widened (21 copies), and the tests caught each but two that change nothing: `ing`
    in the include lookahead (no word that begins with "include" goes on with "ing") and the `\b`
    after `path`; so was each later trigger taken out (bytes beyond ASCII in the gap, the NUL check,
    `#[$`, the `$` in `cfg_attr`, `debugger_visualizer`, `[<`), and the tests caught each, as they
    catch the nested `cfg_attr` with a one-level pattern or with a numbered `(?1)`, which would name
    the include lookahead's group. Every case is bounded by timeout(1). Its earlier cases run with
    `CI` set, as CI runs the script.
  - **Dependencies' debug info as line tables only** (`[profile.dev.package."*"]`): backtraces keep
    file and line. The cold test build took 274 s and now 266 s, and its target directory 6.2 GB and
    now 5.3 GB. The override covers every package that is not a workspace member, the build scripts
    and proc-macros of the dependencies and their own dependencies among them (it outranks
    `[profile.dev.build-override]`), so those now carry line tables instead of none; the comment
    said only "the dependencies".
  - **sccache on one server only the user can reach**: `ci/rustc-wrapper.sh`, sourced by `gate.sh`
    and `ci/mutants.sh`, exports the absolute path of the sccache on `PATH` as `RUSTC_WRAPPER`;
    `SCCACHE_SERVER_UDS`, a Unix socket in `$XDG_CACHE_HOME/licketysync/sccache` (else
    `~/.cache/licketysync/sccache`), that directory and `licketysync/` above it the user's with mode
    700, so no other account and no TCP port reaches a server that runs whatever compiler a request
    names; `SCCACHE_CONF`, `ci/sccache.toml`, which names no remote cache; `SCCACHE_DIR`, always
    `cache/` there (a user's own value is ignored), since sccache's local cache takes one server at
    a time (its `docs/Local.md`), and `~/.cache/sccache` may have another, such as one on the
    default TCP port; and `SCCACHE_IDLE_TIMEOUT`, 3600 unless set: a server with nothing to do for
    an hour, longer than any quiet stretch of a gate or a mutants run, exits. Then, holding
    `start.lock` there (flock, waiting at most 60 s), it runs `sccache --dist-status`, which
    connects to the server or starts it, so that one server starts however many builds begin at
    once, in any worktree; and reads the server's statistics, which must name that `cache/` on local
    disk and the version `sccache --version` prints; `--dist-status` must report distributed
    compilation disabled. A server of another version (sccache upgraded since it started) is stopped
    and a new one started, still under the lock (builds of another gate compiling at that moment may
    then fail, never pass wrongly); a server with another cache or with distributed compilation on,
    or any step that fails or runs past 60 s (each is bounded by timeout(1);
    `LICKETYSYNC_SCCACHE_WAIT` shortens it for tests, and a value that is not a positive whole
    number of seconds means 60, said so), means no sccache, and the line printed says why and how to
    stop a stray server. Measured with sccache 0.19.0: six `--dist-status` at once started six
    servers on one socket (each server removes the socket before it binds), and under the lock one;
    six shells sourcing the helper at once left one server. `--show-stats` starts no server in
    0.19.0, and `--start-server` starts a second one beside a running server, so neither is used.
    sccache 0.19.0 has no setting that keeps a compiling client from starting a server when none
    answers, so one can start outside the lock after a crash, a stop mid-build, or an idle exit (at
    3600 s or at the user's own timeout); the header says so, and that such builds may fail, never
    pass wrongly, and the strays exit after their idle timeout. Checked beside a server on
    127.0.0.1:4226: ours listened only on its socket, the TCP server got none of its compilations,
    and each kept its own cache. No sccache, and none exported, when a wrapper is chosen already
    (`RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, or a configuration file that may name
    `rustc-wrapper` or `include` another file: cargo uses it); when `CI` is set; with
    `LICKETYSYNC_SCCACHE=0`; when any `SCCACHE_*` variable but `SCCACHE_CACHE_SIZE`,
    `SCCACHE_IDLE_TIMEOUT`, `SCCACHE_LOG` and `SCCACHE_DIR` is set; with `CARGO_INCREMENTAL=1`, with
    which sccache 0.19.0 refuses to compile ("incremental compilation is prohibited"; tested:
    `CARGO_INCREMENTAL=0` and `CARGO_BUILD_INCREMENTAL=true` or `false` compile, and cargo rejects
    `CARGO_BUILD_INCREMENTAL=1` with or without sccache); without flock; when the directories are
    not the user's alone, a chmod to 700 included, or the socket path is too long for a socket; or
    when the server cannot be reached, started or checked. sccache keys a Rust compilation on its
    arguments but `--out-dir`, `-L`, `--extern`, `--check-cfg` and `--diagnostic-width`, on its
    sources and the crates it links, on every `CARGO_*` variable but `CARGO_MAKEFLAGS`,
    `CARGO_REGISTRIES_*`, `CARGO_BUILD_JOBS` and `CARGO_ENCODED_RUSTFLAGS`, on each variable the
    crate reads as it compiles and on the working directory. So worktrees, each with its own target
    directory, share the registry and git dependencies (a second worktree took 864 of its 969 Rust
    compilations from the cache), but not the four crates that read `OUT_DIR` or those that link
    them, build scripts' probes of the compiler, or the workspace's own crates; `CARGO_TARGET_DIR`,
    when set, is in every key (a `--target-dir` is not), so cargo-geiger's builds, for which
    `ci/geiger.sh` exports it, share only within one tree; the C and assembly that build scripts
    compile through the wrapper too (cc-rs) are shared either way. Measured with an empty cache: a
    cold test build took 290 s filling the cache and 259 s in a second target directory set by
    `CARGO_TARGET_DIR`, against 266 s without; the second hit every C and assembly compilation (415)
    and no Rust one (0 of 213). The coverage loop with its target emptied took all 65 of its
    cacheable compilations from the cache; a cold gate's cargo-geiger scan took 242 s instead of 314
    (221 hits), and in a warm gate about 184 s instead of 324 to 359. A cold gate in a new worktree
    took 951 s with sccache (1638 s on main, without these changes). With sccache, cargo-geiger
    still matched the baseline, every coverage row was the same as without it, and two trees built
    at once against one cache each passed their own tests (828 and 829, the second tree's extra test
    only in its own binaries). `ci/test-rustc-wrapper.sh` (61 cases, each bounded by timeout(1), on
    a stand-in sccache that counts the servers it starts and stops; one case sources the helper in
    six shells at once and expects one start; others give it a server of another version, one that
    stays after its stop, one with another cache, one with distributed compilation on, a failing or
    hanging step, a lock held past the wait, and waits of `0`, `-5`, `abc`, `1.5` and empty) runs in
    `gate.sh` and CI's script job; `ci/test-mutants.sh` runs its cases with `LICKETYSYNC_SCCACHE=0`
    and checks that the listing and the run build through sccache when it is installed.
    `CONTRIBUTING.md` says where the socket and the cache are (a relative `XDG_CACHE_HOME` is
    ignored), the cache's size, the idle exit and the upgrade, and how to see the statistics, stop
    the server (never while a gate builds), clear the cache and find stray servers (`pgrep -a
    sccache`) without touching any other sccache server or the user's own `SCCACHE_DIR`.
  - Not changed: one target directory per worktree (one shared between trees let cargo take another
    tree's test binaries as fresh), and cargo-mutants' copy mode.
- Docs: `ci/rustc-wrapper.sh`'s header and the Gate entry above said compiled Rust is shared only
  within one tree and target directory; they now say what worktrees share and what they do not.
  `CONTRIBUTING.md` states sccache 0.19.0's one known limit: it hashes a compile-time variable that
  is unset the same as one set to the empty string, so a crate that reads it with `option_env!` can
  be given the other case's output. Nothing LicketySync builds depends on that today (of its
  dependencies' `option_env!` reads, only `wasm-bindgen-shared`'s `WBG_VERSION` would differ, and
  nothing sets it to the empty string), and CI builds without sccache. To rebuild past it: stop the
  server, clear the cache and `cargo clean` each workspace that built the crate (or `cargo clean -p`
  with that build's `--manifest-path`, `--target-dir`, `--target` and `--profile`), since cargo does
  not rebuild a crate when only the cache or the wrapper changes; and while such a variable is
  empty, run the gate with `LICKETYSYNC_SCCACHE=0`, since clearing the cache alone only changes
  which case is given the other's output. Each step was checked on a private server and cache.
  Comments and docs only.

- CI: a run whose jobs GitHub cancelled for lack of a runner is rerun, at most twice. The macOS
  queue left jobs unstarted for 15 minutes and then cancelled them ("The job was not acquired by
  Runner of type hosted even after multiple attempts"), turning a run red and needing a manual
  rerun, three times on 2026-11-17 (runs 44110056167, 44113762557, 44119568108). The new
  `.github/workflows/ci-rerun.yml` runs when CI completes, with `actions: write` and nothing else,
  and `ci/rerun-capacity.sh` decides. A job cancelled by a newer push through the concurrency
  group also has no steps, so the signal is GitHub's annotation on the job, a failure-level
  "The job was not acquired by Runner of type hosted", and not the empty step list alone. A run is
  left alone when any job that ran did not succeed (rerunning the failed jobs would rerun that
  real failure too: run 44110056167 had a Windows test failure beside a capacity cancellation),
  when it is not a push or a pull request of this repository, and after attempt 2. Just before
  the rerun the run is read again and left alone unless it is completed, still on that attempt and
  the newest CI run of its branch and event: rerunning an outdated run joins ci.yml's concurrency
  group and could cancel the newer commit's run. The workflow has `actions: write`, `checks: read`
  and `contents: read`, and checks out the default branch, never the run's commit.
  `ci/test-rerun-capacity.sh` runs the script on a stand-in `gh` that serves recorded API answers
  for the three runs (`ci/rerun-fixtures/`) and cases made from them.

- CI: `ci/test-mutants.sh` leaves no process running, whatever its caller passes on. On 2026-11-14 a
  run whose caller ignored SIGINT (a background job of a script does, and passes it on) left six
  running for good: in each of the two cases that wait for the budget's SIGINT, `timeout`, the
  stand-in cargo-mutants and its `tail`. A bash that starts with SIGINT ignored cannot trap it, so
  the stand-in never stopped; the case's outer `timeout` then stopped `ci/mutants.sh` alone, since
  `timeout` moves to a process group of its own; and the six held the descriptor of the cargo lock
  that the run's plain `flock` had passed down, so every other cargo command waited about 15
  minutes, until they were killed by hand. Both cases also failed, after 60 s each.
  - Each case starts `ci/mutants.sh` as a CI step does: no signal ignored or blocked, and no
    descriptor open but stdin, stdout and stderr. A few lines of Python do it; bash cannot reset an
    ignored signal.
  - Each case's processes carry a variable of their own. Any still running when the case ends are
    killed and fail it, and the EXIT trap kills those of the case or test running when the suite
    stops; bash 5.2 and 5.3 run that trap on SIGHUP and SIGTERM as well, then end by the signal.
    So does the suite on SIGINT, through an INT trap that restores bash's own handling and sends
    the signal again: untrapped, a SIGINT that comes while a foreground command runs is held until
    the command ends, then dropped as the command's own. Each kill scans `/proc` again until a pass
    finds none (at most 50 passes), and stops (SIGSTOP) every process a pass finds before it kills
    them (SIGKILL), so that none forks out of reach between the scan and the kill. The stand-in
    ends its child and waits for it before it exits.
  - Regression test, "the stand-ins left running on 2026-11-14": the suite runs itself again in the
    background, with SIGINT ignored and SIGTERM blocked, under `flock -o` on one lock inside a
    plain `flock` on another, and with its TMPDIR inside the suite's own directory, so that the
    cleanup removes whatever it leaves (a short name: the sccache case's socket path must stay
    under the 108 bytes of a Unix socket's). It must pass, leave no process running and free both
    locks. Added to the old suite, it fails: the nested run fails both cases and the SIGINT check,
    leaves the six processes (the test kills them) and holds the plain lock.
  - That run goes through `ci/reaper.py`, shared with `ci/test-download.sh`, which kills every
    process of the run when the suite ends, however it ends, SIGKILL included. Test: killed
    (SIGKILL) while a run of itself blocks in a case, the suite must leave nothing of that run and
    both locks free (without the reaper, the run is still there 30 s later and holds the plain
    lock).
  - Tests of each piece, each failing without it: the stand-in records the signals it inherited
    ignored and blocked and its open descriptors, read by grep and ls (without the descriptors
    closed, it sees the plain lock's); the launcher alone, under a caller that ignores SIGINT,
    blocks SIGTERM and passes a descriptor on (without the mask cleared, SIGTERM stays blocked:
    uutils' `timeout` clears its child's mask and GNU's does not, so only this check sees it on
    the development machine); the stand-in records its child's status (without its wait, none);
    three runs of the suite, stopped by SIGHUP, SIGINT or SIGTERM while a case blocks, must end by
    that signal, with no process left and their files removed, under their TMPDIR (without the kill
    in the EXIT trap, each leaves five); a fourth, sent SIGINT while a foreground command runs, must
    end by SIGINT once the command ends (without the INT trap, it ends with status 1); and a tree
    that keeps forking, up to 1000 children, started as a case is, must be gone after one kill
    (with a single pass and no SIGSTOP, hundreds are left) and must start with no descriptor but 0
    to 2 (without the launcher, it has the suite's fifo too, and in the run of the suite by itself
    the plain lock's, which a child the kill missed would hold). The suite takes about 6 to 10 s
    more on the development machine, and `ci.yml` says the ci-scripts job's steps take about 30 s.
  - `ci/mutants.sh` changes only in a comment: cargo-mutants 27.1.0 handles SIGINT whatever it
    inherited (ctrlc's `set_handler` replaces an ignored SIGINT), so the budget always stops it.
    Started with SIGINT ignored on a toy crate whose test sleeps 120 s, it stopped at a 30 s
    budget's SIGINT within the second ("interrupted", in the unmutated tree's tests) and left no
    process. `--kill-after` stays out: uutils' `timeout` 0.10.0, the development machine's, still
    sends its SIGKILL along with the first signal. `CONTRIBUTING.md` adds flock to what the suite
    needs.
- CI: `ci/test-download.sh` leaves no process running either, however it is stopped. Stopped by
  SIGKILL while it downloaded, it left its HTTPS server on 127.0.0.1 running for good; stopped by
  SIGTERM, its downloads (`timeout`, `ci/download.sh` and curl) for up to a minute, their timeout.
  Each held every descriptor the suite had inherited, so a caller's plain `flock` on the cargo lock
  would have stayed held as long. No run was seen to do it.
  - The server and each download start as `ci/test-mutants.sh`'s cases do: no signal ignored or
    blocked, and no descriptor open but stdin, stdout and stderr. The same few lines of Python also
    set Linux's parent-death signal, SIGTERM, which the kernel sends when the suite ends, by
    SIGKILL too: the server ends at it, and `timeout`, GNU's and uutils' alike, passes it on to the
    download's process group. They refuse (status 125) a command whose parent is not the suite,
    which also catches a suite that ended first; so each download is a simple command of the
    suite, not a subshell, and `wait` collects its status.
  - They carry a variable of their own: the group fails if any is still running at its end, and
    the EXIT trap kills them with `ci/test-mutants.sh`'s scan (SIGSTOP, then SIGKILL, until a pass
    finds none) before it removes the suite's directory, so that nothing of the suite runs once it
    has ended. An INT trap, as in `ci/test-mutants.sh`, ends the suite by a SIGINT that comes
    during a foreground command.
  - Not done: the server ending at the end of its stdin, or a time limit on it. The parent-death
    signal ends it, and the downloads, which neither would.
  - The suite runs itself (the tests below) through `ci/reaper.py`, which `ci/test-mutants.sh` uses
    too: SIGINT ignored, as a background job of a script has it; a child subreaper, which waits, at
    most 30 s here, for every process the run leaves; and the same parent-death signal, at which
    it kills every process under it (SIGSTOP, then SIGKILL, until a pass finds none), so that a
    run of the suite by itself does not outlive the suite either. Every process under it, not its
    child's process group alone: `timeout` moves each download to a group of its own. It refuses
    (status 125) a parent that is not the suite. The server's code now comes before the other
    groups, so that a run in a stop mode skips their cases and holds its requests in about half a
    second, however loaded the machine.
  - Regression test, "the server and the downloads left running by a stopped suite": the suite runs
    itself under `flock -o` on one lock inside a plain `flock` on another, with SIGINT ignored and
    its TMPDIR inside the suite's own directory. Once the server holds a download and a plain curl
    (a new step, `hold`), it is stopped by SIGTERM, then by SIGKILL, and must end by that signal,
    leave no process running, free both locks and have run none of the other groups' cases. Added
    to the old suite, it fails both ways: stopped by SIGTERM, the download (its subshell,
    `timeout`, `ci/download.sh` and curl) still runs 30 s later and holds the plain lock; stopped
    by SIGKILL, the server and both downloads do.
  - Regression test, "a run of this suite by itself left running when the suite was killed": the
    suite runs itself in a mode where it starts such a run, and is killed (SIGKILL) once that run's
    server holds its requests; nothing may be left, and both locks must be free. Without the
    reaper's parent-death signal, or without its kill, the inner run is still there 30 s later and
    holds the plain lock.
  - Tests of each piece, each failing without it: under a caller that ignores SIGINT, blocks SIGTERM
    and passes a descriptor on, a command started as the downloads are must see no signal ignored
    or blocked, no descriptor but 0 to 2, and SIGTERM as its parent-death signal; a subshell's
    command must be refused; without the parent-death signal, the SIGKILL run leaves the server and
    both downloads running; before the SIGTERM the test stops (SIGSTOP) the server and the
    downloads, so that without the EXIT trap's kill the SIGTERM run leaves the stopped server (a
    stopped process ends at SIGKILL only); a run sent SIGINT during a foreground command, in a new
    form of the stop mode, must end by SIGINT (without the INT trap, it ends with status 1); the
    stopped runs must run none of the other groups' cases (with the server's code after them, they
    do); and the group fails if its server is still running at its end. The suite takes about
    1.5 s more on the development machine (3.6 s against 2.1, the quickest of six runs each).
    `CONTRIBUTING.md` adds flock to what it needs.
- CI: the suites' runs of themselves, and `ci/test-mutants.sh`'s tree that keeps forking, leave less
  behind. `ci/reaper.py` also kills every process of its run at its time limit (status 142), where
  before SIGALRM ended it alone and left the run; it first writes a line for each, its PID and
  command line, to its standard error, so that a failing test still shows what was left. It passes
  on the signals its caller ignored (a gate run under `nohup` ignores SIGHUP) and resets only four:
  Python's own SIGPIPE and SIGXFSZ, and SIGTERM and SIGALRM, which it handles itself. Starting a
  command with none ignored is `ci/as_ci.py`'s job. Its docstring says that a SIGKILL of the reaper
  itself leaves the run to the suite's cleanup. `ci/test-mutants.sh`'s launcher of its cases and
  stop runs now has the parent-death signal and the parent check that `ci/test-download.sh`'s had: a
  SIGKILL of the suite left a stop run going for up to its case's minute. The two suites share it as
  `ci/as_ci.py`. The tree that keeps forking starts through the reaper too: its children do not get
  the launcher's signal, so a SIGKILL of the suite left them blocked for good. Both suites' kill by
  variable now prints what it finds before it stops and kills, so that nothing runs between the two
  kills. Tests, each failing without its change: sent SIGALRM, the reaper must leave nothing of its
  run (before, a bash and its child stayed) and name both; under a caller that ignores SIGHUP,
  SIGINT, SIGQUIT, SIGALRM and SIGTERM, its command must see the first three ignored and SIGPIPE,
  SIGXFSZ, SIGALRM and SIGTERM not; and `ci/test-mutants.sh`, killed (SIGKILL) while a stop run's
  case blocks or while the tree forks, must leave nothing (before, the stop run, or the tree's
  children, were still there 30 s later).
- Engine: a chunk request whose patience runs out is offered to the other connections even when
  another handler runs first at that instant (severity Medium). A handler other than the patience
  timer's that ran at or after the deadline before the timer fired (a peer's frame, such as the
  Status another peer sends on its tick, which falls on that instant when the hash was asked as the
  connections opened, or another timer due then) cancelled the timer: `InFlight::next_expiry` names
  only expiries after `now`, and `settle_states` took that for none due. The passes were not
  driven, so a peer that took the request and stayed connected without answering kept the hash from
  every other connection until something else drove them. A hostile key holder of any tier could do
  so at will: a frame of an unknown non-critical type costs it nothing after the first (protocol.md
  5), and a stream of them lands in that window, which defeated the patience's protection against a
  peer that withholds data or serves slowly (threat model §3.3; §3.10 and TM-22 for the bounded
  tables). `settle_states` now leaves a patience timer that is due armed until it fires; it still
  arms one only after `now`, so the timer never fires twice at one instant. The other fix
  considered, treating a passed deadline as fired at the start of every handler, works too, but
  leaves the timer armed with nothing noting it, to fire again for nothing; this one keeps the
  engine's note of the timer true and relies only on the runtime's rule that a timer past its
  deadline fires at the next opportunity, as every engine timer does. Found by engine mutants batch
  2 (`settle_states`' `!=` replaced with `==` survived: no test saw the timer go). The regression
  test `a_chunk_whose_patience_runs_out_while_another_handler_runs_is_offered_elsewhere` covers the
  timer alone, another peer's Status arriving at the deadline before the requester's own timers
  fire, and a handler with nothing to do and the silent peer's cheap frame, each at the deadline
  and 1 ms after it.

- Engine: a rename that would write one path twice is refused as the caller's mistake,
  `WriteFailure::RenameOntoItself` (new), and no longer returns `WriteFailure::Internal` and counts
  an engine bug (severity Low). A rename is a version at the new path and a tombstone at the old
  one, in one commit, and it first writes each conflict copy on the disk beside either path as a
  version at the copy's name (protocol.md 4.4, "What becomes of a conflict copy"). So a rename onto
  itself, between a path and the name of one of its copies, or between two paths with a copy of one
  name named one path twice in its batch, which the index refuses (`WriteError::DuplicatePath`): a
  caller's mistake showed as an internal error and raised the counter that honest runs keep at 0.
  Each is now refused up front, before anything is built and before `NoSuchPath`, since a copy is
  no file of its own until a write over its path promotes it; `Internal` is left to engine bugs.
  Two paths' copies share no name while a copy's name holds its whole path; the check stands for
  any naming that shortens it. A rename onto itself is refused, not done as nothing as POSIX
  `rename(2)` does: a write that returns `Ok` has signed a record and returns its hash, which the
  simulator's ledger takes for a record this device wrote, and a rename that changes nothing has
  none to return (after a conflict, not even one version); the engine's other mistakes of the
  caller, a bad path or nothing at the path, are refusals too. Found by the engine mutants batch 1
  reviews (the rename onto itself), by reading (a copy's name) and by the security review (a shared
  copy name). Regression tests `a_rename_of_a_path_to_itself_counts_no_engine_bug`,
  `a_rename_between_a_path_and_one_of_its_conflict_copies_counts_no_engine_bug` and
  `a_rename_between_two_paths_whose_conflict_copies_share_a_name_counts_no_engine_bug` (a planted
  copy slot).

- Engine: tests that catch the 25 mutants of the engine crate's first batch that the Mutants run
  on 9349d4f found surviving, and two more in the same functions that the unit tests alone let
  through. Tests only, and one test helper, `plant_and_restart`, which plants records and restarts
  under any config; no production behaviour changed. Each test checks what the spec states, and
  each kill was shown by cargo-mutants on its function.
  - The store (`store.rs`, 9; `protocol.md` §4.7 item 1, gap G6): a per-peer state loads back
    whether or not its last round was caught up; an entry that does not decode is counted once,
    whatever its kind (a record, a record kept only as a base, a base slot, the metadata, a
    per-peer state, a pending free), alone or all together.
  - Opening (`open.rs`, 3; §4.4, "Opening a folder"): a store of another folder's records and
    bases, as many of each, is misconfigured; reopening a store whose open changes nothing makes
    no commit.
  - The commit (`sync/commit.rs`, 6; §4.7 items 1 and 4; section 5, "Store failure"): a folder
    paused for a store failure frees no chunk until it resumes; a failed commit pauses only the
    folders its handler meant to change; the frees an open finishes are committed at that open; a
    round's end that drops nothing leaves the chunk book as it is, since the book is computed
    again only when the index changed what it is computed from; a write the index refuses keeps
    its own reason though its handler's commit failed (the first engine test to reach
    `WriteFailure::CounterExhausted`: a record held at `MAX_COUNTER`, under clocks just below it).
  - The disk, the connection and serving (3): a resolved conflict leaves no copy slot beside its
    path on any disk (§4.4, "Bases"); a connection that closes drops its index-sync tables at
    once, a reply under way with its page kept back over the send budget included (TM-22); a
    reply the engine holds for a request the connection does not know ends there and counts no
    engine bug (a defensive branch no honest run reaches).
  - Writes (`write.rs`, 4; §4.4, "What becomes of a conflict copy"; `MAX_CHUNKS`): the index's
    path refusal maps to `WriteFailure::Path`; a rename over a conflict first turns each copy into
    an ordinary file; a file of `MAX_CHUNKS` chunks is written, and one chunk more is too large.
  - Two more, which the unit tests alone let through: a write over a conflict keeps each copy's
    own size, kind and time (`write.rs` 406:63, `replace == with !=` in `Engine::promotions`); a
    version becomes its path's base in the handler that stores its last chunk (`sync/commit.rs`
    133:49, `delete !` in `Engine::run_transactions`, which put it there one handler late).
  - Mutants (cargo-mutants 27.1.0, `--timeout-multiplier 2 --minimum-test-timeout 300`, lints
    capped, the unit tests, every test process under `ci/mutants.sh`'s caps): every mutant of
    `decode_peer`, `load`, `Engine::open_one`, `Engine::run_transactions`, `run_folder`,
    `round_cleanups`, `Engine::failed_commit`, `apply_path`, `ConnSync::clear`,
    `Engine::reply_failed`, `write_error`, `Engine::promotions` and `Engine::seal`: 84 in their
    bodies, 82 caught and the two above missed, then caught; 24 that replace a whole function, 14
    caught and 10 unviable (a `Default` the type lacks). In those runs one, `Engine::reply_failed`
    replaced with `true`, ran until the memory cap stopped it; a third run over
    `Engine::failed_commit`, `ConnSync::clear` and `Engine::reply_failed`, with the tests as they
    are now, caught all 9 of their mutants by assertions, none timed out or stopped by a cap. Each
    of the 27 is caught by the test written for it. No mutant was found equivalent.
  - Two defects found while testing: a write, delete, rename or mkdir at a path of 4 077 bytes
    or more that has a conflict copy is refused with `WriteFailure::Path(TooLong)`, since phase
    0's copy name (the path, ` (conflict ` and eight hex digits) passes the 4 096 bytes of the
    path grammar, so that conflict cannot be resolved by writing the path, left for a change of
    its own; and a rename of a path to itself returns `WriteFailure::Internal` and counts an
    engine bug, since the index refuses a batch that names one path twice (`DuplicatePath`),
    fixed by the entry above, "a rename that would write one path twice".

- Engine: tests that catch the engine crate's second batch of surviving and timed-out mutants
  (Mutants run 43341050834, on 59783b1: 26 in `engine.rs`, `transfer.rs`, `issues/`, `pacing.rs`,
  `chunks.rs`, `conn.rs`, `pause.rs` and `runtime.rs`, 6 of them timed out), so that no mutant of
  the engine survives the weekly run unexplained. Tests and the test kit only; no production
  behaviour changed. Each test checks what the spec or the module documentation states.
  - The test kit fails a test that spins while it reads the clock: past 100 000 clock reads at one
    instant (under 4 000 in every unit test), a handler that loops or timers that fire again and
    again with no time passing fail the test at once. Before, such a mutant kept the unit tests
    from finishing, and the run counted it timed out rather than caught. Five of the six timed-out
    mutants hung so (`Instant::as_nanos` read as 0 or 1 by the engine's ticks and the test net's
    timers; a deferred commit armed with nothing deferred; the clock rule's timer for a folder that
    never opens; a `CHUNK_OK` with room waiting for room); the sixth (a refresh that judges every
    stored chunk again) failed no unit test. All six are caught now. The test kit's transport can
    also stop draining (`fill_on_send`).
  - What the tests check: an idle engine sets no timer, and the free tick and the deferred commit
    are set only while work waits for them (§4.7 item 1); a frame of an unknown non-critical type is
    answered `Unsupported` once and then ignored, each side counting its part (§2, step 4; the §5
    table); a `CHUNK_OK` the send queue has no room for waits and goes on `Room` once the queue
    drains; a connection whose Close is flushing counts for no folder (SEC N6); a chunk that arrives
    for a paused folder is not stored and is fetched again once the pause ends (§5, "Store
    failure"); a queued request the connection does not hold, which only a desync between the
    engine's queue and the connection's can leave, is dropped and not counted as an engine bug; a
    chunk that comes to lack below a pass is asked for when that pass ends, and a pass asks for all
    1 024 chunks a peer allows in one go (§4.6, "Passes"); a stored chunk is judged once; every
    chunk-book refresh is counted (RS-N1's test reads the count); the page estimate is no looser
    than its rounding.
  - With the lints capped and the unit tests alone, two more mutants of these functions survived:
    `transfer.rs` 48:30 `replace * with /` (a drive of four steps), caught now; and `engine.rs`
    494:17 (`replace != with ==` in `Engine::settle_states`: the chunk patience timer never set),
    left to the change that fixes the bug its test found (below).
  - A bug found, left to its own change: a handler that runs at or after the instant a requested
    hash's patience runs out, other than the chunk patience timer's own (a message, or another
    timer due then), cancels that timer without driving the passes, since `InFlight::next_expiry`
    leaves out an expiry at `now`. So the hash is not offered to another connection while the
    peer that took the request stays connected and silent (`crate::inflight`; §4.6, "Passes").
  - Nine mutants are equivalent, none skipped:
    - `engine.rs` 121:24, `-` with `+` and with `/` in `clock_days`: the protocol clamps
      `clock_days` to `MAX_CLOCK_DAYS` again when it builds the Hello, and nothing else reads it.
    - `issues/mod.rs` 368:13 (`<` with `<=`, `==`, `>`) and 370:17 (`<` with `>`): the check that
      the close reasons' numbers are distinct runs at compile time and holds, so no test can tell.
    - `transfer.rs` 48 (`+` with `-` and `*`, `*` with `+`): a drive takes at most 1 027 steps
      (1 024 requests, the most a peer allows, and two pass ends), below `DRIVE_STEPS` (2 052) and
      each mutated bound (2 044, 8 192, 1 030).
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, lints capped, unit tests only,
    where the weekly run's `cargo test` stops when they fail), over the functions these tests
    cover: 54 tested, 42 caught, 10 missed (the nine equivalent ones and 494:17), 2 unviable, none
    timed out. Of the batch's 26, 17 are caught, the six that timed out among them.

- Spec: make the specs agree where the documentation site's reviewers found them at odds, and narrow
  three claims to what holds. Spec text only. TM-18 and TM-37, and `threat-model.md` §1, §3.1, §3.9
  and §5; `keys.md` §1.3, §2.2, §3.2 to §3.4 and §6.3; `suites.md` ("Padding"); `protocol.md` §9.
  - What a sealed holder can test (`keys.md` §1.3): the table said it "cannot … test whether the
    folder holds a known file"; it now says it cannot by hashes, though chunk lengths can still
    show it once the chunker's key is recovered from files it knows or chose, as TM-14, `keys.md`
    §3.2 and `threat-model.md` §5 already said.
  - Padmé's precision, from the definition in `keys.md` §3.3: a padded length shows the length to
    within under 1/32 (about 3 %) from 64 KiB, under 1/16 (about 6 %) from 256 bytes to 64 KiB, and
    at most 15/129 (about 12 %) below 256 bytes. `threat-model.md` §5 said "within 12%" and
    `keys.md` and `suites.md` "about 3 %"; all three now give the three figures. The §3.3 table's
    16 KiB row was wrong (512 bytes, 32 sizes, 3 %) and now reads 1 KiB, 16 and 6 %, and the 6 %
    range is said to hold FastCDC's smaller chunks as well as small files and last chunks. A sealed
    part's length (§3.4) would be shown to within 16 bytes at a typical record's size (128 to 511
    bytes): about 8 % at about 200 bytes, up to about 12 % below 256 bytes; and under 1/16, about
    6 %, from 256 bytes, where the text said 12 %. The vectors of `keys.md` §9 are unchanged.
  - Browser invites (TM-37, `keys.md` §6.3, which now say the same; the spec author's reading of the
    plan's term, for the owner's review): a link made for the browser client to open, which cannot
    find a device by LAN discovery or the DHT; a native device makes one when its person says it is
    for a browser, and appends then the addresses a browser can reach it at and, in `c`, the hash of
    its WebTransport listener's certificate (valid at most 14 days). That listener is a device
    setting, off until turned on, which making a browser invite asks to turn on, saying what it
    shows (`threat-model.md` §5, "To a network observer"). The certificate's
    life is no expiry: a leaked browser invite gives the folder away like any key. The app or the
    CLI says, for a browser invite or a parcel link, that the link carries addresses. The browser
    client dials only the invite's addresses, and relays as its own settings allow; its own setup
    is phase 6's design.
  - LAN beacons (`threat-model.md` §5, §3.1, §1; `keys.md` §2.2): they cannot be linked by their
    hashes, but their port, number of folder hashes and Unix minute (which shows the sender's clock
    offset) are in the clear and link a device's beacons, across a changed address too. DHT lookups
    (§5, §3.9): the nodes a device asks see its address and the hashes it looks up.
  - The link's fragment (TM-18; the spec author's choice, for the owner's review): the client
    removes the fragment from the page's address whenever the page has one, a refused link's
    included, after reading the key when there is one (`history.replaceState`); what the browser
    recorded before, in its history and anything that syncs it, is a stated residual, so TM-18 no
    longer claims to stop leaks through history outright.
  - `protocol.md` §9 called a sealed peer's copy "encrypted backups"; it is an encrypted copy, not a
    backup against mistakes, since changes and deletions reach it.
  - Not decided here, for the coordinator: the archive's phase. `gates/phase-0.md` (the TM-35 and
    TM-41 rows) and the README's engine row put it in phase 5, while this file's entry for ac0739c
    ("to the archive (phase 1)"), CLAUDE.md's phase 1 list ("archived versions") and `keys.md` §7.3
    and §7.4 (unlinking keeps the archive, removing someone restores from it, and §11 puts §7 in
    phase 1) need it sooner.

- Spec: every connectivity setting is on, off, at default or unconfirmed and starts unconfirmed,
  the guided setup asks once and suggests a recommended set, a computer may coordinate hole punches
  for two devices that share the same one of its folders, and a public relay also coordinates
  punches (the owner's decisions of 2026-11-13: on finding devices on the local network, "Ask
  during setup", then "Ask, suggest using recommended options"; on port mapping, "Yes, this feature
  should default to on"; on who helps with punches, "Both (Recommended)" and then, on how broadly,
  "Narrow (Recommended)"; on a relay helping, "Yes, relays help too (Recommended)"; on "public
  trackers", "Yes, the DHT (Recommended)"; and on setup's "no" and on settings a later release
  adds, a settings model of "on/off/default/unconfirmed" in which "Modifying them turns them into
  on/off and a button would reset all settings to recommended defaults"). Spec text only: `net`,
  `daemon`, `cli`, `app` and `web` implement it in their phases. Nothing on the wire changes; the
  protocol stays major 1. TM-24, TM-25, TM-26 and TM-31, and `threat-model.md` §2, §3.9 and §5;
  `protocol.md` §3.1, §8 item 15's punch vectors and §9; `keys.md` §6.3.
  - The four states (TM-25). Every connectivity setting, the device's and each folder's, is on or
    off (overriding the default), at default (following its default, which the app always shows as
    on or off), or unconfirmed (not yet confirmed, acting as off). A device setting's default is its
    recommended default; a folder switch's is its device default, the device's setting. A new
    folder's switches start at default unless changed as it is made or joined, and confirming that
    confirms them, so a folder's switch is never unconfirmed itself. Changing a setting makes it on
    or off; a button resets every setting to default, and the settings screen shows each default's
    value beside it, while on the command line a reset and `settings confirm` print every setting
    they set and its value, since either can turn on a later or raised default never shown.
    Coordinating is at a chosen value (off, for the devices of its own folders, or for anyone), at
    default (for the devices of its own folders on a computer; not offered on a phone), or
    unconfirmed.
  - Before the answer (TM-25, TM-31). Every setting is unconfirmed: the six device-wide defaults
    (LAN discovery, direct connections, the DHT, public relays, Tor, and the hole-punch level,
    acting as never), port mapping, the DHT's server mode, relaying, coordinating, and the browser
    listeners (WebTransport and the secure WebSocket listener with its certificate, the person's
    own or Let's Encrypt's). WebRTC-direct, which the native side does not offer, is no longer named
    as a browser listener here or as a browser path in `suites.md`. The device contacts no host,
    opens no listening socket but the local API's and joins no multicast group; that keeps "The
    binary contacts no host the user did not turn on" and `allowed-hosts.txt`'s rule for LAN
    discovery's multicast and broadcast addresses. The owner's default of 2026-11-08, asking for
    punches through peers of a shared folder on unless turned off, is replaced.
  - The guided setup (TM-25). Its answer is a device setting, never assumed: closing the setup, or
    the settings screen unconfirmed, is no answer, and the setup asks again; no folder is made or
    joined until it has an answer. On the command line the setup is answered once no shown setting
    is unconfirmed: after a "yes" (`licketysync setup --recommended`, say, which sets every shown
    setting to default), after `licketysync settings confirm`, after a reset, or once every setting
    has been set. A "no" prints each setting's default and the command that sets it, and sets
    nothing, so alone it is no answer. Until then a command that would make or join a folder makes
    nothing: it asks again at a terminal, and without one names the command that answers. The setup
    explains each setting and what it shows, and suggests the recommended set: LAN discovery, port
    mapping, the DHT in client mode ("public trackers", which the owner confirmed means the DHT),
    direct connections and hole punching, using public relays, on computers coordinating for the
    devices of its own folders, and each folder's hole-punch level at the fourth ("any device it
    knows and any public relay"). "Yes" sets every setting it showed to default. "No" opens the
    settings screen with every setting at default, each showing its value, and nothing is active
    until the person confirms the screen, every setting staying unconfirmed until then (the
    coordinator's reading, for the owner's review; it replaces "no opens the settings with
    everything off"). Either way, a service that contacts a host or listens starts only when the
    first folder that uses it starts to sync and stops when the last such folder is paused or
    unlinked, and no folder syncs before the setup has closed and the person has confirmed making or
    joining it. Before a folder syncs, the six per-folder switches can be turned off for the device
    or a folder, and port mapping, coordinating, relaying, DHT server mode and the browser listeners
    for the device. The set never makes the device a relay, a DHT server or a coordinator for
    strangers; Tor stays off.
  - Settings a later release adds (TM-25) start unconfirmed. With a graphical app, the app asks once
    about each, explains it and suggests its recommended value, which, if chosen, makes it default
    (the coordinator's reading, for the owner's review; the owner: "When upgrading, we should be
    forthcoming with settings like this."); the command line reports it and suggests the flags. A
    later release that changes a recommended default so that it allows more (off to on, a more open
    hole-punch level, a wider coordinating value) makes that setting unconfirmed on every device
    that keeps it at default, and asks about it as about a new setting; one that allows less applies
    at once, and says so. Tests named in TM-25: nothing before the answer;
    "yes" sets every shown setting to default; services follow their folders; "no" shows defaults
    and turns on nothing until confirmed; a change overrides the default; reset sets every setting
    to default; a folder at default follows the device; a new folder starts at the device default; a
    phone coordinates for no one; no answer, a command-line "no" among them, makes no folder; a
    later setting, and a default that allows more, is unconfirmed until asked; the command line
    reports unconfirmed settings, and its reset and confirm print what they set.
  - Coordinating for the devices of its own folders (TM-25; the owner's "Narrow (Recommended)"; its
    admission is the spec author's choice, for the owner's review). A new value of the device's
    coordinating setting, beside "off" and "for anyone" (which stays off). It offers the punch's
    relay protocol, in identify and multistream-select, only on a direct connection where one of its
    folders is open, accepts a reservation or a request for a punch only there, and joins two
    devices only when both have the same one of its folders open with it, answering any other
    request for a punch NO_RESERVATION before any cap and then counting it only toward the
    requester's own caps, so it is never busy and the reserved device's punches are
    unaffected. A request on a connection with no folder open is answered
    first, RESERVATION_REFUSED or NO_RESERVATION, without regard to any table or cap, then counted
    at most toward the requester's cap by peer ID, never a source address's nor any cap the peers of
    its folders share, so a stranger learns nothing and uses up nothing a peer needs. It drops a
    reservation when the last such folder closes there. A device asks for a reservation once its
    folders' proofs there are answered and identify lists the protocol, in either order, and again,
    once, when a folder opens. Since a device cannot tell a coordinator's mode, it lists any
    coordinator that is a peer of one of its folders, whatever its mode, only in the peer exchange
    of the folders open between the two, never in an invite. Every other coordinator rule applies
    (64 KiB and 60 s, direct connections only, the same limits and tables); each side of a punch
    still filters the addresses it receives, and the device to be reached still admits the
    requester. It learns only that two devices of that folder connect, and when, and shows no one a
    share they do not already see (the owner's words of 2026-11-08:
    "B can safely coordinate if it is the same folder because B isn't going to get any information
    it doesn't already have"); one residual remains, stated in TM-25, §5 and `protocol.md` §9:
    "never strangers" holds only while its folders' keys stay secret. A removed person who still
    holds the old key is served until this device unlinks the old folder. `protocol.md` §8 item 15
    lists its vectors among `net`'s, two devices that share a folder with it but not the same one
    refused among them.
  - Port mapping (TM-26) is now a device-wide setting, unconfirmed until answered, in the
    recommended set, from phase 2; turning it off deletes the mapping. The client talks only to the
    default gateway (NAT-PMP and PCP on port 5351, replies only from it) and to SSDP's multicast
    address, accepts a LOCATION or control URL only when it gives the gateway's address itself (one
    that names a host is refused and never looked up), bounds every reply, parses XML with no DTD
    or external entities, and is fuzzed; TM-31 names those hosts, noting ff02::c rather than listing
    it. It asks the router of every network the device joins. While mapped, anyone on the internet
    can reach the port and learn what any connection shows before a folder opens, the protocols
    offered and a coarse folder count among it. The DHT (TM-24) is off until turned on, for the
    device or a folder; server mode is a device setting the recommended set never turns on.
  - A public relay also coordinates punches, within its limits, with no second switch: the owner's
    decision now, where TM-25 marked it the spec author's reading for the owner's review.
  - What the recommended set shows (`threat-model.md` §5, a new entry; TM-25's setup block; and
    `protocol.md` §9 in plain words): beacons to the LAN, with their port, folder count and clock
    offset, and what a LAN observer can confirm, recognise or learn by replay; the mapped port to
    the internet, and the asking to each network's router; the DHT's announcements and lookups;
    what a relay sees; at the fourth level, to every coordinator a punch uses, a stranger's public
    relay among them, that two devices are connecting, when, and their addresses, and, to the up to
    three coordinators a device keeps standing reservations with, its peer ID, its changing public
    address and when it is online; and, as a coordinator for its own folders' devices, only that two
    devices of one of its folders connect, and when, with the residual above.
  - Also: the TM-25 list item "Abuse, and its bounds", which ran into the item before it, is its own
    item again.
  - For the plan (Decisions; "Connectivity per folder"): every setting has the four states and
    starts unconfirmed; port mapping, the coordinating mode and the browser listeners are
    device-wide settings; the make and join flows show a folder's settings before it starts to sync.

- Index: remove by simpler code the two equivalent mutants that the second batch's tests left
  (`serve.rs` 123:56 and `index.rs` 964:44, equivalent by both reviews of that batch; the
  coordinator's ruling 5), rather than skip them.
  - `Index::since_plan` (`protocol.md` §4.5, "Serving an `IndexRequest`"): a reset's `redraw` is
    now `epoch == self.epoch()` alone. The reset is served only when the epoch is another's or
    `since` is above the local sequence, so with this side's epoch `since > local` already held,
    and its `>` with `>=` changed nothing. No behaviour changed.
  - `Txn::cursor_advanced` (§4.5, "Per-peer state" and "Cursors": a round's end sets the cursor
    and its epoch, and pushes move it on from there): a counted push now acts only on per-peer
    state already held for its epoch, raising the cursor to its `through` with `max` (a state left
    as it was is neither logged nor stored, as before). A push for a peer without state creates
    none. Before, one of epoch 0 made `{epoch 0, cursor through}`, a cursor no round's end set,
    and at `MAX_PEER_STATES` it could evict a real peer's state (TM-22); for any other epoch it
    did nothing, as now. No caller relied on it: the wire refuses epoch 0 (`IndexRequest`,
    `ReconcileReply`, `IndexRecords`), the connection counts pushes only from a round's end, and
    the engine applies that round's `RoundCompleted` before the `CursorAdvanced` it leads to, in
    one queue per folder; the fuzz target `index_ops` pushes only with epoch 1, which made no
    state before either, and the other tests push after a round's end.
    `a_counted_push_for_a_peer_without_state_creates_none_whatever_its_epoch` fails
    without the change (epoch 0, `through` 1, and at the cap);
    `a_counted_push_raises_the_cursor_of_its_epoch_and_never_lowers_it` holds the new form to
    what the old guard did.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, `--timeout-multiplier 2
    --minimum-test-timeout 300`), `-f` on `serve.rs` and `index.rs` with `-F` on `since_plan` and
    `cursor_advanced`, 16 mutants (the two files' field deletions included, whatever the `-F`),
    on 32321a2 with this change: 11 caught, 5 unviable, none missed or timed out; with
    `--cap-lints true`, 15 caught, 1 unviable (`since_plan` replaced with `Default::default()`:
    `SincePlan` has none), none missed or timed out. On eedfd6d, without batch 2's tests, each run
    also missed `index.rs` 560:34 (a field deletion in `Txn::renumber`), which those tests kill.
    `since_plan`'s new `==` with `!=` (124:31) is caught by `vector_digests` and
    `a_request_for_another_epoch_is_reset_without_a_new_epoch_whatever_its_since`;
    `cursor_advanced`'s `==` with `!=`, its body replaced with `()` and its `cursor` field
    deleted are caught by `vector_digests` and the second test above, the last two unviable
    without `--cap-lints true` (they leave a binding unused, which the workspace lints deny).

- CI: cap the lints in every cargo-mutants run, so that the mutants the workspace's denied lints
  hid are tested, under the owner's mutation-testing mandate of 2026-11-08 ("It's a mandate that
  we must be safe and secure."). `Cargo.toml` denies the `dead_code` and `unused` lints, and
  `ci/mutants.sh` did not tell cargo-mutants 27.1.0 to cap them, so a mutant that leaves a
  parameter, binding, import or item unused, as many replacements of a whole function body do
  (`replace State::replaces_any -> bool with false`) and some deletions of a struct field and
  replacements of a match guard, failed to build and was counted unviable, its tests never run.
  The run of 2026-11-12 (43341050834, on 59783b1) counted 1,400 of its 3,296 mutants so (1,320
  of them whole-body replacements, 16 match-guard replacements), against 1,705 caught and 154
  missed, so an unknown share of the mandate's backlog was hidden. Both reviews of index
  mutants batch 2 found it; one ran 31 such index mutants with `--cap-lints true`: 30 caught, 1
  missed (`state.rs:975:41`, match guard `*s == now.seq` replaced with false in `State::changes`).
  - `.cargo/mutants.toml` (new) sets `cap_lints = true`, the key cargo-mutants 27.1.0 reads from
    the workspace root's `.cargo/mutants.toml` (its `src/config.rs`; with it, `src/cargo.rs` adds
    `--cap-lints=warn` to the rustc flags of every build and test it runs, the unmutated tree's
    included). So the weekly job and any run by hand, an author's or a reviewer's, cap them, with
    no flag to remember; `--cap-lints false` or `--no-config` turns it off. Only the cargo
    processes cargo-mutants starts are capped; cargo never reads the file, so `gate.sh` and CI
    still deny the lints. The file says why, and `ci/mutants.sh`'s header and `CONTRIBUTING.md`
    point to it.
  - `ci/test-mutants.sh`: the stand-in cargo now records whether cargo-mutants 27.1.0 would cap
    the lints, by its rules. It reads its config file first, whatever the command line says of
    the cap: the file `--config` names, none with `--no-config`, or else the workspace root's
    `.cargo/mutants.toml`, which may be absent. A missing `--config` file stops it, and so does a
    file that is not TOML, holds a key it does not know (its `Config` is `deny_unknown_fields`;
    the stand-in lists 27.1.0's keys) or a `cap_lints` that is not a boolean. Then `--cap-lints`
    on the command line wins over the file (the real cargo-mutants 27.1.0, run with `--list
    --config`, exits 1 on an unknown key, a `cap_lints` that is a string and a missing file, and
    takes `test_tool` and `sharding`). 17 rows check the stand-in against those rules,
    `--config` replacing the tree's file both ways among them; breaking the stand-in four ways
    (unknown keys accepted, a missing `--config` file ignored, `--config` not replacing the
    tree's file, the command line not winning) fails them. Each case's root gets a copy of the
    repository's `.cargo/mutants.toml`, and a new check fails unless the listing and the run both
    cap the lints. Without the file, or with `cap_lints = false` in it, the check fails (run by
    hand on copies of `ci/`); `--cap-lints true` from `ci/mutants.sh` would satisfy it too. The
    script needs python3 3.11 or later (tomllib) and now checks for it first, saying so.
  - Measured on the keys crate, the smallest (unchanged since 59783b1), with cargo-mutants 27.1.0
    under `ci/mutants.sh`'s caps and limits on the development machine (8 cores), 564 mutants:
    without the cap 255 caught, 3 missed, 0 timed out, 306 unviable, as on 2026-11-12, in 18
    minutes; with it 414 caught, 3 missed (the same three), 0 timed out, 147 unviable, in 31
    minutes. All 159 that the cap made viable (158 whole-body replacements of 296, 1 match-arm
    deletion of 10 other mutants) were caught, 4.2 s each. Their logs without the cap show the
    159 failed on lints alone (unused variables and imports, items never used or read); the 147
    still unviable fail on compile errors no cap turns off (a missing trait or method, mostly; 9
    a constant evaluated at compile time).
  - The estimate for the weekly run (`mutants.yml`'s comment has the arithmetic): at keys' rates,
    with every unviable guard replacement or field deletion building (as did all 6 of an index
    sample that were unviable without the cap: 4 guards, 2 field deletions), some 730 of the
    1,400 are tested (engine 199, index 188, protocol 184, keys 159); at what a tested mutant of
    each crate cost on 2026-11-12 (engine 57 s, index and protocol 22 s, keys 5 s, hangs
    included), about 5.4 hours more over the run, 20 minutes a shard: shards of 57 to 104 minutes
    against the 38 to 87 of 2026-11-12, about two and a half hours in all; about 120 for the
    slowest were all 1,400 tested. Each shard keeps an hour of its 180-minute budget (a mutant
    that hangs costs its build and its test limit, twice its shard's baseline test time and at
    least 300 s: under 10 minutes on 2026-11-12; the job's `timeout-minutes` is 210, GitHub's
    limit 6 hours), so the 16 shards, the budget and the job's limit stay.
  - The backlog (139 missed and 30 timed out on 2026-11-07; 154 and 37 on 2026-11-12) will be
    re-counted by the next baseline run, which should report more missed: of the mutants the
    cap makes viable, those the tests do not catch (none of keys' 159; 1 of the index sample's
    31).
  - Reviewed 2026-11-13 by a1dcd7b1828867f62 (clean; nits taken; confirm: clean, checked against
    the real cargo-mutants 27.1.0 on all 17 rows) and ae3cd57c8275dd10c (blocked by two, a sample
    size and an override claim, now fixed; confirm: clean). Author a7ed89912312928bc. Landed as one
    squashed commit.

- Index: tests that catch 28 of the 30 mutants of the index crate's second batch that the Mutants
  run of 2026-11-12 on 9349d4f found surviving (all 30 still survived on eedfd6d), under the
  owner's mutation-testing mandate of 2026-11-08 ("It's a mandate that we must be safe and
  secure."). Tests only; no production behaviour changed. Each test checks what the spec states,
  and each kill was shown by cargo-mutants on its functions under `ci/mutants.sh`'s caps.
  - Step 3 (`protocol.md` §4.4; TM-22): a record that something held names, covers or forgets is
    obsolete only when it replaces nothing held, and is then ignored unverified. A cleanup that a
    held cleanup forgets, whose own groups forget nothing held, and a version covered at its tag,
    whatever its vector covers beneath its path (only a tree delete is judged by what lies beneath
    it), are judged obsolete with a garbage signature. A cleanup that a held cleanup forgets but
    whose own group forgets a record held, and a version that a held record names but that covers
    a version held at its tag, are verified, drop what they replace (step 6) and are not held.
  - Phase 0's expiry by the folder's own time on arrival, until the signed watermark (spec
    59783b1) replaces it in phase 1: a tombstone or a cleanup exactly its horizon behind `G` is
    held, one a microsecond older is expired.
  - The local sequence (§4.5): a record takes `MAX_LOCAL_SEQ` itself, nothing numbered afresh and
    the epoch kept; the next numbers every record held afresh from 1 in its order under a new
    epoch, records that were not numbered 1, 2, … before, and the store keeps the new numbers.
  - Serving (§4.5): a Since reply is done at its last page and not before; a request for another
    epoch is reset without drawing a new epoch, whatever its `since`.
  - Per-peer state (§4.5): a state exactly `PEER_STATE_HORIZON` old stays at a round's end and goes
    a microsecond later, as at the open; a peer's `MAX_PEER_NAMES` window ends exactly 30 days
    (`PEER_NAMES_WINDOW`) after it began, alike when a copy is judged and when the round's end
    counts names.
  - The store (§4.7 item 1): a change set of any one persisted part alone is not empty; a record
    kept only as a base leaves the store with its last base slot, so a reopen has nothing to
    repair; the memory store counts what it holds; an index is empty until it holds a record; a
    sealed holder keeps no high-water mark whatever its store holds (§4.4, "Opening a folder":
    "Sealed peers keep no mark").
  - Spec questions raised, for the coordinator's queue (no test pins an answer):
    - What a sealed holder's open does with a stored high-water mark, since §4.4's check of the
      stored mark ("Opening a folder") names no tier: one within the bounds a key holder's open
      accepts, one above what the records held and the clock floor justify, and one above
      `MAX_COUNTER`; and whether it reports any of them as corrupt. The code keeps none of them
      and reports none; the test pins only that no mark is kept (review A's F-1).
    - `Judgement::Obsolete`'s doc in the protocol crate ("Something held replaces it and it
      replaces nothing held: ignored") does not fit the label the index gives a record that is
      verified, drops what it replaces (step 6) and is then not held because something held names
      or forgets it (its rows are `ReplacesHeld`, then `Obsolete`). Queued for the protocol crate;
      the tests assert that such a record is not held and that its rows carry `ReplacesHeld`, not
      its label (review A's F-2).
    - `PEER_NAMES_WINDOW` (§4.5, "Stale copies"; §4.4, "at most `MAX_PEER_NAMES` … in any
      `PEER_NAMES_WINDOW`"): which end of a window is included (the code, and the test that pins
      it, take 30 days from its start, the start included and the end not); and whether "in any"
      means every window of that length, which the code's fixed windows, one after another, do
      not keep: up to twice `MAX_PEER_NAMES` across one boundary (predates this change; review
      B's N-2).
  - Equivalent, not skipped (for the reviewers and the coordinator): `serve.rs` 123:56, `replace >
    with >= in Index::since_plan` (where the reset's `redraw` is computed, the request's epoch
    being this side's already means its `since` is above the local sequence); and `index.rs`
    964:44 (958:44 in the run), `replace > with >= in Txn::cursor_advanced` (raising a cursor to
    the value it has writes the same state, which `State::set_peer` does not even log; without
    state for the peer the mutant differs only for epoch 0, which the protocol refuses on the
    wire and never counts).
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, `--timeout-multiplier 2
    --minimum-test-timeout 300`), every mutant of the covered functions, one file at a time:
    `index.rs` with `-F` on `Index::is_empty`, `Index::key_holder` and `Txn`'s `next_seq`,
    `renumber`, `expired`, `peer_names`, `cursor_advanced` and `forget_peers`, 44 tested (the
    file's field deletions included), 32 caught, 11 unviable, 1 missed (964:44, above); `serve.rs`
    with `Index::since_plan` and `SinceReply::is_done`, 11 tested, 9 caught, 1 unviable, 1 missed
    (123:56, above); `state.rs` with `State::replaces_any` and `State::changes`, 24 tested, 19
    caught, 5 unviable; `store.rs` with `ChangeSet::is_empty`, `MemoryStore::len` and
    `MemoryStore::is_empty`, 12 tested, 12 caught; none timed out. `index.rs`'s lines are the
    run's plus 6, moved by the F-1 and F-2 fix. The two equivalent mutants go in the change that
    follows, which writes both comparisons more simply (the coordinator's ruling 5).
  - Reviewed 2026-11-13 by a7222cd089df59e4c (blocked by two, a sealed holder's report and a
    judgement's label pinned where the spec says neither, now fixed; confirm: clean) and
    a23e89878894b04ba (clean; two nits taken; confirm: clean). Author ae0d453c2ab4bc489. Landed
    as one squashed commit.

- Index: fix the two bugs the mutants of the first batch found (F-1, F-2; both Low, confirmed by
  both reviews of that batch, the coordinator's ruling 7), each with a regression test named after
  it that fails without its fix.
  - F-1, an empty batch raised the high-water mark (`protocol.md` §4.4, "The writer's rule": the
    mark is the greatest counter of a record held or written). With the clock ahead of the mark,
    `Txn::write` of no change raised the mark to the clock less one, a counter no record holds, and
    staged it; at the counter ceiling it was refused with `CounterExhausted`. That could raise a
    false "corrupt high-water mark" at the next open after the clock was set back by more than a
    day, and carried a briefly fast clock into the counters written after it (TM-40). An empty
    batch now returns at once after the write-key check, signs nothing, stages nothing and is no
    error, at the ceiling too; a read or sealed holder's is still refused. The explicit raises of
    the mark after a write's records and a round's end's cleanups are gone, since holding each
    record already raises the mark to its counter (they were the equivalent mutants `write.rs`
    851 and 998), and so is the `total > 0` guard of the batch's ceiling check, which the early
    return made dead (the check now subtracts with saturation, as the round's end's does); the
    round's end's cleanups take their counters from a range zipped with them, the raise having
    been the only reader of its counter after the loop. The engine never writes an empty batch,
    and no caller relied on the raise.
  - F-2, an open that found entries the store could not decode drew no new index epoch, though
    §4.4 ("Opening a folder": such bytes are dropped as a record that fails its checks is), §4.5,
    §4.7 item 8 ("An open that dropped anything draws a new index epoch, once") and TM-9 say it
    must, so that every peer reconciles and sends again what the store lost. It applies today: the
    engine's store already counts such entries. The open now draws one, once, and reports it in
    `epoch_redrawn` (a store with no epoch, its metadata among the entries it could not decode
    included, gets its first epoch instead, and the flag stays false). For phase 1: the store
    leaves the entries it cannot decode in storage, of every kind (per-peer state and the markers
    of chunks to free too), so one that stays damaged redraws the epoch at every open, once each
    open, a cost TM-22 already bounds; phase 1's store, its damaged-store problem code and
    `licketysync doctor` should repair or remove them, and count the entries that carry records
    apart from the others.
  - Every record this device signs is held: a write's records and cleanups, and a round's end's
    cleanups, each come back held with its local sequence number, which the `.ok()` on holding
    them relies on and the removed raises had hidden. `sign_and_hold` and `end_round` now state
    it and why (the signed record passed a reader's steps 1 and 7 before signing returned it;
    step 7 keeps an applied held record's vector entries below its counter, at most the mark, so
    nothing held covers a fresh counter, and a cleanup has no path tag or path to be covered at;
    nothing can name a hash that did not exist). The test kit checks it after every write and
    round's end, with the mark at the last counter written, and
    `every_record_this_device_signs_is_held` runs it over random histories that each start with a
    round's end that has a note to clean up.
  - Mutants (cargo-mutants 27.1.0 under `ci/mutants.sh`'s caps, `--timeout-multiplier 2
    --minimum-test-timeout 300`): `write.rs` with
    `-F 'sign_and_hold|sign_plans|end_round|Txn<.*>::write'`, 28 tested, 19 caught, 9 unviable,
    none missed or timed out (851 and 998 gone with the code, and the guard's 741 with it);
    `open.rs`, 60 tested, 53 caught, 7 unviable, none missed or timed out, `replace > with <` in
    the new condition caught by the F-2 test alone.
  - Reviewed 2026-11-13 by a1292c2a800f8e08e (clean) and ab5b4ed68dcfa1e19 (clean), and for
    security by ac6435a24f7f0a627 (clean; its recommended test and the reviewers' doc points
    taken, then blocked by two doc points, now fixed; confirm: clean). Author a227cffbad659a18e.
    Landed as one squashed commit.

- Index: tests that catch 31 of the 33 mutants of the index crate's first batch that the Mutants
  run of 2026-11-12 (43341050834, on 59783b1) found surviving, under the owner's mutation-testing
  mandate of 2026-11-08 ("It's a mandate that we must be safe and secure."). Tests, and one count
  kept for them; no production behaviour changed. Each test checks what the spec states, and each
  kill was shown by cargo-mutants on its function under `ci/mutants.sh`'s caps.
  - The trees by path (`protocol.md` §4.4, "Judging a tree delete without a walk") are AVL trees:
    after every record held or dropped, no higher than an AVL tree of as many records can be (the
    Fibonacci trees' bound; the old check let one record stand three high), in five orders of
    holding and dropping, in random ones, and in the four rebalancing cases that random orders
    rarely reach (a node one higher on either side stays as it is; a drop over a balanced child
    takes one rotation), each found by a search over random orders against the mutated code. The
    count of nodes a query reads counts every node: a query that finds nothing reads at least the
    five nodes any correct search of its two runs reads, so that the cost bounds the tests put on
    the count cannot hold for a query that counts nothing. The trie of held tree deletes (§4.4
    step 3) finds those at and above a path as their definition does after any holds and drops:
    dropping one at a directory loses none beneath it.
  - Opening (§4.4, "Opening a folder"; §4.5; §4.7 item 8; TM-9): the open verifies the stored
    signatures across the threads it is given, and opens as on one thread (a count of the worker
    threads it spawns, kept per calling thread and only in test builds, shows it); the count of
    entries a store could not decode is reported; a record stored under `MAX_LOCAL_SEQ` itself is
    kept, not renumbered; per-peer state exactly `PEER_STATE_HORIZON` old stays and goes a
    microsecond later; a base whose record the store lost is cleared under a new epoch.
  - Writing and the round's end (§4.4, the writer's rule, "Its names", "Cleanup", the counter
    ceiling): an empty batch signs no record and drops none; the records of one write take
    consecutive counters, its cleanups last, and the high-water mark ends at the last; a round's
    end gives each cleanup its own counter, may take every counter up to `MAX_COUNTER` and refuses
    whole past it, its notes kept and its mark where it was; a write names only the noted copies
    its vector covers; a round's end pages its names by the record across groups.
  - Equivalent, not skipped: `write.rs` 851 and 998, the deletion of the high-water mark's raise
    after a write's and a round's end's records (holding each record already raises the mark to
    its counter), except, for 851, an empty batch. The change that follows removes both raises.
  - Two bugs found, both confirmed by the reviews and fixed in the change that follows: an empty
    batch raises the high-water mark to the clock less one when the clock is ahead of it, stages
    that, and is refused at the counter ceiling (F-1); an open that counts entries the store could
    not decode draws no new epoch, though §4.4 and §4.7 item 8 say an open that dropped anything
    draws one (F-2).
  - Reviewed 2026-11-12 and 2026-11-13 by aa7f4f11073e67597 (blocked by two, checks made after the
    transaction was undone and an empty batch's comment, now fixed; confirm: clean) and
    a72b69d321b34b4e7 (blocked by two, `verify.rs` 70:19 killable and a node-count test a correct
    refactor would break, now fixed; confirm: clean; a wording nit taken). Author
    aa9752a99cf60b7ae. Landed as one squashed commit.

- Spec: count the six connectivity switches in TM-25, and say what a folder keeps once deletions
  stop. Spec text only. TM-25 listed "the first five" of the plan's per-folder switches; it now says
  the plan lists all six (the hole-punch level too) and that a new folder starts from the
  device-wide settings (the owner's decisions of 2026-11-10 and 2026-11-11). `protocol.md` §4.4
  ("Cleanup") and §9 said a folder in which nobody writes forgets its deletions too, which the
  coordinator's ruling of 2026-11-12 contradicts: a write holder signs only when its candidate
  passes a deletion or a cleanup with a `because`, so once deletions stop no one signs, and the
  watermark-only and case-(c) cleanups of the last year stay held at every tier until the next
  deletion's watermark. Both now say so, and that it costs storage, never a file; TM-40 lists it
  with the other ways forgetting comes late; the §8 vector of a folder in which nobody writes
  says its watermark was signed earlier, and TM-22 and the other §8 vectors already agreed.
  - Reviewed 2026-11-12 by a3748f41ed973e0ea (blocked by one, a line width, now fixed; a nit taken)
    and a0e386c3000d820df (blocked by one, the entry's place, now fixed; confirm: clean). Author
    a0e9f6d9ef6b17df4. Landed as one squashed commit.

- Spec: forget deletions by a signed watermark, and drop the clock rule and expiry by the folder's
  own time (the owner's decisions of 2026-11-08, after the research on removing the protocol's
  dependence on clocks: "Switch", "After 365 days" and "Loose 10,000-year limit"; their answers
  of 2026-11-12: "A year after arrival, together", cleanups by "the same logic as the deletion of a
  file", and "a fixed ceiling"; and their decisions of 2026-11-12 on the questions and reviews of
  this change: on the ceiling's risk, "Accept, documented"; on late deletions, "OK, file comes
  back"; on a clock that jumps, "Accept, documented"; on the candidate, "Wait, never early"; on a
  faked date, "Still accept, documented"; and on a slow release, "Accept, documented"). Spec text
  only, the first spec change of phase 1: the index, the engine and the simulator implement it in
  their own changes. Until then the code does what phase 0 built: the clock rule (Hello's
  `clock_days`, `Close(CLOCK_OUT_OF_RANGE)` when the first folder opens, records from the future
  refused with `MAX_FUTURE_KNOWN`, a folder kept closed after its clock was set back), expiry by
  the folder's own time with `TOMBSTONE_HORIZON` and the 30-day `CLEANUP_HORIZON`, the fast-clock
  issue at `CLOCK_AHEAD_WARNING`, `MAX_COUNTER` at 2^62 and `CLOCK_FLOOR_MAX` at 2^61; the
  README's crate rows say so until those changes. TM-9, TM-17, TM-22, TM-40, TM-41 and TM-43, and
  `threat-model.md` §3.1, §3.2, §3.3, §3.6, §3.10, §3.12 and §5.
  - The watermark (`protocol.md` §4.4, "Expiry by the watermark", and "Cleanup", case (d)). A
    deletion is forgotten only by a write holder's signed decision: a counter, `forget_before`, in a
    cleanup's sealed part, below the cleanup's own counter (a writer fault otherwise), which every
    cleanup carries at the greatest value its writer holds. Every read and write holder forgets
    every tombstone, tree delete and cleanup at or below the greatest watermark it holds (`H`), in
    the commit that raises `H`, at open and on arrival, unverified; no version of a file or
    directory expires, live, archived (no horizon) or kept only as a base. `H` is a function of the
    records held and never falls while its cleanup is held, since no watermark at most `H` expires
    that cleanup and no honest cleanup case names it, so holders of the same records expire the
    same ones whatever their clocks, and exchanges converge (`protocol.md` §4.5); a commit that
    raises `H` and expires a record, or lowers `H`, owes a round on every connection where the
    folder is open, at once toward a peer that reports the read or write tier and at most once a
    day toward one that reports the sealed tier. A
    write holder keeps each deletion's and cleanup's arrival by its own wall clock, checks when the
    folder opens, when the device resumes from sleep and at least once an hour while it is open,
    and signs, at most once a day (within one opening by a monotonic clock that counts time asleep,
    across openings by its wall clock), its candidate: the greatest counter of a record it has held
    365 days that lies below every record it has held less ("Wait, never early"), when that is
    above `H` and passes a deletion or a cleanup with a group whose `because` is not empty, in a
    cleanup with no group unless
    another cleanup goes in the same commit. So a deletion is forgotten once
    some write holder has held it a year, and no younger one dated below it, whether or not it was
    online all year, and then on every device together; a replay at or below `H` is ignored for as
    long as `H` stands. A late arrival holds back its write holder's forgetting of the records dated
    above it for a year, and a dishonest writer, a peer that is a write holder's only link or a
    network attacker that cuts one off can hold forgetting back without bound: storage, never files.
    Cleanups follow the same rule, which replaces `CLEANUP_HORIZON`: the 100 000-file tree delete's
    3.4 MB of cleanups is kept a year or more, not 30 days. Sealed peers read no watermark and
    forget, as before, only by names (case (c)); they also hold the cleanups with no group until a
    write holder names them. A wrong or faked clock costs at most deletions forgotten early, never a
    version: a signer whose clock gains time signs early by as much; in the worst case one write
    holder whose clock jumps a year or more ahead (a mistyped year, a new device first synced with a
    wrong clock then corrected, a machine back after a year that boots with a wrong clock before its
    time is synced, or an outsider faking its date through unauthenticated network time or a fake
    cell tower) makes every device forget every deletion at once and undoes the deletions on their
    way; a device whose clock reads behind with little of the folder held dates its deletions below
    a watermark, which undoes them on arrival; and a fast clock's lead, carried forward, moves the
    watermarks ahead with the counters. Each way a deleted file comes back wherever a copy survives,
    at a device that never saw the deletion, at a sealed peer, or with a key holder that kept it.
    Arrivals at open, and on a device restored from a backup, are as the spec author chose (below).
  - Removed (`protocol.md` header, §3.1, §3.2, §3.5, §4.2, §4.4, §4.5, §4.7 items 2, 6, 7 and 8,
    section 5, §7, §8, §9): the clock rule's checks of the Hello (`clock_days`, Hello field 11, now
    reserved), of each record (step 4, records from the future, `MAX_FUTURE_KNOWN`) and of the store
    at open ("A clock set back"), with `CLOCK_RULE_LIMIT`, `CLOCK_OUT_OF_RANGE` (`CloseReason` 13,
    now reserved), the clock-rule issue and its remedy and the residuals the remedy left ("What
    adding the folder again leaves", and with it the open question of a per-folder writer generation
    for phase 1); the fast-clock issue and `CLOCK_AHEAD_WARNING`; expiry by the folder's own time
    `G`, `CLEANUP_HORIZON`, and what existed only for them (a cleanup raising the folder's time, "a
    folder nobody writes to forgets nothing"). The notes on main that said these stood "until the
    watermark change" are gone. The stored high-water mark's check at open keeps its day of slack as
    `MARK_SLACK`; `MAX_PEER_NAMES`'s 30-day window is `PEER_NAMES_WINDOW`.
  - Kept: version vectors and Lamport counters; the clock floor, a protection of the writer's own
    (the research's recommendation, kept by the coordinator); elapsed-time timeouts and the
    discovery windows; the display order. A key holder's views show a version's write time from
    `written_at`, never from its counter (`protocol.md` §4.4, §4.7 item 6).
  - The counter ceiling (`protocol.md` §4.4, "The counter ceiling"). `MAX_COUNTER` is 10 000 years
    of microseconds after 1970, 315 569 520 000 000 000, a constant every read and write holder
    checks alike with no clock (step 7, as before); `CLOCK_FLOOR_MAX` is half of it. A write holder
    that signs a counter at or just below the ceiling still exhausts the folder's counters: a stated
    dishonest-writer residual (the research's S2; `threat-model.md` §3.6; the owner's "Accept,
    documented"), which the clock rule kept out of reach until now. A stored high-water mark at
    `MAX_COUNTER` is accepted like any mark within `MARK_SLACK` of what the records held justify.
  - On the wire, within major 1 since nothing has been released (`protocol.md` §4.4 and section 6):
    `CleanupMeta.forget_before` (field 3); cleanups with no group, so step 1 takes 0 to
    `MAX_CLEANUP_GROUPS` groups and at least one name only when there is a group; a step-7 check
    that `forget_before` lies below the cleanup's counter; Hello field 11 and `CloseReason` 13
    reserved; step 4 left empty, the later steps keeping their numbers. Section 6 adds the watermark
    to what never changes within major 1. The largest Hello is now a 2 664-byte frame. `suites.md`
    records why the cleanup record keeps its label, `sig/cleanup`, though its layout changed:
    nothing had been released, a cleanup encoded before decodes as one with no watermark, and one
    with no group was malformed before; it uses no clock, and `CleanupMeta` still fits the 256-byte
    bucket.
  - Proofs (`protocol.md` §4.4, "Why it is safe"): 6, 10, 11 and 12 forget by the watermark, 10's
    empty-`because` groups justified by the watermark the cleanup itself carries; 8(c) loses the
    remedy's case; a new item 14, forgetting only by a signed decision, which costs reappearance
    only and no lost update, with what arrival order changes and the round a rise of `H` owes; §4.5
    "Why it converges" loses its exception for records from the future, and the layer's guarantee
    its "short of records from the future".
  - Tests (`protocol.md` §8): item 2 (the largest Hello, a Hello carrying field 11); item 6
    (cleanups with a watermark and with no group, with no group and no watermark, `forget_before` at
    and below the counter, the old 2^61 and 2^62 now writer faults, records far ahead of or behind
    the clock judged as any record); item 7 (a store years ahead of the clock opens; expiry by the
    watermark: a watermark arriving before and after the deletions it forgets, two concurrent
    watermarks, a replayed old deletion after a watermark, the cleanup carrying `H` lost at rest, a
    folder nobody writes to, the counter ceiling; properties (d), (e) and (g) lose the clock rule,
    and new (n), (o) and (p); a stored mark at `MAX_COUNTER` at reopen); item 8 (the round a rise of
    `H` owes); item 12 (a cleanup with no group at a sealed holder; a forgotten-record note above
    the watermark of the round's cleanup); and item 13, which was the clock rule at the handshake
    and is now the watermark's policy (the candidate, the old-record test without overflow, what
    holds forgetting back, the checks and the interval, arrivals at open, a device with a wrong
    clock, the worst case of a jump, a new device first synced with a wrong clock, a machine back
    after a year, a restored backup and the floor). "Who checks what" says so.
  - Threat model: TM-40 rewritten (versions by vectors, deletions forgotten only by a signed
    watermark, nothing refused for a clock, the worst case of a wrong or faked clock and its
    triggers, forgetting held back, the fixed ceiling); §3.1 (a network attacker can move a write
    holder's clock through unauthenticated time sync, and delay forgetting by cutting it off); §3.2
    (a read-key holder can hold forgetting back as a write holder's only link); TM-9 and §3.12 (no
    folder kept closed for its clock; arrivals a store changed at rest can bring forward); TM-17;
    TM-22 (no record from the future to verify; the life of a cleanup at least a year; up to one
    watermark a day per write holder and its cost; the index by counter and the cost of each rise of
    `H`; forgetting held back); TM-41 and TM-43 (the clock rule's exception and remedy gone; a wrong
    clock forgets early, every deletion at once in the worst case; a rise of `H` that expires a
    record owes a round); §3.3 (a sealed peer withholds or replays, reads no watermark, cannot make
    a holder take an expired deletion back, can hold forgetting back as a write holder's only link);
    §3.6 (exhaustion as a residual; signing a watermark; holding forgetting back); §3.10; §5 (no
    clock in the Hello; what case (c) and case (d) show a sealed peer; what a key holder reads from
    `written_at` and the watermarks). `keys.md` §0 (the clock floor stops at `CLOCK_FLOOR_MAX`),
    §3.4, §8.1 and §9 item 8, and its status line; `suites.md`'s signatures and status line.
  - The engine entry's spec question about a folder that becomes provable during a connection loses
    its clock-rule case (no folder is kept closed for its clock); the rest of it stands.
  - Fix round (2026-11-12), after the correctness, second and security reviews of the first draft
    and the coordinator's rulings on them: the owner's six decisions of 2026-11-12 written in as the
    owner's (the candidate rule is now "Wait, never early", no longer the spec author's choice); the
    worst case of a wrong or faked clock, and its triggers, stated plainly in §4.4, TM-40, §3.1,
    TM-43 and §9, the overclaims corrected ("Stops clock-skew attacks", "nothing left to protect",
    "comes back only where …"), and its vectors (§8 item 13); what holds forgetting back, the late
    arrival's delay and the three residuals (a dishonest writer, a peer that is the only link, a
    network attacker), with every "about a year" made "at least a year"; the round a rise of `H`
    owes (§4.5, "Round owed", "Cursors", "Why it converges"; §8 item 8); the checks at open and once
    a day of monotonic time, the interval by the wall clock and, when the clock reads earlier, by
    the monotonic clock within an opening (both changed in fix round 2, below), and the candidate
    and its cleanup in one commit; the rate
    and its cost (up to one watermark a day per write holder; 64 write holders: about 23 000 a year,
    9 MB, 1.4 s at open); the index by counter and the cost of each rise of `H`; case (c) judging
    each note again against its cleanup's watermark; a stored mark at `MAX_COUNTER` no longer
    corrupt; why `sig/cleanup` keeps its label (`suites.md`); the old-record test without overflow;
    and the nits: a version, not a tombstone, never expires; how `H` falls by a dishonest name; the
    owner's follow-ups cited and the arrival question quoted verbatim; what a quiet folder signs
    (stated then as about once a year, which was wrong: corrected in fix round 2, below); what a
    sealed peer learns from case (c) and (d), no longer overstated; a cleanup
    with no group and no watermark; a restored device's file missing until the watermark comes; the
    marks below added; "stamps" gone from §9; the clock floor's cap in `keys.md` §0; and history in
    parentheses trimmed where it was only history. Finished by a second author after the first was
    paused: a slow release needs no order of counters, which a sealed peer cannot read (§4.4, "What
    holds forgetting back"; `threat-model.md` §3.3); a holder of the read key can hold forgetting
    back too (`threat-model.md` §3.2); files forgotten early come back from a key holder's kept copy
    as well (`threat-model.md` §3.6); TM-40's closing claim made exact (it stops a clock from
    ordering versions and from having anything refused, and no longer claims that no clock decides
    what a device keeps); TM-41's rounds owed include a rise of `H`; §9's last "about a year or
    more" made "a year or more"; §4.7 item 6 hands the index the readings its interval needs; a
    write holder that keeps the folder open while it sleeps, where its monotonic clock stops, checks
    less often by the calendar and signs later (storage only), with its vector (a residual that fix
    round 2 removes, below); a clock that steps
    forward between opens, not only one set back, adds at most one watermark per open; and a new
    device first synced with a wrong clock and then sent a new deletion, whose counter is above
    every one it held, still forgetting every deletion it held (§8 item 13).
  - Marked as the spec author's choices, for the owner's review (all listed): the watermark as a
    field of a cleanup, not a record type of its own, with a cleanup of no group to carry it alone
    (case (d)), and what that shows a sealed peer; a cleanup with no group and no watermark valid
    and harmless, not a writer fault; every cleanup carrying its writer's greatest watermark; a
    `forget_before` at or above its cleanup's counter a writer fault; only write holders keeping
    arrivals (the owner asked "Can all devices track the arrival of the deletion record …?"); a
    record dropped and held again arriving again; the index by counter; the interval between
    watermarks a day; the monotonic clock for that interval one that counts time asleep, named per
    platform (`CLOCK_BOOTTIME`, `mach_continuous_time`, `QueryInterruptTime`), with the residual
    where none exists (fix round 2); no step between watermarks; the round owed when an expired
    cleanup drops a group `because` it, as for a deletion; arrivals at open checked against nothing,
    a missing one taking the open's reading, one later than the clock kept and young; a restored
    device keeping its backup's arrivals and records fetched again arriving anew; `MAX_COUNTER` at
    10 000 years of 365.2425 days and `CLOCK_FLOOR_MAX` at half of it; `MARK_SLACK` keeping the day
    of slack at open; `PEER_NAMES_WINDOW` keeping 30 days; step 4 left empty rather than renumbered;
    `TOMBSTONE_HORIZON` keeping its name with its new meaning, and §8 item 13 reused; and the
    reading in `suites.md` of why `sig/cleanup` keeps its label.
  - Marked as the coordinator's rulings of 2026-11-12, for the owner's review (all listed): a commit
    that raises `H` and expires a record owes a round (the first fix round); from fix round 2, a
    commit that lowers `H` owes a round too; a stored high-water mark at `MAX_COUNTER` accepted like
    any within `MARK_SLACK`; and the checks at open, on resuming from sleep and at least hourly,
    with the interval between watermarks counted within one opening by the monotonic clock alone and
    across openings by the wall clock, a reading earlier than the last signing's counting as passed;
    and, from fix round 3, a check that signs only when its candidate passes a tombstone, tree
    delete or cleanup with a group whose `because` is not empty (replacing fix round 2's "with a
    group"); a change of `H` owes a round toward a peer that reports the sealed tier at most once
    per `WATERMARK_INTERVAL` (replacing fix round 2's "none"), so that the reported tier, until then
    shown only, decides how soon; and the clock that counts time asleep read in phase 1 through a
    reviewed platform dependency or a platform-FFI crate.
  - Fix round 2 (2026-11-12), after the confirm review of the first fix round (K-1 to K-6) and the
    coordinator's rulings on it (1 to 6), each rule it adds marked as the coordinator's ruling of
    2026-11-12, for the owner's review; the owner's decisions are unchanged.
    - No echo (ruling 1, K-1; `protocol.md` §4.4, "When a write holder signs one", "Finding what
      expires", "How many", "How it is forgotten"; §9; TM-22): a write holder signs only when its
      candidate passes at least one tombstone, tree delete or cleanup with a group, so a check never
      signs only to forget earlier cleanups with no group (a cleanup with no watermark either
      counted with them, the spec author's reading). Before, each watermark-only cleanup, once a
      year old, became the next candidate, and a write holder that had signed daily kept signing
      daily for ever after deletions stopped (64 write holders: about 23 000 cleanups a year in a
      folder with no deletions). (Partly wrong, corrected in fix round 3, below: a case-(c)
      cleanup restarted the echo, and the quiet-folder figures in this item are superseded
      there.) What it leaves held: the watermark-only cleanups of about the last year, at most one
      per write holder per day, until the watermark that the next deletion, or cleanup with a group,
      brings. The
      first fix round's "a folder in which nothing more is deleted still signs about once a year"
      and "costs about one watermark-only cleanup a year" are corrected; where a sealed peer is met,
      a quiet folder costs about one case-(c) cleanup a year per write holder that meets it, and the
      watermark that forgets it. Vectors (§8 item 13, and item 7's property (p)): candidates passing
      only cleanups with no group, with and without a tombstone among them; a write holder that
      signed daily for a year and then holds no new deletion for two years, and the same with a
      later deletion, whose watermark forgets them all; the three-year quiet folder now signs once.
    - No round toward sealed peers for a change of `H` (ruling 2, K-2; `protocol.md` §3.5, field
      `ProofPayload.tier`, §4.4 "Expiry by the watermark", "How many", "How it is forgotten", §4.5
      "Rounds", "Cursors", "Round owed", "Why it converges", "Why it is safe" 14, step 6, §4.7 items
      4 and 6, "A device restored from a backup"; `keys.md` §4; TM-22, TM-32, TM-41): the round a
      rise of `H` owes is owed only on connections to peers that report the read or write tier (fix
      round 3, below, adds at most one a day toward a sealed peer), since the divergence it mends
      arises only between them, and a sealed peer's case-(c) cleanups come in rounds that happen
      anyway. The reported tier, until now shown only, decides this; a false report gains a peer
      nothing it could not have by withholding records or by opening the folder again on a new
      connection. The cost left, stated with a figure: 64 write holders each running one round a day
      with a sealed peer add at most 64 case-(c) cleanups a day, about 23 000 a year, 9 MB and 1.4 s
      at each open, as much again as the watermarks. Vector (§8 item 8): three write holders, a NAS
      and a rise of `H` (no round owed toward the NAS; one case-(c) cleanup at its next ordinary
      round), and the NAS reporting the write tier.
    - A cleanup's life of "at least a year" qualified wherever it bounds something (ruling 3, K-6):
      "(sooner while a write holder's clock is wrong or faked, TM-40)" in TM-22 (three places),
      `threat-model.md` §3.3, `protocol.md` §4.4 "Cleanup" (b) and (c), "How it is forgotten",
      "Stale copies at a sealed peer, and their bound" (twice), §4.5 "Stale copies" (twice) and
      §9; and in TM-22 and "Stale copies at a sealed peer, and their bound", that a clock faked
      forward again each day shortens every cleanup's life to a day, and with it the stale-copy
      bound, with its vector (§8 item 13: a clock set a year further ahead before each day's first
      check).
    - A fall of `H` owes a round too (ruling 4, K-3; `protocol.md` §4.4, §4.5 "Cursors", "Round
      owed", "Why it converges", "Why it is safe" 14; `threat-model.md` §3.6, TM-22, TM-41), on
      connections to read and write holders, since a deletion a peer pushed and this side ignored
      as expired is expired no longer. Vector (§8 item 8): Q and Z, a watermark W, a tombstone T
      below it, and a dishonest write holder's cleanup C naming W's cleanup (Z owes Q a round,
      which brings T); item 7's property (e) counts the rounds a fall owes.
    - A stored high-water mark at `MAX_COUNTER` is accepted like any mark within `MARK_SLACK` of
      what the records held justify (ruling 5, K-4; `protocol.md` §4.4, "Opening a folder"); the
      sentence that read two ways is gone. Vector (§8 item 7): a greatest held counter of
      `MAX_COUNTER` − 5 beside a mark of `MAX_COUNTER` (accepted, no report).
    - The checks and the interval (ruling 6, K-5 and the coordinator's amendment; `protocol.md`
      §4.4, §4.7 item 6, section 5's "Time" and constants, §8 item 13; TM-22): a write holder
      checks when the folder opens, when the device resumes from sleep, and at least once per
      `WATERMARK_CHECK_INTERVAL` (1 hour, a new constant) while the folder is open; within one
      opening the interval between watermarks is counted by the monotonic clock alone, across
      openings by the wall clock, a reading earlier than the last signing's counting as passed, and
      signing stays at most once per `WATERMARK_INTERVAL`. The monotonic clock for that interval
      counts time asleep (the spec author's choice, for the owner's review, which the coordinator
      asked to be made concrete): `CLOCK_BOOTTIME` on Linux and Android, `mach_continuous_time` on
      macOS and iOS, `QueryInterruptTime` on Windows (which includes time asleep, unlike
      `QueryUnbiasedInterruptTime`). So the residual of a device that sleeps with the folder open
      and signs late is removed where such a clock exists; where none does (a browser, phase 6:
      `performance.now()` may pause while the device sleeps), signing after a sleep can come late,
      which costs storage only. The two-hours-a-day vector is reworded (a device that opens at 8:30,
      after signing at 9:00 the day before, signs at its 9:30 check), the sleeping device's vector
      now signs about once a day, and the table's row no longer has an "otherwise passed" case.
  - Fix round 3 (2026-11-12), after a narrow check of fix round 2 (L-1 to L-5) and the
    coordinator's rulings on it, each rule it adds marked as the coordinator's ruling of 2026-11-12,
    for the owner's review; the owner's decisions are unchanged.
    - The echo through case (c) stopped (L-1; `protocol.md` §4.4, "When a write holder signs one",
      "Finding what expires", "How many", "How it is forgotten", §4.7 item 6, §9; TM-22): a case-(c)
      cleanup has a group, with an empty `because`, so under fix round 2's rule it made a write
      holder sign a year later, which forgot it at read and write holders while a sealed peer still
      held it, and the next round named it in a new case-(c) cleanup, for ever wherever a write
      holder meets a sealed peer. Condition (2) now counts only tombstones, tree deletes and
      **cleanups with a `because`**, with at least one group whose `because` is not empty (cases (a)
      and (b)); case-(c) and watermark-only cleanups never make a write holder sign. The five
      statements are corrected: once nothing more is deleted, the last year's watermark-only and
      case-(c) cleanups stay held at every tier until the watermark that the next deletion, or
      cleanup with a `because`, brings, and no case-(c) cleanup follows them. Vectors (§8 item 13):
      a case-(c) cleanup among those that sign nothing and a case-(b) one among those that sign; a
      write holder with a daily round with a sealed holder, daily deletions for a year and then none
      for two years (nothing signed after the watermark that passes the last deletion); property (p)
      extended.
    - Rounds toward sealed peers bounded (L-2; `protocol.md` §3.5, §4.4 "Expiry by the watermark",
      "How it is forgotten", "How many", step 6, "A device restored from a backup", §4.5 "Rounds",
      "Cursors", "Round owed", "Why it converges", §4.7 items 4 and 6, section 5's
      `WATERMARK_INTERVAL` row; `keys.md` §4; TM-22, TM-32, TM-41): a change of `H` owes a round
      toward a peer that reports the sealed tier at most once per `WATERMARK_INTERVAL`, a later
      change waiting until that interval has passed (one more bit and one monotonic time per folder
      per connection), so what such a change leaves at a sealed peer waits at most about a day, and
      the "64 a day" case-(c) figure is a bound for those rounds, with at most one more per round
      that comes for another reason. Vectors (§8 item 8): the three write holders and the NAS, with
      a second watermark an hour later whose round toward the NAS waits for the interval; the fall
      of `H` toward a sealed peer.
    - Wording (L-3): threat-model §3.6 and TM-32 say "a peer that reports the read or write tier";
      TM-32's "Enforced by" adds `engine`; step 6 says "a commit that lowers `H`".
    - Wording (L-4): §9 says no device signs only to forget earlier watermark-only cleanups, its
      own or another's; the "at most one per write holder per day" bounds (the Cleanup bullet, "How
      many", TM-22) add the one more per open that a wall clock stepping between opens allows.
    - L-5: a vector (§8 item 8) for the other false report, a read or write holder that reports
      the sealed tier (its round comes within the interval, nothing is dropped, both converge); the
      browser's late signing after a sleep among TM-40's causes of late forgetting; and a line in
      §4.7 item 6: the named clocks are not `std::time::Instant` on Linux (`CLOCK_MONOTONIC`) or
      macOS (`CLOCK_UPTIME_RAW`), so phase 1 reads them through a platform dependency that enters
      by a reviewed change (TM-8) or a platform-FFI crate under TM-7's exception.
  - Reviewed 2026-11-12 by afcb382db6ef4775f (correctness: blocked by four, now fixed),
    af68ac480b2578204 (second: one should-fix, now fixed) and a07fe659f19647435 (security: blocked
    by two, now fixed); the owner decided C-1, F-1, S-1 and S-2. Confirm a4aa1b35e5000b4d4 with the
    correctness and security passes: blocked by three, now fixed; check adf3d98e7e23c83ce: blocked
    by one, now fixed, then clean. Authors a1ae674b2ad1cf237 (paused) and a8c7f67f79e4fe833; fixes
    by a68ce86b3b09eec52 (paused), a64007399e63a4909 and a1260e098fe64bf5d. Landed as one squashed
    commit.

- Spec: make relays public only, let devices whose persons turn it on coordinate hole punches, and
  archive copies a device can no longer read (the owner's answers of 2026-11-03, "Yes, remove the
  old copy" and "drop the private/protected relay idea and only work with public relays"; of
  2026-11-04, to the spec author's questions on relays, "All three"; of 2026-11-08, on hole
  punching, its defaults and relayed connections, and on TM-22's "QUIC stream memory"; and of
  2026-11-10, on the reviews of this change). Spec text only: the engine implements the archive
  rules in a later change, and `net` the rest (hole-punch
  coordinators in phase 2, public relays in phase 7). Nothing on the wire changes; the protocol
  stays major 1. TM-1, TM-22, TM-25, TM-35, TM-41 and TM-42, and TM-9, TM-10, TM-14, TM-17 and TM-32
  for the relay wording; `suites.md` for the security protocol of a circuit.
  - Unreadable records (`protocol.md` §4.4, "A path with no heads"). A path all of whose live
    records are opaque (writer faults, or a newer release's version of an unknown `kind`) has, like
    a path whose versions a tree delete took, one base, at the path: the greatest tree delete held
    at its tag by record hash, or none. So a device that held the version such a record replaces
    takes its outdated copy off its disk, to the archive (phase 1), with each conflict copy of it
    that has not become a version at its own path, and every device on one release that holds the
    same records keeps the same disk there. A twin, or a head of a conflict, that the record does
    not name keeps the path's heads and its file. This removes the stated residual of the engine's
    fourth review round (S3-A, recorded in the engine entry below for the owner's review): such a
    path no longer keeps whatever its disk had, so two devices can no longer differ there. The
    device remembers the versions it so archived, as archived versions in the slots their bases
    held, and its next write at the path, or a tree delete above it, covers and names them, so that
    a device or sealed peer that missed the unreadable record drops the old version instead of
    bringing it back beside that write (the owner's decision of 2026-11-10, "Also what was
    archived"); a version it never had still stays beside the write as a conflict, by design. The
    copies stay in the archive until a version the device reads covers theirs, a head that does not
    cover it leaving them, past the archive's retention, now a
    setting (30 days by default), and with versioning off, and the engine raises a warning that says
    what the device can and cannot do (the owner's decision of 2026-11-10, "Until fixed. Warning
    notification. On desktops with a gui, a status bar indication and a system message. 30 days
    should be configurable."); the residuals are stated: the archive holds the only copy on each
    device that had it, a record of a kind no release knows takes the file off the disks until
    someone saves it and stays beside it for good, and a read holder cannot clear a fault. TM-35,
    TM-41 and §9 say so; §8 items 7 and 14 gain the vectors. The engine's
    `sync/disk.rs` and its module documentation, and the documentation of the `WriterFault` issue in
    `issues/mod.rs`, still carry the old rule until the engine change; so does the note there and in
    `crates/sim/src/oracle.rs` that a scenario planting opaque records must make the oracle's check
    (b′) skip such a path, which goes with the engine change, once these vectors run (the
    coordinator's ruling of 2026-11-10).
  - Relays (`threat-model.md` §2, §3.3, §3.9, §3.10, TM-25, §5; `keys.md` §2.1; `protocol.md` §3.1,
    §4.1, §4.4 and §9). Only public relays exist; no device relays for others, and none uses a
    relay, unless its person turned it on (serving per device, on computers only, never a phone;
    using per folder). TM-25 drops Private mode and states the limits a relay enforces, as
    requirements: a rate schedule by time of day and day of week, a cap on open circuits with a
    bounded queue (the plan's "Volunteer relay scheduling": busy, a time to retry and a place in the
    queue), a minimum transfer rate below which an idle circuit is closed when someone waits or
    after an idle time, caps per requester by peer ID and by source address, fair shares by deficit
    round-robin with the plan's yield when others wait, a cap on reservations of its own, and
    bounded state per requester in fixed-size tables that outlive a connection and never evict a
    live entry; reservations only on direct connections; a reservation names no folder, so a relay
    learns no folder ID; a relay never receives Hello; and relay control is the relay protocol's
    own, versioned with it (the plan), so `protocol.md` §4.1 reserves no range for it.
  - Hole-punch coordinators (`threat-model.md` TM-25, §2, §5, TM-42; `protocol.md` §3.1, §4.5 and
    §9; `keys.md` §2.2, §6.3; the owner's decision of 2026-11-08, which replaces their decision of
    2026-11-04, "Folder peers time punches", and its requirement that the device timing a punch
    prove a key to the folder). Any computer may coordinate punches once its person turns that on,
    off unless turned on, and never a phone (the owner's decision of 2026-11-10, "Computers only
    (Recommended)"). Every connectivity switch is a device-wide default that each folder may
    override, the hole-punch level among them, and a punch serves a folder only where, on both
    sides, its direct-connections switch is on and its level allows the coordinator (the owner's
    decision of 2026-11-10, "Both must allow ... Folders can override."). The levels, never, through
    peers of a shared folder (the default), through devices it is connected to directly, and through
    any device it knows and any public relay its person turned on, are cumulative and defined. The
    device to be reached keeps reservations with up to three coordinators and lists them only to the
    peers of its folders and in invites, never in the DHT (the owner's decision of 2026-11-10,
    "Peers now, alias later", with a phase 2 item for a rotating alias). Counting only the folders
    whose settings allow a punch through that coordinator, it takes a punch only from
    a peer of a shared folder, known by the peer ID that per-peer state now keeps, or from a
    requester that proves a key to one of its folders over the coordinator's circuit with the
    handshake up to the folder proof; it sends no address before that, and a removed person learns
    nothing through a punch (the owner's decision of 2026-11-10, "Known peers or key holders").
    Bounds: at most 64 KiB and 60 s a circuit; 4 at once and 10 in any minute for each requester and
    to each reserved device; 64 at once and 120 in any minute in all, about 7.5 MiB a minute and at
    most about 11.5 MiB in any one; reservations 2 for each requester by peer ID, 8 by source
    address and 128 in all, the longest idle dropped when others wait; reservations and punch
    requests only on direct connections; each side takes at most 8 global unicast addresses from
    the other, judged by the IANA special-purpose registries, an IPv6 one only within 2000::/3 or
    under 64:ff9b::/96, with the IPv4 address an IPv6 one carries judged too or the address refused,
    and takes part in a bounded number of punches; residuals stated.
  - Relayed connections (`protocol.md` §3.1, the coordinator's rulings of 2026-11-08 and
    2026-11-10). A side runs the sync protocol over a relayed connection only through a public relay
    it chose as a relay, only for the folders whose public-relays switch is on, and never on a
    punch-only circuit: one through a device it reserved with, or dialed through, only for a punch
    (S2-1 of the second review, confirmed by the owner on 2026-11-08: "I don't want random connected
    clients used as relays without the operator's consent"), or one whose stated limit is at most a
    coordinator's bounds, whatever the device in the middle says. A punch-only circuit carries only
    the channel set-up, identify, DCUtR and the admission handshake. A side closes a relayed
    connection when a folder's switch is turned off or a direct connection to the peer takes its
    place, and backs off after a refused or cut relayed session.
  - Circuits' security protocol (`suites.md` §2.6 and §3.1's rows, TM-1, §5's quantum entry;
    `keys.md` §2.1): TLS
    1.3 with X25519MLKEM768 between native ends, Noise only where a browser client is one end, a
    native dialer offering exactly one.
  - TM-22's residual (h), the owner's decision of 2026-11-08 on spike B's proposed phase 1 item
    ("Yes go with proposal for QUIC stream memory. 2.9 GiB in memory seems like a tremendous ask,
    especially for a browser. I'm concerned about this figure."): the sentence after (g) on QUIC's
    windows, which bound bytes and not memory, is now residual (h), **required before 1.0**, phase 1
    item "QUIC stream memory" beside (a) to (c), no longer proposed; TM-22 counts eight residuals,
    and §3.10 lists (h) among what an attacker can still do to the transport. (h) concerns the
    native program, whose QUIC connections, accepted and dialed, run on quinn, not the browser
    client, whose QUIC is the browser's own; the datagrams need only arrive back to back for GRO to
    coalesce them, with or without GSO. Beside (e)'s and (h)'s upper
    bounds (from quinn's 94 208-byte buffer: about 184 MiB, 5.75 GiB and 2.9 GiB), TM-22 gives the
    figures at 64 KiB a read as the realistic bound, since quinn copies only the bytes a read
    brought (about 128 MiB a connection for
    datagrams, 128 MiB a stream, 4 GiB across 32 streams and 2 GiB across 16), neither set measured;
    and (e)'s phase 6 item notes that a panic in the contained handshake task and an aborted
    handshake future also leave the QUIC connection open, which "closed explicitly on every failure
    path" already covers. TM-22 and §3.10 now name the per-requester tables of relays and
    coordinators, the lookup of per-peer state by peer ID and a device's punch counters, beside
    per-peer state, as the tables that outlive a connection, each of a fixed
    size. The plan's phase 1 work list and 1.0 gate are the plan scribe's to update.
  - Relay wording. A relay sees no record, so "a sealed peer or relay" of records is now "a sealed
    peer" (TM-9, TM-17, TM-41, `protocol.md` §4.4 and §9, where "Through sealed relays" is "Through
    sealed peers"); TM-32 no longer says a folder ID can come from a relay; `keys.md` §1.3's sealed
    tier and TM §3.2 forward ciphertext rather than relay it; TM-10's honest sender is a forwarder;
    TM-14 and `keys.md` §3.2 no longer say a relay sees chunk hashes; `keys.md` §4 and `suites.md`
    no longer say every relay knew the folder ID; the glossary's relay is used only for folders
    whose public-relays switch is on; TM §3.3 says a relay can cut a connection at a moment it
    chooses. The phase 0 gate record keeps what its reviewer checked, with dated notes that phase
    2's peer relay is now hole-punch coordinators. The status lines of the four specs say what
    changed.
  - Two corrections of main's own text, found while reviewing the clock repair this change no longer
    carries and kept: a write holder also issues a cleanup with a write whose faults do not fit
    (`protocol.md` §4.4, Expiry), and a cleanup is paged by both `MAX_CLEANUP_ENTRIES` and
    `MAX_CLEANUP_GROUPS` (Cleanup, and 4.7 item 6).
  - The clock repair of this change's drafts is withdrawn, by the owner's decision of 2026-11-08
    after the research on removing clock dependence: a signed watermark replaces expiry by the
    folder's own time, and the clock rule and its repair go, in a later change, the first spec
    change of phase 1. Until then the clock rule, "A clock set back" and expiry stay as they are,
    each with a note saying so (`protocol.md` §4.4, `threat-model.md` TM-40).
  - Ported onto 9a090fe (wip/spec-1103b, the owner's order of 2026-11-09: no rebase, so a
    cherry-pick of 2b44ab0) over the identical-heads fix (ebb6a67), the download retry (598e58a) and
    the small follow-ups (9a090fe). Conflicts: `protocol.md` §4.4 "Why it is safe" 8(a) (main's text
    kept, with "a sealed peer that withholds" for "a relay that withholds"), §8 item 7 (main's twins
    list kept, and the drafted "no heads from opaque records" cases added after the clock cases), §9
    "What can still go wrong" (main's two bullets, with the drafted archive clause in the first and
    "a NAS that holds back" in the second), `threat-model.md` TM-41 (main's residuals, with the
    drafted sentence on unreadable paths before them), and this file (both entries kept, this one
    first). The port's own changes, to make the two sets of rules agree: `protocol.md` "Why it is
    safe" 9 says that a record this release cannot read drops a version only by a name and that a
    path has no heads only when no live version is left, twins included, so an unnamed twin keeps
    the file and the file that leaves the disk is a copy whose version a named record has replaced;
    "A path with no heads" says that conflict copies leave with the file and that an unnamed twin
    keeps the path's heads; 4.7 item 6 tells the engine so; the drafted text's last "sealed peer or
    relay" in TM-41 (about withholding records) is "sealed peer", a relay reading no record;
    `crates/net/src/limits.rs`'s module doc names TM-22's residuals (a) to (h) and calls (h), "QUIC
    stream memory", required before 1.0 by the owner's decision of 2026-11-08, which main's TM-22
    had still called proposed (a doc comment only).
  - Fix round of 2026-11-10, on the three reviews of the port (correctness, fidelity, security; the
    coordinator's rulings 1 to 28, but 19, the plan's): the owner's four decisions of that day above
    and "Computers only", recorded as the owner's; C-1, archived versions; C-2, a conflict copy that
    has become a version at its own path stays (vectors for both orders); C-3 and S-6, punch-only
    circuits by stated limit, the middle's claim only turning sync off, the backoff, the SHUTDOWN on
    a switch turned off and the close once a direct connection exists, and only identify, DCUtR and
    the admission handshake on such a circuit; C-4, S-7 and F-8, the coordinators' list only to
    peers and in invites, and what each party learns (§3.9, §5); C-5, the levels made implementable;
    C-6, relay control the relay protocol's own and no Hello to a relay; C-7 and S-8, the §8 vectors
    (twin, one head of a conflict, both heads with the copy at its own path in both orders, the
    returning device with the same and changed content, an old release's tree delete over an
    opaque-only subtree), and a new §8 item 15 for relayed connections; F-1, the defaults stated
    (asking for punches on through peers of a shared folder, coordinating and relays off); F-2,
    coordinators take reservations and punch requests only on direct connections; F-3, "a public
    relay coordinates too" and 3.1's first ruling marked as readings; F-4, `suites.md`'s folder-ID
    wording; F-5, line widths; F-6, "all of whose"; F-7, phase 2's timing attributed to Q4 of
    2026-11-04; F-9, a note at "A clock set back"; S-1, the addresses a punch accepts and the caps
    on punches, with the residual; S-2, known peers or key holders; S-3, reservations capped apart,
    the idle dropped first, live entries pinned, the plan's yield, the denial-of-service residual;
    S-4, circuits' security protocol; S-5, the archive and warning rules with residuals (i) to
    (iii); and the nits of both lists (C N-1 to N-8, S N-1 to N-7): cleanup paging by both bounds in
    4.7, "Why it is safe" 9 and 10 on names this release cannot read, 8(a) "or could not read",
    unreadable records keeping no directory, "on one release", TM-22 (h) for dialed connections and
    GRO without GSO, no FolderProof for folders paused on a relayed connection, a relay cutting a
    reconciliation midway, the coordinator's view of peer IDs in §9, and a phase 7 note on relays
    that announce a low load. The phase 0 gate record's two rewrites of what its reviewer checked
    are back, with dated notes. The plan passages that the fidelity review found stale (old Q4, the
    clock repair) are the plan scribe's to update.
  - Fix round 2 of 2026-11-10, on the confirm review of the first (the coordinator's rulings on its
    findings K-1 to K-18, all taken). K-1: the copies archived on a fault are kept, past the
    retention and with versioning off, until a record this release reads covers or names their
    version (this device's next save, which covers it as an archived version, a save elsewhere made
    over it, or the record that took it, once read), until the version is a base here again, or, for
    one whose archived version failed its check at open, until this device next saves there; a head
    that does not cover it leaves the copy and the warning, and shows as a conflict as usual; the
    warning says that saving ends the keep, so restore first (`protocol.md` §4.4, 4.7 item 6, §9;
    TM-35, TM-41). K-2: a punch's addresses judged by the IANA special-purpose registries, an
    IPv4-mapped address as its IPv4 address (superseded in fix round 3: such an address is refused
    outright), one under 64:ff9b::/96 by the IPv4 address it carries,
    64:ff9b:1::/48, 6to4 and Teredo refused, 0/8 and 240/4 named, and a `net` test for each block
    and range (TM-25, §8 item 15). K-3: at admission only the folders whose own settings allow a
    punch through that coordinator count, for the lookup of a peer as for a key proof, every other
    folder paused in the admission handshake, and the public-relays switches play no part on a
    punch-only circuit; each coordinator is listed only over connections where such a folder is
    open, and in invites to such a folder (`protocol.md` §3.1, §3.5 step 2, §9; TM-25, §3.10, §5;
    `keys.md` §6.3). K-4: archived versions stay beside the base a slot takes later, bounded by the
    records that take a path's heads (TM §3.6), and one is dropped when the same record is held
    again or becomes a base again; `S` is a set (`protocol.md` §4.4, "Bases" and "What a device
    remembers"). K-5: `suites.md` §3.1's `rustls` and libp2p rows name circuits, native Noise on a
    circuit allowed only from phase 6 with a browser end, and §2.6 counts six TLS configurations
    from phase 2. K-6: §9 says what a punch can still send at someone else, at most 160 short bursts
    a minute. K-7: §8 item 7 gains a tree delete taking archived versions and its cleanup naming
    them, an archived version dropped by a name and by a tree delete, one failing its check at open,
    the returning device in the other order, an archived version held again, a second loss of heads,
    and the cases of K-1 and K-14; item 15 gains the two sides judging punch-only differently, the
    backoff back to 1 minute after a completed round, and the cases of K-3, K-8 and K-15. K-8: the
    admission handshake runs on a stream only the device to be reached opens, and only for a
    requester it does not know; the requester pauses every folder there and answers a FolderProof
    REJECTED; 3.5 step 6 and `PROOF_TIMEOUT` are qualified, the punch attempt's 10 s bounding
    admission and punch. K-9: the device in the middle receives no Hello as relay or coordinator,
    and one that is also a folder's peer syncs over a connection of its own (`protocol.md` §3.1,
    TM-25). K-10: losing per-peer state also loses admission by peer ID (4.5). K-11: TM-42, unless
    they still share another folder; TM-41, on a device with the write key. K-12: §8 "Who checks
    what" gives item 7's engine cases to the engine. K-13: the §3 diagram shows circuits. K-14: a
    stated residual, an archived version beneath a tree delete that the pruned vector leaves
    uncovered gets no tombstone (`protocol.md` §4.4 "A tree delete", 4.7 item 6). K-15: a circuit
    refused at admission counts toward the device's caps through its coordinator, not those in all,
    with the cost stated (TM-25, §3.10). K-16: `suites.md` "Circuits": phase 6 takes the browser
    mark only from sources the device in the middle cannot alter; `keys.md` §2.1 points to the
    quantum caveat. K-17: TM §3.6, faults let a write holder keep copies past the retention,
    bounded, nothing amplified. K-18: `keys.md` §2.2, the relays a device keeps reservations with
    are not in the DHT either.
  - Marked as the spec author's choices, for the owner's review (all listed): the relay's schedule
    read in its local time; the connection cap counting circuits, with reservations capped apart (2
    by peer ID, 8 by source address, 256 in all at a relay; 128 in all at a coordinator), the
    idle-longest reservation dropped, and the queue's bound; a source address as an IPv4 address or
    an IPv6 /64; least-recently-active eviction of unpinned entries, in tables of 4 096; the levels'
    names and meanings (cumulative; a peer of a shared folder by the peer ID per-peer state keeps,
    any folder still held; "connected directly" as dialed by this device or with a folder open;
    "knows" by the sources a device's settings allow; a public relay as a coordinator only at the
    fourth level, for folders whose relay switch is on); the announcement by registering the punch's
    relay protocol, seen through identify; up to three reservations, their renewal, a requester
    reading three coordinators and trying two at once; at most four FolderProofs on a punch-only
    circuit, counted by the device to be reached (fix round 3); on every circuit, only the side the
    circuit reached opening a stream of the sync protocol (fix round 3); a refused requester sent
    `Close(NO_COMMON_FOLDER)` once the handshake's stream is open (fix round 3); in fix round 4, the
    FolderProofs past the fourth answered REJECTED, not closed, the caps in all checked at the
    moment of admission, the dialing side closing a public relay's circuit that brings no stream
    within `HELLO_TIMEOUT`, and the side's own and anycast addresses refused, with no SO_BROADCAST
    on a punch's sockets; the admission handshake on a stream that only the device to be reached
    opens, and only for a requester it does not know, the requester pausing every folder there, the
    punch attempt's 10 s bounding admission and punch in place of `PROOF_TIMEOUT` (fix round 2); the
    relayed-session backoff (1 minute, doubling to an hour); the punch caps (8 addresses; 2 at once
    and 6 a minute through one coordinator; 4 and 20 in all; 10 s an attempt; 64 coordinators'
    counters; 4 and 10 to one reserved device) and every other bound, starting values fixed in phase
    2; the addresses a punch accepts, judged by the IANA special-purpose registries with embedded
    IPv4 judged too (fix round 2), IPv4-mapped addresses refused outright, an address under a NAT64
    prefix that a side knows for its own network judged by the IPv4 address RFC 6052 places in it,
    and 192.0.0.0/24, 192.88.99.0/24 and 2001::/23 refused whole (fix round 3); a circuit refused at
    admission counting toward the caps through its coordinator and not those in all, with its cost
    (fix round 2); the archived versions' order in `S` (last, by the display order's rule), their
    being taken by a tree delete too, and when they are dropped (a write, an applied record covering
    or naming them or an applied tree delete covering them, or the same record held again or a base
    again; no longer at the deletion horizon after archiving, which fix round 2 removed, since a
    copy's keep now ends only when its version is covered); the copies' retention once the keep ends
    (the archive's retention from then, none with versioning off); a tree delete that covers an
    archived copy's version ending its keep (a reading, fix round 2); unreadable records keeping no
    directory; and circuits' security protocol (TLS between native ends, Noise only with a browser
    end, a native listener taking Noise on a circuit only from phase 6). Marked as readings for the
    owner's review: "a public relay coordinates too" and 3.1's first ruling (a folder syncs over a
    relayed connection only where its relay switch is on, others paused there).
  - Fix round 3 of 2026-11-10, on the re-confirm review of fix round 2 (its findings Q-1 to Q-8, all
    taken; the coordinator's brief chose the simpler safe answer for each of Q-3's three). Q-1: at
    open, the archived versions count with the bases, both for "A clock set back" and for the stored
    high-water mark, so that a mark cannot be lowered below an archived version from a fast clock,
    which would have made the next write carry that version's dot at or above its own counter, a
    writer fault on every device (`protocol.md` §4.4 "Opening a folder"; §8 item 7's new vector, and
    property (m)). Q-2: an IPv6 address a punch takes must also lie in 2000::/3, unless it is under
    64:ff9b::/96, so fec0::/10, ::/96 and the rest of ::/8 are refused (TM-25; `net` test lines in
    §8 item 15). Q-3: an IPv4-mapped address is refused outright; an address under a NAT64 prefix
    that a side knows for its own network, from its network's announcement (PREF64) or its system
    and never from a DNS lookup, is judged by the IPv4 address RFC 6052 places in it, and one under
    a prefix it cannot know is a stated residual (TM-25, §3.10, `protocol.md` §9); 192.0.0.0/24,
    192.88.99.0/24 and 2001::/23 are refused whole, their anycast addresses reaching a service near
    the sender (the 6to4 relay block beside the review's two, by the spec author); and the residual
    of the addresses names the device's own network's public ones. Q-4: a device takes a STOP only
    from a device in the middle it holds a reservation with, answering any other NO_RESERVATION, and
    an attempt counts toward its caps in all only once it admits the requester (TM-25, `protocol.md`
    §3.1). Q-5: on every circuit only the side the circuit reached opens a stream of the sync
    protocol, and refuses one the other side opens; the fifth FolderProof is counted by the device
    to be reached, the requester answering the other side's proofs REJECTED up to
    `MAX_PROOFS_PER_CONNECTION`; a requester refused once the handshake's stream is open gets
    `Close(NO_COMMON_FOLDER)`, one refused before it no Close; `PROOF_TIMEOUT`'s constants row, the
    Close code's comment and section 5's rows say so (`protocol.md` §3.1 and its summary of
    2026-11-10, §4.2, section 5; §8 item 15). Q-6: once no record this release cannot read is left
    at the path (a save made elsewhere named the fault without covering the version), the warning
    names none and says that the file at the path was not made from the archived copy; a device that
    still holds that version as a head shows the conflict (`protocol.md` §4.4; §8 item 7's engine
    vector). Q-7: a sealed peer can replay a fault, or a record of an unknown kind, after the
    version it names came back from a forgotten deletion, to have it archived and kept past the
    retention again, bounded by the folder's history (TM §3.3 and §3.6). Q-8's two corrections are
    to fix round 2's commit message, for the coordinator's squash message: K-4's bound is the
    records this release cannot read that write holders sign, not only faults, and K-1's keep also
    ends, for a copy whose archived version failed its check at open, when this device next saves at
    the path.
  - Fix round 4 of 2026-11-11, on the narrow check of fix round 3 (its findings R-1 to R-5 and one
    observation, all taken; spec text only, nothing on the wire changes, protocol still major 1).
    R-5: fix round 3's paragraph rewrapped to 100 columns. R-1: the caps in all are checked at the
    moment of admission, counting the attempts already admitted, so attempts that began below the
    caps cannot all finish above them (6 at once against a cap of 4): a requester whose admission
    would exceed 4 at once or 20 in a minute gets `Close(NO_COMMON_FOLDER)` when the handshake's
    stream is open, else no Close, and counts toward the caps through its coordinator only
    (`protocol.md` §3.1, TM-25; the item 15 vector). R-2: (a) and (b), a side refuses its own global
    IPv6 and public IPv4 addresses and, in each of its own /64s, the subnet-router anycast address
    (interface identifier 0, RFC 4291) and the RFC 2526 anycast identifiers; (c) named as a stated
    residual, a publicly numbered network behind a non-default route (a split-tunnel VPN); (d) `net`
    never sets SO_BROADCAST on a socket a punch uses, with a test line in item 15; (e) the NAT64
    residual reworded to "a translator on its network whose prefix or mapping the side cannot
    learn", in TM-25, §3.10 and `protocol.md` §9. R-3: on a circuit the dialing side takes for a
    public relay's, it closes the circuit, with no Close, when no stream of the protocol comes
    within `HELLO_TIMEOUT` of the channel's set-up, and counts it as refused for the backoff
    (`protocol.md` §3.1; vector). R-4: the device to be reached examines four FolderProofs on a
    punch-only circuit and answers each one past the fourth REJECTED (up to
    `MAX_PROOFS_PER_CONNECTION`), not `Close(PROTOCOL_ERROR)`, so that a requester that takes the
    circuit for a relay's and proves more folders is not closed (§3.1; vector). Observation: fix
    round 2's K-2 line says its mapped-address rule was superseded, and the rules as they stand
    after this round are the ones TM-25's "What a punch may be aimed at" and `protocol.md` §3.1
    state: addresses by the IANA registries with 192.0.0.0/24, 192.88.99.0/24 and 2001::/23 refused
    whole, 2000::/3 or 64:ff9b::/96 only, mapped addresses refused, embedded and known-NAT64 IPv4
    judged, the side's own and anycast addresses refused; four FolderProofs examined; caps in all
    checked at admission. New choices marked for the owner's review, all listed here: the caps in
    all checked at admission with the refusal's Close and its counting; the side's own addresses and
    anycast addresses refused; SO_BROADCAST never set; the split-tunnel residual left stated, not
    refused; the dialing side's close after `HELLO_TIMEOUT` and its backoff; proofs past the fourth
    answered REJECTED.
  - Fix round 5 of 2026-11-11, on the narrow check of round 4 (S-1, N-1 to N-3; spec text only): the
    section 5 Malformed row no longer lists more than 4 FolderProofs at a punch-only circuit (only
    the 257th is malformed; the REJECTED row notes that proofs past the fourth there are REJECTED
    unexamined); TM-25 names two more stated residuals, the side's NAT-mapped public address and
    circuits still in admission (up to 128 handshakes); stray short lines rewrapped.
  - Reviewed 2026-11-10 and 2026-11-11 by a2f6a3d1fb7a4370e (correctness: blocked by seven, now
    fixed), aa3ce120d36a5fcaa (second: three should-fix, now fixed) and abc8ccb900cb0c13b
    (security: blocked by two, now fixed; the owner decided S-2 and S-5); confirm
    a5436b306f70be84a with the security and cryptography passes: blocked by seven, now fixed;
    re-confirm ad7e66756969c339a: blocked by two, now fixed; checks afccc6635dc19d70b and
    af286ce2d4b5dfa87: blocked by one each, now fixed, then clean. Earlier drafts were reviewed
    on 2026-11-08 by a32f6c9420d253990 and a88b4eaa1949166c3. Authors aad961f7ff11fbb26 and
    a0a7654b30001d097 (drafts) and a47df1b19e6cfbd4a (port); fixes by af8722e3b7f720339,
    a6a4a0f9a544befaa, a8e20472fabee030f, a25b6bdfddc4e195a and a08bf8f70d2be78c0. Landed as one
    squashed commit.

- Clean the stale coverage binaries inside `gate.sh`, bring the gate list in `CONTRIBUTING.md` up
  to date, and settle five small follow-ups (the coordinator's brief of 2026-11-09): three of the
  download retry's re-confirm review, one doc comment of `net`, one note on the upstream pull
  request that unpins the vendored crate. Docs, gate wiring and one test script; no keys,
  protocol, paths or API, so no security pass.
  - **`gate.sh` cleans `target/llvm-cov-target` before the coverage loop** (`cargo llvm-cov clean
    --workspace`, gate.sh:292). The bug: cargo-llvm-cov reports on every test binary of a
    workspace crate in that directory, and before a run removes only the crate it measures, so a
    binary left by an earlier gate run in another crate stays. Engine's links the index; with the
    index changed, its coverage map still holds the old index code and the index measurement
    failed for no reason, twice on 2026-11-08 (`write.rs` and `views.rs` at about half). The
    workaround was to run the clean by hand before `gate.sh`; the gate does it now. The choice
    among removals: `cargo llvm-cov clean --workspace` (every workspace crate's artifacts and the
    profile data, the dependencies' build kept), a plain `cargo llvm-cov clean` (the whole
    directory) or deleting the test binaries by hand. The first, because the second adds the
    dependencies' rebuild and the third copies cargo-llvm-cov's rules for which files belong to a
    crate. Cost, measured here on 2026-11-09 with cargo-llvm-cov 0.9.1: the clean takes under a
    second and cuts `target/llvm-cov-target` from 1.9 GB to 247 MB; the four measurements take 229
    s on a warm directory (keys 5, protocol 10, index 24, engine 190) and 230 s after the clean
    (8, 10, 24, 188); on an empty directory, as a plain clean would leave it, 251 s. CI is not
    changed: its coverage job runs `cargo llvm-cov nextest --workspace` before the loop, which
    cleans every workspace member itself.
  - **`CONTRIBUTING.md`'s "Local checks"** listed 26 commands and left out the pins, the browser
    test crate's checks, `cargo audit` on `fuzz/`, and the checks of the CI scripts added since
    (check-pins, vector line endings, check-netlog, check-wasm-bindgen, check-vendored,
    test-download, check-downloads). It now says that `gate.sh` is the list, then names eight
    groups in `gate.sh`'s order, each with its scripts, and gives the reason for the clean. Why
    groups: a list of commands had fallen behind `gate.sh` more than once, and the groups change
    only when a kind of check is added; the section says that `gate.sh` is right when they
    differ. Checked with a loop over `gate.sh`: every `ci/` script it runs is named in the
    section.
  - **`crates/net/src/limits.rs` module doc**: "TM-22 states the four residuals" was out of date.
    TM-22 lists seven residuals, (a) to (g), (e) to (g) of the WebTransport listener, and the
    phase 1 item "QUIC stream memory". The doc now says that TM-22 is the list (so a new residual
    is added there and the doc is not wrong), that its bullets are the ones that bear on the
    swarm's QUIC and TCP bounds with TM-22's letters ((a), (b), (c), (d)), and adds the bullet it
    lacked: the receive window counts bytes, not the memory behind them. A doc comment only.
  - **`browser-tests/webtransport/vendor/README.md` and `Cargo.toml`** name the owner's pull
    request rust-libp2p #6747 beside #6446 and #6671: what it does (removes the exact
    `wasm-bindgen-futures` pin for `0.4.80`, requires futures-timer 3.0.4, wraps the wakers in
    `AssertUnwindSafe` in two crates, adds a browser timer test, bumps
    libp2p-webtransport-websys to 0.6.1), that it is open and waits for a gloo-timers release, and
    that taking its release will move this crate's own wasm-bindgen pins. Read from the public
    pages; nothing posted.
  - **`ci/test-download.sh`** (132 cases, 122 before). D1: the failure dump prints the first line of
    `curl --version`, and the header says that the `late` case needs a curl with the Retry-After
    check. D3: the cases run under `/usr/bin/timeout`, else the `timeout` on PATH, as
    `ci/mutants.sh` finds it; `failed_by_itself` no longer counts the statuses of timeout(1)
    itself (125, 126, 127, 137, besides 124) as the helper's failure, so a missing timeout (127)
    cannot pass the `late` check. D2 is the fix of the entry below ("each fail at least one case"),
    which also gains the D1 sentence. The sentences about curl's Retry-After say what its source
    (`tool_operate.c` at the release tags) shows: curl 7.74.0 honours a Retry-After and sleeps the
    whole 100000 s, and the check against `--retry-max-time` came with 7.79.0. That bears on
    `ci/download.sh` too: on a curl before 7.79.0 a long Retry-After is waited out, not cut at the
    retry window (ubuntu-latest's 8.5.0 has the check), so its 878 s bound needs 7.79.0 or later;
    the header of `ci/download.sh` says so (the minimum for its options stays 7.71.0).
  - **Without the change** (mutants of the new test script, made by hand): the dump without the
    curl line fails the dump case; the old `failed_by_itself` fails four cases (125, 126, 127, 137);
    no fallback for timeout(1) fails two; a missing timeout fails 17 cases, and with the old
    predicate that missing timeout passes the two `late` cases that look at the status and the
    file (the request count still fails). The stale-binary case: with the index of ebb6a67^ put
    back in the tree and the engine binaries of 598e58a in `target/llvm-cov-target`, the index
    measurement fails (75.10% of lines, `views.rs` 52.23%, `write.rs` 45.41%) and passes after
    `cargo llvm-cov clean --workspace` (97.66%, 98.47% and 97.60%); the index was restored
    afterwards. A second stale state, made with engine's tests built against an index that held a
    harmless probe (an unused function and 40 comment lines, then removed): the index measurement
    alone fails without the clean (76.49%, exit 1), and `./gate.sh` run from that state passes
    (1236 s, the index at 97.80%).
  - **Review round** (two reviews of the first commit, both clean; the reviewers are named at
    landing). The nits taken are documentation only, with no change in behaviour. The header of
    `ci/download.sh` says that its 878 s bound needs curl 7.79.0 or later, because an older curl
    waits out a long Retry-After, that 7.71.0 stays the minimum for the options themselves, and that
    CI's curl (8.5.0) and the development machine's (8.18.0) are both past 7.79.0. The `limits.rs`
    doc no longer says that TM-22 states the bound that item requires, since TM-22 gives only the
    figure of about 2.9 GiB and "then bound it"; "all required before 1.0" stays, being the owner's
    decision of 2026-11-08, and main's TM-22 still says "proposed ... pending the owner's word"
    until wip/spec-1103, which lands next, rewrites it to "Required before 1.0 (owner, 2026-11-08)".
    `CONTRIBUTING.md` says that the `== <command>` lines start after group 1, the pins, which print
    none. `vendor/README.md` says "the owner's fork" and not the account's name, "bumps
    libp2p-webtransport-websys to 0.6.1", and "gets the fix for the `panic = "unwind"` build", and
    names ranile/gloo#587, the open pull request of 2026-11-08 that prepares the gloo release (read
    from the public page; nothing posted). A confirm review then found the README's claim that
    gloo-timers 0.4 is the line with the `panic = "unwind"` fix false, and the README now says what
    the public pages show (read with `gh`; nothing posted): futures-timer 3.0.4 and its master
    require gloo-timers 0.4.0, which was released on 2026-03-25 without the fix (ranile/gloo#562,
    merged on 2026-05-16, in no release), and #587 sets gloo-timers to 0.5.0, which that
    requirement does not accept, so a gloo-timers release alone does not fix the emscripten build
    through futures-timer 3.0.4 and it also needs a futures-timer release that takes gloo-timers
    0.5 or a gloo-timers 0.4.x patch. The `ci/test-download.sh` bullet above is reworded and
    rewrapped to 100 columns.
  - Reviewed 2026-11-09 by a2cd936bf7be06fdb (first review: clean, five nits, taken) and
    a31bae1614414701a (second review: clean, six nits, taken); confirm ab9f3d48c7a239370: blocked by
    one (the README's gloo-timers sentence), now fixed; confirm a426db48eecc921dc: clean. Docs, gate
    wiring and one test script, so no security pass. Author a7178481ac635223c; fixes by
    a87237740ed18dcb4 and a43b116d2c83d809a. Landed as one squashed commit.

- Retry the CI scripts' downloads, so that a short outage at a download host does not turn `main`
  red (the owner's approval of 2026-11-09: "Go ahead with the download retry change"). The push of
  ebb6a67 failed CI run 42568260092: the gitleaks job's `ci/gitleaks-install.sh` got `curl: (22) The
  requested URL returned error: 504` from GitHub's release download, on three tries (05:36, 05:48
  and 05:49 UTC on 2026-11-09), and passed on a manual rerun at 12:19. The code was never at fault.
  - **The change.** `ci/download.sh <https URL> <output file>` holds the curl options of a
    download. `ci/gitleaks-install.sh` (the `gitleaks` job of `ci.yml`, and the local setup of
    `gate.sh`'s gitleaks step) and `ci/chrome-install.sh` (two zips, the nightly
    `webtransport-chrome` job) call it where they called curl; the SHA-256 checks after the
    downloads are as they were. The helper keeps `--proto '=https' --tlsv1.2` and `-fSL`, with
    `--no-progress-meter` in place of `-s` so that the CI log shows the notice of each retry, and
    adds `--retry 8 --retry-all-errors` (curl's own backoff, 1 s then 2, 4 and on to 128, 255 s in
    all, after any failure: a timeout, an HTTP error of any kind, a connection refused, reset or
    closed with no reply, a failed TLS handshake, a body cut off), `--retry-connrefused`,
    `--connect-timeout 30`, `--max-time 300` and `--retry-max-time 450`. It needs curl 7.71.0
    (2020): Ubuntu 22.04 has 7.81.0 and 24.04 has 8.5.0 (neither was run), the development machine
    8.18.0; `ci/test-download.sh` also passes with 8.15.0 and 8.21.0 (the Flatpak runtimes' curls).
    The notice of a retry is worded "Will retry in N seconds" by 8.15.0 and 8.18.0 and "Retrying in
    N seconds" by 8.21.0, and the test accepts both.
  - **The cost.** curl cannot tell a failure that no retry cures from an outage (a host in trouble
    answers 404 and refuses connections too), so `--retry-all-errors` makes every permanent failure
    be reported after the 255 s of backoff (about four minutes) instead of at once: a 404 from a
    wrong pin, a connection refused for good, an output file that cannot be written (curl's exit
    status 23, retried all the same: measured with 8.18.0 and 8.21.0). That is acceptable: the job
    fails either way, so what is lost is four minutes of a run that was going to be red, and the
    878 s bound below still holds; a wrong pin comes only with a commit that changes a pin, and
    such a commit is reviewed anyway. The plain `--retry` would have left out a connection reset
    or closed with no reply, a failed TLS handshake and a body cut off, which is what a download
    host in trouble often does.
  - **Time.** `--max-time 300`: the largest download, Chrome for Testing 156.0.8078.80's
    `chrome-linux64.zip`, is 201,329,937 bytes (a HEAD request; `chromedriver-linux64.zip` is
    11,898,387), which needs 0.67 MB/s (the 180 s first chosen needed 1.12 MB/s and cut a slow
    download that was progressing). A stuck download ends in 878 s (14.6 minutes) at most: the
    window (450 s), the longest wait (128 s) and one more try (300 s). The Chrome job's two take
    29.3 of its 45 minutes. The `gitleaks` job had no `timeout-minutes` (the default is 6 hours,
    which a curl that sleeps a whole Retry-After could use up); it has 25: the 14.6 minutes and 10
    for the checkout and the scans (about 6 s of scanning here). The `ci-scripts` job, which runs
    the test of the helper, had none either; it has 10: its steps take about 10 s together here,
    and the real-curl cases of the test end after 60 s at most (below).
  - **What it leaves behind.** The helper removes the output file before curl runs, and again when
    curl gives up (curl leaves the part it got: 5946 bytes after a body cut off), and fails (exit 1,
    naming the URL) when curl exits 0 and the file is missing or empty; it removes the file with
    `rm -f --`, so that an output file named like an option goes too. That happens: curl 8.15.0,
    8.18.0 and 8.21.0 exit 0 with no file when a 503 carries a Retry-After that would end after the
    window ("The Retry-After: time would make this command line exceed the maximum allowed time for
    retries"; measured). A retry cannot leave a bad file that passes: curl truncates the one `-o`
    file before each try (measured: a body cut off after 5946 of 11892 bytes, then a whole one,
    left the 11892-byte file, not 17838), nothing resumes with `-C`, and the SHA-256 check passes
    only for the pinned file whatever the file holds.
  - **What it leaves out.** An outage longer than about four minutes: the 504 came back on the
    three tries of 2026-11-09 over 13 minutes, so this might not have kept that run green. Raising
    `--retry` and `--retry-max-time` in `ci/download.sh` is the knob; the two jobs' timeouts would
    then need raising too, and `ci/test-download.sh` fails until they are.
  - **Other downloads, checked and not changed.** No other download changes. `cargo install`: cargo
    retries 3 times (cargo 1.99.1 asked a registry that answered 504 four times in all), so a
    longer outage can still fail it. `taiki-e/install-action` v2.88.0: its `main.sh` tries each
    download 10 times and gives curl `--retry 10` (read through a web summary). The Codecov upload:
    its job has `continue-on-error: true`. Semgrep 1.182.0 fetches the rules of `semgrep scan
    --config p/rust` with 3 retries (up to 4 attempts) on HTTP 413, 429 and 5xx, and
    `dtolnay/rust-toolchain` runs rustup, which retries a download `RUSTUP_MAX_RETRIES` times (both
    from the reviews). The advisory-db fetch from github.com (the incident's host) by `cargo deny`
    and `cargo audit`, and `cargo vet`'s imports from raw.githubusercontent.com: not checked (a
    search of cargo-deny 0.20.2's, cargo-audit 0.22.2's and cargo-vet 0.10.3's sources for "retry"
    finds none; the libraries under them were not read). The Semgrep container image pull: not
    checked. `bootstrap.sh`, outside this repository, is a one-time local setup.
  - **The check and the tests.** `ci/check-downloads.sh` fails on a line that calls `curl` or `wget`
    in `ci/*.sh` (not `ci/download.sh` or `ci/test-*.sh`), `gate.sh` or a workflow, comment lines
    aside, so that a future download script uses the helper. `ci/test-download.sh` (122 cases,
    about 2 s; needs python3 and openssl) runs: the options `download.sh` gives a stand-in curl;
    the longest stuck download against the `timeout-minutes` it reads from `ci.yml` and
    `nightly.yml`, and that the `ci-scripts` job of `ci.yml` has one (at most an hour, and enough
    for the 60 s below with 5 minutes to spare); what the helper leaves when the stand-in fails
    after writing part of a file, exits 0 with no file or an empty one, or finds a file from
    before, also for an output file named `-out` (each of the three removals needs the `--`); the
    two install scripts on the stand-in (their pinned URLs, `--retry`, and each SHA-256 check still
    refusing another file); the real curl against an HTTPS server on 127.0.0.1, where a 504, a
    404, a body cut off half way and a connection closed with no reply are each retried and the
    file arrives whole (a plain curl is shown to keep the cut-off part, so the whole file is not
    the part and the file appended), with the notice of the retry in the log, and a 503 with
    `Retry-After: 100000` is a failure with no file after one request; and `check-downloads.sh` on
    this repository and on trees made for each case. The six real-curl cases run at the same
    time, so the one second that curl waits before a retry is spent once and nothing in the test
    sleeps; a failure no retry cures, such as a 404 for 255 s, is tested on the stand-in. Each
    real-curl case runs under `/usr/bin/timeout 60` (by full path, as `ci/webtransport-chrome.sh`
    does), so that a curl without the Retry-After check, which would sleep the 100000 s, fails the
    case instead of holding the job; the 503 must fail by itself, not by the timeout's kill
    (status 124), and the test checks that predicate on made-up statuses. The `late` case needs a
    curl that honours a Retry-After by giving up when it would end after `--retry-max-time`, which
    curl has done since 7.79.0 (read from `tool_operate.c` at the release tags, not run: Ubuntu
    22.04's 7.81.0 and 24.04's 8.5.0 have it; 8.15.0, 8.18.0 and 8.21.0 were run); curl 7.74.0
    (Debian 11) sleeps the whole Retry-After, so there the timeout kills the case and it fails. The
    test's failure dump names the curl for that reason.
  - **Without the change.** The check fails on the install scripts of ebb6a67 (their two `curl`
    lines); with the first version of this change (an `exec curl` with `--retry 8
    --retry-connrefused`, no `--retry-all-errors`, no `timeout-minutes` on the `gitleaks` or
    `ci-scripts` job), 32 of the 122 cases fail. 27 mutants of the helper and of the two jobs'
    timeouts, made by hand against the previous version of the tests, each failed a case; nine
    more, made against this version, each fail at least one case: the old `'Will retry'` check on
    curl 8.21.0; a curl that asks once for the 503 and then sleeps (under a 3 s limit); the
    `ci-scripts` job with no `timeout-minutes`, with 5 and with 360; each of the three `rm -f --`
    without `--`; and the 503's check accepting the status 124. With that sleeping curl and the
    503's old check (a failure of any kind, which a kill by the timeout also is), no case fails:
    the hang would go unseen. `gate.sh` and the `ci-scripts` job of `ci.yml` run both scripts;
    `CONTRIBUTING.md` names python3 and openssl and says where the helper is.
  - **The confirm review's round** (2026-11-09; every ruling taken, the coordinator's squash at
    landing aside). The review found that the log case failed on curl 8.21.0, whose retry notice
    reads "Retrying in" (the test now accepts both wordings); that the 503 case could hang for
    hours on a curl without the Retry-After check, under a job with the 6-hour default (each
    real-curl case now has a 60 s limit, the 503 must fail by itself, and the `ci-scripts` job has
    `timeout-minutes: 10`); and four smaller points: the cost now names every permanent failure,
    the wording of the other downloads is exact (Semgrep: 3 retries), the Chrome zip's size in
    `ci/test-download.sh` is in the pin-bump steps of `ci/chrome-install.sh`, and the helper's `rm`
    takes `--`.
  - Reviewed 2026-11-09 by a7edf7cec93922127 (first review, on 9e9eceb: blocked by two, now
    fixed) and a3433b29f0e90ae60 (second review: one should-fix and three nits, now fixed); confirm
    aa61d66f62df8b7b8 on 3dc2794: blocked by two, now fixed; re-confirm aca11784548bdc137 on
    04a5b18: clean, with three nits left as follow-ups. CI scripts only, no keys, protocol, paths
    or API, so no security pass. Authors a480f78b3db51b6a5 and af6667d10501e6430; fixes by
    a2975bcf2abdd691c and a77a3871a3985c011. Landed as one squashed commit.

- Cover every identical concurrent head when writing over a path (the identical-heads bug, found
  and confirmed on 2026-11-08): when two devices wrote the same bytes at one path apart, the next
  save, delete, rename or tree delete covered one of the two versions, and the other stayed on every
  device. A folder linked on two devices that already hold it makes every file such a pair.
  - **The bug.** Two heads whose content does not differ (two files with the same `plain_hashes`,
    two directories, two tombstones) show as one file with no conflict copy, so the engine names
    one of them, the first in display order, as the path's base (4.4, "Bases"; `apply_path` in
    `crates/engine/src/sync/disk.rs`). `Txn::s_at` built `S` from the bases alone, and
    `Txn::plan_tree_delete` its join, so a write covered that head only, and every other twin stayed
    live on every device: after an edit, a conflict copy of the old content; after a delete or a
    rename, the old file back at the path; after a tree delete of two identical directories, the
    directory back; after a new version over two tombstones, a second head. The editing device's own
    twin was left whenever the other's sat at the path. The spec contradicted itself: section 9
    ("Two devices create the same file independently") and 4.4's "the write covers every head it
    holds" said the next save covers both, while 4.4 "Bases" kept one base per path.
  - **The fix**, in the index alone, with no store-format or engine change. A base's **twins** are
    the other live heads at its path that hold its content and are concurrent with it
    (`write::twin_of`): their content does not differ (`views::same_content`: two tombstones
    whatever their kinds, two directories, two files with the same plaintext hashes; never a tree
    delete), their vector does not cover the base's dot, for the base at the path itself they come
    after it in display order, and none is the first head in display order at the path, the record
    the engine puts there (`Txn::twins_at`). `S` (`Txn::s_at`, `Txn::twins_at`,
    `Txn::first_in_s_order`) is the bases and their twins, at most 32: the bases first, then the
    twins, the device's own records first within each, then display order, so a twin never takes a
    place a base would have had. The twins are named in `replaces` like any member of `S`. A tree
    delete (`Txn::plan_tree_delete`, `Txn::twins_beneath`) joins the twins of the bases at or
    beneath its directory with the bases; it names the first 32 of the bases and twins at its own
    tag, in `S`'s order, their devices mandatory in its prune, so that its vector covers every
    record it names; and it writes the tombstone that follows it for a twin its pruned vector
    misses, as for a base.
  - **The reviews' round** (2026-11-08: two reviewers and the security pass, every ruling taken).
    - *What a twin is not* (R2-1, the security review's F1, R1-3). Twins were first every head of a
      base's content. A later version of the base that changed only its mode or time, held but not
      yet on the disk, was then a twin, and a local edit or delete covered it with no conflict copy
      and nothing shown, against 4.7 item 6 ("never one over the other"); so was a concurrent
      version of the content that comes first in display order, which the engine has yet to put at
      the path, its time and mode not on the disk. Now a twin is concurrent with its base (its
      vector does not cover the base's dot, for a conflict copy's base too) and, for the base at the
      path, comes after it in display order. Neither condition implies the other (a concurrent
      version with a later `mtime_ns` comes first; a later version with the same `mtime_ns` can come
      after), so both are kept. Every case the fix was made for is one of concurrent twins, and all
      still pass. Between concurrent twins, times and modes are still not compared (below, "For
      phase 1").
    - *The order of `S`* (F5). With the device's own records first, 32 records signed under its own
      device ID with its base's content (a cloned image, or a write holder writing under its ID,
      "Why it is safe" 8(b)) took every place of `S`, and a save did not cover the version it was
      written from, another device's. The bases now come first.
    - *A tree delete's names at its own path* (R1-1, R2-3, F2, F4). It named the bases there, then
      their twins up to 32, and pruned its vector with no mandatory entry, two choices made apart:
      with 40 identical directories it named records its vector missed (eight in the first author's
      fixture, against 4.4 "Names" and "Why it is safe" 10), or left records neither named nor
      covered (seven or eight in the reviewers' fixtures, the directory back, unstated). Now its
      names are a subset of what its vector covers. R1-1's proposal, to name first the twins the
      vector misses, would have named records the vector does not cover, so the security review's
      rule was taken. The residual, stated in 4.4 ("A tree delete"), section 9's list,
      `threat-model.md` §3.6 and TM-43: records at the directory's own path past the 32 named, of
      more devices than the vector holds, stay heads, the directory (or a file at its name and its
      conflict copies) back, until the next delete there takes them (40 identical directories: eight
      left, whatever the display order).
    - *A directory with 64 or more conflict copies at its path could not be deleted* (R1's finding
      outside the fix, folded in because the same cap fixes it). A tree delete named every base at
      its own tag with no cap, and past `MAX_REPLACES` the write was refused (`Draft(Replaces(72))`
      with 71 copies), so the directory could not be deleted from that device. Its names there are
      now at most 32; the copies past them that its vector does not cover stay heads until the next
      delete there. Regression test
      `a_directory_with_64_or_more_conflict_copies_at_its_path_can_be_deleted`.
    - *A folder delete over a file still arriving* (R2-2, F3, R1-4; the owner's decision of
      2026-11-08, "Delete it, archive (Recommended)"). A tree delete's join takes the dot and vector
      of a base or twin beneath its directory, which can cover an earlier version of the same device
      at another path beneath it that the deleter holds but has not yet put on its disk. Before the
      fix this happened through bases; the fix made it happen through twins too, whatever the
      display order. The owner chose the spec's option: a folder delete takes what is inside it, a
      file still on its way included, which goes to the archive on the device that had it (TM-35).
      "Why it is safe" 8(a) now covers versions held but not yet on the disk, reached through a
      base's or twin's dot or vector; 9 has that exception for tree deletes; section 9's list,
      TM-41's residuals and property (k)'s text (with the later-record clause its test checks) say
      so; and `threat-model.md` §3.6 "forge twins" gives the two reasons a forged twin gains nothing
      (a forged version with a later `mtime_ns` becomes the base anyway; a write holder can sign any
      tree delete). No code change.
    - *Wording* (R1-2, R2-4, F6): the rename rule's `S` (the bases at each path and their twins);
      "Why it is safe" 3 and 10; 8(b)'s "clone", so that "twin" has one meaning in the spec;
      section 6 (the twin rule never changes within major 1); 4.7 item 6; the comments of
      `heads.rs`'s lost update and of `crates/engine/src/rules.rs`'s conflict test; and a dated note
      in `gates/phase-0.md`'s TM-41 row.
  - **The confirm review** (2026-11-08, with a security pass; every ruling taken).
    - *A twin is never the first head* (C1). The display-order condition compared a twin with its
      base, not with the path's heads, so it kept the head the engine has yet to put at the path out
      of the twins only while the base at the path was itself the first head. Once a later version
      still arriving had replaced the base (B's Y over A's X, other content or a mode change of X's
      bytes), a concurrent record of X's bytes that sorts after X but first among the heads (C's Z)
      counted as X's twin, and A's edit covered it, its mode and time gone with no conflict copy;
      so did a record of a conflict copy's content first in display order, a copy's base having
      twins whatever the display order. No bytes were lost (a twin's are a base's, on the disk),
      and peers converged. Now `Txn::twins_at` also leaves out the first head in display order at
      the tag (never a tree delete), the record the engine puts at the path, which counts only once
      it is a base; both earlier conditions are kept, and a tree delete finds the twins beneath it
      through `twins_at` too. 4.4 "Bases" says so ("a twin is never the first head in display order
      at its path"), and "Why it is safe" 9, 4.7 item 6, sections 6, 8 item 7 and 9, TM-41,
      `threat-model.md` §3.6's "forge twins", the TM-41 note in `gates/phase-0.md`, `on_disk` in
      the property tests and the doc comments of the index's `write.rs` and `lib.rs` and the
      engine's `write.rs` follow. Section 9's "one the device has yet to put on its disk" now reads
      "at the path", as 4.4 and 4.7 item 6 say (below, "For phase 1": a twin of a conflict copy's
      base that is not the first head is still covered, though the engine would write it beside
      the path as a copy of its own).
    - *Wording* (C2, C3). Section 6 and the TM-41 note in `gates/phase-0.md` give the display-order
      condition for the base at the path alone. Section 9's list, §3.6 and TM-43 give the tree
      delete's residual as records at the directory's own path from more than 32 devices, identical
      directories or conflict copies (the reviewer deleted a directory with 63 file conflict copies
      at its path from 63 devices: 32 named, `d` back as a file with 31 copies, alike on the
      deleter, a read holder and a sealed holder), and TM-43 says "None ever lets…".
    - *Tests* (C1, C4), each named after the behaviour, the reviewer's three probes among them; the
      first five fail on 7105352 (its `write.rs` with these tests) and pass after:
      `a_twin_first_among_the_heads_once_its_base_is_replaced_by_other_content_stays_a_conflict`
      and `..._by_its_content_stays_a_conflict` (the edit named X and Z, and Z was gone on every
      device; now X alone, and Z and Y are conflict copies on A, B and C),
      `a_twin_of_a_conflict_copy_first_in_display_order_stays_a_conflict` (the edit named T with X
      and the copy; now T is a conflict copy on A, C and E),
      `a_tree_delete_leaves_a_twin_first_among_the_heads_beneath_it_once_its_base_is_replaced` (the
      tree delete's join took Z's dot), and in `properties.rs`
      `a_write_beside_a_twin_first_among_the_heads_leaves_it_k`, a fixed history in which (k)
      failed, `on_disk` stating the first-head rule apart from the index's;
      `a_concurrent_record_of_the_bases_content_ahead_of_it_but_not_first_stays_a_conflict` passes
      before and after: it pins the display-order condition, which the first-head rule made
      redundant in the round's test of it. `properties.rs`'s 114-character doc line is wrapped, and
      `twins()` now makes the directory again over its twins in three of four histories that make
      directories, by the device the history picks (before, only their tree-delete quarter met
      directory twins): over 200 fixed-seed cases of `histories_keep_claims_a_b_c_f_j_k`, the cases
      with a write made with a twin on the disk where it wrote went from 58 to 79 (93 such writes
      to 123).
  - **Past 32.** Twins compete for `S`'s 32 places. With 40 identical heads, a write covers 32, and
    those last in `S`'s order stay heads: after an edit, conflict copies of the old content; after a
    delete, the file back at the path; until the next write there, made with them on the disk,
    covers them. Nothing is lost; 40 twins take two writes (tested below). The same holds for the
    tombstone a tree delete writes at a path whose twin its pruned vector misses, and for a tree
    delete's own path (above).
  - **The spec.** `spec/protocol.md` 4.4: "Names"; "Bases" (the twins defined, and why); "The vector
    and names of a new record" (`S` is the bases at `p` and their twins, the bases first; what
    happens past 32; pruning; the rename; the tree delete's join, names, mandatory entries, residual
    and tombstones); "A newer release's version"; "Heads" ("a write covers every head whose content
    is on its writer's disk, at the path, as a conflict copy, or as a twin of either, up to 32");
    "Why it is safe" 2, 3, 8, 9 ("A local write never replaces a version whose content its device
    has not had on its disk, short of 8a for a tree delete") and 10. 4.7 item 6 ("The current
    version", "Tree deletes", "Names and cleanups"). Section 6: the twin rule is fixed for major 1.
    Section 8 item 7: the twins vectors and property (k). Section 9's list gains records at a
    directory's own path from more than 32 devices and the file still arriving, and its rejected
    alternatives the bases-only rule. Section 9 "Two devices create the same file independently" is
    unchanged: its "The next save covers both" now holds. `spec/threat-model.md` §3.6: "flood heads"
    with twins and the tree delete's residual, and "forge twins"; TM-41 (an edit is built from the
    versions on the disk and their twins; the residual of 8(a)); TM-43 (the tree delete's names).
  - **Tests.** The 14 tests that confirmed the bug, written first and committed with the fix, each
    named after the behaviour: 8 at the record level in `crates/index/src/tests/identical.rs` (two
    and three devices; the editor's own twin at the path or the other's; equal and different
    `mtime_ns`; a delete; a rename; two directories under a tree delete; two tombstones under a new
    version) and 6 in `crates/sim/src/scenarios/engine/identical.rs` (real engines apart until 10 s,
    the twins written at 1 s, member 1's at 3 s in two variants, a probe at 45 s that every member
    shows every twin and no copy, the change at 50 s, then the full oracle and a check that only the
    change is left; five seeds each). Before the fix all 14 failed (`cargo nextest run --run-ignored
    ignored-only`: 8 of 8 in the index, each on every editor; 6 of 6 in the simulator, every seed
    passing the oracle and failing the check: every member agreed on the wrong result); after it all
    pass. New with the fix: 40 twins and a conflict copy under a save by the device whose own twin
    is last in display order (`S` its two bases, then its own twin, then the next 29 twins; nine
    left, conflict copies of the old content; the next save covers them), and 40 twins under a
    delete (32 covered, the file back, the next delete covers the rest, and a save then covers the
    two tombstones, twins); a tree delete whose vector, pruned past 32 device IDs, keeps a base and
    misses its twin (the tombstone after it, at the twin's path, covers it; a path whose twins the
    vector covers gets none); a tree delete held beside a tombstone base, no twin of it (the
    directory made again names the tombstone alone, and the tree delete stays held); the vector
    `twins` in `crates/index/tests/vectors/heads.json` (entries added; none of the other vectors
    changed). The seven simulator runs are gate scenarios, `engine-identical-edit-0`, `-edit-1`,
    `-later-edits`, `-earlier-edits`, `-three`, `-delete` and `-directories`, in `engine::ALL`,
    `scenarios::engine_scenarios` and `crates/engine/tests/converge.rs`: about 0.1 s each over the
    gate's five seeds.
  - **Tests of the reviews' round**, in `identical.rs`, each named after the behaviour, the
    reviewers' probes among them. Eleven fail on the code before the round (575ad50's `write.rs`
    with these tests: 11 of the 16 new or corrected tests fail, and so do property (k) and
    `vector_heads`), and pass after it:
    `a_later_version_that_changed_only_the_mode_at_the_same_mtime_stays_a_conflict`,
    `..._at_a_later_mtime_stays_a_conflict` (R2-1's scenario and P3: both heads on both devices; one
    head before), `..._at_an_earlier_mtime_stays_a_conflict` (after its base in display order, so
    concurrency alone tells it from a twin),
    `..._outlives_a_delete_made_before_it_reached_the_disk`,
    `a_concurrent_twin_the_engine_has_yet_to_put_at_the_path_stays_a_conflict` (the second
    condition alone: it fails with the first condition only),
    `a_later_version_of_a_conflict_copy_with_its_content_stays_beside_an_edit`,
    `records_under_the_writers_own_id_cannot_push_its_base_out_of_s` (P6),
    `a_tree_delete_names_at_its_own_path_only_what_its_vector_covers` (P7, over the first author's
    fixture, R1-1's mirrored one and R2-3's, P1's),
    `forty_identical_directories_a_tree_delete_names_its_own_twin_first` (its doc comment and
    assertions corrected: 32 go, eight are left, the next delete takes them),
    `forty_identical_directories_in_any_display_order_go_within_two_tree_deletes` (R1-1's and
    R2-3's fixtures) and `a_directory_with_64_or_more_conflict_copies_at_its_path_can_be_deleted`.
    Five pin what the rulings keep and pass before and after:
    `a_folder_delete_takes_a_file_beneath_still_arriving_through_a_twins_dot` and
    `..._through_a_bases_dot` (P2, P2b and R2-2's probe: the file goes, on the deleter and on the
    device that had it),
    `a_twin_arriving_after_the_write_stays_a_head_a_conflict_copy_of_the_old_content` (P4, on all
    three devices), `a_tombstone_beside_a_live_base_and_its_twin_is_no_twin_and_stays_a_head` and
    `three_twins_and_two_identical_conflict_copies_go_with_one_save` (P5), and in `rules.rs`, for
    two mutants of `plan_tree_delete`'s unchanged lines that survived both rounds,
    `a_tree_delete_names_the_shared_faults_at_its_tag_up_to_max_replaces_and_its_cleanup_the_rest`
    and `a_tree_deletes_cleanup_names_no_base_kept_outside_its_directory`. The vector `twins`
    gains a later version of the base's content under a save and 40 directories under two tree
    deletes, and its 40-twin `S` is listed in the new order. The property tests (R1-5) now meet
    twins: files take one of three contents, histories make directories at `d` and `d/e`, write
    while a version of the path is still arriving (`Op::Edit`), and a third of them start with
    every writer writing one path apart (`twins()`); `on_disk` states the new twin rule apart from
    the index's. Over 200 fixed-seed cases of `histories_keep_claims_a_b_c_f_j_k`, the cases with a
    write made with a twin on the disk where it wrote went from one to 58 (93 such writes), and with
    575ad50's `write.rs` property (k) now fails at the gate's 12 cases (a later version of a base's
    content covered); `a_history_of_twins_meets_them_c_k` pins a fixed history. The index suite
    takes about 9 s, 1 s more.
  - **Mutants** (cargo-mutants 27.1.0, `-p licketysync-index -F` on the changed functions, under
    `ci/mutants.sh`'s caps). With the fix: the first run left eight survivors in new code, which
    three tests added since kill (`same_content`'s `||` made `&&`, the order of the twins a tree
    delete named at its own tag, and the tombstone for a twin its pruned vector misses); the second,
    33 caught, 11 unviable, 6 missed, none in new code. With the reviews' round, on `twin_of`,
    `s_at`, `first_in_s_order`, `twins_at`, `twins_beneath`, `plan_tree_delete` and
    `same_content`: 55 mutants, 34 caught, 15 unviable (a body replaced by a constant leaves its
    arguments unused, which the workspace's `--deny=unused` refuses), 6 missed, none in new or
    changed lines. Two are in lines of `plan_tree_delete` that neither round changed (`<` made
    `<=` where shared writer faults fill `replaces` up to `MAX_REPLACES`, and `&&` made `||` in the
    filter of the bases kept only as bases that its cleanup names); the two `rules.rs` tests above
    kill them (checked by applying each by hand: its test fails). Four delete a field of a struct
    update in other functions (`Txn::renumber`, `open`, `Txn::sign_and_hold`, `Txn::end_round`),
    which cargo-mutants lists whatever `-F` says; they are the weekly run's to judge. `twin_of`
    compares display ranks with `cmp(..).is_lt()`, since `<` made `<=` would be an equivalent
    mutant: two records' ranks are never equal, the record hash ending them. Taking out either of
    `twin_of`'s last two conditions by hand fails tests of its own (the concurrency: the mode change
    at an earlier `mtime_ns`, the delete and the conflict copy; the display order: the concurrent
    twin not yet at the path, and property (k); since the confirm review, whose first-head rule
    keeps that twin out too, the record ahead of the base but not first, and property (k)). With
    the confirm review, on `twin_of`, `twins_at` (the one function changed) and `twins_beneath`, in
    6 minutes: 14 mutants in those three, 8 caught and 6 unviable, none missed, the new lines' among
    the caught (`!` deleted in `!m.tree`, which seeks the first head among the tree deletes, and
    `!=` made `==` in `Some(*h) != first`); and 13 struct-update field deletions in other functions,
    which cargo-mutants lists whatever `-F` and `-E` say: 7 caught, 2 unviable, and missed the four
    above. Taking out the first-head rule by hand fails the five tests of C1 that fail on 7105352.
  - **For phase 1** (R1-3 as R2-1 rewords it, and R1-6):
    - *Modes between concurrent twins.* Twins compare no time or mode: of concurrent twins that
      differ in mode, one is on the disk (at the path, the first in display order; beside it, the
      conflict copy the engine wrote), and a write covers the others with no conflict copy, a twin
      of a conflict copy's base that the engine would have written beside the path as a copy of its
      own included. Phase 0's engine writes mode 0 everywhere, so nothing shows today. Once modes
      are recorded, is that right, or should a twin that differs in mode be a conflict copy? Before
      1.0 it can change; after, section 6 makes it a new major.
    - *Cost.* Finding twins compares every applied record at a tag with every base there, plaintext
      hash by plaintext hash: heads times bases times chunks per write, and per path beneath a tree
      delete. Write holders control both counts (flood heads; a conflict copy on the disk per head
      of other content). Bound it with TM-22's phase 1 bounds, for example by comparing against the
      distinct contents of the bases.
  - **A follow-up, not in this change.** Identical conflict copies of a third head still make one
    copy file each, with the same bytes: two twins concurrent with a head of other content that sits
    at the path are two conflict copies of one content (the three-twin test showed it before the
    fix, and the twins left past 32 after an edit are such copies). Showing them as one copy is a
    change to the views and the engine's copy names.
  - Reviewed 2026-11-08 by a180da590c6353049 (first review: blocked by two, now fixed),
    a85f0a2b23241ead1 (second review: blocked by two, now fixed) and a2dd99da5bd378a17 (security:
    blocked by six, now fixed); confirm with the security pass af561b996e0e3da72: blocked by C1,
    then clean. Author ab584c2f42dfde15b (tests by a5e7cfc66aa437aee); fixes by a87514402d93f94f2
    and a5383171d1976046e. (Filled in 2026-11-09 from the commit message of ebb6a67.)

- Spike B's follow-ups, from its final confirm review (2026-11-04) and the reviews of this change: a
  test that holds `ci/check-wasm-bindgen.sh`'s lock branch; TM-22's residual (e) with its
  pre-authentication byte figure, which is not a memory bound, and the memory a connection can keep
  alive, with what that adds to phase 6 and, proposed, to phase 1; the browser crate's build output
  ignored; and the reviews' wording nits.
  - **The lock branch, tested.** No case of `ci/test-check-wasm-bindgen.sh` failed on the lock
    alone, so the branch that compares `browser-tests/webtransport/Cargo.lock` with
    `WASM_BINDGEN_CLI` could be deleted with every case passing. The new case, "the lock moved
    alone", keeps the pin and the exact requirement at 0.2.129 and moves the lock to 0.2.130. With
    the lock branch deleted from a scratch copy of the script, it fails and the other five pass.
    6 cases now, as spike B's entry says.
  - **TM-22 (e), the byte figure.** Before authentication a connection can hold one datagram more
    than quinn's 64 KiB buffer: `wtransport` 0.7.2 moves each into a channel for the connection, a
    `tokio` `mpsc` of capacity 1 (`src/driver/mod.rs`, line 54, and `accept_datagram`, lines
    531-558, which reserves the slot before it reads), and `net` never reads it. The residual says
    so, and that its "about 4.06 MiB" holds while that datagram is a packet within the 1 472 bytes
    quinn advertises, and "under 4.125 MiB" whatever its size: quinn-proto 0.11.19 refuses a
    DATAGRAM frame larger than its 64 KiB buffer (32 bytes of overhead counted with each,
    `src/connection/datagrams.rs` lines 138-141) but not a packet larger than it advertises, and
    quinn 0.11.12 reads each UDP datagram into 64 times that room where the system offers GRO, as
    Linux does (`src/endpoint.rs` lines 754-758). That is the byte figure, not a memory bound.
  - **TM-22 (e), the memory** (the security review's blocker). The residual now says that the figure
    bounds bytes, not memory, and why, by reading, not measured. quinn 0.11.12 copies each UDP read
    into one `BytesMut` and splits it into packets without copying (`src/endpoint.rs` lines
    798-800), and quinn-proto 0.11.19 keeps each frame's data as a `bytes` slice of it
    (`src/frame.rs`'s `take_len` and `take_remaining`), so one frame keeps the whole read alive: up
    to 94 208 bytes, quinn's buffer for a read (1 472 bytes times 64, the segment count quinn-udp
    0.5.16 gives on Linux, Android and Windows, `src/unix.rs` line 1026 and `src/windows.rs` line
    292; 1 472 bytes on macOS and iOS). Datagrams: up to 2 048 buffered, since an empty one that
    ends its packet is counted as 32 bytes and still holds its slice (`bytes` 1.12.1's `split_to`
    and `advance` leave an empty `Bytes` its reference), and the one in the channel: up to about
    184 MiB a connection. Streams: the over-allocation check counts each frame's packet payload
    (`src/connection/mod.rs` line 2755, `src/connection/streams/recv.rs` line 82), not the read it
    shares, and compacts otherwise only above 2 048 chunks (`src/connection/assembler.rs` lines
    204-216): up to about 184 MiB a stream, about 5.75 GiB across the listener's 32. The security
    review's figures (about 124 MiB, 4 GiB and, for the swarm's QUIC below, 2 GiB) took one-byte
    datagrams and reads of 64 KiB; these take quinn's own bounds. Phase 6's "WebTransport limits"
    adds the memory a connection keeps alive (datagrams read and dropped or copied, or their buffer
    made small; shared stream buffers counted or copied, upstream or in `net`; a memory test with
    one-byte frames in large UDP datagrams and in GRO batches) and, from the same review, the QUIC
    connection closed explicitly on every failure path and counted in place of sessions: a step that
    fails before Noise (`net`'s `webtransport::Listener::handshake`) drops the session without
    closing the connection, and the tasks `wtransport` spawns for the dialer's streams hold streams
    that keep it open (quinn's `ConnectionRef`).
  - **The swarm's QUIC, a proposed phase 1 item.** The same stream effect applies to spike A's QUIC
    (`libp2p-quic` 0.14: datagrams off, 16 bidirectional streams): by reading, up to about 2.9 GiB
    kept alive a connection against the 1 GiB process limit, which only refuses new connections.
    TM-22 says so where it says QUIC's windows are set, after residual (g), and records a phase 1
    item, "QUIC stream memory", beside residuals (a) to (c): confirm it with a raw quinn client that
    sends GSO batches, then bound it. The coordinator's routing, pending the owner's word.
  - **Ignored.** `.gitignore` has `/browser-tests/webtransport/target`, where `gate.sh`'s clippy on
    the browser crate, and cargo run by hand on that manifest, build (`ci/webtransport-chrome.sh`
    builds into the root `target/`), as it has `/fuzz/target` for the other workspace of its own;
    that directory showed as untracked after a gate run.
  - **Wording.** `CONTRIBUTING.md` says what `ci/check-wasm-bindgen.sh` checks: that the test
    crate's `Cargo.toml` requires exactly the CLI's version of `wasm-bindgen` and its `Cargo.lock`
    holds it (it said the check fails a change "that moves one without the other"). The comment on
    `ci.yml`'s `ci-scripts` job names every test the job runs, now with those of
    `ci/check-wasm-bindgen.sh`, `ci/check-vendored.sh` and `ci/check-pins.sh`, and the job's name
    is now "tests of the CI scripts and .gitattributes; the toolchain check" (safe: no check is
    required); `gate.sh` names the first two in its comment on the same steps and gives
    `ci/test-check-pins.sh` a comment of its own. TM-22 from residual (e) to the sentence after (g)
    is rewrapped to 100 columns, (f) and (g) in whitespace only. Spike B's entry has its three
    lines over 100 columns and five short ones (one in the "Found, not fixed" bullet) rewrapped,
    whitespace only: `git diff --word-diff` shows no word changed in it but the count above.
  - Reviewed 2026-11-08 by abc56f7cac6eb239a (first review, on 60f640a: approve once F1 is fixed;
    F1 and N2 to N4 fixed) and a949dd505aea3709c (security review, on 60f640a: blocked by S1, the
    figure bounds bytes, not memory; S1, S2, N1 and O1 fixed); final confirm with the security pass
    a6f8511513813ca67 on 5beecf9: clean. Author a7a54b360044f091c, from `brief-spikeB-followups.md`;
    fixes by aa03ae809aabe2946, from `rulings-spikeB-followups.md`.

- Fix the weekly Mutants workflow, red every week since it was added: in runs 40112234775
  (2026-10-24), 41225873013 (10-31) and 42399213062 (11-07, on b9f72b8) 3 to 5 of the 16 shards
  died 7 to 73 minutes in with "The runner has received a shutdown signal" (or "lost communication
  with the server"), in the middle of a mutant's tests, and uploaded nothing. Missed and timed-out
  mutants do not fail a shard (the 2026-10-22 rule, unchanged), so the dead runners were the only
  red.
  - **The cause, confirmed in every dead shard traced: mutants whose tests allocate without end**
    until the 16 GiB runner dies, a minute or three in, before the 300 s test limit can stop them.
    Each dead shard of 11-07 was named from its order (`cargo mutants --list` with the same
    selection) and the time since its last printed outcome: shard 2
    `crates/protocol/src/connection/mod.rs:934:13: replace < with == in Connection::has_room`, shard
    3 the same with `>`, shard 5 `crates/protocol/src/connection/index.rs:1079:12: delete ! in
    Connection::serve_frame`, shards 9 and 10 `crates/index/src/trie.rs:322:36: replace || with &&
    in build` and `322:14: replace <= with > in build` (every small or empty subtree built 16
    children wide down to the trie's full depth). Run locally under the caps below, each reached 6
    GiB in 56 to 70 s and was caught. On 10-31 shards 2 and 3 died on the same two `has_room`
    mutants; the other dead shards of 10-31 and 10-24 were not traced (two of 10-24's logs are
    gone).
  - **The caps.** `ci/mutants.sh` sets cargo's runner for the host's target
    (`CARGO_TARGET_<TRIPLE>_RUNNER`, the triple from `rustc -vV`) on any Linux host to `prlimit
    --data=6442450944 --fsize=1073741824 --core=0 --`, so cargo starts every test binary and
    doc-test (`--test-runtool`) under them, and no rustc or build script. Data 6 GiB (heap and other
    private writable memory): the unmutated tests of the four crates peak at 1.85 GiB, in engine's
    converge test, measured 2026-11-08 with 4, 8 and all 20 of its tests at once (1.65, 1.73 and
    1.85 GiB; index 0.28, protocol 0.18, keys 0.10), so three times that, leaving 10 GiB of the
    runner's 16. Not the address space: converge reserves 2.8 GiB of it with 4 test threads, 4.3
    with 8 and 5.3 with 20 (malloc's per-thread arenas), so it grows with the core count. File size
    1 GiB: the tests write only the test vectors (under 200 kB, when told to regenerate), and a test
    process's output goes straight into its mutant's log, which the cap so bounds. No core dump of a
    capped process. A test process past a cap dies (Rust aborts on a refused allocation; SIGXFSZ
    past the file cap), cargo test fails, and cargo-mutants 27.1.0 counts the mutant caught (its
    rule: a failed test phase is caught; checked in its source and with the five mutants above). The
    baseline runs under the same caps, so tests that outgrow them fail it (exit 4) rather than have
    every mutant counted caught, and the error then names the cap (below). prlimit is Linux only: on
    another host the log says the tests run uncapped and nothing more of caps, and the script fails
    if rustc cannot name the host.
  - **Caught by a cap, counted.** After the counts, and in the job summary, the log says "N of the
    caught were stopped by a cap (memory or file size)": the caught mutants whose log in
    `mutants.out/log/` carries a cap's sign. For the data cap, Rust's "memory allocation of <n>
    bytes failed"; for the file cap, SIGXFSZ, which cargo 1.99.1 gives by its number only for a
    test binary ("process didn't exit successfully: `...` (signal: 25)"; it names SIGABRT but not
    SIGXFSZ) and rustdoc 1.99.1 by its name as well for a doc-test ("Test executable failed
    (signal: 25 (SIGXFSZ))."), as a toy crate of the workspace's edition (2021, each doc-test its
    own process) showed under the caps on 2026-11-08. Only caught mutants count: not the logs of
    the missed, timed-out or unviable ones, nor the baseline's. The count is approximate both ways:
    Rust prints the same message for any refused allocation, cap or not, and a test process past a
    cap that fails some other way (a thread refused its stack) leaves no sign. A rising count means
    tests drifting toward a cap. On the logs of the local runs above it counts the five runaway
    mutants and none of the 13 caught by their assertions.
  - **The time limits.** cargo-mutants 27.1.0 gives an explicit `--timeout` to the unmutated tree's
    tests as well as to each mutant's (`Timeouts::for_baseline`, `src/timeouts.rs`) and, when they
    run past it, ends with exit 4 as if they had failed (shown on a toy crate: a 3 s test under
    `--timeout 2`). The `--timeout 300` of the runs to 11-07, whose baselines tested for 143 to
    295 s, was a slower runner or a few more tests from failing every shard. Now
    `--timeout-multiplier 2 --minimum-test-timeout 300` and no `--timeout`: the unmutated tree's
    tests have no limit but the budget, and each mutant's limit is twice their time, rounded up, at
    least 300 s (logged as "Auto-set test timeout to <n>s"; 300 to 590 s for 11-07's baselines).
    Twice: a mutant's tests are its own crate's, and the engine crate's, the slowest, took 89 to
    98 % of each shard's baseline on 11-07 (its surviving mutants), so an engine mutant may run its
    tests about twice as slowly as unmutated before it counts as timed out; the fixed 300 s gave
    them 1.13 times on the slowest runner (265 s in a baseline of 295). A mutant that hangs costs
    twice the baseline's test time (about 30 did on 11-07, across the 16 shards). At least 300 s: no
    mutant times out sooner than before. A shard whose budget runs out before any mutant is tested
    says that the unmutated tree's build and tests took it, or all but what the first mutant used
    (its build has no limit either); at worst, unmutated tests that hang cost every shard its whole
    180 minutes. Exit 4 can no longer mean that the unmutated tree timed out, and its error names a
    cap when the baseline's log carries the cap's sign ("...; a test process of the unmutated tree
    went past the data cap (6 GiB), set in ci/mutants.sh", or the file-size cap, or both).
  - **Diagnosable next time.** Every outcome is printed as it ends (`--caught --unviable` beside
    the missed and timed-out ones printed already), and before the run the log lists the shard's
    mutants, numbered in the order they are tested (folded on GitHub; the script fails if the
    listing does). The mutant a dead runner was testing is the one after the last outcome.
  - **Tests.** `ci/test-mutants.sh` (run by `gate.sh`, `ci.yml` and `mutants.yml`), 26 cases and 10
    checks after them now. A stand-in rustc names each case's host. The stand-in cargo records the
    runner variables it is given and, where a case asks, either runs the unmutated tree's test
    processes and then each mutant's through its host's runner and logs them as cargo-mutants, cargo
    (a test binary) and rustdoc (a doc-test) do, or reckons the unmutated tree's test time against
    its arguments as cargo-mutants 27.1.0 does. A stand-in test process (`hog`, its Python run with
    `-I`) that maps 64 MiB more than the data cap, or makes a sparse file one byte past the file
    cap, fails as a Rust test binary would, and its mutant is caught by a cap; one 256 MiB under the
    data cap, or exactly at the file cap, passes and is missed; one that fails an assertion is
    caught, not by a cap; a doc-test past either cap is caught by a cap. A missed mutant whose log
    carries the data cap's sign (a passing test that prints it) is not counted, nor is the
    baseline's log. Unmutated tests past the data cap, the file cap, or (two doc-tests) both fail
    the shard with an error that names them; one that fails an assertion, with the error as before.
    Unmutated tests of 400 s pass, with each mutant's limit 800 s; of 143 s, they give 300 s. Also
    the counts and lists as before, the listing (numbered, folded), a failed listing (exit 1, no
    run), the exact runner on x86_64 and aarch64 Linux, none on macOS, rustc failing, the budget
    running out in the unmutated tree, a module planted where the tests run (ignored under `-I`),
    and the arguments of both calls. `hog` names `MAP_NORESERVE` by its Linux value where Python
    lacks the name (3.12 does): without that the test failed on Python 3.12, as on Ubuntu 24.04. On
    the old script (b9f72b8) 16 of the 26 cases and 7 of the 10 checks fail; without the second
    review's fixes, 5 cases (the caps named, rustdoc's SIGXFSZ counted, the new wording); without
    the filter on caught mutants, 2.
  - **Baseline, 11-07** (the 11 shards that finished, 2,247 of 3,269 mutants): 1,176 caught, 98
    missed, 26 timed out, 947 unviable. The 5 dead shards printed 41 missed and 4 timed out before
    they died, and left 418 mutants untested. The missed and timed-out mutants printed by all 16
    shards, by crate: engine 45 missed and 6 timed out, index 63 and 0, keys 3 and 0, protocol 28
    and 24; 139 and 30 in all.
  - `mutants.yml`'s and `CONTRIBUTING.md`'s text say so; the shard sizes in `mutants.yml` are
    11-07's (about 204 mutants, 40 to 65 minutes).
  - Reviewed 2026-11-08 by a87479f2772495526 (first review, on 53bd222: approve once F1 is fixed;
    F1 to F4 and O1 fixed) and aa1c9cc96911eda05 (second review, on 077f376: approve; N1 to N6
    fixed, N7 informational); final confirm a9af5e987b177bbe1 on 55131c6: clean. Author
    a9d70161613f58de3, from `brief-mutants-runner.md`; the fixes of the first review's findings by
    a54ad0563a42d0acf, from `rulings-mutants-runner.md`; those of the second review's by
    aed807711963e8416, from `rulings-mutants-runner-r2.md`.

- Add the WebTransport native-side spike to `net`, off by default (spike B of the phase 0 spikes;
  pass conditions B1 to B3 of the spike brief). Every finding of the reviews is fixed; the review
  record is the last item.
  - **What it does.** `licketysync-net`'s feature `webtransport` (off by default) adds
    `webtransport`: a listener on `wtransport` 0.7.2 with a rustls configuration of `net`'s own
    (`builder_with_provider` on `aws_lc_rs::default_provider()` with its groups and suites replaced,
    TLS 1.3 only, 0-RTT off), `net`'s QUIC windows and stream limit (16 streams each way, 4 MiB a
    stream and a connection; datagrams advertised, 64 KiB of them buffered), and a fresh self-signed
    ECDSA P-256 certificate valid from 1 to 14 days (`bind` refuses 0 and more); the session only at
    `/.well-known/libp2p-webtransport?type=noise` (another path gets a 404 bounded by the step, and
    `WrongPath`); Noise XX (`libp2p-noise`) on the first stream, reporting the served certificate's
    hash, and the dialer's peer ID checked; then one stream per protocol, multistream-select
    offering only `/licketysync/sync/1`. It records, as evidence, the outer group rustls chose and
    the groups the dialer offered (`HandshakeFacts`).
  - **B1, the answer** (`spec/suites.md` 2.6, proposed): Chrome 156, given only the multiaddr
    (address, certhash, peer ID), connects. **The dialer's preference decides the key exchange**:
    rustls's server takes, among the groups it offers, the one the dialer lists first.
    `KxPolicy::PreferPq` permits X25519MLKEM768 and X25519, so an X25519-first dialer gets X25519;
    `KxPolicy::PqOnly` enforces the hybrid by refusing a dialer without it. Chrome 156 lists
    X25519MLKEM768, X25519, secp256r1, secp384r1, so it gets X25519MLKEM768 (rustls on our side,
    the ServerHello in Chrome's net log), with `TLS13_CHACHA20_POLY1305_SHA256`, where the
    listener's suite order does win. Limits: at most 14 days of validity, P-256, a UDP port of the
    listener's own, `not_before` not back-dated, Chrome's local-network prompt not covered by a
    loopback test.
  - **B2, the tests.** `crates/net/tests/webtransport.rs` (18, `--features webtransport`, so in
    `--all-features` on every push): the 1 MiB echo with each side seeing the expected peer ID and
    X25519MLKEM768 recorded; under `PreferPq` an X25519-first dialer gets X25519, under `PqOnly`
    it gets X25519MLKEM768 and an X25519-only dialer is refused; a classical-only listener records
    X25519; a wrong certificate hash refused by the outer TLS; certhashes that do not match in Noise
    refused both ways; a wrong peer ID refused both ways; another path refused; validity 1 and 14
    bound, 0 and 15 refused; an echo past its limit stopped; the certhash's form; and the three
    TM-23 tests below. They take a lock, one session at a time, since the recorded group is
    process-wide (TM-22's residual (g)) and `cargo test` runs them side by side. The headless-Chrome
    test, `browser-tests/webtransport` (a workspace of its own, since `libp2p-swarm` 0.48.0 pins
    wasm-bindgen 0.2.108 into core's lock; every dependency wasm32-only), run by
    `ci/webtransport-chrome.sh` against `crates/net/examples/webtransport_listen.rs`: 9 tests in
    Chrome; then the listener's reports (the echo on X25519MLKEM768, the classical-only listener on
    X25519, the unexpected browser refused, and Chrome's CERTIFICATE_VERIFY_FAILED for the wrong
    certhash and the 15-day certificate), and `ci/check-netlog.py --expect-pq` on Chrome's net log
    (a session on X25519MLKEM768 with `TLS13_CHACHA20_POLY1305_SHA256`, and no packet off loopback,
    unconnected UDP sends included). The script builds the browser test crate before it starts the
    listener (a cold build took over 4 minutes against the listener's old 280 s deadline, now
    600 s as a backstop). Nightly, as `nightly.yml`'s `webtransport-chrome` job, on Chrome for
    Testing 156.0.8078.80 and its chromedriver (`ci/chrome-install.sh`, each zip against its
    SHA-256 in `ci/pins.env`; Google publishes none, so the values were taken after the download's
    MD5 matched Google's `x-goog-hash`), and wasm-bindgen-cli 0.2.129 from crates.io; `gate.sh`
    checks that install line and that the test crate's `wasm-bindgen` is the same version.
    `ci/test-check-netlog.sh` (16 cases on made-up net logs), `ci/test-check-wasm-bindgen.sh` (6)
    and `ci/test-check-vendored.sh` (6) run in `gate.sh` and CI's `ci-scripts` job; the browser
    crate's `cargo fmt --check` and clippy pedantic on wasm32 run in `gate.sh` and CI's `fmt` and
    `clippy` jobs.
  - **TM-23, contained.** `wtransport` 0.7.2's `Endpoint::accept` holds `expect("Endpoint cannot be
    closed")`, which panics once quinn's `accept` returns `None` (after `Endpoint::close`, or once
    quinn's driver has ended on a socket error other than `ConnectionReset`; quinn 0.11.12,
    `src/endpoint.rs` lines 401-410, 647-675 and 843-850); and when `wtransport`'s per-connection
    worker panics, whoever awaits that connection next panics too (`Driver::result`, its
    `src/driver/mod.rs` lines 230-234). `Listener::accept`, `Listener::handshake` (the session
    request through Noise) and `Session::accept_stream` each run in a task of their own with
    abort-on-drop, returning `EndpointClosed` or the new `Panicked`; the Noise configuration is
    built before the handshake's task, so the task holds the identity's public half and signature,
    not another copy of its secret key. Tests:
    `accept_on_a_closed_endpoint_is_an_error_not_a_panic`, `a_dropped_accept_loses_no_connection`,
    and `a_panicking_session_request_is_contained`, a raw QUIC client that sends the QPACK input
    below as its CONNECT request's HEADERS: the worker panics, the handshake returns `Panicked`,
    and the listener serves the next dialer. The recording key-exchange groups are statics, which
    delegate every call (`usable_for_version` and `ffdhe_group` too), so a listener leaks nothing.
  - **Found, not fixed** (TM-23's residual (a), required before 1.0, phase 6): `wtransport-proto`
    0.7.2's QPACK integer decoder overflows a shift (`src/qpack.rs`, line 173) on the CONNECT
    request's HEADERS, before authentication: a panic where overflow checks are on (debug and test
    builds); in a release build the shift wraps, decoding fails on the recorded input, and in
    general it yields a wrong value, harmless because every decoded value is checked before use.
    The fuzz target and the 18-byte input are in `fuzz/known-crashes/`, outside the nightly fuzz
    list, with how to reproduce; a vendored fix is not made now (feature off, in no shipped build;
    the owner decides whether to report it upstream).
  - **Required before 1.0, phase 6 (browser client)**, TM-22's residuals: (e) sessions not counted
    (each held to net's QUIC limits, at most about 4.06 MiB unread before authentication, but no
    count per listener or address, outside the swarm's limits); (f) no certificate rotation; (g) the
    handshake facts are per process, not per connection, and not shared with spike A's QUIC and
    TCP. Also phase 6: a test that the wrong-path 404 is bounded against a dialer that withholds
    flow-control credit (a raw client with a stream receive window of 0 never gets its session
    request past wtransport, whose driver must first write its own SETTINGS: the session request
    timed out; a client that withholds acknowledgements instead needs a QUIC test harness), a
    native assertion of the negotiated cipher suite (asserted from Chrome's net log now; quinn does
    not expose the rustls session to a native test), and the spike's public test knobs
    (`allow_long_validity`, `noise_hashes_override`, `KxPolicy::ClassicalOnly`) behind a test-only
    interface. TM-6 and `suites.md` 4.1 record a second zeroization deviation: the listener's
    certificate key is copied through `wtransport` and rustls types not wiped on drop.
  - **Supply chain** (proposed): `deny.toml` and `deny-production.toml` wrappers for the
    feature's crates, and closing entries for each crate they admit (`wtransport` beneath
    `licketysync-net`, `wtransport-proto` beneath `wtransport`, `libp2p-noise` beneath `net`, the
    browser crate and the vendored websys, `snow` and `x25519-dalek` beneath `libp2p-noise`,
    `aes-gcm` and `blake2` beneath `snow`, `aes`, `ctr` and `ghash` beneath `aes-gcm`, `polyval`
    beneath `ghash`): a first-party crate depending on `aes-gcm` or on `x25519-dalek` now fails
    `cargo deny check bans` (probed in a scratch copy, adding each to `crates/engine`); the der,
    pkcs8, spki, sha1 and md5 bans hold. 41 cargo-vet exemptions for core's new crates;
    `browser-tests/webtransport` has its own `supply-chain/` store (150 exemptions, each with its
    role in that graph: what it sits beneath, at build time or on which targets), so `cargo vet
    prune` in one store cannot drop the other's, and vets the vendored `libp2p-webtransport-websys`
    as its crates.io release (`audit-as-crates-io`); since that keys on the version and would not
    see an edit (probed), `ci/check-vendored.sh` holds the copy to `vendor/SHA256SUMS` and refuses
    any entry that is not a regular file (its tests: an edit, an extra file, a missing file and a
    symbolic link fail it). The vendored copy changes one line of the published 0.6.0
    (`wasm-bindgen-futures` `=0.4.58` to `0.4.79`), with rust-libp2p's MIT `LICENSE` and
    `vendor/README.md`; the owner, 2026-11-04: "Yes, keep the patched version until upstream
    releases the fix." It goes once such a release has been out 7 days. Dependabot has a cargo entry
    for the browser workspace (7-day cooldown) that skips `wasm-bindgen`, `wasm-bindgen-*`, `js-sys`
    and `web-sys`: the weekly refresh moves them in one change with `WASM_BINDGEN_CLI`
    (CONTRIBUTING), and `ci/check-wasm-bindgen.sh` (gate.sh and CI's `deps` job, every push) fails a
    change that moves the test crate's wasm-bindgen without the CLI the nightly installs, so no pull
    request can turn the nightly red that way. CONTRIBUTING's weekly refresh lists the browser
    workspace and the Chrome for Testing pins. `spec/suites.md` 3.1 has rows for `wtransport`
    (naming the delegating key-exchange group and the recording resolver as first-party code it
    admits, and `quinn-proto`'s `ring` role beneath it) and `libp2p-webtransport-websys` (Noise's
    Diffie-Hellman on `x25519-dalek` 3 beneath `libp2p-noise`, `snow`'s other primitives wasm32-only
    and unselected).
  - **Unsafe code under the feature.** `ci/geiger-baseline.txt` counts each crate with default
    features, so it is unchanged. Measured by hand with the feature on (cargo-geiger 0.14.0), net
    would be `277 21323 375 32 583` against its baseline `261 20643 336 22 574`; within that,
    `wtransport` 5 expressions, `wtransport-proto` 11 expressions and 2 methods.
  - **Default builds.** With default features, `cargo tree --workspace -e normal,build` on this
    branch differed from cfb8230 by one edge on each of x86_64-unknown-linux-gnu,
    aarch64-linux-android, aarch64-apple-ios, x86_64-pc-windows-msvc, aarch64-apple-darwin and
    x86_64-apple-darwin: cargo's resolution, when the feature's crates entered `Cargo.lock`, built
    `data-encoding-macro-internal` 0.1.19 (a proc macro beneath multiaddr) on `syn` 3.0.9 instead
    of 2.0.119, both already in the tree and vetted, until later updates moved it to 2.0.119 (in
    `Cargo.lock` with `url` 2.5.9, in the browser test crate's lockfile with `serde_json`
    1.0.157). Nothing else in a default build changed. CI's test job runs `--all-features` on
    Windows and macOS, so the feature and its tests build and run there, which this machine cannot
    check.
  - Reviewed 2026-11-04 by a0853f1b760cf7422 (correctness: blocked by 1, the post-quantum claim,
    now fixed; confirm clean, its SHOULD FIX on the Dependabot `wasm-bindgen` pin fixed in the final
    round), a76f6f2af06334a1d (second: blocked by 6, the deny wrappers among them, now fixed;
    confirm clean) and aff627ebe87ddd091 (security, the security-reviewer pass: blocked by 1, the
    QPACK panic reaching the handshake, now fixed by containment, TM-23; confirm clean). The final
    round (R1 to R7, ruled from the three confirms) was confirmed by a3735501c4c400d71. The owner's
    decisions: the browser route is "own WebTransport" (2026-11-03), and the vendored
    `libp2p-webtransport-websys` patch is kept until upstream releases the fix (2026-11-04).
    TM-22's residuals (e) to (g) and TM-23's QPACK residual are required before 1.0, phase 6 (the
    coordinator's ruling, for the owner's review). Author ab821d0944d7e4dc1; the merge agent wrote
    this line.

- Fix the red `main` left by b550c02: `licketysync-net` builds for `aarch64-apple-ios` again (CI
  run 41744692314, job "net builds for aarch64-apple-ios"; every other job was green), without its
  memory limit, and so refuses to start there until phase 4 brings one. Cause:
  `libp2p-memory-connection-limits` 0.6.0 requires sysinfo `^0.38`, and sysinfo 0.38.4, the newest
  0.38, uses four libc items on iOS (`RTM_IFINFO2`, `proc_pidinfo`, `PROC_PIDLISTFDS`,
  `proc_fdinfo`) that libc 0.2.190 (2026-10-02, rust-lang/libc#5158) removed from iOS as macOS-only;
  the lock's libc is 0.2.191, the newest. No qualifying release fixes it: 0.6.0 is the newest
  `libp2p-memory-connection-limits` and takes no sysinfo but 0.38 (rust-libp2p's open Dependabot
  pull request #6735 moves it to 0.40.0), and sysinfo's iOS changes are in 0.40.0 (2026-10-28),
  under 7 days old.
  - `libp2p-memory-connection-limits` is a dependency on every target but iOS
    (`[target.'cfg(not(target_os = "ios"))'.dependencies]`). Every other target builds, and
    refuses connections above the memory limit, as before; `Cargo.lock` is unchanged.
  - `net` refuses to start where it has no memory limit, by the owner's answer of 2026-11-03 on
    the iOS gap. `node::build` asks the new pure function `limits::has_memory_limit` about
    `std::env::consts::OS` before it does anything else, and returns the new
    `BuildError::NoMemoryLimitOnThisPlatform` unless the answer is yes; it is yes for Linux,
    Android, macOS and Windows only, so iOS is refused, and so is every OS the project neither
    builds nor tests (on most of them `memory-stats` reads nothing and the limit would refuse
    nothing). On iOS the behaviour's memory-limit slot is `libp2p-swarm`'s `dummy::Behaviour`, so
    that the crate compiles; no node is ever built with it.
  - TM-22 gains residual (d), "No process-memory limit on iOS, so no node on iOS": required before
    1.0, fixed in phase 4, and `net` refuses to start on iOS until then (the owner's answer of
    2026-11-03 on the iOS gap, under the same 1.0 safety-limits rule as (a) to (c)), with the
    phase 4 item "iOS memory limit": an iOS memory check of `net`'s own, or an upstream release of
    `libp2p-memory-connection-limits` on a sysinfo that builds for iOS. The threat model's 3.10,
    `limits.rs`, `node.rs`, `Cargo.toml` and the README say so.
  - The test that fails without the build fix is CI's iOS build. On Linux, type-checking the crate
    for `aarch64-apple-ios` (with the C build scripts of aws-lc-sys, ring and blake3 bypassed,
    since there is no iOS SDK) gives sysinfo's four errors on b550c02 and none with the change,
    for the library, tests and examples (clippy clean too); `aarch64-linux-android` still
    type-checks the same way. The guard's tests: `ios_has_no_memory_limit_so_no_node_is_built_there`,
    `linux_android_macos_and_windows_have_the_memory_limit` and
    `every_other_os_has_no_memory_limit` (the function), and
    `a_node_on_ios_is_refused_for_want_of_a_memory_limit`, which calls `build`'s body (`build_on`)
    with `"ios"` on any OS, so that it fails if the guard is removed from the build path (checked
    by removing it, and by making the function say yes for every OS). `build` itself only passes
    `std::env::consts::OS` to `build_on`, and every other test of the crate builds its nodes
    through it. Also `memory_limit_off_ios_takes_its_bound_from_limits`;
    `connections_are_refused_above_the_memory_limit` runs on every target but iOS, where it is
    compiled out.
  - Reviewed 2026-11-03 by a1e1890792146b04a (blocked by 1, residual (d)'s owner attribution, now
    fixed; clean) and a7ca0582b9e6197af (security, the security-reviewer pass: clean; its note that
    a `memory-stats` that fails from the start leaves the memory limit open, TM-10, is pre-existing
    and goes to phase 1). The owner's answer of 2026-11-03 on the iOS gap: the memory limit on iOS
    is required before 1.0 and fixed in phase 4, and `net` refuses to start on iOS until it exists.
    Author a45d07e17f1e2bd00; the merge agent wrote this line.

- `licketysync-net`, spike A of the phase 0 spikes (`brief-phase0-spikes.md`, pass conditions A1 to
  A4): two peers connect over QUIC and over TCP, each connection TLS 1.3 on `aws-lc-rs` with
  X25519MLKEM768 offered first (`suites.md` 2.6), each side's peer ID the one derived from its
  device seed and proved in the handshake, both agree on `/licketysync/sync/1`, and a byte stream
  goes through in order. The engine is not wired to it and no daemon runs (phase 1).
  - The crate: `identity` (the keys crate's `Libp2pIdentity` as a libp2p keypair and peer ID, never
    generated from randomness: `libp2p-identity`'s `rand` feature is off, so its generators do not
    exist in this build, and `check_peer`, which refuses a peer whose identity key is not canonical
    or is of small order, through the keys crate's new `device::check_peer_identity_key`);
    `provider` (installs `aws_lc_rs::default_provider()` as the process default, or accepts an
    installed one only when its key-exchange groups and cipher suites are that provider's own,
    compared by address, not by name);
    `limits` (every bound in it set explicitly and checked, TM-22, its defaults pinned by a test; the
    library defaults left in place are TCP's listen backlog, 1024, QUIC's keep-alive, 5 s, the
    swarm's event buffers and its dial concurrency, 8, and a stream's protocol negotiation timeout,
    10 s, `libp2p-swarm`'s `SubstreamProtocol` default, which `sync` keeps);
    `node` (the swarm: QUIC through `libp2p-quic`, its configuration built in a function of its own
    whose test checks that each QUIC bound comes from `limits`, and TCP with exactly one security
    protocol, `/tls/1.0.0`, and one muxer, yamux, with a handshake timeout that `libp2p`'s
    `SwarmBuilder` does not set, so an idle connection cannot hold a pending slot for ever; the
    connection limits, a process-memory limit, and the sync behaviour; it refuses to build while
    `SSLKEYLOGFILE` is set, since `libp2p-tls` gives every configuration rustls's `KeyLogFile`,
    TM-6); `sync` (a behaviour of its own, not the alpha `libp2p-stream`: it opens and accepts
    streams of the protocol IDs it speaks, newest first, today only `/licketysync/sync/1`, at most
    one inbound stream over a connection's life, refused in negotiation past it; it refuses a
    connection whose peer fails `check_peer`, and answers a request on a connection that is not
    established at once); `pieces` (a stream read as the engine's runtime contract hands bytes over:
    in order, at most `MAX_CHUNK`, 64 KiB, imported from the engine, and the end reported).
    `examples/spike.rs` is A1's check by hand on 127.0.0.1, with a reasoned allow for printing; it
    dials exactly `/ip4/127.0.0.1/tcp/<port>/p2p/<peer ID>` or
    `/ip4/127.0.0.1/udp/<port>/quic-v1/p2p/<peer ID>` and nothing else (its parser's tests run with
    the crate's).
  - Tests that fail without the change, all with deadlines and no sleeps (`tests/transport.rs`,
    `tests/tcp_flood.rs`, `tests/provider_conflict.rs`, `tests/key_log.rs`, and unit tests). A4's
    loopback condition: every socket that stays bound is on 127.0.0.1; quinn-udp's GSO and GRO
    checks open and close `[::]` sockets without sending. The tests: A1's
    exchange over QUIC and TCP; A2 (a) `libp2p-tls`'s own configurations negotiate X25519MLKEM768
    and `TLS13_CHACHA20_POLY1305_SHA256`; (b) the installed default is `aws-lc-rs`'s with
    X25519MLKEM768 first, rustls is built with TLS 1.3 only, and a default installed first without
    it stops the build, as does a look-alike group under the hybrid's name; (c) a TCP dialer offering `/noise` or `/plaintext/2.0.0` is answered `na`
    and gets no connection (`/tls/1.0.0` is the control); (d) a dial expecting another identity
    fails with `WrongPeerId` on both transports, and a peer whose identity is the small-order identity
    point (`12D3KooW9tGaPdJo5jmCpadQ971nfiq4kLcQjeBPYTfutBTtckPH`) is refused both ways; (e) a
    connection past the established limit and one past the pending limit are refused by the limit;
    a TCP socket that never speaks ends at a 1 s handshake timeout with the transport's timeout error,
    after at least that and before the default 10 s, and its pending slot is free again;
    in a test binary of its own, 513 idle TCP connections past a pending limit of 4 add less than
    the stated bound of 16 MiB of resident memory (`FLOOD_MEMORY_BOUND`; measured about 0.5 MiB)
    with never more than 4 pending, and a real peer connects afterwards; connections are refused
    above the memory limit; a second sync stream on one connection is refused; (f) 3 MiB arrive in order in pieces of at most 64 KiB with a clean end,
    and a connection that ends under an open stream is reported by the reader and the swarm; (g)
    the peer ID of the keys crate's test seed is its vector, `12D3KooWLbwYSoxYfCSHg726dZA3cCSdzeMG18brSyhACQ2mo24f`.
  - Dependencies (TM-8; each the newest release out at least 7 days on 2026-11-03T17:58Z, from the
    crates.io API): `libp2p-core` 0.44.0, `libp2p-swarm` 0.48.0 (`macros`, `tokio`), `libp2p-tcp`
    0.45.0, `libp2p-quic` 0.14.0, `libp2p-tls` 0.7.0, `libp2p-yamux` 0.48.0,
    `libp2p-connection-limits` 0.7.0, `libp2p-memory-connection-limits` 0.6.0 (all 2026-09-11),
    `libp2p-identity` 0.3.1 (2026-10-27T15:36Z; `ed25519` and `peerid`), `rustls` 0.23.46 (no
    default features: `aws-lc-rs`, `prefer-post-quantum`, `std`, so no `tls12`), `futures` 0.3.34;
    dev-only `tokio` 1.54.1, `multistream-select` 0.14.0, `memory-stats` 1.2.0, and the workspace's
    `serde_json` and `hex`. Individual crates rather than the `libp2p` 0.57.1 facade, whose weak
    `tokio` feature puts `libp2p-dns`, `libp2p-mdns`, `libp2p-upnp` and the hickory DNS crates into
    `Cargo.lock` though nothing builds them. 192 new crates in `Cargo.lock`; held back in it to the
    newest qualifying release: `aws-lc-rs` 1.18.2 (1.19.0 is from 2026-10-28), `aws-lc-sys` 0.46.0,
    `log` 0.4.34 and `utf8_iter` 1.0.4. Held back by a requirement, not by choice: `libp2p-swarm`
    0.48.0 requires `wasm-bindgen-futures` `=0.4.58` on wasm targets only, so `wasm-bindgen` and its
    family stay at 0.2.108 and `js-sys` and `web-sys` at 0.3.85 (no native build compiles them;
    `CONTRIBUTING.md`'s refresh note says so, and phase 6's browser build must settle it against
    the 0.2.129 of the app's web UI). `idna_adapter` is 1.0.0, idna's ASCII-only back end, which
    idna selects by this crate's version (1.0.0, 1.1.0 and 1.2.0 were published the same day as
    back ends, not as successive releases): `url`, beneath `multiaddr`, needs no Unicode host names
    here, and 1.2.2's ICU4X back end brings twenty crates and baked data with unsafe code that
    cargo-geiger cannot scan. The owner approved this on 2026-11-03 as an exception to the "Stay
    current" rule ("Keep 1.0.0. Record this decision as an exception to the rule, but we would
    upgrade to 1.0.* if that ever appears."): `licketysync-net` requires `idna_adapter = "~1.0"`, so
    `cargo update` takes any 1.0.* release and no other; `deny.toml` bans `icu_normalizer` and
    `icu_properties`, `.github/dependabot.yml` skips 1.1 and later, and `CONTRIBUTING.md` names the
    exception. Licences all within `deny.toml`'s list.
  - `deny.toml`: `ring` gets the wrappers `cargo tree -e no-dev -i ring` shows (`libp2p-tls`, `rcgen`,
    `quinn-proto`, `libp2p-quic`); `rand` those of the libp2p crates and `quinn-proto` (and
    `deny-production.toml` the same without `proptest`, replacing its outright ban); `chacha20` gains
    `rand` (rand's ChaCha12 generator); `ed25519-dalek` and `sha2` gain `libp2p-identity`; `ctutils`
    gains `digest` (hmac's tag comparison); new wrapper entries for `rustls`, `aws-lc-rs`,
    `aws-lc-sys`, `rustls-webpki`, `rcgen`, `hkdf`, `hmac`, `rand_pcg`, `libp2p-tls`, `quinn` and
    `quinn-proto`; the bans on `der`, `pkcs8`, `spki`, `sha1`, `md5` and `openssl` hold, and no Noise,
    plaintext, pnet, DNS, mDNS, UPnP, Kademlia, relay or AutoNAT crate is in the graph. One advisory
    ignored with its reason: RUSTSEC-2024-0436, `paste` unmaintained, a build-time proc macro beneath
    `if-watch`'s netlink crates with no maintained path yet. `supply-chain/`: 162 new exemptions, each
    with its reason, and 8 dev-only exemptions raised to safe-to-deploy now that net ships them;
    `imports.lock` refreshed. `ci/geiger-baseline.txt`: net's line (aws-lc-rs, ring, quinn, tokio
    and the rest of the tree), and two generated files read and accepted (`thiserror`'s
    `private.rs`, `oid-registry`'s `oid_db.rs`, neither with unsafe code); `ci/geiger.sh` accepts
    unscanned `.der` files of `ring`, `rustls-webpki` and `rustls-pki-types` only (the DER data
    they embed with `include_bytes!`), and only in those packages' own directories in the registry
    (`$CARGO_HOME/registry/src/<index>/<package>-<version>/`, `<version>` a semver version, three
    numbers and an optional pre-release or build suffix, `CARGO_HOME` defaulting to `~/.cargo`),
    and `ci/test-geiger.sh` has that case (and the default `~/.cargo`, `ring-0.17.14` and the
    pre-release `rustls-webpki-0.103.0-alpha.1`), another package's `.der`, look-alike package
    names (`ring-compat-0.8.0`, and `ring-0x-1.0.0` and `ring-0-1.0.0`, which the semver anchor
    refuses: the automated commit security review's finding, a test case each that fails without
    the anchor), a `ring` directory nested in another package and one outside the registry
    refused, and ICU4X's `.rs.data` refused.
  - `rust-version` 1.85 to 1.88 (libp2p 0.57's), which turns on clippy's `manual_is_multiple_of` and
    `chunks_exact_to_as_chunks` for the workspace: the same arithmetic as `is_multiple_of` in
    `protocol`, `index`'s tests and `sim`, and `as_chunks::<8>` in `sim`'s toy decoder (no
    behaviour change).
  - CI: a `net-cross` job builds net for `aarch64-linux-android` (ubuntu-latest, NDK 30.0.16248370,
    r30 of 2026-09-08) and `aarch64-apple-ios` (macos-latest, Xcode 26.6); `ANDROID_NDK` and `XCODE`
    are new `ci/pins.env` keys that `gate.sh` checks against the job. `spec/allowed-hosts.txt` stays
    empty. `spec/suites.md` 3.1: the rows of `libp2p-identity` (0.3.1, `peerid`, and
    `libp2p-quic`'s HKDF-derived stateless-reset key), `aws-lc-rs` and the transports.
  - The security review's rulings (`rulings-spikeA.md`, 2026-11-03), recorded where they apply:
    - SA-B1, QUIC Initials: `libp2p-quic` 0.14 accepts every Initial before the swarm's limits are
      asked, so each costs a QUIC connection and a TLS server handshake whatever the pending limit,
      at the attacker's rate (the review measured 10 000 Initials at about 412 MB, about 41 KB
      each, and seconds of CPU). quinn's Retry and incoming cap are not reachable through
      `libp2p-quic` without a fork. `limits.rs` no longer claims a bound for it; TM-22 and the
      threat model's 3.10 state the residual and its phase 1 item. A2(e) is met for TCP only: the
      owner deferred the QUIC half to phase 1 and made it required before 1.0 ("I want safety
      limits in version 1.0, no matter what. It is fine to pass until phase 1, but it must not get
      lost.", 2026-11-03), so the QUIC Initial limit (Retry under load or a lower incoming cap) and
      its flood test with a stated bound are not in this change, and TM-22 marks the residual
      "required before 1.0 (owner, 2026-11-03)" with its phase 1 item named.
    - SA-S1: one pending counter for every source, so 32 handshakes that never finish lock every
      inbound peer out for the 10 s handshake timeout, renewably; SA-S2: yamux's connection window
      on TCP auto-tunes from the round trip its pings measure, so a remote that delays them can grow
      it toward 1 GiB (the old `limits.rs` text, "grows only as fast as this side reads", was
      wrong). Both are stated in `limits.rs`, TM-22 and 3.10, with their phase 1 items ("pending
      lockout", "yamux window"), and both are required before 1.0 by the same decision of the owner.
    - SA-S3: `libp2p-identity` 0.3.1 verifies the TLS extension's Ed25519 signature with
      `ed25519-dalek`'s non-strict `verify` and accepts small-order keys, so a forged extension
      verifies under the identity point; `net` now refuses such a peer (tests above), and both
      `suites.md` 3.1 rows and 2.6 record the deviation (the Hello's check of the libp2p identity
      key is phase 1).
    - SA-S4: the libp2p identity's secret key is not wiped beneath `libp2p-identity` (its plain
      `SecretKey`, `derive_secret`'s copies, the `Keypair` clones in the TLS and QUIC
      configurations): a deviation named in `suites.md` 4.1 and TM-6, to raise upstream once the
      owner approves posting it.
    - NITs: the TCP flood in its own test binary with the bound above; the example's exact address
      forms; `provider::check` by identity; `suites.md` 2.6 says what the TCP listener does when
      offered Noise (answers `na`; the connection ends unestablished); the dialer's identity goes to
      whoever answers at the address it dials, before it compares the identity with the one it
      expected (threat model 3.1; phase 1 item: give `libp2p-tls`'s verifier the expected peer);
      `sync::Behaviour::open` on a connection that is not established answers `ConnectionClosed` at
      once (test); `suites.md` 3.1's closing paragraph lists `ring`'s six roles (`libp2p-quic`'s
      reset HMAC key among them) and its wrappers as they are, and 2.6 records the identity's
      HKDF-derived reset key against its "nothing but"; on Windows, `aws-lc-sys` uses the prebuilt
      NASM objects it ships (rustls's `aws_lc_rs` feature turns on `prebuilt-nasm`), recorded in
      `suites.md` 3.1 with an item to build them with a pinned NASM before any Windows release;
      `ci/geiger.sh`'s `.der` acceptance scoped as above.
  - The correctness review's rulings and the security re-review's (`rulings-spikeA.md`,
    2026-11-03): CA-B1, the TCP handshake timeout had no test that failed without it: the timeout
    test above fails, at its deadline, when `.timeout(limits.handshake_timeout)` is taken off the
    TCP upgrade. QUIC's configuration is a function of its own (`node::quic_config`) with a unit test
    that its handshake timeout, idle timeout, stream limit and connection and stream windows come from
    `Limits`, and a unit test pins every default of `Limits` (the 32 pending, 10 s and 4 MiB that
    TM-22 and 3.10 quote among them) and `YAMUX_MAX_STREAMS` as 1 GiB over 256 KiB. NITs:
    `ci/geiger.sh`'s `.der` acceptance anchored to the registry as above; `Pieces::get_mut`, which
    nothing called, removed; the keys crate's `vector_device` names the net test that checks its
    peer ID (`peer_id_of_the_keys_test_seed_is_the_keys_vector`); `suites.md` 2.6 says `net` tests
    the Noise and plaintext refusals and the handshake timeout; `FLOOD_MEMORY_BOUND`'s comment says a
    leak of 32 KiB an attempt would exceed it, failing the test.
  - The second review's rulings (`rulings-spikeA.md`, 2026-11-03; CA-B1 confirmed):
    - SR-1: `libp2p-quic` turns on `quinn-proto`'s `ring` feature, which takes precedence over its
      `aws-lc-rs` one, so all of `quinn-proto`'s own cryptography runs on `ring`: the
      stateless-reset HMAC-SHA256, the token keys (HKDF-SHA256, AES-256-GCM) and the Retry integrity
      tag (AES-128-GCM); `aws-lc-rs` is linked beneath `quinn-proto` but not called there (QUIC's
      packet protection is rustls's, on `aws-lc-rs`). `suites.md` 3.1's `aws-lc-rs` row, its count
      of `ring`'s six roles (four in the graph) and `deny.toml`'s `ring` and `aws-lc-rs` comments
      now say so.
    - SR-2: the wasm-only hold-back of `wasm-bindgen` at 0.2.108 above, in `CONTRIBUTING.md`'s
      refresh note too, with the phase 6 heads-up.
    - SR-3: a QUIC dial from a swarm with no QUIC listener of that address family makes
      `libp2p-quic` bind a dialing socket of its own on every address (`0.0.0.0` or `[::]`, port 0).
      Every QUIC dialer in `tests/transport.rs` and `examples/spike.rs`'s dial now listens on
      `/ip4/127.0.0.1/udp/0/quic-v1` first, so that `libp2p-quic` dials from that loopback endpoint.
      Under strace, `tests/transport.rs` bound nine dialing sockets on `0.0.0.0` before and none
      after; of its sockets and the example's, every socket that stays bound is on 127.0.0.1
      (TM-31); quinn-udp's GSO and GRO checks open and close `[::]` sockets (port 0, one option
      set, two per endpoint) without sending; a TCP dial binds nothing. `node.rs` states the
      behaviour and the phase 1 item for real dials.
    - NITs: the vet notes of `ring` (the six roles), `displaydoc`, `smallvec` and `syn` 3 (no
      ICU4X in the graph) and the Windows bindings (the crates each is really beneath);
      `deny.toml`'s `pkcs8`, `der` and `spki` bans say "no first-party key", and `suites.md` 2.6
      describes the certificate key, the one PKCS#8 key, which `ring` writes and `aws-lc-rs` reads;
      the stream negotiation timeout listed above among the library defaults; doc comments in
      `identity.rs` and `node.rs` (the expected peer ID is compared after the handshake, its earlier
      use a phase 1 item paired with the threat model's 3.1); TM-22 says the limits are flood-tested
      on TCP, and on QUIC points to residual (a).
  - Line coverage at this change's gate (`gate.sh`'s Lines column): keys 99.37% (4585 lines), protocol
    98.32% (8374), index 97.66% (3165), engine 96.94% (6790); each at least the 90% gate.
  - Reviewed 2026-11-03 by a7ca0582b9e6197af (security, the security-reviewer pass: two rounds,
    clean), afffc29a7492db35a (correctness: blocked by 1, CA-B1, fixed) and a1e1890792146b04a (a
    second review: blocked by 3, SR-1 to SR-3, fixed, clean; it also confirmed CA-B1's fix); the
    `ci/geiger.sh` semver anchor, from the automated commit security review, glanced by
    a1e1890792146b04a. The owner's decisions in it, both of 2026-11-03: the `idna_adapter`
    exception to the "Stay current" rule (1.0.0 kept, any later 1.0.* taken), and A2(e)'s QUIC
    half deferred to phase 1 and required before 1.0. Author ae906fe3f3104fa7a, with fixer
    a68835e6737c85420; the merge agent wrote this line.

- The weekly stay-current refresh of 2026-11-02, under the owner's "Stay current" rule of 2026-10-25
  (quoted in the project's CLAUDE.md; TM-8, TM-29): every pin is the newest release that had been
  out for at least 7 days at 2026-11-03T02:20Z (published on or before 2026-10-27T02:20Z), or a
  younger one that fixes a critical or high vulnerability or, on the owner's ruling of 2026-11-03,
  holds only the data needed to install such a fix. Dates come from the crates.io API, `gh api
  .../releases` (each tag resolved to its commit, an annotated tag dereferenced), Docker Hub, PyPI
  and static.rust-lang.org, read under a User-Agent with no personal data. Moved, by
  `CONTRIBUTING.md`'s procedure (`ci/pins.env`, then the workflow copies, then `git grep -F` for
  each old version):
  - Rust nightly `nightly-2026-10-18` to `nightly-2026-10-27` (rustc 1.101.0-nightly, 16d1ffac1
    2026-10-26; its manifest was published 2026-10-27T01:13Z and has miri and rust-src), in
    `pins.env` and the four nightly jobs (`ci.yml`'s `udeps`, `nightly.yml`'s `fuzz`, `careful` and
    `miri`). `gates/phase-0.md` still names `nightly-2026-10-18`: it records what the gate ran.
  - cargo-nextest 0.9.148 to 0.9.150 (crates.io, 2026-10-26T18:33Z), which fixes GHSA-vc25-qg58-w57c
    (High, CVSS 7.8): from 0.9.125 to 0.9.149, `cargo nextest run --rerun` with a crafted portable
    recording could run code during the build. Nothing here records or reruns runs, but the pinned
    release was in the affected range.
  - taiki-e/install-action `v2.87.29` to `v2.87.33` (`645d1ab48b3cb8591684a8b730b2ccf4cb3f9568`,
    2026-10-28T12:37Z), taken six days old on the owner's ruling, since it is what lets CI install
    the fix above. It fixes no vulnerability itself, so the review put it to the owner, who on
    2026-11-03 chose "Take it now (Recommended)", the reading: "a release under 7 days old may be
    taken when its only change is the data needed to install a critical or high fix". It is the
    first release whose manifest lists cargo-nextest 0.9.150 (`v2.87.32`, of 2026-10-26 and the
    newest that is 7 days old, lists 0.9.149 at most), and every install here has `fallback: none`,
    which fails on a version the manifest lacks. Its diff from `v2.87.32` is manifest files and its
    changelog only (cargo-about, cargo-nextest, espup, kingfisher, mise, release-plz, tombi, trunk,
    uv, vacuum), and its manifests list every version the workflows install (cargo-nextest 0.9.150,
    cargo-llvm-cov, cargo-udeps, cargo-deny, cargo-audit, cargo-machete, typos, cargo-mutants,
    cargo-careful, cargo-auditable, cargo-cyclonedx). Its SHA-256 for 0.9.150's x86_64 Linux
    archives (gnu `b0959bc64232974224cf9fb22c915845398c0e8668fa7831eb5b43fb1eef781f`, musl
    `84f0f9ba75d0b6fa117bc418d49747ba78e20e4583057f6fa628f1b17c17234d`) equals the digests of
    nextest's GitHub release assets. It is 7 days old from 2026-11-04T12:37Z.
  - semgrep 1.181.0 to 1.182.0 (GitHub 2026-10-20T20:27Z, PyPI 20:32Z; features and fixes), and its
    image digest to `sha256:4a34048c04fef049f71665047f074cffb00cc3d89482f965a5cd151d589237af`
    (Docker Hub's API and the registry's `Docker-Content-Digest` agree; the tag was pushed
    2026-10-20T20:26Z).
  - The Codecov CLI `v11.3.1` to `v11.3.2` (2026-10-28T17:37Z), taken five days old under the
    critical-or-high exception, as cargo-vet 0.10.3 was on 2026-10-25. The advisory that reaches the
    codecov job is GHSA-6q48-6c7w-9gw2 (Critical: certifi bundles emSign root CAs whose intermediate
    CA keys were compromised; fixed in certifi 2026.10.18): 11.3.1's lockfile (`uv.lock`) has
    certifi 2024.12.14 and 11.3.2's has 2026.10.23, and the CLI checks Codecov's TLS certificate
    against certifi's roots when it uploads. Its urllib3 moves from 2.6.3 to 2.7.0 as well, past
    GHSA-mf9v-mfxr-j63j and GHSA-qccp-gfcp-xxvc (both High), which the security review found do not
    reach the job; urllib3 2.7.0 is still in the range of GHSA-vxq7-64xx-v4gw and
    GHSA-8988-9cw3-xx77 (High, fixed in 2.8.0), which no Codecov CLI release has yet. The Linux
    `codecov.SHA256SUM` on cli.codecov.io names the digest of the GitHub release's
    `codecovcli_linux`, `8e1bfb71661378530f6ea21e82b414095899e565cbb4cf555c613064be17b973`, and its
    signature verifies with Codecov's key as codecov-action fetches it from keybase.io (fingerprint
    `2703 4E7F DB85 0E0B BC2C 62FF 806B B28A ED77 9869`): the checks codecov-action makes in CI; and
    `.typos.toml` lists `certifi` as a word, which typos took for a misspelling of "certify".
  - github/codeql-action `v4.39.0` to `v4.39.1` (`9b3254085494b55a0f7c4c2b3d2d52cc712ce370`, an
    annotated tag dereferenced, 2026-10-21), for `init`, `analyze` and `upload-sarif`: its default
    CodeQL bundle moves from 2.27.2 to 2.27.3, whose Rust extractor's `FIXED_RUST_TOOLCHAIN` moves
    from 1.98.1 to 1.99.0, and its `action.yml` files differ only in `init`'s description of
    `trap-caching`. This is the release the pin-all series passed over as too young.
  - Swatinem/rust-cache `v2.9.2` to `v2.9.3` (`d1527c8f67ef9af357290475d4af4b0fab8f12e0`, an
    annotated tag dereferenced, 2026-10-20), which the pin-all series also passed over: its
    timestamp pruning no longer stops after the first entry, two calls in its target cleanup gain
    their missing `await`s, a failed `rustup toolchain list` is logged as info instead of a warning,
    and its bundled dependencies move (`@actions/cache` 6.3.0, `smol-toml` 1.9.1, with `dist/`
    rebuilt).
  - `Cargo.lock` and `fuzz/Cargo.lock`, the same five crates in each, by `cargo update` and then
    `cargo update --precise` for the two whose newest release is too young: cc 1.8.0 to 1.10.0
    (2026-10-23), ctutils 0.4.4 to 0.4.6 (2026-10-25T23:01Z), find-msvc-tools 0.1.14 to 0.1.15
    (2026-10-19), inout 0.2.4 to 0.2.5 (2026-10-19) and libc 0.2.190 to 0.2.191 (2026-10-16), each
    lockfile checksum equal to the one crates.io publishes; no package is added or removed, and no
    manifest changes. `supply-chain/config.toml` moves the five exemptions to the new versions with
    the same criteria, safe-to-deploy, since no imported audit set covers them (`cargo vet` unlocked
    left `imports.lock` unchanged), and each note says what the diff holds, read with `cargo vet
    diff`: for ctutils, the constant-time comparisons keep their formulas on every target but
    Thumb-1, and the crate still forbids unsafe code; inout's `into_padded_blocks` returns
    `PadError` where it had a debug assertion; cc's new unsafe code is in its build-time jobserver
    polling. `ctutils` is still reached only beneath `universal-hash`, as `deny.toml` requires.
  - Unchanged, each the newest release and old enough: Rust stable 1.99.1 (the stable channel's
    manifest is still that of 2026-10-15), cargo-llvm-cov 0.9.1, cargo-udeps 0.1.61, cargo-deny
    0.20.2, cargo-audit 0.22.2, cargo-machete 0.9.2, cargo-vet 0.10.3, cargo-mutants 27.1.0,
    cargo-fuzz 0.13.2, cargo-careful 0.4.10, cargo-geiger 0.14.0, cargo-auditable 0.7.7,
    cargo-cyclonedx 0.5.9, cargo-semver-checks 0.51.0, typos-cli 1.51.1, gitleaks 8.30.1, site's
    zola 0.23.6; checkout `v7.0.1`, upload-artifact `v7.0.2`, download-artifact `v8.0.2`,
    attest-build-provenance `v4.2.2`, codecov-action `v7.1.1`, scorecard-action `v2.5.0`;
    rust-toolchain `v1` (still `683b588c487a69d01f6c6ddf40f036ff682cc2c8`, of 2026-10-16) and
    clusterfuzzlite `v1` (still `884713a6c30a92e5e8544c39945cd7cb630abcd1`, of 2023-08-09).
  - Held back, younger than 7 days and fixing nothing critical or high: cargo-nextest 0.9.151
    (2026-11-03; two bug fixes; no install-action release lists it yet). Its lockfile moves
    pulldown-cmark from 0.13.4 to 0.13.5, past RUSTSEC-2026-0414 (CVSS 7.5), which, like
    RUSTSEC-2026-0433 (fixed in 0.13.6, so in both releases), only the `ENABLE_WIKILINKS` option
    reaches, set alone or through `Options::all()`; in 0.9.150 neither crate that parses with it
    sets it (`nextest-runner` 0.128.0's `help_render.rs` sets `ENABLE_DEFINITION_LIST |
    ENABLE_STRIKETHROUGH`, `clap_derive` 4.6.7's `doc_comments.rs` `ENABLE_STRIKETHROUGH`). Both
    releases also hold quick-xml 0.38.4, in the range of RUSTSEC-2026-0194 and RUSTSEC-2026-0195
    (CVSS 7.5, fixed in 0.41.0), beneath `self_update` alone, which only `cargo nextest self update`
    runs, and nothing here does. Also held back: typos-cli 1.52.0 (2026-11-02; the dictionary);
    semgrep 1.183.0 (2026-10-29; features and fixes); install-action `v2.88.0` to `v2.89.1`
    (2026-10-28 to 2026-11-02; manifests and new tools); cc 1.11.0 (2026-11-02); ctutils 0.4.7
    (2026-10-29) and 0.4.8 (2026-11-02), whose "Security" entries harden Thumb-1 (Cortex-M0) and
    32-bit RISC-V code, targets nothing here builds, with no advisory (RustSec lists only
    RUSTSEC-2026-0385 for ctutils, fixed in 0.4.4); and the nightlies after 2026-10-27.
  - `gate.sh` passes on bdb7d18 with this change, run with the user's cargo-nextest 0.9.150 and
    semgrep 1.182.0: 656 tests, 1 skipped; line coverage keys 99.37%, protocol 98.32%, index 97.60%,
    engine 96.94% (the runs before the rebase gave the same, but index 97.66% on the first of them,
    when llvm-cov counted 3,165 lines and not 3,167); `cargo deny`, `cargo audit` (both lockfiles),
    `cargo vet --locked` and cargo-udeps on `nightly-2026-10-27` pass, and every cargo-geiger count
    equals `ci/geiger-baseline.txt`, which does not change. With `nightly-2026-10-27`, `cargo fuzz
    build` builds all 19 targets, a 5-second `cargo fuzz run frame_decode` from its seeds runs
    clean, `cargo careful test --workspace` passes (658 passed, 1 ignored) and `cargo miri
    --version` answers.
  - On the dev machine: `nightly-2026-10-27` installed with miri and rust-src (rustup checks each
    component's SHA-256 against the manifest). cargo-nextest 0.9.150 (crates.io, `cargo install
    --locked`) and semgrep 1.182.0 (PyPI, through pipx) were first installed beside the pinned ones,
    under the refresh's scratch directory, so that worktrees still on `main`'s pins kept passing
    their gate, and then for the user, over 0.9.148 and 1.181.0, before the merge agent's gate run
    (`cargo install --locked cargo-nextest --version 0.9.150`, `pipx install --force
    semgrep==1.182.0`, as `gate.sh` prints).
  - Reviewed 2026-11-03 by a4ee053f5f0941bb0 (pins) and a1ae94e8e32a1fe4a (supply-chain security),
    both clean once the rulings were applied: SC-1, install-action `v2.87.33` taken six days old,
    approved by the owner on 2026-11-03; SCS-1, the Critical certifi advisory named as the one that
    reaches the codecov job; and their NITs on the cc, libc, rust-cache and held-back nextest notes.
    Author aa4eaa4a25e86b635; the merge agent wrote this line.
- Docs: phase 0 is current again, the Risks page records two of the owner's decisions, and the
  relay sentences follow the owner's answer that only public relays exist. Docs only; no code
  changes.
  - Phase 0. Of the plan's phase 0 work list (the libp2p transports, the phone shells and the
    WebTransport native-side check), the owner decided on 2026-11-02: "I wanted phase 0 completed.
    Get this done as part of phase 0." Phase 0's gate (simulated peers converge; spec published)
    passed on 2026-11-02, its threat-model §6 review recorded in `gates/phase-0.md`, but the phase
    is not finished until that work is done. The README's Status now opens with "Now: phase 0,
    spikes and the protocol" (the plan's name for it): what main holds (as before), that phase 0
    is not finished, that its gate passed with its review in `gates/phase-0.md`, and those three
    items as still to do, also in plain words; phase 1, "LAN sync from the command line", with its
    gate (two Linux machines pass the fault-test suite) and what it brings, follows as "Next", in
    place of "Now: phase 1".
  - The Risks page. Its two design choices marked as awaiting the owner's review (sealed
    metadata's size classes rounded up to a power of two; cleanups that show which records were
    folder deletions or deletions more than a year old), which the owner approved on 2026-11-02
    ("Okay"), are now marked as the owner's decision, in the site repository's own commit.
  - Relays. The owner's answers: "Only relay when configured to do so. By default, we do not relay
    publicly but it could be enabled." (2026-11-02) and "I think we should drop the
    private/protected relay idea and only work with public relays." (2026-11-03). The README's
    opening says "no relay is used, and your devices relay for no one, unless you turn that on",
    and what a relay is, in place of "your own devices may relay for each other; no other relay is
    used unless you turn it on". The Risks page says the same in its glossary and its relay item;
    the glossary adds that every relay is a public one, which may belong to anyone, and both add
    that any of your computers can be set up as a public relay, with limits on rate and open
    connections, and a minimum transfer rate below which a connection can be dropped.
    `threat-model.md` §2, §3.9 and TM-25, and the plan's summary and comparison tables, still
    describe private or own-device relays; the relay design change that follows rewrites them,
    with the protocol spec's relay text.
  - Reviewed 2026-11-03 by a27c3602c6374ec6f (accuracy, clean on the final text) and
    a9625fde653494bc0 (clarity, its findings fixed as ruled), with the site's Risks page. Author
    a94ccee62e12b9dfd; the merge agent wrote this line.
- The docs now describe phase 1, "LAN sync from the command line", since phase 0's gate (simulated
  peers converge; spec published) passed on 2026-11-02, its review recorded in `gates/phase-0.md`
  (the owner's rule of 2026-10-25: the docs describe the current phase and the phases ahead, and
  phase history lives here and in git). The README's Status opens with phase 1, its gate (two Linux
  machines pass the fault-test suite) and what it brings, from the plan's roadmap, with SQLite (the
  plan's decision of 2026-10-14) and FastCDC or another keyed chunker (`keys.md` §3.2); then it says
  what main holds (the four specifications, the simulator, and the keys, protocol, index and engine
  crates), that every gate scenario ends with the same records on every peer and the same files on
  every read and write peer, that phase 0's gate passed with its record in `gates/phase-0.md`, and
  that nothing syncs on a real disk or over a real network yet. In the crate table, the engine's row
  describes what the engine holds now and what phase 1 and later add, in place of FastCDC, scanning,
  versioning and the deletion brake, which it does not hold yet; the simulator's row no longer says
  "phase 0's gate"; and `net`, `daemon`, `cli` and `decrypt` are marked as placeholders. The
  engine's row cites TM-41 (conflict copies) and the sources of FastCDC or another keyed chunker
  (`keys.md` §3.2) and SQLite (the plan's decision of 2026-10-14); the simulator's row says what its
  oracle checks (the same records on every peer, the same files on every read and write peer); the
  keys row names the libp2p identity and DHT key, discovery hashes and the linked-device code and
  proof, which the crate holds. The README's opening says that the program contacts no server you
  did not turn on, that "your own devices may relay for each other; no other relay is used unless
  you turn it on" (`threat-model.md` §2), that only devices holding one of a folder's keys can join
  it, and that anyone who holds a key can pass it on, in place of "never contacts a server", "no
  relay you did not turn on" and "only the people you give a folder's key". The
  specification bullet, and `SECURITY.md`, count TM-1 to TM-43, as `spec/threat-model.md` does since
  TM-43 was added on 2026-10-25. `SECURITY.md` takes reports through GitHub's private vulnerability
  reporting only, since licketysync.com receives no mail, and says an address will be listed once
  one exists. The engine crate's doc (`crates/engine/src/lib.rs`) gives the same status in place of
  "Status: phase 0."; the simulator's doc and its `Cargo.toml` description say that its gate
  scenarios check that simulated peers converge, in place of "Phase 0's gate"; and the command
  line's planned commands (`crates/cli/src/main.rs`) no longer list `owner`, since there has been no
  owner key since 2026-10-18. The documentation site's new page, "Risks of using LicketySync", is
  in the site repository's own commit. Comments and docs only; no code changes.
  - Reviewed 2026-11-02 by a053ca395ad2a83f3 (accuracy) and a759a3e97142a0717 (clarity and the
    docs rule), with the site's risks page, over three rounds; every finding fixed, and both clean
    once the merge agent removed a stray rebase line and set the relay wording to
    `threat-model.md` §2. Author af0eea5d74ac27f5b; the merge agent wrote this line.
- Phase 0 gate review: its record, and the tests and the rule its findings ask for. The phase 0
  gate record of 2026-11-02, added as `gates/phase-0.md` (the threat-model §6 walk and
  security-reviewer pass over 55ddfb4, and its re-review of this change), found no blocker and two
  SHOULD FIX findings that block the gate, S1 and S2, both missing tests; S3 is phase 1's, and
  cheap. Its verdict on this change: the gate passes. Tests, the simulator's oracle, comments, a
  Semgrep rule and the record: the code of the keys, protocol, index and engine crates is
  unchanged.
  - S1 (TM-10, TM-14, TM-32): every "not open" test used a folder the device does not hold, so
    none would notice `Connection::is_open` answering "held". The new test
    `a_folder_held_and_proven_but_not_open_is_refused_both_ways` (`connection/tests/handshake.rs`)
    opens one folder and leaves a second, which A holds and has proven, not open in three ways: B
    lacks it and answers REJECTED; B's answer to A's proof is lost; B's own proof is lost. For the
    second folder, each of IndexRequest, ReconcileRequest, a reply page, a push with one of its
    records, an empty push, ReconcileReply, ChunkRequest, ChunkReply, a Status naming it and one
    naming both folders closes `PROTOCOL_ERROR` (`Malformed`) with no event but the close, and
    each of `send_request`, `push`, `send_page`, `send_reset`, `send_reconcile_reply`,
    `chunk_position`, `request_chunk`, `reply_chunk` and `send_status` returns `FolderNotOpen`.
    Undo-checked: it fails, and no other test does, with `is_open` answering "held"
    (`self.folders.contains_key(folder)`; the inbound ChunkRequest is then served); with the
    inbound ChunkRequest's check, the inbound Status's, `reply_chunk`'s, `page_folder`'s,
    `send_reset`'s or `send_reconcile_reply`'s alone changed to "held"; and with `is_open`
    counting a folder open on either side's ACCEPTED alone. The two checks it cannot see are
    repeated ones: `on_chunk_reply`'s follows the unsolicited check, which refuses first since no
    request goes out for a folder not open, and `on_reconcile_request`'s is made again by
    `begin_serving`.
  - S2: the oracle's `Expect` has `refused`, the writes the engine refuses (0 by default), and
    `check_ledger` fails a run whose `Ledger::refused` differs ("N writes refused, not M"). Fewer
    writes still converge, so before this an engine that refused writes would have passed
    `clean`, `drops`, `reconnect`, `cross_reorder` and `chaos`, whose only check is the oracle.
    `engine-sealed-relay` expects 21, the default workload's seven writes for each of its read
    holders 1 and 3 and its sealed holder 4, in place of its own check; no other gate scenario
    gives a read or sealed holder a write (`engine-late-joiner`, `engine-chaos` and
    `engine-sealed-cleanup` give theirs no workload), so each expects 0. `Ledger::refused`'s
    comment says what it counts: every `WriteFailure` but `Paused` and `Store`, which are tried
    again. Test `a_run_with_a_write_refused_unexpectedly_fails_the_oracle`
    (`scenarios/engine.rs`): a read holder's one write fails the oracle expecting 0 or 2 and
    passes it expecting 1; with the check removed, the run expecting 0 passes.
  - S3 (TM-4): `no-follow-symlinks` also flags `Path::canonicalize` and `Path::read_link` called
    as methods (on a `Path`, a `PathBuf` or any expression) or by path
    (`std::path::Path::read_link(p)`, `Path::canonicalize(p)`), and, folding in the fresh
    reviewer's tested NIT, names the `std::fs`, `Path` and `PathBuf` forms as bare paths, so a
    function value such as `.map(fs::canonicalize)` is caught too; eleven more `ruleid` cases in
    `.semgrep/tests/project.rs`, nine of which the rule before this missed (the import forms
    `fs::canonicalize` and `fs::read_link` it already flagged). `symlink_metadata`, which does not
    follow, stays allowed, now in its method form too. Nothing in the workspace calls either
    today.
  - `gate.sh` passes: 656 tests, 1 skipped; line coverage keys 99.37%, protocol 98.32%, index
    97.66%, engine 96.94%. The 17 gate scenarios converge and pass the oracle on seeds 0 to 49 on
    the release simulator.
  - Reviewed 2026-11-02 by a67a2d4f536955fe3 (the phase 0 gate reviewer, security: its own
    findings S1 to S3 re-reviewed and undo-checked, and its NIT N12, the coverage figures, fixed
    here) and ac98c5b168abe9156 (a fresh review: one NIT, tested, folded in), both clean. Author
    aec20e1fe952da578; the merge agent wrote this line.
- The engine on the latest-only index, and the phase 0 gate: simulated peers converge.
  `licketysync-engine` now has `Engine` (`runtime::Peer`) and `EngineConfig` (device seed and folder
  keys given at every start, none stored, `keys.md` 8.2; at most `MAX_FOLDERS`, 256, folders, the
  most proofs one connection carries): one protocol `Connection` per peer, driven with a fresh
  `Tick` per call and every `Output` applied in order (frames, wake-up, events, close), every
  credentialed folder proven on connect and on every connection when it opens, and only the `Closed`
  outcome recorded once a connection has closed (the clock rule's events, which come in the output
  that closes it, are taken first). Every handler runs in three phases (`work.rs`): A decides
  (chunks judged and staged, the index exchange's events queued as index work), B commits
  (`sync/commit.rs`: one `licketysync_index::Txn` per folder with work, the local writes, the pages
  of records judged record by record with the connection's own memories and verification budget, the
  ends of rounds with their cleanups, the cursors, an epoch drawn for a reset, the chunk frees due
  and the bases of every path whose content is now on the disk; each change set staged with the
  handler's blobs, then one storage commit, then each transaction committed or, if the commit
  failed, dropped), C sends (judgements for every page, pushes of what is newly held to every
  connection but the one it came on, requests from the committed index, replies page by page under
  the send budget, the subtrees a `RECORDS` reply ends with), so durability comes before
  transmission (`protocol.md` 4.5); what phase C brings that changes the index (a round that ended,
  a cursor a counted push raised) waits for the next commit, a handler of its own at once, so a
  handler commits at most once. The exchange (`sync/`): rounds of Since and the root check with
  reconciliation, served from the committed index (`since_plan`, `since_page`, `reconcile_reply`,
  `records_page`, `push_pages`, `subtree_pushes`), with the rules kept from the old exchange: a
  record not judged is `Judgement::Skipped`, a reply whose page was skipped is void to its last
  page, no round of a folder held paused, resuming owes a round on every connection, and a
  connection is caught up only when its last round ended at `EQUAL` or after a quiet pass. A put or
  commit that fails rolls back and pauses every folder the handler meant to change (`pause.rs`): the
  dropped transactions undo it exactly, with nothing rebuilt; the folder judges no record (its pages
  answered skipped, TM-22), stores no chunk, refuses local writes, stays proven and serving, is held
  paused on every connection (`Connection::set_paused`: no round, its pushes not counted), and a
  resume probe (`e/probe`, every `resume_probe`, 1 s, staged for its handler's one commit) ends the
  pause and owes each connection a round, what the folder left waiting committing in a handler of
  its own at once; every other folder whose records the handler skipped is owed a round too. A
  handler whose change sets are all empty commits nothing. Storage layout (`store.rs`):
  `e/r/<f>/<record hash>` (the local sequence number, then the envelope as received),
  `e/b/<f>/<record hash>` for bases kept only as bases, `e/s/<f>/<path tag><place>` base slots,
  `e/m/<f>` (high-water mark, next local sequence number, epoch), `e/p/<f>/<device>` per-peer state,
  `e/c/<f>/<cipher hash>` and `e/h/<f>/<cipher hash>` markers, `e/f/<f>/<cipher hash>` the
  pending-free list, `e/probe`, and `w/` for the harness. At start each folder shows Checking while
  the index opens it (`open.rs`; `Index::create` for a folder with nothing stored), undecodable
  entries are counted (gap G6), one issue gives what the open found (records dropped, undecodable
  entries, a corrupt high-water mark, records numbered afresh, misplaced bases, at most 16 hashes),
  a store in which nothing passes is Misconfigured and never proven, one that cannot be read is
  Unreadable, and a folder whose records lie more than a year ahead of the clock is Closed until the
  time the open gave (4.4, "A clock set back"): not proven to peers (their proofs answered
  REJECTED), judging and writing nothing, with the clock-rule issue (`KeptClosed`) and the open
  report saying so (`OpenCounts::kept_closed`); every handler compares that time with the wall
  clock, and a timer looks at least once a minute, so it opens, its credential back, and is proven
  on every connection, once the clock passes it, a clock set right by a step forward included. What
  the open changed is staged with the folder's first transaction and kept until a commit carries it,
  so a failure there pauses the folder and loses nothing. The disk (`sync/disk.rs`): phase 0's disk
  is the bases the engine names to the index; a version is on the disk while every chunk it names is
  stored and has verified for it and its size checked (a chunk stored for another record it fails
  for puts nothing of it in place), and only then is it the base at its path (the first head in
  display order) or at a conflict copy beside it
  (`{path} (conflict {first eight hex digits of the record})`), so the old file stays until the new
  content is there and a local write made meanwhile is a conflict with the version still arriving; a
  path left with no heads (a tree delete's directory, or a path where one dropped records) has one
  slot, its own, holding the greatest, by record hash, of the tree deletes held at its tag
  (`PathView::trees`, new in the index), or none, unless its live records are all opaque, when its
  disk is left as it is (4.4; a stated residual below): a function of the records held, so every
  device that holds the same records keeps the same disk there whatever order they came in, a
  received record, a local write and a tree delete's own directory alike, and every other path
  beneath, a concurrent edit's say, keeps its disk; holding a tree delete reads nothing but the
  paths where it changed heads or cleared a slot, and their slots (holding it costs what it drops,
  however many files lie beneath it, TM-22). A conflict copy keeps its slot while its chunk is
  forgotten and loses it only once its record is no conflict copy; a new copy slot is added once its
  record is on the disk. Local writes (`write.rs`): fixed-size chunks sealed by the keys crate,
  `write_file`, `delete` (a directory's is one tree delete), `rename` (a put and a tombstone in one
  commit) and `mkdir` as `Change`s to the index, which builds vectors and names from the bases; a
  write over a conflict first turns each copy on the disk into an ordinary file at the copy's name
  (`Change::Promote`); refused up front for a read or sealed key, a pause or a bad path, and a
  write's blobs staged only once its records are signed. Chunks (`chunks.rs`, `transfer.rs`,
  `inflight.rs`): what a folder lacks is what `Index::wanted` names, every held record with chunks,
  conflict heads and opaque records included (an opaque record's chunk checked by its ciphertext
  hash and stored length alone, 4.7 item 5); per-record judging of each chunk (corrupt for that
  record alone and never fetched again, TM-13), the size check at reassembly, passes in ascending
  hash order with one request per hash across connections until its patience runs out, serving that
  reads the blob only as it is sent, `chunk_stored` on every connection for every chunk newly
  stored, a write's included. A stored blob is this device's own: before it is judged for any record
  its ciphertext hash is computed again, and one that changed or is gone at rest is forgotten,
  fetched again (or staged again by a write) and raises `LocalChunkCorrupt`, never a record's issue
  (TM-10); its deletion, with its marker, rides the next commit a handler makes anyway. A blob that
  cannot be read is only forgotten, fetched again and counted, and read again, hash-checked, on the
  free tick, so that its only holder serves it again. The chunks a change leaves unnamed
  (`ChangeSet::freed`) go on the durable pending-free list in its commit and are freed at the end of
  the next round on any connection where the folder is open, or once a minute while none is, each
  one a held record names again staying; an open finishes the list. The clock (`runtime.rs`,
  `Clock::wall_time_us`): counters come from the index's writer's rule over it, Hello's `clock_days`
  from it (`Config::new`), and a peer out of the clock rule is refused with an issue naming its
  device and both readings (`ClockOutOfRange`; a stranger's is only counted). Folder state
  (`folder.rs`): Checking, Misconfigured, Unreadable, Closed, Paused, Syncing (naming what it waits
  for), Up to date, with a bounded transition log that keeps Checking. Issues (`issues/`): a list
  naming a peer only for its own fault, a record never a device (ruling S-4), no path and no secret
  (TM-6), a counter per section 5 cause, closes counted per defined reason with one count for every
  number a peer invents (TM-22), each reason's slot found by its place in `CloseReason::ALL` rather
  than its wire number, since `CLOCK_OUT_OF_RANGE` (13) comes after 11, with a build-time check that
  the wire numbers are distinct; the informational issues of 4.7 item 7: the own-ID hint
  (`OwnCounterAhead`: a record under this device's ID above its high-water mark, a restored or
  cloned device), `ClockAhead` (a record more than a day ahead of this device's clock, with the lead
  and the device it claims), `FromTheFuture` (a record past the clock rule, refused, naming its
  device), `WriterFault { shared }` naming an opaque record (`shared` when every release finds it
  faulty, so that saving the file again clears it), `KeptClosed`; "still waiting" is gone; and a
  folder whose proof a peer refuses while 64 folders are open on the connection is counted and named
  in a local issue, as possibly the open limit. Pacing (`pacing.rs`): a 16 MiB send budget for reply
  pages and `CHUNK_OK`, polled every 50 ms. Timers (`timers.rs`): ids below 2^63 are the engine's,
  from a counter that never repeats; the harness's are ignored. Status (`status.rs`):
  `extra_versions`, `paused` for a folder held paused. Views (`inspect.rs`): `folder` (each record's
  state, cleanup flag, dot and chunks; `extra_versions`, `hw`, `folder_time`, the pending-free
  list), `files` (heads in display order, the current version, conflict copies, deletion, opaque
  records, bases; `Debug` without paths or copy names), `read_file` (any head; `ReadError` displays
  and is an error), `fingerprint` (the root set digest, then each path's heads), `high_water`,
  `dot`, `stored_blob`.
  - Bugs the reviews found and this fixes (each with a regression test named after it in
    `src/regressions.rs`): a blob changed at rest blamed its record and was never fetched again; one
    key holder could keep a hash from every other connection for ever; `closes_received` grew with
    every reason number a peer chose; a peer with only a device proof counted as proven and could
    evict key holders' issues; a pause that ended during a reply judged its later pages, closed the
    honest peer and blamed it; a failed handler skipped other folders' records silently, and a
    resumed folder read Up to date before its owed round; void pages arriving after a resume kept
    another connection's owed round from ever counting, so the folder read Syncing for ever; a
    storage read error deleted a good blob; the deletion of a changed blob took a second commit; a
    refetch whose commit failed left a blob changed at rest counted as stored and good. The rebuild
    after a failed commit, with the back-off of its probe (a recorded deviation from TM-22, now
    retired) and the guards against a folder made Unreadable after its open, is gone with the staged
    store it repaired. Found in the port and fixed, with tests named after them: the clock rule's
    events came in the output that closed the connection and were dropped with it, so no clock issue
    was ever raised and no stranger counted
    (`rules::the_clock_rule_issue_is_raised_though_the_close_comes_with_it`,
    `rules::a_stranger_out_of_the_clock_rule_is_only_counted`); a key holder judged an opaque
    record's chunk against a plaintext hash it was never given, found it corrupt and never kept it
    (`chunks::tests::a_key_holder_keeps_an_opaque_records_chunk_by_its_stored_length`);
    `licketysync-sim list` printed a heading line whose first word the nightly job took for a
    scenario (`cli::tests::list_starts_every_line_with_a_scenario_name_for_the_nightly`); the
    oracle's state digest left out every chunk on the pending-free list, so one named again while
    listed entered the state at the next round's end and the recheck failed (`engine-expiry` seed 6;
    `converge::a_pending_free_chunk_named_again_is_no_change_of_state_at_the_recheck`).
  - What the port's reviews found and this fixes, each with a test named after it that fails without
    it (`src/rules.rs` unless said): a folder kept closed by the clock rule opened only by a
    monotonic delay, so a clock set right by a step forward left it closed
    (`a_closed_folder_opens_when_its_wall_clock_steps_forward_without_monotonic_time`), was proven
    to peers against 4.4 (`a_closed_folder_is_not_proven_to_peers_and_is_proven_once_it_opens`), and
    raised no issue
    (`a_folder_whose_records_lie_more_than_a_year_ahead_stays_closed_and_opens_by_itself`); the
    gate's oracle never looked at the disk (check (b′) below); a received tree delete clearing the
    bases beneath it, and a failed commit reporting its held records skipped, were pinned by no test
    (`a_tree_delete_received_clears_the_bases_beneath_its_directory`,
    `a_failed_commit_reports_held_records_skipped_and_its_round_is_not_caught_up`); a version whose
    chunk fails for it counted as on the disk when another record kept the chunk (adversary test
    `a_version_whose_chunk_fails_for_it_is_never_on_the_disk_though_another_record_keeps_the_chunk`);
    a blob forgotten after a read error was never read again before a restart
    (`a_blob_forgotten_after_a_read_error_is_read_again_and_served`); a failure staging the open's
    changes paused no folder, and the resume probe committed apart from phase B
    (`a_failed_first_commit_pauses_the_folder_and_its_probe_handler_commits_once`); a reset for a
    folder held paused claimed a redraw that its dropped transaction never made (now claimed only
    for a folder that runs one; `a_paused_folder_serving_a_reset_claims_no_redraw`); holding a tree
    delete walked every path of the folder, 51 ms a tree delete at 20 000 paths, then (the first
    fix) every path and slot beneath its directory, 260 ms at 20 000 files it does not cover
    (`holding_a_tree_delete_reads_what_it_drops_not_the_twenty_thousand_files_left_beneath_it`), and
    cleared the base of a concurrent edit beneath it too, taking the old file away before the edit's
    content arrived and building the path's next edit from nothing
    (`a_tree_delete_leaves_the_disk_of_a_concurrent_edit_beneath_it_and_its_next_edit_covers_it`),
    or of a nested tree delete made at once, so two holders' disks differed by the order of arrival
    (`nested_tree_deletes_made_at_once_leave_the_same_disk_in_either_order`). And their confirms: a
    version whose chunk was forgotten after it verified (changed at rest, unread, rolled back) still
    counted as on the disk
    (`chunks::tests::a_version_is_ready_only_while_its_verified_chunks_are_stored`,
    `a_version_whose_chunk_a_failed_commit_rolled_back_is_not_on_the_disk`); a failed commit did not
    put back the paths its transaction had taken off those to apply, so a base stayed old for good
    (`a_failed_commit_never_leaves_a_paths_base_old_for_good`); a blob found changed when read again
    was only dropped, now changed at rest (`chunks::tests::reading_a_blob_again_checks_its_hash`,
    `a_blob_found_changed_when_read_again_raises_the_local_issue_and_is_deleted`); and tests for
    what had none: a folder kept closed that opens before the peer's proof arrives syncs on that
    connection
    (`a_closed_folder_that_opens_before_the_peers_proof_arrives_syncs_without_a_reconnect`), a page
    of duplicates commits nothing (`a_page_of_duplicates_commits_nothing`), and a version whose
    chunks do not add up to its size is not on the disk (adversary test
    `a_version_whose_chunks_do_not_add_up_to_its_size_is_never_on_the_disk`). And the third round's:
    two devices that deleted one directory apart each kept its own tree delete as the directory's
    base, so their disks differed with the same records
    (`two_devices_deleting_one_directory_apart_keep_the_same_disk`), as did nested tree deletes held
    in another order, by three devices or around a file at the inner path
    (`three_devices_holding_nested_tree_deletes_keep_the_same_disk`,
    `a_tree_delete_that_drops_a_record_at_a_nested_tree_deletes_path_keeps_the_disk_the_same`,
    `a_file_and_two_nested_tree_deletes_in_either_order_leave_the_same_disk`), and nested tree
    deletes arriving in one handler named one the other dropped as a base, an internal error
    (`nested_tree_deletes_arriving_in_one_handler_count_no_internal_error`): the rule above for a
    path with no heads fixes all four and replaces the clearing of slots by each tree delete held; a
    conflict copy lost its slot while its chunk was forgotten, so a write over the conflict did not
    turn it into a file
    (`a_conflict_copy_keeps_its_place_on_the_disk_while_its_chunk_is_forgotten`); a blob this device
    freed after a read error was found gone on the free tick and taken for one changed at rest,
    raising `LocalChunkCorrupt`
    (`a_blob_this_device_freed_after_a_read_error_raises_no_corruption`); every page, duplicates
    too, marked the chunk book for a full recompute, now only one that held or dropped a record
    (`a_page_of_duplicates_commits_nothing`); and a folder both devices kept closed by the clock
    rule, each refusing the other's proof, opened on the connection only because the device whose
    folder opens proves it on every connection
    (`a_folder_both_devices_kept_closed_opens_when_the_second_proves_it`). And the fourth round's: a
    local tree delete whose vector, pruned to 32 entries, misses a tree delete held beneath its
    directory cleared that one's slot and left it held without reporting its path, so that device's
    disk lost it there while every other kept it; the index now reports each slot a write clears
    among the write's paths
    (`a_local_tree_delete_with_a_pruned_vector_keeps_the_disk_of_a_tree_delete_it_leaves`, the
    index's `a_tree_delete_reports_the_path_of_a_slot_it_clears_and_leaves_held_r3_1`); a round's
    end whose cleanup expired the greater of two tree deletes held at a path reported no paths, so
    that device left the path with no base while one that expired it accepting the cleanup made the
    other its base; `Txn::end_round` now reports the paths of what its cleanups drop, sorted and
    each once as a write's
    (`a_rounds_end_cleanup_that_expires_the_greater_tree_delete_leaves_the_other_as_the_base`, the
    index's `a_rounds_end_reports_the_paths_of_what_its_cleanup_expires_s3_c`); and the chunk book's
    two marks that no test held now have one each: a write's, for a rename that stages no blob
    (`a_write_that_stages_no_blob_has_its_version_judged_in_its_own_handler`), and a page's that
    only drops, a record that replaces one held but that a held tree delete covers
    (`a_page_that_only_drops_a_record_stops_wanting_its_chunks`). The index's
    `Txn::clear_bases_beneath` and `Index::paths_at_or_beneath`, which the engine stopped using, are
    removed with their tests.
  - Runtime contract (`runtime.rs`): `Clock::wall_time_us`, the wall clock in microseconds, by
    default `wall_time` times a million (a runtime with a finer clock gives it);
    `Clock::wall_time`'s doc no longer speaks of expiry; `Randomness`'s doc names the secrets and
    nonces drawn through it; `MAX_SEND_QUEUE` is
    `pub use licketysync_protocol::limits::MAX_SEND_QUEUE` (one definition, `protocol.md` 5).
  - Simulator: `world.rs` (seeds and keys per peer from fixed bytes, clones), `member.rs` (the
    engine plus a scripted workload on the harness timer, its step committed with the engine's
    write; the shared `Ledger`, which also keeps each member's high-water mark after every handler
    and the counter of each record it wrote, over every instance; a member can be cut from peers it
    never meets), `oracle.rs` (a cheap predicate over the root digest and heads, and the full check:
    (a) the same record hashes on every member, (b) the same paths and heads, no opaque record, (b′)
    what every read and write holder has on its disk matching its heads, each path's base its first
    head, each conflict copy in its copy slot, no base at a path without heads but a tree delete's
    own (nothing beneath a tree delete keeps a base unless live), the same on every one of them,
    every path checked ((b) refuses opaque records in every gate scenario, so (b′) needs no
    carve-out; a future scenario that plants them must make (b′) skip each path with no heads and an
    opaque record, the 4.4 residual below, where the engine keeps such a path's disk), (c) every
    head reassembled to the ledger's bytes, every stored blob named by a held record or pending its
    free, and every sealed blob checked, (d) only the issues a scenario expects, no blaming close,
    no internal error, every start shown as Checking, and no high-water mark that fell and no
    counter given to two records, over every instance; a stored chunk no held record names, which
    waits on the pending-free list for a round, is left out of the state digest, and one named again
    is in it at once), `Run`'s probes (looks taken on the way), `Fault::ClockStep` (a wall clock set
    forward, with its trace event), and seventeen gate scenarios plus `engine-drops-stress`, all
    listed by `licketysync-sim list` one name to a line: the toy's eight engine counterparts
    (`engine-clean`, `engine-drops` at the gate's drop rate of 0.1, `engine-reconnect`,
    `engine-cross-reorder`, `engine-partition` with its cut from 45 to 65 s so that both sides edit
    over versions on their disks, `engine-crash`, `engine-disk-full`, `engine-chaos`), `engine-skew`
    (5 min, 1 h and 23 h ahead, no clock warning) and `engine-clock-ahead` (two days ahead: the
    warning, and convergence), `engine-sealed-relay`, `engine-late-joiner` (back with per-peer state
    after 360 records, at least five Since pages of 64 on one connection), `engine-pacing`,
    `engine-clones` (concurrent heads under one device ID, one conflict at the shared path, the
    own-ID hint at both clones, nobody blamed; peer 0's last file moves to about 31 s and peer 5
    writes once more at about 45 s, so that each clone receives a record under its ID above its
    mark), `engine-tree-delete` (a directory of 200 files deleted while a file in it is edited and a
    third member deletes a directory in it, and another directory deleted by two members apart: the
    edit its only live content, the four tree deletes held, the same disk on every member),
    `engine-sealed-cleanup` (a sealed peer back after V1 to V3 holds V1 and V3, then drops V1 at a
    write holder's round-end cleanup), `engine-expiry` (a tombstone past the deletion horizon in
    folder time forgotten by every key holder, and the old file brought back by a device that kept
    it).
  - The gate (`crates/engine/tests/converge.rs`): one test per gate scenario over seeds 0 to 4
    (`LICKETYSYNC_ENGINE_SEEDS` for another count), the seeds on threads of their own, and the proof
    for gap G2 (a crash-and-restart run twice in one process replays exactly). Every gate scenario
    converges and passes the oracle on seeds 0 to 299 (`engine-drops` too, at 0.1);
    `engine-drops-stress` (0.2) converges on none of seeds 0 to 9 within 600 s, its connections
    dropping faster than a handshake and a first round get through (the engine before the port: one
    in ten). R1's four mutants of the disk model (no copy bases, a path base that never moves, no
    clearing beneath a received tree delete, no disk applied at all) each fail the gate scenarios.
    The nightly job runs `engine-late-joiner` for 100 seeds and every other gate scenario for 300,
    about 25 minutes at the per-seed times measured in release on the idle development machine (4.3
    s for late-joiner, 1.3 s for clean, 1.1 s for pacing, 1.2 s for the other fourteen together).
    The test profile optimizes the dependencies (`[profile.dev.package."*"] opt-level = 3`, the
    workspace's own crates not, so coverage is measured as before): the gate took 389 s and 41
    CPU-minutes without it, 185 s and 21 with it.
  - Tests: unit tests over fake contexts (`src/tests.rs`, `testkit.rs`) and per module;
    `src/rules.rs`, one test for each rule of `protocol.md` 4.7 the others leave (the pending-free
    list freed at a round's end, within a minute with no connection, kept when named again, and
    finished at open; a version still arriving left a head beside a local write with the old file in
    place; a write over a conflict promoting its copies; the clock rule, a record from the future, a
    folder kept closed that opens by itself, unproven meanwhile, after a step of the wall clock too;
    a tree delete received clearing the bases beneath, and a path with no heads keeping the same
    tree delete on every device whatever the order; a conflict copy keeping its slot while its chunk
    is forgotten; a blob freed after a read error raising no corruption; a folder both devices kept
    closed opening; a failed commit reporting skipped; a blob read again after a read error; the
    open's changes and the probe's one commit); `src/regressions.rs`; integration tests:
    `adversary.rs` (a flipped body and another folder's key are forged; a counter jump is no gap; a
    garbage seal is opaque and its chunk kept; a chunk that will not open and a wrong stored length
    are corrupt for their record, and a version whose chunk another record keeps is not on the disk;
    an unsolicited reply and too many chunk requests close; a write holder under an honest device's
    ID is equivocation, concurrent heads and the own-ID hint, nobody blamed; a record naming a chunk
    nobody holds is held and waits with no issue; a page of forged records at the deepest path costs
    a read holder one bounded check and closes; a replayed expired tree delete is ignored,
    unverified at a read holder and noted by a write holder; a sealed peer replaying history grows
    another only by genuine records, until a cleanup; a sealed peer that takes chunk requests and
    never answers pins no hash), `outsider.rs` (REJECTED, `NO_COMMON_FOLDER`, nothing of folder A
    crosses, folder B syncs over the same connection), and `converge.rs`. Line coverage as the gate
    measures it (lines): keys 99.4%, protocol 98.3%, index 97.7%, engine 96.9%.
  - Decisions for the plan: fixed-size chunks in phase 0 (FastCDC is phase 1), 1 MiB by default;
    engine timer ids below 2^63, the harness's from 2^63; no secret in storage in phase 0; the
    storage layout above; durability at the handler's one commit, the index's transactions committed
    after it or dropped if it fails, and index work from phase C deferred to a commit of its own at
    once; a store-failure pause keeps the folder proven and serving (G4), ends on a probe every
    second and owes a round (G3), with no back-off, since nothing a peer does costs a check of every
    stored record any more; the void rule kept, and beside it its residual: on a nearly full store,
    a large genuine record that fails to store voids the rest of its reply, so forged records in the
    reply's later pages go unjudged and unblamed (nothing of them is stored or served, and the owed
    round judges them again); Checking is synchronous in `on_start` in phase 0 (G5); undecodable
    stored bytes count toward Misconfigured (G6); phase 0's disk is the bases, a version on it once
    every chunk it names is stored and has verified for it and its size checked, and a path with no
    heads holding the greatest tree delete held at its tag, or nothing; a conflict copy's name is
    the path, then ` (conflict `, the first eight hex digits of its record hash and `)`; Unreadable
    only at the open, never retried within an instance; the wall clock in microseconds through
    `Clock::wall_time_us`, whole seconds by default (a deviation in resolution only: the simulator
    and the fake contexts tick in seconds); NFC is the caller's duty in phase 0 (G8); the engine
    does not replay `protocol.md` section 8's connection vectors byte for byte, since its frame
    timing differs, and tests the engine-owned outcomes instead (G12); a config holds at most 256
    folders (`MAX_FOLDERS`), but a connection opens at most 64 (`MAX_OPEN_FOLDERS_PER_CONNECTION`, a
    proof past them answered REJECTED with no retry, and one connection per peer), so a device that
    shares more than 64 folders with one peer syncs only 64 of them with it, each refusal counted
    and named in a local issue that names no peer and stays for the instance (follow-up for the
    protocol spec: raise the limit or allow more connections); the Issues list keeps four classes
    that never evict each other's entries, each repeat merged with a count and whatever a bound
    keeps out counted in its class's overflow (TM-22, TM-10): local folder health (one entry per
    folder and kind; `MAX_LOCAL_ISSUES` = `MAX_FOLDERS` × 12), remote records (at most 16 per
    folder, the oldest evicted), peers that proved a key of a folder this device holds (at most 16,
    the oldest evicted; the residual: a key holder minting device IDs can evict other key holders'
    entries, counted), and every other peer (one entry per cause); a hash asked of one connection
    may be asked of another once it has waited twice the Status interval (60 s) with no answer, the
    slow request staying outstanding and a late chunk dropped and counted; `free_disk_bytes` 0; a 16
    MiB send budget and a 50 ms poll; pushes are not budgeted; issues never carry paths; a restart
    judges every wanted stored chunk again, once; a member cut from a peer stands in for a partition
    that would never end; the engine scenarios' time: a chunk pass that met a `CHUNK_NOT_FOUND`
    waits for a trigger evaluated at most once per `STATUS_INTERVAL` (30 s, 4.6), so in a five-peer
    mesh writing at once every chunk is on every disk some 35 s in, and a scenario whose edits must
    be made over versions on the editor's disk makes them after that.
  - Spec questions raised: rounds start only at open and when owed (4.5), so on a connection whose
    rounds all ended caught up the pending-free list (4.7 item 1) and a write holder's notes of
    stale copies pushed to it (case (b)) wait for the next round, which may not come before a
    reconnect: should a write holder owe a round when it notes a copy, and should frees also run
    once a minute while no round is under way? And should a `ChunkRequest` have a reply deadline?
    And a folder that becomes provable during a connection (one kept closed by the clock rule,
    opening): it is proven on every connection, but a peer that proved it there already, and was
    answered REJECTED, does not prove it again (3.5), so it opens with that peer only on the next
    connection; should a late ACCEPTED, or a repeated proof, open it?
  - For phase 1 (the security review's notes): every handler that runs a folder's transaction
    applies every path still waiting for its chunks again, on top of the chunk book's full recompute
    (round 1's #8), so a folder with many such paths pays per page and per chunk; and a counted
    push's cursor is committed in a handler of its own, so small pushes can each cost a commit:
    coalesce cursor writes when the store makes a commit costly. And (the third round's ruling) a
    concurrent tree delete held at a tag but not its base is not covered by this device's next tree
    delete there; it stays until a cleanup or its horizon. And, for the owner's review (the fourth
    round's S3-A, kept as the spec's carve-out, no spec change in phase 0): a path whose live
    records are all opaque keeps whatever its disk had (4.4, "leaves the path on disk as it is",
    never removing what the device cannot judge), so two devices that held the same records in
    another order can differ there; should such a path follow the rule for a path with no heads?
    The oracle's (b′) needs no carve-out for it, since (b) refuses opaque records in every gate
    scenario; a future scenario that plants them must make (b′) skip each path with no heads and an
    opaque record. And the identical-heads fix's two (its entry, "For phase 1", 2026-11-08): modes
    between concurrent twins, and the cost of finding twins beside TM-22's bounds.
    And three from the rename fix ("a rename that would write one path twice"):
    - how a rename on the disk between a path and one of its conflict copies is recorded;
    - a directory move: versions at every new path, then a tree delete; none into itself;
    - normalising both paths before `refuse_up_front` compares them.
    And from the long-path fix ("a conflict at a path of 4 077 bytes or more"):
    - a person's change (edit, delete, rename) the engine refuses with `OwnVersionNotOnDisk` must
      be neither lost nor silently replaced; proposed: it stays on the disk, its record is not
      written there, and a notice says why;
    - a plain notice for a copy with no slot on the disk (today `copies_unplaced` only counts it);
    - where a version pushed off its path with no slot goes on a real disk: it must be the archive
      (TM-35), or threat-model §3.2's "Cannot … destroy a file beyond the reach of the archive"
      changes, since at a path of 4 077 bytes or more, or by grinding two whole names of one path
      into one, a write holder can still leave a version on no disk and then cover it;
    - a path frozen for the copy's writer while no other write device is active;
    - the two remedies, and their trade-off: falling back to the nearest directory above where the
      shortened name fits (the folder's root always does), which ends the refusal for a copy that no
      name fits; against it, a tree delete of the path's own directory then covers a copy that sits
      outside it;
    - a directory move writing the no-slot copies beneath it at their new paths;
    - Windows device names (`CON.txt` …) that a cut can produce, which the TM-4 resolver and the
      slot check handle;
    - once a copy that shares its name is promoted, the other copy's slot names a live file, and on
      a real disk two entries cannot share one name;
    - deciding "mine" by the records this device signed and keeps a note of, not by the device ID a
      record claims: a forged record under this device's ID then harms only its forger, as in the
      residual of two devices under one ID ("Why it is safe" 8b), and no longer stops this device
      writing the path (TM-40). Against it: a device restored from a backup has no note of its own
      later records, so that rule alone would bring back the loss after a restored backup that the
      refusal closes;
    - a deliberate way for the person to give up a version that no device holds, which today keeps
      its writer from writing the path until the folder is shared again (TM-40).
    And from the withheld-chunk fix: when a folder can be removed, its in-flight entries, kept
    places and kept hashes go with it (today a folder is never removed, so none outlives it).
    And from the freed-hash fix ("a hash another connection withholds reaches an honest holder"):
    per-batch turns. Two withholders that each have room for a whole batch can hold it by turns, so
    the honest holder gets only about r chunks a round (r: its room, in requests): in a probe, 40
    chunks at a holder room of 4 took 1 182 s against two ready withholders of room 1 024.
  - Dependencies: none new; the engine depends on the workspace's keys, protocol and index crates,
    dev-depends on the simulator and `proptest`; the simulator depends on the keys crate;
    `ci/geiger-baseline.txt`'s `engine` and `sim` lines now count the keys crate's dependencies.
  - Reviewed 2026-10-25 to 2026-11-02; every finding fixed, every reviewer clean. First review: R1
    acf6ea7dba91f39c4, R2 a4f2f0d74454fa1c9, security adcf4c0407088278e. Confirms (correctness,
    security): ac5dd0f5520c255dc, ae2833fe6dcdb51d0 (round 1); a1fe4c708a703b44c,
    a687b7d0e9e815b1a (rounds 2-3); a26a5d8d6929e1725, ac33792ec54cf90db (round 4), the last check
    clean on 3797195. Author ae57b9dfb714d8e6f; the merge agent wrote this line.
- The protocol and index crates on the latest-only index of the commit before (`protocol.md` §4.4
  to §4.7), and the keys crate's retired layout removed. On main the engine is the runtime only and
  the simulator depends on nothing of these crates, so both are unchanged; the engine's port
  follows (`wip/engine`), against the index API of brief R1 to R14.
  - The protocol crate (`licketysync-protocol`):
    - Records (§4.4): `Record` is an index record or a cleanup past step 1 (the envelope as
      received, its record hash, its clear fields typed: `path_tag`, `replaces`, chunks, or the
      cleanup's groups; its 64-byte key in the set digests, the path tag then the record hash, a
      cleanup's record hash twice; its decoded body is crate-private). `Record::verify` is step 5
      under the label of its type; `Record::open` is step 7 for read and write holders: the seal
      under its aad, the metadata, the path and its tag, the dot, the vector and the deletion marks,
      one `WriterFault` variant per check, the `kind` after every check that does not depend on it
      and before the two that do, so that a record opaque only for an unknown kind is told apart
      from a shared writer fault (`WriterFault::is_shared`), pinned by a row per later
      kind-independent fault (the review's P-1). `Dot`, `Vector` (coverage reads one entry), `Meta`
      (`written_at` in microseconds since the Unix epoch), `Applied`. `IndexDraft` and
      `CleanupDraft` encode, seal and sign what the index decided and run a reader's steps 1 and 7
      on the result before returning it, so a writer never emits what a reader refuses.
    - Messages and decoders (§3.2, §4.1, §4.2, §4.5): Hello `clock_days` (at most 2 097 151) and
      `CLOSE_REASON` 13 `CLOCK_OUT_OF_RANGE`; `IndexRecord` (fields 1, 2, 3, 12, 13, 15, 17),
      `SealedMeta` (1 to 12, lax on what step 7 judges: entries past the 33rd are skipped),
      `CleanupRecord` (at most 16 384 names across its groups, pinned at 16 385 over two groups,
      P-4), `CleanupGroup`, `CleanupMeta`, `VectorEntry`; `IndexRequest` with `epoch` and `since`;
      `IndexRecords` with `epoch`, `through` and `reset`; `ReconcileRequest` (a prefix of up to
      128 nibbles) and `ReconcileReply` (0x800B, 0x800C); `FolderStatus.extra_versions`. `Cursor`,
      the range and listed scopes and the round split are gone; 0x8006 and 0x800D to 0x800F are
      reserved.
    - The exchange (§4.5): `Prefix` (0 to 128 nibbles of a record's key, packed two to a byte, 65
      bytes), the three conditions of a reply (`reconcile_outcome`), `IndexView`, pages with `epoch`
      and `through` and `reset_page`. On a connection: rounds of Since, then the Check and up to
      four passes of reconciliation over the trie with a depth-first work list (at most 1 921
      prefixes) and `MAX_PASS_REQUESTS`; quiet, cut and skipped passes, a round that skipped a
      record never caught up (P-2); resets and the epoch redraw at most once per connection, a
      second claimed one refused (`SendError::RedrawSpent`); `RoundCompleted { caught_up, cursor }`;
      the counting of pushes into the cursor (`CursorAdvanced`), stopped by an empty push, a push of
      another epoch, which owes a round (P-3), or a skipped record, pushes numbered
      (`Page::Push { push }`) so that a judgement finds its own pending entry, and a judgement that
      finds an earlier entry still waiting stops the counting (it fails closed), while one whose
      entry was forgotten leaves the later ones, at most `MAX_PENDING_PUSHES` (4 096, in `limits`)
      waiting; the round owed (`owe_round`) and `set_paused`; one request per folder each way across
      both kinds; `INDEX_REQUEST_MIN_INTERVAL` for `IndexRequest`s and root `ReconcileRequest`s
      only; every sender violation of a reconciliation; the pushes of what a `RECORDS` reply lacked
      (`PushSubtree`); the reply deadline and its restarts; no `through` above `MAX_LOCAL_SEQ` ever
      sent (`send_page`, `send_reconcile_reply` and `push` refuse it, the review's IS-3); the
      connection's memories (ruling Q3): `FolderMemory`, per folder, the records from the future
      refused on it, and one `NoteBudget` for the connection, move-only (neither `Clone` nor `Copy`)
      and made only by the connection (and `NoteBudget::for_tests`, hidden),
      `MAX_NOTE_VERIFICATIONS` per window of `INDEX_RESYNC_INTERVAL` across every folder open on it
      (`Connection::memories_mut`, the coordinator's ruling PS-1); and the clock rule when the first
      folder opens (TM-40), both sides closing before anything of the folder crosses
      (`ClockOutOfRange`, and `StrangerClockOutOfRange` for a connection that opened none, counted
      also when the transport drops, `Connection::disconnected`). `Config::new` takes `clock_days`.
    - Rules and limits (§5): one `Cause` per row, 30, among them Expired, Obsolete, Replaces held
      records, Cleanup group waiting, From the future, Clock out of range, Reset, Digest differs,
      Own counter ahead, Counter ahead of the clock and Counter exhausted; the six rows of the
      cursor exchange gone. Every constant of §5's "Time" table defined once, with the horizons in
      counter units (microseconds) and the clock rule in days and in microseconds; `KEY_BYTES`
      (64) and `MAX_PREFIX_NIBBLES` (128).
    - Vectors (§8 items 1 to 5, 10, and the decoder vectors of 6, 8, 9, 11, 12 and 13): canonical
      index records and a cleanup with their sealed parts and aads, every step-1 variant of both
      record types, every writer fault inside the seal beside the edge it is checked against, and
      the forged cases; the `IndexRequest`, `ReconcileRequest` (128 nibbles accepted, 129 bytes
      malformed), `ReconcileReply` and `IndexRecords` decoder vectors, `exchange.json` naming the
      two `through` cases the connection judges; Hellos with `clock_days` and the largest Hello
      (2 587 bytes, 2 591 with its length field); Status with `extra_versions`. The seal nonces of
      the record vectors begin with a zero byte, so the fuzz seeds they write stay binary to the
      typos check. Connection vectors are the engine's (§8, "Who checks what"); the connection's
      unit tests cover rounds, passes, quiet, cut and skipped passes, every sender violation
      (more than 64 records at a 64-nibble prefix answering a digest that is not zero among
      them: only a full key may carry more), resets, counting (pushes with `through` 0
      uncounted, an empty push uncounting what waits, a judgement out of order stopping it, the
      bound on waiting pushes), the round owed, one request at a time (a request ID reused
      across folders closes, messages for a folder not open close, a page after the last page
      is malformed), which cursor a round keeps, the serving interval, the reply deadline, the
      note budget across folders and windows, and the clock-rule close, with a toy index in the
      testkit; property tests that a pass never sends more than its cap and its work list never
      passes 1 921 whatever the responder answers, that every message round-trips, and that a
      draft never emits what step 1 or step 7 refuses. The committed proptest-regressions seeds
      are two failures of the pass-bound property shrunk during development; the named pass-cap
      tests cover the same bug.
  - The index crate (`licketysync-index`), written anew (`heads.rs`, the cursor digests and the
    waiting records are gone):
    - `Index`, `Txn` and `Pending` (rulings Q2 and I-8): every change of an engine handler is
      staged in one transaction over an undo log; `Txn::finish` gives the `ChangeSet` to persist
      in its one commit and a `Pending` that keeps the index borrowed until the commit's outcome
      is known, `Pending::commit` keeping the changes and dropping it undoing them exactly,
      nothing rebuilt, so the committed index never serves what is not yet durable; the
      handler's own reads see its staged changes (`Txn::index`, the whole index, its serving
      methods included), and serving only after the commit is the engine's duty; on any error a
      method returns, the handler drops the transaction. `Index::create` returns the change set
      that persists the first epoch (I-9). `Store`, `Stored`, `ChangeSet` (puts with local
      sequence numbers, removals, records kept only as bases, base slots, metadata, per-peer state
      and the chunk hashes freed) and `MemoryStore`, which can also refuse every commit or crash
      between a change's records and its removals, writing the base slots with the metadata as a
      store that cannot stage atomically does (the spec's twelfth fixup); such a store is reopened
      before its folder resumes after a store failure.
    - Arrival (`Txn::accept`, steps 2 to 9): a duplicate is ignored unverified; at a read or
      write holder the seal is checked first, then expiry (before anything the record replaces is
      looked at, the review's IS-1(a)); a record that replaces nothing held and that something
      held names or covers is obsolete; both ignored unverified unless a write holder would note
      it, which verifies it first; a record from the future is verified, refused and remembered
      on the connection; everything else is verified, then held, held opaque or dropped at once
      beneath a tree delete, dropping what it replaces, the groups whose `because` it is then
      applying. `Accepted` gives the judgement, the rows, the records dropped, the paths whose
      heads changed, whether the chunks wanted changed, the local sequence number and the issue
      inputs, and why a record a write holder would have noted was not (`NotNoted::PeerNames`,
      `NotNoted::Verifications`, the review's N9).
    - Latest only (§4.4): coverage between applied records only, by tag and beneath tree deletes
      (covered only by later tree deletes); names at the tag; cleanup groups that act only while
      their `because` is held, with no memory of having acted; the sealed-peer rule; expiry by the
      folder's own time `G`, strictly more than the horizon, tombstones and tree deletes after 365
      days and cleanups after 30, records kept only as bases included; opaque records held,
      counted and served, covering nothing, going only by a name.
    - Judging a tree delete without a walk (the coordinator's ruling IS-1(b)): per device, the
      applied records held in an AVL tree by path with least counters (`bypath.rs`), so that a
      tree delete is judged with at most two queries per vector entry, `O(L log n)` each for paths
      of `L` bytes, whatever lies beneath its directory (the runs compared in place, no path
      copied), and holding it costs `O(log n)` per record it drops, at open as
      on arrival and in a local tree delete. Whether a record lies beneath a held tree delete
      that covers it is found in one pass down a trie of the held tree deletes by path component
      (`dirs.rs`), `O(L)` for a path of `L` bytes up to the logarithm of the trie's fan-out (the
      spec's thirteenth fixup).
    - Writing (`Txn::write`, `Change`): `S` from the path's bases, never a tree delete, at most the
      vector cap, its own records first; the vector its join pruned with `S`'s devices mandatory
      (a vector that could not be one refuses the write rather than falling back silently); the
      names `S`, then the shared writer faults no held cleanup names, then the noted stale copies
      the vector covers, up to 64, while their peers are within `MAX_PEER_NAMES` (writes and
      cleanups counted together, N10), the faults left over in a cleanup `because` the write;
      renames, tree deletes with the tombstones their pruned vector leaves, one per path of the
      kind of the base at the path itself (the review's IR-3), and their cleanup; conflict copies
      made ordinary files (`Change::Promote`); consecutive counters from one reading of the clock
      in the writer's order; `written_at` the clock in microseconds; each record the base of its
      path. Bases (`Txn::set_base`, `Index::current`, `Index::bases`), kept only as bases once
      replaced.
    - Stale copies and the end of a round (`Txn::end_round`): notes made only after the signature
      verifies, never of a record a held record names at its tag or a held cleanup names in any
      group, at most `MAX_STALE_KNOWN` (the oldest dropped first), within the connection's
      `MAX_NOTE_VERIFICATIONS` and the peer's `MAX_PEER_NAMES`; at a round's end every note, from
      any peer, judged again and named in a group `because` what replaces it then, or with
      `because` empty for a forgotten record, paged by `MAX_CLEANUP_GROUPS` and
      `MAX_CLEANUP_ENTRIES`.
    - Set digests (§4.5; the coordinator's ruling IS-2): a 16-way trie over the records' 64-byte
      keys down to 128 nibbles, whose nodes cache their digests; the leaf form begins at the
      shortest prefix whose subtree holds at most 64 records, beneath a file ID by the record-hash
      nibbles, so a change rehashes one leaf of at most 64 record hashes (65, spread over new
      leaves, when a subtree splits) and at most 128 nodes, however many records one file ID
      holds. Serving from committed state, lazily: Since replies page by page, `ReconcileReply`
      from the cache, and `RECORDS` pages in ascending key order from the last key sent (the
      spec's fifteenth fixup, CR-1): the subtree is a range of the trie's keys, so a page reads
      the keys it sends and the one that did not fit, `O(page · log n)`, in constant memory, with
      nothing sorted, cached or held between pages; pushes with `through`, a reconciliation's
      pushes without; `IndexView` for the connection. A change rehashes its path in one walk of
      at most 129 levels.
    - Opening (§4.4 "Opening a folder"; TM-9): every stored record and base kept only as a base
      checked again across the cores, the same on any number; held again in its stored order, a
      record another stored record replaces dropped without a report (the ordered crash
      repaired); two stored copies of one record taken as one, at the first of their numbers;
      stored local sequence numbers of 0, above `MAX_LOCAL_SEQ` or repeated, or a next
      one past `MAX_LOCAL_SEQ + 1`, renumbered from 1 in stored order under a new epoch and put
      again (`OpenReport::renumbered`, the review's IS-3), and dropping a record removes only its
      own sequence entry; the high-water mark checked; a stored base whose record lies at another
      file ID dropped and reported (`OpenReport::misplaced_bases`); per-peer state clamped to the
      clock, capped at `MAX_PEER_STATES` and dropped past `PEER_STATE_HORIZON`; a new epoch once
      if anything was dropped; and a store whose newest applied record lies more than a year ahead
      of the clock kept closed (`OpenReport::opens_at`), nothing removed for its counter.
    - Views (R10 to R12): heads in display order (one ordering function for heads and `S`) with
      conflict copies, opaque records and the tree deletes held at the path's tag
      (`PathView::trees`, added with the engine, ascending by record hash), record views, file
      content, `wanted` chunks per tier, `names_chunk`, `extra_versions` (heads beyond one per path
      at a key holder, every head counted, records beyond one per file ID at a sealed holder), and
      the fingerprint the simulator compares. `Index::bases_beneath(dir)` gives the base slots at or
      beneath a directory read-only, in path order, each with its base record's path, its place and
      its record, whether or not the path has heads, so that the engine's oracle can see a base
      without a head, from a path-ordered index of the slots: two ranges by path (`dir` itself, then
      `dir/` up to `dir0`), never a walk of every slot (TM-22; the engine port's security review,
      EP-S1); the root, `""`, is every slot. (The range over the paths beneath a directory and
      `Txn::clear_bases_beneath` that this commit first carried went with the engine commit that
      orphaned them: the engine holding a tree delete reads only the paths where it dropped
      records.)
    - Tests: the index's vectors of §8 item 6 (`outcomes.json`, a forged writer fault among them),
      item 7 whole (`heads.json`: every case that shows a write holder's heads checked on a read
      holder, the display-order pairs on a write holder too; the tree delete over 20 000 held files
      judged by the index with at most two queries, the held records it reads while judging metered
      and far below the files beneath (CS-1), and the same verdict as a walk, the one at `d` beside
      `d-x`, `d.x`, `d0` and `d/x`, the one covering only an earlier tree delete; expiry at exactly
      the horizon; the open-time check of the stored mark), item 8 (`digests.json`: 65 records at
      one tag, a 128-nibble prefix, a cleanup's key, 8 000 records at one tag held and dropped by
      one cleanup with each change's cost counted) and item 12 (`cleanups.json`: a waiting group
      whose `because` names nothing, the replayed old tombstone to its end, named again and the
      version back, I-1); properties (a) to (m) over random histories by five writers, a reader and
      a sealed peer at every tier, half of them lines of versions through more writers than the
      vector cap, lowered to 2 and 3 (ruling Q7): no change drops what nothing explains (f, at every
      tier), (k) against the bases at the path as `bases.py` states it, (l) the index by path
      against a walk, (m) the cached digests against fresh ones, and, at every step, a dropped
      transaction giving back the whole state, then K2 on every device, every store opening to what
      memory holds and strict K3 (IR-6); drops by expiry checked against the horizon by the folder's
      time after the change, and (e) run with the history's one shared clock ((d) is the test of
      clocks apart); run from a fixed seed, 12 cases each for the histories, 64 and 48 for the
      structures against their definitions and 24 for (m) on the index, in the gate,
      `PROPTEST_CASES` and `LICKETYSYNC_PROPTEST_SEED=random` for longer runs (IR-4); the index by
      path and the trie of tree deletes against definitions (`structures.rs`, the 4 096-byte path
      walked once); the views (I-2), the write refusals (I-3), the lowered bounds reached
      (`bounds.rs`, I-4), `RECORDS` pages by key at 1-, 2- and 3-nibble prefixes and below the root,
      across page boundaries at page sizes of one record and the default, with the keys read per
      page bounded (CR-1, CR2-1), over records that share file IDs and over cleanups, at 63 to 66,
      127 and 128 nibbles, with records held and dropped between pages (FC-2), and over one-record
      pages at the 64- and 65-nibble prefixes of one file ID holding 300 records (item 8's case of
      the fifteenth fixup); a reconciliation's pushes kept to their subtree (FC-2);
      `Index::bases_beneath` with heads and without, at the root and beside `dir-x`; the base slots
      beneath a directory among 20 000 metered, read by range and equal to what a walk finds
      (EP-S1); a round's cleanups paged by groups alone; one test per rule the review's IR-1 named,
      and regressions named after the findings
      (`cleanup_group_acts_only_while_its_because_is_held_r1_b1`, `the_lost_update_r1_b2_s1`, the R2
      S-B step-7 vector in both orders, `expiry_by_the_folders_own_time_b1`,
      `a_stale_copy_is_verified_before_it_is_noted_c1_sc1`, the SC-2 and SR-1 cases, the IS-3, IR-3
      and IR-5 tests). The committed proptest-regressions seeds are failures shrunk during
      development, replayed first; their strategies have moved since, so they stand as extra cases.
    - Found by these tests and fixed here: a Since reply with nothing to send built an empty range
      whose start passed its end, which panics
      (`a_since_reply_with_nothing_to_send_is_one_empty_page`); a note was named only at the end
      of a round with the peer that offered it, while §4.4 (b) names every note at a round's end
      (`a_note_from_a_peer_that_never_ends_a_round_is_named_at_another_peers_r7`); per-peer state
      made by the names count at a round's end carried no round end, so the next open dropped it
      (`per_peer_state_made_by_a_names_count_survives_a_reopen_round_ended_us`); undo did not
      restore the note number; and the index by path took an empty run for a match at a counter
      of `u64::MAX`.
  - The keys crate: what the commit before kept for one commit is removed: `seal_meta`,
    `open_meta`, the old `MAX_SEALED_BYTES` and `MetaError::TooShort` (`MetaError::is_malformed` is
    now `SealedLength` alone), `WriterDigest` and the crate-private `HASH_WRITER_DIGEST` (so
    `labels::REGISTRY` lists every label in use), the writer-digest entries of
    `index_record.json`, and `bytes::join3`, which only the old aad used. `RecordKey` and
    `DataKey::record_key` are crate-private; `Malformed::RecordType` reads "record type N is not
    the type being signed or read"; `MIN_SEALED_BYTES` is documented as the nonce and tag a seal
    adds; the gear table uses its imported hash function, and the crate and folder docs name
    `RecordKeys` (the reviews' K-8).
  - Fuzzing (TM-3): `index_record` takes both record types through step 1 and step 7 for a write
    holder; `index_records` the new page fields with its decoder-agreement check; `sealed_meta` the
    new fields, sealing what parses at its own path and opening it through step 7;
    `sealed_meta_open` the one reader under both aads (its old-layout seeds deleted);
    `message_parse` the 13 message types and `CleanupRecord`, `CleanupGroup`, `CleanupMeta` and
    `VectorEntry`; `hello_check` checks `clock_days`; `handshake` drives the new exchange, its six
    seeds that start inside it written and checked by `vector_exchange_fuzz_seeds` (the review's
    PS-3) through the one harness both include (`vectors/handshake_harness.rs`); `reconcile` checks
    the prefix and children rules of both reconcile messages; and the new `index_ops` drives the
    index itself (the index security review's NIT 9): an index opened from fuzzed stored state at
    every tier, fed signed, forged and garbage records, writes, bases, round ends, crashes and
    reopens, asserting exact rollback, the same index after a reopen and the local-sequence bound
    and order, its nine seeds written and checked by `vector_index_ops_fuzz_seeds`;
    `fuzz/Cargo.lock` adds only the workspace's own index crate.
  - Decisions for the plan (the author's, for review):
    - The index API is a transaction overlay over an undo log, finished into a change set and a
      `Pending` that keeps the index borrowed until the commit's outcome (Q2, I-8): the engine's
      decide, commit and send phases. The borrow checker keeps everything outside the handler from
      reading or serving the index until then; the handler's own reads (`Txn::index`) see staged
      state, serving methods included, so sending only after the commit is the engine's duty, not
      the types'.
    - Base slots are keyed by file ID and place, `(PathTag, Place::Path | Place::Copy(name))`,
      persisted as their own list in `Stored` and `ChangeSet` (Q8 said "with the store's
      metadata"; a store that cannot stage atomically writes them with the metadata).
    - Tombstones carry the kind the caller gives (the deleted version's), size 0, mode 0; a
      rename's tombstone takes the new version's kind; a tree delete is kind 2 (directory), size
      0, mode 0; the tombstones a pruned tree delete leaves take the kind of the base at the path
      itself.
    - The wanted set at a key holder is every held record with chunks, every conflict head and
      opaque record included, the plain hashes withheld for opaque records.
    - `written_at` is the writer's clock in microseconds (the owner's choice; spec fixup 9).
    - The connection keeps the per-folder memory of records from the future and one note budget
      per connection, refilled per fixed window of `INDEX_RESYNC_INTERVAL` (Q3, PS-1).
    - The vector cap, the names and groups of one cleanup, the notes kept and the names per peer
      are crate-private test parameters (Q7); the tests at the real bounds are item 7's vectors,
      the paging test, the note-verification test and the ignored 100 000-record tree delete
      (`cargo test --release -p licketysync-index -- --ignored`).
    - The O(L) ancestor lookup is the spec's trie by path, not a one-pass keyed hasher, which
      would need the path-tag key outside the keys crate.
    - A tree delete with no base at or beneath its directory is written with an empty vector,
      covering nothing (documented, not refused).
    - Property tests run from the fixed seed `0x6c69_636b_6574_7379` unless
      `LICKETYSYNC_PROPTEST_SEED` names another or `random`, in the keys crate's eight
      `proptest!` blocks too (256 cases each, as before).
  - Spec points raised with this change, none blocking: §2 gives the largest Hello as 2 668 bytes
    (2 672 with its length field), 81 more than this release's largest; §4.4's text allows a
    cleanup group with no names beside one with names, and one name in two groups (both accepted
    here, as written); an opaque cleanup is never forgotten at a key holder (no counter to expire
    it by); two records that name each other, from a dishonest write-key holder, make a sealed
    peer's outcome depend on their order of arrival; §8 item 8 says a change rehashes one leaf of
    at most 64 record hashes, while a split reads 65 into new leaves; `extra_versions` at a key
    holder counts a tombstone beside a version and two heads of one content as extra heads.
  - Dependencies: none new.
  - Reviewed 2026-10-26 to 2026-10-31; every finding fixed, every reviewer clean. Protocol: R1
    aaed68195a3ce5865, R2 a94d1733f363aed1b, security a81b056d67f1bad40. Index: R1
    a7e0193629e57048e, R2 a91ff989482b809b8, security a9d1b8d0ad69e901a (last checks clean on
    e9e38ad). Author af36a5e76af7d9dbc; the merge agent wrote this line.

- Spec: the index keeps only the latest versions of each path, ordered by version vectors of at most
  32 entries that only read and write holders can read; sealed peers see almost nothing and replace
  a version only when a signed record or cleanup names it; deletions are forgotten by the folder's
  own time; and devices whose clocks are more than a year apart do not sync (the owner's decisions
  of 2026-10-25: "version vectors, latest only", growth bounded, "one record for a whole folder
  tree", "sealed peers see almost nothing", "use the folder's own time", and the clock rule). This
  replaces ruling R-K6 (`supersedes`, keep every record) and the per-writer cursors, digests, ranges
  and marks of rulings R-K4 and R-K5. The keys crate implements the spec's `keys.md` part in this
  same commit, so that the gate passes (the registry test reads 29 labels in the spec and 29 in the
  crate); the protocol and index crates follow in the next commit of this series, and the engine's
  port after them.
  - `protocol.md` §4.4 rewritten. An `IndexRecord` carries in the clear only the file ID
    (`path_tag`, a keyed hash of the path), `replaces` (the fingerprints of the versions it
    replaces, at most 64), the chunk IDs with their Padmé-padded sizes and the signature; the
    writer's device ID and counter (its dot), the version vector, the deletion and tree-delete
    marks, sizes and times are inside the seal (`SealedMeta` fields 8 to 12), under an aad of
    `folder_id || path_tag`, padded to the least power of two of at least 256 bytes. Read and write
    holders order versions by vectors (dotted version vectors: `V` covers `U` when
    `V.vector[U.device_id] ≥ U.counter`), with device-wide Lamport counters floored at the writer's
    wall clock in microseconds, and keep per file ID only the records nothing they hold replaces.
    Coverage holds only between applied records: a seal is checked before its vector is used, and an
    opaque record covers nothing and goes only by a name; the next write at a path names the records
    there that every release judges writer faults, never one opaque only because its kind is
    unknown, which may be a newer release's version and which no release silently replaces. A
    write's vector is the join of the path's bases (the versions on the writing device's disk, kept
    until a newer one is applied, so that an edit made while a newer version is still downloading
    never replaces it) pruned to 32, the least recently active writer dropped first (the owner's
    choice), and its names are those bases and the stale copies it covers. The sealed-peer rule: a
    sealed peer drops a version only when a held signed record names it or a held cleanup names it
    in a group whose `because` it holds, keeps both otherwise, and never expires anything. Files are
    deleted by tombstones, directories by one tree delete, with which the writer issues a signed
    cleanup (record type 17, label `sig/cleanup`): "forget these records", exact fingerprints in
    groups `because` the record that replaces them, at most 16 384 per record, held by every tier
    and forgotten by read and write holders after 30 days of the folder's time. A group acts only
    while its `because` record is held, on every tier, and no device remembers that it once acted,
    so what each tier holds and refuses depends only on the records it holds. Cleanups also carry
    stale copies a write holder learns of from a peer and deletions it has forgotten that a peer
    still offers, each verified once and named only once its signature has verified, never when a
    record the write holder holds names it or a cleanup it holds names it in any group, and at most
    `MAX_PEER_NAMES` (1 048 576) a 30-day window for one peer identity; they replace the earlier
    drafts' sealed-peer expiry, `Covered` messages and hierarchical tag chains, which are gone. A
    deletion is forgotten once the folder's own time, the greatest counter of an applied record a
    read or write holder holds, passes it by the 365-day deletion horizon. The clock rule: a device
    does not sync with a peer whose Hello `clock_days` is more than 365 days off its own, judged
    when the first folder opens on the connection (`Close(CLOCK_OUT_OF_RANGE)`; a stranger raises no
    issue), and a read or write holder neither holds nor relays a record whose counter is more than
    365 days ahead of its clock when it arrives (the coordinator's reading of the owner's rule,
    shown to the owner on 2026-10-25), while a store whose records lie more than 365 days ahead
    keeps its folder closed, so that a clock set back never undoes the device's own unsynced edit;
    both raise an issue that blames no device, with the remedy (stop syncing the folder, fix the
    clock, add the folder again, which starts its index afresh) and the remedy's own residual (its
    records from the wrong-clock time can later reappear or cover its later edits); the spread of a
    fast clock through correct devices to a slow one, and the partition it makes, are stated. The
    proofs ("Why it is safe", 1 to 13): coverage means "after", so an older version never replaces a
    newer one, whatever was pruned; pruning costs spurious conflicts only; nothing is dropped but by
    a later signed record or by forgetting a deletion; an edit beats a delete; a local write never
    replaces a version its device has not had on its disk; a name or cleanup says no more than
    coverage and expiry; a sealed peer loses nothing silently; a replayed cleanup removes no later
    version; equivocation (two records with one dot) is a conflict on every tier and reconciliation
    finds it; and the residuals are stated, among them that a replayed old deletion can take a
    version that came back after it was forgotten from a sealed peer until a write holder meets it.
    Stale copies at a sealed peer have no per-file bound: a holder of the sealed or read key that
    kept a folder's history can replay it, and the growth is bounded only by that history, content
    included, once per `CLEANUP_HORIZON` of the folder's time for each record, and for good in a
    folder nobody writes to. The next write at a path names its shared writer faults; one at a file
    ID nobody writes again, and a faulty cleanup, stay, and the writer-fault issue says that saving
    the file again clears it. §6 promises that step 7's checks other than `kind` never change within
    major 1, with a compatibility case in §8 item 14.
  - `protocol.md` §4.5: per-peer local sequences with an index epoch, set digests over record hashes
    in a 16-way trie of keys, the file ID then the record hash (a cleanup's record hash twice), so
    that no leaf holds more than 64 records, `ReconcileRequest` and `ReconcileReply`; a round ends
    caught up at `EQUAL` or after a quiet pass, one that ran to its end and brought nothing, the one
    meaning of "caught up", so a sealed peer's stale copies or a refused record cost one re-sending
    per round, not a storm; write holders note stale copies and forgotten records (each verified
    once, at most `MAX_NOTE_VERIFICATIONS` (4 096) verifications per connection per 10 s, one budget
    for every folder open on it, the notes kept across connections, each re-judged when it is named)
    and name them at the round's end, and a round with a cleanup owes another. The convergence
    argument: read and write holders that exchange hold the same records whatever their clocks
    within the clock rule; a sealed peer holds the same once a write holder has met it and the
    rounds its cleanups owe have run. §3.2 and §4.2 add the Hello `clock_days` (at most 2^21 − 1, so
    that the largest Hello stays 2 668 bytes) and the close reason `CLOCK_OUT_OF_RANGE`; a pass or
    reply whose records were skipped (a store failure, a paused folder) moves no cursor and is not
    quiet; cleanups take local sequence numbers like records; key holders fetch the chunks of every
    head and of opaque records; bases are kept per file ID with the store's metadata, a conflict
    copy's record a base once the copy is on the disk; the clock rule judges records on arrival
    only, and a store whose records lie more than a year ahead of the clock keeps its folder closed,
    re-checked as the clock moves on, until the clock is within a year of them; no round of a folder
    paused for a store failure starts; a tree delete has `kind` 2 and `size` 0; §4.1 drops `Covered`
    (0x800D reserved); §4.7, "What the engine needs", §5 (limits, the rules table, constants:
    `CLEANUP_HORIZON`, `CLOCK_RULE_LIMIT`, `MAX_REPLACES`, `MAX_CLEANUP_ENTRIES`,
    `MAX_CLEANUP_GROUPS`, `MAX_STALE_KNOWN`, `MAX_NOTE_VERIFICATIONS`, `MAX_PEER_NAMES`,
    `MAX_FUTURE_KNOWN`; `MAX_PROOF_COMPONENTS` gone), §2 (record sizes, about 520 bytes typical),
    §6, §7, §8 (items 6, 7 and 12 rewritten, 13 and 14 added) and §9 (in plain words: the sealed
    tier, what each kind of holder sees, the deletion horizon, the clock rule and its costs,
    conflict-copy growth in the hourly-log case) follow. No major bump: nothing was released.
  - `keys.md`: the path-tag key `tk` and flat file IDs (§1.2, §3.1, §3.5), the chunk gear key `gk`
    and FastCDC's gear table derived from the data key, with the length leak that remains and phase
    0's fixed-size chunks (§3.2), sizes (§0.1), three signature labels (§0.2), the clock comparisons
    the index makes (§0), what chunk padding costs and leaves visible (§3.3), sealed metadata with
    the dot, vector and deletion marks under the 64-byte aad and cleanup metadata under the folder
    ID, padded exactly to the least power of two that holds it (§3.4), two record types (§1.3, §5,
    §5.1, §5.3), fingerprint lists in the canonical encoding (§5.2), dots (§8.1, with the warning
    against device seeds shared by machines that can run at once), first records (§7.2), test
    vectors, items 1, 6, 8 and 13 (§9, the path-tag vector naming `docs/notés` composed and
    decomposed), and the registry (§10): `data/path-tag-key`, `data/chunk-gear-key`,
    `hash/set-leaf`, `hash/set-node` and `sig/cleanup` added, `hash/writer-digest` removed.
    `suites.md` §2.2 (the cleanup label), §2.3 (the aad and the padding schemes with their cost),
    §2.4 (the registry copy and the new uses) and §4.2 (public values compared with `==`).
  - `threat-model.md`: vocabulary, the index asset, §3.2, §3.3 (rewritten: what a sealed peer sees,
    stated in full; stale copies, their replay and the names they cost write holders; a version a
    replayed deletion takes away; forgotten deletions brought back; the rename residual; records
    from the future it relays; the chunk-length residual), §3.6 (vector churn, head floods,
    cleanups, counter exhaustion, future counters), §3.10, §3.12, TM-9, TM-10, TM-11, TM-14, TM-16,
    TM-17 (sealed peers drop only on signed names), TM-22 (cleanups, the names a write holder issues
    and their bounds; the stale copies bounded by the folder's history), TM-40 (the folder's own
    time and the clock rule, kept apart from the deletion horizon, with the remedy's residual and
    the spread through correct devices), TM-41 (sealed peers, cleanup groups that act only while
    their `because` is held, and equivocation), the new TM-43 (pruning and expiry may cost spurious
    conflicts or reappearance, never silent loss), §5 (to a sealed peer, in full, including arrival
    times, the sealed part's size class, chunk lengths and the old deletions a case-(c) cleanup
    names; to a key holder, including microsecond write times; the Hello's clock to anyone who
    connects) and the appendix's sources.
  - Prior art read on 2026-10-25: Syncthing BEP v1 and `lib/protocol/vector.go`; Preguiça et al.
    2010 (dotted version vectors) and Riak's causal-context page; Sheehy 2010 on pruning; Almeida,
    Baquero and Fonte 2008 (interval tree clocks, rejected: identities need a live participant to
    fork from and a join to retire); Kleppmann 2022 (reconcile by hashes, never by vectors); Lamport
    1978 (the counters' rule); Alexeev, Percival and Zhang 2025 and Truong, Merz, Scarlata, Günther
    and Paterson 2025 (attacks on keyed content-defined chunking).
  - Models (scratch, not committed): random runs of the coverage rules with pruning to 3 entries
    (claims 3 and 4, and convergence of two key holders within 2 passes), of bases (claim 9), and of
    the sealed tier with names and cleanups (claim 11), 20 000 runs each; the comparison of a count
    cap with time windows for the owner; and a model of the cleanup rule with several paths, tree
    deletes, expiry by the folder's time, pruning to 3 entries, download lag, replays of old records
    and read, write and sealed holders, 10 000 runs: with no applied bit, key holders that end
    caught-up rounds with each other always hold the same records, a key holder's holdings and
    refusals depend only on what it holds, and a sealed peer holds what a write holder holds within
    4 of the write holder's rounds; with the earlier draft's applied bit, 9 of 3 000 runs left key
    holders apart after caught-up rounds and 116 left a sealed peer apart, and a scripted case in
    which the bit leaves two key holders apart reproduces. The same model with the rule that a write
    holder notes no record that any group of a cleanup it holds names, 10 000 runs: key holders
    never apart, and a sealed peer holds what a write holder holds within four rounds, or, in the
    304 runs where a stale copy waited for the write holder to forget the cleanup that named it,
    within two rounds once the folder's time had passed that cleanup by `CLEANUP_HORIZON` (one such
    wait at most).
  - The keys crate (`licketysync-keys`), in this commit:
    - Labels (`keys.md` §10): `data/path-tag-key`, `data/chunk-gear-key`, `hash/set-leaf`,
      `hash/set-node` and `sig/cleanup` registered, `hash/writer-digest` taken out of `REGISTRY`,
      and the `sig/index` row's input read as §10 has it ("index record body"); 29 labels.
    - The chunk gear key `gk` and the path-tag key `tk`, derived from the data key, crate-private,
      zeroized and in the compile-time `ZeroizeOnDrop` guard (TM-6). `ChunkKeys::gear_table`
      gives the keyed gear table (§3.2) as a `GearTable` that zeroizes on drop and prints
      `[redacted]`; phase 0's fixed-size chunks do not call it.
    - `RecordKeys`, made only from a write or read key: the record key, the path-tag key and the
      folder ID together, with `path_tag` (§3.5, byte for byte, no normalisation) and the sealing
      and opening of index-record metadata under `folder_id || path_tag` and of cleanup metadata
      under `folder_id` (§3.4), each by its own function so that no caller passes the other's aad,
      padded to exactly the least power of two of at least 256 bytes. A sealed part of any other
      length is malformed (`MetaError::SealedLength`); the seal not opening, the length field not
      fitting, padding past the least bucket (`MetaError::OverPadded`) and a non-zero padding byte
      are writer faults, each its own variant (`MetaError::is_malformed` tells the two classes
      apart); a writer past the cap (`MAX_INDEX_SEALED_BYTES`, 2 097 192; a cleanup's 1 064) gets
      `MetaError::TooLong`, never a panic.
    - Signed records (§5): `RecordType` (16 index, 17 cleanup), which `SignedRecord::from_bytes`
      now reads from the body's prefix (every other value is malformed) and
      `SignedRecord::record_type` exposes; `WriteKey::sign_cleanup_record`; and
      `FolderVerifier::verify_record`, which takes the label from the record's type, so a cleanup
      body signed under `sig/index`, or the reverse, is forged. It replaces `verify_index_record`,
      whose one call in the protocol crate and the `index_envelope_parse` fuzz target follow. Both
      signing functions now read the body's common prefix with the decoder `from_bytes` uses and
      refuse (`Result<SignedRecord, Malformed>`) a body that does not decode, declares the other
      record type, or would pass `MAX_INDEX_RECORD_BYTES`, so every `SignedRecord` declares the
      type it was signed for and reads back as itself (the reviews' K-3); the callers in the
      protocol and index crates follow, and the protocol vector `record-type-1`, whose body a
      signing function now refuses, is built with a zero signature (step 1 refuses it before any
      signature is read; that one entry of `index_record.json` and its fuzz seed change).
    - `PathTag` and `SetDigest` (32-byte public IDs, compared with `==`, `suites.md` §4.2) and the
      set-digest helpers of `protocol.md` §4.5: `SetDigest::leaf`, which returns
      `SetDigest::EMPTY` (32 zero bytes) for no records so that no caller hashes an empty leaf, and
      `SetDigest::node`.
    - Vectors (§9): `gk` and `tk` in `folder.json` (item 1), the gear table's entries 0, 127 and
      255 in `chunk.json` (item 6), `index_record.json` rewritten for item 8, `labels.json` with
      the two new `derive_key` labels (item 10), and the new `path_tag.json` (item 13), which the
      protocol and index vectors will share (next commit). Unit and property tests: the bucket
      boundaries, round trips in the least bucket under both aads, every reader rejection, path
      tags byte for byte, the gear table's determinism and difference between folders, both
      record types through `from_bytes`, and `sig/cleanup` against `sig/index`.
    - Fuzzing (TM-3): `sealed_meta_open` opens every input with the new reader too, as an index
      record's sealed part at the vectors' path tag and as a cleanup's: a length its kind does
      not allow is refused before decryption, and what opens fills exactly its least bucket, does
      not open as the other kind and seals again, under its nonce, to the same bytes. Six seeds
      written by the keys vectors (`LICKETYSYNC_REGENERATE_VECTORS`).
    - Kept for this one commit, unchanged, because the protocol and index crates still call them,
      each documented as retired by `keys.md` on 2026-10-25 and removed in the next commit of this
      series: `sealed_meta::seal_meta` and `open_meta` (Padmé padding, the 72-byte aad) with the
      old `MAX_SEALED_BYTES` (1 572 864) and `MetaError::TooShort`; `WriterDigest` and its `then`,
      with the crate-private `HASH_WRITER_DIGEST`, which is no longer registered (so
      `labels::REGISTRY` lists every label in use but that one, until then), and the
      writer-digest vectors of `index_record.json`; the old reader's part of the
      `sealed_meta_open` fuzz target; and the "not an index record" wording of
      `Malformed::RecordType`, which the protocol crate's vectors quote.
  - Decisions for the plan (the owner's where marked; the coordinator's rulings, awaiting the
    owner's review, where marked; the rest are design choices of this change, for the owner's
    review):
    - The index keeps only the latest versions of each path (the owner's decision of 2026-10-25,
      "version vectors, latest only"; replaces ruling R-K6).
    - Read and write holders order versions by version vectors compared by the replaced record's
      dot; a vector has at most 32 entries and drops the least recently active writer first (the
      owner's choice of 2026-10-25, a count over a time window); a write covers and names at most 32
      heads.
    - Sealed peers see only file IDs, replaced fingerprints, chunk IDs with padded sizes and
      signatures (the owner's decision of 2026-10-25, "sealed peers see almost nothing"), and drop a
      version only when a signed record or cleanup names it.
    - Write holders issue signed cleanups naming exact record fingerprints, with tree deletes, for
      stale copies and for forgotten deletions (the owner's decision of 2026-10-25, that sealed
      peers drop only what a write holder's signed list names).
    - Contents are never merged: concurrent versions are kept as conflicts, shown as conflict copies
      (the owner's decision of 2026-10-25).
    - A cleanup group acts only while its `because` record is held, on every tier, with no memory of
      having acted (the coordinator's ruling of 2026-10-25, for the owner's review); its cost is
      that a stale copy can return to a sealed peer once the record it was named for is replaced.
    - A write holder verifies a stale copy before it notes it, never verifies a noted one again,
      verifies at most 4 096 for notes per connection per 10 s, one budget shared by every folder
      open on it (`MAX_NOTE_VERIFICATIONS`; the sharing is the coordinator's ruling of 2026-10-26,
      for the owner's review; at most about 2.4 % of one core per connection opened), and never
      notes one that a record it holds names or that a cleanup it holds names in any group, whether
      or not that group still applies, so each old record is named at most once per 30 days of the
      folder's time, however often its file is written; it names at most 1 048 576 for one peer
      identity per 30 days (`MAX_PEER_NAMES`). All of this is the coordinator's ruling of
      2026-10-25, for the owner's review, and the cap's value the author's; the cost is that a stale
      copy replayed after an edit stays at a sealed peer until the cleanup that named it is
      forgotten.
    - The next write at a path names the records there that every release judges writer faults,
      after its bases, the rest in a cleanup `because` the write; a record opaque only because its
      kind is unknown is never named, and no release silently replaces a newer release's version
      (the coordinator's ruling of 2026-10-25, for the owner's review).
    - Counters are device-wide and Lamport, floored at the writer's wall clock in microseconds
      (capped at 2^61), at most 2^62, sealed. That read and write holders learn microsecond write
      times from them is the owner's decision of 2026-10-25: "Make sure this is documented - do not
      hide this detail", and, for microseconds over minutes, "I can work on files in multiple
      locations nearly simultaneously and the per-minute version resolution is not accurate enough".
      Sealed peers learn nothing of them.
    - `written_at` is the writer's wall clock in microseconds since the Unix epoch, the unit of
      `clock_us` (the coordinator's ruling of 2026-10-26, for the owner's review, in keeping with
      the owner's decision that key holders see write times to the microsecond).
    - One record a write holder signs near `MAX_COUNTER` makes the folder unwritable until it is
      shared again (write holders only; a stated residual).
    - Deletions are forgotten by the folder's own time, the greatest counter held, after a fixed
      365-day deletion horizon, the same on every device (the owner's decisions of 2026-10-25, "use
      the folder's own time", replacing the plan's "configurable, zero meaning never"); sealed peers
      forget only by cleanup.
    - A file deleted and forgotten reappears when a device or relay that kept it offers it again
      (the owner's decision of 2026-10-25); the plan's snapshot rule for returning devices is
      dropped.
    - The clock rule (the owner's decision of 2026-10-25): devices whose clocks differ by more than
      365 days do not sync; that read and write holders also refuse records arriving more than 365
      days ahead of their clock is the coordinator's reading of the owner's rule, shown to the owner
      on 2026-10-25; the remedy is to stop syncing the folder on the wrong device, fix its clock and
      add the folder again, which brings back what it deleted meanwhile and turns its edits into
      conflict copies to settle. Judging it when the first folder opens on a connection, and an
      issue that blames no device, are the coordinator's rulings of 2026-10-25, for the owner's
      review. The remedy's own residual is stated (a per-folder writer generation is an open
      question for phase 1); a clock up to a year ahead can still make deletions be forgotten early
      (files come back, never lost) and can cut off a device whose clock is behind. Hello carries
      the clock to the day.
    - A device whose clock runs ahead raises every later counter in the folder while it writes; a
      counter more than a day ahead raises an issue saying the folder's time is ahead, pointing to
      the device ID the record claims as where it was first seen.
    - Local writes and a scan's tree deletes are built from the versions on the device's disk (its
      bases), never from records held but not yet applied.
    - File IDs are flat keyed hashes of paths under `tk`, derived from the data key.
    - FastCDC's gear table is derived from the data key under `data/chunk-gear-key` (the
      coordinator's ruling of 2026-10-25, for the owner's review); published attacks recover such
      keys from known files, so which keyed chunker phase 1 adopts is phase 1's question; phase 0
      cuts fixed-size chunks.
    - A directory is deleted by one tree delete whose vector covers the tree it deletes (the owner's
      decision of 2026-10-25, "one record for a whole folder tree"), a later tree delete covers an
      earlier one beneath it, and a file is deleted by a tombstone; a rename is a version at the new
      path then a tombstone.
    - A conflict copy becomes an ordinary live file, which the person deletes, when a device writes
      over the conflict; in the hourly-log case that is up to 3 files an hour, about 26 000 a year
      and about 300 MB of index a year until they are deleted.
    - Index sync is per-peer local sequences with an index epoch, then a set-digest check and
      reconciliation over file IDs; a round ends caught up at equal digests or a quiet pass.
    - Per-peer state is kept 90 days, at most 4 096 per folder.
    - Chunks no held record names are freed at the end of the next round, from a durable list.
    - Sealed metadata is padded to the least power of two of at least 256 bytes that holds it (the
      coordinator's ruling of 2026-10-25, for the owner's review), so that sealed peers cannot read
      the number of writers or the path length from its size; chunks keep Padmé. The cost is up to
      half the sealed part, about a quarter on average.
    - Record sizes, for a path of about 90 bytes: about 520 bytes for a one-chunk file whose record
      names one or two devices, 780 with three to seven, 1.3 KB with eight to eighteen and 2.3 KB
      with more; each further chunk adds about 75 bytes. The plan's budget becomes "typically under
      1 KB per file; files written by many devices up to about 2.3 KB" (the coordinator's ruling of
      2026-10-25, for the owner's review).
    - No bound on the stale copies a sealed peer keeps per file ID (the coordinator's ruling of
      2026-10-25, for the owner's review, option A): they are bounded only by the folder's history,
      since a version a held cleanup names is refused; a sealed peer shows its records beyond one
      per file ID in `FolderStatus` (`extra_versions`, field 7).
    - TM-43, its own requirement: pruning and expiry may cost spurious conflicts or reappearance,
      never silent loss (the coordinator's ruling of 2026-10-25, for the owner's review).
    - `CLEANUP_HORIZON` is 30 days of the folder's time (the coordinator's ruling of 2026-10-25, for
      the owner's review).
    - A pass or reply whose records were skipped (a store failure, a paused folder) moves no cursor
      and is not quiet; cleanups take local sequence numbers like records; key holders fetch the
      chunks of every head and of opaque records; bases are kept per file ID with the store's
      metadata; the clock rule judges records on arrival only, and a store whose records lie more
      than a year ahead of the clock keeps its folder closed rather than drop them; no round of a
      folder paused for a store failure starts; step 7's checks other than `kind` never change
      within major 1; a note is re-judged when it is named; the rule against naming what a held
      cleanup names covers shared writer faults; Hello `clock_days` is at most 2^21 − 1; a tree
      delete has `kind` 2 and `size` 0 (the coordinator's rulings of 2026-10-25, for the owner's
      review, some from gaps the engine's brief found).
    - Consequences of the owner's clock rule, stated in §9 (the coordinator's ruling of 2026-10-25,
      for the owner's review, that they need no question for the owner): a device whose clock is
      unset cannot sync until it is set; the remedy does not recall records already sent with
      far-future dates, which read and write holders refuse and sealed peers relay until the real
      date comes within a year.
    - A sealed peer learns, from a cleanup group with an empty `because`, that the index records it
      names were deletions more than a year old in the folder's time; this leak is stated, not
      removed (the coordinator's ruling of 2026-10-26, for the owner's review).
    - The note-verification budget's window is fixed, so a peer can spend up to two windows' budget
      in a short burst across a boundary, and the 2.4 % bound is an average (the coordinator's
      ruling of 2026-10-26, for the owner's review).
    - A folder's notes are shared by every connection and dropped oldest first, so a hostile peer
      with several connections and genuine old records can push an honest peer's notes out before
      they are named, which costs an honest sealed peer a slower cleanup and never a loss; per-peer
      shares are a phase 1 follow-up (the coordinator's ruling of 2026-10-26, for the owner's
      review).
    - A tree delete is judged without a walk, through a per-device index of held records ordered by
      path that keeps least counters, at most two queries per vector entry; and set digests key
      records by file ID then record hash, so that no leaf holds more than 64 records and a change
      rehashes at most one leaf and 128 nodes; a store that cannot stage atomically writes the base
      slots with the metadata and is reopened before its folder resumes after a store failure, which
      a peer that fills the disk can trigger once per failure; step 3's ancestor lookups cost `O(L)`
      work per path; `RECORDS` replies page in ascending key order, keeping only the last key sent
      (the coordinator's rulings of 2026-10-26, for the owner's review).
    - Plan bullets made stale: Sync engine "Index" (.48214), "Sealed peers" (.48654), "Nothing
      stalls on one file" (.122706, ordering by supersedes), "Concurrent versions are kept, and
      nothing rolls back" (.140303) and Folder features "Index growth" (.55484, the horizon and the
      snapshot rule).
    - The keys crate's choices (the author's, for review): the verifier takes the signature label
      from the record type the body declares, and signing refuses a body of another type;
      `SetDigest::leaf` gives the digest of the set, sorting and deduplicating hashes given out of
      order; and the gear table is kept like key material, zeroized on drop and in the compile-time
      guard.
  - Dependencies: none new.
  - Reviewed 2026-10-25 to 2026-10-26; every finding fixed, every reviewer clean. Spec: R1
    ae9dc383f7e161385, R2 a281dc7dff3a4e55b, security afc014fc508deffae (16 fixups, clean on
    155511d). Keys code: R1 a1c31b0383a318706, R2 a6324b4a6eb8a9464, security ae88535b041666d4f.
    Authors ad9009b3b0a0d5112 (spec) and af36a5e76af7d9dbc (keys); the merge agent wrote this line.
- cargo-vet 0.10.3, and the review's last findings (TM-8). The owner's rule takes a release at once
  when it fixes a critical or high vulnerability (the owner's messages of 2026-10-25, quoted in the
  project's CLAUDE.md: "or that has critical vulnerabilities fixed." and, the same day, ""Critical
  or high vulnerabilities" works for me."); the wording is now exactly that in `ci.yml`,
  `CONTRIBUTING.md`, `.github/dependabot.yml` and here. cargo-vet moves from 0.10.2 to 0.10.3
  (crates.io, 2026-10-22), under 7 days old: `cargo audit --file` on each release's published
  `Cargo.lock` finds 13 vulnerabilities in 0.10.2's, among them RUSTSEC-2024-0336 (rustls 0.20.6,
  7.5, high) and RUSTSEC-2023-0052 (webpki 0.22.0, 7.5, high), and RUSTSEC-2026-0067 and
  RUSTSEC-2026-0068 (tar 0.4.38, 5.1, medium), and none in 0.10.3's (five warnings: unmaintained
  crates, and bumpalo and tokio unsound). `CARGO_VET` and `ci.yml`'s install line say 0.10.3; with
  it, `cargo vet --locked` passes ("Vetting Succeeded (16 fully audited, 55 exempted)") and `cargo
  vet fmt` leaves `supply-chain/` unchanged. cargo-nextest 0.9.149 still waits for its 7 days: its
  fix concerns only the CA list of `cargo nextest self update`.
  - `ci/pins.env` can set only its own keys (security N1): the new `ci/check-pins.sh` lists them
    and refuses any line but a comment, a blank or `KEY=value` with a listed key, set once, and a
    plain value, so sourcing the file can never set `PATH`, `HOME`, `IFS`, `LC_ALL`, a `CARGO_` or
    `RUSTUP_` setting, or run anything. `gate.sh`, `ci/toolchains.sh`, `ci/gitleaks-install.sh`
    and `bootstrap.sh` run it before sourcing the file, in place of the pattern each had;
    `ci/test-check-pins.sh` has 25 cases (the real file, and `PATH`, `HOME`, `IFS`, `LC_ALL`,
    `CARGO_HOME`, `RUSTUP_TOOLCHAIN`, an unknown key and a key set twice among the refused), run by
    `gate.sh` and CI's `ci-scripts` job; eight of them fail against the pattern before it.
  - `ci/pinned-actions.sh` refuses an alias as a key (security N2), `- *k : ...` where the anchor
    holds `uses`, in block and flow style; 50 cases, the two new ones failing against the script
    before it, and an alias as a value and a cron schedule's stars still pass.
  - `fuzz/Cargo.lock` (security N3, quality NIT 3): `gate.sh` and `nightly.yml`'s audit job run
    `cargo audit --file fuzz/Cargo.lock`, and `.github/dependabot.yml` gains a cargo entry for
    `/fuzz` with the same 7-day cooldown. cargo-deny and cargo-vet still read the root workspace
    only; `CONTRIBUTING.md`'s residuals say so.
  - `ci.yml`'s header says the versions are written once, in core, in `ci/pins.env`, with site's
    zola the exception; `CONTRIBUTING.md` says which tools `bootstrap.sh` installs that the gate
    does not check here (cargo-auditable, cargo-cyclonedx, cargo-semver-checks), and that gitleaks,
    which it does not install, only draws a warning; core says "the project's CLAUDE.md"; and
    `gate.sh`'s header is rewrapped.
  - On the dev machine: cargo-vet 0.10.3 installed from crates.io with `cargo install --locked`.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security) over three rounds; every finding fixed and confirmed clean on
    5753ddd. Author ac59cb154860b67dc; the merge agent wrote this line.
- The pin-all series brought under the owner's "Stay current" rule of 2026-10-25, and its reviews'
  findings fixed (TM-8, TM-29). The owner: "We'd like to always use the latest version for tooling,
  libraries, CI, etc. Upgrade to anything that's been released for over 1 week (avoiding supply
  chain attacks) or that has critical vulnerabilities fixed." and, the same day, ""Critical or high
  vulnerabilities" works for me." (the owner's messages of 2026-10-25, quoted in the project's
  CLAUDE.md), so a release that fixes a critical or high vulnerability is taken at once. Every pin
  is now the newest release that has been out for at least 7 days on 2026-10-25 (published on or
  before 2026-10-18T20:55Z), dates read with `gh api .../releases` and the crates.io API under a
  User-Agent with no personal data. Moved back, since the pinned release was younger: install-action
  `v2.87.31` (2026-10-23) to `v2.87.29` (`8cca0918f8471c33515202b73f56ab27f2bed283`, 2026-10-16), in
  core and in site; rust-cache `v2.9.3` (2026-10-20) to `v2.9.2`
  (`6323deb102c322ba6fcbdcafc7e3dddab59af2b6`, 2026-08-06, an annotated tag dereferenced); and
  codeql-action `v4.39.1` (2026-10-21) to `v4.39.0` (`6f2ac81f5cd81fe351a197ba0b00d91d03cd2aee`,
  2026-10-15, annotated) for `init`, `analyze` and `upload-sarif`, whose `action.yml` files differ
  between the two only in one input's description. None of the three younger releases fixes a
  vulnerability (their notes: tool-manifest updates; a cache-cleanup fix and a log level; a CodeQL
  bundle update). Unchanged, each the newest and old enough: checkout `v7.0.1` (2026-07-20),
  upload-artifact `v7.0.2` and download-artifact `v8.0.2` (2026-10-07), attest-build-provenance
  `v4.2.2` (2026-08-06), configure-pages `v6.0.0` (2026-03-25), upload-pages-artifact `v5.0.0`
  (2026-04-10), deploy-pages `v5.0.1` (2026-09-01), codecov-action `v7.1.1` (2026-09-17),
  scorecard-action `v2.5.0` (2026-10-12), rust-toolchain `v1` (its commit of 2026-10-16) and
  clusterfuzzlite `v1` (2023-08-09). The tools stay where they were, each the newest crates.io or
  GitHub release that is old enough: cargo-nextest 0.9.148 (2026-10-08), cargo-llvm-cov 0.9.1
  (2026-09-06), cargo-udeps 0.1.61 (2026-04-29), cargo-deny 0.20.2 (2026-07-09), cargo-audit 0.22.2
  (2026-06-05), cargo-machete 0.9.2 (2026-04-15), cargo-vet 0.10.2 (2026-01-13), cargo-mutants
  27.1.0 (2026-06-02), cargo-fuzz 0.13.2 (2026-06-09), cargo-careful 0.4.10 (2026-04-01),
  cargo-geiger 0.14.0 (2026-10-12), cargo-auditable 0.7.7 (2026-10-02), cargo-cyclonedx 0.5.9
  (2026-03-19), cargo-semver-checks 0.51.0 (2026-10-03), typos-cli 1.51.1 (2026-10-06), semgrep
  1.181.0 (2026-10-14), gitleaks 8.30.1 (2026-03-21), the Codecov CLI v11.3.1 (2026-07-09) and zola
  0.23.6 (2026-09-12). Three younger releases were read and passed over: cargo-nextest 0.9.149
  (2026-10-20), whose security fix is in `cargo nextest self update` alone, which nothing here runs,
  with no advisory published; cargo-vet 0.10.3 (2026-10-22), wrongly passed over here as naming no
  severity, and taken at once by the entry above, since 0.10.2's published lockfile has two High
  advisories; and semgrep 1.182.0 (2026-10-20), features only. Rust: stable 1.99.1 (released
  2026-10-15; the security review's S1) and nightly-2026-10-18 (rustc 1.101.0-nightly, 8006091eb
  2026-10-17), the newest dated nightly at least 7 days old, whose manifest has miri and rust-src.
  On the dev machine, with that nightly and both components installed, cargo-udeps passes,
  `cargo fuzz build` builds all 17 targets, a 5-second `cargo fuzz run frame_decode` runs clean,
  `cargo careful test --workspace` passes and `cargo miri --version` answers.
  - One source of truth (quality SF2, as ruled): the new `ci/pins.env` holds every tool and
    toolchain version as `KEY=value` (`RUST_STABLE`, `RUST_NIGHTLY`, a key per cargo tool, `TYPOS`,
    `SEMGREP` and `SEMGREP_IMAGE_DIGEST`, `GITLEAKS` and `GITLEAKS_LINUX_X64_SHA256`,
    `CODECOV_CLI`). `gate.sh`, `ci/toolchains.sh`, `ci/gitleaks-install.sh` and `bootstrap.sh`
    source it, each refusing first any line that is not a comment or `KEY=value` (so it cannot run a
    command), and `ci/gitleaks.sh` reads its `GITLEAKS` for the warning it gives when the installed
    gitleaks is another. `gate.sh` checks each workflow copy against it: `need_tool` for every cargo
    tool and typos (the installed version and the workflows' install lines), `need_installs` for
    cargo-auditable and cargo-cyclonedx in `release.yml`, and `need_line` for the `cargo-geiger`
    line of `ci/geiger-baseline.txt`, the semgrep image and the Codecov CLI version in `ci.yml`.
    Comments name keys, not versions: the workflows', `gate.sh`'s, `ci/gitleaks-install.sh`'s and
    the geiger baseline's header, and `ci/test-geiger.sh`'s and `ci/test-pinned-actions.sh`'s
    fixtures use versions no tool has (9.8.7, v1.2.3), so that `git grep -n -F <old version>` finds
    only the copies and the CHANGELOG (and text about other software). `CONTRIBUTING.md` ("Pins and
    the weekly refresh") states the procedure once: edit `pins.env`, edit the workflow copies
    `gate.sh` names, then grep until only the CHANGELOG matches.
  - Toolchain coverage (quality SF3, security N3): the check moves from `gate.sh` into
    `ci/toolchains.sh`, run by `gate.sh` before its first step and by CI's `ci-scripts` job, with
    26 cases in `ci/test-toolchains.sh`. Besides the names, it now fails a job whose `run:` steps
    call cargo, rustc or rustup, or a `ci/` script that does, with no `RUSTUP_TOOLCHAIN` for the job
    or the workflow. CodeQL's Rust extractor honours no `RUSTUP_TOOLCHAIN` of ours: it sets its own
    (`get_extra_env` in `rust/extractor/src/config.rs` of github/codeql, to `FIXED_RUST_TOOLCHAIN`,
    1.98.1 in `codeql-cli/v2.27.2`, the bundle that codeql-action `v4.39.0`'s `defaults.json`
    names), so `codeql.yml` sets none and its toolchain moves only with the codeql-action pin; and
    ClusterFuzzLite builds in its own image. The pinning claims in `ci.yml`'s header and
    `CONTRIBUTING.md` say so.
  - `ci/pinned-actions.sh` (security N1) refuses any line that writes a `uses` key in a form it
    does not read: a space before the colon, a quoted key, a key with an escape, a flow mapping, an
    explicit `?` key, an anchored or tagged key; and it refuses local actions (`./...`). Its error
    names the form wanted, the `gh api` command that finds a tag's commit, and where the rule is.
    `ci/test-pinned-actions.sh` has 46 cases, each named for its result; 15 of them fail against
    the script before this change. Remaining limits, in its header: it reads lines, so `uses`-like
    text in a script or a trailing comment is refused too, and a value on the next line is
    refused.
  - typos (security N2) is installed by install-action as `typos@1.51.1` with `fallback: none`,
    which checks the archive's SHA-256 (the manifest's
    `93c301fd4120ff076e2cc2a6d6a61cab4a4bdb81899287c0938b452e56d1f454` for x86_64 musl equals the
    GitHub release asset's digest), then `run: typos`; `crate-ci/typos`, which downloaded its
    release unchecked, is gone, and `gate.sh` checks typos with `need_tool typos-cli`. The semgrep
    image (security N4) is pulled by digest,
    `semgrep/semgrep:1.181.0@sha256:81474464c1f07483ba0682a44787fd93c91397419762a04abe2bafaae396304b`
    (Docker Hub's API and the registry's `Docker-Content-Digest` agree; the tag was last pushed on
    2026-10-14).
  - `installs()` reads install-action's aliases, `nextest` and `typos`, as cargo-nextest and
    typos-cli, so a workflow that spells one that way, or uses `taiki-e/install-action@nextest`,
    fails the gate (correctness NIT 1); `need_tool` reads typos's version from `typos --version`.
  - `fuzz/Cargo.lock` is committed: 58 packages, made from the root lockfile so that the crates the
    two share keep its versions, plus arbitrary 1.5.0 (2026-10-06), jobserver 0.1.35 (2026-07-06)
    and libfuzzer-sys 0.4.13 (2026-06-04). cargo-fuzz has no `--locked`, so `cargo fetch --locked
    --manifest-path fuzz/Cargo.toml` runs before the fuzz targets are listed and before each fuzz
    run in `nightly.yml`, in CI's `deps` job, and in `gate.sh`.
  - `.github/dependabot.yml` in core (cargo and github-actions), site and web: `cooldown:
    default-days: 7`. GitHub's Dependabot options reference: "The `cooldown` option is only
    available for _version_ updates, not _security_ updates."
  - `CONTRIBUTING.md`'s pins section is rewritten: the keys, the toolchains (an override holds per
    directory, so per worktree), which release qualifies, the one procedure for moving a pin, and
    the weekly refresh, which covers every `pins.env` key, cargo-geiger with its baseline, site's
    zola, the two actions with a single `v1` tag, and transitive crates with `cargo update` here
    and in `fuzz/` (quality SF1). The rule's pointers all lead to `ci.yml`'s header, and the
    comments say that Dependabot rewrites the tag comment when it moves the pin. `bootstrap.sh`
    (outside the repositories) sources `core/ci/pins.env`, installs every pinned tool,
    cargo-auditable, cargo-cyclonedx and cargo-semver-checks included, installs `RUST_STABLE` by
    name and sets it for `core/` when stable is another, and installs the dated nightly with miri
    and rust-src.
  - Residuals, as `CONTRIBUTING.md` lists them: the container images that pinned actions name by
    tag (scorecard-action's on ghcr.io, ClusterFuzzLite's on gcr.io); the toolchains that actions
    choose for themselves (CodeQL's extractor, ClusterFuzzLite's image); GitHub's runner images;
    and the line-based reading of `ci/pinned-actions.sh` and `ci/toolchains.sh`, whose headers
    list what they cannot see. `fuzz/` is a workspace of its own, so cargo-deny, cargo-vet and
    Dependabot do not read its lockfile; the weekly refresh updates it.
  - Tests that fail without the change: 15 of `ci/test-pinned-actions.sh`'s cases against the
    script before it; `ci/toolchains.sh` on the workflows before it (`value 1.99.0`, and the steps
    and jobs on it); and the gate's new copy checks against the workflows before it (`ci.yml`
    installed typos through `crate-ci/typos`, and its semgrep image had no digest).
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security) over three rounds; every finding fixed and confirmed clean on
    5753ddd. Author ac59cb154860b67dc; the merge agent wrote this line.
- The Rust toolchain pinned in CI: 1.99.0, and nightly-2026-10-14 for the jobs that need nightly
  (the entry above moves them to 1.99.1 and nightly-2026-10-18 and gives the check a script of its
  own), on the coordinator's ruling of 2026-10-25 that the owner's "CI tools - pin." covers the
  toolchain (TM-8, TM-29). Until now each `dtolnay/rust-toolchain` step installed the day's stable
  or nightly, and a release tag built with whatever stable was current. The 16 steps now name
  `toolchain: 1.99.0` (12) or `toolchain: nightly-2026-10-14` (4: `ci.yml`'s `udeps`,
  `nightly.yml`'s `fuzz`, `careful` and `miri`). That alone would pin nothing: the action makes its
  toolchain rustup's default, and in the checkout `rust-toolchain.toml`'s `channel = "stable"`
  outranks the default (`rustup show active-toolchain` there: "stable-x86_64-unknown-linux-gnu
  (overridden by '.../rust-toolchain.toml')"), so every cargo command would still have run the
  runner's stable. So `ci.yml`, `nightly.yml`, `mutants.yml` and `release.yml` set
  `RUSTUP_TOOLCHAIN: 1.99.0` for the workflow, and the four nightly jobs set
  `RUSTUP_TOOLCHAIN: nightly-2026-10-14` for the job; `RUSTUP_TOOLCHAIN` outranks the file
  ("nightly-2026-10-14-x86_64-unknown-linux-gnu (overridden by environment variable
  RUSTUP_TOOLCHAIN)"). The components the file names come, as before, from each step's `components:`
  (rustfmt, clippy, llvm-tools-preview; rust-src and miri for the nightly jobs). The
  `cargo +nightly` commands name `+nightly-2026-10-14` (udeps, the fuzz run, careful, and the
  comment on reproducing a crash). `clusterfuzzlite.yml` builds in its own image and installs no
  toolchain. `rust-toolchain.toml` stays on `channel = "stable"`, as ruled, so that the dev machine
  needs no separately named toolchain: its stable is 1.99.0 (b940084d7 2026-09-28) and
  nightly-2026-10-14 (rustc 1.101.0-nightly, 822182db4 2026-10-13) is installed. With that nightly,
  `cargo +nightly-2026-10-14 udeps --workspace --all-targets` passes ("All deps seem to have been
  used."), `cargo fuzz build` builds all 17 targets, and a 5-second `cargo fuzz run frame_decode`
  runs clean. Its channel manifest lists `rust-src` and `miri-preview` (`miri`) as available for
  x86_64 Linux, which the `careful` and `miri` jobs install; neither job ran locally, since the dev
  machine's copy of that nightly lacks both components and adding them downloads them. `gate.sh`
  names the two (`rust_stable`, `rust_nightly`) and stops unless `rustc --version` in the checkout
  is 1.99.0, printing `rustup update stable` for an older stable and, for a newer one, moving the
  pin or `rustup toolchain install 1.99.0 ...` with `rustup override set 1.99.0`, and unless
  `rustup toolchain list` has the dated nightly; `RUSTUP_AUTO_INSTALL=0` keeps the check from
  downloading. A new `toolchains` function reads each workflow: every `toolchain:`, every
  `RUSTUP_TOOLCHAIN` and every `+<toolchain>` after cargo, rustc or rustup must be one of the two,
  and each rust-toolchain step must install the `RUSTUP_TOOLCHAIN` its job runs with, the job's or
  else the workflow's. The gate's udeps step runs `cargo +nightly-2026-10-14 udeps`. `bootstrap.sh`
  (outside the repositories) installs the dated nightly with miri and rust-src, builds cargo-fuzz
  and cargo-udeps with it, and says when stable is not 1.99.0. `CONTRIBUTING.md` names both
  toolchains and adds them to the weekly hand check: a bump is one reviewed change to `gate.sh`'s
  two lines and every workflow, with `bootstrap.sh` and `CONTRIBUTING.md`. The Rust toolchain is no
  longer a residual in `ci.yml`'s header, `release.yml`, `CONTRIBUTING.md` or the entry below. Tests
  that fail without the change: on the entry below's workflows the new check stops the gate at
  `ci.yml` (`value stable`), and on `main`'s with `value nightly` and a line per job such as
  `job fmt - -`; on copies of the new ones, by hand, a step on `stable` or `nightly`, a workflow
  without `RUSTUP_TOOLCHAIN`, a nightly job without its own, a job whose `RUSTUP_TOOLCHAIN` differs
  from its step's, `cargo +nightly`, another version, a step with no `toolchain:`, a new workflow
  without the variable, and a gate that wants another stable or nightly each stop the gate and print
  what they found, while a commented-out `cargo +nightly` does not. The workflows parse as YAML.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security) over three rounds; every finding fixed and confirmed clean on
    5753ddd. Author ac59cb154860b67dc; the merge agent wrote this line.
- Every action in every workflow of core, site and web pinned by full commit SHA, GitHub's own
  included, and every tool CI installs pinned to an exact version, as the owner decided on
  2026-10-25 ("CI tools - pin."; the plan's decision "CI actions and tools pinned"), widening the
  rule that until now pinned only the jobs holding `id-token`, `attestations` or `contents` write
  (TM-8, TM-29). Each pin is followed by a comment naming the release tag on that commit, which
  Dependabot reads to move pin and comment together: each repository's `.github/dependabot.yml`
  already updates the `github-actions` ecosystem weekly and is unchanged. Each tag was read on
  2026-10-25 with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`, an annotated one dereferenced
  with `git/tags/<sha>`, and is the action's newest release in the major the workflow used; after
  the edit, every one of the 81 `uses:` lines (72 in core, 5 in site, 4 in web) was resolved again
  the same way and names its tag's commit. Where an action was on a major tag, the commit pinned is
  the one that tag named that day, so the same code runs as before, except for codeql-action's v4,
  site's install-action (moved from `v2.87.30` to `v2.87.31`) and the refs that were branches (the
  entry two above moves several of these pins back to the newest release at least 7 days old):
  - `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`), in every job (it was
    already pinned in `codecov` and `scorecard`).
  - `actions/upload-artifact` `cf430e030ddbb5b0abf93d22962f4752f3646cd9` (`v7.0.2`).
  - `actions/download-artifact` `9000827ccba6bdab643e8b6fd33ac0654aef8333` (`v8.0.2`),
    `actions/attest-build-provenance` `4d101475d8b20a2381f78447822ac1eab6504dd8` (`v4.2.2`),
    `codecov/codecov-action` `303a32d7a59b442fa8d48b6a1cc6825c09c847a5` (`v7.1.1`) and
    `ossf/scorecard-action` `fa7117db83c52d787ae5a89f350999701505d78e` (`v2.5.0`): already pinned,
    still the newest in their majors, unchanged.
  - `github/codeql-action` `9b3254085494b55a0f7c4c2b3d2d52cc712ce370` (`v4.39.1`): `upload-sarif`
    unchanged; `init` and `analyze` in `codeql.yml` move from `v3` to `v4`, the plan's follow-up,
    since v3 is deprecated in December 2026 (codeql-action's changelog). Their `action.yml` at `v3`
    (`v3.39.1`, `4bfa242aa49c5f7c6770b98670d354a7dfac05f8`) and at `v4.39.1` differ only in
    `runs.using`, `node20` to `node24`, so `languages` and `queries` mean what they did.
  - `dtolnay/rust-toolchain` `683b588c487a69d01f6c6ddf40f036ff682cc2c8` (`v1`, its only tag, on
    master's head; already pinned in `release.yml`), in all 16 steps that install Rust. The
    `@stable` and `@nightly` refs were branches, each master's head plus a default for `toolchain`
    (`gh api repos/dtolnay/rust-toolchain/compare/<v1>...stable`), so every step now names its
    `toolchain:`.
  - `Swatinem/rust-cache` `d1527c8f67ef9af357290475d4af4b0fab8f12e0` (`v2.9.3`).
  - `taiki-e/install-action` `1e29709c0ec63babbe8f266397a465f29a825f91` (`v2.87.31`), in every
    step; site's `pages.yml` bumped from `v2.87.30` (`a4d3f3f761dcd95cce1b72cb61cb6d1963438177`).
    The `@nextest` and `@cargo-udeps` refs were branches that install the newest release; those
    steps now pass the tool and version.
  - `crate-ci/typos` `7f9d0819ca1c008ade73f4b41fa9d258d48f605b` (`v1.51.1`), was `@master`.
  - `google/clusterfuzzlite` `884713a6c30a92e5e8544c39945cd7cb630abcd1` (`v1`, its only tag; it
    publishes no releases), both actions.
  - `actions/configure-pages` `45bfe0192ca1faeb007ade9deae92b16b8254a0d` (`v6.0.0`),
    `actions/upload-pages-artifact` `fc324d3547104276b827a68afc52ff2a11cc49c9` (`v5.0.0`) and
    `actions/deploy-pages` `368f82528645a54fb793d4d04e342629a3f51346` (`v5.0.1`), in site's and
    web's `pages.yml`, in their own commits.

  The tools that floated are pinned to the dev machine's versions (`--version`, 2026-10-25), each
  in install-action's manifest at the pinned commit for every runner it runs on, with `fallback:
  none`: cargo-nextest 0.9.148 (`ci.yml`'s `test` and `coverage` jobs; the manifest's newest is
  0.9.149), cargo-llvm-cov 0.9.1 and cargo-udeps 0.1.61 (both the newest), and typos 1.51.1 (the
  newest), which the `crate-ci/typos` release commit names: its `action/entrypoint.sh` sets
  `VERSION=1.51.1` and downloads that release from GitHub, with no checksum (a residual).
  `gate.sh`'s `need_tool` now checks cargo-nextest, cargo-llvm-cov and cargo-udeps like the other
  seven, against `ci.yml`'s install lines, and reads the first X.Y.Z on the first line of
  `--version` instead of the last word, which for cargo-nextest is a date (`cargo-nextest 0.9.148
  (cd1d6d546 2026-10-07)`). A new check stops the gate unless `typos --version` is `typos-cli
  1.51.1` and `ci.yml` runs typos as exactly one step `uses: crate-ci/typos@<40 hex digits> #
  v1.51.1`. `bootstrap.sh` (outside the repositories) installs the four at those versions. The Rust
  toolchain itself is pinned by the entry above. The rule is stated once in full in `ci.yml`'s
  header (the `codecov` job's paragraph, which said "pinning every action is a pending decision",
  is gone), and `release.yml`,
  `scorecard.yml`, `codeql.yml` and site's and web's `pages.yml` point to it. New
  `ci/pinned-actions.sh` checks the rule's form in a workflow directory: each `uses:` names a full
  40-digit lowercase SHA with a `# v<version>` comment (`v1`, `v2.9` or `v7.0.1`); a local action,
  or a Docker image by `sha256:` digest, also passes; it fails closed on a missing or empty
  directory or an unreadable file. Whether the tag names that commit needs the network, so the
  reviewers of a change that moves a pin check it. `ci/test-pinned-actions.sh` has 30 cases, and
  `gate.sh` and a new `pinned-actions` job in `ci.yml` run both; site and web have no gate, so
  `core/ci/pinned-actions.sh <repo>/.github/workflows` checks them. `CONTRIBUTING.md` now lists the
  new tool pins and the hand checks of the weekly Dependabot review: the ten cargo tools, the two
  release tools, site's zola, the Codecov CLI, and the `dtolnay/rust-toolchain` and
  `google/clusterfuzzlite` commits, whose single `v1` tag gives Dependabot no newer release; and how
  a Dependabot bump of `crate-ci/typos` moves `gate.sh`'s typos version with it. Residuals: the
  container images that pinned actions name by tag (scorecard-action's
  on ghcr.io, ClusterFuzzLite's on gcr.io) and `ci.yml`'s `semgrep/semgrep:1.181.0`, a version tag,
  not a digest. Tests that fail without the change: `ci/pinned-actions.sh` on `main`'s workflows
  exits 1 and lists 61 unpinned `uses:` lines in core, 4 in site and 4 in web; `gate.sh`'s new
  `need_tool` lines fail against `main`'s `ci.yml` (`taiki-e/install-action@nextest`,
  `cargo-llvm-cov,nextest`, `taiki-e/install-action@cargo-udeps`), and its typos check against
  `crate-ci/typos@master`; and with the old version read, the `need_tool` for cargo-nextest would
  have read `2026-10-07)`. The workflows were parsed as YAML; where a step runs other code than
  before, its `with:` inputs were checked against the `action.yml` at the pinned commit
  (codeql-action's `init` and `analyze`, rust-toolchain, install-action and typos), and a script
  over the parsed files confirmed that every rust-toolchain step names a toolchain and every
  install-action step gives each tool a version and `fallback: none`; actionlint is not installed.
  They run on the first push after the merge (CI, CodeQL; Pages in site and web) and at the next
  scheduled runs.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security) over three rounds; every finding fixed and confirmed clean on
    5753ddd. Author ac59cb154860b67dc; the merge agent wrote this line.
- The index checks every stored record again when a folder opens (the owner's decision of
  2026-10-25, option A of the phase 1 store question; the plan's decision "Index check at open").
  `Index::open` gives each record that `Store::load` returns the checks a record from a peer gets
  before it is stored, through the same functions: step 1 against the folder (`Record::parse`, which
  the connection's `Record::from_bytes` calls; the suite and folder ID included) and the signature
  (`Record::verify`, which `judge` calls: Ed25519 `verify_strict` under the folder's verification
  key), at every tier, a sealed holder's included. The signatures are verified on
  `std::thread::available_parallelism` threads: the parsed records are split into one contiguous
  slice per thread under `std::thread::scope` with `Builder::spawn_scoped`, each thread borrowing
  its slice (nothing is cloned), the calling thread taking the first, and the verdicts joined in
  input order, so the result is the same on any number of threads; a slice whose thread cannot be
  spawned (`wasm32-unknown-unknown` has none) is verified on the calling thread, as everything is
  when parallelism is 1, and the same fallback takes a slice whose thread panicked, though
  verification has no panic path (`crates/index/src/verify.rs`). The open blocks its thread for the
  whole check. A record that fails is dropped: nothing of it is applied, counted in a cursor or
  digest, or served. Since a writer's records are held contiguously from `seq` 1, a record that
  passes but lies above a `seq` at which its writer has no stored record that passes is set aside:
  kept in memory, not held, and landed, without a second append, as soon as a record at that `seq`
  lands, from a peer or written here, so once every gap below it is filled (`Outcome::landed` names
  them; they count as newly accepted and are pushed to every connection where the folder is open,
  the one the filling record came in on included), each at one digest step; so the index stays what
  a reopen of the store gives, and this device, when its own record is the one missing, reuses only
  that `seq`. The other records that pass are replayed exactly as before (canonical order, one
  digest step each, seals opened again), so a store of genuine records opens to the index that
  accepting them builds. A dropped or missing genuine record comes back by normal index sync because
  the cursors and digests are rebuilt from the records held: one missing at the top of a writer's
  sequence leaves the cursor below it, so a responder serves it by case (a), (b) or (c), and a
  concurrent version missing at or below the cursor makes this device's digest differ from that of
  every peer that holds it, so the comparison resends the writer in full (case (c) and the marks).
  `Store::append` of a record whose hash the store holds keeps the envelope given in place of the
  one it had, so a good copy that arrives replaces one whose signature bytes changed at rest, and
  the next open is clean; `MemoryStore` already did. API: `Index::open` returns `Result<(Index<S>,
  OpenReport), OpenError>`; the new `OpenReport`, `#[non_exhaustive]`, has `dropped` (record hashes
  of the bodies as stored, ascending, each once; a failing copy beside a passing copy of the same
  hash is dropped without being listed) and `set_aside` (record hashes in canonical order) and
  `is_clean()` (nothing dropped or set aside); `Outcome` gains `landed`, its `fault`, `waits`,
  `own_ahead` and `rows()` describe the record passed in alone (each landed record's state shows
  through `Index::kept` and `Index::is_waiting`), and `own_ahead` is also set when this device's own
  records land above a record of its own, so that the informational issue of §4.5 is raised on that
  path; `OpenError::Unreadable` and `OpenError::Gap` are removed, since a record that fails step 1
  is now dropped and a gap sets records aside, which leaves `OpenError::Store`; the crate-private
  `Index::open_with_threads` takes the thread count, for tests. No new dependency and no unsafe
  code. Docs: `store.rs` ("The store is checked when the index opens", and the `append` contract),
  `lib.rs`, `index.rs`, the README's index row, and `rules.rs` in the protocol crate, whose module
  doc now says that `Cause` names every §5 row but the two about this device's own index store.
  - Spec changes in this commit: `threat-model.md` TM-9 (the index store is trusted to keep records,
    not for their authenticity; every record is verified at open, a failure dropped and reported,
    the records above a gap set aside and landed when it fills, cursors and digests rebuilt from the
    records held, so index sync fetches the rest again; the measured cost with its caveats; the
    keyed checksum as the fallback only; the key store stays trusted; the engine's Checking state
    and issue marked "when the engine lands"), §3.12 (the index store is out of scope only for what
    it keeps: it can lose or withhold records, not forge them, with the residuals: a record no peer
    holds stays missing and the records above it, of any writer, stay set aside and reported at
    every open; withholding this device's own records makes it reuse their sequence numbers, as
    after a restored backup, `protocol.md` §4.5; records only this device held are lost), TM-10 (the
    stored-record case involves no connection), TM-17 (a cursor falls only when the device's own
    store loses or corrupts records at rest) and TM-22 (the check at open is no peer's to trigger, a
    store failure's resume does not reopen the index, and a write holder that floods records
    lengthens every later open by one verification per record); `protocol.md` introduction (the
    stored-record case), §4.4 (the rebuild checks first and sets aside above a gap; step 4's note on
    the flood cost and the store-failure resume; "Rollback": a lost record leaves the ones above it
    set aside; a new paragraph "Opening a folder": dropped and set-aside records, landing, why sync
    refetches, same-hash replacement, the stated residuals, and for the engine when it lands:
    Checking in its own folder state, the open off any async executor, one issue with the counts and
    at most 16 hashes (a fixed engine constant), a store where nothing passes (an empty index, no
    record set aside and some dropped) treated as misconfigured and never scanned into an empty
    index, a fresh store after re-keying, and a phase 1 store that drops and reports undecodable
    bytes, `Store::load` needing a way to report them), §4.5 "Pushes" (landed records count as newly
    accepted and are pushed to every connection where the folder is open, the one the filling record
    came in on included) and "Durability before transmission" (own records that opening dropped or
    set aside move the counter when they come back) and §5 (the "nothing is silently skipped"
    paragraph names the two store rows that involve no connection, and a new row, "Stored record
    fails its check" when the folder opens, which covers a record above a gap too). The phase 1 open
    question is gone from TM-9, §3.12 and the crate docs, which record the decision.
  - Measured (scratch release build, not committed): 100 000 records of 100 writers, on an Intel
    Core i5-1145G7 laptop processor with 4 cores and 8 threads (`available_parallelism` 8), three
    runs each: open on 1 thread 5.6 to 6.1 s, of which the checks 4.8 to 5.6 s; on 8 threads 2.5 to
    3.3 s, of which the checks 1.83 to 1.86 s; open before this change, without the checks, 0.52 to
    0.79 s. The machine was shared with other builds and its clock moved between 1.3 and 2.5 GHz, so
    the figures are ranges; the checks gain about 2.7 times on 8 threads, which 4 physical cores
    bound. Tests do not depend on time.
  - Tests (`crates/index/src/tests/open.rs`, new): a store with one record whose signature and one
    whose body (in `sealed`, so it still parses) changed by one bit opens dropping exactly those,
    setting aside the record above the gap, and equals the index accepting the rest builds, at one
    digest step per record held; read and sealed holders report the same; a record of another folder
    (failing step 1) and this folder's record signed by another folder's key are dropped; a bad copy
    beside a good one drops nothing, and a bad one loaded twice is named once; a dropped record
    arriving later by `accept` is `Next`, lands the record set aside above it at one step and
    without a second append, and a body changed under a new hash is reported again at the next open;
    a good copy arriving later replaces the bad one in the store, so the next open is clean; a
    record that another write holder signs at the gap lands the three records above it, which a push
    had found to be a gap, at one step each, with the outcome's flags the filler's and each landed
    record applied and not waiting, and the index equals a reopen's; this device writing at its lost
    `seq` lands the record above it, setting `own_ahead` and the own-sequence-ahead row, and writes
    next at `seq` 4, not 3, and equals a reopen's; index sync through real requests and pages brings
    back what was dropped or set aside; a dropped concurrent version is found by the digest; a
    dropped record of this device lowers its next `seq` until it returns ahead of the counter and
    lands the one above; 1 thread and 0, 2, 3, 4, 7, 47, 48, 64 and 1 000 threads, and `open`
    itself, give the same index, report and next `seq` on 48 records with concurrent versions,
    waiting and opaque records and corruption; an empty store opens clean on any thread count.
    Property test (`properties.rs`): over random histories, a store with random records changed at
    rest in the signature or the body opens to exactly the index accepting the genuine ones builds,
    with exactly the changed ones dropped and the right ones set aside, on 1 thread and on 2 to 8
    alike, and clean when none changed; when the originals of the changed records then come back,
    every record set aside lands and the index, and a reopen of its store, equal the index accepting
    every record builds, the reopen naming only the bodies changed under new hashes. `behaviour.rs`:
    `opening_refuses_a_corrupt_store_and_tolerates_repeats` becomes
    `opening_sets_aside_a_gap_drops_a_foreign_record_and_tolerates_repeats` (its gap and
    another-folder cases now open and report instead of failing; its repeats case is unchanged), the
    errors test loses the two removed variants, and the memory-store test shows a copy under the
    same hash replacing the envelope kept. The test snapshot now includes the records set aside, and
    every other open in the tests goes through `kit::reopen`, which asserts a clean report, so the
    existing reopen, dedup and bounded-work tests hold as before. With the signature check bypassed,
    thirteen of the open and property tests fail; with set-aside records never landed, six fail;
    without `own_ahead` set for a landing of this device's own records, one fails.
  - Decisions for the plan: a record that fails step 1 at open is dropped like one whose signature
    fails, not an error; a writer's records above a gap are set aside and reported apart from the
    dropped ones, kept in memory and landed when a record at the gap lands, and a gap, whether a
    dropped record left it or the store lost a record, no longer fails the open, so one corrupt
    record cannot make a folder unopenable; the report is returned beside the index rather than kept
    in it, and `Outcome::landed` names the records a landing brought in, which count as newly
    accepted and are pushed to every connection where the folder is open, the one the filling record
    came in on included; the engine's issue names at most 16 record hashes; a record is named by the
    hash of its body as stored, and a failing copy beside a passing one is not named; a store keeps
    the envelope appended last under a hash; a record changed at rest under a new hash stays in the
    store (no store removes a record, TM-17) and is reported at every open until phase 1's store or
    `doctor` repairs it; a record of this device's own that opening dropped lowers its next `seq` to
    that one `seq`, a write there makes a concurrent version as after a restored backup, and the
    records set aside above it land with that write; a cursor can fall across a restart only through
    this device's own store at rest; a phase 1 store that keeps bytes drops and reports bytes that
    no longer decode, never failing the load or losing them silently; when nothing in a store passes
    the engine treats the folder as misconfigured, and re-keying starts a fresh store; verification
    spawns its threads for each open, with no pool and no minimum slice.
  - Reviewed 2026-10-25 by a913a68c8b3102a14 (correctness), a9f55faa34f1b4904 (quality) and
    aac254dea94bea21a (security); every finding fixed and confirmed clean (correctness confirmed
    the last round, 9f28260). Author ad8aff4742d87ddf7; the merge agent wrote this line.
- The browser client's domain is licketysync.app instead of licketysync.dev (owner's decision of
  2026-10-25: "Switch to licketysync.app for the browser client. Both licketysync.app and
  licketysync.com have been verified for GitHub Pages."). The invite link people click starts with
  the client's domain, and .app reads as an app where .dev reads as a developer or test site; both
  top-level domains are HSTS-preloaded. The documentation site stays on licketysync.com, a separate
  registrable domain (TM-18). A join link is now `https://licketysync.app/join#k=...`: `LINK_PREFIX`
  in `crates/keys/src/keystring.rs` with its doc comments and tests; `spec/keys.md` section 6.3,
  which now also says that a link beginning any other way is refused; and the client's host in
  `spec/threat-model.md`'s parties table, section 3.8 and TM-18, which now names licketysync.com as
  the documentation site's separate domain, says that a link that does not begin with
  `https://licketysync.app/join#` is refused, and counts the link parser in `keys` among what
  enforces it. A link starting `https://licketysync.dev/join#` is refused with `LinkError::Prefix`,
  like one on any foreign host: nothing has been released, so no such link needs honouring and no
  compatibility is kept. `crates/keys/tests/vectors/link.json` was regenerated with
  `LICKETYSYNC_REGENERATE_VECTORS=1 cargo test -p licketysync-keys vector_`; it is the only vector
  file that changed, and its three links differ from the old ones only in the host (key string,
  addresses and certificate hash byte for byte the same). The four `link_parse` fuzz seeds carry the
  new host: three still reach past the prefix, and `link-02`, the key string in the query, stays a
  near miss that the prefix check refuses. `ci/no-hostnames.sh` skipped licketysync.com and
  licketysync.dev wherever a string literal under `crates/` named them, so any URL on either, such
  as an update check, a relay or telemetry, would have passed CI unnoticed (TM-31). It now exempts
  only the join-link prefix: it removes the exact text `https://licketysync.app/join#` and checks
  the rest of the string, so a URL that begins with it passes, and the reviewers confirm that the
  binaries, which parse and write join links, never request it. The query form
  `https://licketysync.app/join?` is not exempt: the two tests that show a key string in the query
  refused (`link_rejections` in `keystring.rs` and `vector_link` in `test_vectors.rs`) build it as
  `LINK_PREFIX.replace('#', "?")`, and regenerating the vectors leaves `link.json` byte for byte as
  above. licketysync.com is no longer exempt (nothing under `crates/` names it outside comments),
  and any other host on either own domain goes through `spec/allowed-hosts.txt` like any other;
  TM-31 and the list's header say so in one sentence each, and the list stays empty. The check also
  fails closed now: its pipelines ended in `|| true`, so a failing `sed`, or a `grep -r` over a
  missing `crates/`, printed "no-hostnames: ok"; a wrapper now lets only grep's no-match status
  through, and any other failure fails the check. `ci/test-no-hostnames.sh` has 40 cases: the prefix
  passes; flagged are its query form, text after the prefix that names a host, a stray host beside
  it, `/join` with neither `#` nor `?`, another path (`/latest.json`), another scheme
  (`wss://licketysync.app/relay`), a port (`:8443`), the documentation domain, a subdomain, the
  client domain as the first labels of another host, a look-alike and licketysync.dev; an own-domain
  host on the list passes; and a missing `crates/` directory and a `sed` that fails (a stand-in on
  `PATH` that exits 2) fail closed. Five of them fail against the script on `main`. The web and site
  repositories' READMEs say licketysync.app, and that both sites are published with GitHub Pages at
  their own domains, in their own commits. Test that fails without the change:
  `keystring::tests::tm_18_links_on_other_domains_are_refused`, which pins `LINK_PREFIX` and checks
  that links on licketysync.dev, licketysync.com and licketysync.app.example are refused, as a link
  and as a key file; with the old prefix it fails on the pin, and the licketysync.dev link would
  parse. Decisions for the plan:
  - The browser client's domain is licketysync.app; licketysync.dev is no longer used.
  - The link format is
    `https://licketysync.app/join#k=<key_string>[&a=<multiaddr>]...[&c=<base64url(cert_hash)>]`.
  - Links on licketysync.dev are refused with no compatibility window, since nothing was released.
  - TM-18 now also requires the link parser to refuse a link that does not begin with
    `https://licketysync.app/join#`.
  - The CI host check exempts only the join-link prefix; any other host on the project's own domains
    needs its line in `spec/allowed-hosts.txt`.

  Reviewed 2026-10-25 by a9e5f6dcb73b9d83a (correctness), a9486e108d11818de (quality) and
  a0a836decf4c85d57 (security); every finding fixed and confirmed clean on c1cd489. Author
  abcfb023a8c1eeefd; the merge agent wrote this line.
- `scorecard.yml`'s actions pinned by commit, the coordinator's ruling on the review of this series
  (TM-8): its `scorecard` job holds `id-token: write` (and `security-events: write`), so the pinning
  rule `release.yml` and `ci.yml` state covers it, and every job in the repository that holds
  `id-token`, `attestations` or `contents` write now pins every action it uses by commit
  (`release.yml`, `ci.yml`, `scorecard.yml`, each stating the rule). The pins (each tag read with
  `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` on 2026-10-25, an annotated one dereferenced with
  `git/tags/<sha>`): `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`, as in
  `ci.yml`'s `codecov` job), `ossf/scorecard-action` `fa7117db83c52d787ae5a89f350999701505d78e`
  (`v2.5.0`, the latest release; an annotated tag) and `github/codeql-action/upload-sarif`
  `9b3254085494b55a0f7c4c2b3d2d52cc712ce370` (`v4.39.1`, the newest v4 release, of 2026-10-21;
  `v4.39.1` and `v4` are annotated tags that both dereference to it). upload-sarif moves from v3 to
  v4: codeql-action's changelog says v3 will be deprecated in December 2026, and `upload-sarif`'s
  `action.yml` declares the same eight inputs with the same defaults at `v3` and at `v4.39.1`
  (`sarif_file` among them), only its runtime moving from Node 20 to Node 24. Scorecard's publishing
  rules approve a job's actions by name (its README, "Workflow Restrictions"), and Scorecard's own
  published workflow (`ossf/scorecard`, `scorecard-analysis.yml`) pins the same `checkout` and
  `scorecard-action` commits and `upload-sarif` v4 by commit, so the results should stay publishable
  (the job still has no `run:` step). The action runs the container image
  `docker://ghcr.io/ossf/scorecard-action:v2.5.0`, which its pinned commit names by tag; Scorecard
  approves actions by name, so the image cannot be pinned here (a residual). Not changed:
  `codeql.yml`, whose job holds `security-events: write` and `contents: read` and so is outside the
  rule, still runs `github/codeql-action` v3 (`init`, `analyze`) by tag; moving it to v4 before
  December 2026 is a follow-up. The workflow runs weekly and on demand, so it was not run here; its
  next run, or one started by hand after the merge, is the test.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security); every finding fixed and confirmed clean on f4acfd1. Author
    ae9a81200e90b5ed4; the merge agent wrote this line.
- `rand` and `rand_xorshift` confined beneath `proptest`: the reviewers' follow-up to block `rand`
  from first-party code before phase 1, which the owner approved on 2026-10-25 ("Yes to all").
  `suites.md` section 3 counts a random source as cryptography, and section 3.2 says no first-party
  crate names or uses `rand`; first-party randomness is `getrandom` (section 4.3). Nothing enforced
  that for `rand` without its default features: a first-party crate could depend on it and draw keys
  or nonces from a generator it seeds itself (TM-5, TM-12). With its default features `rand` brings
  `chacha20`, whose wrapper entry already fails; without them, in the scratch copy below, only
  `cargo vet --locked` failed, on the missing safe-to-deploy audits of `getrandom` 0.4.3 and `r-efi`
  6.0.0 (cargo-vet counts optional dependencies), by accident and only until phase 1 vets
  `getrandom`. `deny.toml` now allows `rand` and `rand_xorshift` only beneath `proptest`, their one
  dependent today (`cargo tree -i`), in the style of `chacha20`'s entry, and `deny-production.toml`
  bans both outright for the shipped graph, where nothing reaches them. When the change that adds
  `net` brings `rand` in beneath the `libp2p-*` crates and `quinn`, as section 3.1 expects, it adds
  those wrappers in both files; the comments say so. `rand_core` and `getrandom` stay open: section
  3.2 approves both for first-party use. Test that fails without the change: in a scratch copy of
  the tree just before it, with `rand = { version = "=0.10.3", default-features = false }` (the
  locked version) added to `licketysync-engine`, the old files pass both `cargo deny check` and
  `cargo deny --config deny-production.toml check bans` (exit 0, "bans ok"); with the new files both
  fail with exit 2, "error[banned]: crate 'rand = 0.10.3' is explicitly banned", `deny.toml` also
  warning that `licketysync-engine` is not a wrapper. The same holds for
  `rand_xorshift = { version = "=0.5.0", default-features = false }`. The real tree passes both
  commands with the new files ("bans ok", no warning about the new entries). Spec change in this
  commit (`spec/suites.md` section 3.1): its decision's list of what `deny.toml` holds today gains
  `rand` and `rand_xorshift`, confined beneath `proptest`, with `deny-production.toml` banning both
  outright until the change that adds `net` gives `rand` its wrappers. Section 3.1 already required
  an entry for each primitive on the graph, and the production counterpart for one that test tooling
  reaches.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security); every finding fixed and confirmed clean on f4acfd1. Author
    ae9a81200e90b5ed4; the merge agent wrote this line.
- Codecov upload moved to a job of its own that authenticates with GitHub's OIDC token, as the owner
  approved on 2026-10-23 ("Yes, set up Codecov if it's free.") and 2026-10-25 ("Codecov - I've
  signed in and installed the Codecov app on LicketySync organization." and "Yes to all"),
  superseding Dependabot pull request #7 (`codecov/codecov-action` 4 to 7), which Dependabot closes
  once this is on `main` (TM-8, TM-29). Until now the `coverage` job ran `codecov/codecov-action@v4`
  with no token and `fail_ci_if_error: false`, so every upload from `main` was refused ("Token
  required - not valid tokenless upload", run 39994401891 on 00bb282) and the job passed. Now
  `coverage`, its permissions unchanged (the workflow's `contents: read`), uploads `lcov.info` as an
  artifact, kept 7 days, after the 90% loop passes. A new `codecov` job (`needs: coverage`) runs
  only when `github.event_name == 'push' && github.ref == 'refs/heads/main' && github.repository ==
  'LicketySync/core'`, so pull requests, Dependabot's among them, and forks, a fork's own `main`
  included, never mint a token. It holds `id-token: write` and `contents: read` and nothing else,
  and pins every action by commit under the rule `ci.yml` now states with `release.yml`:
  `actions/checkout` `3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`, the latest release, which
  `v7` also points to), `actions/download-artifact` `9000827ccba6bdab643e8b6fd33ac0654aef8333`
  (`v8.0.2`) and `codecov/codecov-action` `303a32d7a59b442fa8d48b6a1cc6825c09c847a5` (`v7.1.1`, the
  latest release; `v7` is an annotated tag, dereferenced with `gh api
  repos/codecov/codecov-action/git/tags/<sha>` on 2026-10-25). It checks out with
  `persist-credentials: false`, because the action needs the repository checked out (its README) to
  map the report's absolute paths onto the repository's files. The artifact came from a job that ran
  untrusted code, so it is downloaded to `${{ runner.temp }}/lcov`, outside the checkout (inside it,
  a planted `.git/config` could have run a command when the CLI calls `git`), and a shell step fails
  unless that directory holds exactly one regular file (not a symlink) named `lcov.info`, of at most
  64 MiB. The action runs with `files` set to that path, `disable_search: true` (that report only),
  `plugins: noop` (none of the CLI's coverage tools), `cleanup: true` (the CLI downloaded into a
  temporary directory, not the checkout), `disable_telem: true` (the CLI's Sentry error reporting
  never starts: `--disable-telem` skips `init_telem` in `codecov_cli/main.py` of v11.3.1), `version:
  v11.3.1`, `use_oidc: true` and `fail_ci_if_error: true`: the action's uploader script
  (`dist/codecov.sh` at that commit) only logs a failed GPG signature or SHA-256 check of the
  Codecov CLI it downloads, and runs that CLI anyway, unless the flag is true. v11.3.1 (2026-07-09)
  is the newest release of `codecov/codecov-cli` (`gh api
  repos/codecov/codecov-cli/releases/latest`), and the `SHA256SUM` that `cli.codecov.io` serves for
  `v11.3.1/linux` equals the one it serves for `latest/linux`, the GitHub release's digest of
  `codecovcli_linux` and the hash the uploader verified in run 39994401891
  (`ca1d64196d2d34771084afe76ea657d581bf628e31d993ff8e52ea09cc88a56d`). The GPG key the script
  checks against is still fetched at run time, from Keybase. What is left: the CLI still parses
  `lcov.info`'s content.
  The job is `continue-on-error: true`, so a Codecov failure or outage shows on the job and never
  turns CI red; and a new `codecov.yml` at the root makes Codecov's own commit statuses
  (`codecov/project`, `codecov/patch`) `informational: true`, since once uploads succeed the
  installed app would otherwise post them with its default thresholds and could mark a commit on
  `main` red. The threshold the project enforces stays the gate's and the coverage job's 90% per
  crate. Codecov's validator accepted the file ("Valid!"). The weekly Dependabot review now checks
  the Codecov CLI pin for new releases and reads the result of the last `codecov` job on `main`
  (`CONTRIBUTING.md`). The job contacts Codecov's hosts (`cli.codecov.io` for the CLI and its
  checksums, Codecov's API and the storage it hands the report to), and Keybase (a third party) for
  the GPG key; TM-31 and `spec/allowed-hosts.txt` govern the hosts the binaries contact, which do
  not change. There is no Codecov token secret anywhere. Uploads start with the first push to `main`
  after this change; that run's `codecov` job is the test. The check step was run on simulated
  artifacts (one `lcov.info`; an extra file, a symlink, a directory, a 70 MB file, another name, an
  empty or missing directory, each refused).
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security); every finding fixed and confirmed clean on f4acfd1. Author
    ae9a81200e90b5ed4; the merge agent wrote this line.
- The Release workflow (`.github/workflows/release.yml`) cut to least privilege, as the owner
  approved on 2026-10-25 ("Yes to all"), superseding Dependabot pull request #4
  (`actions/attest-build-provenance` 2 to 4), which Dependabot closes once this is on `main` (TM-8,
  TM-29). Until now the workflow granted `contents: write`, `id-token: write` and `attestations:
  write` to its one job, where third-party actions (`dtolnay/rust-toolchain@stable`,
  `taiki-e/install-action@v2`), the tools they install and every dependency's build script ran, and
  checkout left the token in `.git/config`: a compromised action or crate at release time could push
  to `main` or store genuine-looking attestations of anything. Now the workflow's token is
  `contents: read`. The `build` job holds only that and checks out with `persist-credentials:
  false`; each target's binary, named after the target (`licketysync-<target>`), and the CycloneDX
  SBOMs, under `sbom-<target>/`, go up as one artifact per target. A new `attest` job (`needs:
  build`), which checks out nothing and runs only GitHub's own actions and a shell check, alone
  holds `id-token: write` and `attestations: write` (with `contents: read`, as `actions/attest`'s
  example for files grants). It downloads the artifacts with `merge-multiple: true`, which puts
  their files straight into `dist/` whether one artifact matches or two, fails unless `dist/` holds
  exactly one regular file (not a symlink) `licketysync-<target>` per target it names and no other
  `licketysync-*` entry, and attests those binaries in one attestation. It runs only for a pushed
  `v*` tag: the workflow can now also be run by hand (`workflow_dispatch`) to build both targets
  from any branch or tag, and such a run never attests. No job has `contents: write`: nothing here
  pushes or creates a GitHub release, so the change that publishes releases adds it to a job of its
  own. The aarch64 leg now builds natively on `ubuntu-24.04-arm`: on `ubuntu-latest` nothing set an
  aarch64 linker, so cargo would have linked with the host's x86_64 `cc` and failed, and no tag
  could have been attested (the workflow has never run; there are no tags).
  Pinning rule, stated in `release.yml`'s header and in `ci.yml`: a job that holds `id-token`,
  `attestations` or `contents` write pins every action it uses by full commit SHA, GitHub's own
  included; elsewhere actions stay on tags for now, and pinning every action is a pending decision.
  The pins (each tag read with `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` on 2026-10-25, an
  annotated one dereferenced with `git/tags/<sha>`): `actions/download-artifact`
  `9000827ccba6bdab643e8b6fd33ac0654aef8333` (`v8.0.2`, the latest release, which `v8` also points
  to), `actions/attest-build-provenance` `4d101475d8b20a2381f78447822ac1eab6504dd8` (`v4.2.2`, the
  latest release; `v4` is an annotated tag that dereferences to it), and in the build job
  `dtolnay/rust-toolchain` `683b588c487a69d01f6c6ddf40f036ff682cc2c8` (its `v1` tag, master's head
  on 2026-10-25; the `stable` branch used until now is that commit plus a default of `toolchain:
  stable`, which the step now passes) and `taiki-e/install-action`
  `1e29709c0ec63babbe8f266397a465f29a825f91` (`v2.87.31`, the latest release, which `v2` also points
  to). The tools it installs are pinned to cargo-auditable 0.7.7 and cargo-cyclonedx 0.5.9, each the
  newest release on crates.io and the `latest` in install-action's manifest at that commit, with
  aarch64 Linux builds, and whose SHA-256 for the x86_64 musl archive equals the `.sha256` asset of
  the upstream GitHub release; `fallback: none`, as in `ci.yml`, so a version missing from the
  manifest fails instead of going to cargo-binstall. Dependabot cannot see the two tool pins, so the
  weekly Dependabot review checks them and the rust-toolchain pin (`CONTRIBUTING.md`). The Rust
  toolchain itself still floats on stable, as `rust-toolchain.toml` says; pinning it to a version is
  a follow-up.
  Verifying a release, stated in `release.yml`'s header: `gh attestation verify <file> --repo
  LicketySync/core --signer-workflow LicketySync/core/.github/workflows/release.yml --source-ref
  refs/tags/vX.Y.Z --deny-self-hosted-runners`, or with cosign the exact `--certificate-identity
  https://github.com/LicketySync/core/.github/workflows/release.yml@refs/tags/vX.Y.Z` and
  `--certificate-oidc-issuer https://token.actions.githubusercontent.com`. Other jobs here mint OIDC
  tokens too (`ci.yml`'s `codecov` job, `scorecard.yml`), so any trust placed in this repository's
  OIDC identity, now or later, is scoped to a `job_workflow_ref` of `release.yml` at a `v*` tag.
  What the split does not change: an attestation says this workflow built these binaries from this
  tag on GitHub's runners, and a compromised build step still gets a genuine one for any bytes it
  hands on; the split takes away its power to attest anything of its choosing at any time and to
  write the repository's contents. The workflow was not run (the attest job needs a `v*` tag) and
  actionlint is not installed: it was checked by hand against each action's inputs at the pinned
  commit and parsed as YAML, and its two shell steps were run on simulated trees (both binaries,
  one, a symlink, an extra binary, a directory, none; the SBOM step with and without SBOMs).
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security); every finding fixed and confirmed clean on f4acfd1. Author
    ae9a81200e90b5ed4; the merge agent wrote this line.
- Dependabot pull requests #8 (`actions/checkout` 4 to 7, in the six workflows that use it) and #9
  (`actions/upload-artifact` 4 to 7, in `mutants.yml`, `nightly.yml` and `release.yml`) merged into
  `main` directly on 2026-10-25, as 36ed13c and 85dc471, after review by a0074be8100563602: tag-only
  diffs, every step's inputs unchanged, both actions now on Node 24, and all CI green on each pull
  request and on `main` after each merge (TM-8). Dependabot's commits do not touch this file, so
  this entry is their review record. The line below names the reviewers of this entry, not of the
  pull requests.
  - Reviewed 2026-10-25 by a83b13cf45293e98a (correctness), a5d7b60f381235d5a (quality) and
    a020d1ce8061c98b4 (security); every finding fixed and confirmed clean on f4acfd1. Author
    ae9a81200e90b5ed4; the merge agent wrote this line.
- `ctutils`, `cmov` and `constant_time_eq` confined beneath their wrappers in `deny.toml`, as the
  other primitives beneath the approved crates are (`suites.md` section 3.1, TM-5): `ctutils` to
  `universal-hash`, whose Poly1305 tag comparison is its one use here; `cmov` to `ctutils`; and
  `constant_time_eq` to `blake3`, whose constant-time `Hash` equality uses it
  (`blake3-1.8.7/src/lib.rs` lines 354 to 370). The changes that added `chacha20poly1305` and
  `blake3`, which brought them in, added no entries, so until now any first-party crate could depend
  on them directly and compare secrets with them instead of `subtle` (section 4.2). The other
  cryptography crates were checked against the lock file: every primitive beneath an approved crate
  already had its entry (`curve25519-dalek`, `fiat-crypto`, `ed25519`, `signature`, `sha2`,
  `chacha20`, `poly1305`, `universal-hash`, `cipher`, `aead`, `bitcoin_hashes`). `subtle` and
  `zeroize` are approved crates that first-party code may use, so they stay open. `rand`,
  `rand_core` and `getrandom` reach only the dev graph, through `proptest`. Trait, buffer and
  platform crates with no primitive of their own (`digest`, `crypto-common`, `block-buffer`,
  `inout`, `hybrid-array`, `cpufeatures`, `typenum`, the proc macro `curve25519-dalek-derive`) are
  not entries. Section 3.1's text needs no change: it already says that `deny.toml` restricts the
  primitives beneath the crates `keys` uses to listed wrappers, and that a change that adds another
  adds its entry; `deny.toml` lacked these three. They go in `deny.toml` alone: test tooling reaches
  none of them, so `deny-production.toml` needs no counterpart. Test that fails without the change:
  in a scratch copy of 48fdd51, each of the three made a direct dependency of `licketysync-engine`
  passes `cargo deny check bans` ("bans ok"); with this `deny.toml` each fails with exit 2,
  "error[banned]: crate '<name> = <version>' is explicitly banned" and an unmatched-wrapper warning
  naming `licketysync-engine`. The tree itself still passes both `cargo deny check` and
  `cargo deny --config deny-production.toml check bans`.
  Reviewed 2026-10-23 by a6f5b62e386e3052d (quality) and ae6e5cf67635866e1 (security), both clean.
  Author a9de371d3a0c03b1f; the merge agent wrote this line.
- CI's coverage job renamed from "coverage (cargo-llvm-cov, 90% on key/protocol/engine)" to
  "coverage (cargo-llvm-cov, 90% on keys/protocol/index/engine)", the crates its loop holds to 90%
  line coverage, as `gate.sh`'s does, since the index crate joined them (the review ruling of
  2026-10-22). Only the display name changes; no ruleset requires a status check by name.
  Reviewed 2026-10-23 by a4bc86829376620ff (correctness, clean), a6f5b62e386e3052d (quality; one
  should-fix, fixed, confirmed clean) and ae6e5cf67635866e1 (security, clean; confirmed, also for
  the correctness reviewer's items). Author a9de371d3a0c03b1f; the merge agent wrote this line.
- `ctutils` updated from 0.4.3 to 0.4.4 for RUSTSEC-2026-0385, "Non-constant-time mask generation
  and `u128` comparisons" (https://github.com/RustCrypto/utils/pull/1569, the 0.4.4 release; the
  fixes are its pull requests 1567 and 1568), published on 2026-10-23. It turned the Nightly
  workflow's cargo-audit job red in run 39931142612 on `main` (fd50a2a), and the next push to `main`
  would have failed the same way in CI and in `gate.sh`. `ctutils` is reached only as
  `licketysync-keys` → `chacha20poly1305` 0.11.0 → `poly1305` 0.9.1 → `universal-hash` 0.6.1 →
  `ctutils`. `Cargo.lock` moves `ctutils` to 0.4.4 with `cargo update -p ctutils --precise 0.4.4`
  and nothing else changes: `universal-hash` asks for `^0.4`, and 0.4.4 asks for the same `cmov`
  `^0.5.3` as 0.4.3 (still 0.5.4, which RUSTSEC-2026-0003 does not affect).
  `supply-chain/config.toml` moves the phase 0 exemption that covered 0.4.3 to 0.4.4, with the same
  criteria, safe-to-deploy, because no imported audit set covers 0.4.4 either (`cargo vet` unlocked
  left `imports.lock` unchanged); its note says that 0.4.4 was reviewed in this fix and what its
  diff from 0.4.3 holds, in the style of the bech32 exemption's note. 0.4.5, published three hours
  after 0.4.4, only hardens Thumb-1 (ARMv6-M) targets and adds a public `primitives` module; it is
  not taken here, and arrives with a later `cargo update` or with a direct dependency's bump
  (Dependabot's version updates cover only the crates our manifests name). On fd50a2a `cargo audit`
  and `cargo deny check advisories` both fail with this advisory; with the change both pass, as do
  `cargo deny check`, `cargo vet --locked` and `cargo machete`, and cargo-geiger's counts do not
  change (`ctutils` forbids unsafe code in both versions). Impact: the advisory names
  `Choice::to_u8_mask` to `to_u128_mask`, which 0.4.3 built from the raw byte without `to_u8`'s
  `black_box` barrier, so the compiler could branch on it, and the `u128` comparisons
  (`Choice::from_u128_lt` and `from_u128_le`, `CtLt` and `CtGt` for `u128`) on targets with 32-bit
  pointers (the fix's cfg, which includes wasm32 and 32-bit ARM). The one call into `ctutils` in our
  graph is `UniversalHash::verify` (`universal-hash-0.6.1/src/lib.rs` line 137), which `poly1305`
  inherits and `chacha20poly1305` calls to check the tag on every open
  (`chacha20poly1305-0.11.0/src/cipher.rs` line 90, reached from `xchacha_open` in
  `crates/keys/src/aead.rs`, which chunks, sealed metadata and the handshake's `FolderProof` open
  through). It compares the two 16-byte tags with `<[u8] as CtEq>::ct_eq`, which for `u8` is
  `cmov`'s word-wise `cmoveq` (`ctutils-0.4.3/src/traits/ct_eq.rs` lines 65 to 109), and turns the
  `Choice` into a `bool` through `to_u8`'s `black_box` (`ctutils-0.4.3/src/choice.rs` lines 387 to
  398 and 575 to 578). None of the affected functions is on that path: the masks feed only
  `Choice::select_i64` and `select_u8` to `select_u128` (`ctutils-0.4.3/src/choice.rs` lines 310 to
  362), which nothing here calls, and `hybrid-array`'s optional `ctutils` feature is off. So tag
  verification was not weakened, and sealing does not reach `ctutils`. Nothing has been released
  (phase 0), so nothing shipped was exposed. TM-8's daily cargo-audit feed caught the advisory as
  designed; TM-5, TM-10 and `suites.md` sections 2.3, 3.1 and 4.2 (the tag compared inside the
  approved crate, `ctutils` allowed only beneath it) are unchanged.
  Reviewed 2026-10-23 by a4bc86829376620ff (correctness, clean), a6f5b62e386e3052d (quality; one
  should-fix, fixed, confirmed clean) and ae6e5cf67635866e1 (security, clean; confirmed, also for
  the correctness reviewer's items). Author a9de371d3a0c03b1f; the merge agent wrote this line.
- Index crate built for shared folder keys (`licketysync-index`), to `spec/protocol.md` §4.4 and
  §4.5 over the rebuilt protocol crate, in place of the skeleton; the old crate's model (forks,
  equivocation, the cover forest, version vectors) is not carried over. `Index` holds one folder's
  signed records by record hash and by writer in canonical order (ascending `seq`, then record hash)
  and implements the protocol crate's `Held` (for `judge`) and `Cursors` (for the requests the
  connection builds); `accept` runs steps 2 to 5 through `judge` (duplicates and push gaps ignored
  unverified, reply gaps and out-of-scope writers sender violations, the folder key's signature
  before anything is stored), step 6 with the data key (a writer fault stored opaque and counted in
  the cursor and digest; a sealed holder stores records unopened and computes no heads), appends the
  record to the store, and only then step 7. Each writer's digest at every `seq` is cached: a record
  that sorts last in canonical order (at the cursor plus one, or at the cursor above the others
  there) takes one digest step, one that lands lower recomputes from its own `seq` up, a reopen
  replays the records in canonical order at one step each, and serving reads the cache. An applied
  record waits while a record it names is not held or itself waits (an opaque record never waits,
  and a record naming one does not wait for it); a record that stops waiting is activated through a
  work list, so the versions it names leave their paths' heads and it joins its own, and the heads
  equal the spec's definition for the set of records held in any arrival order. Heads are kept in
  display order (non-tombstones first, directories before files, then the greater `mtime_ns` and the
  smaller record hash, tombstones last in the same order), so the version at a path, deletion,
  conflicts and the first heads a write names cost a lookup; conflict copies (content differs by
  kind or by `plain_hashes`, compared in constant time) walk the heads. `draft` and `draft_rename`
  name a path's last known versions: its heads, then the versions of it a rename superseded that no
  record at the path has replaced since (kept per path beside the heads), in display order, at most
  `MAX_SUPERSEDES` (a rename the old path's, then the new path's); `write` signs with the write key
  and appends before it returns. `Reply` serves one request page by page by cases (a) to (d) from
  the index it is given, under that index's folder ID, reporting the writers case (c) marks
  (`Connection::send_page`'s `resent`), and resumes where it stopped. `Store` is `load` and one
  atomic `append` per record, persisting the records as received and nothing else; `MemoryStore` is
  phase 0's.
  - Spec changes in this commit (`spec/protocol.md`, `spec/threat-model.md`; the review rulings of
    2026-10-22): a write names the path's last known versions, its heads and the versions of it a
    rename superseded that no record at the path has replaced since, so a file renamed away and a
    new file then written at the old name never show a false conflict on a peer that has the new
    file before the rename, heads named before the renamed versions within the 16 (§4.4, "Versions
    and heads"; R2 SF2, R1 SF1, SEC N5); an opaque record never waits, whatever it names (§4.4); the
    display order puts tombstones last and orders them, as the others, by `mtime_ns` then record
    hash, their kind not compared (§4.4); the digest cache's cost: a record that sorts last takes
    one step, and a rebuild replays the records at one step each (§4.4 and step 5; SEC-B1); a
    **store failure** row in section 5 (this device's index store cannot take a verified record:
    nothing changes, the folder pauses until the store takes records again and then owes each
    connection a round) and the matching clause in §4.4 step 4 and TM-22 (SEC N3); §8 item 7 runs on
    a read holder and a write holder alike, says which heads remain after the 16-name cases (the
    write and the one left unnamed; the 4 left unnamed beside the rename, 5 in all), and gains the
    rename-then-new-file and the opaque-record-naming-a-missing-hash cases (R1 N3, N4); TM-9 and
    §3.12: the device's own index store, and any backup restored into it, is trusted like the key
    store, with what a corrupted or edited store would do (SEC-SF2, R1 SF3).
  - Decisions (for the plan): phase 0 keeps the index in memory behind `Store` (the plan's index
    decision of 2026-10-14/15); `Store` is the durability seam of phase 0 only: the index keeps
    every record and everything derived in memory whatever the store, and phase 1 moves those maps
    into `SQLite` on disk (the plan's best-in-class row: on disk, under 1 KB of index per file), the
    trait changing with it (R2 SF1); the store holds only the records: cursors, cached digests,
    opaque and waiting records, heads and renamed-away versions are rebuilt when the index opens, by
    replaying the records in canonical order through step 1 and step 6 again; `open` trusts the
    store and does not verify signatures again (each was verified before it was appended), and phase
    1 verifies at open (in a batch) or in `doctor`, as the plan's "Recovery is local" says, or keeps
    a keyed checksum per record (R1 SF3, SEC-SF2; the owner question below); this device's next
    `seq` is its cursor for its own device ID plus one, so appending a record commits the counter
    and a record under its ID from elsewhere moves it; each record is appended on its own,
    atomically, before anything changes in memory, so a store failure changes nothing (batching per
    page is phase 1's; R2 N4); on a store failure the engine pauses the folder, accepting none of
    its records, until an append succeeds, and then owes a round on each connection where it is open
    (SEC N3); a reply's pages take their folder ID from the index they are built from, so they can
    never carry one folder's records under another's ID (R2 SF3, SEC N4); the index holds the folder
    key at its tier (verification key, data key, write key); a record of another folder is refused
    before it is judged.
  - Phase 1 question for the owner (SEC-SF2): when the index is on disk, verify every stored record's
    signature when the index opens (measured about nine times slower to open, some 7 s per 100 000
    records) or keep a labelled keyed checksum per stored record from the keys crate.
  - Vectors (`crates/index/tests/vectors/*.json`, regenerated with `LICKETYSYNC_REGENERATE_VECTORS=1
    cargo test -p licketysync-index vector_`): `outcomes.json` (item 6's outcomes against a writer's
    records), `heads.json` (item 7 whole, each delivery and write with the heads after it, every
    step checked against a read holder given the same records) and `digests.json` (item 8's cached
    digests, serving cases (a) to (d), equal cursors, a listed request and a range that excludes the
    writer, each page's records asserted, and two indexes converging through range and listed
    requests). Each case's rows are the ones its outcomes reached, and every name in the files is
    spelled out, never a `Debug` form (R2 N11). Property tests: arrival order (with gaps and
    duplicates) never changes cursors, digests, waiting records, heads or renamed-away versions, nor
    does reopening, and all equal a naive computation from the set of records; histories without
    concurrent edits, drafted by the index itself, never show two heads at any step, a path renamed
    away and written again included (the narrowing of e304e07 removed); two indexes that exchange
    end with the same records and heads. Bounded work is counted in digest steps and waiter
    notifications: k versions at one `seq` in canonical order cost k steps on arrival and on reopen
    (SEC-B1); the dedup on open has a regression test (R1 SF2).
  - `gate.sh` and `ci.yml` hold the index crate to 90 % line coverage per crate, and `ci/mutants.sh`
    (with `ci/test-mutants.sh` and `mutants.yml`) runs cargo-mutants on it, since TM-17, TM-40 and
    TM-41 name it as their enforcer (R2 N14).
  - `ci/geiger-baseline.txt`: the index crate now builds on the protocol crate's unsafe counts.
  - Dependencies: none new; `licketysync-keys` and `licketysync-protocol` (normal), `proptest`,
    `serde_json`, `hex` and `prost` (dev), all already in the tree and vetted.
  - Reviewed (2026-10-22) on e304e07 by three fresh-context agents (Claude Opus 5.5): correctness
    adffa6f35bc9c6984, quality a291f17548a6bbd28 and security a81869b0f8884df7d (the
    security-reviewer pass); the accepted findings were applied in this commit (the one-step digest
    extension and linear reopen, the rename rule, `Reply` built from the index, one atomic `append`,
    the store-trust documents, and the tests, vectors, CI lists and spec edits they named);
    confirmed clean 2026-10-22 by a291f17548a6bbd28 and a81869b0f8884df7d (the latter also for
    adffa6f35bc9c6984's items); the merge agent wrote this line.
- Protocol crate rebuilt for shared folder keys (`licketysync-protocol`), to `spec/protocol.md` as
  rewritten for that model (and amended here, below), over the reworked keys crate (every key,
  hash, label, signature and cipher is the keys crate's; the protocol crate depends on no
  cryptography crate). Ported from the twice-reviewed old crate (`wip/protocol` 519bd9b) and
  adjusted: the frame decoder (length checked before any allocation, the body grown as it arrives),
  the strict proto3 reader (field numbers 1 to 2^29 - 1, no group wire types, each singular field
  once, `bool` 0 or 1, `uint32` below 2^32, repeated scalars packed, unpacked or mixed), the bounded
  parser of every message, the Close that keeps its reason when its detail breaks the grammar,
  `Unsupported` once per type, the pager and its byte accounting, the feature grammar and the shape
  of the connection state machine. New: `hello` (the 3.2 checks with the canonical device key,
  roles, the transcript hash), `proof` (one folder proof for every tier, over the keys crate's
  `seal_proof` and `open_proof`, the hint table built once per connection, the uniform REJECTED for
  every failure of 3.5), `record` (an index record's step 1 against the open folder, steps 2 to 5
  in the spec's order as `judge` over a small `Held` trait the index implements, step 6 with the
  path grammar, the kind and the chunk count, a directory with chunks and a non-empty file without
  chunks writer faults, NFC left to writers, the writer's `Draft::sign`, and the reference writer
  digests), `exchange` (typed cursors, the `Cursors` trait the index implements, range and listed
  scopes, the round split at `MAX_CURSORS_PER_REQUEST`, the serving cases (a) to (d), the page
  limit 64 to 4 096), `rules` (the section 5 table: 25 causes, their outcome and what each leaves
  behind), `limits` (every constant of sections 2 to 5, `MAX_SEND_QUEUE` and
  `MAX_REQUESTS_IN_FLIGHT` defined here once), and `connection`: per connection the handshake, the
  open folders, one `IndexRequest` per folder each way with fresh request IDs, built by the
  connection itself from the index's cursors (the next range read from above its start), the round
  on open and the next ranges, marks (gap or resend, 1 024 at most, overflow owes a round), the
  round owed by an empty push with its `INDEX_RESYNC_INTERVAL`, the gap-triggered listed request's
  interval, the peer's request held until `INDEX_REQUEST_MIN_INTERVAL` after serving the previous
  one began (its first page), every record of a page decoded once and past step 1, judged in or out
  of the request's scope, a reply page with `more` and no records malformed, pushes dropped when the
  send queue cannot take them with one never-dropped empty push owed, `REPLY_PAGE_TIMEOUT` counted
  from the request's departure from the send queue and restarted by pages, `CHUNK_OK` and stored
  pushes, chunk requests within the peer's `max_requests_in_flight` taken as at most
  `MAX_REQUESTS_IN_FLIGHT` (1 024) and one per (folder, hash), `CHUNK_BUSY` at dispatch at half of
  `MAX_SEND_QUEUE` counting the backlog, the backoff of 1 s doubling to 64 s and back on `CHUNK_OK`,
  chunk passes in ascending hash order waiting after a `CHUNK_NOT_FOUND` for a greater
  `chunks_stored` or a completed round (either remembered while the pass still asks, and judged when
  it ends) with one pending bit, the ciphertext hash of every chunk received and of every chunk sent
  (a blob corrupt in storage is never sent, TM-10), Status with `chunks_stored` and the device name
  once, `HELLO_TIMEOUT`, `PROOF_TIMEOUT`, `IDLE_TIMEOUT` and the delivery stall, and the close
  flush. Time, the transport's unsent bytes and randomness come from the caller (a `Tick` per call;
  the keys crate's `RandomFill`); one wake-up deadline per connection, which also hands over a held
  request when it may be served.
  - The engine's side of a connection: `receive`, `wake`, `prove` and `close`; `send_request(tick,
    folder, &cursors)` when `Event::RequestDue` says one is due; `Event::Serve` hands over a peer's
    request when it may be served, and `send_page(tick, &page, resent)` sends its pages, marking the
    writers resent in full (case (c)); `push(tick, &page)`; `judged(tick, folder, page, results)`
    takes the index's judgement of each record of an `Event::Records` page and itself marks gaps on
    a push, restarts the deadline for a push that stored a record and closes on a forged record or
    a sender violation; `chunk_position`, `request_chunk` and `pass_done`; `reply_chunk(tick,
    folder, hash, ChunkAnswer::Ok(blob) | ChunkAnswer::NotFound)`; `chunk_stored`; `send_status(tick,
    folders)`; and `want_room(tick, len)`, after which `Event::Room` comes once a frame of that
    length would be handed over. Every send that fails returns its `SendError` and changes nothing.
  - Decisions (for the plan): the connection keeps a small backlog of frames it may not hand to the
    transport yet, since three rules need the unsent bytes (a frame goes only while unsent plus the
    frame stay below `MAX_SEND_QUEUE`; a Close is never held back); the backlog holds only the
    connection's own small frames and this side's requests, each bounded by a constant, while what a
    peer can make this side send in volume (reply pages, `CHUNK_OK`) and Status are refused with
    `SendError::WouldBlock { len }` and stay with the engine until `Event::Room` (a Status is
    skipped instead; the next is due within `STATUS_INTERVAL`); `has_room` counts the larger of the
    tick's unsent bytes and what this side has handed over since, plus the backlog; while it waits
    on the transport, or the engine waits for room, the connection asks to be woken every
    `SEND_POLL_INTERVAL` (1 s), an implementation constant the spec does not fix, because the
    transport drains between calls without telling anyone; one timer per connection; an
    `IndexRequest` goes only when the connection says one is due, and the connection builds it;
    within a round the next range goes before a listed request for marks; a Hello with several
    faults is refused for the first found, the parse first, then the 3.2 order; every peer chunk
    request counts against this side's `max_requests_in_flight` until its reply, `CHUNK_BUSY`
    included, has left the backlog, so a peer that never reads cannot make replies pile up
    (security check of the WIP commit); a requester refuses to ask twice for a hash it has asked for
    on the connection (SEC-B1); the open-folder bound of 3.5 step 6 counts the proofs this side
    accepted, so a folder the peer rejected takes no slot (R1 N1); a tombstone's kind and size name
    what was deleted, so the two step-6 rules on a directory with chunks and a non-empty file
    without chunks do not apply to a tombstone; §3.5 step 5 (the folder's suite missing from the
    peer's Hello) cannot be reached while suite 1 is the only suite, since a Hello without it has no
    suite in common and is closed `NO_COMMON_SUITE`, so it has no vector; and the largest Hello this
    release sends is a frame of 2 583 bytes for suite 1 alone (2 587 with the length field), below
    the 2 664 that `protocol.md` section 2 states for any release of major 1.
  - Spec changes in this commit (`spec/protocol.md`; the review rulings of 2026-10-22):
    `MAX_REQUESTS_IN_FLIGHT` (1 024; a Hello advertising more is taken as that) in section 2's
    table, the Hello field of 4.2, 4.6 ("Who may ask") and section 5's limits sentence and constants
    table (SEC-B1); a reply page with `more = true` and no records is malformed, in 4.5 (the
    `IndexRecords` field, "Pages", "Replies and pushes") and section 5's malformed row, with the
    residual that a responder sending pages of records the requester already holds restarts the
    reply deadline with each, in 4.5 ("Reply deadline") (SEC-SF3); `CHUNK_BUSY` counts the frames a
    holder holds back for room, in 4.6 (SEC N8); `supersedes` holds at most 16 entries as encoded,
    a repeated entry counting once (producers sort and drop repeats, verifiers accept repeats within
    the 16), in 4.4's field and step 1 (R1 N4); and a Status the send queue cannot take is skipped
    rather than queued, in 4.5 (which SEC-SF2 implies for the wire).
  - Vectors (`crates/protocol/tests/vectors/*.json`, regenerated with
    `LICKETYSYNC_REGENERATE_VECTORS=1 cargo test -p licketysync-protocol vector_`, which also writes
    the fuzz seeds): items 1 to 5 and 10 whole (item 5 without §3.5 step 5, unreachable as above),
    the decoder vectors of items 6, 8, 9 and 11, item 6's outcomes of steps 2 to 5 through `judge`
    for a holder of a fixed record, and connection scenarios between two real connections for items
    5, 8, 9 and 11 (every frame both ways with its time, the rows, the end states): among them PUSH-2
    served by hand (page 1, the push of a record accepted meanwhile for a writer the reply is past,
    page 2), and the reply deadline with every chunk request answered `CHUNK_BUSY` (closed) and with
    `CHUNK_OK` replies arriving (kept open); item 8 also records pages of 4 096 records (accepted)
    and 4 097 (refused), a push with `more`, a reply page with `more` and no records, and a page
    with an unknown `request_id`. The folder-proof payloads equal the keys crate's `handshake.json`.
    Item 7 and the cached digests are the index crate's. Inputs over 4 KiB are recorded by length
    and prefix.
  - Fuzz targets: `frame_decode` (replacing the placeholder), `message_parse` (every bounded decoder
    behind a selector byte, with a canonical round-trip check), `hello_check`, `folder_proof`,
    `index_record` (steps 1 to 6), `index_records` (the page decoder and the keys crate's envelope
    decoder agree on every embedded record, both ways), `sealed_meta` and `handshake` (a fresh
    connection fed a peer's whole stream, and one with the folder open between two real
    connections), with seeds from the vectors.
  - `ci/geiger-baseline.txt`: the protocol crate now builds on the keys crate's unsafe counts.
  - Dependencies: none new; `prost` and `licketysync-keys` (normal), `proptest`, `serde_json` and
    `hex` (dev), all already in the tree and vetted; the fuzz crate adds `prost`.
  - Reviewed (2026-10-22) on e008cb5 by three fresh-context agents (Claude Opus 5.5): correctness
    a51271a428222e6f6, quality aa10ee3925cfd6e22 and security abf73e7d30fd47189 (the
    security-reviewer pass); the accepted findings were applied in this commit
    (the chunk-pass trigger of a round or Status that comes while a pass still asks, the requester's
    in-flight cap and one request per hash, the send-backlog bound and the room event, the typed
    sends and `judged`, the held request in the one wake-up, the chunk check before sending, the
    empty `more` page, and the tests, vectors and spec edits they named); confirmed clean
    2026-10-22 by aa10ee3925cfd6e22 and abf73e7d30fd47189 (the latter also for
    a51271a428222e6f6's items); the merge agent wrote this line.
- CI fixed forward after run 39869811485 on `main` (ab8b0f8), where two jobs
  failed. On Windows the keys crate's 12 vector tests failed with "<name>.json
  is not byte for byte": Git for Windows checks files out with
  `core.autocrlf=true`, which turned the committed vectors' LF into CRLF, and
  would also turn a fuzz seed's LF into CRLF on checkout (`link_parse/link-01`)
  and drop the CR of a seed's CRLF on commit (`words_parse/words-03`). The new
  `.gitattributes` unsets `text` for `crates/*/tests/vectors/**`, which covers
  the protocol crate's vectors when they land, and for `fuzz/seeds/**`, so git
  converts their line endings on no OS; `-text` rather than `text eol=lf`
  because a seed holds any bytes and a vector must be committed exactly as its
  test wrote it. `-text` does not change how git diffs these files: gitleaks'
  history scan reads the text ones as before and, as before, skips the seeds
  git takes for binary (a NUL byte; 15 today), so CI's gitleaks job now also
  runs `ci/gitleaks.sh tree` after the history scan, which reads them, and
  `ci/gitleaks.sh` says why. The tests are unchanged. Nothing else depends on
  the conversion: the only CR bytes in the repository are in seeds, there is no
  Windows script, and the registry test, which reads `spec/*.md`, passes on
  Windows with CRLF. The new `ci/test-vector-line-endings.sh` checks with
  `core.autocrlf=true` that every tracked vector and seed checks out, and every
  one in the working tree would commit, byte for byte, and that the patterns
  reach another crate, a nested directory and a new fuzz target and nothing
  else; on ab8b0f8 it fails 21 checks. `gate.sh` runs it, and so does CI's
  `ci-scripts` job (renamed to say so). gitleaks' history scan reported two
  `generic-api-key` findings in ab8b0f8, both public: the `lsr1` key string
  made from fixed seeds that `crates/keys/tests/vectors/link.json` names
  "key_string" (line 2), and the word after "sealed keys," in the keys crate's
  package description (`crates/keys/Cargo.toml` line 3). History mode reads
  that commit on every run, so the fix is configuration. `.gitleaks.toml` gains
  a second allowlist shaped like the hex one: `generic-api-key` only, a JSON
  file directly under a crate's `tests/vectors/`, and a value that is `lsr1`
  followed only by lowercase Bech32 characters: a read key string, the only
  tier a vector needs today, so a write or sealed key string is still reported
  even there, and the allowlist takes another tier only when a vector needs
  it. Its header, which said no rule matches key strings, now says where the
  rule reports one and what is still missed, the binary files the history
  scan cannot read included. The new `.gitleaksignore` holds one fingerprint,
  `ab8b0f8f52516ade778165b3df9043025846cca1:crates/keys/Cargo.toml:generic-api-key:3`,
  which names its commit and so skips that one finding in that one commit; the
  description now says "records signed with Ed25519", so the working tree,
  which `gate.sh` scans and whose findings carry no commit, has nothing to
  skip. gitleaks 8.30.1 reads that file from the root of what it scans, which
  both modes of `ci/gitleaks.sh` provide, and `--ignore-gitleaks-allow`
  disables inline `gitleaks:allow` comments only (its `cmd/root.go` and
  `detect/detect.go`). The protocol crate's vectors and the fuzz seeds on
  `wip/protocol-v2` (e008cb5) hold nothing the default rules report. gitleaks
  8.30.1 finds no leaks with `ci/gitleaks.sh history` over `main`, the
  Dependabot branches and this commit, nor with `ci/gitleaks.sh tree`; in a
  scratch copy it still reports values planted in a vectors file in other
  forms (mixed case, upper case, a write and a sealed key string, a link code,
  a key string with a stray character, a GitHub token), in a nested directory,
  in a non-JSON file and in Rust source, and the old description in the
  working tree. Reviewed (2026-10-22) on ac8bcc4 by two fresh-context agents
  (Claude Opus 5.5): correctness a9f6488ff90b881e8, clean, and security
  aadde0e48576c42ad, the security-reviewer pass, blocked by 1 wording
  should-fix. The accepted items (that wording, the tree scan in CI and the
  allowlist narrowed to read key strings) were applied in this commit;
  confirmed clean 2026-10-22 by aadde0e48576c42ad; the merge agent wrote this
  line.
- Keys crate reworked for shared folder keys, to `spec/keys.md` and `spec/suites.md` as rewritten in
  the entry below. Removed, with their tests, vectors, fuzz targets and seeds: the recovery phrase
  and the master secret, the identity seed and catalogue key, root seeds and folder nonces, key pair
  sets (Ed25519 + ML-DSA-65 + X-Wing from one seed), hybrid signatures and their hedged and
  deterministic forms, key IDs, X-Wing wrapping through HPKE, the epoch ladder, data keys per epoch
  and their confirmation values, the Folder record (genesis and every later form), grants and
  chains, `may_share`, expiry, Rotation, Wrap, Revocation, Suspension and Lift records, the
  key-record store with its quotas, refusal memory and held grants, the link's grant bundle (`g=`),
  the `test-vectors` feature, and `ci/no-test-vectors.sh` with its test, its `gate.sh` steps and its
  CI job (Ed25519 signing is deterministic, so vectors reproduce through the production signing path
  and no test-only signing mode is left to keep out of a shipped build). Kept and adjusted: the
  label registry (now the 25 labels of `keys.md` §10, with the registry test exact against both
  specs and a new test that `suites.md` §2.4 copies `keys.md` §10 row for row), XChaCha20-Poly1305
  helpers, Padmé and chunk encryption (associated data now the folder ID alone; only implemented
  compression codes decode, which in phase 0 is `0`), discovery hashes, the device's libp2p identity
  and DHT key, the link code and link proof, links and `.lskey` files (`k`, `a`, `c`), the strict
  protobuf scan (each singular field once, `uint32` range, no groups) and the BIP39 English word
  handling. New: `folder` (the write secret and its derivation tree, `WriteKey`, `ReadKey`,
  `SealedKey`, `FolderKey`, the folder verification key, the `FolderVerifier` that every tier
  carries, lowering to a lower tier, and the stored form `u8(tier) || payload` of `keys.md` §8.2; a
  read or sealed key is made only from a write key or a payload, never from loose halves), `sig`
  (Ed25519 over `label || 0x00 || body`, `verify_strict` only, and the check that every public key
  received from anywhere is the canonical encoding of a point not of small order, which
  `ed25519-dalek`'s ZIP-215 decoding does not make), `records` (the two-field `SignedRecord` of
  index records with its 4 000 000-byte cap and strict prefix, signing and verification under the
  folder key, the record hash and the writer digest; `SignedRecord::from_bytes` is the only way from
  bytes to a record, since the type has private fields and no Protocol Buffers decoder of its own,
  and the module documents which `protocol.md` §4.4 step-1 checks it makes and which stay the
  protocol crate's), `sealed_meta` (seal and open of index records' metadata under `rk` with
  `folder_id || device_id || be64(seq)`, 40 to 1 572 864 bytes on both sides), `handshake` (roles,
  the hint key and payload key derived from the access key, the hint, and
  `HandshakeKeys::seal_proof` and `open_proof`, which draw the proof's nonce inside the crate and
  seal and open the `FolderProof` payload under the proof key: one proof for every tier), `chunk`'s
  keys built only from a write or read key (`chunk_keys`), with `seal_chunk` returning the plaintext
  hash, `device` (the device key, the Hello form of its public key checked canonical, the device ID
  and the device proof), key strings with the `lsw`, `lsr` and `lss` prefixes (65 and 116
  characters, decoders capped at 116) decoded in the order of `keys.md` §6.1 as amended (the Bech32m
  string, a payload of under 2 bytes, the suite whatever the length, then the length under that
  suite, then the verification key), and the write key's 24 words with `keys.md` §6.2's refusal
  order (the count, then the first token that is no word or unique four-letter prefix, then the
  checksum), entry text over 4 096 bytes refused before it is split. The public surface is narrowed
  to what callers need: the AEAD module, `derive_key`, the signed-message prefix, the proof key and
  every key below a folder key but the record key are private to the crate; only the write secret,
  the device seed and the link secret can be made from bytes or randomness outside it; no secret
  type is `Clone`, every secret is built in place (the `blake3::Hash` temporaries are wiped too),
  and error values carry no length read from inside a ciphertext. Test vectors regenerated for all
  twelve items of `keys.md` §9 (folder, key strings, words, device, discovery, chunk, Padmé, index
  record, handshake on a fixed transcript hash in both roles through the production sealing path,
  the 14 `derive_key` labels, link, linking) and checked byte for byte against the committed files,
  with the items the review and the amended §9 add: key strings with a 1-byte payload and with suite
  2 at another length than suite 1's, and a chunk whose compression-0 payload is one byte over
  `MAX_CHUNK_PLAINTEXT` (given by its header, padded length, nonce and ciphertext hash rather than
  its 4 325 416 bytes); the RFC 8032, XChaCha draft (now in the AEAD module's own tests), BLAKE3 and
  BIP39 Trezor vectors stay, the Trezor set now all eight of its 256-bit entries. Property tests for
  key strings, words (random case, whitespace runs and four-letter prefixes), the stored form,
  links, link codes and signed records, each also feeding arbitrary input to its parser; tests of
  every length cap exactly at the cap. Fuzz targets: `chunk_open` (now under the vectors' folder),
  `key_string_parse`, `link_parse`, `link_code_parse`, and new `index_envelope_parse`,
  `words_parse`, `sealed_meta_open`, `device_proof_verify` and `stored_key_parse`, with seeds from
  the new vectors, each asserting that what it accepts round-trips; the old targets' seeds are gone.
  Dependencies removed: `ml-dsa`, `hpke` (and with it `x-wing`, `ml-kem`, `x25519-dalek`, `hkdf`,
  `hmac`, `kem`, `module-lattice`, `sha3`, `shake`, `turboshake`, `keccak`, `sponge-cursor`, and the
  never-built `pkcs8`, `der`, `spki`, `const-oid`, `base64ct`) and `rand_core` as a direct
  dependency. The reviewed Dependabot pull requests 1 and 2 are folded in: `bech32` moves from 0.11
  to 0.12 (the key-string vectors are byte-identical; its error-correction API is not used) and
  `base64` from 0.22 to 0.23 with default features off and `alloc` only, so its `simd-unsafe` code
  is not built. `deny.toml` loses the entries of the removed crates and their wrappers, and `blake3`
  and `chacha20poly1305` now have `licketysync-keys` as their only wrapper (the
  `licketysync-protocol` wrappers are gone); `ed25519-dalek`, `bip39` and the primitives beneath the
  remaining crates keep their confinement to `licketysync-keys`. `.semgrep/project.yml` no longer
  excludes `crates/protocol/src/hash.rs`, which does not exist. `supply-chain/`: exemptions for
  `bech32` 0.12.0 (replacing 0.11.1) and `base64` 0.23.1 (0.22.1 was covered by the Google import);
  `cargo vet prune` dropped the exemptions of the removed crates and replaced those of `chacha20`,
  `cpufeatures`, `getrandom`, `rand`, `rand_core` and `zeroize` with imported audits; stale notes
  updated. `ci/geiger-baseline.txt`: keys 94 4333 23 2 63 (was 95 4352 23 2 63). README's keys-crate
  row follows the new model. Coverage of the keys crate: 99.6 % of lines.
  Decisions for the plan:
  - The `test-vectors` feature and `ci/no-test-vectors.sh` are removed: Ed25519 signing is
    deterministic and every vector reproduces through the production path.
  - The crate's share of `keys.md` §8.2 in phase 0 is the stored form of one folder key; Argon2id
    and its RFC 9106 vectors arrive with the phase 1 key store, as both specs now say.
  - The handshake role is a type (`Role::A`, `Role::B`) rather than a byte everywhere the crate
    takes one, and a folder's hint key and payload key are derived once into `HandshakeKeys`, which
    a device caches per folder.
  - Join links are capped at 8 192 characters (was 262 144 with the grant bundle).
  - `SignedRecord::from_bytes` judges the envelope and the body's `record_type`; the rest of an
    index record's parse (its suite and folder, which need the open folder, and every other field)
    is the protocol crate's, whose schema the keys crate's vectors mirror in test code only.
    Protocol messages carry each embedded record as raw `bytes` and the protocol crate reads it
    only through `SignedRecord::from_bytes` (ruling SF6), keeping its own strict decoder for its
    messages; `verify_index_record` reports a forged record as `SignatureError`.
  - Word entry refuses a text over 4 096 bytes before splitting it (security N-4); `keys.md` §6.2
    does not state the cap yet.
  - `HandshakeKeys::seal_proof` returns its `(nonce, sealed)` inside a `Result`, since the AEAD's
    seal is fallible (a payload over about 256 GiB); every other seal in the crate has its own
    error variant for it.
  - A payload of the wrong length inside a key string or link code is `KeyStringError::Key` with
    `KeyError::Length`, and a data part ending in five padding bits or more is
    `KeyStringError::Padding`; there is no separate key-string length error.
  Reviewed (2026-10-22) on 5a9aef1 by three fresh-context agents (Claude Opus 5.5): correctness
  ac8209b50d5184499, blocked by 3 should-fixes, quality a5a901889bbd6cfa8, blocked by 6
  should-fixes, and security a61e36c37a15c499a, the security-reviewer pass, clean with 2
  should-fixes. Every accepted finding was applied in this commit (author ab1d7070b7eae97eb; first
  version by acfae6f32398cf668); confirmed clean 2026-10-22 on c7e1ac4 (before the rebase) by
  quality and by security, security also for correctness's items. One trivial test,
  `Suite::to_wire` for suite 2, is left as a follow-up. The merge agent wrote this record; it was
  not re-reviewed; rebased onto 28bf4da.

- Specification rewritten for shared folder keys (the owner's decision of 2026-10-18, both sets of
  the owner's answers of 2026-10-22, and the coordinator's rulings R-K1 to R-K6, S-1 to S-4 and the
  round-1 review fixes of that day; the owner's direction: "simplify the tracking, simplify the
  indexing, simplify the sharing whenever we can"). Each folder has three shared secret keys, as in
  Resilio Sync, and holding a key is the access; every update is signed with the folder's write key.
  `spec/keys.md` (1 552 lines in the drafts, now about 820): a 32-byte random write secret derives the
  folder's Ed25519 signing key, its data key and its folder ID (the labelled hash of the
  verification key); the read key is the verification key and the data key; the sealed key is the
  verification key and an access key derived from the data key; the access key parents a hint key
  and a payload key for the handshake, and the data key the chunk, chunk-nonce, chunk-hash and record
  keys; every public key must be canonically encoded and not of small order; key strings are Bech32m
  with one prefix per tier (`lsw` 65 characters, `lsr` and `lss` 116), each payload led by
  `be16(suite)`; the write key also has a 24-word BIP39 form with exact entry and refusal rules; there
  is no folder-wide record; chunk and sealed-metadata encryption lose their epochs, and the sealed
  part is capped at 1 572 864 bytes; one handshake proof, possession of the access key, serves every
  tier; making, unlinking (which keeps the files and the archive) and sharing an existing directory
  replace any re-key protocol; showing, exporting or sending a write key needs the operating
  system's own user authentication; device keys, the local key store (phase 1, with Argon2id),
  linked devices, the vectors, a 25-label registry and an old-to-new section map follow.
  `spec/protocol.md`: framing and the decoding rules are unchanged; Hello and the DeviceProof use
  34-byte canonical Ed25519 device keys and suite entries of 1 to 65 535; the folder proof carries
  only the tier the prover reports, shown and never relied on; the key-record messages and the
  Folder record are gone (0x8006 and 0x800B reserved, `FEATURE_REQUIRED` gone from `CloseReason`
  and `ProofStatus`); index records lose the key ID, epoch, `previous`, `resumes` and the version
  vector, cap `seq` at 2^62, and name in `supersedes` (at most 16) the versions they replace, from
  which every read and write holder computes a path's heads (two heads are a conflict; a record that
  names a version not yet held waits); duplicates and gaps on a push are ignored before any
  signature is verified; cursors carry cached digests; a round of range requests (16 384 writers
  each) covers any number of writers; pushes start when a folder opens and a dropped push owes the
  receiver a round; any peer may ask for any chunk it holds (the blob and a record naming it) and
  `CHUNK_NOT_FOUND` never closes; `CHUNK_BUSY` is exact, a queued chunk request holds only its hash,
  and a requester keeps one busy backoff timer per connection and no state per hash after
  `CHUNK_NOT_FOUND`: it asks for chunks in passes by ascending hash and starts a pass to a peer that
  lacked one only after Status's new `chunks_stored` counter grows or a round completes; heads have a
  full display order; writer-fault issues name the record, never a device; section 4.6 is now chunks; the outcome table, constants and vectors (now with one scenario
  shape for connection vectors) are rebuilt. `spec/threat-model.md` (version 2) states plainly that
  any write-key holder can change or delete anything (deletions from peers are not braked, and the
  archive limits how much is lost for good), can make peers track any number of writers and
  recompute and resend a writer's history, and cannot be removed except by the people who stay
  unlinking and sharing again by hand; read holders read but cannot write; sealed peers can neither;
  outsiders get nothing without a key. TM-16, TM-19, TM-34, TM-36 and TM-38 are retired with their
  numbers kept; TM-41 (concurrent versions kept, convergence) and TM-42 (removal is unlinking and
  sharing again) are new; TM-5, TM-9, TM-10, TM-11, TM-12, TM-14, TM-17, TM-18, TM-22, TM-30,
  TM-32, TM-33, TM-35, TM-37, TM-39 and TM-40 are rewritten, and TM-3, TM-6, TM-13 and TM-25
  updated in a phrase; the transport, local API, path resolver, supply-chain and fuzzing entries
  stand. `spec/suites.md` (version 2): Ed25519 alone for the two signatures left (index records and
  the DeviceProof), no key encapsulation (X-Wing, HPKE, ML-DSA-65 and age leave the approved list;
  `bip39` stays for the words), a folder's suite fixed by its keys, Padmé listed as the one padding
  scheme written here, `bech32` 0.12 without its error-correction API, `base64` 0.23 for the link's
  certificate hash, Argon2id from phase 1, and the label table copied from the new registry.
  `README.md` and `SECURITY.md` describe the new specs (TM-1 to TM-42, five retired), and README's
  index crate row drops version vectors, hash chains and equivocation withdrawal. The specs
  describe `main` as it will be once this commit and the keys-crate rework land together: `deny.toml`
  lists `licketysync-keys` as the only wrapper of `blake3` and `chacha20poly1305`, has no `hpke`,
  `ml-dsa`, `x-wing`, `ml-kem` or `x25519-dalek` entries, and the keys crate has no `test-vectors`
  feature. No code changes: the keys crate on main still implements the old model, so its
  label-registry test (`crates/keys/tests/registry.rs`) fails against these specs until the
  keys-crate rework lands, and the two must merge together as one series.
  Decisions for the plan:
  - Owner's answers of 2026-10-22, first set: Ed25519 alone; no re-key feature (unlink a folder
    keeping its files, share an existing directory as a new folder, give the new keys outside the
    client); the write key also as words; no cap on writers.
  - Owner's answers of 2026-10-22, second set: no brake on incoming mass deletions (the archive, 30
    days, keeps them); showing or exporting a write key, and sending one to a linked device, requires
    the operating system's own user authentication; per-file tracking keeps only the most recent
    revision (R-K6).
  - R-K1: every signature is Ed25519 alone (index records and the DeviceProof); no ML-DSA and no
    hybrid; post-quantum signatures, if added, come as a later suite.
  - R-K2: suite 1 has no key encapsulation; X-Wing through HPKE is removed with nothing in its
    place; linked devices pass folder keys as key strings over the authenticated device channel;
    XChaCha20-Poly1305, BLAKE3's labelled modes, Argon2id and the transport are unchanged.
  - R-K3, as specified: the write secret is 32 random bytes; `folder/signing-key` and
    `folder/data-key` derive the signing seed and the data key from it; the folder ID is
    `H("licketysync/v1/hash/id/folder", be16(suite) || folder_vk)`; the sealed key's secret is an
    access key derived from the data key (`data/access-key`), so every tier derives the folder ID
    and the access key; read key = verification key + data key, sealed key = verification key +
    access key, write key = write secret; Bech32m prefixes `lsw`, `lsr`, `lss`; the words are BIP39
    English over the write secret.
  - R-K4: no writer cap; an `IndexRequest` lists at most `MAX_CURSORS_PER_REQUEST` (16 384) cursors
    within a device-ID range (`after`, `through`), a round of range requests covers every writer, a
    responder keeps no state between requests, and every per-connection table is bounded by a
    constant; the residual (a write holder can make every peer store and compare any number of
    writers) is stated (threat model §3.6, TM-22).
  - R-K5: records of one device at one sequence number are concurrent versions in the canonical
    order (ascending `seq`, then record hash), stored and applied, with no fork, withdrawal,
    evidence or blame; three things make them, a write holder signing twice under its own ID, a
    write holder signing under another's, and a device restored from a backup.
  - R-K6: no version vectors and no per-device counters in records; each record names in
    `supersedes` the record hashes of the heads of its path that its writer held (at most
    `MAX_SUPERSEDES`, 16); heads are the versions no held record supersedes; two or more heads are a
    conflict, all kept; a record naming a version not yet held waits and makes no false conflict; a
    restored device's edit conflicts instead of overwriting; `seq` is capped at `MAX_SEQ` (2^62);
    history compaction (later) must keep enough of each replaced version to tell it apart (open
    item).
  - S-1: one folder proof for every tier, possession of the access key bound to the transcript and
    the role; the tier is reported for display only; the write proof, the read proof and
    `data/read-proof-key` are gone.
  - S-2: no Folder record for now (no revision, keep-the-greater rule, `required_features`,
    `FEATURE_REQUIRED` or pause on a missing feature); readers decode every format code their release
    implements and treat any other as a writer fault; features are negotiated in the Hello; a
    folder-level requirement is a later phase's item if ever needed.
  - S-3: any peer with the folder open may request any chunk hash; `CHUNK_NOT_FOUND` is an ordinary
    answer; the chunk-request permission rule and the 64-entry unknown-hash set are gone; requests are
    bounded only by `max_requests_in_flight`.
  - S-4: no "written by" display; device IDs are sync keys only.
  - PUSH-1: one "round owed" flag per folder per connection, set by an empty push and by a marks
    overflow; the owed round starts once the current reply completes and no sooner than
    `INDEX_RESYNC_INTERVAL` after the previous owed round began, and after any round under way has
    finished (decision: never abandoning a round, so that every round finishes however often the
    flag is set), going before a due listed request; one set during an owed round owes the next.
  - PUSH-2: pushes start as soon as the folder is open on the connection.
  - MARK: a range request clears only the marks in its range set before it was sent, and a listed
    request the marks it lists; a later mark stays for a listed request.
  - DUP: a record's hash is looked up before its signature is verified, and an exact duplicate is
    ignored unverified.
  - DIGEST: digests are cached per writer per `seq`, extended or recomputed from a low-landing
    record's `seq` up, and read, never recomputed, when serving; the O(C·n) cost a write holder can
    force is a stated residual (threat model §3.6, TM-22).
  - UNLINK: unlinking keeps the archive as ordinary files outside the hidden directory; before
    removing someone the app advises pausing the folder and restoring from the archive (`keys.md`
    §7.3, §7.4; TM-35, TM-42).
  - AK: the access key keys nothing itself: `handshake/hint-key` and `handshake/payload-key` derive
    from it, and the hint and proof key are keyed hashes under them with no label in the input.
  - WORDS: entry is whitespace-separated and case-insensitive, takes a word or a unique prefix of four
    letters or more, and refuses in this order: a count other than 24 (naming the count), the first
    token that is neither (naming its position), a bad checksum (naming no position); a later suite
    defines its own word form; the threat model notes that the words look like a wallet phrase.
  - POINTS: Hello's device key, and every verification key in a key string, must be canonical and
    not of small order (`PROTOCOL_ERROR` in the Hello), so one key has one ID.
  - NUMBERS: the drafts never shipped, so their numbers and labels carry no compatibility duty;
    `reserved` is a reading aid, and the never-reuse rule applies from the first release.
  - Decision: a rename is one record at the new path whose `supersedes` names the old path's heads
    (and the new path's, if any), so the old path keeps no head and needs no separate tombstone.
  - Decision: `supersedes` is a set: producers write it sorted and without repeats; verifiers do not
    check the order and count a repeat once.
  - Decision: a record also waits while a record it names waits, so a chain that arrives out of
    order waits as a whole; heads count only applied records that are not waiting, both as versions
    and as replacing one; an opaque record is held (a record naming it does not wait) but replaces
    nothing; a path with more than 16 heads stays a conflict until a later write names the rest.
  - Round 2 (R2 NIT1, NIT2): the display order of a path's heads is non-tombstones first, then
    (decision) directories before files, since a directory's children need it at the path, then the
    greater `mtime_ns`, then the smaller record hash; the first sits at the path, all tombstones
    mean deleted, and every other non-tombstone head whose content differs becomes a conflict copy;
    content differs when the kinds differ or two files' `plain_hashes` differ (two directories, or
    two files with equal `plain_hashes` whatever their times and modes, do not); so a file beats a
    tombstone with no copy, and a directory beats a file, which becomes a copy.
  - Round 2 (R1 N4): a rename whose old and new paths have more than 16 heads together names the old
    path's heads first, in display order, then the new path's, up to 16; the rest stay heads.
  - Decision, with round 2 (security N4): a record that names a version no peer holds waits for good
    (a stated write-holder residual); a waiting record writes a log line when it starts to wait and
    raises an informational issue naming the record once at least one peer has the folder open and
    a round with every peer that has it open has completed since it began to wait.
  - Round 2 (security N5, R1 N2): the one exception to "same records, same heads" is release skew: a
    `kind` an older release does not know is opaque there; so a `SealedMeta` kind, like a
    compression code, joins the baseline if added before 1.0 and needs a folder-level requirement if
    added after.
  - Round 2 (security N3): an unverified gap on a push may still set a mark, bounded by
    `MAX_MARKED_WRITERS` per folder per connection, whose overflow owes one round at most once per
    `INDEX_RESYNC_INTERVAL`; stated in the no-blame rule.
  - Round 2 (security N2): the tier a peer reports is shown marked "reported", like a device name.
  - Decision: the gap check also runs before verification: a gap on a push is ignored unverified, and
    a gap or an out-of-scope writer in a reply is a sender violation whatever the signature, so every
    signature a peer verifies either stores a record it lacked or closes the connection (TM-22).
  - Decision (with S-4): every writer-fault issue names the record (hash, and path where the seal
    opened), never the device a record claims.
  - Decision: a device whose next `seq` would pass `MAX_SEQ` draws a new device seed and so a new
    device ID; unreachable in practice, since records are held contiguously from 1.
  - Decision: a round's split rule is ascending device IDs, at most 16 384 per request, each
    request's `through` the last writer it lists and the last request's empty.
  - Decision: the owed empty push waits in order like a reply and is never dropped.
  - Decision, with round 2 (R2 SF1, security SF-A, R1 N1): `CHUNK_BUSY` exactly when the holder's
    unsent bytes are at least `MAX_SEND_QUEUE / 2` as it dispatches the request; a queued request
    holds only its hash and the chunk is read from storage only as it is sent; after `CHUNK_BUSY` the
    requester sends no chunk request on that connection for `CHUNK_BUSY_BACKOFF` (1 s, doubled up to
    64 s only by a busy answer to a request sent after the current backoff ended, back to 1 s after a
    `CHUNK_OK`), one timer per connection; after `CHUNK_NOT_FOUND` it keeps no state for the hash and
    asks other peers; TM-22 states that a key holder of any tier, under any number of device
    identities, can pin up to `MAX_SEND_QUEUE` per connection for as long as it keeps the connection
    alive (a trickling reader is never closed by `IDLE_TIMEOUT`), so the phase 1 connection limit is
    what bounds the total.
  - Round 2 ruling on the stall the reviser raised, with the final confirms: `FolderStatus` gains
    `chunks_stored` (field 6), the chunks the device has stored for the folder since the folder
    opened on the connection (0 at first, never falling), and a change in it alone sends at most one
    Status per second per folder per connection. A requester asks a peer for chunks in passes, in
    ascending `cipher_hash` order, keeping only its position; a `CHUNK_NOT_FOUND` does not pause the
    pass; after a pass that got any, the next pass to that peer for the folder starts only once the
    peer's Status shows a greater `chunks_stored` or a round with it completes, and no sooner than
    1 s after the latest `CHUNK_NOT_FOUND`; the trigger is evaluated at most once per
    `STATUS_INTERVAL`; per folder per connection the state is one position, one number and one time,
    nothing per hash.
  - Spec touch before the pair lands (KEYS-SF3): a key-string payload of at least 2 bytes is judged
    by its suite first (0 malformed, not implemented "this key needs a newer release"), then by its
    length under that suite; a payload under 2 bytes is malformed.
  - Spec touch (Q1): a directory record with chunks, and a file record that is not a tombstone with
    `size > 0` and no chunks, are writer faults (step 6).
  - Spec touch (Q2): NFC is the writer's duty only; readers check the rest of the path grammar and not
    normalisation, so Unicode-table differences between releases cannot split peers; residual: a
    write holder can write non-NFC names, which are then distinct paths.
  - Spec touch (Q3): a chunk-pass trigger that comes inside the `STATUS_INTERVAL` window is deferred by
    one pending bit per folder per connection and evaluated when the window ends, never dropped.
  - Spec touch (Q4, Q5): `protocol.md` §8 says which crate checks each vector item (heads and cached
    digests are the index crate's); every protocol constant, `MAX_SEND_QUEUE` included, is defined
    once in the protocol crate and imported by the engine and the runtime.
  - Round 2 (security N1): a device holds a chunk for the folder when it has the blob and holds a
    record naming its `cipher_hash`; threat-model §5 lists that `CHUNK_OK` against `CHUNK_NOT_FOUND`
    shows any peer with the folder open which chunks a device holds, and so, under selective sync or
    "free up space", which files it keeps locally.
  - Decision: the folder proof's suite check stays, folded into REJECTED; `ProofStatus` has
    `ACCEPTED` and `REJECTED` only; the payload is the tier alone (2 bytes, 18 sealed).
  - Decision: compression codes 0 to 3 stay named; phase 0 implements and writes 0 only; a writer
    uses another code only once every supported release of major 1 reads it: a decoder added before
    1.0 joins the baseline, and a code added after 1.0 needs a folder-level requirement first.
  - Decision, with round 2 (R2 NIT6, security SF-B): on a device with no operating-system
    authentication prompt (a headless box), the key store's passphrase stands in for it; the rule
    fails closed: the prompt or passphrase is asked at that moment, every time (an unlocked store, a
    running daemon or a process holding the API token does not count), and a device with neither
    refuses to show, export or link a write key until the person sets one; a read or sealed key is
    shown on explicit action alone, since neither can change anything.
  - Decision: Padmé is listed in `suites.md` as the one padding scheme written in this workspace, and
    TM-5 permits it by name.
  - Decision: the folder ID grants no access but lets its holder confirm and track the folder; logs
    redact it by default and error values may carry it.
  - Decision: `base64` 0.23 (default features off, `alloc` only) is approved for the link's `c`
    parameter only; `bech32` moves to 0.12 and its error-correction API is barred.
  - Decision: Argon2id and the key store are phase 1's; the RFC 9106 vector lands with them.
  - Decision: label vectors are for `derive_key` labels only; the other labels are covered by the
    vectors of what they compute; handshake vectors use a fixed transcript hash and cover both roles.
  - Decision: `keys.md` §2.2 (the Folder record) and `protocol.md` §4.6 (key records) are removed and
    the sections after them renumbered (discovery is `keys.md` §2.2, chunks `protocol.md` §4.6); both
    files say where each section went.
  - Kept from the drafts' rewrite: the handshake hint and proof key keyed by (now through) the access
    key, with the folder ID in their input, so relays and anyone who knows only a folder ID cannot
    open a proof and a key made from two folders' halves fails at the hint; one FolderProof per folder
    per connection, a repeated hint malformed, `MAX_PROOFS_PER_CONNECTION` 256, `sealed` 16 to
    1 024 bytes; marks bounded by `MAX_MARKED_WRITERS` (1 024); `REPLY_PAGE_TIMEOUT` restarts on a
    push that brings a stored record; pushes go to every connection where the folder is open except
    the one the record came by; reply pages may end anywhere; `MIN_MESSAGE_SIZE` stays 8 MiB; a
    folder's suite is fixed by its keys and a record under another suite is malformed; Hello's device
    key is `be16(suite) || ed25519_pk`, 34 bytes; a device holding records under its own ID at or
    above its next `seq` moves its counter past them; names have no key of their own; chunk
    associated data is the folder ID and sealed metadata's `folder_id || device_id || be64(seq)`; the
    local key store holds the device seed and one key per folder and nothing derived; linked devices
    pass key strings at most at the sender's tier, only over QUIC or TCP with TLS 1.3; only the
    write key has words; a device joining a re-shared directory adopts matching files and keeps a
    differing one as a conflict copy, and a directory belongs to at most one folder on a device.
  - Labels: added `folder/signing-key`, `folder/data-key`, `data/access-key`, `data/chunk-key`,
    `data/chunk-nonce-key`, `data/chunk-hash-key`, `data/record-key`, `handshake/hint-key`,
    `handshake/payload-key` and `hash/writer-digest`; `key/ed25519` now derives only the device key;
    removed every `identity/`, `epoch/` and `wrap/` label, `folder/root-seed`,
    `folder/chunk-hash-key`, `key/ml-dsa-65`, `key/x-wing`, `hash/id/identity`, `hash/id/key`, the
    keyed `handshake/folder-hint` and `handshake/proof-key`, and the `sig/` labels `folder`,
    `folder-proof`, `grant`, `grant-pop`, `rotation`, `wrap`, `revocation`, `suspension`, `lift` and
    `root-rotation`; the registry has 25 labels.
  - Plan passages this contradicts, for the plan scribe: "Writers cannot equivocate or roll back"
    (.140303: equivocation is not flagged, R-K5, and records name the versions they replace, not
    their predecessors; the rollback half stands); the index-sync decision (.173523) on forks, head
    hashes and fork pushes; "Capabilities" (.46197) and step 3 (.45435) on key IDs in the folder proof
    and on a folder's required features naming compressions (S-2); the protocol decision .164566
    (required features; Hello key IDs); the device-name decision .175973 (a folder proof "which
    anyone who knows the folder ID can open"); the crate list in "Security" (.99866: x25519-dalek,
    ml-kem, ml-dsa, age) and the unaudited post-quantum crates (.163702); hybrid key wrapping and
    X-Wing (.137539, .162513, .155116); hash-chained records against equivocation and authenticated
    key wrapping (.146253); records naming predecessors and equivocation flagging the key (.166311);
    the hardening table .147467 row .148967 (cell .149084, "Records name the hashes of their
    predecessors"; cell .149067, "Version vectors"); "AI and agent access" (.172120) on recovery
    words; "Linked devices" (.63931); version vectors in the Sync engine list (.48214 index, .49884
    conflicts, .122706 ordering), "Index growth" (.55484: tombstones as path hash plus version
    vector, vectors pruned when a device leaves), "Folder keys" (.63233: device IDs only in version
    vectors), the feature table cell .116412, the comparison table cells .130154 and .131727, the
    tests paragraph .98886 (property tests for version vectors) and the stable browser device ID
    (.182215: version vectors small); the "Key model simplified" decision and key table
    (.189713, .185935, .186396: the sealed key is the verification key and the access key, not the
    folder ID, and device IDs are sync keys, not vector entries); "Which devices use which key"
    (.106256: no device is shown as a record's author, S-4); the deletion brake (.121980, .126097)
    covers a device's own scans, and deletions from peers are not braked.
  Reviewed (2026-10-22) in rounds by fresh-context agents (Claude Opus 5.5), the security-reviewer
  pass among them; authors a5628fc094247fa8f (first draft) and acf6575edad08cf51 (revisions). Round
  1 on c5dcf1c: correctness a67a49385587fed85 blocked by 3 findings, clarity ae4109c83e24e3e8e
  blocked by 1 and security aff4a9adfaf5151c8 blocked by 6; the rulings R-K6 and S-1 to S-4, with
  the owner's answers, were applied. Round 2 on 4c83a57: correctness clean, clarity clean with 1
  should-fix, security blocked by 2, fixed in 0d68aaf and bfb5518. Final confirms: clarity clean on
  cd2ac95; security clean on bfb5518 and on the last touch, 5d78a87 (before the rebase). The merge
  agent wrote this record; it was not re-reviewed; rebased onto 28bf4da.

- The Nightly workflow fixed forward after runs 39576345810 (2026-10-21) and
  39755196041 (2026-10-22) on `main`, and cargo-mutants and OpenSSF Scorecard
  moved to weekly workflows, as the plan's checks table has them (the
  coordinator's ruling). OpenSSF Scorecard failed in 18 s each night:
  scorecard-action v2.4.0 pulls its image from gcr.io, which now refuses it
  ("requires billing to be enabled"); v2.5.0, Dependabot's pull request 5,
  pulls it from ghcr.io. It now runs from `scorecard.yml`, weekly and on
  demand, a workflow of its own because publishing the results holds the
  whole file to Scorecard's rules (no top-level env or defaults or write
  permission, id-token: write on its job only, only approved actions in that
  job), which its header now spells out; the job's permissions were already
  what publishing needs. cargo-mutants needs some 20 hours for the 1,371
  mutants of the keys and engine crates (about 50 s each), so the single
  nightly job was cancelled at GitHub's 6 h limit on 10-22, and on 10-21 it
  stopped after 2 h 44 min when its runner was shut down, not because of
  survivors. It now runs from `mutants.yml`, weekly and on demand, as 16
  jobs, each one shard (`--shard k/16`, dealt round-robin, about 86 mutants
  and 80 minutes today) through the new `ci/mutants.sh`, which stops the
  shard after 180 minutes (the job after 210), prints the counts and every
  surviving and timed-out mutant in the log and the job summary, and fails
  when the unmutated tree does not build or its tests fail, when the shard
  runs past its budget, or on any other cargo-mutants error; each shard
  uploads its `mutants.out`. cargo-fuzz passed in 17 s without fuzzing
  anything: install-action has no cargo-fuzz (its `cargo-fuzz` ref is a
  branch whose action installs nothing, with a warning), and `for t in
  $(cargo fuzz list)` ignored the "no such command" error. It would have
  failed even installed: `cargo fuzz run` in `fuzz/` picks stable through
  `rust-toolchain.toml`, which refuses the sanitizer flags. Now cargo-fuzz is
  built from crates.io with `--locked`, the new `ci/fuzz-targets.sh` lists the
  targets (it fails when the listing fails, and with no target it prints a
  notice and the fuzz jobs are skipped), and each target, eight today, runs
  as its own nightly job with `cargo +nightly fuzz run` for 30 minutes over
  its corpus and committed seeds, uploading the crashing input when it
  fails. This is the first nightly that fuzzes the seven keys decoders
  (`frame_decode` is still the placeholder), so a crash now turns the run
  red. The tools these workflows install are pinned like the supply-chain
  tools: cargo-mutants 27.1.0 and cargo-careful 0.4.10 through install-action
  with `fallback: none` (cargo-careful was `cargo install` of the newest),
  cargo-fuzz 0.13.2 through `cargo install --version`; `gate.sh` checks that
  each is installed at that version (cargo-careful has no `--version`, so for
  it the version `cargo install` recorded) and that its workflow installs it
  only as pinned, and `bootstrap.sh` (outside this repository) installs those
  versions. `ci/test-mutants.sh` and `ci/test-fuzz-targets.sh` test both
  scripts on stand-ins for the tools (exit codes, budget, listing failure,
  empty list, unsafe or non-ASCII names, the signal the budget sends);
  `gate.sh` runs them, a new `ci.yml` job runs them on every push, and the
  scheduled workflows run them before the real tools. The scheduled jobs check out
  without persisted credentials; mutants run 12 shards at a time (about 160
  minutes in all) and one run at a time, keeping `mutants.out` for 14 days
  and fuzz crash inputs for 30. `mutants.out` is ignored by git. Decisions
  for the plan: surviving mutants, and mutants whose tests run past 300 s, are
  reported, not failing, until the end of phase 0, while the keys crate is
  reworked to the shared-key model, and are revisited then (2026-10-22);
  mutation testing runs weekly (Saturdays) and on demand, in 16 round-robin
  shards, each held to a budget well inside the job limit, and gains shards
  when one nears it; Scorecard runs weekly (Saturdays) and on demand from a
  workflow of its own; nightly fuzzing runs one job per target;
  cargo-mutants, cargo-fuzz and cargo-careful are pinned like the
  supply-chain tools; before 1.0, a fuzz crash in a decoder is handled
  through a private security advisory. Reviewed (2026-10-22) on 1c3477d by
  two fresh-context agents (Claude Opus 5.5): correctness a1cb318c13cfcad3b,
  clean with 1 should-fix and nits, and security a64459b4eff497e1c, the
  security-reviewer pass, clean with nits. The accepted items were applied in
  this commit; confirmed clean 2026-10-22 by a1cb318c13cfcad3b for both
  reviewers; the merge agent wrote this line.
- CI's supply-chain tools pinned to exact versions, the ones `gate.sh` now
  requires: cargo-deny 0.20.2, cargo-audit 0.22.2, cargo-machete 0.9.2 and
  cargo-vet 0.10.2. Run 39160240196 on `main` (877bb14) failed at `cargo vet
  --locked`: install-action's "latest" cargo-vet was 0.10.0, because 0.10.1
  and 0.10.2 are on crates.io without release binaries, and 0.10.0's formatter
  wants the double quotes inside one multi-line `notes` string in
  `supply-chain/imports.lock` (an imported Google audit of `quote`) escaped,
  which 0.10.2, the dev machine's, neither writes nor asks for; the two forms
  are the same TOML. cargo-vet stays at 0.10.2, so `supply-chain/` does not
  change: it is the newest release, it wrote the store, and it is the only
  release that knows the trusted-publishing form of wildcard audits and
  trusted entries, which imported audit sets may start to carry. CI builds it
  from crates.io with `cargo install cargo-vet --version 0.10.2 --locked`, as
  it does cargo-geiger, rather than through install-action's fallback. The
  other three, which CI happened to get at the dev machine's versions, are
  pinned in install-action (which checks each download's SHA-256) so that no
  new release changes what passes without a commit; nightly's cargo-audit
  too. Both install-action steps set `fallback: none`, so a pinned version
  missing from install-action's manifest fails the job instead of going to
  cargo-binstall, which can fetch an unverified binary and is handed the
  job's `github.token`. `gate.sh` now checks these four and semgrep before
  its first step. When an installed version differs it stops and prints the
  `cargo install` command; when `ci.yml` or `nightly.yml` installs one of the
  four any other way than its one pinned line (an install-action `tool:` item
  without `@version` or with another, an install-action step named after the
  tool, or another `cargo install` line; comments do not count), it stops and
  prints what the workflow has. `bootstrap.sh` (outside this repository)
  installs those versions, and `CONTRIBUTING.md` lists them. Dependabot
  cannot see the pins, so each weekly Dependabot review checks the four for
  new releases; a bump is one reviewed change to both workflows, `gate.sh`
  and `bootstrap.sh`. Decisions for the plan: CI supply-chain tools pinned to
  exact versions, bumped by hand at the weekly review; cargo-vet installed in
  CI from crates.io, not as a prebuilt binary. Reviewed (2026-10-22) on
  72e921b by two fresh-context agents (Claude Opus 5.5): correctness
  a6f7c6ef812de9c87, clean with 3 nits, and security a025f3b6e57384ba1, the
  security-reviewer pass, blocked by 2 should-fixes. Every accepted finding
  was applied in this commit; confirmed clean 2026-10-22 by a025f3b6e57384ba1
  for both reviewers; the merge agent wrote this line.
- CI fixed forward after run 39148844992 on `main` (b94dd0d), where four jobs
  failed, with the rulings on its three reviews. cargo-audit: `deny.toml`
  pointed cargo-deny's `db-path` at `~/.cargo/advisory-db`, which is
  cargo-audit's own clone; on a fresh runner cargo-deny ran first and left its
  checkout there, and cargo-audit then refused to clone into the non-empty
  directory. The line is gone, so cargo-deny keeps its default,
  `$CARGO_HOME/advisory-dbs`; nothing is ignored and both tools stay strict.
  `gate.sh` had the same fault on any fresh machine; the dev machine passed
  only because cargo-audit's clone was there first. Semgrep: `semgrep --test`
  read the header of `.semgrep/tests/project.rs`, which spelled the annotation
  form out, as two annotations, and it fails unless every rule the file names
  has a finding there, while `no-expect-on-remote-data` had only an `ok` case.
  The header no longer spells the form out, the rule has two `ruleid` cases and
  a second `ok` case, and its paths include `.semgrep/tests/**` as the blake3
  rules do. The scan step, reached for the first time, then flagged
  `std::env::args()` in the `cli` and `sim` binaries under the community rule
  `rust.lang.security.args.args`; both skip the program name and read only the
  arguments after it, so each line carries a `nosemgrep` comment for that one
  rule with the reason. CI's image is pinned to `semgrep/semgrep:1.181.0`, both
  commands run with `--metrics=off`, and the scan with `--timeout 60` (a
  review run saw the community unsafe-usage rule time out at the default 5 s on
  two keys test modules, which `--error` lets pass). `gate.sh` now runs both
  commands and requires semgrep 1.181.0 (`pipx install semgrep==1.181.0`;
  `bootstrap.sh` installs it). cargo-geiger: 0.14 exits 1 after any warning,
  and it warns about every file a dependency compiles in that it does not scan
  (38 for the keys crate: README files included as documentation, one C and
  one C++ source of `cc`). `ci/geiger.sh` runs it once per crate in its own
  target directory (`$CARGO_TARGET_DIR/geiger`, as it cleans what it scans)
  and accepts that exit only when the printed count matches and every warning
  names a file with a known non-Rust extension or a generated Rust file that
  `ci/geiger-baseline.txt` accepts by producing package and file name (serde's
  and serde_core's `private.rs`, read and free of unsafe code); any other
  unscanned file, a package with no metrics, another exit code or a build
  error fails. It holds every crate's five used unsafe counts (functions,
  expressions, impls, traits, methods) to the baseline, today keys 95 4352 23
  2 63 and every other crate 0: any difference, up or down, fails and prints
  the line to write, as do a crate without a line, a line for a crate that is
  gone, and a cargo-geiger other than 0.14.0, which CI now installs by version
  (missing-tool and version messages print the install command). This
  enforces the plan's checks table ("the count may not rise") more strictly,
  per the coordinator's rulings of 2026-10-18; TM-7 in `spec/threat-model.md`,
  which said no job compares the count, now says this. `gate.sh` runs it, so
  its comment that the report cannot fail is gone, and `ci/test-geiger.sh` (48
  cases on a stub `cargo`) tests it in `gate.sh` and CI. gitleaks:
  `gitleaks/gitleaks-action` needs a licence key for a repository an
  organization owns, free but issued on registration at gitleaks.io and kept as
  a secret, and from v2 on the action is no longer MIT-licensed. The job now
  runs the gitleaks 8.30.1 command-line tool (MIT), installed by
  `ci/gitleaks-install.sh` after checking the SHA-256 its release publishes
  (the script says how to move the pin, which Dependabot cannot see), over
  every commit of every fetched branch, with the checkout's token not kept.
  `ci/gitleaks.sh` ignores inline `gitleaks:allow` comments, redacts, and on a
  finding prints only rule, file, line and commit from a JSON report. Run for
  the first time, the default rules reported 86 `generic-api-key` hits, all
  lowercase hex in the keys crate's committed test vectors (`spec/keys.md`
  section 9); `.gitleaks.toml` drops a `generic-api-key` finding only when the
  file is a JSON file directly under a crate's `tests/vectors/` and the value
  is lowercase hex, and its header says what that still misses. `gate.sh` runs
  `ci/gitleaks.sh tree` over the working tree when gitleaks is installed, its
  one optional step. `CONTRIBUTING.md` says that the agent reviewing a
  Dependabot update writes changed geiger lines on the pull request's branch.
  Dependabot's gitleaks-action pull request no longer applies. Reviewed
  (2026-10-18) by three fresh-context agents (Claude Opus 5.5) on 3933fa9, one
  of them the security-reviewer pass; the author was a622ea95e66fe14db.
  Correctness aa5a81197d6b824bb blocked by 4 should-fixes, quality
  a5efcd22c48e90e11 by 5 and security a6e1f1c31221080e6 by 3; none found a
  blocker. Every finding was ruled on by the coordinator and every accepted one
  applied in 216bb6e (this commit before its rebase and review record). To save
  credits, the security reviewer alone confirmed 216bb6e on behalf of all three,
  and found it clean. Rebased onto 9e26fdb (the specification follow-up below);
  the only conflict was this changelog, and the TM-7 edit merged cleanly beside
  that change's other TM edits. The merge agent wrote this review record, which
  was not re-reviewed.

- Specification follow-up from the index crate's review: device admission per write key
  (ruling 33, which replaces ruling 31's mechanism, as amended by ruling 34 and the
  round-2 rulings), the direction "keys owns hashing" (ruling 13b as amended), and spec
  items from the protocol crate's reviews. `protocol.md` §4.4 step 6: a peer counts a
  device ID of a write key from a seq-1 record that has passed steps 3 to 5, so a read,
  sealed or not chain-valid key counts nothing and takes no writer slot, and it admits
  the `MAX_DEVICES_PER_KEY` (256) lowest counted IDs in unsigned byte-wise order; the
  invariant is that every admitted ID's seq-1 record is stored and served. The normative
  order is step 3 (forged), step 4 (write tier), step 5 (validity), then (1) excluded,
  (2) the folder bound, (3) count, admit and evict, then gap, duplicate and fork. A
  record under an ID above the 256 admitted ones is refused validity-only at any `seq`,
  before the gap and duplicate tests, blaming no one, with an Issues entry against the
  key once per key and device for a verified record; a peer may make that test earlier,
  after step 1, and before the signature it is a log line only, so a forged record under
  an excluded ID may be refused either way (both conform; the reference vectors verify
  first). A lower ID evicts the highest admitted writer: its chain is withdrawn as
  fork 1 would withdraw it (archive and deletion brake), but it is never served or
  forwarded, may be discarded once the archive has its paths and every connection open
  at the eviction has closed (the chunks it names are served until then; a sealed peer
  discards at the same point), raises an Issues entry naming the evicted device
  (exclusions and evictions coalesce per key), and is not a fork and causes no fork
  push. Exclusion only grows and each peer persists every key's admitted IDs (step 7),
  so peers that hold the same key records and have received the same seq-1 records admit
  the same IDs in any order. `have` and advertised cursors list admitted writers only
  (§4.5), so evictions cannot push `have` past its bound. A folder-bound refusal also
  refuses that writer's later records in the same reply (or push), never a gap, and the
  writers refused in one reply are bounded by `MAX_WRITERS_PER_FOLDER`, more distinct
  writers in a reply being a sender violation. The `MAX_WRITERS_PER_FOLDER` residual now
  names who reaches it (a `may_share` write key minting 63 keys, fewer when honest
  writers hold slots, the holders of 64 write keys acting together, or an honest folder
  that large), its effect (refused honest newcomers, divergence, a refused writer's
  chain re-sent up to once per `INDEX_RESYNC_INTERVAL` per connection) and its slots (an
  eviction frees one only for the evicting ID of the same key). Writer side (ruling 34,
  `keys.md` §4 and §4.2): a device with no admitted chain under a key writes no first
  record under it once it knows of 256 counted IDs; a device that joins through a
  `may_share` write key mints a child key of its own by default, while it sees the
  parent below its `MAX_KEY_RECORDS_PER_SIGNER` quota (the folder-quota cost is stated),
  and the browser client does so once per installation, never per session; a device
  whose own ID is excluded or evicted re-records its current paths under a key of its
  own and does not archive its own user's files (an engine rule); and the specs state
  plainly that an eviction withdraws the evicted device's past writes under the key on
  every peer (archive, 30 days), that devices starting under one key in a partition can
  evict one another, and that a device writing before it sees the lower IDs has those
  writes refused. Every claim that honest growth "never" loses a key's history is gone.
  Updated with it: the §4.4 definitions, step 3 (a pointer to the early test), the fork
  and gap bullets, step 7 and the guarantee sentence (two stated exceptions until
  phase 7); §3.1's push coalescing; §4.5's `Cursor` and `have` comments, the responder
  rule and forwarding (never an excluded or evicted writer's records); §5's no-blame
  rule, the Forged, Sender violation, Excluded device ID, Eviction and Validity-only
  rows and the per-connection limits; both constants rows; vector 6, whose
  device-admission cases (a) to (n), written as starting state → input → outcome, add a
  read key's seq-1 record, a forged low-ID record, a fork at seq 1, a restart, a forged
  excluded record, a folder-bound refusal followed by seq 2 and 3, and a chain split
  across pages; and vector 7 (`have` with 16 384 admitted and one evicted writer). From
  the protocol crate's reviews: §2 says a `bool` other than 0 or 1 and a `uint32` of
  2^32 or more are malformed (N5); a `ChunkReply`'s `data` is at most 4 325 416 bytes,
  longer malformed (N7); `missing_features` holds up to 33 entries, 32 features and a
  suite (N10); a chunk request follows only a record received from the holder or covered
  by its cursor, no longer one the requester sent (W2 SF1); a new `REPLY_PAGE_TIMEOUT`
  (10 min) closes with `TIMEOUT` a reply that brings no next page, counted from when the
  request left the send queue and restarted by pages of the peer's on-open key set,
  pages of replies to the requester's own requests and `CHUNK_OK` replies, not by
  `CHUNK_BUSY`, Status, pushes or `Unsupported` (W2 SF2, §4.5, §4.6, §5, constants); an
  unknown non-critical type is answered with `Unsupported` at most once per type per
  connection (W2 NIT3); §3.5 step 5 states what an outsider's self-made leaf grant still
  costs; vectors 1, 5, 7, 8 and 9 cover these. `threat-model.md`: §3.5, §3.6 (Can and
  Cannot), TM-13, TM-14, TM-16 (evictions reported; in phase 7 a cutoff can restore a
  forked chain but not yet an evicted one), TM-17, TM-20 (Unicode format characters in
  device names and Close details stay admitted and the UI isolates bidirectional text)
  and TM-22 (what an unauthenticated peer costs; a per-connection verification budget is
  a phase 1 engine item). `suites.md` §2.4: only `keys` calls BLAKE3, in its labels
  module, stated as the target with today's state beside it; `protocol` is to take the
  folder hint and the proof key from `keys` and build the transcript hash with its
  labelled hash; `index` uses `keys`'s record hash; every label is a `const` in `keys`'s
  registry; the change that lands the protocol crate removes the `licketysync-protocol`
  wrapper from `deny.toml`'s `blake3` and `chacha20poly1305` entries and the Semgrep
  exclusion of `crates/protocol/src/hash.rs`. `suites.md` §3.1 now says what `deny.toml`
  holds (`openssl`, `openssl-sys`, `md5`, `sha1`, `rust-crypto`, `pkcs8`, `der`, `spki`
  and, until `net`, `ring` banned outright; wrappers for the crates `keys` uses and
  those beneath them) and that `deny-production.toml` exists. Decisions for the plan
  (also in the notes' decisions-pending): ruling 33 as amended by ruling 34, a deviation
  from the plan's "Issued keys" (.63233, "any number of devices can use the same key"):
  any number may read, at most 256 may write under one key, and a device that joins
  through a `may_share` write key writes under a child key of its own by default;
  `REPLY_PAGE_TIMEOUT` (10 min) and its restart rule; the reply-or-push rule (a
  folder-bound refusal refuses its writer's later records in the same reply or push);
  decision .173523 becomes "a peer holds at most MAX_WRITERS_PER_FOLDER, 16 384 admitted
  writers, refusing more without blame, and admits for each write key the 256
  (MAX_DEVICES_PER_KEY) lowest device IDs it has counted, a lower one evicting the
  highest"; ruling 13b as amended, only `keys` calls BLAKE3, which refines .177123; the
  dependency direction keys ← index (keys ← protocol is already in the plan, .177123); a
  plan correction, key strings are 113 characters, not "about 100" (.63233); phase 7
  items: a Revocation cutoff that names a writer the lowest-256 rule excluded, restoring
  an evicted chain by a cutoff, and convergent admission with slot freeing for
  `MAX_WRITERS_PER_FOLDER`; engine items: a per-connection verification budget
  (phase 1), and re-recording an excluded or evicted device's paths under its own key.
  Reviewed (2026-10-18) by six fresh-context agents (Claude Opus 5.5) in two rounds of
  three, each with a security-reviewer pass, since this change touches keys and the
  protocol, and then by delta confirms from the second round's three; the author was
  a592da16a093b3de4. Round 1 on 74445c9 (ruling 31's over-limit evidence and the 13b
  wording): security a632b1c1d055a59ef blocked by 2, and the mechanism was replaced by
  ruling 33; reviewer 1 a4f73fc638a6173c4 and reviewer 2 a87b647d2e7036b0b stopped early,
  since the text was being replaced, and delivered their drafts (blocked by 1 and by 2),
  which the revision c3e2c06 took in. Round 2 on c3e2c06: reviewer 1 ad3dbf94dc9497dcd
  blocked by 4, reviewer 2 a95e0d4f59cec4e1d blocked by 2 and security abdbe86aa754f3651
  blocked by 3 blockers and 3 should-fixes, all ruled as ruling 34 and the round-2
  rulings. Round 3, the same three on 11c2d0b: reviewer 2 clean with two should-fixes,
  reviewer 1 blocked by 2 should-fixes and security by 4 (the reply deadline, discarding
  an evicted writer's records, the per-reply set of refused writers, default child
  minting), all ruled. Final confirms: reviewer 1 on 6edb02f clean with two nits, one of
  them (a page waiting behind key-record pushes on a slow link) left as a follow-up for
  the next specification change; security on 6edb02f blocked by 1 should-fix (a reply
  spanning an eviction at the folder bound, reviewer 1's other nit), fixed in ca7172f
  (this commit before its review record), which security confirmed clean. Every other
  finding was fixed as the coordinator ruled on it and confirmed by a reviewer on a
  later version. Main had not moved from b94dd0d, so nothing was rebased. The merge
  agent wrote this review record, which was not re-reviewed.

- Keys crate, phase 0 (`licketysync-keys`), built to `spec/keys.md` and
  `spec/suites.md` as main holds them (cfc41da and a544ad5, copied into `spec/`
  for the label-registry test) and to the rulings of 2026-10-17 numbered 8 (as
  amended), 13b and 16 to 23, which the next spec commit states. Under ruling
  13b the crate owns every cryptographic primitive, label, identifier and
  `SignedRecord`, and never depends on `licketysync-protocol`, which will depend
  on it. What it holds: the label registry with the four BLAKE3 uses behind
  typed label constants, each hasher that held key material wiped after use
  (`labels`); the 24-word phrase and the derivation tree (`phrase`, `derive`);
  key pair sets from one seed with hybrid Ed25519 + ML-DSA-65 signatures, both
  halves required, `verify_strict` (`keyset`); production signing is hedged and
  is the only form outside tests and the `test-vectors` feature; X-Wing
  data-key wraps through `hpke`'s `single_shot_seal_with_rng` and
  `single_shot_open`, the plaintext zeroizing at once (`wrap`); XChaCha20-
  Poly1305 under a caller's key, nonce and aad (`aead`), the handshake's
  `ProofKey` (`ProofKey::derive`) and `labels::folder_hint`, from which the
  protocol crate builds the FolderProof; the labelled keyed hash under them is
  crate-private, so the proof key exists only inside its zeroizing type; the
  data key, the epoch ladder, the derived keys and the
  index-record seal under a typed 88-byte aad (`epoch`); chunk sealing with
  Padme and the convergent nonce, the bound checked before allocation (`chunk`);
  Bech32m key strings, links and `.lskey` files, every secret string written
  into a buffer of its final length, a link's bundle accepted only when its
  leaf is the link's own key, and the phase 5 link code (`keystring`,
  `linking`); the LAN and DHT discovery hashes (`discovery`); and the key
  records (`records`): the signed envelope with the grant's proof of
  possession in `key_signature`, the bodies with canonical prost encoding and
  decoding that refuses a singular field twice, a `uint32` past 32 bits and
  any repeated field past its bound before prost allocates (ruling 16), caps of
  4 000 000 encoded bytes for an index record and 6 000 000 for a key record
  judged before the duplicate check, `FolderKeys` with every step of 5.4 and the
  phase 0 part of section 7 in signature-first order. Chains are authorizing
  (ruling 17: each issuer grant has `may_share` and a tier at least as
  privileged as the grant it issued); ancestry is reachability along those
  links within 16 grants, a key never its own ancestor, so entitlement never
  depends on arrival order (rulings 18 and 19); the canonical chain is the
  shortest, valid or not, with a hash tie-break, used for pushes and the
  suspension-weighted tier; presentability takes the best presentable chain at
  the wall clock. In phases 0 to 6 stored Revocations, Suspensions and Lifts are
  checked and stored but never applied (ruling 21); a grant beneath a stored
  Revocation is stored with an issue (ruling 20); a Rotation's signer must hold
  a stored grant of tier 1 or 2 (ruling 21); a Wrap's validity is judged per
  grant (ruling 19); a rival or stale Rotation is stored only after its
  entitlement step and once per (epoch, signer), root's always (rulings 22 and
  23); while an epoch has more than one stored rotation, every holder result for
  it is the no-blame `EpochAmbiguous`; a holder whose ladder check fails adopts
  nothing from that rotation (ruling 19). Quotas (ruling 23): non-root key
  records at most 65 536 in number and 512 MiB in encoded bytes per folder, 4 096
  per non-root signer (`MAX_KEY_RECORDS_PER_FOLDER`,
  `MAX_KEY_RECORD_BYTES_PER_FOLDER`, `MAX_KEY_RECORDS_PER_SIGNER`), root's
  records exempt; a record that would take a count past one of them is a
  validity-only rejection naming its signer. Rulings 24 to 26: a failure that
  rests only on a grant not being stored (an issuer's authority under its
  governing grant, a rotator's tier 1 or 2 grant, a Wrap's tier, entitlement
  as issuer or ancestor) is the validity-only `UnprovableFault`, naming the
  signer, the fault and the key whose absent grant it rests on, never a
  signer fault, in every arrival order; a key targeting itself, a Lift of
  root's Suspension by another key, and a Rotation's own view keep their
  blame. A record refused under a quota is remembered by hash with the key
  it grants or the epoch it creates (`refused_under_quota`, at most
  `MAX_REFUSED_REMEMBERED` = 16 384 per folder, oldest forgotten, not
  persisted, forgotten once stored), and so is a record refused because it
  needs a remembered one, transitively: a grant with the key it grants, which
  its verified proof of possession binds, any other record by its hash alone,
  so only a rotation that verified in full before a quota refused it provides
  an epoch and an unsigned or unentitled Rotation cannot turn root's later
  records from missing to refused (ruling 29); such a record is the validity-only
  `DependencyRefused`, never a missing dependency. Residual: a refusal that
  is forgotten (after a restart, or past the bound) is sent again and judged
  again, so re-sends recur, and a peer with no key can force that, evicting
  every genuine entry with 16 384 unsigned records that need a remembered
  one. `records()` yields the
  records in stored order, which senders use as it is. While an epoch is
  ambiguous no key of it is used and no ladder rung through it climbed; a
  wrap that does not open and a Rotation's own KeyWrap against its own
  `confirm` still blame, and only a check against the chain's `confirm`,
  then chosen among rivals, is the no-blame `EpochAmbiguous`. Grants held for
  a connection (`HeldGrants`, at most 64) are verified without the epoch step
  and count at the handshake (`FolderKeys::validity_with`); a full set
  refuses a grant before either signature is verified, with the
  held-set-full outcome `HeldSetFull` for the connection, which names no
  key, not the issuer the body claims (ruling 29). The chain searches run over
  groups of interchangeable grants (same key, issuer, tier and `may_share`)
  and the phase 0 to 6 walk level of every group is kept as grants are stored,
  so an insertion reads only the groups of the keys it names; a bulk load
  verifies every signature on all cores first, and never panics: with one
  thread and on WebAssembly it verifies on the calling thread, and a worker
  that cannot start leaves its part to the calling thread. The 16-grant
  bound is tested at its edge in each place it is applied (the kept walk
  levels, the top-down search of the phase 7 coverage rule, ancestry and
  `is_ancestor`), and a property test compares every search with brute
  force on graphs whose walks reach 15 to 18 grants. Randomness comes from the
  caller as `&mut dyn FnMut(&mut [u8])` (the engine's `Randomness`); nothing
  reads a clock. Test vectors for every item of keys.md section 9 and one per
  label are data under `crates/keys/tests/vectors/`
  (`LICKETYSYNC_REGENERATE_VECTORS=1 cargo test -p licketysync-keys vector_`
  rewrites them), with the RFC 8032, X-Wing draft, XChaCha draft, BLAKE3, BIP39
  Trezor and LAMPS ML-DSA-65 known answers; fuzz targets for every decoder are
  in `fuzz/` with seeds from the vectors, which the nightly run passes as a
  second corpus; the fuzz crate builds the vectors' folder with hedged signing
  under a fixed randomness, not the `test-vectors` feature, and the gate's
  `ci/no-test-vectors.sh` (tested by `ci/test-no-test-vectors.sh`, also in
  CI) fails when `cargo tree` shows that feature enabled outside
  dev-dependencies. TM-2, TM-3, TM-5, TM-6, TM-9, TM-10,
  TM-11, TM-12, TM-14, TM-15, TM-18, TM-19, TM-22, TM-23, TM-33, TM-36, TM-37,
  TM-38, TM-40.
- Dependencies added (keys crate), each from `suites.md` section 3 or for
  encoding: `hpke` 0.14 (alloc, x25519, mlkem, hkdfsha2, chacha), `ml-dsa` 0.1
  (no default features; alloc, zeroize, rand_core), `ed25519-dalek` 3,
  `chacha20poly1305` 0.11 (alloc, zeroize; ChaCha20's own zeroize with it),
  `blake3` 1 (zeroize), `bip39` 3 (zeroize), `bech32` 0.11, `zeroize` 1,
  `subtle` 2, `rand_core` 0.10, `prost` 0.14 (the canonical record encoding),
  `base64` 0.22 (a link's bundle and certificate hash); dev-only `proptest` 1,
  `serde_json` 1 and `hex` 0.4 (property tests and the vector files). A
  compile-time guard fails the build if any secret type of the crate, the
  cipher, or a signing key stops zeroizing on drop. cargo-vet imports the five
  sets the other branches use (Bytecode Alliance, Google, ISRG, Mozilla,
  Zcash); the 80 crates they do not cover at these versions are exempted, each
  with a note, five of them (`base64ct`, `const-oid`, `der`, `pkcs8`, `spki`,
  the last three banned outright in `deny.toml`)
  present only in `Cargo.lock` through `ml-dsa`'s weak `pkcs8?/alloc` and
  never built. `deny.toml` confines `hpke`, `ml-dsa`, `ed25519-dalek` and
  `bip39` to this crate, every transitive cryptography crate to the crates that
  wrap it (`x-wing`, `ml-kem`, `x25519-dalek`, `curve25519-dalek`,
  `fiat-crypto`, `sha2`, `sha3`, `hkdf`, `chacha20`, and the rest), `blake3`
  and `chacha20poly1305` to the keys and protocol crates (the protocol entry
  until the protocol merge drops its own dependency), and bans `ring` until
  the transport adds it; `deny-production.toml`, run by `gate.sh` and CI,
  holds the one rule a dev-only test tool (proptest's ChaCha20 generator)
  would otherwise break. A denylist cannot block a cryptography crate it does
  not name; review and cargo-vet cover that.
- Deferred to phase 2 (`suites.md` 2.1 allows it): ML-DSA-65 ACVP sigGen and
  sigVer vectors, which are not in the local cargo registry (nothing was
  downloaded), and a cross-check of the HPKE wrap against `hpke-rs`. bech32
  0.12.0 was not evaluated against its source, which is not in the local
  registry either; the crate stays on 0.11.1, whose Bech32m encoding and
  checksum this crate's use needs no fix in, and the next Dependabot update
  re-opens the question. Upstream residues, outside this crate's reach: `hpke`'s
  shared secret and key schedule, and `bip39`'s stack arrays during encoding,
  are not wiped by those crates; the allocator probe that would show freed
  copies is a phase 1 item.
- Reviewed (2026-10-17 to 2026-10-18) by three fresh-context agents (Claude
  Opus 5.5), one of them the security-reviewer pass, since this change touches
  keys and the protocol's records. Authors: ae7dd3f326008d354 wrote 70ff269
  and 0712ee5, aa83d092ae2e67eeb the fix pass 64579fd, and a732b163f9d79a0d8
  the ruling 29 fix ad61d73. Correctness reviewer a5b5274857e805201: 70ff269
  blocked by 1 (no fuzz targets for the decoders), 0712ee5 clean. Quality
  reviewer a682018f8bcdd4072: 70ff269 blocked by 1 (`chacha20poly1305` built
  without its `zeroize` feature), 0712ee5 clean with two should-fixes (the
  bulk load could panic on WebAssembly, and the 16-grant bound was untested at
  its edge), fixed in 64579fd. Security reviewer ada5dcf23d93a0724: 70ff269
  blocked by 3 (store flooding, a validity search far past quadratic in
  attacker-chosen shapes, secret copies escaping zeroization), 0712ee5 clean,
  and 64579fd clean with two should-fixes, ruled as ruling 29 and fixed in
  ad61d73; that 64579fd confirm also covered the quality reviewer's two
  should-fixes. Every blocker and should-fix was fixed as the coordinator
  ruled on it, or recorded as deferred above, and confirmed by a reviewer on a
  later version, except ruling 29's fix: the delta from 64579fd to ad61d73 was
  checked by the merge agent only (it changes only what the refusal memory
  lets a record that needs a refused one provide, `Validity::HeldSetFull` in
  place of the held-set `QuotaExceeded`, their tests and docs, and this
  entry's sentences on them). At merge ad61d73 was rebased from 9883767 onto
  0b8864a; the only conflict was this file, resolved by keeping both entries,
  `spec/` is main's unchanged, and the label-registry test passes against
  main's specs. The merge agent wrote this review record, which was not
  re-reviewed.

- Specification follow-up from the keys crate's reviews (rulings 22 to 28), one small
  commit on `spec/keys.md`, `spec/protocol.md`, `spec/suites.md` and
  `spec/threat-model.md`. Key-record storage gets three quotas that count only records
  signed by keys other than root, each against its signer (a grant against its issuer):
  `MAX_KEY_RECORDS_PER_FOLDER` (65 536), `MAX_KEY_RECORD_BYTES_PER_FOLDER` (512 MiB) and
  `MAX_KEY_RECORDS_PER_SIGNER` (4 096). They are judged last, after the duplicate check
  and the record's whole procedure; a record that would take a count past one is
  validity-only, with an issue naming the record's signer for the per-signer quota and
  naming the folder and the quota (and perhaps the signers holding the most records) for
  the two folder quotas. Root's key records count against no quota and are always
  accepted, unless one names a refused non-root record, so a delegate flooding the store
  can no longer block root's Revocation. A peer remembers, per folder and not across
  restarts, only the records it refused under a quota and, transitively, those refused
  because they depend on one, up to `MAX_REFUSED_REMEMBERED` (16 384, oldest forgotten
  first), by hash and by the key ID or epoch each creates; it lists them in
  `KeyRecordsRequest.have` (now up to 32 768 hashes), every dependency of the
  missing-dependency list is matched against them by hash, by the key ID a refused grant
  grants or by the epoch a refused Rotation creates, and a record depending on one is
  validity-only, with no request and no sender violation; a record refused by a
  grant-not-stored check whose curing grant belongs to a key with a remembered refusal
  is remembered too; a remembered record that arrives again is judged again. A check
  that fails only because a grant is not stored (an issuer's authority, a Rotation
  signer's tier 1 or 2 grant, a Wrap's tier, a signer's entitlement as issuer or
  ancestor, and an index record's writer grant of tier 1, so that a read key that writes
  is refused, not flagged, and its record is fetched again after a key-record resync) is
  always validity-only, never a signer or writer fault, since no peer can know it holds
  all of a key's grants (TM-10); the cost, a key issuing beyond its authority refused
  but not flagged, is stated, and checks on a record's own declared inputs, a Rotation's
  view closure among them, keep their blame. Senders send key records in the order they
  stored them in on-open sets and replies. The residuals are stated: insiders can fill
  the quotas, one `may_share` key through its own children; a refused record is missing
  for good on that peer and the members beneath it cannot sync with that peer; which
  records fit depends on arrival order; a restart re-sends each refused record once; the
  on-open set at the caps is at most 65 536 non-root records and 512 MiB plus root's. A
  rival or stale Rotation is stored as evidence only after its entitlement step passes,
  at most one per epoch for each signer other than root (root's are always stored), and
  `new_epoch` is at least 2. An epoch with more than one stored rotation is ambiguous
  until phase 7 settles it: no key for it is used, from a wrap or a ladder rung; the
  holder still runs the key confirmation and the HPKE open, which keep their blame, and
  only a check against a `confirm` chosen among the rivals is blameless. A Rotation is
  sent after its signer's tier 1 or 2 grant (none for root) and after the rotation that
  created `new_epoch - 1` (`protocol.md` §4.6). In `protocol.md` §5 the phase 7 items of
  the validity-only row are marked one by one. `suites.md` §3.1 says `ml-kem` is a
  direct dependency of `hpke` as well as of `x-wing` (the §2.4 label rows still match
  `keys.md` §10 byte for byte), and `threat-model.md`'s vocabulary no longer says root
  signs every key record. Vectors for phases 0 to 6 cover the quotas, the root
  exemption, remembered refusals, the missing-grant rule, the rival-rotation rules and
  the ambiguous epoch. Phase 7 follow-ups recorded: admitting a non-root record past the
  quotas when a stored root record names it; delegated repair records in a full store;
  order-independent admission; revoked flooders and quotas; step 7's convergence with
  different rivals per (epoch, signer); settling ambiguity by the ladder or a
  `previous_rotation` field; wrong-confirm blame against root for an epoch of 2 or more
  when root's rotation waits on a refused dependency and an attacker's is the only one
  stored; a seal failing under a rotation that may lose; a restart's writer fault while
  peers disagree on the binding Suspension; aligning "unless the receiver refused it"
  with "refused and remembers" once a second suite exists. A gap that follows records of
  the same writer refused validity-only in the same reply is a gap, not a sender
  violation. Decisions for the plan (also in the notes' decisions-pending): the quotas,
  their placement and the root exemption; remembered refusals; the missing-grant rule;
  send order; one stored rival per non-root signer and epoch after entitlement; the
  ambiguous-epoch rule.
  Reviewed (2026-10-17 to 2026-10-18) by two fresh-context agents (Claude Opus 5.5),
  one of them the security-reviewer pass, since this change touches keys and the
  protocol; the author was a592da16a093b3de4. The change implements rulings 22 and 23
  (from the keys crate's security review) and rulings 24 to 28 (from these reviews).
  The general reviewer a80d32ffd45706cfe: 93cf6bd blocked by 7, bdcf8c7 blocked by 8
  (mostly the same items as ruling 25), and 32d6011, a confirm of the whole delta from
  bdcf8c7, blocked by 3 (wording only: the Missing-dependency row's list, the issue a
  quota refusal names, and the TM-10 clause), applied in the final commit as ruling 28
  in the reviewer's words. The security reviewer aaae9c1b5f1114d87: 93cf6bd blocked by 1
  (ruling 24), bdcf8c7 blocked by 2 (ruling 25), e749931 blocked by 1 (ruling 26) and
  1d81d78 clean, with two wording should-fixes applied in 32d6011 as ruling 27. Every
  finding was fixed as the coordinator ruled on it, or recorded as a phase 7 follow-up,
  and each fix was confirmed by a reviewer on a later version (ruling 27's two by the
  general reviewer's confirm of 32d6011), except the ruling 28 wording: the merge agent
  checked that the delta from 32d6011 to the final commit changes only the ruling 28
  sentences, that `suites.md` §2.4's 22 label rows are still byte-identical to
  `keys.md` §10, and that main had not moved (no rebase), and it wrote this review
  record, which was not re-reviewed.

- The runtime contract, real-network edition (ruling 14, a fix forward on the
  merged simulator). Every promise in `licketysync_engine::runtime` is now about
  what one side sees: each side hears of its own connections' ends one at a
  time, in the order its runtime learned of them, never in the middle of a
  handler's effects, and a hang-up it asked for reaches it after that handler's
  effects; nothing orders what one side hears against another side, or against
  when the other side hung up. The two tests that pinned a cross-peer order are
  renamed as properties of this simulator. `Transport` is a byte stream: `send`
  appends bytes and `on_message` hands over 1 to `MAX_CHUNK` (64 KiB) bytes
  split anywhere, so framing and every size limit are the engine's (the protocol
  crate's frame decoder); a runtime may end a connection whose unsent queue
  would pass `MAX_SEND_QUEUE` (128 MiB), and the new `Transport::unsent(to)`
  reports that queue (added at the protocol spec's security confirm): the engine
  paces on it against a budget of its own, far below `MAX_SEND_QUEUE`, which is
  only where a runtime cuts, and polls it on a timer, since nothing signals that
  the queue has drained. When a connection ends, what the other side had not
  received may be lost, and the side cannot tell which. The Close flush is the
  engine's (send Close, then `close` on its own 1 s timer or on
  `on_disconnected`); after `on_stop` the runtime flushes what it wrote for up
  to 1 s (`STOP_FLUSH`) and then closes. The refused-send cases are listed in
  the `send` and `SendError` docs; an `Instant` never survives a restart, and a
  change of underlying stream is reported as `on_disconnected` then
  `on_connected`. In the simulator, writes made at one instant are cut at seeded
  boundaries into pieces of at most 64 KiB (so writes coalesce and fragment),
  each travelling with its own first-in first-out latency; a drop is a lost
  piece; at an end each side that can still receive is handed a seeded prefix of
  what was travelling towards it before its `on_disconnected`
  (`NetworkConfig::deliver_at_close`, default one half), and the rest, with
  anything not yet handed to the network, is lost; a clean stop's connections
  stay open while its stream drains, for up to a second, and a restart ends them
  before the new instance connects; a write past `max_send_queue` ends the
  connection (`DropReason::Overflow`); the unsent queue drains at the end of
  each instant, so `unsent` is 0 at each new instant (there is no bandwidth
  model; one is a follow-up, beside the per-side detection delay); every
  instance's monotonic clock starts afresh while the wall clock does not; and
  `Sim::stats` returns a `NetStats` of what the network did. Bug fixes, each
  with a regression test named after it: a reconnection scheduled by a drop
  reopened a pair that had hung up since (SF 6; it now carries the epoch the
  drop left and does nothing if the epoch moved, and a hang-up when no
  connection is open moves no epoch, so the hang-up an engine makes on hearing
  `on_disconnected` after its goodbye does not cancel the reconnection); and,
  found by the reworked prober, a peer that hung up on a connection whose end
  was already on its way still received the bytes that end owed it, whether the
  notice was queued or being handed over. The toy, prober and test peers frame
  their messages with a small length-prefix helper (`licketysync_sim::frame`, a
  bounded `Deframer`). The `contract` probers now frame their messages, hang up
  far less often (about 1 in 40 actions, 1 in 60 on connecting, 1 in 20 on
  hearing a disconnect), sometimes the engine's way (a goodbye frame, then
  `close` on a 1 s timer or the other side's hang-up), say goodbye or hang up
  from `on_stop`, number their timers in a block per instance, arm spare timers
  up to 2 s ahead, and check four more rules (chunk size, `unsent` arithmetic,
  early timers, timers of an earlier instance); half the crashes and stops come
  just after a reconnection round; and a goodbye's receiver hangs up only half
  the time, leaving the end to the goodbye's sender (its timer, or after a stop
  the flush). Measured on main and on this tree over seeds 0 to 199 of the
  contract scenario, by counting trace records: of the 2,400 crashes and stops,
  those followed at the same instant by some peer's `on_disconnected` for the
  peer that went down went from 155 to 1,866 (2,269 were heard of before the
  restart; `NetStats::downs_heard`, downs of a peer with a connection open, is
  2,172); of the 1,200 stops, those whose `on_stop` sent a frame went from 50 to
  783, and those whose `on_stop` hung up from 8 to 106 (`Report::stop_hang_ups`,
  which counts the hang-ups themselves, is 982); the `on_disconnected` calls at
  the instant the partition began, two for each connection it cut plus any
  hang-ups those provoked at once, went from 6 to 948 (`NetStats::partitioned`,
  the connections it cut, is 453); `NetStats::stopped`, connections a clean stop
  ended rather than a hang-up, is 817; and sampled every 100 ms over seeds 0 to
  19, with `Sim::is_connected` over the 10 pairs, 3 to 10 connections were open
  in 90% of samples, where on main 0 to 2 were in 94%. Over seeds 0 to 299 the
  probers' `Report` went from 418,539 sends, 60,073 messages checked and 84,466
  hang-ups to 954,334 sends (`sends`, those the runtime accepted), 653,174
  frames checked (`frames`) in 824,814 chunks (`chunks`) and 30,442 hang-ups
  (`hang_ups`, those ending a goodbye included). The suite test sets floors on
  these counts, `NetStats::stopped` among them. The timer-after-a-crash test now
  has the restarted instance arm a different timer and asserts the old one never
  fires. Thirteen mutations of the scheduler, an earlier review's two survivors
  among them, failed the suite on the first version of this change; on this one,
  fifteen of the sixteen its reviewer tried fail it, removing the restart rule
  among them (the sixteenth, letting the side that hung up receive what was in
  flight, changes nothing a peer sees, since those bytes are then discarded),
  and so does letting a close with no connection open move the epoch again.
  Every fingerprint changes. Reviewed (2026-10-17) by fresh-context agents:
  ad1e98affa01ff5a5 reviewed the merged rework on f1a0138 (blocked by 1: the
  contract promised an order across machines that only one process can give,
  which led to ruling 14), then this change's first version,
  ff424ba461fd8f49c29617d443104fae46fe5aa4 (clean, with one should-fix: the
  restart rule was tested by nothing); a663de736552845f3 reviewed that version
  (blocked by 1: a no-op close cancelled the network's reconnection after a
  drop). Both items were fixed in 931c199, and the fresh reviewer
  a01f3b9a3545befbf confirmed the delta from the first version to 931c199
  clean. No security-reviewer pass was required: nothing here touches keys, the
  protocol, file paths or the local API. At merge 931c199 was rebased onto
  a544ad5 without a conflict (`git range-diff` shows the patch unchanged), and
  the merge agent wrote this review record, which was not re-reviewed.
- Simulator and runtime traits (phase 0's gate, "simulated peers converge").
  `licketysync_engine::runtime` is the surface the engine will run on: a
  monotonic `Instant` for intervals and timeouts, `PeerId` and `TimerId`, and
  the traits `Clock` (`now()`, and `wall_time()` in Unix seconds as the device
  believes them, whose only permitted use is expiry: no conflict, ordering or
  acceptance decision may depend on it), `Timers`, `Transport`, `Storage`
  (staged writes that become durable only at `commit`, so a crash mid-write is a
  precise event), `Randomness`, their union `Context`, and the event-driven
  `Peer` with six handlers (`on_start`, `on_message`, `on_timer`,
  `on_connected`, `on_disconnected`, `on_stop`) that do no I/O except through
  the context. `Transport` promises the contract of `spec/protocol.md` 3.1,
  every promise about what one side sees (the entry above made the stream one of
  bytes and its loss "may be lost", ruling 14): nothing is ordered across
  connections, `send` is accepted only between `on_connected` and
  `on_disconnected` for that peer, which strictly alternate per peer (a runtime
  whose transport holds several connections to one peer collapses them into
  one), `close` hangs up and whether a new connection follows is the runtime's
  business; what a handler asks for (sends, timers, hang-ups) takes effect in
  the order asked, all of it before that peer's next handler runs; each side
  hears of its own connections' ends one at a time, never in the middle of a
  handler's effects; and until a side has heard `on_disconnected` the connection
  is open as far as it is concerned, so its sends are accepted and may be lost
  (`DropReason::Closed`). `licketysync-sim` implements all this as a
  discrete-event simulator: a queue ordered by time then sequence number;
  per-piece latency within bounds with first-in first-out delivery per
  direction; connection drops (with the configured probability a piece takes its
  connection down instead of arriving: both sides hear `on_disconnected`, what
  was in flight on it may be lost, and the two reconnect after a configurable
  delay); reordering across connections when the latency range is wide;
  partitions over a time window that close the connections they cut; crash
  (memory, timers and staged writes gone; committed storage kept), clean stop
  (`on_stop` first) and restart through the peer factory; per-peer clock skew
  applied to both clocks over a scenario-set wall epoch; bounded disks and a
  full-disk window; and a `Reconnect` fault as the way back after a peer hung up
  (the simulator never reconnects such a pair by itself; a partition ending or a
  restart also does). Closing a connection only queues its two notices, the
  closer's first; they are delivered first in first out (a property of this
  simulator, not of the contract) once the handler that closed it (or, when a
  connection opens, both sides' `on_connected`, which run before either side's
  effects are applied) has had every effect applied, and each peer's context
  reports as connected exactly the peers it has heard `on_connected` for and not
  `on_disconnected`. Fault times are unskewed simulation time and a window given
  backwards is the same window. Both sides learn of a connection's end at the
  same instant, a phase-0 simplification; a per-side detection delay and a
  wall-clock step fault are follow-ups. Timer generations come from one counter
  per run that is never reset, so a firing queued before a cancel, a re-arm or a
  crash can never match a later arming. A `Scenario` builder takes the seed,
  peer count, network, faults, wall epoch, event budget and a convergence
  predicate; `run_until(time)` and `run_until_quiescent(limit)` return an
  `Outcome` with the seed, the FNV-1a hash of every event and the last events,
  so a failing seed replays exactly. "Quiescent" means the predicate holds with
  no message in flight and no fault (or reconnection) pending; timers alone do
  not count as busy. A run that spends its event budget (default one million)
  stops and is reported as not converged, so a peer that never settles cannot
  hang the nightly job. The `licketysync-sim` binary runs a named scenario over
  a seed range and stops at the first that does not converge; the nightly "long
  simulator runs" job now calls it for 20,000 seeds per scenario (it ran
  `--ignored` tests, which the plan forbids without an issue link). Scenarios:
  `clean`, `drops`, `reconnect`, `cross-reorder`, `partition`, `crash`, `skew`,
  `disk-full`, `chaos`, `contract` and the deliberately failing `broken`. In
  `contract`, five probing peers (the `contract` module) send, hang up and arm
  or cancel a timer at random from every handler, `on_connected`,
  `on_disconnected` and `on_stop` included, under crashes, stops, restarts, a
  partition, drops and a reconnection of every pair each second, and check the
  runtime's promises from the inside (alternation, messages only inside a
  connection, once, in order and never after a hang-up, no refused send inside a
  connection, no fired cancelled timer, no call after `on_stop`, every hang-up
  answered); it converges when none is broken. Try it:
  `cargo run -q -p licketysync-sim -- list`,
  `cargo run -q -p licketysync-sim -- drops 0 100` (exit 0, one line with the
  first seed's fingerprint), `cargo run -q -p licketysync-sim -- contract 0 100`
  (the same for the contract probers) and
  `cargo run -q -p licketysync-sim -- broken 0 1` (exit 1, the seed and the last
  events). A toy set-union replicator exercises every handler and fault; tests
  prove determinism (same seed, same hash; different seeds differ), convergence
  under each fault class, in-order once-only delivery within a connection and a
  clean cut when one drops, that a crash loses staged writes and keeps committed
  ones, that skew moves both clocks and changes nothing else, the three
  timer-generation regressions, that a send outside
  `on_connected`..`on_disconnected` is refused, one regression test per hang-up
  ordering case (a hang-up inside `on_connected`, effects after a close in the
  same handler, a crash that provokes a hang-up, a peer not yet told, a hang-up
  inside `on_stop`, a chain of nested hang-ups), the contract probers over eight
  seeds with zero breaches, and that a run that never converges or never settles
  is reported with its seed. No new dependency: `rand_chacha` 0.9 would bring
  `ppv-lite86`, `zerocopy` and four build-time crates, none covered by the
  imported audits at these versions, so the simulator's generator is
  `SplitMix64` written in the crate (twenty lines, public domain, reference
  vectors tested); it is a statistical generator for a test tool and never
  touches key material. Arguments are parsed by hand for the same reason.
  `deny.toml` now allows version-less path dependencies between the workspace's
  own (unpublished) crates, which cargo-deny otherwise counts as wildcards;
  `licketysync-sim` depends on `licketysync-engine` that way. Reviewed
  (2026-10-17) by fresh-context agents over five rounds: a971af2ed5ce87852
  (round 1 on 4532312, blocked by 1: timer generations reset), a5383ca62b1824701
  (round 2 on c30355c, clean), a36eb74abc5fab3d3 (round 2 clean; round 3 on
  9fef2f1 blocked by 1: a hang-up inside `on_connected` reordered the other
  side's calls), a663de736552845f3 (round 4 on 4183b8e blocked by 1: hang-ups
  broke effect order; round 5 on 88aa3d8 clean, its three doc-only nits applied
  in the final commit, whose delta was checked to change comment lines only);
  every blocker was fixed and its fix confirmed, and ae9261016346c9d04 (round 1)
  was stopped before it reported. No security-reviewer pass was required:
  nothing here touches keys, the protocol, file paths or the local API.
- Specification: `spec/keys.md` and `spec/protocol.md` written (phase 0, "spec
  published"). `keys.md` fixes the derivation tree from the 24-word phrase (BIP39
  entropy as the master secret; every key a key pair set from one 32-byte seed through
  labelled BLAKE3 derive_key; per-folder root from the master secret and a public folder
  nonce; device keys generated per device, with a separate libp2p identity key), folder
  and device IDs as labelled hashes, the LAN and DHT discovery hashes, data keys and
  epochs with a downward key ladder, convergent chunk encryption with Padmé padding,
  issued keys and tiers (key IDs derived from both public halves of the key and
  recomputed by every verifier, so an ID cannot be squatted; every grant also carries
  the issued key's proof-of-possession signature, so nobody can grant a key that is not
  theirs; a key may hold several grants and is judged under its governing one, chosen
  among acyclic chains of at most 16 grants), the grant record with its HPKE wrap and
  canonical encoding, the verification algorithm (signature checked before any step that
  could blame a signer; in phases 0 to 6 grants beneath a known revocation stored and
  forwarded with an issue, their effect waiting for phase 7), the Bech32m key string and
  link and file forms, the rotation (with its key-record view, coverage judged against
  that view alone, the concurrent-rotation tie-break by record hash and key
  confirmation; the Folder record carries epoch 1's confirmation value so every ladder
  rung is checked), wrap, revocation and suspension (with cutoffs scoped to the revoked
  key's subtree, cutoff recovery, the one restart record after a suspension and the
  Wraps owed when one ends; a Lift names its Suspension by record hash) and lift record
  formats (phase 7), linked devices and the exported root file, the test-vector list and
  the label registry (now also the LAN beacon's salted peer tag and the BEP 44 DHT
  signing key). `protocol.md` fixes `/licketysync/sync/1`, framing with the critical bit
  and the pre-allocation length check, the transport contract (one security protocol per
  transport), the seven-step handshake with a transcript-bound device proof and an
  encrypted folder proof under a fresh nonce, every message's number and `.proto`
  schema, the index record on the wire with its Padmé-padded sealed second layer, dual
  chunk references and `resumes` field, index exchange by per-writer cursors (every
  request numbered and echoed by its reply pages) with gap and cutoff recovery, the fork
  rule (an equivocation sits at the equivocating record's own sequence and a writer's
  fork is the lowest one a peer has seen, so that the cursor exchange can carry the
  evidence; records before the fork stay applied, records at and after it are withdrawn,
  kept and never deleted, and a path a withdrawal empties goes through the archive and
  the deletion brake; at most one evidence record per sequence), the cursor (the highest
  chain sequence held, withdrawn records included, never decreasing) told apart from the
  applied head (the last record before the fork), a `Cursor` that also carries the
  requester's fork and the hash of its chain record at its applied head (fork evidence
  is then counted like any record and not re-sent once learned, and a clean split is
  found the first time two peers on different branches exchange cursors), the re-request
  from cursor 0 when an equivocating record names a parent the peer does not hold,
  incremental key-record resync, chunk transfer with the request-after-record rule, the
  complete failure table (close, reject-and-keep, flag the writer; no blame before a
  signature has verified), compatibility, the phase 0 scope and its own vector list.
  Threat-model items these files implement: TM-2, TM-3, TM-9 to TM-19, TM-22, TM-24,
  TM-30, TM-32 to TM-40. `README.md` now points at the four spec files. Deviations from
  the plan, each marked in the text and to be recorded in the plan's Decisions by the
  coordinator: (1) chunk compression is applied before encryption and settled at folder
  level, because ciphertext does not compress (`protocol.md` §4.7); (2) the per-folder
  key ID travels inside the encrypted FolderProof, not in Hello, so an unproven peer
  learns nothing about a device's folders (`protocol.md` §3.5); (3) a device's
  replacement key is issued by the old key's issuer or by root, since under cascading
  revocation a self-minted child cannot outlive its parent (`keys.md` §4.2); (4) sealed
  grants carry no wrapped data key (`keys.md` §5.3); (5) the exported root file uses
  age's scrypt passphrase recipient, the one passphrase not under Argon2id (`keys.md`
  §8.2); (6) a delegate that leaves a key out of its rotation's declared view cannot be
  prevented from doing so, only detected on every peer that holds the key, named in the
  issue and repaired by a Wrap, where the plan's "Revocation and epochs" says a delegate
  cannot lock anyone out by leaving them off (`keys.md` §7.1); (7) a grant is signed by
  its issuer and by the key it grants, where the plan's "Issued keys" has a grant signed
  by root (`keys.md` §5.3); (8) a Lift may be signed only by the Suspension's own
  signer, root or an ancestor of that signer, where the plan's "Changing a device's
  tier" lets the key's issuer or anything above it lift (`keys.md` §7); (9) the device
  name moved from Hello to the first Status after a folder opens on the connection,
  where the plan's "Capabilities" has Hello carry it, because the folder proof can be
  opened by anyone who knows the folder ID (`protocol.md` §4.5). New decision to record:
  key IDs are derived from both public halves, `be16(suite) || signing_pk || kem_pk`
  (`keys.md` §0.4), replacing "16 random bytes, never reused". From the index crate's
  round-2 review (coordinator rulings of 2026-10-15 and 2026-10-17), also to be
  recorded: the fork rule and its reason; at most one evidence record per sequence, a
  further record at a withdrawn sequence refused as a duplicate of the fork; withdrawal
  through the archive and the deletion brake (TM-35); the unknown-parent re-request from
  cursor 0, at most once per writer per connection; `Cursor` fields 4 `fork` and 5
  `head_hash` and the clean-split detection they give, the responder sending a
  `head_hash` mismatch record at most once per writer per connection (`protocol.md`
  §4.4, §4.5); and a wrap that will not open under the aad its record names is a signer
  fault the holder finds, as `suites.md` §2.1 says (`keys.md` §5.3, `protocol.md` §5); a
  peer's cursor never decreases, while its applied head moves back only by a stored
  cutoff or an equivocation withdrawal. From the round-4 reviews of this change
  (coordinator rulings of 2026-10-17), also to be recorded: the proof-of-possession
  signature on every grant under the new label `licketysync/v1/sig/grant-pop` (`keys.md`
  §5.3, §10); chains as acyclic grant paths to root of at most 16 grants, found by a
  bounded memoised search, the governing grant ordered by tier, `may_share`, expiry and
  then the smaller record hash, the governing chain the shortest valid one, and a chain
  over 16 grants judged at use (not chain-valid) rather than malformed at storage, a
  self-grant malformed; a key presentable through any chain of it whose grants are all
  unexpired, at the handshake at its best presentable chain's tier, while record
  entitlement (writes, issuing authority) keeps the expiry-insensitive governing grant;
  a key on two chains surviving the revocation of a key on only one of them, which is
  intended (`keys.md` §4.2, §5.4, §5.5, §7.2); a rival or stale rotation stored as
  evidence once its signature verifies and one above the current epoch + 1 a missing
  dependency, now said alike in `keys.md` §3.1 and §7.1; every unwrapped data key
  checked against its epoch's `confirm` before use, a mismatch charged to the record
  that carried the wrap (`keys.md` §5.3); in phases 0 to 6 the dense chain of stored
  rotations sets the epoch for dependency checks (`keys.md` §7); the folder-proof
  signature covers the key ID and is verified against the payload's leaf grant before
  any grant is verified or stored, and a prover sends its chain and makes at most four
  attempts per folder per connection (`protocol.md` §3.5); a missing suite reported as
  `suite:<n>`; one outstanding `IndexRequest` per folder per connection, with every
  trigger merged into the next one and rewound writers sent at seq 0, fork 0 and no head
  hash; the fork push when a fork is set or moves down; `head_hash` at the requester's
  applied head; fork and head-hash evidence each sent at most once per writer per
  connection; `MAX_WRITERS_PER_FOLDER` (16 384), so every writer fits one request;
  `MAX_PAGE_RECORDS` (4096) and the paging rule (sequence groups never split, an empty
  page takes one whole group, pages bounded by bytes too); `KeyRecordsRequest` timing
  anchored on the reply's last page, one outstanding per folder, with the `have`
  rotation kept and its bounded re-send cost stated (paging it by record-hash range is a
  phase 7 follow-up); the unknown-hash rule for chunks (a hash named by no record the
  holder holds), chunk writer faults judged per record; field numbers above 2^29 − 1,
  group wire types and absent fixed-size fields malformed; every frame before the peer's
  DeviceProof bounded by `PRE_HELLO_LIMIT`, which fits the largest Hello (4 617 bytes)
  and a DeviceProof (3 378); future-epoch grants from a proof held in a per-proof
  scratch set kept only on ACCEPTED, at most `MAX_HELD_GRANTS_PER_CONNECTION` (64) per
  connection; a verifier checks at most four proofs per hint-matched folder per
  connection; a responder serves a folder's `IndexRequest`s at most once per
  `INDEX_REQUEST_MIN_INTERVAL` (1 s), delaying, never refusing, the rest (per-peer
  upload fairness a phase 1 engine item); `Close.detail` free of control characters; the
  transport a byte stream with arbitrary chunk boundaries whose frame decoder enforces
  every limit, frames dispatched one at a time, the 1 s Close flush the engine's, and
  bytes unreceived at a connection's end possibly lost (`protocol.md` §2, §3.5, §4.2 to
  §4.7, §5). From the delta confirms (rulings 16 and 17 and the keys and index crates'
  landings), also to be recorded: encoded records capped at `MAX_INDEX_RECORD_BYTES`
  (4 000 000) and `MAX_KEY_RECORD_BYTES` (6 000 000), larger ones malformed at parse and
  growth only behind `required_features`; `MAX_DEVICES_PER_KEY` (256), with the residual
  that a `may_share` delegate minting 64 or more write keys can still fill
  `MAX_WRITERS_PER_FOLDER` until phase 7 frees a revoked key's slots; a singular field
  occurring twice malformed and repeated scalars accepted packed, unpacked or partly
  each, concatenated in order; every chain link authorizing (the issuer's grant on it
  has `may_share` and a tier at least as privileged); ancestry ("ancestor", "beneath",
  "descends from", entitlement to revoke, suspend, lift or wrap) as the keys reachable
  along authorizing issuer links within 16 links, repeats allowed and validity ignored,
  found by two breadth-first passes and only growing as grants arrive, so entitlement
  never depends on arrival order (ruling 18); the canonical chain (the shortest, ties
  broken by record hashes) kept only where one chain must be named, a push's chain and
  the suspension-weighted tier; validity and presentability found by a search memoised
  per (grant, remaining depth); a grant whose body is already stored answered as a
  duplicate before its proof of possession is checked; the governing grant fixing a
  key's record-entitlement tier whatever its other branches say; an epoch-1 `confirm`
  mismatch charged to the record that carried the wrap; held grants counting toward
  chains at the handshake; a holder signing a further grant's `key_signature` only on
  its owner's explicit action; `MAX_SEND_QUEUE` (128 MiB) with every frame but Close
  paced below it through `Transport::unsent`, and pushes that do not fit deferred and
  coalesced (per writer the push for its lowest fork and its newest other record,
  key-record pushes and the on-open set waiting), and a connection whose delivered bytes
  have not grown for `IDLE_TIMEOUT` while unsent bytes remain closed so that the next
  on-open set resyncs (TM-22); rotation coverage judged per grant, a key's `KeyWrap` at
  the most privileged tier among its kept grants; the size cap judged before the
  duplicate check; the unknown-hash set bounded at 64 with a repeat request malformed;
  `max_records` held between 64 and 4096; the bounded residual of the unknown-parent
  re-request. Phase 7 follow-ups recorded in the text: choosing the governing grant by
  effective tier, re-judging records when it changes, narrowing a cutoff's scope to the
  writers left with no valid chain, the gap Revocation cutoffs leave for intermediate
  issuers, freeing a revoked key's writer slots, and a revoked key's lasting signing
  authority over its descendants. From the last security checks (rulings 19 and 20),
  also to be recorded: a key is never its own ancestor; a Rotation's signer is root or a
  key holding a stored grant of tier 1 or 2, validity ignored; a holder whose ladder
  check fails adopts nothing from that rotation; a Wrap's validity judged per grant (a
  grant of its tier that begins a valid chain); in phases 0 to 6 a grant beneath a known
  revocation is stored and forwarded with an issue rather than refused, so the stored
  set does not depend on arrival order, and the phase 7 cutoff semantics for
  intermediate issuers is an open item with three options (store while a cutoff names a
  key whose grant is not yet stored, count held grants, or have cutoffs list the keys in
  between). From ruling 21: `MAX_KEY_RECORDS_PER_FOLDER` (65 536), a key record past it
  a validity-only rejection naming the folder, with the stated residual that an insider
  can fill the store until phase 7 and an on-open set at the cap of 65 536 records;
  phases 0 to 6 ignore stored Revocations, Suspensions and Lifts in validity,
  presentability and effective tier (stored, forwarded, cheap-checked, never applied),
  and a phase 7 folder that issues a Revocation will require a feature so that older
  peers are refused it. Also ruled in review: expiry bounds presenting and issuing only,
  so a temporary raise whose writes must end is closed by the issuer's suspension or
  revocation rather than by expiry alone (`keys.md` §4.2; plan "Changing a device's
  tier" to be edited); the one-security-protocol-per-transport rule of `suites.md` §2.6
  is restated here.
  Reviewed (2026-10-15 to 2026-10-17) by fresh-context agents over four rounds, each
  round with a security-reviewer pass, since this change touches keys and the protocol
  (rounds 1 to 3 Claude Fable 5.1, round 4 Claude Opus 5.5). Round 1:
  aa1baaa2a6ca86d35 (implementability, on caa57ca, blocked by 1: the FolderProof nonce
  was reused), a2530ecc2c52e6021 (coherence, on caa57ca, blocked by 1: the same) and
  the security reviewer a25b8108bd19a8ed1 (on 1bfc601, blocked by 3). Round 2, the same
  three on 0973889: aa1baaa2a6ca86d35 clean, a2530ecc2c52e6021 blocked by 1 (blame
  before the signature was verified), a25b8108bd19a8ed1 blocked by 1 (the same).
  Round 3 on d6db946: a7c9ec4b520606c43 (implementability, blocked by 1),
  ade78e3bd4198d04e (coherence, blocked by 1) and the security reviewer
  abe85422b8b1cd8a2 (blocked by 4). Round 4: a9c3b0518cbd3b4ab and the security
  reviewer a4dcae51dba3214e1 (on 7a71834) were stopped before they reported; then
  a2d40e61c1929e035 (general) on 456a0ff (blocked by 4), f79e20b (3), 310d5eb (1) and
  4c7f80f (clean), and the security reviewer a0652d0ad9492e5e8 on 456a0ff (blocked by
  9), f79e20b (4), 310d5eb (3), 4c7f80f (1), 918854d (3), 93e4301 (3) and f46496b
  (clean, a check scoped to the last ruling's items). Every finding was fixed as the
  coordinator ruled on it, or recorded as a phase 7 follow-up where the round-4 policy
  allowed (only phase 0 formats and rules block), before the next round. The final
  confirms were clean: the general reviewer on 4c7f80f, and the security reviewer's
  scoped check on f46496b after it had checked the later deltas 918854d and 93e4301.
- Repository created; workspace skeleton with the lint policy and CI gates from the plan.
- Process (decision 2026-10-14): no pull requests for our own changes. Every change
  is reviewed by two fresh-context agents and committed to `main` once `gate.sh`,
  the local gate that runs every CI check that can fail and fits on one machine,
  passes; Dependabot's update pull requests are the
  exception and get an agent review before merge. `CONTRIBUTING.md` has the short
  version and the review checklist (moved from the removed pull-request template);
  the placeholder `cargo gate` alias is gone. CI no longer cancels an in-progress
  run when a second commit reaches `main`. ClusterFuzzLite is manual until its
  `.clusterfuzzlite/` config exists; it then runs on every push.
- Supply chain: cargo-vet initialised with the Mozilla and Google audit sets
  imported (`supply-chain/`); the CI step now fails when vetting fails (it was
  written so that it could not).
- CI: cargo-geiger runs once per crate with an absolute manifest path, built with
  vendored OpenSSL; the previous `--workspace` call failed on the virtual workspace
  manifest. It is a report: first-party unsafe is forbidden by the workspace lint.
- CI: the no-hostnames check is now `ci/no-hostnames.sh`, run by `gate.sh` and CI
  and tested by `ci/test-no-hostnames.sh`. It compares hostnames found inside string
  literals, hostnames and IPv4 addresses alike and regardless of case, against
  `spec/allowed-hosts.txt` (created, empty); skips comment lines such as the
  licence header, loopback and documentation addresses; fails closed on a missing
  list or a malformed entry; and does not let the project's own domain clear a
  subdomain or a neighbouring host. The old
  step failed on the missing file, on an empty list and on the licence header. The
  rest of `spec/` is written in the entries that follow (protocol and keys here; the
  threat model and suites in their own change).
- Local gate (`gate.sh`) also runs doc-tests and rustdoc with `-D warnings`, as CI
  does.
- Coverage: the 90% line threshold is enforced per crate for keys, protocol and
  engine, in `gate.sh` and CI, as the plan reads; it was one total across the
  three, which let a well-tested crate mask another.
- Reviewed (all entries above, 2026-10-14): two independent fresh-context agents
  (Claude Fable 5.1), two passes each. The first commit was made before the
  second reviewer's final verdict, which found that a comment added after the
  first clean verdict failed the typos check, so the gate had not passed on it;
  the word was changed, the gate rerun, and the final tree confirmed clean by
  both reviewers before the commit was amended. Nothing here touches keys, the
  protocol, file paths or the local API, so no security-reviewer pass.
- Spec: `spec/threat-model.md` and `spec/suites.md` written (phase 0). The
  threat model lists the assets, the parties and trust boundaries, one subsection
  per adversary (network observer; peers at each key tier; sealed peers and relays;
  a stolen device; a hostile invite; a dishonest writer; the local API's attackers;
  a compromised static host; DHT Sybil and eclipse; resource exhaustion; supply
  chain), what is out of scope, and the plan's hardening-review table, Security
  paragraph and "key material is authenticated" item as forty numbered
  requirements TM-1 to TM-40 that code comments, tests and reviews cite, each with
  the incident it answers and the crate that enforces it; it ends with what stays
  visible and how reviewers use it. The suites file fixes the suite rule and suite
  1 in full: X-Wing through HPKE (the `hpke` crate's `XWing`, HKDF-SHA256,
  ChaCha20-Poly1305, mode_base; researched 2026-10-14, an off-the-shelf
  implementation exists, no combiner is written here), hybrid Ed25519 + ML-DSA-65
  with both signatures required and fixed-length encodings, XChaCha20-Poly1305
  with the nonce rules, BLAKE3 in its three modes plus the labelled hash `H` for
  identifiers over public data, with the label format
  `licketysync/v1/<area>/<purpose>` and the registry shared with `keys.md`,
  Argon2id at 64 MiB / 3 / 4, the transport suite (one security protocol per
  transport, TLS on QUIC and TCP and Noise only inside WebSocket, WebTransport and
  WebRTC; X25519MLKEM768 offered first through `libp2p-tls` on `aws-lc-rs` with
  `prefer-post-quantum`, confirmed by the phase 2 packet capture; `libp2p-tls`'s
  cipher-suite list accepted as shipped, a recorded deviation from the plan's
  "256-bit symmetric everywhere"; a separate libp2p identity key, with a per-folder
  or rotating identity recorded as a considered alternative), the approved-crates
  table with pins, audit status and the forbidden uses (`libp2p-identity` added),
  BIP39 for the phrase with the 256-bit entropy as the master secret, zeroization,
  constant-time, randomness and test-vector rules, and a suite 2 placeholder. The
  label table is copied byte for byte from `keys.md`'s registry, `hash/discovery-peer`,
  the peer tag in `hash/discovery-lan` and `key/dht-bep44` included; key IDs are
  derived over the key's signing and KEM public keys (`hash/id/key`, its first 16
  bytes; root keeps the all-zero ID and a derived all-zero ID is malformed; rulings
  2026-10-15 and 2026-10-17), and every grant carries a proof-of-possession
  signature by the key it grants (`sig/grant-pop`), so that a key with "may share"
  cannot attach a grant to someone else's key (TM-19, which also limits a lift to
  the suspension's signer or its ancestors). The `hash/id/key`, `sig/grant-pop` and
  `sig/folder-proof` rows, placeholders until the merge, were then copied byte for
  byte from `keys.md`'s registry as merged (cfc41da), and a script confirms all 22 of
  the table's rows byte-identical to it and in registry order. TM-5
  names the one
  generator written in the workspace that it permits, the simulator's seeded
  statistical SplitMix64, which feeds the runtime's randomness trait in simulator
  runs only and never reaches a production build; `rand` leaves the approved list
  (ruling 2026-10-15). The transitive-crate rule governs what a build ships: a path
  to a cryptography crate that runs only through dev-dependencies (`chacha20`
  beneath `proptest`) is outside it, checked with `cargo tree -e no-dev` (build
  dependencies stay in), and either a `deny.toml` entry for a crate test tooling
  also reaches lists that tool among its wrappers or the production bans move to a
  second cargo-deny configuration with `exclude-dev`, as the change adding them
  chooses (index ruling 2026-10-15); the transitive list is illustrative. The
  WebSocket path is classical end to end as `libp2p-websocket` 0.46.0 ships it (its
  outer TLS is rustls on `ring`, with no way to pass a provider), a recorded
  deviation from the plan's post-quantum transport with a phase 2 item (a reviewed
  patch or upstream change so that it accepts one); the quantum entry, TM-1 and the
  network observer say so. Providers are passed explicitly: first-party code builds
  rustls configurations only with `builder_with_provider` on `aws-lc-rs`, and `net`
  installs that provider as the process default at startup, an `Err` being a
  startup error unless the installed default lists X25519MLKEM768 first. `ring` has
  five roles (`libp2p-tls`'s certificate self-signature and CertificateVerify,
  `rcgen`, `snow`, `quinn-proto`'s stateless reset and token key, and
  `libp2p-websocket`'s outer TLS), its exact wrappers fixed when `net` is added.
  ML-DSA signs hedged in production (`ExpandedSigningKey::sign_randomized`, behind
  the `rand_core` feature, with `alloc` for the expanded key) and deterministically
  for vectors, and a test checks that two production signatures of one body differ
  in the ML-DSA half; `hpke` runs with `alloc` and without `getrandom`, sealing
  through `single_shot_seal_with_rng`; every generator handed to the engine or a
  listed crate is infallible, and the daemon's `getrandom` handler stops the process
  with `std::process::exit` and a distinct exit code on a failure, never `abort()`
  (whose core dump could hold keys, TM-6), a panic or a weaker source, and the daemon
  switches core dumps off at startup as a phase 1 item (section 4.3 and the
  `getrandom` row, ruling 8 as amended);
  the HPKE private key is loaded through the public `Kem::PrivateKey` and
  `Deserializable` path (module `kem::xwing`). `blake3`'s default build is stated
  as it is (assembly and C through `cc`, no WebAssembly SIMD). Only `keys` and
  `protocol`, which never sees plaintext and does not depend on `keys`, may call
  BLAKE3, and only from `keys`'s labels module and `protocol`'s hash module: the
  control will be a `deny.toml` entry with those two crates as `blake3`'s wrappers,
  landing with the first of them to merge, and Semgrep is a tripwire in both
  (ruling 9). `libp2p-websocket`'s outer TLS accepts TLS 1.2 while rustls's `tls12`
  feature is on, and in rustls 0.23 it is a default feature, on unless every crate
  that depends on rustls disables default features; the change adding `net` checks
  it. The
  post-quantum crates are unaudited, recorded as a deviation from the plan's
  "audited crates".
  The threat model's fail-closed rule (TM-10) names the three outcomes (close,
  reject and keep, flag the signer) and makes `protocol.md`'s rules table the
  record (decision 2026-10-15); omission of a key from a rotation's declared view
  is detected, named and repaired by a Wrap, not prevented (TM-19, TM-38, plan
  decision 2026-10-15); a forged grant inside a folder proof gets the same uniform
  REJECTED as any other failed proof (TM-10); TM-9's validity follows the expiry
  rule; TM-40 names the clock's door-keeping decisions (expiry ends presenting,
  which every verifier checks, while issuing, revoking, suspending and lifting end
  only in the signer's own software, so an entitled key's revocation, suspension or
  lift is applied whatever its expiry, and the records it signed stay accepted
  wherever they arrive) and its one use in conflict handling, the
  tie-break among kept concurrent heads (later modification time, then smaller
  record hash), which never beats a dominating version vector, compares and never
  subtracts, and raises an issue against the writer for a value the file system
  cannot set; TM-12, TM-14 and TM-15 are enforced by `keys` with `engine` as
  the caller; TM-16 states the fork rule (a `previous` that is not the chain record
  at sequence − 1, or a second record at one sequence, is an equivocation at its
  own sequence; the fork is the lowest seen; withdrawal hides and never deletes,
  and a path it empties goes through the archive and the deletion brake) and when a
  split is detected: the first time two peers holding different branches exchange
  cursors for that writer, because a cursor carries the hash of the requester's
  record at its applied head, a responder whose record there differs sends it once
  per connection, and a receiver re-requests the writer from 0 once per connection
  when that record's parent is unknown (coordinator rulings 3 and 4, 2026-10-17);
  TM-17 separates the advertised cursor, the highest chain sequence held with
  withdrawn records included, which never decreases, from the applied head, which
  moves back only by a cutoff or a fork the peer verified (index rulings
  2026-10-15); TM-34 states that the device in a record is the key holder's claim,
  and that any holder
  of a key can sign under another device's ID with it and fork that device's chain
  (one key per device, the default, confines this; recovery is a cutoff naming the
  chain to keep, phase 7, or a fresh key; a device restored from a backup
  equivocates the same way), which the stolen-device, invite and dishonest-writer
  adversaries now list; TM-31 states the hostname check's limits; TM-37 names the
  grant chain a link may carry (`g=`); what stays visible covers the hashed LAN
  beacon (unlinkable from its contents only) and its replay probe within the
  ±5-minute window, the stable identifiers a device publishes on the DHT (its
  address record carries no peer ID), the clear fields of an index record
  (`resumes`, each chunk's epoch and the Status fields included), and what anyone
  who completes a bare connection learns (device ID and hybrid key, the
  multistream-select protocol list, the Hello's lists, the proof-timing folder
  oracle, and the coarse folder count the first REJECTED proof's timing gives,
  with a constant-cost table as a phase 7 follow-up; the device name is now sent
  only after a folder has opened on the
  connection, in the first Status after the first folder opens, as
  `protocol.md` is amended to do, ruling 10). CI: `nightly.yml` gains the
  cargo-audit job that makes "daily" true; `.semgrep/project.yml`'s chunk-name
  rule, which missed `plain_hash` and `cipher_hash`, is replaced by two tripwires
  scoped to
  `crates/keys` and `crates/protocol` (`blake3-only-in-hash-modules` for every call
  into `blake3`, and `no-blake3-imports` for any `use` or `extern crate` of it), both
  excluding the two hash modules by path, test files and a `mod tests`, with their
  cases in `.semgrep/tests/project.rs`, which the Semgrep job in `ci.yml` runs with
  `semgrep --test` before the scan; the scan now excludes `.semgrep/`.
  `CONTRIBUTING.md` and `SECURITY.md` now point at the two files, and `README.md`
  (reconciled at merge) at all four spec files; its crate table gives `keys` the
  chunk and record sealing, keyed chunk hashes and Padmé padding (TM-12, TM-14,
  TM-15), which leave the `engine` row, and says that `index` withdraws an
  equivocating chain (TM-16) and the `engine` runs the archive and the deletion
  brake (TM-35).
  Reviewed (2026-10-15 to 2026-10-17) by fresh-context agents over four rounds, each
  round with a security-reviewer pass, since this change touches keys and the protocol
  as specification (rounds 1 to 3 Claude Fable 5.1, round 4 Claude Opus 5.5). Round 1
  on 513f223: a74bb1a288d9489ec (completeness, blocked by 1: the hashing modes
  disagreed with `keys.md`), a08df45ccf856ac74 (adversary model and usability, blocked
  by 1: a service-worker promise with no mechanism behind it) and the security reviewer
  ac6b3c856555306cb (blocked by 1: the stated libp2p-tls post-quantum gap was false).
  Round 2, the same three on e58547d: a74bb1a288d9489ec blocked by 5 (drift from the
  sibling spec), a08df45ccf856ac74 blocked by 1 (a label row that differed from
  `keys.md`), ac6b3c856555306cb clean. Round 3 on 5fb188f: a695f9fb4ebc07279
  (completeness, blocked by 4), ad4ae3897576caeb3 (adversary model and usability,
  blocked by 7) and the security reviewer a701ca89e63043940 (blocked by 1: `ring`'s
  roles). Round 4: a7df3a592271e21d6 (general) on ae9556d (blocked by 4), d524088 (1)
  and 4c37972 (clean), and the security reviewer a39cb1ded7fe75afa on ae9556d (blocked
  by 5), d524088 (2) and 4c37972 (clean). Every finding was fixed as the coordinator
  ruled on it, or recorded as a follow-up where the round-4 policy allowed (only phase
  0 formats and rules block), before the next round. Both final confirms were clean on
  4c37972. The two later deltas, 5de6f1a and 50820fb, apply those confirms' accepted
  nits and one ruled line and are wording only (exit instead of abort, "labelled and
  keyed", "after the first folder opens", the `tls12` default note and the folder-count
  timing line in section 5); the merge agent checked that `git diff 4c37972 50820fb`
  changes nothing else. At merge the merge agent copied the three registry rows (the
  script above checks them), reconciled `README.md` as the coordinator directed,
  moved this entry below the 2026-10-14 line and made `.typos.toml` ignore review
  agents' IDs (`a` and 16 hex digits), one of which in this line holds a fragment
  typos rejects; those merge edits were not re-reviewed.
- Index: `raw_unhold` removes a record from each derived index with two helpers, one for counts and one for sets, so each index takes one line there; behaviour is unchanged.
- Fs: the symlink-then-directory race test no longer fails where the temporary directory refuses
  `RENAME_EXCHANGE`. Found on a build machine with ZFS 2.1, which answers every `renameat2` flag
  with `EINVAL`: the test's swapper died at its first swap and the test failed, though the resolver,
  which never renames, passed every other test there. The test now probes with one swap and back;
  where the directory refuses, it runs again in a namespace on a tmpfs (skipped, saying why, where
  none can be made), a failed swap stops the resolving threads at once, and a regression test runs
  the race on a tmpfs in a namespace on every file system; CI's Linux test job sets
  `LICKETYSYNC_REQUIRE_NS`, which makes a skipped namespace or mount test fail, and the race's child
  must print that it ran. TM-35 says a rename into place may use a `renameat2` flag only with a
  fallback of the same guarantee. Users are unaffected: only the test changed.
