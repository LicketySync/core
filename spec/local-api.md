# LicketySync local API

How the command line and the web GUI talk to the background service on the same computer. Normative
for `api`, `daemon`, `cli` and the GUI. `threat-model.md` holds the rules (TM-21, TM-39, and TM-6,
TM-20, TM-25 where cited); this file says how they are met. §9 has the numbers, and §11 what is
agreed but not built.

## 1. Two listeners

| | Private listener | Browser listener |
| --- | --- | --- |
| For | The command line, scripts, a desktop wrapper, an MCP server | The web GUI in a browser on this computer |
| Is | A Unix socket; on Windows a named pipe | TCP on one loopback address, new each time (§3.2) |
| Open | While the service runs | Only while a sign-in code or a browser session is alive |
| Who may connect | The operating system user the service runs as | The same, checked for each connection (§3.2) |
| Credential | The API token (§2) | A session token (§3) |

Both speak HTTP/1.1 and serve the same `/api/v1/`, except what §5 and §3.1 keep to the private
listener. The service runs as the person, one for each user, in their own session. Neither accepts
the other's credential. No setting makes either listen elsewhere: there is no remote access, and no
request is trusted for the address it came from. On Unix the service refuses to start as root, and
says to start it as yourself: one flaw in it would otherwise reach every file.

## 2. The private listener

- **Place.** A directory `run/` in the service's data directory, never a shared one such as `/tmp`.
  It holds the socket `api.sock` (or the pipe's name in `pipe`), the token file `token` and the
  service's lock.
- **Unix.** The service makes a missing data directory, and what is missing above it, with mode
  0700, but only where the nearest directory that exists is the user's or root's and either closed
  to writes by group and others or sticky. The directories above that one, or above a data directory
  already there, are not checked; a data directory already there must be the user's and closed to
  writes by group and others. The service creates `run/` with mode 0700 before anything in it. It
  does not start, and says why, if `run/` is a symlink, belongs to another user, is open to group or
  others, or gives the socket a path longer than the system allows (about 108 bytes; 104 on macOS).
  It takes the lock first, so a second service stops, and only the lock's holder replaces a socket
  left by a crash. It drops a connection whose peer credentials name another user, root included.
- **Windows.** The pipe's name is random for each start of the service, and `run/` is readable by
  the user alone. The pipe is created as its first instance, refuses remote clients, is owned by the
  user's SID and grants access to that SID only. A client checks that the pipe's owner is its own
  user before it sends a byte, and connects without letting the server impersonate it.
- **Token.** 32 random bytes, new at each start, in a file only the user can read; sent as
  `Authorization: Bearer <base64url>`. It keeps out a program that was handed the socket but not the
  directory, such as a container or a forwarded socket. The file is written whole before the service
  listens; a client that gets 401 reads it again once.
- A request that carries an `Origin` header is refused: no browser belongs here.

## 3. The browser listener

### 3.1 Signing in

1. `licketysync open`, which the application menu's entry runs, starts the service if it is not
   running and waits for it. Then it asks the private listener for a code:
   `POST /api/v1/sign-in-codes`. The service opens the browser listener if it is closed and answers
   with its address, its port and a **sign-in code**, 32 random bytes.
2. It starts the person's default browser at `http://ADDRESS:PORT/#code=<base64url>`. If the service
   or the browser does not start, it says so, in the terminal or else in a desktop message. It
   prints the link only to a terminal, for a missing browser: anywhere else it could end up in the
   system's journal.
3. The page takes the code from the fragment and removes it from the address with
   `history.replaceState` before it does anything else, then sends it in the body of
   `POST /api/v1/session`.
4. The service spends the code and answers with a **session token**, another 32 random bytes; a
   random session ID, which is no secret; and a **proof key**, 32 more random bytes, which the page
   never sends (§3.4). The page keeps all three in `sessionStorage` and sends the token as
   `Authorization: Bearer <base64url>`.

A code works once. A fragment is never sent in a request or a `Referer`; the browser's history and
its command line may keep the link, but only with a spent or expired code. The service never logs a
code, a token or a proof key, and compares codes and tokens in constant time (`suites.md` §4.2).

There are **no cookies**: a browser sends a cookie to every port of the same address, so another
user's program listening there could receive one. `sessionStorage` belongs to one origin and one tab
(duplicating the tab, or restoring it, copies it), and no other website can make the browser attach
what is in it.

### 3.2 What each connection and request must pass

**A new origin each time.** Each time the browser listener opens, it binds a random address in
127.0.0.0/8, each of the last three bytes from 1 to 254, and a port the operating system chooses,
taken exclusively on Windows. Browsers keep service workers and cached pages for an origin after the
program that left them is gone, so at a reused address another user's page could answer in the
service's place and take the code. **Open:** macOS has only 127.0.0.1 unless an administrator adds
addresses, so the GUI is not offered there until it has an answer to this.

Then, in this order, the first failure deciding:

1. **The connection's owner.** Before it reads a byte, the service asks the operating system which
   user owns the *other end* of the connection, and drops it unless that is its own user; dropped
   connections do not count towards §9's limit. Of the connection's two rows in the system's table,
   the one that counts is the one whose *local* address and port are the client's and whose *remote*
   ones are the listener's. On Linux it is read from `/proc/net/tcp`, or `/proc/net/tcp6` for a
   client using an IPv6 socket, or asked for by socket diagnostics, and only in the established
   state, since a closed row shows user 0. On Windows the row names a process: the service opens it,
   checks that it started before the connection was accepted, reads the row again, and takes the
   process's user. Where the owner cannot be learned, the connection is dropped; on a system with no
   way to learn it, the GUI is not offered.
2. **Host** is exactly the listener's `ADDRESS:PORT`. No name is accepted, `localhost` included.
3. **Origin**, when present, is exactly `http://ADDRESS:PORT`, and it must be present on every
   method but GET. **Sec-Fetch-Site**, when present, is `same-origin` or `none`.
4. **The session token**, on every request under `/api/v1/` but `POST /api/v1/session`, which takes
   the code instead, and `POST /api/v1/session/proof` (§3.4), which must not have it. Outside
   `/api/` there are only the page's own files, `/` and `/assets/`, which are the same for everyone
   and say nothing of this device; anything else, `/app` included, is 404.

### 3.3 Response headers

Every response has `Cache-Control: no-store`, `Referrer-Policy: no-referrer`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` and

```
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
  img-src 'self'; connect-src 'self'; worker-src 'none'; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'
```

(on one line). None has an `Access-Control-*` header, and `OPTIONS` is refused, so no other site can
read an answer or pass a preflight. The policy also forbids inline script and workers of every kind.
The page loads nothing from any other host.

### 3.4 The session's life

- **It ends** when it has been idle too long (no request but proofs, and no open event stream), at
  its greatest age, at sign-out (`DELETE /api/v1/session`), when the person ends all of them
  (`DELETE /api/v1/sessions`, from either listener, which also spends every unused code), when a
  sign-in passes the limit and it is the one used least recently, and when the service stops:
  sessions and codes live only in its memory. Its event stream ends with it; a service that stops
  ends the streams before it releases the port.
- **The listener closes** when the last session and the last code are gone: it takes no new
  connection from then on, and lets requests under way finish.
- **One tab has the session.** It has one event stream (§6). A duplicated tab that opens another
  takes the session over: the first gets `replaced`, forgets the token and the proof key, clears
  what it shows and says that LicketySync is open in another tab.
- **When the stream breaks**, or nothing has come on it for three `alive` intervals, the page cannot
  tell a browser that closed its connections as the computer slept from a service that has stopped,
  whose port someone else may now hold. It hides its content and blocks input, keeps its state,
  half-filled forms included, in memory, and sends only the **proof request**:
  `POST /api/v1/session/proof` with `{session, challenge}`, the session ID and 32 fresh bytes from
  `crypto.getRandomValues`, and no token. The service answers

  `proof = BLAKE3_keyed(proof_key, challenge)`

  which the page computes too, with the `api` crate in its WebAssembly, and compares. Only the
  service can answer, since the page never sends the proof key, not even to a program that took the
  port and received its token. The page then opens a stream with a second challenge, and shows its
  content and takes input again only once the stream's first line carries the right proof for that
  one. A connection that fails is tried again, counting tries and not time, which may pass asleep;
  anything else, or no right proof after the last try, ends the session for the page: it forgets the
  token and the proof key, clears everything and says how to open LicketySync again. So does 401 on
  any request.
- **A page that loads** with a token in `sessionStorage` starts with the proof request too. A page
  with neither token nor code shows only how to open LicketySync. No bookmark, typed address or new
  tab leads back to a session, and after the listener closes such an address reaches nothing, or
  someone else's program; so the GUI opens none of its views in a new tab and always sends people to
  the menu entry.

### 3.5 What this does not stop

- A program running as the person can use the API as the person does, except to show a write key
  (§5), and can read what the person can read (`threat-model.md` §3.12). While the key store has no
  passphrase it gets round that too, if no prompt can be shown at that moment, as over SSH, or if it
  can take the prompt away, for instance by ending the program that shows it: it sets a passphrase
  and gives that (TM-39).
- A browser extension allowed to read the page, or script injected into it, holds the session, and
  can share, read and change files, not only look, and delete what is kept of a large change for good
  (TM-21). §7.3 keeps the browser listener from the
  usual directories of settings and keys; others that hold programs or scripts, such as `~/bin` or a
  source tree, stay within reach. So does a directory with a plain name that a hidden link leads to,
  such as `~/dotfiles/ssh` behind `~/.ssh`. It can also read the names of directories and links
  wherever the person can and §7.3 does not refuse, hidden ones in a listed directory included, and
  which places are folders; and tell by the answer whether a directory it is refused exists.
- Looking at a directory waits for its disk. A network disk that no longer answers holds the
  requests that touch it, each in one of its listener's places (§9), and any that choose or list a
  place while a folder lies on it; one that stops answering just as a folder is added there also
  holds every folder added, raised or unlinked after it. Other requests go on. Where the system
  mounts disks as they are opened (autofs), asking for a path there makes the system contact the
  computer the path names (TM-25).
- After the listener closes (a stop, a restart, the last sign-out), another user's program can take
  the address and answer a reload of an old tab with a page that looks like this one. It gets no
  working token, but could ask for a folder key, as the real page does when joining.
- A tunnel or local proxy the person runs (`ssh -L`, `ssh -D`) passes the owner check for whoever
  uses it; only the token then stands in the way.
- A token restored with a browser session is on the disk, in the browser's profile, and works until
  the session ends. A crash dump of the browser can hold it, or a key on show. The service and the
  command line switch their own core dumps off (`suites.md` §4.3).

## 4. Conventions

- **Bodies** are JSON (`Content-Type: application/json`, required). Every `POST` and `PATCH` has
  one, `{}` if there is nothing to say; `GET` and `DELETE` have none. Success is always 200 with a
  body. Times are milliseconds since 1970; sizes are bytes; numbers stop at 2^53 − 1. A field with
  nothing to say is left out.
- **What stays out of URLs.** Keys, codes, paths, names and folder IDs travel in bodies only. A
  folder is addressed by `ref`, a random number of at most 53 bits that this device gives it and
  keeps, which means nothing elsewhere, so browser history (and its sync) never holds a folder ID.
  The page's own addresses follow the same rule, and its views live in the fragment.
- **Logs** hold the method, the route's pattern, the status and the time taken, never a body, a
  header or a full address (TM-6). The service's own buffers that held a key (the proof key
  included), a code, a token or a passphrase are zeroised; those of its HTTP library are not
  (`suites.md` §4.1).
- **Text from elsewhere** (device names, file names, folder names) is plain text to be shown as text
  (TM-20).
- **Versions.** `v1` only gains: new routes, fields and values. A client ignores fields it does not
  know and shows a value it does not know as "other". The service refuses a request field it does
  not know, so a misspelled setting is never silently dropped. Any other change makes `v2`.
  `GET /api/v1/openapi.json` describes the API and is generated from the code.
- **Lists** come in pages with `next`, a number to pass as `after`. An entry that is there
  throughout comes exactly once, whatever changes between pages. Waiting files, issues and the
  files of a large change can be many: `?top=` with a number up to a page's gives instead that many
  of them, those that matter most first, with no `next`; `top` and `after` together are refused.
  Their answers have the `count` of all, and the clients show the first few and how many more there
  are (§9).
- **Confirming.** A request marked † first answers 409 `confirm-needed` and changes nothing; the
  answer lists the `consequences` and gives a `confirm` value bound to the method, the address, the
  body and the consequences. Repeating the request with `confirm` added to its body acts, unless the
  consequences are no longer the same kinds for the same folders, which gives a new 409. Counts may
  change meanwhile. It guards against mistakes, not against a program holding a token.
- **Editing.** What can be edited has a `revision`. A `PATCH` names the revision it was made from,
  applies wholly or not at all, and answers 409 `changed-elsewhere` if that is no longer current.

### 4.1 Errors

```
{"code": "path-in-use", "message": "...", "fix": "...", "page": "path-in-use", "details": {}}
```

`code` is stable; `message` and `fix` are plain sentences built into the
program, to which §7.2's two add the settings file's path and what is wrong with it, and
`cannot-restart` the place at fault; `page`, when there
is one, is the name of a Troubleshooting page, which the client turns into a link to show and
nothing fetches; `details` holds what a code adds, such as `confirm-needed`'s `consequences` and
`confirm`. No error repeats a key, code, token or passphrase.

| Status | Codes |
| --- | --- |
| 400 | `bad-request`, `bad-key` (with the reason of `keys.md` §6.1, §6.2 or §6.3), `bad-path`, `bad-setting` |
| 401 | `signed-out`: a missing, wrong or expired token or code, or an unknown session |
| 403 | `wrong-origin` (Host, Origin or Sec-Fetch-Site), `not-allowed-here` (the other listener's), `needs-command-line`, `needs-protection`, `wrong-passphrase`, `prompt-refused` (refused or timed out) |
| 404, 405 | `not-found`, `wrong-method` (`OPTIONS` included) |
| 408, 413, 431 | `too-slow`, `too-large` |
| 409 | `confirm-needed`, `changed-elsewhere`, `settings-file`, `settings-managed` (§7.2), `setup-unanswered`, `path-in-use`, `folder-exists`, `key-not-held` (a tier above this device's), `key-not-higher` (`raise` with another folder's key or no higher one), `key-store-missing`, `key-store-locked`, `keyring-entry-left` (the passphrase is set, but the platform may still have the old store key), `sealed-folder`, `not-offered` (an issue's action), `cannot-restart` (§7.1), `cannot-start-at-sign-in` (§7.1.1), `prompt-open` |
| 429 | `too-many`: any limit of §9, the engine's limit on folders, or a prompt too soon after a refusal |
| 500, 501, 503 | `internal`, `store-failed`; `not-supported`, `no-page` (§8); `stopping` |

Problems with the device or a folder are not errors of a request: they are issues (§7.5), with codes
from the same namespace.

## 5. Showing a key

`POST /api/v1/folders/{ref}/show-key` with `{tier, form}` is the only route that returns a key, and
only a tier the device holds or can derive. `form` is `string`, `words` (write key only, and not in
test versions, `suites.md` §1.1) or `link`, the last with `addresses: true` to append this device's addresses, off by default (TM-37). The page
draws a QR code itself from the string. The client calls it on the person's click or command, never
ahead of it.

A **read or sealed key** needs nothing more. A **write key** needs the person to pass the operating
system's prompt, during this request:

| System | Prompt |
| --- | --- |
| Linux desktop | polkit, for an action installed with the package that asks for the user's own password and keeps no authorisation |
| Windows | Windows Hello, or the account's password |
| macOS | Touch ID or the login password |

- The service itself asks and holds the key until the prompt succeeds; no client can report a
  success. On Linux it first checks without interaction: a polkit that would allow the action
  without asking, would remember the answer, or does not know the action (which comes with the
  installed package, so a build run without it has none) counts as no prompt, as does a computer
  without polkit. So does one that would ask, but whose real request finds no agent to ask with, as
  over SSH with nobody signed in to the desktop: only asking tells. If the person is signed in there
  too, the question may appear on that desktop instead. A request that the person refused, that timed
  out or that failed otherwise is refused, as is one that polkit does not answer.
- One prompt at a time for the device. It ends after a time limit, or when the request's connection
  or session ends, and after a refusal the next must wait. A success serves that one request. The
  prompt says that LicketySync will show a folder's write key, which gives full control of it.
- **Without a prompt**, the key store's passphrase stands in, over the private listener only:
  `licketysync key show` asks for it at the terminal and sends it in the request's `passphrase`. The
  prompt is tried first all the same, and the passphrase is looked at only if nobody could be asked;
  without one the answer is then `wrong-passphrase`. The browser listener answers
  `needs-command-line`, and the GUI shows the command to run.
- With neither, the answer is `needs-protection`, with how to set one up; on Linux without the
  installed package, its `fix` says first that installing the package is the better way.

**The key store** (`keys.md` §8.2) is `open`, `locked` (it needs its passphrase, after each start, or
the platform's keystore is locked or lost its key) or `missing` (no platform keystore, and no
passphrase set yet). `key_store_lock` says what opens it, `keyring` or `passphrase`, and is absent
while nothing does. While it is missing, making, joining
and raising answer `key-store-missing`; while it is locked, every folder's state is `locked` and
whatever needs a key answers `key-store-locked`. `POST /api/v1/key-store/unlock` and
`POST /api/v1/key-store/passphrase`, which sets one (the old one is required if there is one), are
private-listener routes: no browser request may carry a passphrase. Where the platform keeps the
store key, `unlock` needs no passphrase and lets the keystore ask the person, for up to 90 seconds.
Setting one where a platform keystore held the store key puts the passphrase in its place, so the
store is locked after each start from then on, and the command line says so first.

The GUI shows a key only in the page, with TM-39's and TM-42's warnings, and removes it when the
person leaves the view or after a time limit, longer for words, which people copy by hand. It copies
a key only when asked, and says that other programs can read the clipboard.

## 6. Events

`GET /api/v1/events` answers with `application/x-ndjson`, one JSON object a line, for as long as it
is open. An event names what changed, not its new value; the client reads that again:

`{"event":"changed","what":"folders"}`; `what` is `folders` (one was added, removed or renamed),
`folder` (anything else `GET /folders/{ref}` shows, progress included), `peers`, `waiting`,
`issues`, `settings` or `service`, with `ref` for `folder`, `peers` and `waiting`.

- The first line, `{"event":"open"}`, comes once the stream is registered, with `proof` when the
  request had `?challenge=` (§3.4). A client reads everything after that line, each time it opens a
  stream, so it misses nothing. There is no replay.
- For each stream the service keeps one mark per thing that changed and limits how often it sends
  each, so a slow client costs a bounded amount of memory and is cut off only when it reads nothing
  (§9).
- `{"event":"alive"}` comes at a fixed interval. `{"event":"replaced"}` ends a browser session's
  stream when the session opens another.

## 7. Resources

All paths are under `/api/v1`. † needs confirming (§4). To come, each with its feature: restoring
from the archive, moving a folder or pointing it at a directory that moved, ignore files, lowering a
key, the schedule, history, diagnostics, and a stream of per-path states for file-manager icons.

### 7.1 Service

`GET /service`: version, platform, this device's name, its ID once its keys are made, the key
store's state and what opens it, whether there seems to be a prompt (§5), whether the setup is
answered, and what became of an update, if one has come.

**Stopping.** `POST /service/stop`, private listener only: from its answer on nothing new begins;
the requests under way finish, the streams end, and then the service, whose private listener goes
last. `licketysync stop` waits until it has ended and given up its lock, and succeeds when none
runs.

**Restarting.** `POST /service/restart`, on both listeners: the service ends as for a stop, and then
the program in its place starts in the same process, with the same arguments and environment. No
answer but 503 `stopping` comes from the old service after this one's, so whoever gets another has
reached the new one. The old token file stays until the new service writes its own, so that whoever
finds a token and no service knows that one may be coming back: `licketysync stop` then goes on
looking for 12 seconds, and `licketysync open` for one before it starts a service. SIGTERM during a
restart stops it. Every session ends, so the page says how to open LicketySync again. If a
passphrase opened the key store, it is locked afterwards, and the page and `licketysync restart` say
so first.

**After an update** the running program is the old one. An update is ready while the path that the
running program was started from holds another file: one with another number on the disk and another
size or time. The service looks every 15 seconds and marks `service` (§6) when that changes.
`GET /service` says `ready`; `reopen` where there is no restart; or `failed` after a restart whose
new program the system could not run. The page and `licketysync status` then offer the restart, or
say what to do.

**What a restart may start** (TM-29). If another file is there, it must be a program, and it and
every directory above it must belong to the person or root and be closed to writes by group and
others, sticky directories included; none may be a link. And no folder may hold the program, since
whoever can change that folder chooses what is in it (§7.3); one that held it as the service started
counts until the next start. Otherwise, or if nothing is there, the answer is 409 `cannot-restart`,
which names the place at fault, and nothing stops. The service opens the file once, checks what it
opened and runs exactly that. If there is no other file, the running program starts again by its own
handle; also if the system cannot run the other one, which then no longer counts as an update.

On macOS a program can be started only by its path, where another file may be by then, and what its
access lists allow shows in no mode. There the answer is always `cannot-restart`, and the person
stops LicketySync and opens it again.

**By itself**, on Linux only, the service restarts once such a file has been the same for 30 seconds
and passes that check, the browser listener is closed, no request is at work (an open event stream is
none), and no keys are open that a passphrase opened.

A package manager that puts each version in a new place, as Homebrew and Nix do, leaves the old
program where it was. On Linux nothing is then noticed and a restart starts the old one again;
elsewhere it shows if the program was started by the link that moved on. Either way the person stops
LicketySync and opens it again.

#### 7.1.1 Starting at sign-in

`GET /service/sign-in-start` and `POST /service/sign-in-start` with `{on}`, on both listeners. Both
answer `{state, other}`, read from the system each time:

| `state` | |
| --- | --- |
| `on` | The system starts this program with this data directory at sign-in |
| `off` | Nobody turned it on |
| `off-in-system` | It was turned off, or masked, in the system's own settings, or is off although LicketySync turned it on. LicketySync never undoes that by itself |
| `another-copy` | What starts is another program, data directory or entry; `other` is its path |
| `unavailable` | This system has nothing that would start it |

It is not one of §7.2's settings: it acts at once, and no settings file carries it to another
computer. It is the last question of the first-run setup, with yes chosen, and nothing is registered
before the answer: `licketysync setup --recommended` only names the command that turns it on,
`licketysync start-at-sign-in on`. It is asked only while the state is `off`. The page then says that
LicketySync goes on when the page closes, and what "no" means after a restart of the computer.

A refusal is 409 `cannot-start-at-sign-in`, in words that name what is in the way. The start is then
as it was, or off. When systemd stops answering halfway it may be on, and then with this program and
this data directory: the unit is never left on without the record that goes with it.

**What starts** (TM-29) is the running program with its data directory; a request names neither. It is
turned on only while the program passes §7.1's check for a restart, no folder holds the program, the
record below or the file that starts it, and the program's path has nothing that a unit reads
specially. Once it was turned on, no folder may be added that would undo that (§7.3), which also
counts for another copy that is still registered. The program is checked when it is turned on, not at
each sign-in.

**On Linux** it is a systemd user unit, `licketysync.service`: the package's own for the program in
`/usr/lib/licketysync`, and for any other copy the same text in the person's own directory of units
(`$XDG_CONFIG_HOME/systemd/user` or `~/.config/systemd/user`, whichever systemd reads). The service
speaks to systemd over the session bus and runs no program for it. Turning it on or off starts and
stops nothing: it counts from the next sign-in. A unit or entry of that name that LicketySync did not
write is never changed; what the person adds to the unit in files of their own (`systemctl edit`) is
not judged. Where systemd does not run the computer it is
`$XDG_CONFIG_HOME/autostart/app.licketysync.desktop`, for a desktop. A systemd that cannot be reached
or does not answer in time is an error, not a missing one.

The unit takes what limits it can without a user namespace, in which the service could not tell
whose a connection to the browser listener is (§3.2). They make a flaw harder to use and are no wall:
code that runs as the person reaches whatever the person can.

**The record.** A start by the system sees neither the person's shell nor its variables, so turning
it on records the data directory in `~/.local/state/licketysync/data-dir`, below the home directory
that the system names for the account and never where a variable points (where the program's C
library knows no such account, as the static one's asks only `/etc/passwd` and nscd,
`/usr/bin/getent` is asked). Turning it off adds the line `off` and keeps the path, which a service
that runs in the unit needs after a crash. Only a start by the system (`serve --by-system`) reads
it. Without a record, such a start uses `~/.local/share/licketysync`. A record that is a link or no
file, that others can change, in itself or in a directory from the home directory on down, that
holds no full path, or that a folder holds, stops the start with the reason. The folders are those
of the data directory that the record names, so this stops a mistake, not somebody who can already
change the record. A restart keeps the data directory that the service has, whatever the record says
by then.

**`licketysync open`** starts the unit, switched on or not, if it would start this program with this
data directory, and no copy beside it; otherwise it starts the service itself. "Already running" ends
the service with status 4, which the unit does not answer with another try.

#### 7.1.2 Forgetting this computer

`licketysync forget-this-computer` erases what LicketySync keeps here for this person: their keys
and settings, and the start at sign-in. The command does it itself while no service runs. No route
does, on either listener, so nothing that holds only a token or a session can erase it all; the page
names the command.

1. While the service runs, the command offers to show each write key (§5). If one cannot be shown,
   it ends there. Where the output is not a terminal it only names the command: the key would stay in a
   file here.
2. It stops the service and takes the lock (§2), which keeps the next one out.
3. It looks for the key store and the store of folders and settings. If one of these names is a link or
   anything LicketySync did not make, it refuses, and changes nothing. If neither is there, nor the
   empty lock in `run/` that every service makes first, nor a start at sign-in for this data directory,
   there is nothing to erase, and it makes nothing. With `run/` alone, no settings file goes.
4. It says what will go, with the paths of the data directory and the settings file, and what stays,
   with the path of each folder. It says that without a write key nobody can change a folder for the
   others again, and for each one in the list of folders when another device with full control was last
   connected, or that none is known. The list can be older than the keys, so it says that much
   whatever the list says. It says that backups and the disk may keep what was erased.
5. It asks. `--yes` takes the place of every question, not of the warnings; without a terminal, or
   with `--json`, nothing happens without it.

It then erases, in this order, unless the data directory's path leads elsewhere by then:

| | |
| --- | --- |
| The start at sign-in | If it is for this data directory: switched off, and the unit, entry and then the record that LicketySync wrote removed. If systemd cannot be reached, the link that switches the unit on is removed |
| The entry in the platform's keystore | The one the key store names (`keys.md` §8.2); the platform may ask. It stays, and the command says why, when the usual data directory, or the one on record for the start, names it too |
| The key store | `keys`, and a next one that was cut short |
| The settings file | With its next one and those set aside. It stays, and is named, when it or its directory is a link, when the person cannot change it, when a synced folder holds it, or when that cannot be told. `licketysync`, its directory in the system's place for settings, goes once it is empty |
| The store | `service.db`, last of its files |
| `run/` | The lock last |

- Each file goes by its name in the directory that was opened before the question, only if it is a
  regular file of the person's. A directory goes only when it is empty: whatever else is in the data
  directory stays, and the directory is named, as it is when it cannot be removed.
- **Cut short** at any moment, it is finished by running it again. The keys go before the list of
  their folders, for good, and that list before the lock.
- A start or a keystore entry that cannot be removed is reported and stops nothing; the next run
  finds the start again, also without the data. A file that cannot be removed stops the rest, so
  that the next try finds it all. In either case the exit code is 1, and with `--json` `erased` is
  false while files are left.
- **No synced file is touched**, nor `.licketysync/` in a folder, which holds older versions. The
  command says so, and lists the folders.
- A start for everyone who uses the computer stays on, and the command says so if systemd answers.
- **When a device with full control last had a folder open** is kept with the folder, at most an
  hour behind, and outlives a restart. A device that is connected for other folders alone does not
  count. It rests on the tier that the device reported, which nothing proves (`keys.md` §4), and the
  command says "says it has full control".

### 7.2 Settings and first-run setup

`GET /settings` returns `revision`, `setup: {answered, ask: [id]}` and the settings. A connectivity
setting (TM-25 lists them; a release returns only those it has) is

`{id, state, default, effective, restarts, in_file}`

where `state` is `on`, `off`, `default` or `unconfirmed`, `default` and `effective` are `on` or
`off`, and `restarts` says that applying it interrupts connections. `in_file` is what the settings
file says of an unconfirmed one: clients offer it, and it counts once it is confirmed. In a version
with hole-punch coordinators, the hole-punch level and coordinating have their levels in place of
`on`. Other settings (device name, archive days, whether advanced views show, …) have `value` and
`default`. Here and in a folder (§7.3), what does nothing yet in a release is left out, and a change
to it is refused with `bad-setting`: today the archive days and the notice of large
changes, and each connectivity setting but LAN discovery and direct connections. Where a client
shows the archive days, it says that with 0 this device keeps nothing, so that an accidental mass
deletion cannot be undone unless another device keeps the files (TM-35).

- **Apply** is `PATCH /settings` with every staged change at once. **Discard** is the client's
  alone: the service never sees a staged change. `unconfirmed` cannot be set.
- **First run.** On a new device every connectivity setting is `unconfirmed`, `effective: off`. The
  setup is answered by a `PATCH` that leaves no shown setting unconfirmed, or by `put-back` with the
  defaults (below); there is no other way. The service then stores `answered` and never clears it,
  so that a later new setting is not taken for a setup half done. "Yes" sends `default` for every
  shown setting. "No" opens the settings screen, at what the settings file says or else at
  `default`, and sends nothing until the person applies it, which sends every shown setting. Closing
  either sends nothing. The page opens a new device with it, and shows it in place of the forms that
  make or join a folder until it is answered. In a version before 1.0, or one with a suffix such as
  `1.0.0-rc.1`, the setup says, before it can be answered, that it is a test version, only for
  folders that are backed up; so does the page's About view. `ask` lists the settings still to ask
  about: every shown one at first, and after an update only those the release added or made
  unconfirmed.
- Until `answered` is true, every route that makes or joins a folder answers `setup-unanswered`.
- **The file.** The device's settings are in a text file that a person can edit
  (`settings-file.md`), and what is changed there counts after `POST /settings/reload`, the next
  start or the next change. A `PATCH` answers `changed-elsewhere` when it finds such an edit,
  `settings-file` while the file has a mistake, is gone, cannot be read or written, or is open to
  others, and `settings-managed` when it would have to change a file that the service only reads;
  the message says what is wrong and where the file is.
- **How the file is** shows as `file: {path, managed, problem, changed}`, as of the last look.
  - `managed`: the service only reads it. The page then locks what is in it, and the setup offers
    only what the file says, or names the lines that are missing.
  - `problem`: why it is not used: `{line, text, message, fix, off, put_back}`. `text` is the line,
    at most 100 characters of it, without control characters, and not at all if it may hold a key.
    `off` lists the settings that are off until the file is right. `put_back` is `last-good`,
    `nothing` where there never was a right file, or absent where the service cannot replace the
    file. While there is a problem, only `put-back` changes anything or answers the setup.
  - `changed`: each setting that was changed in the file, `{name, before, after}`, until a client
    says with `POST /settings/seen` and the `revision` it showed that the person has seen them.
- **`POST /settings/reload`** looks at the file again. It answers with the settings also when the
  file is wrong.
- **`POST /settings/put-back`** sets a file with a problem aside and puts the last right one in its
  place; with `defaults: true`, one with every connectivity setting at `default`, which answers the
  setup. Without a problem the first is a reload and the second changes the settings. It asks for no
  confirmation: the file that was there keeps its content under another name.
- **On the command line**: `settings reload`; `settings confirm`, which accepts what the file says
  of every unconfirmed setting, or changes nothing if it lacks one; `settings reset`, which puts
  back the defaults, or with `--last-good` the last right file. `confirm` and `setup` reload first.
  `status` and `doctor` show a wrong, changed or managed file, with `--json` as `settings_file`; a
  `doctor --json` that fails prints only the error. `reload` and `doctor` end with exit code 1 while
  it is wrong. A changed file counts as seen after a `reload` at a terminal.
- **Reset.** Every connectivity setting at `default`: the page stages it, the command line's
  `settings reset` is a `put-back` with the defaults.
- **To every folder.** `POST /settings/{setting}/apply-to-folders` † sets that switch to default in
  every folder; the consequences list each folder where it turns on.

The words that explain each setting live in the `api` crate, so that the GUI and the command line
say the same.

### 7.3 Folders

| Route | Does |
| --- | --- |
| `GET /folders` | The list: `ref`, name, tier, state, size, files, bytes needed, peers connected, waiting, issues |
| `GET /folders/{ref}` | The same, with its path, folder ID, connectivity switches, whether large changes are told (`tell_large_changes`), archive days and `revision` |
| `PATCH /folders/{ref}` | Applies staged changes to the name (this device's label only), the switches, that notice and the archive days |
| `POST /folders` † | Makes a folder, or joins one when the body has `key` |
| `POST /folders/{ref}/pause`, `/resume` | At once, not staged |
| `POST /folders/{ref}/raise` | Takes a higher key for a folder already here (`keys.md` §1.3) |
| `POST /folders/{ref}/unlink` † | Unlinks; files and archive stay (`keys.md` §7.3) |
| `POST /keys/inspect` | Says what a key, words or link is: tier, whether it has addresses, whether the folder is already here. Keeps nothing and returns no key |
| `POST /directories` | The subdirectories of a path, for choosing a place; with no path, where to start: the home directory, drives and mounted disks |

- **State** is one of `up-to-date`, `syncing`, `checking`, `paused`, `waiting-for-peers`,
  `connected`, `locked` (§5) and `problem`. `connected` says that a device with this folder is
  connected; no files sync yet, so nothing is said of them. `by` says whether the `person` or an
  `issue` paused it, and `issue` names the issue behind a pause or a problem. `problem` is for a
  folder that has stopped or waits for the person, by the first group of §7.5; any other issue
  leaves the state as it is, and so does any issue while the person has paused the folder. A folder
  whose key is not in the key store is a `problem` without one; `raise` takes any key of that folder
  then. Otherwise the key must hold the one that is here: a read key's folder ID proves nothing of
  its data key (`keys.md` §1.3), and one that does not is `bad-key`.
- **Name.** What the person typed as they added the folder or later; without that, the name of its
  directory. Clients send `name` only when the person typed one.
- **Making** takes `path`, `name`, `create` (make the directory if it is missing) and any switches
  changed from default. **Joining** adds `key`: a key string, 24 words (from 1.0) or a link. Confirming is
  needed only when the directory already holds files; the consequences say how many, and what
  happens to them (`keys.md` §7.2); where there are too many to count, the words say at least how
  many, and no number is given. A folder already here answers `folder-exists`, and with a higher
  key the client offers `raise`. A key without a folder in the key store, as after the list of folders
  was put back from an older copy, gives way to the one given.
- **Where a folder may be.** `path` is absolute, and its last component is a directory, not a link;
  links before it are followed (`/home` is one on some systems). Directories are compared by file
  ID, not by name. One that is another folder's root, lies in one or holds one is `path-in-use`. A
  directory that is the service's data directory, holds it or lies in it is `bad-path`, or the key
  store would sync. So is one that touches the settings file's directory in
  that way, and one that is or holds a directory its links lead on to: others could change the
  settings there. So is one that touches the directory of §7.1.1's record in that way, or one of the
  person's own that systemd reads units from, or that of the autostart entry, once LicketySync has
  used them. So is one that is or holds the directory of the running program, since a restart starts
  what is there, or of the one that starts at sign-in (TM-29); a folder inside that directory is
  fine. A bind mount hides from this which folder the program is in; only root makes one.
- **The directory is marked** as the folder's with a `.licketysync` (`threat-model.md` TM-35), which
  takes as long as a scan. So it is `path-in-use` too where it has one already, lies in a directory
  with one or holds one, whoever made that; and `bad-path` where it holds a `.syncignore` or cannot
  be written. If adding fails, the mark is taken back. Unlinking takes it off after the folder is
  gone from the list, and `.licketysync` with it if that holds nothing else. A mark of this device's
  that is of no folder in the list, as of one unlinked while its disk was away, is taken off when a
  folder is added there, in it or above it, even if that folder was joined again elsewhere; that of
  a folder in the list, as in a copy of its directory, is `path-in-use` with its `ref`. All of this
  is done to the directory that was checked, held open, wherever its path leads by then. One that
  the service made has to be empty and this user's, or that of whoever has the one above.
- **From the browser**, `needs-command-line` answers a `path` that is the home directory or holds
  it, or that lies in a hidden directory (a component starting with `.`) or is one, or that is,
  holds or lies in one where programs keep the person's settings: `$XDG_CONFIG_HOME`, `~/.config`,
  `~/Library` or `~/AppData`. Those hold keys, and files that run at sign-in (§3.5). They are looked
  up as the `path` is, links followed, also when they are not there yet; when one cannot be, a
  browser chooses and lists no place.
- **`POST /directories`** reads through a listing of its own in `fs`, not the resolver, which makes
  a hidden directory in what it opens and stops at mounted disks (TM-4). It opens the directory
  asked for, creates and changes nothing, follows no link among the entries, and returns names only;
  an entry that cannot be chosen says why. A directory with too many entries is cut short and says
  so. Without a path it answers the home directory, links followed, the disks that Linux says are
  mounted, and `/`, below which the disks of macOS are, in `/Volumes`; what the system mounts for
  itself is left out, and a network disk is listed without a look at it. The service's data
  directory and what lies in it are `bad-path`. A browser is answered `needs-command-line` for a
  hidden directory, one where settings are kept, and what lies in either; the home directory and
  those above it are listed, as the way to the others. The directory is judged as it was opened for
  the listing.
- **On Windows**, `POST /directories` and `POST /folders` answer `not-supported` until `fs` can open
  a folder there.

### 7.4 Peers and waiting files

- `GET /peers`: each device that proved a key to a folder here since the service started, at most
  256 (the longest gone make room): device ID, name (as it calls itself), whether connected, how
  (`lan`, `direct`), last seen, and the folders it shares.
- `GET /folders/{ref}/peers`: the same devices for one folder, with its tier as it reports it, how
  much it has and needs, rates, whether it is paused, its free disk and its protocol version.
- `GET /folders/{ref}/waiting`: files not in sync, each with its path, one `reason`, the peers
  concerned, and where they apply the place in the queue, the rate and the next retry; `?issue=`
  keeps those behind one issue. With `top`, those on their way come first, then those that are stuck,
  the queue in its order, and those not scanned yet or held on purpose. `POST /folders/{ref}/path-status` with `{path}` gives
  the same for one path, in sync or not. `path` is missing where this device cannot read it. A sealed
  folder has no paths to give: its list holds files and bytes for each `reason`, and `path-status`
  answers `sealed-folder`.

| `reason` | Means |
| --- | --- |
| `not-scanned` | Not scanned yet, or waiting for a second scan to agree |
| `no-peer-has-it` | No connected peer has the contents |
| `queued` | Behind other files |
| `slow` | On its way; from whom and how fast |
| `held` | By an ignore rule, the schedule or a pause (`by` says which) |
| `peer-cannot-take` | The peer is paused, full or too old |
| `cannot-write` | This device cannot write it; names the issue |
| `cannot-read` | This device cannot read the records at this path |

### 7.5 Issues

`GET /issues`: each has `id`, `code`, `message`, `fix`, `page`, how often and when last, the
folder's `ref`, path or peer it concerns, and `actions`. One problem is one issue, however many
files it touches (§7.4 lists them); only conflicts have an issue for each path. An issue goes away
when its problem does. `licketysync doctor` reads the same list after `POST /checks`, which looks for
problems now, trying again at once whatever failed, and answers when it has finished (§9). Until files
sync it looks at the settings file and the network alone, and `doctor` and the page say so (with
`--json`, `folders_checked` is `false`). On Linux, while devices on the network may be found,
`doctor` also names a ufw or firewalld that runs and the command that lets them in, with `--json` as
`firewall` (`null` when there is none to name). That is no issue, since only an administrator can see
whether they are let in already.
ufw's command names the ports from the package's file, so without the package `doctor` does not name
ufw. Installing opens nothing.

With `top`, the issues come in this order, so that what other devices cause cannot hide what the
person must see (TM-22, TM-35):

1. those that make the folder's state `problem`: `disk-full`, `records-not-saved`,
   `records-unreadable`, `records-wrong` and `folder-worn-out`;
2. `many-files-changed`, which stops nothing;
3. what else is wrong on this device;
4. what other devices or their records cause: `file-damaged`, `change-unreadable`,
   `device-misbehaved` and `update-needed`;
5. those that were dismissed and are still listed;
6. conflicts.

`POST /issues/{id}/actions/{action}` runs one:

| Action | For |
| --- | --- |
| `retry` | Any issue the service retries by itself: now instead. It answers when that is over (§9), and the issue is gone if it worked; `licketysync issues run` looks, and ends with exit code 1 if it is still there |
| `put-back` with `change` | A large change (`protocol.md` §4.7 item 9), whole or for the `paths` in the body: puts back what it took. With `anyway`, also over files that changed again since († with the archive off). Only with the write key |
| `delete-kept` † with `change` | A large change: deletes what this device keeps of it, for good |
| `keep` with `versions`, `keep-all` | A conflict, whose issue lists the path's versions: a number, device, time and size for each |
| `dismiss` | An issue that only informs; the notice of large changes up to `change`, or of all |

An action refuses with `bad-request` what it does not use (`paths` and `anyway` are for `put-back`
only), since to pass over it would do more than was asked.

A folder has one issue for its large changes, `many-files-changed`, whose `count` says how many
there are. Its `changes` has the newest 20, since a write key can cause many, the newest first, each
until what it took is no longer kept or listed: its number, when it began, how many files it deleted
and changed, whether here or elsewhere (never on which device), how many of them this device keeps
and until when, and the actions it offers. Older ones are reached by their number.

`GET /issues/{id}/taken` with `?change=` lists the files of one, in pages or with `top` the first
few: those that were left alone come first, then those still to be done, those nobody asked for and
those that were put back. Each path comes once: as the version that `put-back` takes (`protocol.md`
§4.7 item 9), whether this device keeps that version, where putting it back stands, and whether the
file was deleted or changed in the end. A sealed folder has no paths to give: `sealed-folder`.

`put-back` answers at once. The change then counts in `put_back` what was put back, what is waited
for, what was left alone because it changed since and what is stuck for another reason. Files on
their way already stay so; one that was put back can be asked for again, since it may have been
spoiled again. `anyway` replaces newer versions: of a whole change only those of files that the list
already gives as changed since. Where the folder's archive is off it asks first (†,
`newer-replaced`), since nothing of them would be left here.

`delete-kept` acts only on what was kept when the `confirm` value was given, and a change with
nothing left is no longer listed. While files are on their way back, which may need what is kept,
its consequences say how many (`put-back-ends`). It and `put-back` answer `bad-request` without a
`change`, and `not-found` for a change or path that is not in the list.

`dismiss` and the folder's switch end only the notice: the issue stays listed with `dismissed` until
another large change comes. Dismissing one that still goes on covers the rest of it. An issue is
also `dismissed` once every change is over and all its files were put back. `GET /issues` counts
such issues in `dismissed`, a folder's `issues` leaves them out, and the clients do when they say
how many issues there are; `licketysync doctor` does not end with exit code 1 for them.

Both conflict actions write the path as `protocol.md` §4.4 ("What becomes of a conflict copy") has
it, which settles the conflict on every device. `keep-all` leaves the version shown at the path and
makes every other a file of its own. `keep` puts the first chosen version at the path in the same
way, then deletes, as the person's own deletion, each copy that was not chosen and the copy of the
version now at the path; their contents go to the archive. Neither is offered without the write key,
or while a version is not on this disk.

`network-failed` is one issue of the whole service, with no `ref`: a folder needs the network, and
the service cannot listen or draw random bytes, say. It tries again after 10 s and waits twice as
long each time, up to 5 minutes; from 10 s again once the network has worked for 5 minutes, or when
a person or a change of the folders or settings had it tried sooner. The issue is gone once the
network has worked for a second, or when no folder needs it. The cause is only in the service's log.

Two more are of the whole service while its network runs, and are gone when no folder needs it:

- `ports-taken`: other programs have `SYNC_PORT` and every one of `SPARE_SYNC_PORTS` (`keys.md`
  §2.2), so the device listens on a port that no firewall's rule can name. Every 5 minutes, and with
  `retry`, it looks whether one is free and moves there, which ends and remakes its connections.
- `discovery-failed`: for a minute LAN discovery has reached no network, though there is one: its
  sockets fail, or nothing of what it sends goes out on any network, by either carrier; a network
  on which it sent nothing for 90 s does not count. It is gone once something was sent, or when there
  is nothing to send on. With `retry`, discovery starts over on every network.

`update-needed` names the device if it opened a folder since the service started, and else stands
once for each folder. It goes away when the device opens a folder again, or after a day in which it
did not happen. Dismissed, it stays away for a day at least; for a device that is known and opened
no folder in between, for as long as it goes on. The name is another person's text: each run of
quotation marks in it is shown as one `'`.

Codes are lower-case words joined by hyphens, never reused, and each has a Troubleshooting page. The
`api` crate holds the list; a code enters it with the change that detects the problem.

## 8. The page

The GUI is six files: `index.html`, served at `/`, and in `/assets/`, `start.js`, `ui.js`,
`ui_bg.wasm`, `style.css` and `favicon.svg`. The program carries them, each packed with gzip, so
page and service always match and there is nothing beside the program to change. It serves them as
they are packed, with `Content-Encoding: gzip`, whatever the request accepts: every browser that
runs WebAssembly takes it. A program built without them has no page: the request for a sign-in code
(§3.1) answers `no-page` and opens no listener.

The page renders text from elsewhere as text nodes only, uses no inline script or style, and keeps
in the browser nothing but the session's token, ID and proof key: preferences are settings of the
service. Its requests use fetch mode `cors`: with `same-origin`, some browsers send `Origin: null`
under §3.3's referrer policy, which §3.2 refuses.

## 9. Limits

| What | Limit |
| --- | --- |
| Sign-in code | 60 s; at most 4 at once |
| Browser sessions | 4; 1 hour idle, 7 days in all |
| `licketysync open` waiting for the service | 15 s |
| `licketysync stop` and `licketysync restart` waiting for the service | 30 s |
| Taking a service that left its token for gone | 12 s for `licketysync stop`, 1 s for `licketysync open` |
| Looking for problems, or trying one again (§7.5) | 10 s; what is still under way then goes on, and its issue stays until it is over |
| Looking for an update | every 15 s; the service restarts by itself once it has been still for 30 s |
| Looking whether a keyring is open by now (`keys.md` §8.2) | every 12 s while one keeps the key store locked |
| systemd answering (§7.1.1) | 20 s in all; 5 s for `licketysync open` |
| Trying again for a proof | 10 tries, 1 s apart |
| Connections | 64 for each listener; more are closed at once; 60 s idle |
| Request headers, body | 16 KiB, 256 KiB, checked before allocation |
| Time to send a request | 10 s for the headers, 30 s for the body |
| An answer or event stream the client does not read | 30 s without taking any of what waits; then the connection closes |
| Requests at work, also while the person is asked (§5) | 32 for each listener, event streams aside; 1 with a passphrase |
| Event streams | 1 for each browser session, 16 on the private listener |
| Events | 4 a second for each thing that changed; `alive` every 30 s |
| Entries | 500 in a page of a list, 20 shown at once; 10 000 read from a directory |
| Large changes in an issue (§7.5) | the newest 20 |
| Archive days | 3650 |
| Write-key prompt | 60 s; 10 s after a refusal |
| A key on show in the GUI | 2 minutes; words 10 minutes |

A session's idle hour counts only time the computer is awake, so that sleep signs nobody out; every
other time counts sleep too. Browsers allow a page six connections to one address, which four tabs'
streams leave room beside.

## 10. Tests

Named after the rule they show, with a fake clock and randomness:

- `tm_21_host`, `tm_21_origin`, `tm_21_fetch_site`: a rebound name, `localhost`, 127.0.0.1, another
  port, another site, `null` and a missing Origin on a POST are refused, each with a valid token.
- `tm_21_token_on_every_route`: every route in the generated description answers 401 without a
  token, with the other listener's and with an ended session's, but the code exchange and the proof.
- `tm_21_another_user_is_dropped`: a connection whose owner is another user, or unknown, or whose
  row is not established, gets no byte; the table holds both ends' rows, in both orders, the
  service's own among them.
- `tm_21_code_works_once_and_expires`, `tm_21_sessions_end` (idle, age, sign-out, one too many,
  stop), `tm_21_listener_closes_with_the_last_session`, `tm_21_each_opening_has_a_new_address`.
- `tm_21_proof`: right for the live session, 401 for an ended or unknown one; a request with a token
  is refused; a program that has seen the token, the session ID and earlier proofs cannot make one;
  stopping ends the streams before the port is free; the known-answer vector is shared with the
  page.
- `tm_21_run_directory`: a loose mode, another owner or a symlink stops the service. On Windows, the
  pipe's owner, first instance and refusal of remote clients.
- `tm_21_missing_data_directory`: made with mode 0700; where others can write, unless it is sticky,
  nothing is made and the error names the directory at fault, as it does a link or file in the way.
- `tm_21_browser_folder_places`: §7.3's refusals, on the browser listener only, also through a link.
- `tm_21_a_browser_lists_nothing_where_it_can_choose_nothing`: §7.3's refusals for a listing, also
  through a link, and the home directory and all above it listed.
- `tm_21_page`: without a page there is no sign-in code and no listener. The release's program
  serves each file as it was built, with its type.
- `tm_21_headers`: every response, errors included, has §3.3's and no `Access-Control-*`.
- `tm_21_nothing_secret_in_logs`: no code, token, proof key, folder key, path or folder ID from a full
  session is logged.
- `tm_39_write_key_needs_the_prompt`: refused, timed out, already authorised, connection gone and a
  second request after a success all return no key.
- `tm_39_a_polkit_that_does_not_answer_is_still_a_prompt`: nor does the passphrase stand in then.
- `tm_39_a_passphrase_never_replaces_a_prompt_that_is_there`, and
  `a_prompt_with_nobody_to_show_it_lets_the_passphrase_stand_in`.
- `tm_39_no_passphrase_from_a_browser`; `tm_39_only_show_key_returns_a_key` and
  `tm_39_no_other_answer_has_a_real_folders_key`: no other route's answer holds one.
- `tm_29_only_what_the_person_or_root_put_there_is_started`: each kind of writable or foreign file,
  directory and link in the program's place or above it; `tm_29_a_restart_that_is_not_safe_stops_nothing`;
  `tm_29_a_restart_runs_the_program_that_is_there_now`, with none, a new one, and one that cannot run;
  `tm_29_a_program_in_a_folder_that_syncs_is_not_started`, nor can such a folder be added;
  `tm_21_a_browser_restarts_the_service_and_cannot_stop_it`.
- `tm_29_a_program_that_others_can_change_is_not_started_at_sign_in`,
  `tm_29_nothing_that_decides_on_the_start_is_in_a_folder_that_syncs`,
  `tm_29_no_folder_is_added_that_would_decide_on_the_start`,
  `tm_29_only_the_persons_own_record_is_used` and
  `tm_21_a_page_turns_the_start_at_sign_in_on_and_names_no_program`; a unit that somebody else wrote,
  one masked or turned off in the system, and a systemd that fails, also halfway, or does not
  answer, against one made up in the test; and the setup asks last and registers nothing without a yes.
- Forgetting this computer: what a real service leaves goes whole; synced files stay as they were;
  one cut short at each of its steps is finished by the next; another program's file, a link in the
  place of one, a running service and an unrelated directory each stop it before anything changes; and
  what goes, what stays and each write key's warning come before the question.
- An update that nobody would notice restarts the service, and one that somebody would does not.
- `tm_25_no_answer_makes_no_folder` and the rest of TM-25's, through this API.
- `confirm` used for another folder, body or route; a large change that grows before its kept files
  are deleted;
  a stale `revision`; an unknown request field; a list that changes between pages; a second stream
  on one session; the limits of §9, each one past.
- In a real browser (Linux and Windows): sign-in leaves no code in the address or in `Referer`; a
  page on another port can neither read, frame nor call the API; a service worker and a cached page
  planted at 127.0.0.1 do not touch the next sign-in; the page can start no worker; a stream broken
  while the session lives resumes with a half-filled form intact, also when the clock jumps 8 hours
  before the next try; and one that breaks as another program takes the port sends it no token and
  nothing typed, and clears the page.

## 11. To come: starting, stopping, moving and removing

Nothing in this section is built. The change that builds a part moves it into the sections above,
with its routes, codes, limits and tests.

### 11.1 Who runs the service

- The service is one person's, whoever starts it: that person, their sign-in, or the computer
  itself. It never runs with more rights than an ordinary program of theirs.
- On Windows a service that finds itself elevated starts itself again with a restricted token of
  medium integrity, and refuses if it cannot. That first step reads nothing the person controls (no
  environment, registry, data directory or COM), loads system libraries from the system's own
  directory only, passes on no handle and gives the new process a fresh environment. The service
  then checks its own token. Client commands never do this.

### 11.2 Starting with the computer

- An administrator turns it on for a named person, outside this API. The service then has the
  start-up key of `keys.md` §8.5 at hand. It takes one only from the place of the system's unit,
  while it runs in that unit, or in a container from the file that its option names; never from a
  person's own unit or a variable.
- It adds that key to the key store only at an unlock whose request says that the person agreed.
  The command line asks first, in words that say who could then open the folders. The key store's
  state says whether a start-up key is there.
- Such a service has no desktop session, so §5's passphrase stands in for the prompt.

### 11.3 Settings for everyone in a folder

`GET /folders/{ref}` shows what the folder's `.syncsettings` says (`settings-file.md` §6), apart from
this device's own choices, and which of the two counts here. Only a device with the write key can
change it, as it changes any file of the folder.

### 11.4 Other places for settings and data

- `GET /service` names the data directory and the settings file in use, and the record for a start at
  sign-in (§7.1.1) also the `--config` file, if there is one.
- A **portable copy** keeps everything beside the program. A disk without permissions cannot protect
  a socket or a token, so the socket, the pipe's name and the token go to the person's own private
  place on the computer: `$XDG_RUNTIME_DIR`, or on Windows their local application data. §2's checks
  hold there, and the service removes them as it stops. Without such a place it refuses to start; it
  never uses `/tmp`. The lock stays with the data and is taken first. A disk that cannot lock is
  refused. Where the disk has permissions, the program's directory and the data must be the person's
  and closed to changes by others, or it refuses to start.
- The folders on its own disk are opened from that disk's top through the beneath-root resolver, with
  no link at any step (TM-4): whoever had the stick could otherwise point one at another directory,
  and its tag would still fit.
- A portable copy may have one device for the folders on its own disk and one for each computer it
  is used at (`keys.md` §8.5). Then `GET /service` lists the devices open now and `GET /folders/{ref}`
  names the one that the folder uses. Computers and the places of folders on them can be listed,
  named, chosen and forgotten; choosing a place passes §7.3's checks. What the computer is recognised
  by is a hint, so the person is asked where it does not fit. A newly chosen place, and every place at
  a computer that the person's answer picked and not its ID, is joined with an empty index: files that
  are missing there would otherwise count as deleted.
- Its passphrase, and the questions whether changed settings or a stick that was out of the person's
  hands may be trusted, are answered at the terminal, never in the browser. Changed settings are not
  used before the answer, also when the change is found while the service runs; without one the last
  right ones stay.

### 11.5 Leaving and coming back

- **A portable copy refuses `forget-this-computer`** (§7.1.2), since it would erase the keys for every
  computer, and has a command of its own. With `--config`, the command says that the data directory
  may be the person's usual one.
- **After a long absence** (`protocol.md` §4.4, "Back after a long time") a folder opens paused, with
  an issue whose actions are to fetch a fresh copy beside the files, or to open it as it is.

### 11.6 Problems that get a code

A start with the computer that will stay locked; a start-up key that no longer opens; a folder back
after a long absence; an unfamiliar computer or place; a public network, a firewall or a blocked
folder on Windows. Each enters §7.5 with the change that detects it.
