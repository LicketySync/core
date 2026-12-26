# Ignore files: findings and rules to build

Input for the scanner's ignore rules. The matcher is built (`engine::ignore`); nothing loads or applies rules yet. The
plan fixes the frame: `.syncignore` files in any directory, gitignore syntax, synced; a list of its own on each
device, not synced; the two added together; a synced file that becomes ignored stays on every device. This page fills
in the rest. Where the specs come to say something else, they win.

Marks: **[read]** the source was read; **[excerpt]** only a search excerpt was; **[tried]** run against git 2.53.0 on
Linux with `git check-ignore --no-index`; **[ours]** inferred or chosen here, with no source.

## 1. Rules to build

### Syntax

| Question | Rule | Why |
| --- | --- | --- |
| Which rules | git's: last match wins, `!`, trailing `/`, `**`, `[...]`, `\` escapes, `/` anchors; nothing beneath an ignored directory can be brought back | The syntax people know. Syncthing's first match wins and Resilio's `!` beats every rule wherever it stands, so habits from either mislead [read: [1], [2], [3]] |
| Separator | `/` on every system; `\` is always the escape | In git too `a\build` does not match `a/build` [tried]. Resilio's local lists want the system's own slash [read: [3]] |
| Letter case | Case matters, on every device alike | git folds case where the disk does [read: [4]]; one shared list would then ignore a file on Windows and sync it on Linux. Of the two uniform rules this one errs towards syncing a file, not silently leaving it out [ours]. "Why is this file (not) ignored" names a rule that matches but for case |
| Which spelling is matched | The index path, not the disk's | One path, one answer on every device [ours] |
| Unicode | Patterns are put in NFC, as index paths are; `?` and `[...]` take one character | git compares bytes: a decomposed `é` in a pattern misses the composed name, and `?` does not match `é` [tried] |
| Encoding | UTF-8; a byte order mark and a CR before a line's end are dropped, as in git [tried] | UTF-16, which Windows PowerShell 5's `>` writes [ours], is not UTF-8: see "When rules change" |
| A bad line: one that can match nothing (`foo[`, `a//b`, `./a`, `a\\b`, a lone `/`) | Skipped, with one issue naming file and line; the other lines hold (see also "When rules change") | git does the same in silence [tried: `foo[`] |
| `.syncignore` itself | No rule matches it, so `*` and `.*` leave it syncing. One beneath an ignored directory is ignored with it, and not read | In git `.*` ignores `.gitignore` too [tried]; a synced list that ignores itself can no longer be corrected from another device, a risk Syncthing's maintainer names [read: [5]] |

### The two lists

A path is ignored when the folder's files ignore it **or** the device's list does. Each is judged by itself: `!` in one
never undoes the other. In git's own order a `!` in `.gitignore` does undo the local `info/exclude` [tried]; here that
would let any write-key holder open what a device chose to keep to itself.

The device's list is one per folder, in `.licketysync/`, its patterns relative to the folder's root. Read devices have
one too. Sealed devices ignore nothing: they cannot read paths.

### What an ignored path means

1. **Nothing new travels from it.** It is not scanned, watched or announced, and is reported as unseen, never as absent,
   whether or not a file is still there. Versions the folder already holds are still served while the disk has them.
2. **Nothing is written to it**, except by a folder delete (6). A peer's record for it, possible since device lists
   differ, is kept in the index like any other, so that all peers hold the same records; its contents are not
   fetched. Such a path is listed as `held` by an ignore rule, and any ignored path has the status `ignored`; neither
   counts in what the folder still needs. Resilio's documentation warns that peers whose lists differ look out of sync
   [excerpt: [6]].
3. **Becoming ignored** keeps the file on every device, and its base, now marked *not seen*. The mark is stored in the
   commit that applies the rule. One notice says how many synced files a new rule covers.
4. **No longer ignored:** compare with the kept base. Only the disk changed: a local edit. Only the index changed: an
   update. Both: a conflict. No base and a peer has the path: equal content is adopted, other content is a conflict.
   Edits and conflicts are then handled as anywhere else on that kind of device. Syncthing too makes such a file a
   conflict and not the newer of the two [read: code, [7]].
5. **Missing when it stops being ignored is not a deletion.** The file comes back from the others. Its deletion was not
   announced when it happened, and announcing it later would delete everyone's copy because a rule changed. Only
   seeing the file clears the mark of (3), and a path with the mark is never deleted for others, before or after a
   restart, except by a folder delete (7) [ours].
6. **A folder delete from a peer** moves the ignored files beneath the directory to the archive and completes, with an
   issue saying where they went.
   - They go to the archive even where versioning is off, and stay for its usual time, or 30 days where it is off: no
     other device may have a copy [ours].
   - A directory that is itself ignored here, or beneath one that is, is left alone when it is the one deleted.
   - What is ignored is judged by the rules in force before the delete. The ignored files move first and the
     `.syncignore` files last, and a restart in between resumes with the saved rules. Otherwise the list goes first and
     what it held back is announced as new.
   - If the directory also holds what is never moved (a link, a mount, another folder), it stays. If a live record
     that is not ignored here keeps the directory, nothing ignored in it is moved.

   Syncthing refuses the delete unless the pattern carries `(?d)`, and then deletes the files [read: [2]].
7. **A folder delete made here** also deletes what the folder's `.syncignore` files ignore beneath it, by the rules in
   force before the delete: elsewhere those files go to the archive, as in (6). Left out, they would come back by (5) once
   the list is gone. It must not reach what only this device's own list ignores. If such a path has a live record, the
   directory is deleted file by file, without a tree delete, which would cover it (`protocol.md` §4.4) [ours].
8. **A rename is a delete and a new path.** Renaming a synced file to an ignored name, or into an ignored directory,
   deletes it elsewhere (to the archive), as git shows it [tried]. When a peer renames a directory, ignored files in it
   here fall under (6): `project/.env` lands in the archive, not in the directory's new place. That will surprise
   people. The issue must say it; following the rename is a later improvement.

### When rules change

A change that ignores more applies at once. One that ignores less can publish files, so it waits: **until it is in
force, a path is ignored if the old rules or the new ones ignore it.** The rules in force are saved with the scan state,
the device's own list included, and a start begins with the saved ones.

- **A change made here** is in force once the change to the `.syncignore` is itself in the index: it has settled, and
  two scans agree if the file is gone. If it ignores less, by a rewrite, a move or a deletion,
  the files it opens are held for another hour, or until the person agrees to send them; and if a large change
  (`protocol.md` 4.7 item 9) began or was still going on within that hour or the one before, only the person's yes opens
  them. An editor that empties a file before writing it, or a script that deletes the list with everything else, then
  opens nothing at once, and nothing at all in a large change. A read device, which announces nothing, waits for the
  same but the index. A change to the device's own list, made through the program, is in force at once.
- **A change from a peer** is in force once it is placed; files that this device has and that it stops ignoring stay held
  until the person here agrees, or adds them to the device's list. Announced at once, `.env` and the like would go to
  everyone because one write-key holder deleted a line. The hold is stored, and held files count as ignored everywhere
  above. The same goes for a peer's version that wins a conflict and lacks a line added here.
- **`.syncignore` files are fetched and placed before all else.** Nothing beneath a directory but the `.syncignore`
  files themselves is announced while the index holds a version of a `.syncignore` at or above it that this device has
  not placed; one that cannot be placed is an issue. An edit made here to such a file is written first, as a conflict,
  and the version that wins is then placed. **A device that joins announces nothing until its first round with a peer
  has ended caught up**, since before that it cannot know that a list exists. Otherwise a join over a directory full
  of files announces the very files the list excludes. Syncthing's maintainer gives a new device's first pull as a
  reason not to sync patterns [read: [5]].
- **A file that cannot be used** (unreadable, a link, not UTF-8, over a limit) leaves the last good rules in force, with
  an issue. With none saved, nothing new beneath its directory is announced.
- **A bad line** likewise: what the last good rules ignored stays ignored until the line is mended or removed, so that
  `secrets/` mistyped as `secrets[` publishes nothing.
- **A conflict copy** of a `.syncignore` is an ordinary file. The version at the real name rules.
- **Every change** rescans its directory's tree and adds or drops watches. Watches are counted after the rules.

### Limits and safety

- **Read** through the one resolver (TM-4): a regular file, never through a link, as git since 2.32 [read: [8]].
- **Limits** [ours]: 256 KiB a file, 4 096 bytes a line; 10 000 patterns and 256 KiB of them in force for one
  directory; 100 000 patterns and 1 MiB, with the names of the directories they are in, for the folder. A file with a
  longer line, or whose patterns pass a total (for a directory the deepest such file, for the folder the last in path
  order), is one that cannot be used. git's cap is 100 MiB a file [read: [9]].
- **Time:** the pattern text comes from peers, so matching must not backtrack without bound. git's matcher was
  exponential in the number of `*` until 2.41 [read: [10]], and JavaScript glob libraries have had several such
  advisories [read: [11]].
- **Fuzzed** (TM-3): the parser, and the matcher against a time bound.

### Matcher

A small one of our own, pure code in `engine`, which also judges the paths of records, and which a browser runs without
`fs`. A pattern is split at `/`; `**` is matched over components with a table, and `*` within one by the two-pointer
method, so the cost is bounded by pattern length times path length, without recursion. A property test
(`crates/sim/tests/ignore_git.rs`) compares it with `git check-ignore` where git is installed, except for the
differences in the table above. Some older versions of git let the stars of `a**/b` pass a slash, against its own
documentation [tried: 2.34.1]; here they do not.

The crates that were looked at instead:

| Crate (22 Nov 2026) | Against it |
| --- | --- |
| `ignore` 0.4.35, `globset` 0.4.22 | `{a,b}` is alternation, in git it is literal text (open: [12]; git [tried]); `\` inside `[...]` is not handled (open: [13]); its maintainer says it is not hardened against untrusted input [read: [14]]; brings a directory walker |
| `gix-ignore` 0.25, `gix-glob` 0.30 | Closest to git, forbids unsafe code; but it matches bytes, backtracks (recursion capped at 64), and brings `gix-path` and `gix-fs` |

## 2. The starter list

Written as `.syncignore` at the root when a person **creates** a folder and no such file is there; not when joining, and
never changed by an update. It is an ordinary file: it syncs, and any line can go. Only `.licketysync/` is left out by the
program itself.

A name is on the list only when a program makes it by itself and a person would hardly choose it [ours].

```gitignore
# Made by the system, for one computer only
.DS_Store
._*
.Spotlight-V100/
.fseventsd/
.TemporaryItems/
.DocumentRevisions-V100/
.Trashes/
[Tt]humbs.db
[Dd]esktop.ini
$RECYCLE.BIN/
$Recycle.Bin/
System Volume Information/
.directory
.Trash-*/
lost+found/
.nfs*
.fuse_hidden*

# Open documents (Microsoft Office, LibreOffice)
~$*
.~lock.*#

# Editors' swap, lock and backup files (Vim, Emacs and others)
.*.sw[a-p]
.#*
\#*#
*~

# Unfinished downloads (Chrome and its relatives)
*.crdownload

# Remove the "# " to leave these out too. People also use these names
# for files they want to keep.
# *.part
# *.tmp
```

`\#*#` needs its backslash: a line that starts with `#` is a comment [tried].

| Name | Note |
| --- | --- |
| `._*` | Finder data and resource forks on disks that cannot hold them, so not always worthless [read: [15]]. Those do not sync by default anyway. Nextcloud, Resilio and Seafile leave it out as well [read: [16], [17], [18]] |
| `desktop.ini` | Holds a folder's chosen icon and name [read: [19]], which are lost elsewhere. Dropbox and Resilio leave it out [read: [20], [17]] |
| `.*.sw[a-p]`, `\#*#` | Can hold unsaved work [read: [21], [22]], of use only on the computer that made it |
| Emacs' `.#*` | A link on Unix, which is skipped anyway; a file on Windows [read: [23]] |

Left off on purpose:

- **`*.tmp`, `*.part`**: common in other tools' lists [read: [16], [17]], but a person may use them. A temporary file
  that is soon renamed is mostly gone within the scan's one-second wait. Firefox's `.part` files do sync while they
  grow [ours].
- **`~*`**, on Resilio's list: hides names people start with `~` to sort them first, which its own documentation has to
  work around [read: [3]].
- **`Icon?`**, the usual line for macOS' `Icon␍`: it matches a folder called `Icons` [tried]. The real name ends in a
  CR, which no line can end in; the file is left to sync, and Windows cannot store it.
- **`*.db-wal`, `*-journal`**: part of the database. A SQLite file without them can lose changes or be corrupt [read:
  [24], [25]]. OneDrive has left out new `.db-wal` files since October 2026 [read: [26]]. Show the planned notice about live
  databases instead.
- **`node_modules/`, `target/`, `.git/`**: a choice for the person, not a default.

## 3. What to explain to people

- To remove a file everywhere: delete it, wait until every device agrees, then add the rule. Ignoring alone never deletes.
  In Dropbox it does, on every other device [read: [27]].
- `build/` cannot be combined with `!build/keep`; `build/*` can [tried]. `*` with `!*.txt` loses the text files in
  subfolders unless `!*/` is there too [tried]. A pattern with a `/` before its end holds only from its file's directory.
  A note after a pattern on the same line is part of the pattern [tried].
- Anyone with the write key can change what syncs for everyone (`threat-model.md` §3.6). What must never leave this device
  belongs in the device's own list.
- A pattern anchored to a directory does not follow it: once `project/` is renamed, `/project/.env` matches nothing, and
  the file is announced at its new place. `.env` or a `.syncignore` inside `project/` holds.

## 4. What the present code lacks

- `scan::Ignore` answers for one path, and nothing loads a directory's `.syncignore` before the names beside it are judged.
- `Scan::absent` is true for an ignored file that is gone, and `engine::disk` items 4 and 11 have hidden paths reported as
  absent once they can be seen again. With a base, either becomes a deletion for everyone. Both must ask the rules and the
  mark of "What an ignored path means", 3, first.
- `engine::disk` has no refusal for an ignored path, so a placement there would be retried or reported as a fault.
- The engine never hears of ignored files, `Remove` answers `Occupied` for a directory that holds them, and `Archive`
  wants a stamp for each: a folder delete needs an action of its own that archives the leftovers.
- The specs do not say any of section 1. It belongs in `protocol.md` §4.4 and §4.7 (deletes, the mark, the order of
  fetching, a join's first round), `threat-model.md` TM-3, TM-4 and TM-35 (limits, rules in force, leftovers) and
  `local-api.md` §7.4 (the status `ignored`, and `held` paths that are not needed).

## 5. Not checked

Resilio's help centre and forum refused the requests, so what it does when its list changes is known from excerpts only.
Whether Syncthing's default patterns are empty as shipped, Unison's defaults, and the behaviour of macOS and Windows
themselves were not checked. The git runs were on Linux only.

## Sources

Looked up in November and December 2026; [6] as a search excerpt only.

[1]: https://git-scm.com/docs/gitignore
[2]: https://docs.syncthing.net/users/ignoring.html
[3]: https://docs.resilio.com/content/advanced-configuration/agents/ignoring_and_whitelisting_files_on_agents/
[4]: https://github.com/git/git/blob/master/Documentation/config/core.adoc
[5]: https://forum.syncthing.net/t/allowing-to-sync-the-stignore-file-any-caveats/14838
[6]: https://help.resilio.com/hc/en-us/articles/205458165-Ignoring-files-in-Sync-Ignore-List
[7]: https://github.com/syncthing/syncthing/blob/main/lib/protocol/bep_fileinfo.go
[8]: https://github.com/git/git/blob/master/Documentation/RelNotes/2.32.0.adoc
[9]: https://github.com/git/git/blob/master/dir.c
[10]: https://public-inbox.org/git/cover.1679328580.git.phillip.wood@dunelm.org.uk/
[11]: https://github.com/advisories/GHSA-3ppc-4f35-3m26
[12]: https://github.com/BurntSushi/ripgrep/issues/1221
[13]: https://github.com/BurntSushi/ripgrep/issues/3668
[14]: https://github.com/BurntSushi/ripgrep/issues/3589
[15]: https://en.wikipedia.org/wiki/AppleSingle_and_AppleDouble_formats
[16]: https://github.com/nextcloud/desktop/blob/master/sync-exclude.lst
[17]: https://docs.resilio.com/content/resources/ignorelist
[18]: https://github.com/haiwen/seafile/blob/master/daemon/repo-mgr.c
[19]: https://learn.microsoft.com/en-us/windows/win32/shell/how-to-customize-folders-with-desktop-ini
[20]: https://help.dropbox.com/sync/files-not-syncing
[21]: https://vimhelp.org/recover.txt.html
[22]: https://github.com/emacs-mirror/emacs/blob/master/doc/emacs/files.texi
[23]: https://github.com/emacs-mirror/emacs/blob/master/src/filelock.c
[24]: https://www.sqlite.org/wal.html
[25]: https://www.sqlite.org/howtocorrupt.html
[26]: https://mc.merill.net/message/MC1457838
[27]: https://help.dropbox.com/sync/ignored-files
