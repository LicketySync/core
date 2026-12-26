# LicketySync settings file

Where the settings of a device are kept, and what happens when a person edits them. Normative for
`daemon`. `threat-model.md` TM-25 says what a connectivity setting is; `local-api.md` §7.2 says how
clients see and change the settings. Sections 6 and 7 are agreed but not built.

## 1. What is where

| What | Where |
| --- | --- |
| The device's settings: connectivity, `device-name`, `archive-days`, `advanced` | `settings.ini` |
| Whether the setup was answered, what `default` stood for then, the last right file | The service's store, in its data directory |
| A folder's settings here: its place, name, pause, switches, whether large changes are told, archive days | The store |

A folder's settings stay with its key: a copied file could otherwise point a key at the wrong
directory. The store keeps a folder's name only if the person typed one; otherwise the folder is
called like its directory.

**Place.** On Linux `licketysync/settings.ini` in `$XDG_CONFIG_HOME`, or in `~/.config` when that is
not set or not absolute. On macOS, and wherever the data directory is not the usual one
(`--data-dir`), in the data directory, so that a copy is complete and has a file of its own. The
first start decides, and the store remembers it with the data directory, links resolved, for which
it was decided; for another data directory it is decided again.

No secret, no key, no folder and nothing that names a program to run is ever in the file: people
publish and copy such files.

## 2. The text

UTF-8, at most 64 KiB, lines ending in LF or CRLF, with or without a byte order mark. A line is
empty, a comment that starts with `#` or `;`, or `name = value`. Spaces around either are dropped;
there are no quotes, sections or comments behind a value.

| Name | Value |
| --- | --- |
| A connectivity setting, by its `id` in the API | `on` or `off` (or one of its levels, where it has some), or `default` |
| `device-name` | 1 to 64 characters, no control characters |
| `archive-days` | 0 to 3650; 0 keeps nothing (TM-35) |
| `advanced` | `on` or `off` |

- A name that LicketySync knows but this release does not have may have any value: the line is kept
  and does nothing.
- A connectivity setting without a line is unconfirmed; any other is at its default.
- Anything else, a name that is there twice too, is a mistake.

## 3. Reading

Only the service reads and writes the file: when it starts, before each change it makes, and when it
is asked to (`local-api.md` §7.2, `POST /settings/reload`). It does not watch it.

- Links are followed, at most 16 from one to the next. The file must be a regular one, and it, its
  directory and every link's directory must belong to the person or root and be closed to writes by
  group and others; a sticky directory counts as closed. A link itself must be the person's or
  root's. Links among the directories above are followed unchecked (TM-25's residual). The file is
  opened without waiting, so a pipe holds nothing up.
- **A changed file** is one that differs from the last right one. If it is right, its settings are
  in force from then on. A connectivity setting is answered only by a line that says something else
  than before; one whose line stayed the same stays as it was, unconfirmed too. If a line says
  something else of a setting that stays unconfirmed, the settings get a new `revision`, so that
  nobody confirms what the file no longer says.
- **Before the setup is answered** (TM-25), and for a file that is new to a data directory whose
  setup is answered, connectivity lines answer nothing: the file may come from another computer. A
  setting stays confirmed only where the line says what the person chose here.
- **A file that others could change** at a look, because it failed the checks above or was in a
  synced folder, answers nothing either once that is mended: the lines may be theirs. The last right
  file, put back, is as good as before.
- **`default`** stands for the default that the person confirmed. If a release's default allows
  more, the setting is unconfirmed again (but hole punching that was on stays on when coordinators
  come, `threat-model.md` TM-25).
- **A file with a mistake** is not used at all, and the last right settings stay, with one exception
  on the safe side: a connectivity setting is off if its line says `off`, has a mistake, is there
  twice or is missing. So a misspelled `off`, or a misspelled name, never leaves a setting on. It
  stays off until there is a right file; where there never was one, such as in a moved data
  directory, the setting is unconfirmed once the wrong one is gone.
- **A file that is gone, or that fails the checks above**, is not used either, and the last right
  settings stay. So an `off` written there does nothing yet.
- **In a synced folder** others could change the file. A directory that is, holds or lies in the
  file's directory, or is or holds one that a link leads on to, cannot become a folder (`bad-path`).
  If a folder with the file in it is there all the same, a changed file is not used.

While the file is not used the service leaves it as it is, refuses each change of the device's
settings, and to have every folder follow one, with `settings-file`, which names the line or the
reason and the file, and says so in its log at the start, without the path or what the line says. No
client is told what a line says that may hold a key: a key string, a link, or three words in a row
that a write key's words could be; nor a line that is not UTF-8 or holds a NUL. Clients show the
problem and what to do about it. A search for problems (`POST /checks`) looks at the file too, but
leaves an edit of a right file for the next reload.

**What was changed** in the file is kept, setting by setting, and shown until the person has seen
it. A setting that is back at its old value, or that the person changed again otherwise, is no
longer listed. Before the setup is answered nothing is listed: nobody had chosen anything.

## 4. Writing

- A change first reads the file (section 3). If a person changed settings in it, the change is
  refused with `changed-elsewhere`; other edits, such as a comment, do not matter.
- Only lines that then say something else are replaced, and a setting without a line gets one at the
  end, beneath a comment. All other bytes stay. A new file has every connectivity setting that is
  confirmed, and any other that is not at its default.
- The new file, mode 0600, is written beside the old one, flushed, and renamed over it if that is
  still as it was read. An edit in the instant between that check and the renaming is lost. A
  missing directory is made with mode 0700. Nothing is written to a directory that others may write,
  sticky or not; only the missing directory may be made in a sticky one.
- The store keeps the new and the old text first. If a crash comes between, the next look finds the
  old text and writes the new one, and does not take it for an edit. If a person edited the old text
  by then, a line that is as it was there answers nothing, and the setting is unconfirmed where it
  differs from the choice being saved. If somebody puts the old text back before that look, it is
  replaced too. Once the new file is sure to last, the old text is forgotten; until then no other
  change is written.
- A change that fails is undone. If the store fails then too, the next look undoes it, and only a
  restart before that finishes the change after all.
- **Putting back.** A file that is not used can be replaced by the last right one, or by one with
  the defaults. It is renamed first, to `settings.ini.wrong`, or `settings.ini.wrong.2` and so on if
  that is there: no file is ever overwritten, and a file system that can neither rename without
  replacing nor link refuses. If the new file cannot be written, the wrong one gets its name back.
  After a crash in between, the next look writes the new one. Where there never was a right file,
  the wrong one is only set aside, and what it closed is unconfirmed. A link, anything but a regular
  file, a file the person cannot write, and one in a directory that others may write are not
  touched.
- **A managed file** is a link, or one that the person cannot write, as programs that manage
  configuration files leave it. It is never replaced: a change that needs another text is refused
  with `settings-managed`. One that the file already agrees with is taken, so the setup can be
  answered.

## 5. Tests

Named after the rule they show: `tm_25_a_wrong_file_opens_nothing_and_closes_what_it_says`,
`tm_25_what_a_wrong_file_closed_opens_only_with_a_right_one`,
`tm_25_what_a_wrong_file_closed_stays_off_in_a_moved_data_directory`,
`tm_25_a_file_others_could_change_answers_nothing_later`,
`tm_25_an_edit_after_a_save_cut_short_answers_only_with_its_own_lines`,
`tm_25_a_file_from_another_computer_answers_nothing`,
`tm_25_a_file_that_comes_while_the_first_save_is_cut_short_answers_nothing`,
`tm_25_a_line_for_a_setting_a_later_release_adds_answers_nothing`,
`tm_25_a_default_that_allows_more_is_unconfirmed_until_asked`; a save cut short at each point; a
file changed while it is saved; a file put back, cut short at each point;
`tm_25_defaults_take_a_wrong_files_place_and_answer_the_setup`,
`tm_25_a_wrong_first_file_that_is_set_aside_answers_nothing`,
`tm_25_what_the_file_says_of_an_unconfirmed_setting_is_only_shown`,
`tm_25_a_confirmation_of_what_the_file_said_before_an_edit_is_refused`,
`tm_25_what_a_wrong_file_closed_is_asked_about_once_it_is_set_aside`,
`tm_25_confirm_accepts_only_what_the_file_says`; every kind of file and directory that fails section
3's checks; and, for any right file and any change, that the text written reads back as the settings
saved.

## 6. To come: `.syncsettings`, for everyone in a folder

A file at the top of a folder, in section 2's form, at most 16 KiB. It syncs like any other file, so
only a write key can change it, and a conflict copy of it is an ordinary file. It is read through the
beneath-root resolver (TM-4); no rule of `.syncignore` matches it; sealed copies cannot read it.

| Name | Does here |
| --- | --- |
| `name` | The folder's name when it is added here, unless the person types one. A later change is only suggested, and a name that another folder here has is never taken |
| `keep-deleted-days` | Raises this device's archive days for the folder, to at most 365. It never lowers them, and does nothing where the archive is off or the person chose their own days for this folder. It comes only once the archive has a limit on size, which goes first. A file keeps the days it was given when it entered the archive |

- A line that is wrong or unknown is skipped here, with no mistake shown: a newer release may have
  written it.
- **What can never be here** (TM-25): anything about connections, the notice of large changes, turning the
  archive off or shortening it, a folder's place, a pause, what this device leaves out, and any
  program to run. A name may be added only once `threat-model.md` says what the worst is that a stolen
  write key can do with it, and it does nothing on a device until the person there has seen it.

## 7. To come: `--config`

`--config FILE` uses that file in place of `settings.ini`, by the same rules. It moves the settings
alone, unless the file has a line of its own for where the rest goes:

- `data-directory = PATH`, from the directory the file is in, not from where the command was typed.
  If the file is a link, the path must be absolute, or keys could land in a repository of
  configuration files. In a `settings.ini` that was not named with `--config` this line is a mistake.
  `--data-dir` with another directory is refused. In a portable copy, `--config` without a directory
  is refused.
- A start by hand refuses a file that is missing or has a mistake, and names the line: a misspelled
  `data-directory` would otherwise open the person's usual data. A start by the system uses the
  directory that was recorded (`local-api.md` §7.1.1), treats a wrong or missing file as section 3
  does, and refuses only a file that names another directory. A changed `data-directory` counts after
  a restart.
- Another file is new to the data, by section 3: what it says about connections answers nothing, and
  what differs is listed. The store remembers which file its last right text and an unfinished save
  belong to, and never writes one file's settings to another. Putting back keeps the directory that
  the service was started with.
- Other commands find the service by its data directory, so they need the same option.
