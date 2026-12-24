// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The terminal. Everything printed is made plain here (TM-20), and keys and
//! passphrases are typed here with nothing shown.

use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};

use licketysync_api::{Secret, limits};
use zeroize::Zeroizing;

use crate::hidden::Hidden;
use crate::text::{plain, plain_json};

/// The longest answer read from the terminal or standard input; no key,
/// passphrase or link is near it.
const MAX_INPUT: usize = limits::MAX_BODY;

/// Words in a write key.
const KEY_WORDS: usize = 24;

/// Where a command prints and asks. A terminal gives the first group; the
/// commands use the second, which makes everything plain, whoever wrote it.
pub(crate) trait Console {
    /// Prints a line that is plain already.
    fn print(&mut self, text: &str) -> io::Result<()>;
    /// The same beside the answer.
    fn print_note(&mut self, text: &str) -> io::Result<()>;
    /// Asks, and reads a line; `None` when there is no more input.
    fn read_answer(&mut self, question: &str) -> io::Result<Option<String>>;
    /// Reads a line that is not shown, from the terminal after a question, or
    /// else from standard input without one.
    fn read_secret(&mut self, question: &str) -> io::Result<Secret>;
    /// Reads a key: from the terminal as [`Console::read_secret`] does, or
    /// else all of standard input. Its words may come on several lines, with
    /// the numbers `key show` puts before them.
    fn read_key(&mut self, question: &str) -> io::Result<Secret>;
    /// Whether standard input holds nothing more.
    fn at_end(&mut self) -> io::Result<bool>;
    /// Whether a person is there to answer.
    fn can_ask(&self) -> bool;
    /// Whether what is printed goes to a terminal, not a file or a program.
    fn is_shown(&self) -> bool;
    /// The time, in milliseconds since 1970.
    fn now(&self) -> u64;

    /// Prints a line: what the command was asked for.
    fn line(&mut self, text: &str) -> io::Result<()> {
        self.print(&plain(text))
    }

    /// Prints a line beside the answer: warnings, errors.
    fn note(&mut self, text: &str) -> io::Result<()> {
        self.print_note(&plain(text))
    }

    /// Prints a key, on a line of its own.
    fn key(&mut self, key: &str) -> io::Result<()> {
        self.print(&Zeroizing::new(plain(key)))
    }

    /// Prints JSON from the service.
    fn json(&mut self, json: &str) -> io::Result<()> {
        self.print(&Zeroizing::new(plain_json(json)))
    }

    /// Asks a question.
    fn ask(&mut self, question: &str) -> io::Result<Option<String>> {
        self.read_answer(&plain(question))
    }

    /// Asks for a passphrase.
    fn secret(&mut self, question: &str) -> io::Result<Secret> {
        self.read_secret(&plain(question))
    }

    /// Asks for a key.
    fn secret_key(&mut self, question: &str) -> io::Result<Secret> {
        self.read_key(&plain(question))
    }
}

/// The terminal the program runs in.
pub(crate) struct Terminal;

impl Terminal {
    /// Asks, and lets `read` take the answer while nothing typed is shown.
    fn unseen(
        question: &str,
        read: impl FnOnce(&mut dyn Input) -> io::Result<Secret>,
    ) -> io::Result<Secret> {
        let secret = {
            // Hidden before the question shows, so that no fast typist's or
            // paste's first letters are echoed.
            let _hidden = Hidden::new()?;
            let mut err = io::stderr();
            write!(err, "{question} ")?;
            err.flush()?;
            read(&mut unbuffered_input())
        };
        // The person's own line break was not shown either.
        writeln!(io::stderr())?;
        secret
    }
}

impl Console for Terminal {
    fn print(&mut self, text: &str) -> io::Result<()> {
        writeln!(io::stdout().lock(), "{text}")
    }

    fn print_note(&mut self, text: &str) -> io::Result<()> {
        writeln!(io::stderr().lock(), "{text}")
    }

    fn read_answer(&mut self, question: &str) -> io::Result<Option<String>> {
        let mut err = io::stderr().lock();
        write!(err, "{question} ")?;
        err.flush()?;
        let mut line = String::new();
        let read = io::stdin()
            .lock()
            .take(MAX_INPUT as u64)
            .read_line(&mut line)?;
        Ok((read > 0).then(|| line.trim().to_owned()))
    }

    fn read_secret(&mut self, question: &str) -> io::Result<Secret> {
        if !self.can_ask() {
            return read_secret(&mut unbuffered_input(), true);
        }
        Self::unseen(question, |input| read_secret(input, true))
    }

    fn read_key(&mut self, question: &str) -> io::Result<Secret> {
        if !self.can_ask() {
            let key = read_secret(&mut unbuffered_input(), false)?;
            return Ok(without_numbers(&key));
        }
        Self::unseen(question, |input| {
            read_key(input, |words| {
                // On a line of its own, as nothing typed is shown.
                write!(
                    io::stderr(),
                    "\n{words} of {KEY_WORDS} words so far. Type or paste the rest, or press \
                     Enter to stop: "
                )
            })
        })
    }

    fn at_end(&mut self) -> io::Result<bool> {
        Ok(unbuffered_input().read(&mut [0; 1])? == 0)
    }

    fn can_ask(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn is_shown(&self) -> bool {
        io::stdout().is_terminal()
    }

    fn now(&self) -> u64 {
        let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }
}

/// What a secret is read from.
trait Input: io::Read {
    /// Whether a line waits to be read, as in the middle of a paste.
    fn has_more(&self) -> bool;
}

fn too_long() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "that is too long")
}

/// Reads a key a person types or pastes: one line, or as many as it takes for
/// all the words of a write key. An empty line ends it early, unless more
/// waits behind it. `go_on` is
/// called once, with the words so far, when the first line does not have them
/// all.
fn read_key(
    input: &mut dyn Input,
    go_on: impl FnOnce(usize) -> io::Result<()>,
) -> io::Result<Secret> {
    // Room for all of it at once: a buffer that grows leaves copies.
    let mut key = Zeroizing::new(String::with_capacity(MAX_INPUT));
    let mut go_on = Some(go_on);
    loop {
        let line = without_numbers(&read_secret(input, true)?);
        let line = line.expose();
        if line.is_empty() {
            if input.has_more() {
                continue;
            }
            break;
        }
        if key.len() + 1 + line.len() > MAX_INPUT {
            return Err(too_long());
        }
        if !key.is_empty() {
            key.push(' ');
        }
        key.push_str(line);
        let words = key.split(' ').count();
        let is_words = key.chars().all(|c| c.is_alphabetic() || c == ' ');
        if !is_words || words >= KEY_WORDS {
            break;
        }
        if let Some(go_on) = go_on.take() {
            go_on(words)?;
        }
    }
    Ok(Secret::new(key.as_str().to_owned()))
}

/// The key with one space between its parts and without the numbers `key show`
/// puts before words, "1." and so on.
fn without_numbers(key: &Secret) -> Secret {
    let mut plain = Zeroizing::new(String::with_capacity(key.expose().len()));
    for part in key.expose().split_whitespace() {
        let after = part.trim_start_matches(|c: char| c.is_ascii_digit());
        let part = match after.strip_prefix('.') {
            Some(word) if after.len() < part.len() => word,
            _ => part,
        };
        if part.is_empty() {
            continue;
        }
        if !plain.is_empty() {
            plain.push(' ');
        }
        plain.push_str(part);
    }
    Secret::new(plain.as_str().to_owned())
}

/// Reads a secret, one line or all there is, into memory that is wiped. A byte
/// at a time, so that no buffer keeps a copy and the next line stays unread.
fn read_secret(input: &mut dyn io::Read, one_line: bool) -> io::Result<Secret> {
    // Room for all of it at once: a buffer that grows leaves copies.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
    let mut byte = Zeroizing::new([0; 1]);
    loop {
        match input.read(byte.as_mut_slice()) {
            Ok(0) => break,
            Ok(_) if one_line && *byte == *b"\n" => break,
            Ok(_) if bytes.len() == MAX_INPUT => {
                return Err(too_long());
            }
            // JSON would escape a line break or tab, and undoing that leaves a
            // copy that is not wiped; between words, a space does as well.
            Ok(_) if !one_line && byte.iter().all(u8::is_ascii_whitespace) => bytes.push(b' '),
            Ok(_) => bytes.extend_from_slice(byte.as_slice()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "that is not text"))?;
    let text = if one_line {
        text.trim_end_matches('\r')
    } else {
        text.trim()
    };
    Ok(Secret::new(text.to_owned()))
}

/// Standard input without std's buffer, which is never wiped.
#[cfg(unix)]
fn unbuffered_input() -> impl Input {
    struct Unbuffered;
    impl io::Read for Unbuffered {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            Ok(rustix::io::read(rustix::stdio::stdin(), buf)?)
        }
    }
    impl Input for Unbuffered {
        fn has_more(&self) -> bool {
            // A terminal counts whole lines only.
            rustix::io::ioctl_fionread(rustix::stdio::stdin()).is_ok_and(|waiting| waiting > 0)
        }
    }
    Unbuffered
}

#[cfg(not(unix))]
fn unbuffered_input() -> impl Input {
    impl Input for io::StdinLock<'_> {
        fn has_more(&self) -> bool {
            false
        }
    }
    io::stdin().lock()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test code"
)]
mod tests {
    use super::*;

    impl Input for &[u8] {
        fn has_more(&self) -> bool {
            !self.is_empty()
        }
    }

    #[test]
    fn secrets_from_input_come_a_line_at_a_time_and_a_key_whole() {
        let mut input = &b"old pass \r\nnew pass\n"[..];
        assert_eq!(read_secret(&mut input, true).unwrap().expose(), "old pass ");
        assert_eq!(read_secret(&mut input, true).unwrap().expose(), "new pass");
        assert_eq!(read_secret(&mut input, true).unwrap().expose(), "");
        let words = read_secret(&mut &b" one two\nthree\r\n"[..], false).unwrap();
        assert_eq!(words.expose(), "one two three");
    }

    /// The key read, the words it had when it asked for the rest, and how much
    /// input is left.
    fn key(mut input: &[u8]) -> (String, usize, usize) {
        let mut asked = 0;
        let key = read_key(&mut input, |words| {
            asked = words;
            Ok(())
        });
        (key.unwrap().expose().to_owned(), asked, input.len())
    }

    #[test]
    fn a_key_pasted_as_numbered_lines_is_read_whole() {
        let words: Vec<String> = (0..24).map(|i| format!("word{}", "x".repeat(i))).collect();
        let shown: Vec<String> = (1..)
            .zip(&words)
            .map(|(i, word)| format!("{i:>2}. {word}"))
            .collect();
        let whole = words.join(" ");
        let (first, second) = words.split_at(12);
        for (pasted, asked) in [
            (shown.join("\n") + "\n", 1),
            (shown.join("\r\n") + "\r\n", 1),
            (format!(" {}  {}\n", first.join(" "), second.join("\t")), 0),
            (format!("{}\n{}\n", first.join(" "), second.join(" ")), 12),
            (format!("\n{}\n", words.join("\n\n")), 1),
        ] {
            assert_eq!(key(pasted.as_bytes()), (whole.clone(), asked, 0));
            // The same from a file.
            let read = read_secret(&mut pasted.as_bytes(), false).unwrap();
            assert_eq!(without_numbers(&read).expose(), whole);
        }
    }

    #[test]
    fn a_key_string_or_an_empty_line_ends_the_question() {
        let read = |input: &str| key(input.as_bytes());
        assert_eq!(read("lsr1madeup\nmore\n"), ("lsr1madeup".to_owned(), 0, 5));
        let link = "https://licketysync.app/join#k=lsr1madeup";
        assert_eq!(read(link), (link.to_owned(), 0, 0));
        assert_eq!(read("one two\n\n"), ("one two".to_owned(), 2, 0));
        assert_eq!(read("\n"), (String::new(), 0, 0));
        assert_eq!(read("one"), ("one".to_owned(), 1, 0));
        let long = format!("x\n{}", "x".repeat(MAX_INPUT - 1));
        assert!(read_key(&mut long.as_bytes(), |_| Ok(())).is_err());
    }

    #[test]
    fn a_secret_that_is_too_long_or_not_text_is_refused_without_repeating_it() {
        let long = vec![b'x'; MAX_INPUT + 1];
        let error = read_secret(&mut long.as_slice(), true).unwrap_err();
        assert_eq!(error.to_string(), "that is too long");
        let error = read_secret(&mut &b"\xff\xfe"[..], false).unwrap_err();
        assert_eq!(error.to_string(), "that is not text");
    }
}
