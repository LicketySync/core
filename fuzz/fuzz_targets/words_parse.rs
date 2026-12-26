#![no_main]
//! The write key's 24 words as a person types them. What parses writes back
//! to 24 lower-case words that parse to the same key. In a test version, which
//! has no words (`suites.md` 1.1), good words are refused for their suite alone.
use libfuzzer_sys::fuzz_target;
use licketysync_keys::folder::KeyError;
use licketysync_keys::words::WordsError;
use licketysync_keys::{Suite, WriteKey};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        match WriteKey::from_words(text) {
            Ok(key) => {
                assert_eq!(Suite::FOLDER, Suite::ONE);
                let words = key.to_words().expect("a write key has words");
                assert_eq!(words.split(' ').count(), 24);
                assert_eq!(words.to_ascii_lowercase(), *words);
                let again = WriteKey::from_words(&words).expect("its words parse");
                assert!(bool::from(again.secret().ct_eq(key.secret())));
                assert_eq!(again.verifier(), key.verifier());
            }
            Err(WordsError::Key(e)) => {
                assert_ne!(Suite::FOLDER, Suite::ONE);
                assert_eq!(e, KeyError::UnimplementedSuite(1));
                assert_eq!(text.split_whitespace().count(), 24);
            }
            Err(_) => {}
        }
    }
});
