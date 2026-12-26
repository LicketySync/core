// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which stored chunks are read after a start, and when (the module
//! documentation of [`super`], "After a start").

use core::time::Duration;

use licketysync_index::WantedChunk;
use licketysync_keys::chunk::{SealedChunk, seal_chunk};

use super::*;
use crate::engine::{CHECK_DUE, CHECK_SLOW};
use crate::folder::FolderState;
use crate::issues::IssueKind;
use crate::testkit::{FakeStorage, Net, config, folder_key, noise, write_key};
use crate::tests::folder;

const FOLDER: FolderId = FolderId([1; 32]);

/// A book just opened over chunks of `len` bytes each, all stored.
struct Opened {
    book: ChunkBook,
    keys: ChunkKeys,
    storage: FakeStorage,
    /// Ascending by hash.
    chunks: Vec<SealedChunk>,
}

impl Opened {
    fn new(n: u8, len: usize) -> Self {
        let keys = write_key(1).chunk_keys();
        let seal = |i| seal_chunk(&keys, &noise(u64::from(i) * 2 + 1, len)).unwrap();
        let mut chunks: Vec<_> = (0..n).map(seal).collect();
        chunks.sort_by_key(|c| c.cipher_hash);
        let mut storage = FakeStorage::default();
        for c in &chunks {
            let key = chunk_key(&FOLDER, &c.cipher_hash);
            storage.committed.insert(key, c.stored.clone());
        }
        let book = ChunkBook::new(chunks.iter().map(|c| c.cipher_hash).collect());
        Self {
            book,
            keys,
            storage,
            chunks,
        }
    }

    fn opens_with(&mut self, in_place: &[u8], from: CipherHash) {
        let records = in_place.iter().map(|r| RecordHash([*r; 32])).collect();
        let book = core::mem::replace(&mut self.book, ChunkBook::new(BTreeSet::new()));
        self.book = book.with_in_place(records, from);
    }

    fn hash(&self, i: usize) -> CipherHash {
        self.chunks[i].cipher_hash
    }

    /// The record `r` of a file made of `chunks`, `extra` bytes too long.
    fn file(&self, r: u8, chunks: &[usize], extra: u64) -> WantedRecord {
        let of = |i: &usize| WantedChunk {
            hash: self.hash(*i),
            stored_len: u32::try_from(self.chunks[*i].stored.len()).unwrap(),
            plain: Some(self.chunks[*i].plain_hash),
        };
        let len = |i: &usize| {
            let opened = chunk_contents(&self.keys, &self.chunks[*i].stored);
            opened.unwrap().1 as u64
        };
        WantedRecord {
            record: RecordHash([r; 32]),
            chunks: chunks.iter().map(of).collect(),
            size: Some(chunks.iter().map(len).sum::<u64>() + extra),
        }
    }

    fn refresh(&mut self, wanted: Vec<WantedRecord>) -> Vec<Finding> {
        let named = wanted.iter().flat_map(|w| w.chunks.iter().map(|c| c.hash));
        let named = named.collect();
        let keys = Some(&self.keys);
        let (findings, _) = self.book.refresh(
            &FOLDER,
            wanted,
            named,
            keys,
            &self.storage,
            &mut Budget::default(),
        );
        findings
    }

    fn check(&mut self) -> Vec<Finding> {
        self.book.check_next(
            &FOLDER,
            Some(&self.keys),
            &self.storage,
            &mut Budget::default(),
        )
    }

    fn flip(&mut self, i: usize) {
        let key = chunk_key(&FOLDER, &self.hash(i));
        self.storage.flip(&key);
    }

    fn ready(&self, r: u8) -> bool {
        self.book.ready(&RecordHash([r; 32]))
    }
}

/// The bug: a start read every stored chunk before anything else ran, minutes
/// for a large folder.
#[test]
fn what_is_on_the_disk_already_is_ready_without_reading_it_and_read_later() {
    let mut o = Opened::new(3, 400);
    o.opens_with(&[1], CipherHash([0; 32]));
    let wanted = vec![o.file(1, &[0, 1, 2], 0)];
    o.storage.get_fails = true;
    assert_eq!(o.refresh(wanted.clone()), []);
    assert!(o.ready(1) && !o.book.has_due() && o.book.has_unchecked());
    assert!(!o.book.dirty);
    // It stays so at the next refresh.
    assert_eq!(o.refresh(wanted.clone()), []);
    assert!(o.ready(1) && o.book.has_unchecked());
    o.storage.get_fails = false;
    o.flip(1);
    assert_eq!(o.check(), [Finding::Changed(o.hash(1))]);
    assert!(!o.ready(1) && !o.book.has_unchecked() && o.book.dirty);
    assert_eq!(o.refresh(wanted), []);
    assert!(o.book.lacking().contains(&o.hash(1)), "fetched again");
}

#[test]
fn a_blob_that_the_slow_check_cannot_read_waits_to_be_read_again() {
    let mut o = Opened::new(1, 400);
    o.opens_with(&[1], CipherHash([0; 32]));
    let wanted = vec![o.file(1, &[0], 0)];
    o.refresh(wanted.clone());
    o.storage.get_fails = true;
    assert_eq!(o.check(), [Finding::Unread(o.hash(0))]);
    assert!(o.book.has_unread() && o.book.dirty && !o.ready(1));
    o.storage.get_fails = false;
    assert_eq!(o.book.reread(&FOLDER, &o.storage).0, [o.hash(0)]);
    assert_eq!(o.refresh(wanted), []);
    assert!(o.ready(1) && !o.book.has_due());
    // It is judged still, as it was not when it could not be read.
    assert!(o.book.has_unchecked());
    assert_eq!(o.check(), []);
    assert_eq!(o.book.opened, 1);
    assert!(o.ready(1) && !o.book.has_unchecked());
}

/// A record found in place is still judged when its blobs are read.
#[test]
fn a_fault_of_a_version_in_place_is_found_when_its_chunks_are_read() {
    let mut o = Opened::new(2, 400);
    o.opens_with(&[1, 2], CipherHash([0; 32]));
    let mut wrong = o.file(1, &[0], 0);
    wrong.chunks[0].plain = Some(PlainHash([7; 32]));
    let long = o.file(2, &[1], 5);
    assert_eq!(o.refresh(vec![wrong, long]), []);
    assert!(o.ready(1) && o.ready(2));
    let mut found = o.check();
    found.sort_by_key(|f| matches!(f, Finding::SizeMismatch(_)));
    let [one, two] = [1, 2].map(|r| RecordHash([r; 32]));
    assert_eq!(found, [Finding::Corrupt(one), Finding::SizeMismatch(two)]);
    assert!(!o.ready(1) && !o.ready(2));
}

#[test]
fn a_version_that_waits_is_judged_at_once_and_an_unfinished_one_is_not() {
    let mut o = Opened::new(4, 400);
    let mut unfinished = o.file(2, &[2, 3], 0);
    unfinished.chunks.push(WantedChunk {
        hash: CipherHash([9; 32]),
        ..unfinished.chunks[0]
    });
    let wanted = vec![o.file(1, &[0, 1], 0), unfinished];
    o.flip(3);
    assert_eq!(o.refresh(wanted), [], "the unfinished one is not read");
    assert_eq!(o.book.take_ready(), [RecordHash([1; 32])]);
    assert!(!o.book.has_due() && o.book.has_unchecked());
    assert_eq!(o.check(), [Finding::Changed(o.hash(3))]);
    assert_eq!(o.book.take_ready(), []);
}

#[test]
fn a_version_that_became_whole_has_the_rest_of_its_chunks_judged() {
    let mut o = Opened::new(2, 400);
    let new = o.hash(1);
    o.book.forget(&new);
    let wanted = vec![o.file(1, &[0, 1], 0)];
    assert_eq!(o.refresh(wanted.clone()), []);
    let blob = o.chunks[1].stored.clone();
    assert!(o.book.judge(new, &blob, Some(&o.keys)).0);
    o.book.mark_stored(new);
    assert!(!o.ready(1), "the other chunk was not read yet");
    assert_eq!(o.refresh(wanted), []);
    assert_eq!(o.book.take_ready(), [RecordHash([1; 32])]);
}

#[test]
fn one_check_reads_a_bounded_number_of_bytes_and_goes_on_later() {
    let mut o = Opened::new(6, 1_000_000);
    let mut w = o.file(1, &[0, 1, 2, 3, 4, 5], 0);
    let len = o.chunks[0].stored.len();
    assert!(len * 4 < CHECK_BYTES && CHECK_BYTES < len * 5);
    assert_eq!(o.refresh(vec![w.clone()]), []);
    assert_eq!(o.book.opened, 5);
    assert!(o.book.has_due() && !o.ready(1));
    assert_eq!(o.check(), []);
    assert!(!o.book.has_due() && !o.book.has_unchecked());
    assert_eq!(o.book.opened, 6);
    assert_eq!(o.book.take_ready(), [RecordHash([1; 32])]);
    // The lengths that a record names may be false and widen nothing.
    let mut o = Opened::new(6, 1_000_000);
    w.chunks.iter_mut().for_each(|c| c.stored_len = 46);
    assert_eq!(o.refresh(vec![w]).len(), 5);
}

#[test]
fn one_check_reads_a_bounded_number_of_small_blobs() {
    let mut o = Opened::new(1, 10);
    let hash = |i: usize| {
        let mut h = [0; 32];
        h[..8].copy_from_slice(&(i as u64).to_be_bytes());
        CipherHash(h)
    };
    let many: BTreeSet<_> = (0..=CHECK_CHUNKS).map(hash).collect();
    let position = o.file(1, &[0], 0).chunks[0];
    let chunks = many.iter().map(|h| WantedChunk {
        hash: *h,
        ..position
    });
    let w = WantedRecord {
        record: RecordHash([1; 32]),
        chunks: chunks.collect(),
        size: None,
    };
    o.book = ChunkBook::new(many);
    o.refresh(vec![w]);
    assert_eq!(o.check().len(), CHECK_CHUNKS);
    assert_eq!(o.check().len(), 1);
    assert_eq!(o.check(), []);
}

/// Starts too short to read all blobs read others each time.
#[test]
fn the_slow_check_begins_where_it_is_told_and_goes_round() {
    let mut o = Opened::new(3, 3 << 20);
    o.opens_with(&[1], o.hash(2));
    let wanted = vec![o.file(1, &[0, 1, 2], 0)];
    o.refresh(wanted);
    assert_eq!(o.check(), []);
    assert_eq!(o.book.unchecked, [o.hash(1)].into(), "read 2, then 0");
    assert_eq!(o.check(), []);
    assert!(!o.book.has_unchecked());
}

/// A sealed holder puts nothing on the disk, so nothing waits for its chunks.
#[test]
fn a_sealed_holder_reads_no_chunk_at_a_start() {
    let mut o = Opened::new(2, 400);
    let mut w = o.file(1, &[0, 1], 0);
    w.size = None;
    w.chunks.iter_mut().for_each(|c| c.plain = None);
    o.storage.get_fails = true;
    let named: BTreeSet<_> = [o.hash(0), o.hash(1)].into();
    let (findings, _) = o.book.refresh(
        &FOLDER,
        vec![w],
        named,
        None,
        &o.storage,
        &mut Budget::default(),
    );
    assert_eq!(findings, []);
    assert!(!o.book.has_due() && o.book.has_unchecked());
}

/// What no record names, or this device freed, is no blob to check.
#[test]
fn a_blob_that_is_freed_or_not_named_is_not_checked() {
    let mut o = Opened::new(3, 400);
    o.opens_with(&[1], CipherHash([0; 32]));
    let wanted = vec![o.file(1, &[0, 1], 0)];
    let freed = o.hash(0);
    o.refresh(wanted);
    o.book.forget(&freed);
    o.storage.committed.clear();
    assert_eq!(o.check(), [Finding::Changed(o.hash(1))]);
    assert!(!o.book.has_unchecked());
}

fn node(i: u8) -> crate::EngineConfig {
    config(i, vec![folder_key(1, 1)])
}

fn book(net: &Net, i: usize) -> &ChunkBook {
    &net.nodes[i].engine.folders.get(&folder()).unwrap().book
}

fn write(net: &mut Net, i: usize, path: &str, content: &[u8]) {
    let f = folder();
    net.with(i, |e, cx| e.write_file(cx, f, path, content, 0))
        .unwrap();
}

#[test]
fn a_start_reads_no_chunk_of_a_file_on_the_disk_and_a_changed_one_is_fetched_again() {
    let mut net = Net::new(vec![node(0), node(1)]);
    net.connect(0, 1);
    write(&mut net, 0, "a", b"one");
    net.advance(Duration::from_secs(3));
    let chunk = *book(&net, 1).stored().first().unwrap();
    net.nodes[1].cx.storage.flip(&chunk_key(&folder(), &chunk));
    net.nodes[1].cx.storage.get_fail_prefix = Some(b"e/c/".to_vec());
    net.restart(1, node(1));
    assert_eq!(
        net.nodes[1].engine.counters().read_errors,
        0,
        "nothing read"
    );
    assert!(book(&net, 1).is_stored(&chunk));
    net.nodes[1].cx.storage.get_fail_prefix = None;
    net.connect(0, 1);
    net.advance(CHECK_SLOW);
    let issues = net.nodes[1].engine.issues().list();
    assert!(
        issues
            .iter()
            .any(|i| i.kind == IssueKind::LocalChunkCorrupt)
    );
    net.advance(Duration::from_secs(3));
    let n = &net.nodes[1];
    let good = n.cx.storage.get(&chunk_key(&folder(), &chunk)).unwrap();
    assert_eq!(cipher_hash(&good.unwrap()), chunk);
    assert_eq!(
        n.engine.folder(&folder()).unwrap().state,
        FolderState::UpToDate
    );
    assert!(!book(&net, 1).has_unchecked());
}

/// A large file whose chunks had all come before the stop is still written,
/// though one check does not read all of it.
#[test]
fn a_large_file_that_waited_for_the_disk_at_a_stop_is_put_there_after_the_start() {
    let mut net = Net::new(vec![node(0), node(1)]);
    net.connect(0, 1);
    net.nodes[1].cx.files.by_hand = true;
    let content = noise(1, 600 << 10);
    write(&mut net, 0, "a", &content);
    net.advance(Duration::from_secs(3));
    assert!(book(&net, 1).lacking().is_empty());
    let bases = |net: &Net| net.nodes[1].engine.bases(&folder(), "a").len();
    assert_eq!(bases(&net), 0);
    assert!(book(&net, 1).stored().len() > CHECK_CHUNKS);
    net.restart(1, node(1));
    assert!(book(&net, 1).has_due(), "more than one check reads");
    net.nodes[1].cx.files.by_hand = false;
    net.advance(CHECK_DUE * 8);
    assert!(!book(&net, 1).has_due() && !book(&net, 1).has_unchecked());
    net.advance(Duration::from_secs(5));
    assert_eq!(bases(&net), 1);
}

/// A store that fails is not read through for nothing.
#[test]
fn a_paused_folder_is_not_checked_until_it_resumes() {
    let mut net = Net::new(vec![node(0)]);
    write(&mut net, 0, "a", b"one");
    net.restart(0, node(0));
    net.nodes[0].cx.storage.commit_fails = true;
    let f = folder();
    let failed = net.with(0, |e, cx| e.mkdir(cx, f, "d", 0));
    assert!(failed.is_err());
    net.advance(CHECK_SLOW * 3);
    assert!(book(&net, 0).has_unchecked());
    net.nodes[0].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(30));
    assert!(!book(&net, 0).has_unchecked());
}

/// The slow check takes one folder at a time.
#[test]
fn the_slow_check_reads_of_one_folder_at_a_time() {
    let two = || config(0, vec![folder_key(1, 1), folder_key(2, 1)]);
    let mut net = Net::new(vec![two()]);
    let ids: Vec<FolderId> = net.nodes[0].engine.folders.keys().copied().collect();
    for id in &ids {
        net.with(0, |e, cx| e.write_file(cx, *id, "a", b"one", 0))
            .unwrap();
    }
    net.restart(0, two());
    let left = |net: &Net| {
        let folders = &net.nodes[0].engine.folders;
        ids.iter()
            .filter(|id| folders[id].book.has_unchecked())
            .count()
    };
    for n in [2, 1, 0] {
        assert_eq!(left(&net), n);
        net.advance(CHECK_SLOW);
    }
}

fn opened(net: &Net, i: usize) -> usize {
    let folders = net.nodes[i].engine.folders.values();
    folders.map(|f| f.book.opened).sum()
}

/// The bug: the slow check always began with the same folder, so a device that
/// is on only briefly never read those of the others.
#[test]
fn starts_too_short_to_read_one_folder_reach_the_others_too() {
    let two = || config(0, vec![folder_key(1, 1), folder_key(2, 1)]);
    let mut net = Net::new(vec![two()]);
    let ids: Vec<FolderId> = net.nodes[0].engine.folders.keys().copied().collect();
    for id in &ids {
        net.with(0, |e, cx| e.write_file(cx, *id, "a", &noise(1, 1 << 20), 0))
            .unwrap();
    }
    let mut from = BTreeSet::new();
    let mut read = [0; 2];
    for _ in 0..20 {
        net.restart(0, two());
        for (id, read) in ids.iter().zip(&mut read) {
            let book = &net.nodes[0].engine.folders[id].book;
            assert!(book.stored().len() > CHECK_CHUNKS);
            from.insert(book.check_from());
            *read += book.unchecked.len();
        }
        net.advance(CHECK_SLOW);
        for (id, read) in ids.iter().zip(&mut read) {
            *read -= net.nodes[0].engine.folders[id].book.unchecked.len();
        }
    }
    assert_eq!(from.len(), 40, "elsewhere at each start");
    assert!(read.iter().all(|r| *r > 0), "{read:?}");
}

/// The folders take turns, so that one that always has more does not hold up
/// the others.
#[test]
fn the_checks_take_the_folders_in_turn() {
    let three = |i| config(i, (1..=3).map(|k| folder_key(k, 1)).collect());
    let mut net = Net::new(vec![three(0), three(1)]);
    net.connect(0, 1);
    net.nodes[1].cx.files.by_hand = true;
    let ids: Vec<FolderId> = net.nodes[0].engine.folders.keys().copied().collect();
    for id in &ids {
        net.with(0, |e, cx| {
            e.write_file(cx, *id, "a", &noise(1, 1200 << 10), 0)
        })
        .unwrap();
    }
    net.advance(Duration::from_secs(5));
    net.restart(1, three(1));
    let due = |net: &Net, id: &FolderId| net.nodes[1].engine.folders[id].book.due.len();
    // The start itself reads of the first alone; one handler, whatever the
    // folders, no more than its budget.
    assert_eq!(opened(&net, 1), CHECK_CHUNKS);
    let mut before: Vec<usize> = ids.iter().map(|id| due(&net, id)).collect();
    assert!(before.iter().all(|due| *due > CHECK_CHUNKS), "{before:?}");
    let mut turns = Vec::new();
    for n in 2..=4 {
        net.advance(CHECK_DUE);
        assert_eq!(opened(&net, 1), n * CHECK_CHUNKS);
        let now: Vec<usize> = ids.iter().map(|id| due(&net, id)).collect();
        turns.extend((0..3).filter(|i| now[*i] < before[*i]));
        before = now;
    }
    let first = turns[0];
    let from = |i: &usize| net.nodes[1].engine.folders[&ids[*i]].book.check_from();
    assert_eq!(
        Some(first),
        (0..3).min_by_key(from),
        "another one at each start"
    );
    assert_eq!(turns, [first, (first + 1) % 3, (first + 2) % 3]);
}

/// The bug: a changed chunk has the folder's chunks looked at again in the same
/// handler, which then read as many once more.
#[test]
fn a_changed_chunk_does_not_have_one_handler_read_more() {
    let mut net = Net::new(vec![node(0), node(1)]);
    net.connect(0, 1);
    net.nodes[1].cx.files.by_hand = true;
    for (n, path) in [(1, "a"), (2, "b"), (3, "c")] {
        write(&mut net, 0, path, &noise(n, 1200 << 10));
    }
    net.advance(Duration::from_secs(5));
    let stored: Vec<_> = book(&net, 1).stored().iter().copied().collect();
    let key = chunk_key(&folder(), &stored[CHECK_CHUNKS + 5]);
    net.nodes[1].cx.storage.flip(&key);
    net.restart(1, node(1));
    assert_eq!(opened(&net, 1), CHECK_CHUNKS);
    net.advance(CHECK_DUE);
    let there = book(&net, 1).is_stored(&stored[CHECK_CHUNKS + 5]);
    assert!(!there, "found changed");
    // All but that one were opened.
    assert_eq!(opened(&net, 1), CHECK_CHUNKS * 2 - 1);
}

/// The bug: the refresh that follows a failed commit read of a folder that had
/// just been paused.
#[test]
fn a_folder_that_was_just_paused_has_no_waiting_chunk_read() {
    let mut net = Net::new(vec![node(0), node(1)]);
    net.connect(0, 1);
    net.nodes[1].cx.files.by_hand = true;
    write(&mut net, 0, "a", &noise(1, 1200 << 10));
    net.advance(Duration::from_secs(5));
    net.restart(1, node(1));
    let read = opened(&net, 1);
    assert!(book(&net, 1).has_due());
    net.nodes[1].cx.storage.commit_fails = true;
    let f = folder();
    assert!(net.with(1, |e, cx| e.mkdir(cx, f, "d", 0)).is_err());
    net.advance(Duration::from_secs(60));
    assert_eq!(opened(&net, 1), read);
    net.nodes[1].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(120));
    assert!(!book(&net, 1).has_due());
}

/// The bug: a version in place counted as verified without its files being seen
/// to, so its conflict copy, still to be put on the disk at the stop, was not.
#[test]
fn the_copy_of_a_version_in_place_is_put_on_the_disk_after_a_start() {
    // Whichever of the two versions comes first, one of these is it.
    let copies = |restart: bool, times: [i64; 2]| {
        let mut net = Net::new(vec![node(0), node(1)]);
        let f = folder();
        for (i, time) in times.into_iter().enumerate() {
            let content = [u8::try_from(i).unwrap(); 2000];
            net.with(i, |e, cx| e.write_file(cx, f, "f", &content, time))
                .unwrap();
        }
        net.advance(Duration::from_secs(2));
        // The other version's chunks never come.
        let reply = licketysync_protocol::frame::MessageType::ChunkReply;
        net.hold = Some(crate::testkit::Hold::new(0, 1, reply));
        net.nodes[1].cx.files.by_hand = true;
        net.connect(0, 1);
        net.advance(Duration::from_secs(1));
        net.disconnect(0, 1);
        if restart {
            net.restart(1, node(1));
        }
        net.nodes[1].cx.files.by_hand = false;
        net.advance(Duration::from_secs(60));
        net.nodes[1].engine.bases(&f, "f").len()
    };
    let orders = [[1, 2_000_000_000], [2_000_000_000, 1]];
    let after = orders.map(|times| copies(true, times));
    assert_eq!(after, orders.map(|times| copies(false, times)));
    assert!(after.contains(&2), "{after:?}");
}

/// The bug: a failed write of the same content took a blob off the list of the
/// slow check, though its own was not stored.
#[test]
fn a_blob_changed_before_the_start_is_found_after_a_failed_write_of_it() {
    let mut net = Net::new(vec![node(0)]);
    write(&mut net, 0, "a", b"one");
    let chunk = *book(&net, 0).stored().first().unwrap();
    net.nodes[0].cx.storage.flip(&chunk_key(&folder(), &chunk));
    net.restart(0, node(0));
    net.nodes[0].cx.storage.commit_fails = true;
    let f = folder();
    let failed = net.with(0, |e, cx| e.write_file(cx, f, "b", b"one", 0));
    assert!(failed.is_err());
    net.nodes[0].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(120));
    assert!(!book(&net, 0).is_stored(&chunk));
}

/// The bug: a large file was no version of its own until all of it had been read
/// back, so another device's version could take its place before its copy was
/// there.
#[test]
fn what_is_written_here_is_ready_without_reading_it() {
    let mut net = Net::new(vec![node(0)]);
    let f = folder();
    let large = noise(1, 1200 << 10);
    write(&mut net, 0, "a", &large);
    assert!(book(&net, 0).stored().len() > CHECK_CHUNKS);
    let ready = |net: &Net, path: &str| {
        let view = net.nodes[0].engine.folders[&f].index.path(path).unwrap();
        book(net, 0).ready(&view.heads[0].hash)
    };
    assert!(ready(&net, "a") && opened(&net, 0) == 0);
    net.with(0, |e, cx| e.rename(cx, f, "a", "b", 1)).unwrap();
    assert!(ready(&net, "b") && opened(&net, 0) == 0);
    // A commit that failed leaves nothing to be taken for in place later.
    net.nodes[0].cx.storage.commit_fails = true;
    let failed = net.with(0, |e, cx| {
        e.write_file(cx, f, "c", &noise(2, 1200 << 10), 0)
    });
    assert!(failed.is_err());
    net.nodes[0].cx.storage.commit_fails = false;
    net.advance(Duration::from_secs(120));
    assert!(book(&net, 0).in_place.is_empty() && ready(&net, "b"));
}
