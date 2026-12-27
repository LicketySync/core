// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A version whose content is not here (`protocol.md` 4.4): V is node 0's, whose
//! content comes to nobody. Node 1's files are looked at. B was there before, and W
//! is a version that is here.

use licketysync_index::Place;
use licketysync_keys::RecordHash;
use licketysync_keys::chunk::seal_chunk;
use licketysync_protocol::limits::MAX_PATH_BYTES;

use super::*;
use crate::folder::FolderState;
use crate::inspect::FileView;
use crate::sync::disk::copy_name;
use crate::testkit::write_key;

/// Four nodes with the write key, node 1 connected to every other one.
fn four() -> Net {
    let one = |i| config(i, vec![folder_key(1, 1)]);
    let mut net = Net::new((0..4).map(one).collect());
    net.nodes[1].cx.files.edited = true;
    for i in [0, 2, 3] {
        net.connect(1, i);
    }
    net
}

/// Node `i` writes `bytes` at `path`; the greater its `time`, the earlier it is in
/// display order.
fn save(net: &mut Net, i: usize, path: &str, bytes: &[u8], time: i64) -> RecordHash {
    let saved = net.with(i, |e, cx| e.write_file(cx, folder(), path, bytes, time));
    net.advance(LOCAL_RETRY);
    saved.unwrap()
}

/// A person saves `bytes` at `path` on node 1.
fn mine(net: &mut Net, path: &str, bytes: &[u8]) -> RecordHash {
    edit(net, path, file(bytes));
    report(net, path);
    net.advance(LOCAL_RETRY);
    at(net, path).bases[0].1
}

/// Node 0 writes V at `path`, first in display order, and its content is held back.
fn lost(net: &mut Net, path: &str) -> RecordHash {
    let chunk = seal_chunk(&write_key(1).chunk_keys(), b"V").unwrap();
    let rule = (0, 1, MessageType::ChunkReply, Some(chunk.cipher_hash));
    net.gate.rules.push(rule);
    save(net, 0, path, b"V", 9)
}

/// What was held back comes.
fn turns_up(net: &mut Net) {
    net.gate.rules.clear();
    net.disconnect(0, 1);
    net.connect(0, 1);
    net.advance(LOCAL_RETRY.saturating_mul(4));
}

fn at(net: &Net, path: &str) -> FileView {
    let files = net.nodes[1].engine.files(&folder());
    files.into_iter().find(|f| f.path == path).unwrap()
}

/// The name of B's or W's conflict copy.
fn copy(path: &str, record: &RecordHash) -> String {
    copy_name(path, record).unwrap()
}

/// Node 1's files, by path.
fn all(net: &Net) -> Bytes {
    let paths = net.nodes[1].cx.files.paths(&folder());
    let all = paths.into_iter();
    all.filter_map(|p| Some((p.clone(), on_disk(net, &p)??)))
        .collect()
}

fn these(files: &[(&str, &[u8])]) -> Bytes {
    let mut files: Bytes = files.iter().map(|f| (f.0.into(), f.1.to_vec())).collect();
    files.sort_unstable();
    files
}

/// Nothing is left to do on node 1, and it waits for `bytes`.
fn rests(net: &Net, bytes: u64) {
    let n = &net.nodes[1];
    let f = n.engine.folder(&folder()).unwrap();
    assert_eq!(f.bytes_needed, bytes);
    assert_eq!(
        f.state == FolderState::UpToDate,
        bytes == 0,
        "{:?}",
        f.state
    );
    assert!(n.cx.files.asked.is_empty() && n.cx.files.temps.is_empty());
    assert!(!n.engine.local_changes_pending());
    assert_eq!(n.engine.counters().internal_errors, 0);
}

#[test]
fn a_version_that_is_not_here_is_passed_over_until_it_comes() {
    let mut net = four();
    net.disconnect(1, 2);
    let v = lost(&mut net, "a");
    assert_eq!(all(&net), []);
    rests(&net, 46);
    let w = save(&mut net, 2, "a", b"W", 1);
    net.connect(1, 2);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    let f = at(&net, "a");
    assert_eq!(f.heads[0].hash, v, "first in display order");
    assert_eq!((f.current, &f.conflict_copies[..]), (Some(w), &[][..]));
    assert_eq!(f.not_here, [v]);
    assert_eq!(all(&net), these(&[("a", b"W")]));
    rests(&net, 0);
    // The same after a start.
    net.restart(1, config(1, vec![folder_key(1, 1)]));
    net.nodes[1].cx.files.edited = true;
    net.advance(LOCAL_RETRY);
    assert_eq!(at(&net, "a"), f);
    for i in [0, 2, 3] {
        net.connect(1, i);
    }
    net.advance(LOCAL_RETRY);
    assert_eq!(all(&net), these(&[("a", b"W")]));

    turns_up(&mut net);
    let beside = copy("a", &w);
    assert_eq!(all(&net), these(&[("a", b"V"), (&beside, b"W")]));
    let f = at(&net, "a");
    assert_eq!(
        (f.current, f.conflict_copies, f.not_here),
        (Some(v), vec![w], vec![])
    );
    let saved = mine(&mut net, "a", b"both");
    let f = at(&net, "a");
    assert_eq!(f.heads.iter().map(|h| h.hash).collect::<Vec<_>>(), [saved]);
    assert_eq!(all(&net), these(&[("a", b"both"), (&beside, b"W")]));
    settled(&net);
}

#[test]
fn a_file_stays_while_only_a_version_that_is_not_here_replaces_it() {
    let mut net = four();
    let b = save(&mut net, 2, "a", b"B", 1);
    let v = lost(&mut net, "a");
    let f = at(&net, "a");
    assert_eq!((f.heads.len(), f.current), (1, Some(v)));
    assert_eq!((&f.not_here, &f.bases), (&vec![v], &vec![(Place::Path, b)]));
    assert_eq!(all(&net), these(&[("a", b"B")]));
    rests(&net, 46);
    turns_up(&mut net);
    assert_eq!(all(&net), these(&[("a", b"V")]));
    assert_eq!(net.nodes[1].cx.files.archive, these(&[("a", b"B")]));
    settled(&net);
}

/// W was made by a device that never had B.
fn b_beside_w() -> (Net, [RecordHash; 3]) {
    let mut net = four();
    net.disconnect(1, 3);
    let b = save(&mut net, 2, "a", b"B", 1);
    let v = lost(&mut net, "a");
    let w = save(&mut net, 3, "a", b"W", 2);
    net.connect(1, 3);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert_eq!(all(&net), these(&[("a", b"W"), (&copy("a", &b), b"B")]));
    let f = at(&net, "a");
    assert_eq!((f.current, &f.conflict_copies[..]), (Some(w), &[][..]));
    let bases = [(Place::Path, w), (Place::Copy(copy("a", &b)), b)];
    assert_eq!((&f.not_here[..], &f.bases[..]), (&[v][..], &bases[..]));
    rests(&net, 0);
    (net, [b, v, w])
}

#[test]
fn a_kept_file_stands_beside_a_version_made_without_it_and_goes_when_its_replacement_comes() {
    let (mut net, [_, _, w]) = b_beside_w();
    turns_up(&mut net);
    assert_eq!(all(&net), these(&[("a", b"V"), (&copy("a", &w), b"W")]));
    settled(&net);
}

#[test]
fn the_next_save_makes_a_kept_file_one_of_its_own() {
    let (mut net, [b, v, _]) = b_beside_w();
    let saved = mine(&mut net, "a", b"mine");
    let beside = copy("a", &b);
    let f = at(&net, "a");
    assert_eq!(
        (f.heads.len(), f.current, &f.not_here),
        (2, Some(saved), &vec![v])
    );
    assert_eq!(f.bases, [(Place::Path, saved)]);
    assert_eq!(all(&net), these(&[("a", b"mine"), (&beside, b"B")]));
    // It is one everywhere.
    let there = net.nodes[2].engine.files(&folder());
    assert!(there.iter().any(|f| f.path == beside && f.heads.len() == 1));
    rests(&net, 0);
}

#[test]
fn a_kept_file_beside_the_path_that_a_person_changes_or_deletes_is_theirs() {
    for change in [file(b"mine"), None] {
        let (mut net, [b, v, w]) = b_beside_w();
        let beside = copy("a", &b);
        edit(&mut net, &beside, change.clone());
        report(&mut net, &beside);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        let mut want = these(&[("a", b"W")]);
        want.extend(change.iter().flatten().map(|c| (beside.clone(), c.clone())));
        want.sort_unstable();
        assert_eq!(all(&net), want);
        let heads: Vec<_> = at(&net, "a").heads.iter().map(|h| h.hash).collect();
        assert!(heads.contains(&v) && !heads.contains(&b), "{heads:?}");
        assert_eq!(heads.contains(&w), at(&net, "a").current == Some(w));
        rests(&net, 0);
        // What replaced B takes no file that is a person's now.
        turns_up(&mut net);
        let of = |path: &str| on_disk(&net, path);
        assert_eq!((of(&beside), of("a")), (change, file(b"V")));
        assert!(
            net.nodes[1]
                .cx
                .files
                .archive
                .iter()
                .all(|(_, b)| b != b"mine")
        );
        settled(&net);
    }
}

#[test]
fn a_kept_file_at_the_path_that_a_person_changes_or_deletes_is_theirs() {
    for change in [file(b"mine"), None] {
        let mut net = four();
        save(&mut net, 2, "a", b"B", 1);
        let v = lost(&mut net, "a");
        edit(&mut net, "a", change.clone());
        report(&mut net, "a");
        net.advance(LOCAL_RETRY.saturating_mul(4));
        assert_eq!(on_disk(&net, "a"), change);
        let f = at(&net, "a");
        assert_eq!((f.heads.len(), &f.not_here), (2, &vec![v]));
        assert!(!f.deleted);
        rests(&net, 0);
        turns_up(&mut net);
        assert!(live(&net).contains(&b"V".to_vec()));
        assert_eq!(live(&net).len(), 1 + usize::from(change.is_some()));
        settled(&net);
    }
}

#[test]
fn a_version_that_is_here_and_was_made_from_a_kept_file_takes_its_place() {
    let mut net = four();
    save(&mut net, 2, "a", b"B", 1);
    net.disconnect(1, 2);
    lost(&mut net, "a");
    save(&mut net, 2, "a", b"W", 2);
    assert_eq!(all(&net), these(&[("a", b"B")]));
    net.connect(1, 2);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert_eq!(all(&net), these(&[("a", b"W")]));
    assert_eq!(net.nodes[1].cx.files.archive, these(&[("a", b"B")]));
    rests(&net, 0);
}

#[test]
fn a_deletion_takes_a_kept_file_only_where_it_covers_it() {
    for covers in [true, false] {
        let mut net = four();
        let away = if covers { 2 } else { 3 };
        net.disconnect(1, 3);
        let b = save(&mut net, 2, "a", b"B", 1);
        net.disconnect(1, away);
        let v = lost(&mut net, "a");
        if !covers {
            save(&mut net, 3, "a", b"other", 1);
        }
        net.with(away, |e, cx| e.delete(cx, folder(), "a", 1))
            .unwrap();
        net.connect(1, away);
        net.advance(LOCAL_RETRY);
        let f = at(&net, "a");
        assert_eq!((f.heads.len(), f.current), (2, None));
        assert_eq!((f.deleted, f.not_here), (false, vec![v]));
        if covers {
            assert_eq!(all(&net), []);
            assert_eq!(net.nodes[1].cx.files.archive, these(&[("a", b"B")]));
        } else {
            assert_eq!(all(&net), these(&[("a", b"B")]));
            assert_eq!(f.bases, [(Place::Path, b)]);
        }
        rests(&net, 0);
        turns_up(&mut net);
        assert_eq!(all(&net), these(&[("a", b"V")]));
        settled(&net);
    }
}

#[test]
fn a_version_waits_where_the_kept_file_has_no_place_beside_the_path() {
    // Not one character of a copy's name fits.
    let path = format!("{}/a", "d".repeat(MAX_PATH_BYTES - 2));
    for comes in [true, false] {
        let mut net = four();
        net.disconnect(1, 3);
        let b = save(&mut net, 2, &path, b"B", 1);
        let v = lost(&mut net, &path);
        let w = save(&mut net, 3, &path, b"W", 2);
        net.connect(1, 3);
        net.advance(LOCAL_RETRY);
        assert_eq!(all(&net), these(&[(&path, b"B")]), "B is kept, W waits");
        let f = at(&net, &path);
        assert_eq!((f.current, f.held_up), (Some(w), true));
        assert_eq!(f.bases, [(Place::Path, b)]);
        assert!(net.nodes[1].engine.counters().copies_unplaced > 0);
        rests(&net, 0);
        if comes {
            turns_up(&mut net);
            assert_eq!(all(&net), these(&[(&path, b"V")]));
            assert_eq!(net.nodes[1].cx.files.archive, these(&[(&path, b"B")]));
            settled(&net);
        } else {
            // What is written covers B, and neither V nor W, unseen here. W, first
            // in display order, need not wait any more.
            mine(&mut net, &path, b"mine");
            let f = at(&net, &path);
            let heads: Vec<_> = f.heads.iter().map(|h| h.hash).collect();
            assert_eq!(heads[..2], [v, w]);
            let read = |h| {
                let node = &net.nodes[1];
                node.engine.read_file(&node.cx.storage, &folder(), h)
            };
            assert_eq!(
                (heads.len(), read(&heads[2]).unwrap()),
                (3, b"mine".to_vec())
            );
            assert_eq!(f.current, Some(w));
            assert_eq!(on_disk(&net, &path), file(b"W"));
        }
    }
}

#[test]
fn a_directory_deleted_elsewhere_goes_though_a_version_beneath_it_is_not_here() {
    for path in ["d/a", "d/new"] {
        let mut net = four();
        net.with(2, |e, cx| e.mkdir(cx, folder(), "d", 0)).unwrap();
        save(&mut net, 2, "d/a", b"B", 1);
        net.disconnect(1, 2);
        lost(&mut net, path);
        net.with(2, |e, cx| e.delete(cx, folder(), "d", 1)).unwrap();
        assert_eq!(all(&net), these(&[("d/a", b"B")]));
        net.connect(1, 2);
        net.advance(LOCAL_RETRY);
        assert_eq!(all(&net), []);
        assert_eq!(on_disk(&net, "d"), None, "{path}");
        assert_eq!(net.nodes[1].cx.files.archive, these(&[("d/a", b"B")]));
        rests(&net, 46);
        turns_up(&mut net);
        assert_eq!(all(&net), these(&[(path, b"V")]));
        settled(&net);
    }
}

/// Bug: something that replaced W came between B's copy beside the path and W's
/// name at it, and W's bytes, deleted by then, stayed at the path and came back as a
/// person's after a start, or took B with them to the archive.
#[test]
fn what_comes_while_a_kept_file_makes_room_loses_nothing_and_brings_nothing_back() {
    for (deleted, again) in [(true, false), (true, true), (false, false), (false, true)] {
        for answers in 0..12 {
            let mut net = four();
            net.disconnect(1, 3);
            save(&mut net, 2, "a", b"B", 1);
            lost(&mut net, "a");
            save(&mut net, 3, "a", b"W", 2);
            files(&mut net).by_hand = true;
            net.connect(1, 3);
            net.advance(Duration::from_secs(1));
            for _ in 0..answers {
                step(&mut net);
                net.advance(Duration::from_millis(10));
            }
            // Made from W, and neither covers B.
            if deleted {
                let deleted = net.with(3, |e, cx| e.delete(cx, folder(), "a", 3));
                deleted.unwrap();
            } else {
                let chunk = seal_chunk(&write_key(1).chunk_keys(), b"W2").unwrap();
                let rule = (3, 1, MessageType::ChunkReply, Some(chunk.cipher_hash));
                net.gate.rules.push(rule);
                save(&mut net, 3, "a", b"W2", 3);
            }
            net.advance(Duration::from_secs(1));
            files(&mut net).by_hand = false;
            net.advance(LOCAL_RETRY.saturating_mul(6));
            if again {
                net.restart(1, config(1, vec![folder_key(1, 1)]));
                net.nodes[1].cx.files.edited = true;
                net.advance(LOCAL_RETRY.saturating_mul(6));
            }
            let what = format!("deleted {deleted}, again {again}, after {answers}");
            let has = all(&net);
            // At both places if W went on its way there.
            let kept = has.iter().any(|(_, b)| b == b"B");
            assert!(kept, "{what}: {has:?}");
            if deleted {
                assert_eq!((has.len(), at(&net, "a").heads.len()), (1, 2), "{what}");
            }
        }
    }
}

/// Bug: a newer version's record comes before its content. The conflict copy, the only
/// version here in between, went to the path for that time: it came back when the
/// person had deleted it, and kept the newer version off the disk for good when they
/// had changed it.
#[test]
fn a_conflict_copy_stays_where_it_is_while_a_newer_version_arrives() {
    for left in [None, file(b"mine")] {
        let mut net = four();
        net.disconnect(1, 2);
        save(&mut net, 3, "a", b"A1", 5);
        net.disconnect(1, 3);
        let c = save(&mut net, 2, "a", b"C1", 1);
        net.connect(1, 2);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        let beside = copy("a", &c);
        assert_eq!(all(&net), these(&[("a", b"A1"), (&beside, b"C1")]));
        edit(&mut net, &beside, left.clone());
        report(&mut net, &beside);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        let kept: Bytes = left
            .iter()
            .flatten()
            .map(|b| (beside.clone(), b.clone()))
            .collect();
        let with_a = |a: &[u8]| {
            let mut all = vec![("a".to_owned(), a.to_vec())];
            all.extend(kept.clone());
            all
        };

        let chunk = seal_chunk(&write_key(1).chunk_keys(), b"A2").unwrap();
        let rule = (3, 1, MessageType::ChunkReply, Some(chunk.cipher_hash));
        net.gate.rules.push(rule);
        let a2 = save(&mut net, 3, "a", b"A2", 9);
        net.connect(1, 3);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        assert_eq!(all(&net), with_a(b"A1"));
        let f = at(&net, "a");
        assert_eq!((f.current, f.held_up), (Some(c), false));
        assert_eq!(f.not_here, [a2]);

        net.gate.rules.clear();
        net.disconnect(1, 3);
        net.connect(1, 3);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        assert_eq!(all(&net), with_a(b"A2"));
        assert_eq!(at(&net, "a").current, Some(a2));
        rests(&net, 0);
    }
}

/// Its chunk is stored, and holds something else than its record says.
#[test]
fn a_version_whose_chunk_is_here_but_wrong_for_it_is_not_here() {
    let mut net = four();
    net.disconnect(1, 3);
    let b = save(&mut net, 2, "a", b"B", 1);
    let chunk = crate::regressions::first_chunk(&net, 1, b);
    let forged = crate::regressions::claims_chunk("a", b"V", chunk);
    let v = forged.hash();
    crate::regressions::plant_files(&mut net, 3, &[forged], &[]);
    net.connect(1, 3);
    net.advance(Duration::from_secs(70));
    let f = at(&net, "a");
    assert_eq!((f.current, f.not_here), (Some(b), vec![v]));
    assert_eq!(all(&net), these(&[("a", b"B"), ("elsewhere", b"e")]));
    rests(&net, 0);
}

/// The file that has to stay cannot be put beside the path while a chunk of it is
/// missing from the store: that is waited for and said, for as long as it takes.
#[test]
fn a_version_waits_for_a_missing_chunk_of_the_kept_file_and_the_folder_says_so() {
    let mut net = four();
    net.disconnect(1, 3);
    let b = save(&mut net, 2, "a", b"B", 1);
    let chunk = crate::regressions::first_chunk(&net, 1, b);
    lost(&mut net, "a");
    rests(&net, 46);
    let key = crate::store::chunk_key(&folder(), &chunk);
    net.nodes[1].cx.storage.flip(&key);
    let w = save(&mut net, 3, "a", b"W", 2);
    net.connect(1, 3);
    net.advance(Duration::from_secs(3_600));
    let f = at(&net, "a");
    assert_eq!((f.current, f.held_up), (Some(w), true));
    assert_eq!(all(&net), these(&[("a", b"B")]));
    let state = |net: &Net| net.nodes[1].engine.folder(&folder()).unwrap();
    assert_eq!(state(&net).bytes_needed, 46);
    assert_ne!(state(&net).state, FolderState::UpToDate);
    // The same content comes with another file.
    save(&mut net, 3, "b", b"B", 1);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    let beside = copy("a", &b);
    assert_eq!(
        all(&net),
        these(&[("a", b"W"), (&beside, b"B"), ("b", b"B")])
    );
    assert!(!at(&net, "a").held_up);
    rests(&net, 0);
}

/// Nothing is waited for once the file that lacked it is off the disk.
#[test]
fn a_missing_chunk_of_a_kept_file_is_waited_for_no_more_once_the_file_goes() {
    let mut net = four();
    net.disconnect(1, 3);
    let b = save(&mut net, 2, "a", b"B", 1);
    let chunk = crate::regressions::first_chunk(&net, 1, b);
    lost(&mut net, "a");
    net.nodes[1]
        .cx
        .storage
        .flip(&crate::store::chunk_key(&folder(), &chunk));
    save(&mut net, 3, "a", b"W", 2);
    net.connect(1, 3);
    net.advance(Duration::from_secs(60));
    assert_eq!(all(&net), these(&[("a", b"B")]));
    mine(&mut net, "a", b"mine");
    let f = at(&net, "a");
    assert!(!f.held_up);
    assert!(all(&net).contains(&("a".into(), b"W".to_vec())));
    rests(&net, 0);
}

/// A version on the disk is not passed over, though a chunk of it is missing: a
/// device that others count on as a full copy says that it is none.
#[test]
fn a_folder_is_not_up_to_date_while_a_chunk_of_a_version_on_the_disk_is_missing() {
    let mut net = four();
    net.disconnect(1, 3);
    let v = save(&mut net, 2, "a", b"V", 9);
    let w = save(&mut net, 3, "a", b"W", 1);
    net.connect(1, 3);
    net.advance(LOCAL_RETRY);
    let beside = copy("a", &w);
    assert_eq!(all(&net), these(&[("a", b"V"), (&beside, b"W")]));
    for lacking in [v, w] {
        let chunk = crate::regressions::first_chunk(&net, 1, lacking);
        net.restart(1, config(1, vec![folder_key(1, 1)]));
        let key = crate::store::chunk_key(&folder(), &chunk);
        net.nodes[1].cx.storage.flip(&key);
        net.restart(1, config(1, vec![folder_key(1, 1)]));
        net.nodes[1].cx.files.edited = true;
        net.advance(Duration::from_secs(3_600));
        let f = net.nodes[1].engine.folder(&folder()).unwrap();
        assert_eq!(f.bytes_needed, 46);
        for i in [2, 3] {
            net.connect(1, i);
        }
        net.advance(LOCAL_RETRY.saturating_mul(4));
        rests(&net, 0);
    }
}

/// Bug: the folder still said that it was up to date once the deletion that was shown
/// instead of a version had been forgotten.
#[test]
fn a_version_is_waited_for_again_once_the_deletion_shown_instead_is_forgotten() {
    let mut net = four();
    net.disconnect(1, 3);
    let v = lost(&mut net, "a");
    save(&mut net, 3, "a", b"other", 1);
    let deleted = net.with(3, |e, cx| e.delete(cx, folder(), "a", 1));
    deleted.unwrap();
    net.connect(1, 3);
    net.advance(LOCAL_RETRY);
    assert_eq!(at(&net, "a").heads.len(), 2);
    rests(&net, 0);
    net.nodes[1].cx.wall += 370 * 86_400;
    net.with(1, |e, cx| crate::runtime::Peer::on_resumed(e, cx));
    let heads: Vec<_> = at(&net, "a").heads.iter().map(|h| h.hash).collect();
    assert_eq!(heads, [v], "the deletion is gone");
    rests(&net, 46);
}

/// A version with the bytes of the file that has to stay takes its place, and no copy
/// of them is put beside it, nor stays there.
#[test]
fn a_kept_file_needs_no_copy_beside_a_version_with_its_bytes() {
    for beside in [false, true] {
        let mut net = four();
        net.disconnect(1, 3);
        let b = save(&mut net, 2, "a", b"B", 1);
        lost(&mut net, "a");
        if beside {
            save(&mut net, 3, "a", b"W", 2);
            net.connect(1, 3);
            net.advance(LOCAL_RETRY);
            assert_eq!(all(&net), these(&[("a", b"W"), (&copy("a", &b), b"B")]));
            net.disconnect(1, 3);
        }
        let again = save(&mut net, 3, "a", b"B", 3);
        net.connect(1, 3);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        assert_eq!(at(&net, "a").current, Some(again));
        assert_eq!(all(&net), these(&[("a", b"B")]), "beside {beside}");
        rests(&net, 0);
    }
}

/// Only a file has to stay: a directory in whose place a lost version is to come
/// stays while nothing else is here, and makes room for a version that is.
#[test]
fn a_directory_stays_only_until_a_version_is_here() {
    let mut net = four();
    net.disconnect(1, 3);
    net.with(2, |e, cx| e.mkdir(cx, folder(), "a", 1)).unwrap();
    net.advance(LOCAL_RETRY);
    lost(&mut net, "a");
    net.advance(LOCAL_RETRY);
    assert_eq!(on_disk(&net, "a"), DIRECTORY);
    assert_eq!(at(&net, "a").bases.len(), 1);
    rests(&net, 46);
    save(&mut net, 3, "a", b"W", 2);
    net.connect(1, 3);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert_eq!(all(&net), these(&[("a", b"W")]));
    assert_eq!(at(&net, "a").bases.len(), 1);
    rests(&net, 0);
}

/// A conflict copy that something here replaced, and that the disk has not taken away
/// yet, becomes no file of its own at a write.
#[test]
fn a_copy_that_is_to_go_is_made_no_file_by_a_write() {
    let mut net = four();
    net.disconnect(1, 3);
    save(&mut net, 2, "a", b"A", 5);
    let c = save(&mut net, 3, "a", b"C", 1);
    // It hears of nothing itself.
    net.gate.rules.push((1, 3, MessageType::IndexRecords, None));
    net.connect(1, 3);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    let beside = copy("a", &c);
    assert_eq!(all(&net), these(&[("a", b"A"), (&beside, b"C")]));
    // Its device saves it again without having seen A.
    net.disconnect(1, 3);
    files(&mut net).by_hand = true;
    net.connect(1, 3);
    let newer = net.with(3, |e, cx| e.write_file(cx, folder(), "a", b"C2", 2));
    newer.unwrap();
    net.advance(Duration::from_millis(100));
    let after = net.with(1, |e, cx| e.write_file(cx, folder(), "a", b"mine", 9));
    after.unwrap();
    net.advance(Duration::from_millis(100));
    let files_now = net.nodes[1].engine.files(&folder());
    assert!(files_now.iter().all(|f| f.path != beside), "{files_now:?}");
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert!(all(&net).iter().all(|(path, _)| *path != beside));
}

/// The chunk of a kept file that was asked for is not waited for once the file goes.
#[test]
fn a_chunk_of_a_kept_file_is_waited_for_no_more_once_the_file_goes() {
    let mut net = four();
    net.disconnect(1, 3);
    let b = save(&mut net, 2, "a", b"B", 1);
    let chunk = crate::regressions::first_chunk(&net, 1, b);
    lost(&mut net, "a");
    let key = crate::store::chunk_key(&folder(), &chunk);
    net.nodes[1].cx.storage.flip(&key);
    save(&mut net, 3, "a", b"W", 2);
    net.connect(1, 3);
    net.advance(Duration::from_secs(60));
    assert!(at(&net, "a").held_up);
    turns_up(&mut net);
    assert!(all(&net).contains(&("a".into(), b"V".to_vec())));
    rests(&net, 0);
}

/// A later version covers the file by its vector alone.
#[test]
fn a_version_that_covers_the_file_and_does_not_name_it_replaces_it() {
    let mut net = four();
    save(&mut net, 2, "a", b"B", 1);
    net.disconnect(1, 2);
    save(&mut net, 2, "a", b"W1", 2);
    save(&mut net, 2, "a", b"W2", 3);
    lost(&mut net, "a");
    net.connect(1, 2);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert_eq!(all(&net), these(&[("a", b"W2")]));
    rests(&net, 0);
}

/// A conflict copy on its way to the path, since what was there is deleted, is kept by
/// a write that comes before the disk moved it.
#[test]
fn a_copy_that_is_to_go_to_the_path_is_kept_by_a_write() {
    let mut net = four();
    net.disconnect(1, 3);
    let a = save(&mut net, 2, "a", b"A", 1);
    save(&mut net, 3, "a", b"C", 5);
    net.gate.rules.push((1, 3, MessageType::IndexRecords, None));
    net.connect(1, 3);
    net.advance(LOCAL_RETRY.saturating_mul(4));
    let beside = copy("a", &a);
    assert_eq!(all(&net), these(&[("a", b"C"), (&beside, b"A")]));
    files(&mut net).by_hand = true;
    let deleted = net.with(3, |e, cx| e.delete(cx, folder(), "a", 6));
    deleted.unwrap();
    net.advance(Duration::from_millis(100));
    assert_eq!(at(&net, "a").current, Some(a));
    let after = net.with(1, |e, cx| e.write_file(cx, folder(), "a", b"mine", 9));
    after.unwrap();
    let own = at(&net, &beside).current;
    assert!(own.is_some_and(|h| h != a), "a file of its own");
    files(&mut net).by_hand = false;
    net.advance(LOCAL_RETRY.saturating_mul(4));
    assert_eq!(on_disk(&net, &beside), Some(Some(b"A".to_vec())));
}

/// Bug: the path said that its version was held up while a twin of it was beside it.
#[test]
fn a_version_whose_twin_is_beside_the_path_is_not_held_up() {
    for (one, two) in [(1, 2), (2, 1)] {
        let mut net = four();
        for i in [0, 2] {
            net.disconnect(1, i);
        }
        save(&mut net, 3, "a", b"A1", 5);
        net.disconnect(1, 3);
        save(&mut net, 2, "a", b"C1", one);
        save(&mut net, 0, "a", b"C1", two);
        net.connect(1, 2);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        let chunk = seal_chunk(&write_key(1).chunk_keys(), b"A2").unwrap();
        let held = Some(chunk.cipher_hash);
        net.gate.rules.push((3, 1, MessageType::ChunkReply, held));
        save(&mut net, 3, "a", b"A2", 9);
        net.connect(1, 3);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        net.connect(1, 0);
        net.advance(LOCAL_RETRY.saturating_mul(4));
        let f = at(&net, "a");
        assert_eq!((f.heads.len(), f.not_here.len()), (3, 1));
        let files = all(&net);
        assert!(files.contains(&("a".into(), b"A1".to_vec())), "{files:?}");
        assert!(files.iter().any(|(_, bytes)| bytes == b"C1"), "{files:?}");
        assert!(!f.held_up);
    }
}
