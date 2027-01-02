// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How things stand: the status, devices, waiting files and issues
//! (`spec/local-api.md` sections 7.1, 7.4 and 7.5).

use std::collections::BTreeMap;

use licketysync_api::folders::{Folder, FolderRef, Tier};
use licketysync_api::issues::{
    Action, Issue, IssueCode, IssueId, Issues, LargeChange, PutBackCounts,
    RunAction as RunActionRequest, TakenFiles,
};
use licketysync_api::limits::FIRST_ENTRIES;
use licketysync_api::peers::{
    AskPath, Connection, FolderPeer, PathStatus, Peer, PeerName, Reason, WaitingFiles,
};
use licketysync_api::route::{
    GetFolder, GetPathStatus, GetService, GetSettings, ListFolderPeers, ListIssues, ListPeers,
    ListTaken, ListWaiting, Query, RunAction, RunChecks,
};
use licketysync_api::service::{KeyStoreState, UpdateState};
use licketysync_api::settings::{SettingId, SettingLevel, Settings};
use licketysync_api::texts::{
    DISMISSED_NOTE, FOLDERS_NOT_CHECKED, PUT_BACK_ANYWAY, PUT_BACK_ANYWAY_NOTE, PUTTING_BACK,
    keep_note,
};
use licketysync_api::{Empty, Page, body};
use serde_json::{Value, json};

use crate::app::App;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;
use crate::firewall::Firewall;
use crate::text::{ago, count, size, until};

impl<D: Dial, C: Console> App<D, C> {
    /// `status`.
    pub(crate) async fn status(&mut self) -> Result<(), Failure> {
        let service = self.client.call::<GetService>(&[], &()).await?;
        let settings = self.client.call::<GetSettings>(&[], &()).await?;
        let (folders, all_folders) = self.folders().await?;
        // To say how many there are, one is enough.
        let top = (!self.json).then_some(1);
        let (issues, all_issues) = self.list_issues(top).await?;
        let issues = issues.open();
        if self.json {
            let service: Value = body::read(&service.raw).unwrap_or_default();
            let whole = json!({
                "service": service,
                "settings_file": settings_file(&settings.raw),
                "folders": all_folders.get("items"),
                "issues": all_issues.get("items"),
            });
            return self.print_value(&whole);
        }
        let info = service.value;
        self.say(&format!(
            "LicketySync {} runs on this device, \"{}\".",
            info.version, info.device_name
        ))?;
        if info.stand_in == Some(true) {
            self.say("Its folders and devices are made up, to try LicketySync out.")?;
        }
        if let Some(update) = info.update {
            self.say(update.label())?;
            if update == UpdateState::Ready {
                self.say("Run \"licketysync restart\" for that.")?;
            }
        }
        if !info.setup_answered {
            self.say("It still needs to know how it may connect: run \"licketysync setup\".")?;
        }
        if info.key_store != KeyStoreState::Open {
            let command = if info.key_store == KeyStoreState::Missing {
                "key passphrase"
            } else {
                "unlock"
            };
            let state = info.key_store.label();
            self.say(&format!("{state}. Run \"licketysync {command}\"."))?;
        }
        if let Some(file) = settings
            .value
            .file
            .as_ref()
            .filter(|f| !f.managed && f.problem.is_none())
        {
            self.show_place(file)?;
        }
        self.look_at_file(&settings.value)?;
        self.say("")?;
        self.show_folders(&folders)?;
        if issues != 0 {
            self.say("")?;
            self.say(&format!(
                "There {} {}: run \"licketysync issues\".",
                if issues == 1 { "is" } else { "are" },
                count(issues, "issue", "issues")
            ))?;
        }
        Ok(())
    }

    /// `peers`.
    pub(crate) async fn peers(&mut self) -> Result<(), Failure> {
        let next = |page: &Page<Peer>| page.next;
        let list = self.client.list::<ListPeers>(&[], Query::default(), next);
        let (pages, whole) = list.await?;
        if self.json {
            return self.print_value(&whole);
        }
        let (folders, _) = self.folders().await?;
        let now = self.console.now();
        let mut rows = vec![
            ["DEVICE", "CONNECTED", "FOLDERS"]
                .map(str::to_owned)
                .to_vec(),
        ];
        for peer in pages.into_iter().flat_map(|page| page.items) {
            let shared: Vec<&str> = folders
                .iter()
                .filter(|folder| peer.folders.contains(&folder.r#ref))
                .map(|folder| folder.name.as_str())
                .collect();
            rows.push(vec![
                device(peer.name.as_ref(), &peer.device),
                connected(peer.connected, peer.via, peer.last_seen, now),
                shared.join(", "),
            ]);
        }
        self.show_devices(&rows)
    }

    /// `peers FOLDER`.
    pub(crate) async fn folder_peers(&mut self, named: &str) -> Result<(), Failure> {
        let number = self.folder(named).await?.r#ref.to_string();
        let next = |page: &Page<FolderPeer>| page.next;
        let parts = [number.as_str()];
        let list = self
            .client
            .list::<ListFolderPeers>(&parts, Query::default(), next);
        let (pages, whole) = list.await?;
        if self.json {
            return self.print_value(&whole);
        }
        let now = self.console.now();
        let heading = [
            "DEVICE",
            "CONNECTED",
            "ITS KEY",
            "STILL NEEDS",
            "FROM IT",
            "TO IT",
            "DISK FREE",
        ];
        let mut rows = vec![heading.map(str::to_owned).to_vec()];
        for peer in pages.into_iter().flat_map(|page| page.items) {
            let known = |bytes: Option<u64>| bytes.map_or_else(|| "not known".to_owned(), size);
            let mut state = connected(peer.connected, peer.via, peer.last_seen, now);
            if peer.paused {
                state.push_str(", paused there");
            }
            rows.push(vec![
                device(peer.name.as_ref(), &peer.device),
                state,
                peer.tier
                    .map_or("not known", |tier| tier.label())
                    .to_owned(),
                known(peer.bytes_needed),
                format!("{}/s", size(peer.rate_down)),
                format!("{}/s", size(peer.rate_up)),
                known(peer.free_disk),
            ]);
        }
        self.show_devices(&rows)
    }

    fn show_devices(&mut self, rows: &[Vec<String>]) -> Result<(), Failure> {
        if rows.len() == 1 {
            return self.say(
                "No other device was seen yet. To share a folder, run \"licketysync key show \
                 FOLDER --tier read\" and give the key to the other device.",
            );
        }
        self.show_table(rows)
    }

    /// `waiting`: the first files, or all of them.
    pub(crate) async fn waiting(
        &mut self,
        named: &str,
        issue: Option<IssueId>,
        all: bool,
    ) -> Result<(), Failure> {
        let number = self.folder(named).await?.r#ref.to_string();
        let query = Query {
            issue,
            top: (!all && !self.json).then_some(FIRST_ENTRIES),
            ..Query::default()
        };
        let next = |page: &WaitingFiles| page.next;
        let parts = [number.as_str()];
        let list = self.client.list::<ListWaiting>(&parts, query, next);
        let (pages, whole) = list.await?;
        if self.json {
            return self.print_value(&whole);
        }
        let now = self.console.now();
        let mut empty = true;
        let (mut shown, mut files) = (0, 0);
        for page in pages {
            shown += page.items.len() as u64;
            files = page.count;
            for total in page.totals.unwrap_or_default() {
                empty = false;
                self.say(&format!(
                    "{}, {}: {}",
                    count(total.files, "file", "files"),
                    size(total.bytes),
                    total.reason.label()
                ))?;
            }
            for file in page.items {
                empty = false;
                self.show_file(&file, now)?;
            }
        }
        if !all && shown != 0 && files > shown {
            let more = count(files - shown, "more file waits", "more files wait");
            self.say(&format!("{more}. Add --all to list every one."))?;
        }
        if empty {
            self.say(if issue.is_some() {
                "No files wait because of this issue."
            } else {
                "Everything is in sync."
            })?;
        }
        Ok(())
    }

    /// `waiting FOLDER PATH`.
    pub(crate) async fn path_status(&mut self, named: &str, path: &str) -> Result<(), Failure> {
        let number = self.folder(named).await?.r#ref.to_string();
        let request = AskPath {
            path: path.to_owned(),
        };
        let answer = self
            .client
            .call::<GetPathStatus>(&[&number], &request)
            .await?;
        if self.json {
            return self.print_json(&answer.raw);
        }
        let now = self.console.now();
        self.show_file(&answer.value, now)
    }

    /// A file, and beneath it why it waits.
    fn show_file(&mut self, file: &PathStatus, now: u64) -> Result<(), Failure> {
        self.say(
            file.path
                .as_deref()
                .unwrap_or("(a file whose name this device cannot read)"),
        )?;
        let Some(reason) = file.reason else {
            return self.say("  In sync.");
        };
        let mut why = reason.label().to_owned();
        if let Some(by) = file.by.filter(|_| reason == Reason::Held) {
            why = format!("{why}: {}", by.label());
        }
        let mut more = Vec::new();
        if !file.peers.is_empty() {
            let names: Vec<String> = file.peers.iter().map(peer_name).collect();
            more.push(names.join(", "));
        }
        if let Some(place) = file.place {
            more.push(format!("number {place} in the queue"));
        }
        if let Some(rate) = file.rate {
            more.push(format!("{}/s", size(rate)));
        }
        if let Some(at) = file.retry_at {
            more.push(format!("next try {}", until(now, at)));
        }
        if let Some(issue) = file.issue {
            more.push(format!("issue {issue}"));
        }
        if !more.is_empty() {
            why = format!("{why} ({})", more.join("; "));
        }
        self.say(&format!("  {why}"))
    }

    /// The issues, all of them or the first `top`, and the list as it came.
    async fn list_issues(&self, top: Option<usize>) -> Result<(Issues, Value), Failure> {
        let next = |page: &Issues| page.next;
        let query = Query {
            top,
            ..Query::default()
        };
        let (pages, whole) = self.client.list::<ListIssues>(&[], query, next).await?;
        let last = pages.last();
        Ok((
            Issues {
                count: last.map_or(0, |page| page.count),
                dismissed: last.and_then(|page| page.dismissed),
                next: None,
                items: pages.into_iter().flat_map(|page| page.items).collect(),
            },
            whole,
        ))
    }

    /// `issues`: the first ones, or all of them; whether it listed any, and how
    /// many there are that the person has not dismissed.
    pub(crate) async fn issues(&mut self, all: bool) -> Result<(bool, u64), Failure> {
        let top = (!all && !self.json).then_some(FIRST_ENTRIES);
        let (list, whole) = self.list_issues(top).await?;
        let (open, in_all, issues) = (list.open(), list.count, list.items);
        if self.json {
            self.print_value(&whole)?;
            return Ok((!issues.is_empty(), open));
        }
        if issues.is_empty() {
            self.say("No issues found.")?;
            return Ok((false, open));
        }
        let (folders, _) = self.folders().await?;
        let now = self.console.now();
        let mut kept = BTreeMap::new();
        for (i, issue) in issues.iter().enumerate() {
            if i > 0 {
                self.say("")?;
            }
            self.show_issue(issue, &folders, now)?;
            if let Some(folder) = issue
                .r#ref
                .filter(|_| issue.actions.contains(&Action::Keep))
            {
                let days = if let Some(days) = kept.get(&folder) {
                    *days
                } else {
                    let number = folder.to_string();
                    let detail = self.client.call::<GetFolder>(&[&number], &()).await?.value;
                    let days = detail.archive_days.map(|days| days.value);
                    kept.insert(folder, days);
                    days
                };
                self.say(&format!("  {}", keep_note(days)))?;
            }
        }
        let more = in_all.saturating_sub(issues.len() as u64);
        if !all && more != 0 {
            self.say("")?;
            self.say(&format!(
                "{}. \"licketysync issues --all\" lists every one.",
                count(more, "more issue", "more issues")
            ))?;
        }
        Ok((true, open))
    }

    fn show_issue(&mut self, issue: &Issue, folders: &[Folder], now: u64) -> Result<(), Failure> {
        self.say(&format!("Issue {}: {}", issue.id, issue.message))?;
        self.say(&format!("  What to do: {}", issue.fix))?;
        if let Some(folder) = issue.r#ref {
            self.say(&format!("  Folder: {}", folder_name(folder, folders)))?;
        }
        if let Some(path) = &issue.path {
            self.say(&format!("  File: {path}"))?;
        }
        if let Some(peer) = &issue.peer {
            self.say(&format!("  Device: {}", peer_name(peer)))?;
        }
        // Large changes are listed one by one.
        if issue.code != IssueCode::ManyFilesChanged {
            let times = count(issue.count, "time", "times");
            self.say(&format!(
                "  Seen: {times}, last {}",
                ago(now, issue.last_seen)
            ))?;
        }
        for version in issue.versions.iter().flatten() {
            self.say(&format!(
                "  Version {}: from {}, {}, changed {}",
                version.number,
                peer_name(&version.device),
                size(version.size),
                ago(now, version.time)
            ))?;
        }
        // A sealed folder has no paths to list.
        let folder = folders.iter().find(|f| Some(f.r#ref) == issue.r#ref);
        let sealed = folder.is_some_and(|folder| folder.tier == Tier::Sealed);
        for change in issue.changes.iter().flatten() {
            self.show_change(issue.id, change, sealed, now)?;
        }
        if let Some(older) = issue.older_changes(sealed) {
            self.say(&format!("  {older}"))?;
        }
        if issue.dismissed == Some(true) {
            self.say(&format!("  {DISMISSED_NOTE}"))?;
        }
        // An action this version does not know cannot be asked for.
        for action in issue
            .actions
            .iter()
            .filter(|action| **action != Action::Other)
        {
            let newest = issue.changes.iter().flatten().map(|change| change.number);
            let with = match (action, newest.max()) {
                (Action::Keep, _) => " --versions NUMBER".to_owned(),
                // One that comes after this list was not seen.
                (Action::Dismiss, Some(newest)) => format!(" --change {newest}"),
                _ => String::new(),
            };
            self.say(&format!(
                "  {}: licketysync issues run {} {action}{with}",
                action.label(),
                issue.id
            ))?;
        }
        Ok(())
    }

    /// A large change, and what can be done about it.
    fn show_change(
        &mut self,
        issue: IssueId,
        change: &LargeChange,
        sealed: bool,
        now: u64,
    ) -> Result<(), Failure> {
        let number = change.number;
        self.say(&format!(
            "  Large change {number}: {} {}",
            change.message(),
            change.when(&ago(now, change.began))
        ))?;
        self.say(&format!("    {}", change.keeps(now)))?;
        if let Some(words) = change.put_back.as_ref().map(PutBackCounts::words)
            && !words.is_empty()
        {
            self.say(&format!("    {words}"))?;
        }
        if !sealed {
            self.say(&format!(
                "    Show the files: licketysync issues files {issue} --change {number}"
            ))?;
        }
        let left = change.put_back.as_ref();
        let left = left.is_some_and(|counts| counts.changed_since != 0);
        for action in &change.actions {
            if *action == Action::Other {
                continue;
            }
            self.say(&format!(
                "    {}: licketysync issues run {issue} {action} --change {number}",
                action.label()
            ))?;
            if *action == Action::PutBack && left {
                self.say(&format!("    {PUT_BACK_ANYWAY_NOTE}"))?;
                self.say(&format!(
                    "    {PUT_BACK_ANYWAY}: licketysync issues run {issue} {action} --change \
                     {number} --anyway"
                ))?;
            }
        }
        Ok(())
    }

    /// `issues files`: the first files that a large change took, or all.
    pub(crate) async fn taken_files(
        &mut self,
        issue: IssueId,
        change: u64,
        all: bool,
    ) -> Result<(), Failure> {
        let query = Query {
            change: Some(change),
            top: (!all && !self.json).then_some(FIRST_ENTRIES),
            ..Query::default()
        };
        let number = issue.to_string();
        let next = |page: &TakenFiles| page.next;
        let parts = [number.as_str()];
        let list = self.client.list::<ListTaken>(&parts, query, next);
        let (pages, whole) = list.await?;
        if self.json {
            return self.print_value(&whole);
        }
        let now = self.console.now();
        let in_all = pages.last().map_or(0, |page| page.count);
        let mut shown = 0;
        for file in pages.into_iter().flat_map(|page| page.items) {
            shown += 1;
            self.say(&file.path)?;
            let what = file.what();
            let state = file.put_back.map(|state| format!(". {}", state.label()));
            self.say(&format!(
                "  {what}. Before: {}, saved {}{}",
                size(file.size),
                ago(now, file.time),
                state.unwrap_or_default()
            ))?;
        }
        if !all && in_all > shown {
            let more = count(in_all - shown, "more file", "more files");
            self.say(&format!("{more}. Add --all to list every one."))?;
        }
        Ok(())
    }

    /// `issues run`.
    pub(crate) async fn issues_run(
        &mut self,
        id: IssueId,
        action: Action,
        request: &RunActionRequest,
    ) -> Result<(), Failure> {
        let make = |confirm| RunActionRequest {
            confirm,
            ..request.clone()
        };
        let number = id.to_string();
        let parts = [number.as_str(), action.as_str()];
        let answer = self.confirmed::<RunAction>(&parts, make).await?;
        if action == Action::Retry {
            let (issues, _) = self.list_issues(None).await?;
            if issues.items.iter().any(|issue| issue.id == id) {
                self.finish(&answer, "Tried again, but the issue is still there.")?;
                return Err(Failure::Found);
            }
        }
        self.finish(
            &answer,
            if action == Action::PutBack {
                PUTTING_BACK
            } else {
                "Done."
            },
        )
    }

    /// What there is to know of the settings file: who keeps it, what was
    /// changed in it, and that it is not used.
    fn look_at_file(&mut self, settings: &Settings) -> Result<(), Failure> {
        let Some(file) = &settings.file else {
            return Ok(());
        };
        if file.managed {
            self.show_place(file)?;
        }
        let wrong = self.show_settings_file(settings)?;
        if !wrong && !file.changed.is_empty() {
            self.say("Once you have seen that, run \"licketysync settings reload\".")?;
        }
        Ok(())
    }

    /// What to do about the firewall that runs, if other devices are to find
    /// this one. No issue: it may let them in already, which it does not tell.
    fn look_at_firewall(&mut self, firewall: Option<Firewall>) -> Result<(), Failure> {
        let Some(firewall) = firewall else {
            return Ok(());
        };
        self.say(&format!(
            "This computer has a firewall, {}. If your other devices do not find this one, let \
             them in with this command. It opens LicketySync's ports to everyone who can reach this \
             computer, on every network it joins, and for every program here. Only devices with a \
             folder's key can sync it:",
            firewall.name()
        ))?;
        self.say(&format!("  {}", firewall.command()))?;
        self.say("")
    }

    /// `doctor`, with the firewall that runs on this computer.
    pub(crate) async fn doctor(&mut self, firewall: Option<Firewall>) -> Result<(), Failure> {
        self.client.call::<RunChecks>(&[], &Empty {}).await?;
        let settings = self.client.call::<GetSettings>(&[], &()).await?;
        // Nothing listens for others while finding them is off.
        let lan = settings.value.connectivity.iter().any(|setting| {
            setting.id == SettingId::LanDiscovery && setting.effective != SettingLevel::Off
        });
        let firewall = firewall.filter(|_| lan);
        let wrong = settings.value.file_problem().is_some();
        if self.json {
            let (issues, mut whole) = self.list_issues(None).await?;
            if let Some(whole) = whole.as_object_mut() {
                whole.insert("settings_file".to_owned(), settings_file(&settings.raw));
                let firewall = firewall.map(
                    |firewall| json!({ "name": firewall.name(), "command": firewall.command() }),
                );
                whole.insert("firewall".to_owned(), json!(firewall));
                whole.insert("folders_checked".to_owned(), json!(false));
            }
            self.print_value(&whole)?;
            return found(wrong || issues.open() != 0);
        }
        self.look_at_firewall(firewall)?;
        self.look_at_file(&settings.value)?;
        if wrong {
            self.say("")?;
        }
        let (listed, open) = self.issues(false).await?;
        if listed {
            self.say("")?;
        }
        self.say(FOLDERS_NOT_CHECKED)?;
        found(wrong || open != 0)
    }
}

fn found(anything: bool) -> Result<(), Failure> {
    if anything {
        Err(Failure::Found)
    } else {
        Ok(())
    }
}

/// What the settings, as they came, say of their file.
fn settings_file(settings: &[u8]) -> Value {
    let settings: Value = body::read(settings).unwrap_or_default();
    settings.get("file").cloned().unwrap_or_default()
}

/// A device's name, as it calls itself, or else its ID.
fn device(name: Option<&String>, id: &str) -> String {
    name.map_or_else(|| id.to_owned(), Clone::clone)
}

fn peer_name(peer: &PeerName) -> String {
    device(peer.name.as_ref(), &peer.device)
}

fn folder_name(folder: FolderRef, folders: &[Folder]) -> String {
    let found = folders.iter().find(|f| f.r#ref == folder);
    found.map_or_else(|| folder.to_string(), |f| f.name.clone())
}

fn connected(yes: bool, via: Option<Connection>, last_seen: Option<u64>, now: u64) -> String {
    match (yes, via, last_seen) {
        (true, Some(via), _) => via.label().to_owned(),
        (true, None, _) => "Yes".to_owned(),
        (false, _, Some(seen)) => format!("No, last seen {}", ago(now, seen)),
        (false, ..) => "No".to_owned(),
    }
}
