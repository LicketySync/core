// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How things stand: the status, devices, waiting files and issues
//! (`spec/local-api.md` sections 7.1, 7.4 and 7.5).

use licketysync_api::folders::{Folder, FolderRef};
use licketysync_api::issues::{Action, Issue, IssueId, RunAction as RunActionRequest};
use licketysync_api::peers::{
    AskPath, Connection, FolderPeer, PathStatus, Peer, PeerName, Reason, WaitingFiles,
};
use licketysync_api::route::{
    GetFolder, GetPathStatus, GetService, ListFolderPeers, ListIssues, ListPeers, ListWaiting,
    Query, RunAction, RunChecks,
};
use licketysync_api::service::KeyStoreState;
use licketysync_api::texts::keep_note;
use licketysync_api::{Empty, Page, body};
use serde_json::{Value, json};

use crate::app::App;
use crate::client::Dial;
use crate::console::Console;
use crate::failure::Failure;
use crate::text::{ago, count, size, until};

impl<D: Dial, C: Console> App<D, C> {
    /// `status`.
    pub(crate) async fn status(&mut self) -> Result<(), Failure> {
        let service = self.client.call::<GetService>(&[], &()).await?;
        let (folders, all_folders) = self.folders().await?;
        let (issues, all_issues) = self.all_issues().await?;
        if self.json {
            let service: Value = body::read(&service.raw).unwrap_or_default();
            let whole = json!({
                "service": service,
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
        self.say("")?;
        self.show_folders(&folders)?;
        if !issues.is_empty() {
            self.say("")?;
            self.say(&format!(
                "There {} {}: run \"licketysync issues\".",
                if issues.len() == 1 { "is" } else { "are" },
                count(issues.len() as u64, "issue", "issues")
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

    /// `waiting`.
    pub(crate) async fn waiting(
        &mut self,
        named: &str,
        issue: Option<IssueId>,
    ) -> Result<(), Failure> {
        let number = self.folder(named).await?.r#ref.to_string();
        let query = Query {
            issue,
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
        for page in pages {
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

    async fn all_issues(&self) -> Result<(Vec<Issue>, Value), Failure> {
        let next = |page: &Page<Issue>| page.next;
        let list = self.client.list::<ListIssues>(&[], Query::default(), next);
        let (pages, whole) = list.await?;
        Ok((
            pages.into_iter().flat_map(|page| page.items).collect(),
            whole,
        ))
    }

    /// `issues`; whether there are any.
    pub(crate) async fn issues(&mut self) -> Result<bool, Failure> {
        let (issues, whole) = self.all_issues().await?;
        if self.json {
            self.print_value(&whole)?;
            return Ok(!issues.is_empty());
        }
        if issues.is_empty() {
            self.say("No issues found.")?;
            return Ok(false);
        }
        let (folders, _) = self.folders().await?;
        let now = self.console.now();
        for (i, issue) in issues.iter().enumerate() {
            if i > 0 {
                self.say("")?;
            }
            self.show_issue(issue, &folders, now)?;
            if let Some(folder) = issue
                .r#ref
                .filter(|_| issue.actions.contains(&Action::Keep))
            {
                let number = folder.to_string();
                let detail = self.client.call::<GetFolder>(&[&number], &()).await?.value;
                let days = detail.archive_days.map(|days| days.value);
                self.say(&format!("  {}", keep_note(days)))?;
            }
        }
        Ok(true)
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
        let times = count(issue.count, "time", "times");
        self.say(&format!(
            "  Seen: {times}, last {}",
            ago(now, issue.last_seen)
        ))?;
        for version in issue.versions.iter().flatten() {
            self.say(&format!(
                "  Version {}: from {}, {}, changed {}",
                version.number,
                peer_name(&version.device),
                size(version.size),
                ago(now, version.time)
            ))?;
        }
        // An action this version does not know cannot be asked for.
        for action in issue
            .actions
            .iter()
            .filter(|action| **action != Action::Other)
        {
            let versions = if *action == Action::Keep {
                " --versions NUMBER"
            } else {
                ""
            };
            self.say(&format!(
                "  {}: licketysync issues run {} {action}{versions}",
                action.label(),
                issue.id
            ))?;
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
        self.finish(&answer, "Done.")
    }

    /// `doctor`.
    pub(crate) async fn doctor(&mut self) -> Result<(), Failure> {
        self.client.call::<RunChecks>(&[], &Empty {}).await?;
        if self.issues().await? {
            return Err(Failure::Found);
        }
        Ok(())
    }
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
