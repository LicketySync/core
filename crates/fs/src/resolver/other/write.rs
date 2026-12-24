// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The writer's calls where there is no resolver: none can be made, since no
//! [`Dir`] exists.

use std::fs::File;
use std::io::{Error, ErrorKind};

use super::super::{Create, Entry, NewFile, Onto, ResolveError, Time};
use super::Dir;
use crate::name::Name;

fn unsupported() -> ResolveError {
    ResolveError::Io(Error::from(ErrorKind::Unsupported))
}

pub(crate) fn write_at(_file: &File, _bytes: &[u8], _offset: u64) -> Result<(), ResolveError> {
    Err(unsupported())
}

/// No file has a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Group;

pub(crate) fn describe(
    _: &File,
    _mode: Option<u32>,
    _default: u32,
    _: &Group,
    _: Time,
) -> Result<(), ResolveError> {
    Err(unsupported())
}

pub(crate) fn sync_file(_file: &File) -> Result<(), ResolveError> {
    Err(unsupported())
}

impl Dir {
    pub(crate) fn look(&self, _name: &Name) -> Result<Option<(Entry, Group)>, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn group_for_new(&self) -> Result<Group, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn create_file(&self, _name: &Name) -> Result<NewFile, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn child(&self, _name: &Name, _create: Create) -> Result<Self, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn make_dir(
        &self,
        _name: &Name,
        _mode: Option<u32>,
        _group: &Group,
    ) -> Result<(), ResolveError> {
        match self.0 {}
    }

    pub(crate) fn change_dir_mode(
        &self,
        _name: &Name,
        _expect: &Entry,
        _mode: u32,
    ) -> Result<Self, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn move_new(
        &self,
        _name: &Name,
        _to: &Self,
        _to_name: &Name,
        _onto: Onto,
    ) -> Result<(), ResolveError> {
        match self.0 {}
    }

    pub(crate) fn refuse_nested(&self, _name: &Name) -> Result<(), ResolveError> {
        match self.0 {}
    }

    pub(crate) fn is_ours(&self, _name: &Name) -> Result<bool, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn remove_file(&self, _name: &Name) -> Result<(), ResolveError> {
        match self.0 {}
    }

    pub(crate) fn is_empty(&self, _name: &Name) -> Result<bool, ResolveError> {
        match self.0 {}
    }

    pub(crate) fn remove_dir(&self, _name: &Name) -> Result<(), ResolveError> {
        match self.0 {}
    }

    pub(crate) fn sync(&self) -> Result<(), ResolveError> {
        match self.0 {}
    }
}
