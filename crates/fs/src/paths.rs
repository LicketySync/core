// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A map from paths that keeps each name once, however many paths lead through
//! it, so that its memory grows with the names there are and not with how deep
//! they lie (`threat-model.md` TM-22).

#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::collections::HashSet;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// A path in a [`Paths`]. None is given to two paths. That of one taken out leads
/// to no value; if the path is put in again it has the same one where something
/// beneath it stayed, and another if not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Id(u64);

const ROOT: Id = Id(0);

#[derive(Clone, Debug)]
struct Node<T> {
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", test)),
        expect(dead_code, reason = "only Linux's watcher goes back up")
    )]
    above: Id,
    name: Arc<str>,
    inside: BTreeMap<Arc<str>, Id>,
    /// `None`: it is only on the way to others.
    value: Option<T>,
}

/// Values by path, `/`-separated; `""` is the root.
#[derive(Clone, Debug)]
pub(crate) struct Paths<T> {
    /// The root is always there.
    nodes: HashMap<Id, Node<T>>,
    last: u64,
}

impl<T> Default for Paths<T> {
    fn default() -> Self {
        let root = Node {
            above: ROOT,
            name: "".into(),
            inside: BTreeMap::new(),
            value: None,
        };
        Self {
            nodes: HashMap::from([(ROOT, root)]),
            last: ROOT.0,
        }
    }
}

/// The names of `path`, none for the root.
fn names(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|_| !path.is_empty())
}

impl<T> Paths<T> {
    /// The root and each node on the way to `path`, as far as there are any.
    fn way(&self, path: &str) -> impl Iterator<Item = (Id, &Node<T>)> {
        let mut names = names(path);
        let first = self.nodes.get(&ROOT).map(|root| (ROOT, root));
        std::iter::successors(first, move |(_, above)| {
            let id = *above.inside.get(names.next()?)?;
            Some((id, self.nodes.get(&id)?))
        })
    }

    /// The node at `path`, with a value or not.
    fn node(&self, path: &str) -> Option<Id> {
        let (id, _) = self.way(path).nth(names(path).count())?;
        Some(id)
    }

    pub(crate) fn get(&self, path: &str) -> Option<&T> {
        self.nodes.get(&self.node(path)?)?.value.as_ref()
    }

    /// Whether `path` or one above it has a value.
    pub(crate) fn covers(&self, path: &str) -> bool {
        self.way(path).any(|(_, node)| node.value.is_some())
    }

    /// Puts `value` at `path`, in place of the one there.
    pub(crate) fn insert(&mut self, path: &str, value: T) -> Id {
        let mut at = ROOT;
        for name in names(path) {
            let next = Id(self.last.saturating_add(1));
            let Some(above) = self.nodes.get_mut(&at) else {
                break;
            };
            if let Some(there) = above.inside.get(name) {
                at = *there;
                continue;
            }
            let name: Arc<str> = name.into();
            above.inside.insert(Arc::clone(&name), next);
            let node = Node {
                above: at,
                name,
                inside: BTreeMap::new(),
                value: None,
            };
            self.nodes.insert(next, node);
            self.last = next.0;
            at = next;
        }
        if let Some(node) = self.nodes.get_mut(&at) {
            node.value = Some(value);
        }
        at
    }

    /// Every path that has a value, each before what is beneath it, and the names
    /// in a directory in the order of their bytes.
    pub(crate) fn iter(&self) -> Iter<'_, T> {
        Iter {
            paths: self,
            next: vec![(ROOT, 0)],
            text: String::new(),
            deeper: true,
        }
    }
}

/// What only Linux's watcher needs.
#[cfg(any(target_os = "linux", target_os = "android", test))]
impl<T> Paths<T> {
    /// The path `path`, if it has a value.
    pub(crate) fn id(&self, path: &str) -> Option<Id> {
        self.node(path).filter(|id| self.at(*id).is_some())
    }

    pub(crate) fn at(&self, id: Id) -> Option<&T> {
        self.nodes.get(&id)?.value.as_ref()
    }

    pub(crate) fn at_mut(&mut self, id: Id) -> Option<&mut T> {
        self.nodes.get_mut(&id)?.value.as_mut()
    }

    /// Every value, in no order.
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = (Id, &mut T)> {
        let nodes = self.nodes.iter_mut();
        #[cfg(test)]
        let nodes = nodes.inspect(|_| tests::looked());
        nodes.filter_map(|(id, node)| Some((*id, node.value.as_mut()?)))
    }

    /// `ids` in the order of [`Paths::iter`], each with its level (0: the
    /// root), at a cost that grows with them and the names above them alone.
    pub(crate) fn in_order(&self, ids: impl IntoIterator<Item = Id>) -> Vec<(Id, usize)> {
        let mut inside: HashMap<Id, Vec<(&str, Id)>> = HashMap::new();
        let mut on_the_way = HashSet::new();
        let mut asked = HashSet::new();
        for mut id in ids {
            if self.at(id).is_none() {
                continue;
            }
            asked.insert(id);
            while id != ROOT
                && on_the_way.insert(id)
                && let Some(node) = self.nodes.get(&id)
            {
                let beside = inside.entry(node.above).or_default();
                beside.push((&node.name, id));
                id = node.above;
            }
        }
        let mut ordered = Vec::with_capacity(asked.len());
        let mut next = vec![(ROOT, 0)];
        while let Some((id, level)) = next.pop() {
            if asked.contains(&id) {
                ordered.push((id, level));
            }
            let mut inside = inside.remove(&id).unwrap_or_default();
            inside.sort_unstable();
            next.extend(inside.into_iter().rev().map(|(_, id)| (id, level + 1)));
        }
        ordered
    }

    /// The path of `id`.
    pub(crate) fn path(&self, id: Id) -> Option<String> {
        let way = std::iter::successors(self.nodes.get(&id), |node| self.nodes.get(&node.above));
        let mut names: Vec<&str> = way
            .map(|node| &*node.name)
            .take_while(|name| !name.is_empty())
            .collect();
        names.reverse();
        self.nodes.contains_key(&id).then(|| names.join("/"))
    }

    /// Takes the value of `id` out; what is beneath it stays.
    pub(crate) fn remove(&mut self, id: Id) -> Option<T> {
        let value = self.nodes.get_mut(&id)?.value.take();
        self.prune(id);
        value
    }

    /// Takes out `path` and everything beneath it.
    pub(crate) fn take(&mut self, path: &str) -> Vec<(Id, T)> {
        let Some(top) = self.node(path) else {
            return Vec::new();
        };
        let mut taken = Vec::new();
        let mut next = vec![top];
        while let Some(id) = next.pop() {
            let Some(node) = self.nodes.get_mut(&id) else {
                continue;
            };
            taken.extend(node.value.take().map(|value| (id, value)));
            next.extend(std::mem::take(&mut node.inside).into_values());
            if id != top {
                self.nodes.remove(&id);
            }
        }
        self.prune(top);
        taken
    }

    /// Drops the node `id` and those above it that lead to no value any more.
    fn prune(&mut self, mut id: Id) {
        while id != ROOT
            && let Some(node) = self.nodes.get(&id)
            && node.value.is_none()
            && node.inside.is_empty()
        {
            let (above, name) = (node.above, Arc::clone(&node.name));
            self.nodes.remove(&id);
            if let Some(above) = self.nodes.get_mut(&above) {
                above.inside.remove(&name);
            }
            id = above;
        }
    }

    /// As [`Paths::iter`], what is strictly beneath `path`.
    pub(crate) fn beneath(&self, path: &str) -> Iter<'_, T> {
        let mut iter = Iter {
            paths: self,
            next: Vec::new(),
            text: path.to_owned(),
            deeper: true,
        };
        if let Some(id) = self.node(path) {
            iter.enter(id);
        }
        iter
    }

    /// As [`Paths::beneath`], what is directly in the directory `path`.
    pub(crate) fn inside(&self, path: &str) -> Iter<'_, T> {
        Iter {
            deeper: false,
            ..self.beneath(path)
        }
    }
}

/// [`Paths::iter`]. A path is put together only when it is its turn.
#[derive(Debug)]
pub(crate) struct Iter<'a, T> {
    paths: &'a Paths<T>,
    /// What is still to come, last first, each with how much of `text` leads to
    /// the directory it is in.
    next: Vec<(Id, usize)>,
    /// The path of the last.
    text: String,
    /// Whether what is beneath one that came comes too.
    deeper: bool,
}

impl<T> Iter<'_, T> {
    /// What is in `id`, whose path is `text`, comes next.
    fn enter(&mut self, id: Id) {
        if let Some(node) = self.paths.nodes.get(&id) {
            let inside = node.inside.values().rev();
            self.next.extend(inside.map(|id| (*id, self.text.len())));
        }
    }
}

impl<'a, T> Iterator for Iter<'a, T> {
    type Item = (Id, String, &'a T);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((id, above)) = self.next.pop() {
            #[cfg(test)]
            tests::looked();
            let Some(node) = self.paths.nodes.get(&id) else {
                continue;
            };
            self.text.truncate(above);
            if !self.text.is_empty() {
                self.text.push('/');
            }
            self.text.push_str(&node.name);
            if self.deeper {
                self.enter(id);
            }
            if let Some(value) = &node.value {
                return Some((id, self.text.clone(), value));
            }
        }
        None
    }
}

// `cfg(test)` alone, so that cargo-mutants knows the tests for test code.
#[cfg(test)]
pub(crate) mod tests;
