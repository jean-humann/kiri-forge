//! A step's environment the way BuildKit's LLB state keeps it
//! (`llb.EnvList`): setting a key again moves it to the end. That is why a
//! RUN's environment can be ordered differently from the image's `Env`,
//! where ENV replaces a key in place.

use std::sync::{Arc, Mutex};

use crate::dockerfile::shell::EnvGetter;

/// Every change made to an environment, in order: a key set, or deleted
/// (None). Shared by the list and every snapshot of it.
type Log = Arc<Mutex<Vec<(String, Option<String>)>>>;

#[derive(Default)]
pub struct EnvList {
    /// Shared with clones until one of them changes: a clone made to look
    /// a name up (every instruction expands its words against one) costs
    /// nothing, where a copy of n entries per instruction is n squared.
    items: Arc<Vec<(String, String)>>,
    /// What [`EnvList::snapshot`] points into, started by the first
    /// snapshot from the items then. A clone starts none (most clones are
    /// only looked up in), so two lists never write into one.
    log: Option<Log>,
    /// The bytes of the entries (`KEY=value`, each with its `=`).
    bytes: usize,
}

impl Clone for EnvList {
    fn clone(&self) -> EnvList {
        EnvList { items: Arc::clone(&self.items), log: None, bytes: self.bytes }
    }
}

impl PartialEq for EnvList {
    fn eq(&self, other: &EnvList) -> bool {
        self.items == other.items
    }
}

impl Eq for EnvList {}

impl std::fmt::Debug for EnvList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvList").field("items", &self.items).finish()
    }
}

impl EnvList {
    /// The items to change, copied first if a clone still shares them:
    /// the copy counts against the conversion's total
    /// ([`crate::dockerfile::limits`]), checked at the next instruction.
    fn items_mut(&mut self) -> &mut Vec<(String, String)> {
        if Arc::strong_count(&self.items) > 1 {
            let _ = crate::dockerfile::limits::charge(self.bytes);
        }
        Arc::make_mut(&mut self.items)
    }

    fn drop_key(&mut self, key: &str) {
        let mut gone = 0;
        self.items_mut().retain(|(k, v)| {
            let keep = k != key;
            if !keep {
                gone += k.len() + v.len() + 1;
            }
            keep
        });
        self.bytes -= gone;
    }

    /// The size of the environment: its entries' bytes as `KEY=value`.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn add_or_replace(&mut self, key: &str, value: &str) {
        self.drop_key(key);
        self.bytes += key.len() + value.len() + 1;
        let items = Arc::make_mut(&mut self.items);
        items.push((key.to_string(), value.to_string()));
        if let Some(log) = &self.log {
            log.lock().unwrap_or_else(|e| e.into_inner()).push((key.to_string(), Some(value.to_string())));
        }
    }

    pub fn delete(&mut self, key: &str) {
        self.drop_key(key);
        if let Some(log) = &self.log {
            log.lock().unwrap_or_else(|e| e.into_inner()).push((key.to_string(), None));
        }
    }

    /// The environment as it is now, kept as a point in the list's history
    /// rather than a copy: every step of a stage keeps one, and copies of
    /// an environment n entries long for n steps grow as n squared.
    pub fn snapshot(&mut self) -> EnvSnap {
        let items = &*self.items;
        let log = self.log.get_or_insert_with(|| Arc::new(Mutex::new(items.iter().map(|(k, v)| (k.clone(), Some(v.clone()))).collect())));
        let len = log.lock().unwrap_or_else(|e| e.into_inner()).len();
        EnvSnap { log: Some(Arc::clone(log)), len }
    }

    pub fn value(&self, key: &str) -> Option<&str> {
        self.items.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn to_array(&self) -> Vec<String> {
        self.items.iter().map(|(k, v)| format!("{k}={v}")).collect()
    }

    pub fn key_list(&self) -> Vec<String> {
        self.items.iter().map(|(k, _)| k.clone()).collect()
    }
}

/// An environment at one point of an [`EnvList`]'s history.
#[derive(Clone, Default)]
pub struct EnvSnap {
    log: Option<Log>,
    len: usize,
}

impl EnvSnap {
    /// `KEY=value` in the list's order: a key set again moved to the end, a
    /// deleted one gone (the history replayed up to this point).
    pub fn to_vec(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.each(|k, v| out.push(format!("{k}={v}")));
        out
    }

    /// Each entry, key and value, in the list's order: the history up to
    /// this point read from its end, the last change of each key kept.
    pub fn each(&self, mut f: impl FnMut(&str, &str)) {
        let Some(log) = &self.log else { return };
        let log = log.lock().unwrap_or_else(|e| e.into_inner());
        let log = &log[..self.len.min(log.len())];
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut kept: Vec<(&str, &str)> = Vec::new();
        for (k, v) in log.iter().rev() {
            if seen.insert(k.as_str())
                && let Some(v) = v
            {
                kept.push((k.as_str(), v.as_str()));
            }
        }
        for (k, v) in kept.into_iter().rev() {
            f(k, v);
        }
    }

    /// Whether both are points of one history (shared, not copied).
    pub fn shares_history(&self, other: &EnvSnap) -> bool {
        match (&self.log, &other.log) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

impl PartialEq for EnvSnap {
    fn eq(&self, other: &EnvSnap) -> bool {
        self.to_vec() == other.to_vec()
    }
}

impl Eq for EnvSnap {}

impl std::fmt::Debug for EnvSnap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.to_vec()).finish()
    }
}

impl EnvGetter for EnvList {
    fn get(&self, key: &str) -> Option<&str> {
        self.value(key)
    }

    fn keys(&self) -> Vec<&str> {
        self.items.iter().map(|(k, _)| k.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setting_again_moves_to_the_end() {
        let mut e = EnvList::default();
        e.add_or_replace("PATH", "/bin");
        e.add_or_replace("A", "1");
        e.add_or_replace("PATH", "/x");
        assert_eq!(e.to_array(), vec!["A=1", "PATH=/x"]);
        assert_eq!(e.value("PATH"), Some("/x"));
        e.delete("A");
        assert_eq!(e.key_list(), vec!["PATH"]);
    }

    /// A snapshot replays to what to_array said at that point, whatever
    /// came after it, and a clone's changes never reach the original's.
    #[test]
    fn a_snapshot_is_the_list_as_it_was() {
        let mut e = EnvList::default();
        e.add_or_replace("PATH", "/bin");
        e.add_or_replace("A", "1");
        let s1 = e.snapshot();
        e.add_or_replace("PATH", "/x");
        e.delete("A");
        e.add_or_replace("A", "2");
        let s2 = e.snapshot();
        assert_eq!(s1.to_vec(), vec!["PATH=/bin", "A=1"]);
        assert_eq!(s2.to_vec(), e.to_array());
        assert_eq!(s2.to_vec(), vec!["PATH=/x", "A=2"]);
        let mut c = e.clone();
        c.add_or_replace("B", "3");
        assert_eq!(e.snapshot().to_vec(), vec!["PATH=/x", "A=2"]);
        assert_eq!(c.snapshot().to_vec(), vec!["PATH=/x", "A=2", "B=3"]);
        assert!(s1.shares_history(&s2) && !c.snapshot().shares_history(&s2));
        assert_eq!(EnvSnap::default().to_vec(), Vec::<String>::new());
    }
}
