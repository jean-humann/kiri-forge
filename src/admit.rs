//! How many builds run at once in one engine.
//!
//! Each native build holds a slot from the moment its Dockerfile is read
//! until it ends; past the cap a build waits in line, and a build waiting
//! is still cancelled at once (its client gone). Every build is bounded on
//! its own (the conversion's budgets, the stage pool); the cap bounds how
//! many of those bounds the engine carries at the same time.

use std::sync::{Condvar, Mutex};
use std::time::Duration;

use crate::ports::Cancel;

/// Native builds running at once, by default: the CPU count, at least 2
/// and at most 8.
pub fn default_cap() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, 8)
}

/// A cap on builds running at once.
#[derive(Debug)]
pub struct Slots {
    cap: usize,
    taken: Mutex<usize>,
    freed: Condvar,
}

/// A slot held; given back when dropped.
#[derive(Debug)]
pub struct Slot<'a>(&'a Slots);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut n = self.0.taken.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        self.0.freed.notify_one();
    }
}

impl Slots {
    pub const fn new(cap: usize) -> Slots {
        Slots { cap: if cap == 0 { 1 } else { cap }, taken: Mutex::new(0), freed: Condvar::new() }
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Builds holding a slot now.
    pub fn running(&self) -> usize {
        *self.taken.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A slot, waiting for one while all are taken (`waiting` is called
    /// once, before the first wait, with how many are running). A cancel
    /// while waiting ends the wait with Go's `context canceled`.
    pub fn take(&self, cancel: &Cancel, waiting: &mut dyn FnMut(usize)) -> Result<Slot<'_>, String> {
        let mut n = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        let mut told = false;
        while *n >= self.cap {
            if cancel.is_cancelled() {
                return Err(crate::dockerfile::limits::CANCELED.into());
            }
            if !told {
                told = true;
                waiting(*n);
            }
            n = self.freed.wait_timeout(n, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
        }
        if cancel.is_cancelled() {
            return Err(crate::dockerfile::limits::CANCELED.into());
        }
        *n += 1;
        Ok(Slot(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn past_the_cap_a_build_waits_and_its_cancel_ends_the_wait() {
        let slots = Arc::new(Slots::new(2));
        let c = Cancel::default();
        let a = slots.take(&c, &mut |_| panic!("no wait for the first")).unwrap();
        let _b = slots.take(&c, &mut |_| panic!("no wait for the second")).unwrap();
        assert_eq!(slots.running(), 2);
        // a third waits until one is given back
        let s2 = Arc::clone(&slots);
        let t = std::thread::spawn(move || {
            let mut waited = None;
            let got = s2.take(&Cancel::default(), &mut |n| waited = Some(n)).map(drop);
            (got, waited)
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(!t.is_finished(), "the third did not wait");
        drop(a);
        let (got, waited) = t.join().unwrap();
        assert!(got.is_ok());
        assert_eq!(waited, Some(2));
        // a cancelled waiter ends at once
        let _c2 = slots.take(&c, &mut |_| {}).unwrap();
        let cancel = Cancel::default();
        let c3 = cancel.clone();
        let s3 = Arc::clone(&slots);
        let began = Instant::now();
        let t = std::thread::spawn(move || s3.take(&c3, &mut |_| {}).map(drop));
        std::thread::sleep(Duration::from_millis(50));
        cancel.cancel();
        assert_eq!(t.join().unwrap().unwrap_err(), "context canceled");
        assert!(began.elapsed() < Duration::from_secs(2));
    }
}
