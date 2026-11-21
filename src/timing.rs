//! Where a build's time goes, stage by stage: the walk of the context, the
//! stat index, hashing, the copy, the layer's tar and digest, the transfer
//! to the guest, the layer's record.
//!
//! The recorder belongs to the thread that runs the build: [`start`] turns
//! it on, every [`span`] and [`add`] on that thread adds to it, [`take`]
//! hands back what was gathered and turns it off. A store or runner the
//! build calls into adds its own stages the same way, on the same thread,
//! with no handle passed through the plug-in points. With the recorder
//! off a span costs one thread-local read.

use std::cell::RefCell;
use std::fmt;
use std::time::{Duration, Instant};

thread_local! {
    static STAGES: RefCell<Option<Stages>> = const { RefCell::new(None) };
}

/// The time and the number of items (files, entries, bytes, as the stage
/// counts them) of each stage, in the order stages first appeared.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stages {
    pub stages: Vec<Stage>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stage {
    pub name: &'static str,
    pub time: Duration,
    pub count: u64,
}

impl Stages {
    fn add(&mut self, name: &'static str, time: Duration, count: u64) {
        match self.stages.iter_mut().find(|s| s.name == name) {
            Some(s) => {
                s.time += time;
                s.count += count;
            }
            None => self.stages.push(Stage { name, time, count }),
        }
    }

    pub fn get(&self, name: &str) -> Option<&Stage> {
        self.stages.iter().find(|s| s.name == name)
    }
}

/// `walk=12.3ms(20004) hash=1.0ms(1) ...`: milliseconds, and the count
/// where the stage keeps one.
impl fmt::Display for Stages {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.stages.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            write!(f, "{}={:.1}ms", s.name, s.time.as_secs_f64() * 1e3)?;
            if s.count > 0 {
                write!(f, "({})", s.count)?;
            }
        }
        Ok(())
    }
}

/// Starts recording on this thread, dropping anything recorded before.
pub fn start() {
    STAGES.with(|s| *s.borrow_mut() = Some(Stages::default()));
}

/// What was recorded since [`start`]; recording stops.
pub fn take() -> Option<Stages> {
    STAGES.with(|s| s.borrow_mut().take())
}

/// Adds `time` and `count` to stage `name`, if this thread records.
pub fn add(name: &'static str, time: Duration, count: u64) {
    STAGES.with(|s| {
        if let Some(st) = s.borrow_mut().as_mut() {
            st.add(name, time, count);
        }
    });
}

/// Adds to the count of `name` only.
pub fn count(name: &'static str, n: u64) {
    add(name, Duration::ZERO, n);
}

/// Times stage `name` until the span is dropped.
#[must_use = "the stage ends when the span is dropped"]
pub fn span(name: &'static str) -> Span {
    Span { name, began: Instant::now(), count: 0 }
}

#[derive(Debug)]
pub struct Span {
    name: &'static str,
    began: Instant,
    count: u64,
}

impl Span {
    /// Items the stage handled, reported beside its time.
    pub fn items(&mut self, n: u64) {
        self.count += n;
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        add(self.name, self.began.elapsed(), self.count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stages_add_up_on_the_recording_thread_only() {
        add("walk", Duration::from_millis(5), 1);
        assert!(take().is_none(), "nothing records before start");
        start();
        {
            let mut s = span("walk");
            s.items(10);
        }
        add("walk", Duration::from_millis(2), 5);
        count("hash", 3);
        std::thread::spawn(|| add("walk", Duration::from_secs(9), 1)).join().unwrap();
        let st = take().unwrap();
        let walk = st.get("walk").unwrap();
        assert_eq!(walk.count, 15);
        assert!(walk.time >= Duration::from_millis(2) && walk.time < Duration::from_secs(9));
        assert_eq!(st.get("hash").unwrap().count, 3);
        assert!(st.to_string().starts_with("walk="), "{st}");
        assert!(take().is_none(), "take stops recording");
    }
}
