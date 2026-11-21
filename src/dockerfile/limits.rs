//! What converting one Dockerfile may cost in memory, and its cancel.
//!
//! Expanding words can make values far larger than the Dockerfile that
//! asks for them (`ENV A=$A$A` doubles a value per line), and stages copy
//! the environments of the stages they start from. Three bounds keep a
//! conversion's memory in proportion: one expanded word, one stage's
//! environment, and everything a conversion expands or copies in all.
//! Passing one fails the build with an error naming it.
//!
//! The total and the cancel are kept per thread for the conversion running
//! on it ([`scope`]): the expander is reached from many places, none of
//! which need to pass them along. Outside a conversion (the parser's own
//! heredoc scan, tests) only the bound on one word applies.

use std::cell::{Cell, RefCell};

use crate::ports::Cancel;

/// The most bytes one expanded word may hold: the size of the largest
/// Dockerfile a build reads, so any literal text (a heredoc body) fits.
pub const MAX_WORD: usize = crate::build::MAX_DOCKERFILE;

/// The most bytes a stage's environment may hold (its `KEY=value`
/// entries, from the base image, ENV and ARG). A process cannot be started
/// with even an eighth of it on Linux (the kernel's limit on arguments and
/// environment together is a quarter of the stack limit, 2 MiB by default).
pub const MAX_ENV: usize = 16 << 20;

/// The most bytes one conversion may expand words into and copy
/// environments with, in all.
pub const MAX_TOTAL: usize = 256 << 20;

/// The most stages one Dockerfile may have (stages named by FROM, and
/// images or stages named only as a source count too).
pub const MAX_STAGES: usize = 10_000;

/// The most instructions one Dockerfile may hold, ONBUILD triggers that
/// are run included.
pub const MAX_INSTRUCTIONS: usize = 100_000;

/// The longest reading and planning a Dockerfile may take, image lookups
/// included: past it the conversion stops at its next check.
pub const MAX_PLAN_TIME: std::time::Duration = std::time::Duration::from_secs(300);

/// Go's `context.Canceled` text, as a cancelled build reports it.
pub const CANCELED: &str = "context canceled";

thread_local! {
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    static OVER: Cell<bool> = const { Cell::new(false) };
    static CANCEL: RefCell<Option<Cancel>> = const { RefCell::new(None) };
    static DEADLINE: Cell<Option<std::time::Instant>> = const { Cell::new(None) };
}

/// The bounds of one conversion on this thread, until it is dropped; the
/// ones it replaced come back then.
#[derive(Debug)]
pub struct Scope {
    left: Option<usize>,
    over: bool,
    cancel: Option<Cancel>,
    deadline: Option<std::time::Instant>,
}

/// Starts counting a conversion on this thread, with the build's cancel
/// and [`MAX_PLAN_TIME`] from now.
pub fn scope(cancel: Option<Cancel>) -> Scope {
    let deadline = std::time::Instant::now().checked_add(MAX_PLAN_TIME);
    Scope { left: LEFT.replace(Some(MAX_TOTAL)), over: OVER.replace(false), cancel: CANCEL.replace(cancel), deadline: DEADLINE.replace(deadline) }
}

impl Drop for Scope {
    fn drop(&mut self) {
        LEFT.set(self.left);
        OVER.set(self.over);
        CANCEL.set(self.cancel.take());
        DEADLINE.set(self.deadline);
    }
}

/// What is left of the conversion's total, if one is being counted.
pub fn left() -> Option<usize> {
    LEFT.get()
}

/// The error for a conversion past [`MAX_PLAN_TIME`].
pub fn time_message() -> String {
    format!("reading and planning the Dockerfile took too long: more than {} seconds", MAX_PLAN_TIME.as_secs())
}

fn total_message() -> String {
    format!("the Dockerfile expands to too large a text: more than {MAX_TOTAL} bytes of values in all")
}

/// Counts `n` bytes against the conversion's total; past it, the error
/// (and every later [`check`] fails too).
pub fn charge(n: usize) -> Result<(), String> {
    match LEFT.get() {
        None => Ok(()),
        Some(left) if n <= left && !OVER.get() => {
            LEFT.set(Some(left - n));
            Ok(())
        }
        Some(_) => {
            OVER.set(true);
            Err(total_message())
        }
    }
}

/// Whether the build this conversion is for was cancelled (or ran past
/// its time, which ends it the same way).
pub fn cancelled() -> bool {
    CANCEL.with_borrow(|c| c.as_ref().is_some_and(Cancel::is_cancelled)) || past_deadline()
}

fn past_deadline() -> bool {
    DEADLINE.get().is_some_and(|d| std::time::Instant::now() >= d)
}

/// The conversion's state between instructions: cancelled, past its time,
/// or past its total (counted by something that could not fail on the
/// spot).
pub fn check() -> Result<(), String> {
    if past_deadline() {
        return Err(time_message());
    }
    if cancelled() {
        return Err(CANCELED.into());
    }
    if OVER.get() {
        return Err(total_message());
    }
    Ok(())
}

/// The error for a word that grew past [`MAX_WORD`].
pub fn word_message() -> String {
    format!("expanded word is too large: more than {MAX_WORD} bytes")
}

/// Fails once a word being built holds more than [`MAX_WORD`] bytes.
pub fn check_word(len: usize) -> Result<(), String> {
    if len > MAX_WORD { Err(word_message()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_counts_and_gives_back_what_it_replaced() {
        assert!(charge(usize::MAX).is_ok(), "nothing is counted outside a conversion");
        {
            let _s = scope(None);
            charge(MAX_TOTAL - 1).unwrap();
            charge(1).unwrap();
            assert!(charge(1).unwrap_err().contains("too large"));
            assert!(check().is_err());
            {
                let c = Cancel::default();
                let _inner = scope(Some(c.clone()));
                assert!(check().is_ok());
                c.cancel();
                assert_eq!(check().unwrap_err(), CANCELED);
            }
            assert!(check().unwrap_err().contains("too large"));
        }
        assert!(check().is_ok() && charge(usize::MAX).is_ok());
    }
}
