use std::time::Duration;

use crate::find::FindError;

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub(crate) fn now() -> Duration {
    use std::sync::LazyLock;
    use std::time::Instant;
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed()
}

/// `wasm32-unknown-unknown` has no clock of its own. The host provides one as
/// the import `secret_filter.now`, in milliseconds.
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub(crate) fn now() -> Duration {
    #[link(wasm_import_module = "secret_filter")]
    unsafe extern "C" {
        safe fn now() -> f64;
    }
    Duration::from_micros((now() * 1000.0) as u64)
}

#[cfg(test)]
thread_local!(pub(crate) static WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

/// Counts bytes that are read once more for each match, so that a test sees when they
/// grow faster than the text. A clock would need a machine that does nothing else.
pub(crate) fn count_work(_bytes: usize) {
    #[cfg(test)]
    WORK.set(WORK.get() + _bytes);
}

pub(crate) struct Deadline(Duration);

impl Deadline {
    pub fn after(limit: Duration) -> Deadline {
        Deadline(now().saturating_add(limit))
    }

    pub fn left(&self) -> Duration {
        self.0.saturating_sub(now())
    }

    pub fn check(&self) -> Result<(), FindError> {
        if now() > self.0 { Err(FindError::TimeLimit) } else { Ok(()) }
    }
}
