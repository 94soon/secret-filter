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

pub(crate) struct Deadline(Duration);

impl Deadline {
    pub fn after(limit: Duration) -> Deadline {
        Deadline(now().saturating_add(limit))
    }

    pub fn check(&self) -> Result<(), FindError> {
        if now() > self.0 { Err(FindError::TimeLimit) } else { Ok(()) }
    }
}
