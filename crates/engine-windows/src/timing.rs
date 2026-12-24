//! Where the time goes: with `SILOBOX_TIMINGS` set, every step reports how long it took.

use std::sync::{LazyLock, Mutex};
use std::time::Instant;

static LAST: LazyLock<Option<Mutex<Instant>>> =
    LazyLock::new(|| std::env::var_os("SILOBOX_TIMINGS").map(|_| Mutex::new(Instant::now())));

/// Reports the time since the previous mark as that of `step`. The first one only starts the
/// count. For the main thread alone, since steps are taken to follow one another.
pub fn mark(step: &str) {
    if let Some(last) = &*LAST
        && let Ok(mut last) = last.lock()
    {
        let now = Instant::now();
        let elapsed = now.duration_since(*last);
        eprintln!("timing {step} {:.1}", elapsed.as_secs_f64() * 1000.0);
        *last = Instant::now();
    }
}
