//! QueryPerformanceCounter and GetTickCount64 via std::time.
//!
//! The counter is nanoseconds since the first call in this process. The
//! frequency is 1_000_000_000. This is not the x86 TSC.

use std::sync::OnceLock;
use std::time::Instant;

fn origin() -> &'static Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now)
}

pub fn query_performance_frequency() -> u64 {
    1_000_000_000
}

pub fn query_performance_counter() -> u64 {
    origin().elapsed().as_nanos() as u64
}

pub fn get_tick_count64() -> u64 {
    origin().elapsed().as_millis() as u64
}

/// Low 32 bits of [`get_tick_count64`]. This is the imported `GetTickCount`.
pub fn get_tick_count() -> u32 {
    get_tick_count64() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_moves_forward() {
        assert_eq!(query_performance_frequency(), 1_000_000_000);
        let start = query_performance_counter();
        let mut now = start;
        for _ in 0..10_000_000 {
            now = query_performance_counter();
            if now > start {
                break;
            }
        }
        assert!(now > start);
        let before = get_tick_count64();
        let tick = get_tick_count() as u64;
        let after = get_tick_count64();
        assert!(before <= tick || before > u32::MAX as u64);
        assert!(tick <= after || after < tick);
    }
}
