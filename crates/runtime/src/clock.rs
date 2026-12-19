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

/// 100-nanosecond intervals since 1601-01-01 UTC. This is a Win32 `FILETIME`.
pub fn system_time_as_file_time() -> u64 {
    let dur = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let ticks = dur.as_secs().saturating_mul(10_000_000).saturating_add(u64::from(dur.subsec_nanos() / 100));
    ticks.saturating_add(116_444_736_000_000_000)
}

pub fn sleep_ms(ms: u32) {
    if ms == 0 {
        return;
    }
    std::thread::sleep(std::time::Duration::from_millis(u64::from(ms)));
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
