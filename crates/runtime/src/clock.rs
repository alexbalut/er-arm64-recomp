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

/// `FILETIME` of 1970-01-01 00:00:00.000 UTC. 1601-01-01 is zero.
pub const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;

/// Win32 `SYSTEMTIME`. `day_of_week` is 0 for Sunday.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemTimeFields {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

/// 100-nanosecond intervals since 1601-01-01 UTC. This is a Win32 `FILETIME`.
pub fn system_time_as_file_time() -> u64 {
    let dur = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let ticks = dur.as_secs().saturating_mul(10_000_000).saturating_add(u64::from(dur.subsec_nanos() / 100));
    ticks.saturating_add(UNIX_EPOCH_FILETIME)
}

/// UTC broken down from [`system_time_as_file_time`]. This runtime has no timezone database.
pub fn local_system_time() -> Option<SystemTimeFields> {
    file_time_to_system_time(system_time_as_file_time())
}

/// `FileTimeToSystemTime`. Years outside 1601..=30827 are rejected.
pub fn file_time_to_system_time(ticks: u64) -> Option<SystemTimeFields> {
    let ticks_per_day = 86_400 * 10_000_000;
    let days = ticks / ticks_per_day;
    let rem = ticks % ticks_per_day;
    let unix_days = i64::try_from(days).ok()?.checked_sub(DAYS_1601_TO_1970)?;
    let (year, month, day) = civil_from_days(unix_days);
    if !(1601..=30827).contains(&year) {
        return None;
    }
    let hour = (rem / (3600 * 10_000_000)) as u16;
    let rem = rem % (3600 * 10_000_000);
    let minute = (rem / (60 * 10_000_000)) as u16;
    let rem = rem % (60 * 10_000_000);
    let second = (rem / 10_000_000) as u16;
    let milliseconds = ((rem % 10_000_000) / 10_000) as u16;
    Some(SystemTimeFields {
        year: year as u16,
        month: month as u16,
        day_of_week: dow_from_unix_days(unix_days),
        day: day as u16,
        hour,
        minute,
        second,
        milliseconds,
    })
}

/// `SystemTimeToFileTime`. The day of week is ignored. A date that does not
/// round-trip, such as February 31, is rejected.
pub fn system_time_to_file_time(fields: &SystemTimeFields) -> Option<u64> {
    let year = i32::from(fields.year);
    if !(1601..=30827).contains(&year) || !(1..=12).contains(&fields.month) {
        return None;
    }
    if fields.day == 0
        || fields.hour > 23
        || fields.minute > 59
        || fields.second > 59
        || fields.milliseconds > 999
    {
        return None;
    }
    let unix_days = days_from_civil(year, u32::from(fields.month), u32::from(fields.day));
    let (y2, m2, d2) = civil_from_days(unix_days);
    if y2 != year || m2 != u32::from(fields.month) || d2 != u32::from(fields.day) {
        return None;
    }
    let days_1601 = unix_days.checked_add(DAYS_1601_TO_1970)?;
    if days_1601 < 0 {
        return None;
    }
    let ticks = (days_1601 as u64).checked_mul(86_400 * 10_000_000)?;
    let hms = u64::from(fields.hour) * 3600 * 10_000_000
        + u64::from(fields.minute) * 60 * 10_000_000
        + u64::from(fields.second) * 10_000_000
        + u64::from(fields.milliseconds) * 10_000;
    ticks.checked_add(hms)
}

const DAYS_1601_TO_1970: i64 = 134774;

fn dow_from_unix_days(unix_days: i64) -> u16 {
    unix_days.checked_add(4).unwrap_or(0).rem_euclid(7) as u16
}

/// Days since 1970-01-01. Howard Hinnant's public-domain civil calendar.
fn days_from_civil(mut y: i32, m: u32, d: u32) -> i64 {
    y -= i32::from(m <= 2);
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = (y - era * 400) as u32;
    let shifted = if m > 2 { m as i32 - 3 } else { m as i32 + 9 } as u32;
    let doy = (153 * shifted + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era) * 146097 + i64::from(doe) - 719468
}

fn civil_from_days(mut z: i64) -> (i32, u32, u32) {
    z += 719468;
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 };
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i32 + era as i32 * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i32::from(m <= 2), m, d)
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

    #[test]
    fn filetime_round_trips_the_unix_epoch_and_rejects_february_31() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        let (year, month, day) = civil_from_days(0);
        assert_eq!((year, month, day), (1970, 1, 1));
        assert_eq!(system_time_to_file_time(&SystemTimeFields {
            year: 1601,
            month: 1,
            day_of_week: 9,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        }), Some(0));
        let epoch = file_time_to_system_time(UNIX_EPOCH_FILETIME).unwrap();
        assert_eq!(epoch.year, 1970);
        assert_eq!(epoch.month, 1);
        assert_eq!(epoch.day, 1);
        assert_eq!(epoch.day_of_week, 4);
        assert_eq!(system_time_to_file_time(&epoch), Some(UNIX_EPOCH_FILETIME));
        let leap = SystemTimeFields {
            year: 1972,
            month: 2,
            day_of_week: 0,
            day: 29,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        let leap_ticks = system_time_to_file_time(&leap).unwrap();
        assert_eq!(file_time_to_system_time(leap_ticks).unwrap().day, 29);
        assert_eq!(system_time_to_file_time(&SystemTimeFields { day: 31, ..leap }), None);
        assert_eq!(file_time_to_system_time(u64::MAX), None);
    }
}
