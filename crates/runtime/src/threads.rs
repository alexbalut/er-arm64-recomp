//! One guest thread per host thread, plus a small event.
//!
//! Each host thread that calls into the runtime already has a TEB in
//! thread-local storage. `spawn_with_teb` starts a host thread whose first
//! guest access installs a fresh TEB. The event is auto-reset or manual-reset.

use std::sync::{Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::teb;

pub fn spawn_with_teb<F, R>(f: F) -> JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    std::thread::spawn(move || {
        let _ = teb::with_current(|current| current.self_va);
        f()
    })
}

pub struct GuestEvent {
    manual: bool,
    state: Mutex<bool>,
    cv: Condvar,
}

impl GuestEvent {
    pub fn new(manual: bool, signaled: bool) -> Self {
        Self { manual, state: Mutex::new(signaled), cv: Condvar::new() }
    }

    pub fn set(&self) {
        let mut signaled = self.state.lock().unwrap_or_else(|err| err.into_inner());
        *signaled = true;
        if self.manual {
            self.cv.notify_all();
        } else {
            self.cv.notify_one();
        }
    }

    pub fn reset(&self) {
        let mut signaled = self.state.lock().unwrap_or_else(|err| err.into_inner());
        *signaled = false;
    }

    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        let mut signaled = self.state.lock().unwrap_or_else(|err| err.into_inner());
        let start = std::time::Instant::now();
        loop {
            if *signaled {
                if !self.manual {
                    *signaled = false;
                }
                return true;
            }
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return false;
            }
            let (guard, wait) = self.cv.wait_timeout(signaled, left).unwrap_or_else(|err| err.into_inner());
            signaled = guard;
            if wait.timed_out() && !*signaled {
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spawned_thread_has_a_different_teb() {
        let main = teb::with_current(|current| current.self_va);
        let other = spawn_with_teb(|| teb::with_current(|current| current.self_va))
            .join()
            .unwrap();
        assert_ne!(main, 0);
        assert_ne!(other, 0);
        assert_ne!(main, other);
    }

    #[test]
    fn auto_reset_event_wakes_once() {
        let event = GuestEvent::new(false, false);
        assert!(!event.wait_timeout(Duration::from_millis(5)));
        event.set();
        assert!(event.wait_timeout(Duration::from_millis(20)));
        assert!(!event.wait_timeout(Duration::from_millis(5)));
    }
}
