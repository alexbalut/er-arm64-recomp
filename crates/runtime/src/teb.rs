//! Stand-in for the Windows x64 Thread Environment Block.
//!
//! Lifted code reads this through GS. The offsets below match the fields the
//! CRT and a typical `mov reg, gs:[0x30]` use. This is not a full TEB.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

pub const TEB_STACK_BASE: usize = 0x08;
pub const TEB_STACK_LIMIT: usize = 0x10;
pub const TEB_SELF: usize = 0x30;
pub const TEB_TLS_POINTER: usize = 0x58;
pub const TEB_LAST_ERROR: usize = 0x68;
pub const TEB_BYTES: usize = 0x100;

const SELF_STRIDE: u64 = 0x2000;
const SELF_BASE: u64 = 0x0000_7FFE_0000_0000;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static CURRENT: RefCell<Teb> = RefCell::new(Teb::fresh());
}

#[derive(Clone, Debug)]
pub struct Teb {
    pub bytes: [u8; TEB_BYTES],
    pub self_va: u64,
}

impl Teb {
    pub fn fresh() -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        Self::for_id(id)
    }

    pub fn for_id(id: u64) -> Self {
        let self_va = SELF_BASE.wrapping_add(id.wrapping_mul(SELF_STRIDE));
        let stack_base = self_va.wrapping_sub(0x1_0000);
        let stack_limit = stack_base.wrapping_sub(0x10_0000);
        let mut teb = Self { bytes: [0; TEB_BYTES], self_va };
        teb.set_u64(TEB_STACK_BASE, stack_base);
        teb.set_u64(TEB_STACK_LIMIT, stack_limit);
        teb.set_u64(TEB_SELF, self_va);
        teb.set_u64(TEB_TLS_POINTER, self_va.wrapping_add(0x100));
        teb
    }

    pub fn get_u64(&self, offset: usize) -> u64 {
        let end = offset.saturating_add(8);
        if end > self.bytes.len() {
            return 0;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.bytes[offset..end]);
        u64::from_le_bytes(buf)
    }

    pub fn set_u64(&mut self, offset: usize, value: u64) {
        let end = offset.saturating_add(8);
        if end > self.bytes.len() {
            return;
        }
        self.bytes[offset..end].copy_from_slice(&value.to_le_bytes());
    }

    pub fn last_error(&self) -> u32 {
        let offset = TEB_LAST_ERROR;
        u32::from_le_bytes(self.bytes[offset..offset + 4].try_into().unwrap_or([0; 4]))
    }

    pub fn set_last_error(&mut self, code: u32) {
        let offset = TEB_LAST_ERROR;
        self.bytes[offset..offset + 4].copy_from_slice(&code.to_le_bytes());
    }
}

pub fn with_current<R>(f: impl FnOnce(&Teb) -> R) -> R {
    CURRENT.with(|slot| f(&slot.borrow()))
}

pub fn with_current_mut<R>(f: impl FnOnce(&mut Teb) -> R) -> R {
    CURRENT.with(|slot| f(&mut slot.borrow_mut()))
}

pub fn get_last_error() -> u32 {
    with_current(|teb| teb.last_error())
}

pub fn set_last_error(code: u32) {
    with_current_mut(|teb| teb.set_last_error(code));
}

/// Non-zero id of this host thread. Stable for the life of the thread-local TEB.
pub fn current_thread_id() -> u32 {
    with_current(|teb| {
        let id = teb.self_va.wrapping_sub(SELF_BASE) / SELF_STRIDE;
        let id = id as u32;
        if id == 0 { 1 } else { id }
    })
}

const TLS_LIMIT: usize = 64;
pub const TLS_OUT_OF_INDEXES: u32 = 0xFFFF_FFFF;

struct TlsState {
    used: [bool; TLS_LIMIT],
    values: [u64; TLS_LIMIT],
}

thread_local! {
    static TLS: RefCell<TlsState> = RefCell::new(TlsState { used: [false; TLS_LIMIT], values: [0; TLS_LIMIT] });
}

/// Lowest free TLS index on this thread, or [`TLS_OUT_OF_INDEXES`].
pub fn tls_alloc() -> u32 {
    TLS.with(|slot| {
        let mut tls = slot.borrow_mut();
        match tls.used.iter().position(|used| !used) {
            Some(index) => {
                tls.used[index] = true;
                tls.values[index] = 0;
                index as u32
            }
            None => TLS_OUT_OF_INDEXES,
        }
    })
}

pub fn tls_free(index: u32) -> bool {
    TLS.with(|slot| {
        let mut tls = slot.borrow_mut();
        let Some(used) = tls.used.get_mut(index as usize) else {
            return false;
        };
        if !*used {
            return false;
        }
        *used = false;
        tls.values[index as usize] = 0;
        true
    })
}

pub fn tls_get(index: u32) -> Option<u64> {
    TLS.with(|slot| {
        let tls = slot.borrow();
        if tls.used.get(index as usize).copied().unwrap_or(false) {
            Some(tls.values[index as usize])
        } else {
            None
        }
    })
}

pub fn tls_set(index: u32, value: u64) -> bool {
    TLS.with(|slot| {
        let mut tls = slot.borrow_mut();
        if tls.used.get(index as usize).copied().unwrap_or(false) {
            tls.values[index as usize] = value;
            true
        } else {
            false
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gs_offsets_match_the_windows_fields() {
        let teb = Teb::for_id(3);
        assert_eq!(teb.get_u64(TEB_SELF), teb.self_va);
        assert!(teb.get_u64(TEB_STACK_BASE) > teb.get_u64(TEB_STACK_LIMIT));
        assert_ne!(teb.get_u64(TEB_TLS_POINTER), 0);
        let mut teb = teb;
        teb.set_last_error(0x57);
        assert_eq!(teb.last_error(), 0x57);
    }

    #[test]
    fn current_thread_keeps_last_error() {
        set_last_error(7);
        assert_eq!(get_last_error(), 7);
        set_last_error(0);
    }
}
