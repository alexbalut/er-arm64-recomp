//! kernel32 virtual-memory model.
//!
//! Guest pages are 4 KiB. Reservations use the Windows 64 KiB granularity.
//! The host span of a reservation is rounded up to `getpagesize()` (16 KiB
//! on Apple Silicon). The map records protections; it does not mmap them.

use std::sync::atomic::{AtomicU64, Ordering};

pub const GUEST_PAGE: u64 = 4096;
pub const ALLOC_GRANULARITY: u64 = 64 * 1024;
/// First `VirtualAlloc` base in a fresh process. The thunk emitter's C copy starts here too.
pub const VM_BASE: u64 = 0x0000_0002_0000_0000;

static NEXT_BASE: AtomicU64 = AtomicU64::new(VM_BASE);

extern "C" {
    fn getpagesize() -> i32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prot {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Prot {
    pub fn rw() -> Self {
        Self { read: true, write: true, execute: false }
    }
    pub fn rx() -> Self {
        Self { read: true, write: false, execute: true }
    }
}

#[derive(Clone, Debug)]
struct Page {
    committed: bool,
    prot: Prot,
}

#[derive(Clone, Debug)]
pub struct Region {
    pub base: u64,
    pub requested: u64,
    pub reserve_size: u64,
    pub host_span: u64,
    pages: Vec<Page>,
    live: bool,
}

pub struct VirtMap {
    pub host_page: u64,
    regions: Vec<Region>,
}

/// One `VirtualQuery` region inside a reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemQuery {
    pub base: u64,
    pub alloc_base: u64,
    pub alloc_prot: Option<Prot>,
    pub region_size: u64,
    pub committed: bool,
    pub prot: Prot,
}

impl VirtMap {
    pub fn new() -> Self {
        let raw = unsafe { getpagesize() };
        let host_page = if raw > 0 { raw as u64 } else { 16384 };
        Self { host_page, regions: Vec::new() }
    }

    pub fn alloc(&mut self, bytes: u64, commit: bool, prot: Prot) -> Result<u64, String> {
        if bytes == 0 {
            return Err("VirtualAlloc size is 0".into());
        }
        let requested = align_up(bytes, GUEST_PAGE);
        let reserve_size = align_up(requested, ALLOC_GRANULARITY);
        let host_span = align_up(reserve_size, self.host_page);
        let pages = (reserve_size / GUEST_PAGE) as usize;
        let committed_pages = if commit { (requested / GUEST_PAGE) as usize } else { 0 };
        let base = NEXT_BASE.fetch_add(reserve_size, Ordering::Relaxed);
        let mut page_states = Vec::with_capacity(pages);
        for i in 0..pages {
            page_states.push(Page {
                committed: i < committed_pages,
                prot: if i < committed_pages { prot } else { Prot { read: false, write: false, execute: false } },
            });
        }
        self.regions.push(Region {
            base,
            requested,
            reserve_size,
            host_span,
            pages: page_states,
            live: true,
        });
        Ok(base)
    }

    pub fn protect(&mut self, addr: u64, size: u64, prot: Prot) -> Result<(), String> {
        let region = self.region_mut(addr)?;
        let span = align_up(size.max(1), GUEST_PAGE);
        let start = ((addr - region.base) / GUEST_PAGE) as usize;
        let count = (span / GUEST_PAGE) as usize;
        if start + count > region.pages.len() {
            return Err("VirtualProtect extends past the reservation".into());
        }
        for page in &mut region.pages[start..start + count] {
            if !page.committed {
                return Err("VirtualProtect on a reserved page".into());
            }
            page.prot = prot;
        }
        Ok(())
    }

    pub fn free(&mut self, addr: u64) -> Result<(), String> {
        let region = self.region_mut(addr)?;
        if region.base != addr {
            return Err("VirtualFree address is not a reservation base".into());
        }
        region.live = false;
        Ok(())
    }

    pub fn region(&self, addr: u64) -> Option<&Region> {
        self.regions.iter().find(|r| r.live && addr >= r.base && addr < r.base + r.reserve_size)
    }

    pub fn committed_bytes(&self, addr: u64) -> u64 {
        self.region(addr)
            .map(|r| r.pages.iter().filter(|p| p.committed).count() as u64 * GUEST_PAGE)
            .unwrap_or(0)
    }

    /// Protection of the committed guest page that contains `addr`.
    pub fn page_prot(&self, addr: u64) -> Option<Prot> {
        let region = self.region(addr)?;
        let index = ((addr - region.base) / GUEST_PAGE) as usize;
        let page = region.pages.get(index)?;
        if page.committed { Some(page.prot) } else { None }
    }

    /// The run of pages containing `addr` whose commit flag matches, and whose
    /// protection matches when the page is committed.
    pub fn query(&self, addr: u64) -> Option<MemQuery> {
        let region = self.region(addr)?;
        let index = ((addr - region.base) / GUEST_PAGE) as usize;
        let page = region.pages.get(index)?;
        let committed = page.committed;
        let prot = page.prot;
        let mut start = index;
        while start > 0 {
            let prev = &region.pages[start - 1];
            if prev.committed != committed || (committed && prev.prot != prot) {
                break;
            }
            start -= 1;
        }
        let mut end = index + 1;
        while end < region.pages.len() {
            let next = &region.pages[end];
            if next.committed != committed || (committed && next.prot != prot) {
                break;
            }
            end += 1;
        }
        let alloc_prot = region.pages.iter().find(|page| page.committed).map(|page| page.prot);
        Some(MemQuery {
            base: region.base + start as u64 * GUEST_PAGE,
            alloc_base: region.base,
            alloc_prot,
            region_size: (end - start) as u64 * GUEST_PAGE,
            committed,
            prot,
        })
    }

    fn region_mut(&mut self, addr: u64) -> Result<&mut Region, String> {
        self.regions
            .iter_mut()
            .find(|r| r.live && addr >= r.base && addr < r.base + r.reserve_size)
            .ok_or_else(|| format!("no reservation contains 0x{addr:x}"))
    }
}

impl Default for VirtMap {
    fn default() -> Self {
        Self::new()
    }
}

fn align_up(value: u64, align: u64) -> u64 {
    if align == 0 {
        return value;
    }
    value.saturating_add(align - 1) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_pages_stay_4k_while_the_host_span_follows_the_host() {
        let mut map = VirtMap::new();
        assert!(map.host_page >= GUEST_PAGE);
        assert_eq!(map.host_page % GUEST_PAGE, 0);
        let base = map.alloc(100, true, Prot::rw()).unwrap();
        let region = map.region(base).unwrap();
        assert_eq!(region.requested, GUEST_PAGE);
        assert_eq!(region.reserve_size, ALLOC_GRANULARITY);
        assert_eq!(region.host_span % map.host_page, 0);
        assert!(region.host_span >= region.reserve_size);
        assert_eq!(map.committed_bytes(base), GUEST_PAGE);
        map.protect(base, GUEST_PAGE, Prot::rx()).unwrap();
        assert!(map.region(base).unwrap().pages[0].prot.execute);
        assert!(!map.region(base).unwrap().pages[0].prot.write);
        map.free(base).unwrap();
        assert!(map.free(base).is_err());
        assert!(map.protect(base, GUEST_PAGE, Prot::rw()).is_err());
    }

    #[test]
    fn query_splits_committed_pages_from_the_reservation() {
        let mut map = VirtMap::new();
        let base = map.alloc(100, true, Prot::rw()).unwrap();
        let committed = map.query(base).unwrap();
        assert!(committed.committed);
        assert_eq!(committed.base, base);
        assert_eq!(committed.alloc_base, base);
        assert_eq!(committed.region_size, GUEST_PAGE);
        assert_eq!(committed.alloc_prot, Some(Prot::rw()));
        let reserved = map.query(base + GUEST_PAGE).unwrap();
        assert!(!reserved.committed);
        assert_eq!(reserved.region_size, ALLOC_GRANULARITY - GUEST_PAGE);
        assert!(map.query(base + ALLOC_GRANULARITY).is_none());
    }
}
