//! Minimal exception dispatcher.
//!
//! A handler covers a guest RVA range. This does not walk .xdata, unwind a
//! guest stack, or catch C++ exceptions. It answers "which recorded handler
//! covers this RIP?" so later phases have a place to hang that work.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub handler_rva: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Dispatcher {
    scopes: Vec<Scope>,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self { scopes: Vec::new() }
    }

    pub fn add(&mut self, scope: Scope) {
        self.scopes.push(scope);
    }

    /// Returns the handler RVA when `rip` falls in a recorded range.
    pub fn lookup(&self, image_base: u64, rip: u64) -> Option<u32> {
        if rip < image_base {
            return None;
        }
        let rva = (rip - image_base) as u32;
        self.scopes
            .iter()
            .find(|scope| rva >= scope.begin_rva && rva < scope.end_rva)
            .map(|scope| scope.handler_rva)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_uses_the_rva_range_only() {
        let mut dispatcher = Dispatcher::new();
        dispatcher.add(Scope { begin_rva: 0x1000, end_rva: 0x1100, handler_rva: 0x2000 });
        let base = 0x1_4000_0000u64;
        assert_eq!(dispatcher.lookup(base, base + 0x1080), Some(0x2000));
        assert_eq!(dispatcher.lookup(base, base + 0x1100), None);
        assert_eq!(dispatcher.lookup(base, base - 1), None);
    }
}
