//! Import thunks for recompiled calls through the IAT.
//!
//! The table is built from the PE import directories. Implemented names call
//! host code: last-error, the tick count, the performance counter, VirtualAlloc,
//! and module lookup. Everything else is logged and returns 0. Guest bytes
//! are not executed.

use std::collections::BTreeMap;

use pe64::imports::{parse_import_report, ImportSymbol};
use pe64::{
    COFF_HEADER_SIZE, DATA_DIRECTORY_SIZE, DIR_IMPORT, MACHINE_AMD64, MAGIC_PE32_PLUS, PE32PLUS_FIXED_SIZE,
    PE_SIGNATURE, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE,
    SECTION_HEADER_SIZE,
};

use crate::clock;
use crate::memory::{self, Prot, VirtMap};
use crate::teb;

const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const NAME_CAP: usize = 259;

/// Fake `HMODULE` for `kernel32`. The same value is emitted into the C thunk.
pub const MODULE_KERNEL32: u64 = 0x0000_0001_0000_0001;
/// Fake `HMODULE` for `kernelbase`.
pub const MODULE_KERNELBASE: u64 = 0x0000_0001_0000_0002;
/// `GetProcAddress` cookie for `QueryPerformanceFrequency`. Not a guest code address.
pub const PROC_QUERY_PERFORMANCE_FREQUENCY: u64 = 0x1_0005;

const EXPORTS: &[(&str, u64)] = &[
    ("GetLastError", 0x1_0001),
    ("SetLastError", 0x1_0002),
    ("GetTickCount64", 0x1_0003),
    ("QueryPerformanceCounter", 0x1_0004),
    ("QueryPerformanceFrequency", PROC_QUERY_PERFORMANCE_FREQUENCY),
    ("VirtualAlloc", 0x1_0006),
    ("GetModuleHandleA", 0x1_0007),
    ("GetModuleHandleW", 0x1_0008),
    ("LoadLibraryA", 0x1_0009),
    ("LoadLibraryW", 0x1_000A),
    ("GetProcAddress", 0x1_000B),
];

/// `.data` qword written by `QueryPerformanceFrequency` in [`guest_program_os`].
pub const OS_FREQ_RVA: u32 = 0x3000;
/// `.data` qword written by `QueryPerformanceCounter`.
pub const OS_COUNTER_RVA: u32 = 0x3008;
/// IAT slots of [`guest_program_os`], in import order.
pub const OS_IAT_QPF: u32 = 0x2070;
pub const OS_IAT_QPC: u32 = 0x2078;
pub const OS_IAT_VIRTUAL_ALLOC: u32 = 0x2080;
pub const OS_IAT_GET_MODULE_HANDLE_A: u32 = 0x2088;
pub const OS_IAT_GET_MODULE_HANDLE_W: u32 = 0x2090;
pub const OS_IAT_LOAD_LIBRARY_A: u32 = 0x2098;
pub const OS_IAT_LOAD_LIBRARY_W: u32 = 0x20A0;
pub const OS_IAT_GET_PROC_ADDRESS: u32 = 0x20A8;

/// Image base of [`guest_program`].
pub const GUEST_IMAGE_BASE: u64 = 0x1_4000_0000;
/// Entry RVA of [`guest_program`].
pub const GUEST_ENTRY_RVA: u32 = 0x1000;
/// IAT slot for `KERNEL32.dll!GetLastError`.
pub const GUEST_IAT_GET_LAST_ERROR: u32 = 0x2050;
/// IAT slot for `KERNEL32.dll!SetLastError`.
pub const GUEST_IAT_SET_LAST_ERROR: u32 = 0x2058;
/// IAT slot for `KERNEL32.dll!DoesNotExist`.
pub const GUEST_IAT_DOES_NOT_EXIST: u32 = 0x2060;
/// IAT slot for `KERNEL32.dll!GetTickCount64`. The guest does not call it.
pub const GUEST_IAT_GET_TICK_COUNT64: u32 = 0x2068;

/// The first four integer arguments of the Windows x64 calling convention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestArgs {
    pub rcx: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r9: u64,
}

#[derive(Debug)]
struct Slot {
    dll: String,
    symbol: ImportSymbol,
}

enum HostFn {
    SetLastError,
    GetLastError,
    GetTickCount64,
    QueryPerformanceFrequency,
    QueryPerformanceCounter,
    VirtualAlloc,
    GetModuleHandleA,
    GetModuleHandleW,
    LoadLibraryA,
    LoadLibraryW,
    GetProcAddress,
    Unimplemented,
}

/// One thunk per IAT slot, plus a log of imports this runtime does not implement.
#[derive(Default)]
pub struct ThunkTable {
    slots: BTreeMap<u32, Slot>,
    log: Vec<String>,
    vm: VirtMap,
}

impl ThunkTable {
    /// Build a thunk table from a PE image. An image with no imports yields an empty table.
    pub fn from_pe(data: &[u8]) -> Result<Self, String> {
        let img = pe64::parse(data).map_err(|e| e.to_string())?;
        let report = parse_import_report(&img, data);
        let mut slots = BTreeMap::new();
        for table in [&report.imports, &report.delay_imports] {
            for dll in &table.dlls {
                if dll.iat_rva == 0 {
                    continue;
                }
                for (index, symbol) in dll.symbols.iter().enumerate() {
                    let Some(slot) = (index as u32).checked_mul(8).and_then(|off| dll.iat_rva.checked_add(off)) else {
                        continue;
                    };
                    slots.insert(slot, Slot { dll: dll.name.clone(), symbol: symbol.clone() });
                }
            }
        }
        Ok(Self { slots, log: Vec::new(), vm: VirtMap::new() })
    }

    /// Call the host implementation of `iat_rva`.
    ///
    /// `mem_base` is the guest image base and `mem` is the flat image indexed by
    /// RVA (`va - mem_base`). Unknown slots and names return 0 and are logged.
    /// A failed pointer or module call returns 0 and sets the thread last-error.
    pub fn invoke(&mut self, iat_rva: u32, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let action = match self.slots.get(&iat_rva) {
            None => Action::Missing,
            Some(slot) => match host_fn(&slot.dll, &slot.symbol) {
                HostFn::SetLastError => Action::SetLastError,
                HostFn::GetLastError => Action::GetLastError,
                HostFn::GetTickCount64 => Action::GetTickCount64,
                HostFn::QueryPerformanceFrequency => Action::QueryPerformanceFrequency,
                HostFn::QueryPerformanceCounter => Action::QueryPerformanceCounter,
                HostFn::VirtualAlloc => Action::VirtualAlloc,
                HostFn::GetModuleHandleA => Action::Module { wide: false, null_is_exe: true },
                HostFn::GetModuleHandleW => Action::Module { wide: true, null_is_exe: true },
                HostFn::LoadLibraryA => Action::Module { wide: false, null_is_exe: false },
                HostFn::LoadLibraryW => Action::Module { wide: true, null_is_exe: false },
                HostFn::GetProcAddress => Action::GetProcAddress,
                HostFn::Unimplemented => Action::Log(unimplemented_line(&slot.dll, &slot.symbol)),
            },
        };
        match action {
            Action::Missing => self.record(format!("unimplemented import: slot 0x{iat_rva:x}")),
            Action::SetLastError => {
                teb::set_last_error(args.rcx as u32);
                0
            }
            Action::GetLastError => teb::get_last_error() as u64,
            Action::GetTickCount64 => clock::get_tick_count64(),
            Action::QueryPerformanceFrequency => query_performance(args, mem_base, mem, true),
            Action::QueryPerformanceCounter => query_performance(args, mem_base, mem, false),
            Action::VirtualAlloc => self.virtual_alloc(args),
            Action::Module { wide, null_is_exe } => open_module(args.rcx, mem_base, mem, wide, null_is_exe),
            Action::GetProcAddress => self.proc_address(args, mem_base, mem),
            Action::Log(line) => self.record(line),
        }
    }

    /// Lines written by [`Self::invoke`] for imports that are not implemented.
    pub fn log(&self) -> &[String] {
        &self.log
    }

    /// C definition of `host_import`, matching this table.
    /// The caller includes `<time.h>` so the timing calls can use `clock_gettime`.
    pub fn emit_host_import(&self) -> String {
        let mut out = emit_host_support();
        out.push_str(
            "static void host_import(Guest* g, uint32_t iat_rva) {\n  static uint32_t host_last_error;\n  switch (iat_rva) {\n",
        );
        for (rva, slot) in &self.slots {
            out.push_str(&format!("    case 0x{rva:x}u: {{\n"));
            match host_fn(&slot.dll, &slot.symbol) {
                HostFn::SetLastError => {
                    out.push_str("      host_last_error = (uint32_t)g->gpr[1];\n      g->gpr[0] = 0;\n");
                }
                HostFn::GetLastError => {
                    out.push_str("      g->gpr[0] = (uint64_t)host_last_error;\n");
                }
                HostFn::GetTickCount64 => {
                    out.push_str(
                        "      struct timespec ts;\n      if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { g->gpr[0] = 0; break; }\n      g->gpr[0] = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;\n",
                    );
                }
                HostFn::QueryPerformanceFrequency => {
                    let freq = clock::query_performance_frequency();
                    out.push_str(&format!(
                        "      if (!host_write_u64(g, g->gpr[1], {freq}ull)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = 1;\n"
                    ));
                }
                HostFn::QueryPerformanceCounter => {
                    out.push_str(
                        "      struct timespec ts;\n      static uint64_t origin; static int have;\n      uint64_t ticks = 0;\n      if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) { uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec; if (!have) { origin = now; have = 1; } ticks = now - origin; }\n      if (!host_write_u64(g, g->gpr[1], ticks)) { host_last_error = 87; g->gpr[0] = 0; break; }\n      g->gpr[0] = 1;\n",
                    );
                }
                HostFn::VirtualAlloc => {
                    out.push_str(
                        "      uint64_t base = host_virtual_alloc(g->gpr[2], g->gpr[8]);\n      if (base == 0) host_last_error = 87;\n      g->gpr[0] = base;\n",
                    );
                }
                HostFn::GetModuleHandleA => out.push_str(&module_case(false, true)),
                HostFn::GetModuleHandleW => out.push_str(&module_case(true, true)),
                HostFn::LoadLibraryA => out.push_str(&module_case(false, false)),
                HostFn::LoadLibraryW => out.push_str(&module_case(true, false)),
                HostFn::GetProcAddress => {
                    out.push_str(&format!(
                        "      if (g->gpr[1] != {MODULE_KERNEL32}ull && g->gpr[1] != {MODULE_KERNELBASE}ull) {{ host_last_error = {ERROR_PROC_NOT_FOUND}; g->gpr[0] = 0; break; }}\n      if (g->gpr[2] <= 0xffffull) {{ host_last_error = {ERROR_PROC_NOT_FOUND}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = host_export(g, g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_PROC_NOT_FOUND};\n"
                    ));
                }
                HostFn::Unimplemented => {
                    let line = c_escape(&unimplemented_line(&slot.dll, &slot.symbol));
                    out.push_str(&format!("      fprintf(stderr, \"%s\\n\", \"{line}\");\n      g->gpr[0] = 0;\n"));
                }
            }
            out.push_str("      break;\n    }\n");
        }
        out.push_str(
            "    default:\n      fprintf(stderr, \"unimplemented import: slot 0x%x\\n\", iat_rva);\n      g->gpr[0] = 0;\n      break;\n  }\n}\n",
        );
        out
    }

    fn record(&mut self, line: String) -> u64 {
        eprintln!("{line}");
        self.log.push(line);
        0
    }

    fn virtual_alloc(&mut self, args: GuestArgs) -> u64 {
        let flags = args.r8;
        if args.rdx == 0 || (flags & (MEM_COMMIT | MEM_RESERVE)) == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let commit = (flags & MEM_COMMIT) != 0;
        match self.vm.alloc(args.rdx, commit, prot_from_page(args.r9 as u32)) {
            Ok(base) => base,
            Err(_) => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn proc_address(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let unknown_module = args.rcx != MODULE_KERNEL32 && args.rcx != MODULE_KERNELBASE;
        if unknown_module || args.rdx <= 0xFFFF {
            teb::set_last_error(ERROR_PROC_NOT_FOUND);
            return 0;
        }
        let Some(name) = read_cstr(mem_base, mem, args.rdx) else {
            teb::set_last_error(ERROR_PROC_NOT_FOUND);
            return 0;
        };
        match EXPORTS.iter().find(|(export, _)| *export == name).map(|(_, value)| *value) {
            Some(value) => value,
            None => {
                teb::set_last_error(ERROR_PROC_NOT_FOUND);
                0
            }
        }
    }
}

enum Action {
    Missing,
    SetLastError,
    GetLastError,
    GetTickCount64,
    QueryPerformanceFrequency,
    QueryPerformanceCounter,
    VirtualAlloc,
    Module { wide: bool, null_is_exe: bool },
    GetProcAddress,
    Log(String),
}

fn query_performance(args: GuestArgs, mem_base: u64, mem: &mut [u8], frequency: bool) -> u64 {
    let value = if frequency { clock::query_performance_frequency() } else { clock::query_performance_counter() };
    if write_u64(mem_base, mem, args.rcx, value).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn open_module(name: u64, mem_base: u64, mem: &[u8], wide: bool, null_is_exe: bool) -> u64 {
    if name == 0 {
        if null_is_exe {
            return mem_base;
        }
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let text = if wide { read_wstr(mem_base, mem, name) } else { read_cstr(mem_base, mem, name) };
    match text.as_deref().and_then(known_module) {
        Some(handle) => handle,
        None => {
            teb::set_last_error(ERROR_MOD_NOT_FOUND);
            0
        }
    }
}

fn module_case(wide: bool, null_is_exe: bool) -> String {
    let wide = u8::from(wide);
    let mut out = String::new();
    if null_is_exe {
        out.push_str("      if (g->gpr[1] == 0) { g->gpr[0] = g->mem_base; break; }\n");
    } else {
        out.push_str(&format!(
            "      if (g->gpr[1] == 0) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n"
        ));
    }
    out.push_str(&format!(
        "      g->gpr[0] = host_module(g, g->gpr[1], {wide});\n      if (g->gpr[0] == 0) host_last_error = {ERROR_MOD_NOT_FOUND};\n"
    ));
    out
}

fn emit_host_support() -> String {
    let mut out = String::new();
    out.push_str(
        r#"static int host_range(Guest* g, uint64_t va, uint64_t n, uint64_t* off) {
  if (n == 0 || va < g->mem_base) return 0;
  uint64_t o = va - g->mem_base;
  if (o > g->mem_size || n > g->mem_size - o) return 0;
  *off = o;
  return 1;
}
static int host_write_u64(Guest* g, uint64_t va, uint64_t value) {
  uint64_t off;
  if (!host_range(g, va, 8, &off)) return 0;
  memcpy(g->mem + off, &value, 8);
  return 1;
}
static int host_read_cstr(Guest* g, uint64_t va, char* buf, int cap) {
  if (va == 0 || cap < 2) return 0;
  int n = 0;
  while (n + 1 < cap) {
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n, 1, &off)) return 0;
    unsigned char c = g->mem[off];
    buf[n++] = (char)c;
    if (c == 0) return 1;
  }
  return 0;
}
static int host_stem_eq(char* buf, const char* stem) {
  char* s = buf;
  for (char* p = buf; *p; ++p) if (*p == '\\' || *p == '/') s = p + 1;
  for (char* p = s; *p; ++p) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
  size_t n = strlen(s);
  if (n >= 4 && strcmp(s + n - 4, ".dll") == 0) s[n - 4] = 0;
  return strcmp(s, stem) == 0;
}
static int host_stem_is(Guest* g, uint64_t va, const char* stem) {
  char buf[260];
  if (!host_read_cstr(g, va, buf, 260)) return 0;
  return host_stem_eq(buf, stem);
}
static int host_stem_is_w(Guest* g, uint64_t va, const char* stem) {
  char buf[260];
  int n = 0;
  while (n + 1 < 260) {
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n * 2ull, 2, &off)) return 0;
    unsigned char lo = g->mem[off];
    unsigned char hi = g->mem[off + 1];
    if (lo == 0 && hi == 0) { buf[n] = 0; break; }
    if (hi != 0 || lo >= 0x80) return 0;
    buf[n++] = (char)lo;
  }
  if (n + 1 >= 260) return 0;
  return host_stem_eq(buf, stem);
}
"#,
    );
    out.push_str(&format!(
        "static uint64_t host_virtual_alloc(uint64_t size, uint64_t alloc_type) {{\n  static uint64_t next = {}ull;\n  const uint64_t page = {}ull;\n  const uint64_t gran = {}ull;\n  const uint64_t mask = {}ull;\n  if (size == 0 || (alloc_type & mask) == 0) return 0;\n  uint64_t requested = (size + page - 1ull) & ~(page - 1ull);\n  uint64_t reserve = (requested + gran - 1ull) & ~(gran - 1ull);\n  if (reserve < requested) return 0;\n  uint64_t base = next;\n  if (base + reserve < base) return 0;\n  next = base + reserve;\n  return base;\n}}\n",
        memory::VM_BASE,
        memory::GUEST_PAGE,
        memory::ALLOC_GRANULARITY,
        MEM_COMMIT | MEM_RESERVE
    ));
    out.push_str(&format!(
        "static uint64_t host_module(Guest* g, uint64_t va, int wide) {{\n  int (*is)(Guest*, uint64_t, const char*) = wide ? host_stem_is_w : host_stem_is;\n  if (is(g, va, \"kernel32\")) return {MODULE_KERNEL32}ull;\n  if (is(g, va, \"kernelbase\")) return {MODULE_KERNELBASE}ull;\n  return 0;\n}}\n"
    ));
    out.push_str("static uint64_t host_export(Guest* g, uint64_t va) {\n  char buf[260];\n  if (!host_read_cstr(g, va, buf, 260)) return 0;\n");
    for (name, value) in EXPORTS {
        out.push_str(&format!("  if (strcmp(buf, \"{}\") == 0) return {value}ull;\n", c_escape(name)));
    }
    out.push_str("  return 0;\n}\n");
    out
}

fn host_fn(dll: &str, symbol: &ImportSymbol) -> HostFn {
    let ImportSymbol::Name { name, .. } = symbol else {
        return HostFn::Unimplemented;
    };
    let stem = dll_stem(dll);
    if stem != "kernel32" && stem != "kernelbase" {
        return HostFn::Unimplemented;
    }
    match name.as_str() {
        "SetLastError" => HostFn::SetLastError,
        "GetLastError" => HostFn::GetLastError,
        "GetTickCount64" => HostFn::GetTickCount64,
        "QueryPerformanceFrequency" => HostFn::QueryPerformanceFrequency,
        "QueryPerformanceCounter" => HostFn::QueryPerformanceCounter,
        "VirtualAlloc" => HostFn::VirtualAlloc,
        "GetModuleHandleA" => HostFn::GetModuleHandleA,
        "GetModuleHandleW" => HostFn::GetModuleHandleW,
        "LoadLibraryA" => HostFn::LoadLibraryA,
        "LoadLibraryW" => HostFn::LoadLibraryW,
        "GetProcAddress" => HostFn::GetProcAddress,
        _ => HostFn::Unimplemented,
    }
}

fn unimplemented_line(dll: &str, symbol: &ImportSymbol) -> String {
    match symbol {
        ImportSymbol::Name { name, .. } => format!("unimplemented import: {dll}!{name}"),
        ImportSymbol::Ordinal(ordinal) => format!("unimplemented import: {dll}!#{ordinal}"),
    }
}

fn dll_stem(name: &str) -> String {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let lower = file.to_ascii_lowercase();
    match lower.strip_suffix(".dll") {
        Some(stem) => stem.to_string(),
        None => lower,
    }
}

fn known_module(name: &str) -> Option<u64> {
    match dll_stem(name).as_str() {
        "kernel32" => Some(MODULE_KERNEL32),
        "kernelbase" => Some(MODULE_KERNELBASE),
        _ => None,
    }
}

fn prot_from_page(page: u32) -> Prot {
    match page {
        0x04 | 0x08 => Prot { read: true, write: true, execute: false },
        0x10 | 0x20 => Prot { read: true, write: false, execute: true },
        0x40 => Prot { read: true, write: true, execute: true },
        0x02 => Prot { read: true, write: false, execute: false },
        _ => Prot { read: false, write: false, execute: false },
    }
}

fn guest_byte(mem_base: u64, mem: &[u8], va: u64) -> Option<u8> {
    if va < mem_base {
        return None;
    }
    mem.get((va - mem_base) as usize).copied()
}

fn write_u64(mem_base: u64, mem: &mut [u8], va: u64, value: u64) -> Option<()> {
    if va < mem_base {
        return None;
    }
    let off = (va - mem_base) as usize;
    let slot = mem.get_mut(off..off + 8)?;
    slot.copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn read_cstr(mem_base: u64, mem: &[u8], va: u64) -> Option<String> {
    if va == 0 {
        return None;
    }
    let mut bytes = Vec::new();
    let mut cur = va;
    for _ in 0..NAME_CAP {
        let byte = guest_byte(mem_base, mem, cur)?;
        if byte == 0 {
            return Some(String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(byte);
        cur = cur.checked_add(1)?;
    }
    None
}

fn read_wstr(mem_base: u64, mem: &[u8], va: u64) -> Option<String> {
    if va == 0 {
        return None;
    }
    let mut out = String::new();
    let mut cur = va;
    for _ in 0..NAME_CAP {
        let lo = guest_byte(mem_base, mem, cur)?;
        let hi = guest_byte(mem_base, mem, cur.checked_add(1)?)?;
        if lo == 0 && hi == 0 {
            return Some(out);
        }
        if hi != 0 || lo >= 0x80 {
            return None;
        }
        out.push(lo as char);
        cur = cur.checked_add(2)?;
    }
    None
}

fn c_escape(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x20..=0x7E => out.push(byte as char),
            _ => out.push_str(&format!("\\{byte:03o}")),
        }
    }
    out
}

/// Synthetic Windows x64 program with one KERNEL32 import descriptor.
///
/// The entry point calls `SetLastError(42)`, `GetLastError`, and `DoesNotExist`,
/// then returns 42 in `eax`. This is not a game binary.
pub fn guest_program() -> Vec<u8> {
    let code: &[u8] = &[
        0xB9, 0x2A, 0x00, 0x00, 0x00, // mov ecx, 42
        0xFF, 0x15, 0x4D, 0x10, 0x00, 0x00, // call [SetLastError]
        0xFF, 0x15, 0x3F, 0x10, 0x00, 0x00, // call [GetLastError]
        0x89, 0xC3, // mov ebx, eax
        0xFF, 0x15, 0x47, 0x10, 0x00, 0x00, // call [DoesNotExist]
        0x89, 0xD8, // mov eax, ebx
        0xC3, // ret
    ];

    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let headers = 0x400usize;
    let text_raw = 0x400usize;
    let rdata_raw = 0x600usize;
    let raw_size = 0x200usize;
    let mut file = vec![0u8; rdata_raw + raw_size];

    file[0] = 0x4D;
    file[1] = 0x5A;
    put32(&mut file, 0x3C, lfanew as u32);
    put32(&mut file, lfanew, PE_SIGNATURE);
    let coff = lfanew + 4;
    put16(&mut file, coff, MACHINE_AMD64);
    put16(&mut file, coff + 2, 2);
    put16(&mut file, coff + 16, opt_size as u16);
    put16(&mut file, coff + 18, 0x0022);
    let opt = coff + COFF_HEADER_SIZE;
    put16(&mut file, opt, MAGIC_PE32_PLUS);
    put32(&mut file, opt + 16, GUEST_ENTRY_RVA);
    put64(&mut file, opt + 24, GUEST_IMAGE_BASE);
    put32(&mut file, opt + 32, 0x1000);
    put32(&mut file, opt + 36, 0x200);
    put32(&mut file, opt + 56, 0x3000);
    put32(&mut file, opt + 60, headers as u32);
    put16(&mut file, opt + 68, 3);
    put16(&mut file, opt + 70, 0x8160);
    put32(&mut file, opt + 108, 16);
    put32(&mut file, opt + 112 + DIR_IMPORT * 8, 0x2000);
    put32(&mut file, opt + 112 + DIR_IMPORT * 8 + 4, 40);

    write_section(
        &mut file,
        sec_off,
        b".text",
        0x1000,
        text_raw,
        raw_size,
        SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ,
    );
    write_section(
        &mut file,
        sec_off + SECTION_HEADER_SIZE,
        b".rdata",
        0x2000,
        rdata_raw,
        raw_size,
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
    );
    debug_assert!(sec_off + 2 * SECTION_HEADER_SIZE <= headers);
    debug_assert!(code.len() <= raw_size);

    file[text_raw..text_raw + code.len()].copy_from_slice(code);

    let r = rdata_raw;
    put32(&mut file, r, 0x2028);
    put32(&mut file, r + 12, 0x2078);
    put32(&mut file, r + 16, GUEST_IAT_GET_LAST_ERROR);
    let names = [0x20A0u64, 0x20C0, 0x20E0, 0x2100, 0];
    for (i, name) in names.iter().enumerate() {
        put64(&mut file, r + 0x28 + i * 8, *name);
        put64(&mut file, r + 0x50 + i * 8, *name);
    }
    write_cstr(&mut file, r + 0x78, b"KERNEL32.dll");
    write_hint_name(&mut file, r + 0xA0, b"GetLastError");
    write_hint_name(&mut file, r + 0xC0, b"SetLastError");
    write_hint_name(&mut file, r + 0xE0, b"DoesNotExist");
    write_hint_name(&mut file, r + 0x100, b"GetTickCount64");
    file
}

const OS_DLL_NAME_RVA: u32 = 0x20C0;
const OS_STR_KERNEL32_RVA: u32 = 0x2190;
const OS_STR_QPF_RVA: u32 = 0x21A8;
const OS_HINTS: &[(&str, u32)] = &[
    ("QueryPerformanceFrequency", 0x20D0),
    ("QueryPerformanceCounter", 0x20F0),
    ("VirtualAlloc", 0x2110),
    ("GetModuleHandleA", 0x2120),
    ("GetModuleHandleW", 0x2138),
    ("LoadLibraryA", 0x2150),
    ("LoadLibraryW", 0x2160),
    ("GetProcAddress", 0x2170),
];

/// Synthetic program that calls the pointer and module thunks and returns 42.
///
/// It checks the performance frequency, a fresh `VirtualAlloc` base, module
/// lookup, and `GetProcAddress`. This is not a game binary.
pub fn guest_program_os() -> Vec<u8> {
    let code = os_code();
    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let headers = 0x400usize;
    let text_raw = 0x400usize;
    let rdata_raw = 0x600usize;
    let data_raw = 0x800usize;
    let raw_size = 0x200usize;
    let mut file = vec![0u8; data_raw + raw_size];

    file[0] = 0x4D;
    file[1] = 0x5A;
    put32(&mut file, 0x3C, lfanew as u32);
    put32(&mut file, lfanew, PE_SIGNATURE);
    let coff = lfanew + 4;
    put16(&mut file, coff, MACHINE_AMD64);
    put16(&mut file, coff + 2, 3);
    put16(&mut file, coff + 16, opt_size as u16);
    put16(&mut file, coff + 18, 0x0022);
    let opt = coff + COFF_HEADER_SIZE;
    put16(&mut file, opt, MAGIC_PE32_PLUS);
    put32(&mut file, opt + 16, GUEST_ENTRY_RVA);
    put64(&mut file, opt + 24, GUEST_IMAGE_BASE);
    put32(&mut file, opt + 32, 0x1000);
    put32(&mut file, opt + 36, 0x200);
    put32(&mut file, opt + 56, 0x4000);
    put32(&mut file, opt + 60, headers as u32);
    put16(&mut file, opt + 68, 3);
    put16(&mut file, opt + 70, 0x8160);
    put32(&mut file, opt + 108, 16);
    put32(&mut file, opt + 112 + DIR_IMPORT * 8, 0x2000);
    put32(&mut file, opt + 112 + DIR_IMPORT * 8 + 4, 40);

    write_section(
        &mut file,
        sec_off,
        b".text",
        0x1000,
        text_raw,
        raw_size,
        SCN_CNT_CODE | SCN_MEM_EXECUTE | SCN_MEM_READ,
    );
    write_section(
        &mut file,
        sec_off + SECTION_HEADER_SIZE,
        b".rdata",
        0x2000,
        rdata_raw,
        raw_size,
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ,
    );
    write_section(
        &mut file,
        sec_off + 2 * SECTION_HEADER_SIZE,
        b".data",
        0x3000,
        data_raw,
        raw_size,
        SCN_CNT_INITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE,
    );
    debug_assert!(sec_off + 3 * SECTION_HEADER_SIZE <= headers);
    debug_assert!(code.len() <= raw_size);
    file[text_raw..text_raw + code.len()].copy_from_slice(&code);

    let r = rdata_raw;
    put32(&mut file, r, 0x2028);
    put32(&mut file, r + 12, OS_DLL_NAME_RVA);
    put32(&mut file, r + 16, OS_IAT_QPF);
    for (i, (_, hint)) in OS_HINTS.iter().enumerate() {
        put64(&mut file, r + 0x28 + i * 8, *hint as u64);
        put64(&mut file, r + 0x70 + i * 8, *hint as u64);
    }
    write_cstr(&mut file, r + (OS_DLL_NAME_RVA - 0x2000) as usize, b"KERNEL32.dll");
    for (name, hint) in OS_HINTS {
        write_hint_name(&mut file, r + (*hint - 0x2000) as usize, name.as_bytes());
    }
    write_cstr(&mut file, r + (OS_STR_KERNEL32_RVA - 0x2000) as usize, b"KERNEL32.dll");
    write_cstr(&mut file, r + (OS_STR_QPF_RVA - 0x2000) as usize, b"QueryPerformanceFrequency");
    file
}

struct Asm {
    code: Vec<u8>,
}

impl Asm {
    fn rva(&self) -> u32 {
        GUEST_ENTRY_RVA + self.code.len() as u32
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn rip_disp(&self, len: u32, target: u32) -> [u8; 4] {
        let next = self.rva().wrapping_add(len);
        (target.wrapping_sub(next) as i32).to_le_bytes()
    }

    fn lea(&mut self, modrm: u8, target: u32) {
        let disp = self.rip_disp(7, target);
        self.bytes(&[0x48, 0x8D, modrm]);
        self.bytes(&disp);
    }

    fn call_iat(&mut self, slot: u32) {
        let disp = self.rip_disp(6, slot);
        self.bytes(&[0xFF, 0x15]);
        self.bytes(&disp);
    }

    fn mov_rax_rip(&mut self, target: u32) {
        let disp = self.rip_disp(7, target);
        self.bytes(&[0x48, 0x8B, 0x05]);
        self.bytes(&disp);
    }

    fn jcc32(&mut self, cond: u8) -> usize {
        self.bytes(&[0x0F, 0x80 | cond]);
        let at = self.code.len();
        self.bytes(&[0, 0, 0, 0]);
        at
    }

    fn patch(&mut self, at: usize, target: u32) {
        let next = GUEST_ENTRY_RVA + at as u32 + 4;
        let disp = target.wrapping_sub(next) as i32;
        self.code[at..at + 4].copy_from_slice(&disp.to_le_bytes());
    }

    fn mov_imm32(&mut self, rex_b: bool, reg_low: u8, imm: u32) {
        if rex_b {
            self.code.push(0x41);
        }
        self.code.push(0xB8 + reg_low);
        self.bytes(&imm.to_le_bytes());
    }
}

fn os_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let freq = clock::query_performance_frequency();
    debug_assert!(freq <= i32::MAX as u64);

    a.lea(0x0D, OS_FREQ_RVA);
    a.call_iat(OS_IAT_QPF);
    a.bytes(&[0x48, 0x85, 0xC0]);
    fail.push(a.jcc32(4));
    a.mov_rax_rip(OS_FREQ_RVA);
    // 48 81 F8 id: cmp rax, imm32. 48 3D is not the accumulator form in this decoder.
    a.bytes(&[0x48, 0x81, 0xF8]);
    a.bytes(&(freq as i32).to_le_bytes());
    fail.push(a.jcc32(5));

    a.lea(0x0D, OS_COUNTER_RVA);
    a.call_iat(OS_IAT_QPC);
    a.bytes(&[0x48, 0x85, 0xC0]);
    fail.push(a.jcc32(4));

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, 0x1000);
    a.mov_imm32(true, 0, (MEM_COMMIT | MEM_RESERVE) as u32);
    a.mov_imm32(true, 1, 0x04);
    a.call_iat(OS_IAT_VIRTUAL_ALLOC);
    a.bytes(&[0x48, 0xB9]);
    a.bytes(&memory::VM_BASE.to_le_bytes());
    a.bytes(&[0x48, 0x39, 0xC8]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, OS_STR_KERNEL32_RVA);
    a.call_iat(OS_IAT_GET_MODULE_HANDLE_A);
    a.bytes(&[0x48, 0x85, 0xC0]);
    fail.push(a.jcc32(4));
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.lea(0x15, OS_STR_QPF_RVA);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(OS_IAT_GET_PROC_ADDRESS);
    a.mov_imm32(false, 1, PROC_QUERY_PERFORMANCE_FREQUENCY as u32);
    a.bytes(&[0x48, 0x39, 0xC8]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, OS_STR_KERNEL32_RVA);
    a.call_iat(OS_IAT_LOAD_LIBRARY_A);
    a.bytes(&[0x48, 0x39, 0xD8]);
    fail.push(a.jcc32(5));

    a.bytes(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
    let fail_rva = a.rva();
    for at in fail {
        a.patch(at, fail_rva);
    }
    a.bytes(&[0x33, 0xC0, 0xC3]);
    a.code
}

fn write_section(file: &mut [u8], at: usize, name: &[u8], va: u32, raw: usize, raw_size: usize, chars: u32) {
    file[at..at + name.len()].copy_from_slice(name);
    put32(file, at + 8, raw_size as u32);
    put32(file, at + 12, va);
    put32(file, at + 16, raw_size as u32);
    put32(file, at + 20, raw as u32);
    put32(file, at + 36, chars);
}

fn write_cstr(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn write_hint_name(file: &mut [u8], at: usize, name: &[u8]) {
    write_cstr(file, at + 2, name);
}

fn put16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use pe64::imports::parse_import_report;

    struct ResetLastError;
    impl Drop for ResetLastError {
        fn drop(&mut self) {
            teb::set_last_error(0);
        }
    }

    #[test]
    fn dll_stem_strips_path_and_suffix() {
        assert_eq!(dll_stem(r"C:\Windows\System32\KERNEL32.DLL"), "kernel32");
        assert_eq!(dll_stem("kernelbase.dll"), "kernelbase");
        assert_eq!(dll_stem("USER32.dll"), "user32");
    }

    #[test]
    fn guest_program_imports_four_kernel32_slots() {
        let file = guest_program();
        assert_eq!(file.len(), 0x800);
        let img = pe64::parse(&file).unwrap();
        assert!(img.warnings.is_empty(), "{:?}", img.warnings);
        assert_eq!(img.optional.image_base, GUEST_IMAGE_BASE);
        assert_eq!(img.optional.address_of_entry_point, GUEST_ENTRY_RVA);
        let report = parse_import_report(&img, &file);
        assert!(report.imports.warnings.is_empty(), "{:?}", report.imports.warnings);
        assert_eq!(report.imports.dlls.len(), 1);
        let dll = &report.imports.dlls[0];
        assert_eq!(dll.name, "KERNEL32.dll");
        assert_eq!(dll.thunk_table_rva, 0x2028);
        assert_eq!(dll.iat_rva, GUEST_IAT_GET_LAST_ERROR);
        assert!(!dll.used_iat_fallback);
        let names: Vec<_> = dll
            .symbols
            .iter()
            .map(|s| match s {
                ImportSymbol::Name { name, .. } => name.as_str(),
                ImportSymbol::Ordinal(n) => panic!("unexpected ordinal {n}"),
            })
            .collect();
        assert_eq!(names, ["GetLastError", "SetLastError", "DoesNotExist", "GetTickCount64"]);

        let code = &file[0x400..0x41C];
        assert_call(code, 0x05, GUEST_IAT_SET_LAST_ERROR);
        assert_call(code, 0x0B, GUEST_IAT_GET_LAST_ERROR);
        assert_call(code, 0x13, GUEST_IAT_DOES_NOT_EXIST);
        assert_eq!(code[0x1B], 0xC3);
    }

    fn assert_call(code: &[u8], at: usize, target: u32) {
        assert_eq!(&code[at..at + 2], &[0xFF, 0x15], "call at {at:#x}");
        let disp = i32::from_le_bytes(code[at + 2..at + 6].try_into().unwrap());
        let next = GUEST_ENTRY_RVA + at as u32 + 6;
        assert_eq!(next.wrapping_add(disp as u32), target);
    }

    #[test]
    fn thunks_round_trip_last_error_and_log_the_rest() {
        let _reset = ResetLastError;
        let mut table = ThunkTable::from_pe(&guest_program()).unwrap();
        assert_eq!(table.slots.len(), 4);

        let first = table.invoke(GUEST_IAT_GET_TICK_COUNT64, GuestArgs::default(), 0, &mut []);
        let second = table.invoke(GUEST_IAT_GET_TICK_COUNT64, GuestArgs::default(), 0, &mut []);
        assert!(second >= first);
        assert!(table.log().is_empty());

        let set = table.invoke(
            GUEST_IAT_SET_LAST_ERROR,
            GuestArgs { rcx: 42, ..GuestArgs::default() },
            0,
            &mut [],
        );
        assert_eq!(set, 0);
        assert_eq!(table.invoke(GUEST_IAT_GET_LAST_ERROR, GuestArgs::default(), 0, &mut []), 42);
        assert_eq!(teb::get_last_error(), 42);

        assert_eq!(table.invoke(GUEST_IAT_DOES_NOT_EXIST, GuestArgs::default(), 0, &mut []), 0);
        assert!(table.log().iter().any(|line| line == "unimplemented import: KERNEL32.dll!DoesNotExist"));

        assert_eq!(table.invoke(0xDEAD, GuestArgs::default(), 0, &mut []), 0);
        assert!(table.log().iter().any(|line| line == "unimplemented import: slot 0xdead"));

        let c = table.emit_host_import();
        assert!(c.contains("static uint32_t host_last_error"));
        assert!(c.contains("host_last_error = (uint32_t)g->gpr[1]"));
        assert!(c.contains("g->gpr[0] = (uint64_t)host_last_error"));
        assert!(c.contains("clock_gettime(CLOCK_MONOTONIC, &ts)"));
        assert!(c.contains("unimplemented import: KERNEL32.dll!DoesNotExist"));
        assert!(c.contains("case 0x2060u:"));
    }

    #[test]
    fn guest_program_os_imports_eight_kernel32_slots() {
        let file = guest_program_os();
        assert_eq!(file.len(), 0xA00);
        assert!(os_code().len() <= 0x200, "code {}", os_code().len());
        let img = pe64::parse(&file).unwrap();
        assert!(img.warnings.is_empty(), "{:?}", img.warnings);
        assert_eq!(img.optional.image_base, GUEST_IMAGE_BASE);
        assert_eq!(img.optional.address_of_entry_point, GUEST_ENTRY_RVA);
        assert_eq!(img.optional.size_of_image, 0x4000);
        assert_eq!(img.sections.len(), 3);
        assert_eq!(img.sections[0].name(), ".text");
        assert_eq!(img.sections[1].name(), ".rdata");
        assert_eq!(img.sections[2].name(), ".data");
        assert_eq!(img.sections[2].virtual_address, OS_FREQ_RVA);
        assert_ne!(img.sections[2].characteristics & pe64::SCN_MEM_WRITE, 0);
        let report = parse_import_report(&img, &file);
        assert!(report.imports.warnings.is_empty(), "{:?}", report.imports.warnings);
        assert_eq!(report.imports.dlls.len(), 1);
        let dll = &report.imports.dlls[0];
        assert_eq!(dll.name, "KERNEL32.dll");
        assert_eq!(dll.iat_rva, OS_IAT_QPF);
        let names: Vec<_> = dll
            .symbols
            .iter()
            .map(|s| match s {
                ImportSymbol::Name { name, .. } => name.as_str(),
                ImportSymbol::Ordinal(n) => panic!("unexpected ordinal {n}"),
            })
            .collect();
        assert_eq!(names, OS_HINTS.iter().map(|(name, _)| *name).collect::<Vec<_>>());
    }

    #[test]
    fn pointer_thunks_write_guest_memory_and_return_handles() {
        let _reset = ResetLastError;
        let image = guest_program_os();
        let mut table = ThunkTable::from_pe(&image).unwrap();
        assert_eq!(table.slots.len(), 8);
        let mut mem = vec![0u8; 0x4000];
        mem[0x2000..0x2200].copy_from_slice(&image[0x600..0x800]);
        let base = GUEST_IMAGE_BASE;

        teb::set_last_error(7);
        let freq_va = base + OS_FREQ_RVA as u64;
        assert_eq!(
            table.invoke(OS_IAT_QPF, GuestArgs { rcx: freq_va, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap()), clock::query_performance_frequency());
        assert_eq!(teb::get_last_error(), 7);

        assert_eq!(table.invoke(OS_IAT_QPF, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());

        let counter = GuestArgs { rcx: base + OS_COUNTER_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(OS_IAT_QPC, counter, base, &mut mem), 1);
        let first = u64::from_le_bytes(mem[0x3008..0x3010].try_into().unwrap());
        assert_eq!(table.invoke(OS_IAT_QPC, counter, base, &mut mem), 1);
        let second = u64::from_le_bytes(mem[0x3008..0x3010].try_into().unwrap());
        assert!(second >= first);

        let none = GuestArgs { rdx: 0x1000, r8: 0, r9: 0x04, ..GuestArgs::default() };
        assert_eq!(table.invoke(OS_IAT_VIRTUAL_ALLOC, none, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let zero = GuestArgs { rdx: 0, r8: MEM_COMMIT | MEM_RESERVE, r9: 0x04, ..GuestArgs::default() };
        assert_eq!(table.invoke(OS_IAT_VIRTUAL_ALLOC, zero, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let alloc = GuestArgs { rdx: 0x1000, r8: MEM_COMMIT | MEM_RESERVE, r9: 0x04, ..GuestArgs::default() };
        let vm = table.invoke(OS_IAT_VIRTUAL_ALLOC, alloc, base, &mut mem);
        assert_ne!(vm, 0);
        let region = table.vm.region(vm).unwrap();
        assert_eq!(region.reserve_size, memory::ALLOC_GRANULARITY);
        assert_eq!(region.requested, memory::GUEST_PAGE);
        assert_eq!(table.vm.committed_bytes(vm), memory::GUEST_PAGE);
        assert_eq!(
            prot_from_page(0x04),
            memory::Prot { read: true, write: true, execute: false }
        );

        let kernel = GuestArgs { rcx: base + OS_STR_KERNEL32_RVA as u64, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(OS_IAT_GET_MODULE_HANDLE_A, kernel, base, &mut mem), MODULE_KERNEL32);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(OS_IAT_GET_MODULE_HANDLE_A, GuestArgs::default(), base, &mut mem), base);
        assert_eq!(teb::get_last_error(), 7);

        let user = b"USER32.dll\0";
        mem[0x3040..0x3040 + user.len()].copy_from_slice(user);
        assert_eq!(
            table.invoke(
                OS_IAT_GET_MODULE_HANDLE_A,
                GuestArgs { rcx: base + 0x3040, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_MOD_NOT_FOUND);
        assert!(table.log().is_empty());

        let wide = "KernelBase.DLL";
        let mut at = 0x3010usize;
        for unit in wide.encode_utf16() {
            mem[at..at + 2].copy_from_slice(&unit.to_le_bytes());
            at += 2;
        }
        assert_eq!(
            table.invoke(
                OS_IAT_GET_MODULE_HANDLE_W,
                GuestArgs { rcx: base + 0x3010, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            MODULE_KERNELBASE
        );

        assert_eq!(table.invoke(OS_IAT_LOAD_LIBRARY_A, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(OS_IAT_LOAD_LIBRARY_A, kernel, base, &mut mem), MODULE_KERNEL32);

        let proc_args = GuestArgs {
            rcx: MODULE_KERNEL32,
            rdx: base + OS_STR_QPF_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(OS_IAT_GET_PROC_ADDRESS, proc_args, base, &mut mem), PROC_QUERY_PERFORMANCE_FREQUENCY);
        let unknown = b"Nope\0";
        mem[0x3060..0x3060 + unknown.len()].copy_from_slice(unknown);
        assert_eq!(
            table.invoke(
                OS_IAT_GET_PROC_ADDRESS,
                GuestArgs { rcx: MODULE_KERNEL32, rdx: base + 0x3060, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_PROC_NOT_FOUND);
        assert!(table.log().is_empty());
        assert_eq!(
            table.invoke(
                OS_IAT_GET_PROC_ADDRESS,
                GuestArgs { rcx: MODULE_KERNEL32, rdx: 1, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_PROC_NOT_FOUND);
        assert!(table.log().is_empty());
    }
}
