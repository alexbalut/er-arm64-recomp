//! Import thunks for recompiled calls through the IAT.
//!
//! The table is built from the PE import directories. Implemented names call
//! host code: last-error, timing, the process heap, TLS, critical sections,
//! virtual memory, command line and startup info, narrow/wide conversion,
//! a USER32 window and a short message loop, one open file, a directory
//! walk, the process current directory, process and thread ids, events,
//! process environment strings, process and thread pseudo-handles, local
//! time and file-time conversion, VirtualQuery, module
//! lookup, and the offline Steam exports. Everything else is logged and
//! returns 0. Guest bytes are not executed.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use pe64::imports::{parse_import_report, ImportSymbol};
use pe64::{
    COFF_HEADER_SIZE, DATA_DIRECTORY_SIZE, DIR_IMPORT, MACHINE_AMD64, MAGIC_PE32_PLUS, PE32PLUS_FIXED_SIZE,
    PE_SIGNATURE, SCN_CNT_CODE, SCN_CNT_INITIALIZED_DATA, SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE,
    SECTION_HEADER_SIZE,
};

use crate::clock;
use crate::memory::{self, Prot, VirtMap};
use crate::steam::OfflineSteam;
use crate::teb;
use crate::threads::GuestEvent;
use crate::window;

const MEM_COMMIT: u64 = 0x1000;
const MEM_RESERVE: u64 = 0x2000;
const MEM_RELEASE: u64 = 0x8000;
const PAGE_READWRITE: u32 = 0x04;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_CANNOT_FIND_WND_CLASS: u32 = 1407;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const WAIT_OBJECT_0: u64 = 0;
const WAIT_TIMEOUT: u64 = 0x102;
const WAIT_FAILED: u64 = 0xFFFF_FFFF;
const EVENT_CAP: usize = 8;
const ENV_CAP: usize = 16;
const ENV_NAME_MAX: usize = 63;
const ENV_VALUE_MAX: usize = 191;
const GENERIC_READ: u64 = 0x8000_0000;
const GENERIC_WRITE: u64 = 0x4000_0000;
const OPEN_EXISTING: u64 = 3;
const CREATE_ALWAYS: u64 = 2;
const FILE_ATTRIBUTE_DATA_CB: u64 = 36;
const FILE_TYPE_DISK: u64 = 1;
const TEMP_PATH: &str = "\\Temp\\";
const MEM_FREE: u32 = 0x10000;
const MEM_PRIVATE: u32 = 0x20000;
const MEM_IMAGE: u32 = 0x0100_0000;
const PAGE_EXECUTE_READ: u32 = 0x20;
const MBI_CB: u64 = 48;
const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
const CONSOLE_MODE_INPUT: u32 = 7;
const CONSOLE_MODE_OUTPUT: u32 = 3;
const ERROR_DIR_NOT_EMPTY: u32 = 145;
const ERROR_DIRECTORY: u32 = 267;
const ERROR_FILE_EXISTS: u32 = 80;
const MOVEFILE_REPLACE_EXISTING: u64 = 1;
const MOVEFILE_COPY_ALLOWED: u64 = 2;
const FILE_INFO_CB: u64 = 52;
const TEMP_NAME_CHARS: u64 = 260;
/// `GetStdHandle(STD_INPUT_HANDLE)`.
pub const STDIN_HANDLE: u64 = 0x0000_0001_0000_0070;
/// `GetStdHandle(STD_OUTPUT_HANDLE)`.
pub const STDOUT_HANDLE: u64 = 0x0000_0001_0000_0071;
/// `GetStdHandle(STD_ERROR_HANDLE)`.
pub const STDERR_HANDLE: u64 = 0x0000_0001_0000_0072;
const STD_HANDLES: [u64; 3] = [STDIN_HANDLE, STDOUT_HANDLE, STDERR_HANDLE];
const CONSOLE_INPUT: &str = "Hi";
const CONSOLE_OUT_CAP: usize = 256;
const CONIO_STDOUT: u64 = 0x80;
const CPINFO_CB: u64 = 18;
const CT_CTYPE1: u64 = 1;
const C1_UPPER: u16 = 0x0001;
const C1_LOWER: u16 = 0x0002;
const C1_DIGIT: u16 = 0x0004;
const C1_SPACE: u16 = 0x0008;
const C1_PUNCT: u16 = 0x0010;
const C1_CNTRL: u16 = 0x0020;
const C1_BLANK: u16 = 0x0040;
const C1_XDIGIT: u16 = 0x0080;
const C1_ALPHA: u16 = 0x0100;
const C1_DEFINED: u16 = 0x0200;
const NORM_IGNORECASE: u64 = 1;
const CSTR_LESS_THAN: u64 = 1;
const CSTR_EQUAL: u64 = 2;
const CSTR_GREATER_THAN: u64 = 3;
const LOCALE_INVARIANT: u64 = 0x007F;
const LCID_INSTALLED: u32 = 1;
const LCID_SUPPORTED: u32 = 2;
const LOCALE_ILANGUAGE: u32 = 1;
const LOCALE_IDEFAULTCODEPAGE: u32 = 0x0B;
const LOCALE_SISO639LANGNAME: u32 = 0x59;
const LOCALE_NOUSEROVERRIDE: u32 = 0x8000_0000;
const LCMAP_LOWERCASE: u32 = 0x100;
const LCMAP_UPPERCASE: u32 = 0x200;
const LCMAP_LINGUISTIC_CASING: u32 = 0x0100_0000;
const DATE_SHORTDATE: u32 = 1;
const DATE_LONGDATE: u32 = 2;
const DATE_YEARMONTH: u32 = 8;
const TIME_NOMINUTESORSECONDS: u32 = 1;
const TIME_NOSECONDS: u32 = 2;
const TIME_NOTIMEMARKER: u32 = 4;
const TIME_FORCE24HOURFORMAT: u32 = 8;
const COMPUTER_NAME: &str = "ER";
const SYSTEM_DIR: &str = "C:\\Windows\\System32";
const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x200;
const FORMAT_MESSAGE_FROM_STRING: u32 = 0x400;
const FORMAT_MESSAGE_FLAGS: u32 = FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_FROM_STRING;
const TZ_INFO_CB: u64 = 172;
const TZ_STANDARD_BIAS: u64 = 84;
const TIME_ZONE_ID_UNKNOWN: u64 = 0;
const TIME_ZONE_ID_INVALID: u64 = 0xFFFF_FFFF;
const EXCEPTION_NONCONTINUABLE: u32 = 0x1;
const EXCEPTION_MAXIMUM_PARAMETERS: u32 = 15;
const VEH_CAP: usize = 4;
const VEH_HANDLE_BASE: u64 = 0xC0;
const CONTEXT_AMD64_CB: u64 = 0x4D0;
const CONTEXT_FLAGS_OFF: u64 = 0x30;
const CONTEXT_RIP_OFF: u64 = 0xF8;
const CONTEXT_AMD64: u32 = 0x0010_0000;
const UNW_FLAG_MASK: u32 = 0x7;
const POINTER_COOKIE: u64 = 0xA5A5_5A5A_A5A5_5A5A;
const CREATE_SUSPENDED: u64 = 4;
const THREAD_CAP: usize = 4;
const THREAD_HANDLE_BASE: u64 = 0x0000_0001_0000_0090;
const THREAD_ID_BASE: u32 = 0x1001;
const MODULE_EX_PIN: u32 = 1;
const MODULE_EX_UNCHANGED: u32 = 2;
const MODULE_EX_FROM_ADDRESS: u32 = 4;
const MODULE_EX_FLAGS: u32 = MODULE_EX_PIN | MODULE_EX_UNCHANGED | MODULE_EX_FROM_ADDRESS;
const CTRL_CAP: usize = 4;
const PIPE_CAP: usize = 2;
const PIPE_DEFAULT: u32 = 256;
const PIPE_SIZE_CAP: u64 = 4096;
const PIPE_READ_BASE: u64 = 0x0000_0001_0000_00A0;
const DRIVE_NO_ROOT_DIR: u64 = 1;
const DRIVE_FIXED: u64 = 3;
const DISK_FREE: u64 = 0x4000_0000;
const DISK_TOTAL: u64 = 0x8000_0000;
const SECTORS_PER_CLUSTER: u32 = 8;
const BYTES_PER_SECTOR: u32 = 512;
const FREE_CLUSTERS: u32 = 0x4_0000;
const TOTAL_CLUSTERS: u32 = 0x8_0000;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_IO_INCOMPLETE: u32 = 996;
const OVERLAPPED_CB: u64 = 32;
const CANCEL_CAP: usize = 8;
const HANDLE_FLAG_INHERIT: u32 = 1;
const HANDLE_FLAG_PROTECT_FROM_CLOSE: u32 = 2;
const HANDLE_FLAG_MASK: u32 = HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE;
const DUPLICATE_CLOSE_SOURCE: u32 = 1;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const DUPLICATE_OPTIONS: u32 = DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS;
const DUP_CAP: usize = 4;
const DUP_HANDLE_BASE: u64 = 0x0000_0001_0000_00B0;
const TIMER_QUEUE_CAP: usize = 8;
const TIMER_CAP: usize = 16;
const TIMER_CHANGE_CAP: usize = 16;
const TIMER_DELETE_CAP: usize = 16;
const WAIT_CAP: usize = 8;
const APC_CAP: usize = 16;
const GLOBAL_CAP: usize = 32;
const GLOBAL_ALIGN: u64 = 16;
const GMEM_MOVEABLE: u32 = 0x0002;
const GMEM_ZEROINIT: u32 = 0x0040;
const GMEM_FLAGS: u32 = GMEM_MOVEABLE | GMEM_ZEROINIT;
/// Flags for `LocalAlloc`: 0, `LMEM_FIXED` (0x0001), or combined with `LMEM_ZEROINIT` (0x0040).
pub const LMEM_FIXED: u32 = 0x0001;
pub const LMEM_ZEROINIT: u32 = 0x0040;
const LOCAL_CAP: usize = 32;
/// First `GlobalAlloc(GMEM_MOVEABLE, ...)` handle. Later blocks add their index.
pub const GLOBAL_HANDLE_BASE: u64 = 0x0000_0001_0000_0100;
/// First non-fixed `LocalAlloc` handle. Later slots add their index.
pub const LOCAL_ALLOC_BASE: u64 = 0x0000_0001_0000_0200;
/// How many fiber pointers `DeleteFiber` records. The pointers are not run.
const FIBER_CAP: usize = 4;
/// Fiber pointer the synthetic guest passes to `DeleteFiber`.
pub const FIBER_SAMPLE: u64 = 0x11;
/// First synthetic global allocation pointer.
pub const GLOBAL_PTR_BASE: u64 = 0x0000_0004_0000_0000;
/// First `CreateTimerQueue` handle. Later queues add their slot index.
pub const TIMER_QUEUE_HANDLE_BASE: u64 = 0x0000_0001_0000_00D0;
/// First `CreateTimerQueueTimer` handle. Later timers add their slot index.
pub const TIMER_HANDLE_BASE: u64 = 0x0000_0001_0000_00E0;
/// First `RegisterWaitForSingleObject` handle. Later waits add their sequence.
pub const WAIT_HANDLE_BASE: u64 = 0x0000_0001_0000_00F0;
const VERSION_W_CB: u64 = 276;
const VERSION_EX_W_CB: u64 = 284;
const VERSION_MAJOR: u32 = 10;
const VERSION_MINOR: u32 = 0;
const VERSION_BUILD: u32 = 19045;
const VERSION_PLATFORM: u32 = 2;
const VERSION_PRODUCT_TYPE: u8 = 1;
const ERROR_OLD_WIN_VERSION: u32 = 1150;
const VER_MINORVERSION: u32 = 0x0001;
const VER_MAJORVERSION: u32 = 0x0002;
const VER_BUILDNUMBER: u32 = 0x0004;
const VER_PLATFORMID: u32 = 0x0008;
const VER_SERVICEPACKMINOR: u32 = 0x0010;
const VER_SERVICEPACKMAJOR: u32 = 0x0020;
const VER_SUITENAME: u32 = 0x0040;
const VER_PRODUCT_TYPE: u32 = 0x0080;
const VER_TYPES: u32 = VER_MINORVERSION
    | VER_MAJORVERSION
    | VER_BUILDNUMBER
    | VER_PLATFORMID
    | VER_SERVICEPACKMINOR
    | VER_SERVICEPACKMAJOR
    | VER_SUITENAME
    | VER_PRODUCT_TYPE;
const VER_EQUAL: u64 = 1;
const VER_GREATER: u64 = 2;
const VER_GREATER_EQUAL: u64 = 3;
const VER_LESS: u64 = 4;
const VER_LESS_EQUAL: u64 = 5;
const VER_AND: u64 = 6;
const VER_OR: u64 = 7;
const SLIST_HEADER_CB: u64 = 16;
const SLIST_ENTRY_CB: u64 = 8;
const SYSTEM_LPI_CB: u64 = 32;
const SYSTEM_LPI_PROCESSOR_MASK: u64 = 1;
const SYSTEM_INFO_CB: u64 = 48;
const SYSTEM_INFO_ARCH: u16 = 9;
const SYSTEM_INFO_PAGE_SIZE: u32 = 4096;
const SYSTEM_INFO_MIN_ADDR: u64 = 0x10000;
const SYSTEM_INFO_MAX_ADDR: u64 = 0x0000_7FFF_FFFE_FFFF;
const SYSTEM_INFO_PROCESSOR_MASK: u64 = 1;
const SYSTEM_INFO_PROCESSORS: u32 = 1;
const SYSTEM_INFO_PROCESSOR_TYPE: u32 = 8664;
const SYSTEM_INFO_GRANULARITY: u32 = 65536;
const SYSTEM_INFO_LEVEL: u16 = 6;
const SYSTEM_INFO_REVISION: u16 = 0;
const NUMA_HIGHEST_NODE: u32 = 0;
const PF_COMPARE_EXCHANGE_DOUBLE: u32 = 2;
const PF_XMMI_INSTRUCTIONS_AVAILABLE: u32 = 6;
const PF_RDTSC_INSTRUCTION_AVAILABLE: u32 = 8;
const PF_XMMI64_INSTRUCTIONS_AVAILABLE: u32 = 10;
const PF_NX_ENABLED: u32 = 12;
const PF_SSE3_INSTRUCTIONS_AVAILABLE: u32 = 13;
const PF_COMPARE_EXCHANGE128: u32 = 14;
const PF_XSAVE_ENABLED: u32 = 17;
const PF_FASTFAIL_AVAILABLE: u32 = 23;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const FLAG_CAP: usize = 16;
const INVALID_HANDLE: u64 = u64::MAX;
const INVALID_FILE_ATTRIBUTES: u64 = 0xFFFF_FFFF;
const INVALID_SET_FILE_POINTER: u64 = 0xFFFF_FFFF;
const FIND_DATA_CB: u64 = 592;
const FIND_NAME_OFF: u64 = 44;
const FILE_BEGIN: u32 = 0;
const FILE_CURRENT: u32 = 1;
const FILE_END: u32 = 2;
const FILE_READ_CAP: usize = 4096;
const NAME_CAP: usize = 259;
const HEAP_ALIGN: u64 = 16;
const HEAP_ENTRY_CB: u64 = 40;
const PROCESS_HEAP_ENTRY_BUSY: u16 = 4;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const CS_SIZE: u64 = 40;
const STARTUPINFO_CB: u32 = 104;
const WNDCLASSEX_CB: u32 = 80;
const CP_UTF8: u64 = 65001;

/// Fake `HMODULE` for `kernel32`. The same value is emitted into the C thunk.
pub const MODULE_KERNEL32: u64 = 0x0000_0001_0000_0001;
/// Fake `HMODULE` for `kernelbase`.
pub const MODULE_KERNELBASE: u64 = 0x0000_0001_0000_0002;
/// `GetProcAddress` cookie for `QueryPerformanceFrequency`. Not a guest code address.
pub const PROC_QUERY_PERFORMANCE_FREQUENCY: u64 = 0x1_0005;
/// `GetProcessHeap` handle. Stable across the Rust thunk and the emitted C copy.
pub const HEAP_HANDLE: u64 = 0x0000_0001_0000_0010;
/// First `HeapAlloc` address in a fresh thunk table. The guest must not dereference it.
pub const HEAP_BASE: u64 = 0x0000_0003_0000_0000;
/// `RegisterClassExW` atom.
pub const CLASS_ATOM: u64 = 0xC001;
/// `CreateWindowExW` handle returned after the AppKit window has been shown.
pub const HWND_GUEST: u64 = 0x0000_0001_0000_0030;
/// `CreateFileW` handle for the one open file.
pub const FILE_HANDLE: u64 = 0x0000_0001_0000_0040;
/// `FindFirstFileW` handle for the one live directory search.
pub const FIND_HANDLE: u64 = 0x0000_0001_0000_0050;
/// RVA of the UTF-16 command line in [`guest_program_startup`].
pub const CMDLINE_RVA: u32 = 0x3100;
/// Command line `GetCommandLineW` points at when that RVA is inside the image.
pub const CMDLINE_TEXT: &str = "guest.exe";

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

/// IAT base of [`guest_program_crt`]. The fifteen names in [`CRT_NAMES`] follow, 8 bytes apart.
pub const CRT_IAT: u32 = 0x20A8;
/// IAT base of [`guest_program_startup`].
pub const STARTUP_IAT: u32 = 0x2050;
/// IAT base of [`guest_program_window`].
pub const WINDOW_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_steam`].
pub const STEAM_IAT: u32 = 0x2040;

/// KERNEL32 names imported by [`guest_program_crt`], in call order.
pub const CRT_NAMES: &[&str] = &[
    "GetProcessHeap",
    "HeapAlloc",
    "HeapReAlloc",
    "HeapFree",
    "TlsAlloc",
    "TlsSetValue",
    "TlsGetValue",
    "TlsFree",
    "InitializeCriticalSection",
    "EnterCriticalSection",
    "LeaveCriticalSection",
    "DeleteCriticalSection",
    "VirtualAlloc",
    "VirtualProtect",
    "VirtualFree",
];
/// KERNEL32 names imported by [`guest_program_startup`], in call order.
pub const STARTUP_NAMES: &[&str] = &[
    "GetStartupInfoW",
    "GetCommandLineW",
    "MultiByteToWideChar",
    "WideCharToMultiByte",
];
/// USER32 names imported by [`guest_program_window`], in call order.
pub const WINDOW_NAMES: &[&str] = &["RegisterClassExW", "CreateWindowExW", "PeekMessageW"];
/// steam_api64 names imported by [`guest_program_steam`], in call order.
pub const STEAM_NAMES: &[&str] = &["SteamAPI_Init", "SteamAPI_RestartAppIfNecessary"];

/// IAT base of [`guest_program_file`].
pub const FILE_IAT: u32 = 0x2058;
/// IAT base of [`guest_program_tick`].
pub const TICK_IAT: u32 = 0x2038;
/// IAT base of [`guest_program_message`].
pub const MSG_IAT: u32 = 0x2060;

/// KERNEL32 names imported by [`guest_program_file`], in call order.
pub const FILE_NAMES: &[&str] = &[
    "CreateFileW",
    "ReadFile",
    "CloseHandle",
    "GetFileAttributesW",
    "GetModuleFileNameW",
];
/// KERNEL32 name imported by [`guest_program_tick`].
pub const TICK_NAMES: &[&str] = &["GetTickCount"];
/// USER32 names imported by [`guest_program_message`], in call order.
pub const MSG_NAMES: &[&str] = &[
    "RegisterClassExW",
    "CreateWindowExW",
    "ShowWindow",
    "GetMessageW",
    "DispatchMessageW",
    "DefWindowProcW",
];

/// `.rdata` UTF-16 path `guest.txt` in [`guest_program_file`].
pub const FILE_PATH_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 path `nope.txt`.
pub const FILE_MISSING_RVA: u32 = 0x2320;
/// `.data` bytes filled by `ReadFile`.
pub const FILE_BUF_RVA: u32 = 0x3000;
/// `.data` dword written with the number of bytes read.
pub const FILE_READ_RVA: u32 = 0x3020;
/// `.data` wide buffer filled by `GetModuleFileNameW`.
pub const FILE_NAME_RVA: u32 = 0x3040;

/// IAT base of [`guest_program_dir`].
pub const DIR_IAT: u32 = 0x2068;
/// IAT base of [`guest_program_path`].
pub const PATH_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_proc`].
pub const PROC_IAT: u32 = 0x2050;

/// KERNEL32 names imported by [`guest_program_dir`], in call order.
pub const DIR_NAMES: &[&str] = &[
    "CreateFileW",
    "GetFileSizeEx",
    "SetFilePointer",
    "CloseHandle",
    "FindFirstFileW",
    "FindNextFileW",
    "FindClose",
];
/// KERNEL32 names imported by [`guest_program_path`], in call order.
pub const PATH_NAMES: &[&str] = &["GetCurrentDirectoryW", "SetCurrentDirectoryW", "GetFullPathNameW"];
/// KERNEL32 names imported by [`guest_program_proc`], in call order.
pub const PROC_NAMES: &[&str] = &[
    "GetCurrentProcessId",
    "GetCurrentThreadId",
    "GetSystemTimeAsFileTime",
    "Sleep",
];

/// `.rdata` UTF-16 `guest.txt` in [`guest_program_dir`].
pub const DIR_PATH_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 pattern `*`.
pub const DIR_STAR_RVA: u32 = 0x2320;
/// `.data` `WIN32_FIND_DATAW`.
pub const DIR_FIND_RVA: u32 = 0x3000;
/// `.data` qword written by `GetFileSizeEx`.
pub const DIR_SIZE_RVA: u32 = 0x3280;

/// `.rdata` directory name `Game` in [`guest_program_path`].
pub const PATH_GAME_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 `..`.
pub const PATH_DOTDOT_RVA: u32 = 0x2320;
/// `.rdata` file name `Save.DAT`.
pub const PATH_FILE_RVA: u32 = 0x2340;
/// `.data` buffer for `GetCurrentDirectoryW`.
pub const PATH_CWD_RVA: u32 = 0x3000;
/// `.data` buffer for `GetFullPathNameW`.
pub const PATH_FULL_RVA: u32 = 0x3100;
/// `.data` pointer written through `lpFilePart`.
pub const PATH_PART_RVA: u32 = 0x3200;
/// `.data` `FILETIME` in [`guest_program_proc`].
pub const PROC_TIME_RVA: u32 = 0x3000;

/// IAT base of [`guest_program_event`].
pub const EVENT_IAT: u32 = 0x2050;
/// IAT base of [`guest_program_env`].
pub const ENV_IAT: u32 = 0x2050;
/// IAT base of [`guest_program_pseudo`].
pub const PSEUDO_IAT: u32 = 0x2040;
/// First `CreateEventW` handle. Later events add their slot index.
pub const EVENT_HANDLE_BASE: u64 = 0x0000_0001_0000_0060;
/// `GetCurrentProcess` pseudo-handle.
pub const CURRENT_PROCESS: u64 = u64::MAX;
/// `GetCurrentThread` pseudo-handle.
pub const CURRENT_THREAD: u64 = u64::MAX - 1;

/// KERNEL32 names imported by [`guest_program_event`], in call order.
pub const EVENT_NAMES: &[&str] = &["CreateEventW", "SetEvent", "ResetEvent", "WaitForSingleObject"];
/// KERNEL32 names imported by [`guest_program_env`], in call order.
pub const ENV_NAMES: &[&str] = &[
    "GetEnvironmentVariableW",
    "SetEnvironmentVariableW",
    "GetEnvironmentStringsW",
    "FreeEnvironmentStringsW",
];
/// KERNEL32 names imported by [`guest_program_pseudo`], in call order.
pub const PSEUDO_NAMES: &[&str] = &["GetCurrentProcess", "GetCurrentThread"];

/// IAT base of [`guest_program_write`].
pub const WRITE_IAT: u32 = 0x2060;
/// IAT base of [`guest_program_time`].
pub const TIME_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_query`].
pub const QUERY_IAT: u32 = 0x2038;

/// KERNEL32 names imported by [`guest_program_write`], in call order.
pub const WRITE_NAMES: &[&str] = &[
    "GetTempPathW",
    "GetFileAttributesExW",
    "CreateFileW",
    "WriteFile",
    "GetFileType",
    "CloseHandle",
];
/// KERNEL32 names imported by [`guest_program_time`], in call order.
pub const TIME_NAMES: &[&str] = &["GetLocalTime", "FileTimeToSystemTime", "SystemTimeToFileTime"];
/// KERNEL32 name imported by [`guest_program_query`].
pub const QUERY_NAMES: &[&str] = &["VirtualQuery"];

/// `.rdata` UTF-16 `guest.txt` in [`guest_program_write`].
pub const WRITE_GUEST_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 `out.txt`.
pub const WRITE_OUT_RVA: u32 = 0x2320;
/// `.rdata` bytes written by `WriteFile`.
pub const WRITE_BYTES_RVA: u32 = 0x2340;
/// `.data` buffer filled by `GetTempPathW`.
pub const WRITE_TEMP_RVA: u32 = 0x3000;
/// `.data` `WIN32_FILE_ATTRIBUTE_DATA`.
pub const WRITE_ATTR_RVA: u32 = 0x3100;
/// `.data` dword written by `WriteFile`.
pub const WRITE_COUNT_RVA: u32 = 0x3140;

/// `.data` `SYSTEMTIME` filled by `GetLocalTime`.
pub const TIME_LOCAL_RVA: u32 = 0x3000;
/// `.data` `SYSTEMTIME` filled by `FileTimeToSystemTime`.
pub const TIME_SYS_RVA: u32 = 0x3020;
/// `.data` planted `FILETIME` of the Unix epoch.
pub const TIME_FILE_RVA: u32 = 0x3040;
/// `.data` `FILETIME` filled by `SystemTimeToFileTime`.
pub const TIME_OUT_RVA: u32 = 0x3050;

/// `.data` byte queried by [`guest_program_query`].
pub const QUERY_BYTE_RVA: u32 = 0x3000;
/// `.data` `MEMORY_BASIC_INFORMATION`.
pub const QUERY_MBI_RVA: u32 = 0x3100;

/// IAT base of [`guest_program_cp`].
pub const CP_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_console`].
pub const CONSOLE_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_mkdir`].
pub const MKDIR_IAT: u32 = 0x2048;

/// KERNEL32 names imported by [`guest_program_cp`], in call order.
pub const CP_NAMES: &[&str] = &["GetACP", "GetOEMCP", "IsValidCodePage"];
/// KERNEL32 names imported by [`guest_program_console`], in call order.
pub const CONSOLE_NAMES: &[&str] = &["GetStdHandle", "GetConsoleMode", "SetConsoleMode"];
/// KERNEL32 names imported by [`guest_program_mkdir`], in call order.
pub const MKDIR_NAMES: &[&str] = &["CreateDirectoryW", "DeleteFileW", "RemoveDirectoryW"];

/// `.data` dword filled by `GetConsoleMode`.
pub const CONSOLE_MODE_RVA: u32 = 0x3000;
/// `.rdata` UTF-16 directory `Save` in [`guest_program_mkdir`].
pub const MKDIR_DIR_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 file `note.txt`.
pub const MKDIR_FILE_RVA: u32 = 0x2320;

/// IAT base of [`guest_program_copy`].
pub const COPY_IAT: u32 = 0x2048;
/// IAT base of [`guest_program_end`].
pub const END_IAT: u32 = 0x2058;
/// IAT base of [`guest_program_search`].
pub const SEARCH_IAT: u32 = 0x2060;

/// KERNEL32 names imported by [`guest_program_copy`], in call order.
pub const COPY_NAMES: &[&str] = &["CopyFileW", "MoveFileW", "MoveFileExW"];
/// KERNEL32 names imported by [`guest_program_end`], in call order.
pub const END_NAMES: &[&str] =
    &["CreateFileW", "SetEndOfFile", "FlushFileBuffers", "GetFileInformationByHandle", "CloseHandle"];
/// KERNEL32 names imported by [`guest_program_search`], in call order.
pub const SEARCH_NAMES: &[&str] =
    &["CreateFileW", "SetFilePointerEx", "CloseHandle", "FindFirstFileExW", "FindClose", "GetTempFileNameW"];

/// `.rdata` UTF-16 source `guest.txt` in [`guest_program_copy`].
pub const COPY_SRC_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 destination `copy.txt`.
pub const COPY_COPY_RVA: u32 = 0x2320;
/// `.rdata` UTF-16 destination `moved.txt`.
pub const COPY_MOVED_RVA: u32 = 0x2340;
/// `.rdata` UTF-16 destination `final.txt`.
pub const COPY_FINAL_RVA: u32 = 0x2360;

/// `.rdata` UTF-16 file `guest.txt` in [`guest_program_end`].
pub const END_PATH_RVA: u32 = 0x2300;
/// `.data` `BY_HANDLE_FILE_INFORMATION`.
pub const END_INFO_RVA: u32 = 0x3000;

/// `.rdata` UTF-16 file `guest.txt` in [`guest_program_search`].
pub const SEARCH_PATH_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 pattern `*`.
pub const SEARCH_STAR_RVA: u32 = 0x2320;
/// `.rdata` UTF-16 directory `Game`.
pub const SEARCH_DIR_RVA: u32 = 0x2340;
/// `.rdata` UTF-16 prefix `er`.
pub const SEARCH_PREFIX_RVA: u32 = 0x2360;
/// `.data` qword written by `SetFilePointerEx`.
pub const SEARCH_PTR_RVA: u32 = 0x3000;
/// `.data` `WIN32_FIND_DATAW`, reused as the temp-name buffer after `FindClose`.
pub const SEARCH_DATA_RVA: u32 = 0x3100;

/// IAT base of [`guest_program_conio`].
pub const CONIO_IAT: u32 = 0x2058;
/// KERNEL32 names imported by [`guest_program_conio`], in call order.
pub const CONIO_NAMES: &[&str] = &["GetConsoleCP", "GetStdHandle", "ReadConsoleW", "WriteConsoleW", "SetStdHandle"];
/// `.rdata` UTF-16 text `Yo` written by `WriteConsoleW`.
pub const CONIO_TEXT_RVA: u32 = 0x2300;
/// `.data` wide buffer filled by `ReadConsoleW`.
pub const CONIO_BUF_RVA: u32 = 0x3000;
/// `.data` dword filled by `ReadConsoleW` and `WriteConsoleW`.
pub const CONIO_COUNT_RVA: u32 = 0x3020;

/// IAT base of [`guest_program_locale`].
pub const LOCALE_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_locale`], in call order.
pub const LOCALE_NAMES: &[&str] = &["GetCPInfo", "GetStringTypeW", "CompareStringW"];
/// `.rdata` UTF-16 character `A`.
pub const LOCALE_UPPER_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 character `a`.
pub const LOCALE_LOWER_RVA: u32 = 0x2320;
/// `.data` `CPINFO`.
pub const LOCALE_INFO_RVA: u32 = 0x3000;
/// `.data` word filled by `GetStringTypeW`.
pub const LOCALE_TYPE_RVA: u32 = 0x3020;

/// IAT base of [`guest_program_thread`].
pub const THREAD_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_thread`], in call order.
pub const THREAD_NAMES: &[&str] =
    &["InitializeCriticalSection", "TryEnterCriticalSection", "CreateThread", "GetModuleHandleExW"];
/// `.rdata` UTF-16 module name `kernel32`.
pub const THREAD_NAME_RVA: u32 = 0x2300;
/// `.data` critical section in [`guest_program_thread`].
pub const THREAD_CRIT_RVA: u32 = 0x3000;
/// `.data` dword filled by `CreateThread`.
pub const THREAD_ID_RVA: u32 = 0x3040;
/// `.data` module handle filled by `GetModuleHandleExW`.
pub const THREAD_MOD_RVA: u32 = 0x3048;

/// IAT base of [`guest_program_pipe`].
pub const PIPE_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_pipe`], in call order.
pub const PIPE_NAMES: &[&str] = &["ReadConsoleA", "SetConsoleCtrlHandler", "CreatePipe"];
/// `.data` bytes filled by `ReadConsoleA`.
pub const PIPE_BUF_RVA: u32 = 0x3000;
/// `.data` dword filled by `ReadConsoleA`.
pub const PIPE_COUNT_RVA: u32 = 0x3020;
/// `.data` read handle filled by `CreatePipe`.
pub const PIPE_READ_RVA: u32 = 0x3040;
/// `.data` write handle filled by `CreatePipe`.
pub const PIPE_WRITE_RVA: u32 = 0x3048;

/// IAT base of [`guest_program_disk`].
pub const DISK_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_disk`], in call order.
pub const DISK_NAMES: &[&str] = &["CreatePipe", "PeekNamedPipe", "GetDriveTypeW", "GetDiskFreeSpaceExW"];
/// `.data` read handle filled by `CreatePipe` in [`guest_program_disk`].
pub const DISK_READ_RVA: u32 = 0x3000;
/// `.data` write handle filled by `CreatePipe` in [`guest_program_disk`].
pub const DISK_WRITE_RVA: u32 = 0x3008;
/// `.data` three dwords filled by `PeekNamedPipe`.
pub const DISK_PEEK_RVA: u32 = 0x3020;
/// `.data` free-byte count filled by `GetDiskFreeSpaceExW`.
pub const DISK_FREE_RVA: u32 = 0x3030;
/// `.data` total-byte count filled by `GetDiskFreeSpaceExW`.
pub const DISK_TOTAL_RVA: u32 = 0x3038;
/// `.data` total-free count filled by `GetDiskFreeSpaceExW`.
pub const DISK_TOTAL_FREE_RVA: u32 = 0x3040;

/// IAT base of [`guest_program_io`].
pub const IO_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_io`], in call order.
pub const IO_NAMES: &[&str] = &["CreatePipe", "GetDiskFreeSpaceW", "CancelIo", "GetOverlappedResult"];
/// `.data` read handle filled by `CreatePipe` in [`guest_program_io`].
pub const IO_READ_RVA: u32 = 0x3000;
/// `.data` write handle filled by `CreatePipe` in [`guest_program_io`].
pub const IO_WRITE_RVA: u32 = 0x3008;
/// `.data` sectors-per-cluster dword filled by `GetDiskFreeSpaceW`.
pub const IO_SECTORS_RVA: u32 = 0x3010;
/// `.data` bytes-per-sector dword filled by `GetDiskFreeSpaceW`.
pub const IO_BYTES_RVA: u32 = 0x3014;
/// `.data` free-cluster dword filled by `GetDiskFreeSpaceW`.
pub const IO_FREE_RVA: u32 = 0x3018;
/// `.data` total-cluster dword filled by `GetDiskFreeSpaceW`.
pub const IO_TOTAL_RVA: u32 = 0x301C;
/// `.data` `OVERLAPPED` passed to `GetOverlappedResult`. It is not completed.
pub const IO_OVERLAPPED_RVA: u32 = 0x3020;
/// `.data` byte-count dword. `GetOverlappedResult` leaves it unchanged.
pub const IO_TRANSFERRED_RVA: u32 = 0x3040;

/// IAT base of [`guest_program_handle`].
pub const HANDLE_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_handle`], in call order.
pub const HANDLE_NAMES: &[&str] = &["CreatePipe", "DuplicateHandle", "SetHandleInformation"];
/// `.data` read handle filled by `CreatePipe` in [`guest_program_handle`].
pub const HANDLE_READ_RVA: u32 = 0x3000;
/// `.data` write handle filled by `CreatePipe` in [`guest_program_handle`].
pub const HANDLE_WRITE_RVA: u32 = 0x3008;
/// `.data` handle filled by `DuplicateHandle`.
pub const HANDLE_DUP_RVA: u32 = 0x3010;

/// IAT base of [`guest_program_map`].
pub const MAP_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_map`], in call order.
pub const MAP_NAMES: &[&str] = &["IsValidLocale", "GetLocaleInfoW", "LCMapStringW"];
/// `.rdata` UTF-16 source `Ab` for `LCMapStringW`.
pub const MAP_SRC_RVA: u32 = 0x2300;
/// `.data` wide buffer filled by `GetLocaleInfoW`.
pub const MAP_INFO_RVA: u32 = 0x3000;
/// `.data` wide buffer filled by `LCMapStringW`.
pub const MAP_DEST_RVA: u32 = 0x3020;

/// IAT base of [`guest_program_lcid`].
pub const LCID_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_lcid`], in call order.
pub const LCID_NAMES: &[&str] = &[
    "GetUserDefaultLCID",
    "GetUserDefaultLangID",
    "GetSystemDefaultLCID",
    "GetSystemDefaultLangID",
];

/// IAT base of [`guest_program_date`].
pub const DATE_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_date`], in call order.
pub const DATE_NAMES: &[&str] = &["EnumSystemLocalesW", "GetDateFormatW", "GetTimeFormatW"];
/// `.rdata` `SYSTEMTIME` read by the date and time guests.
pub const DATE_ST_RVA: u32 = 0x2300;
/// `.data` wide buffer filled by `GetDateFormatW`.
pub const DATE_OUT_RVA: u32 = 0x3000;
/// `.data` wide buffer filled by `GetTimeFormatW`.
pub const STAMP_OUT_RVA: u32 = 0x3020;

/// IAT base of [`guest_program_sysinfo`].
pub const SYSINFO_IAT: u32 = 0x2040;
/// KERNEL32 names imported by [`guest_program_sysinfo`], in call order.
pub const SYSINFO_NAMES: &[&str] = &["GetComputerNameW", "GetSystemDirectoryW"];
/// `.data` wide buffer filled by `GetComputerNameW`.
pub const SYSINFO_NAME_RVA: u32 = 0x3000;
/// `.data` dword size filled by `GetComputerNameW`.
pub const SYSINFO_SIZE_RVA: u32 = 0x3020;
/// `.data` wide buffer filled by `GetSystemDirectoryW`.
pub const SYSINFO_DIR_RVA: u32 = 0x3040;

/// IAT base of [`guest_program_debug`].
pub const DEBUG_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_debug`], in call order.
pub const DEBUG_NAMES: &[&str] = &[
    "FormatMessageW",
    "OutputDebugStringW",
    "FormatMessageA",
    "OutputDebugStringA",
];
/// `.rdata` UTF-16 source `Hi` for `FormatMessageW`.
pub const DEBUG_SRC_W_RVA: u32 = 0x2300;
/// `.rdata` narrow source `Hi` for `FormatMessageA`.
pub const DEBUG_SRC_A_RVA: u32 = 0x2320;
/// `.data` wide buffer filled by `FormatMessageW`.
pub const DEBUG_OUT_W_RVA: u32 = 0x3000;
/// `.data` narrow buffer filled by `FormatMessageA`.
pub const DEBUG_OUT_A_RVA: u32 = 0x3100;

/// IAT base of [`guest_program_zone`].
pub const ZONE_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_zone`], in call order.
pub const ZONE_NAMES: &[&str] = &[
    "FileTimeToLocalFileTime",
    "LocalFileTimeToFileTime",
    "GetTimeZoneInformation",
    "SystemTimeToTzSpecificLocalTime",
];
/// `.rdata` Unix-epoch `FILETIME`.
pub const ZONE_FILE_RVA: u32 = 0x2300;
/// `.rdata` `SYSTEMTIME` converted with a null zone.
pub const ZONE_ST_RVA: u32 = 0x2320;
/// `.data` `FILETIME` filled by `FileTimeToLocalFileTime`.
pub const ZONE_LOCAL_RVA: u32 = 0x3000;
/// `.data` `FILETIME` filled by `LocalFileTimeToFileTime`.
pub const ZONE_BACK_RVA: u32 = 0x3010;
/// `.data` `TIME_ZONE_INFORMATION` filled by `GetTimeZoneInformation`.
pub const ZONE_INFO_RVA: u32 = 0x3100;
/// `.data` `SYSTEMTIME` filled by `SystemTimeToTzSpecificLocalTime`.
pub const ZONE_SYS_RVA: u32 = 0x3200;

/// IAT base of [`guest_program_exc`].
pub const EXC_IAT: u32 = 0x2058;
/// KERNEL32 names imported by [`guest_program_exc`], in call order.
pub const EXC_NAMES: &[&str] = &[
    "RaiseException",
    "SetUnhandledExceptionFilter",
    "UnhandledExceptionFilter",
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
];
/// `.rdata` byte used as a filter pointer. The runtime does not call it.
pub const EXC_HANDLER_RVA: u32 = 0x2300;
/// `.data` `EXCEPTION_POINTERS` read by `UnhandledExceptionFilter`.
pub const EXC_INFO_RVA: u32 = 0x3000;
/// `.data` exception code read through [`EXC_INFO_RVA`].
pub const EXC_RECORD_RVA: u32 = 0x3020;
/// Exception code the synthetic filter guest raises.
pub const EXC_CODE: u32 = 0xC000_0005;

/// IAT base of [`guest_program_rtl`].
pub const RTL_IAT: u32 = 0x2048;
/// KERNEL32 names imported by [`guest_program_rtl`], in call order.
pub const RTL_NAMES: &[&str] = &[
    "RtlCaptureContext",
    "RtlLookupFunctionEntry",
    "RtlPcToFileHeader",
];
/// `.data` `CONTEXT` filled by `RtlCaptureContext`.
pub const RTL_CTX_RVA: u32 = 0x3000;
/// `.data` image-base qword filled by the lookup thunks.
pub const RTL_BASE_RVA: u32 = 0x3500;

/// IAT base of [`guest_program_unw`].
pub const UNW_IAT: u32 = 0x2040;
/// KERNEL32 names imported by [`guest_program_unw`], in call order.
pub const UNW_NAMES: &[&str] = &["RtlVirtualUnwind", "RtlUnwindEx"];
/// `.data` `CONTEXT` passed to the unwind thunks. The thunks do not modify it.
pub const UNW_CTX_RVA: u32 = 0x3000;
/// `.data` handler-data qword cleared by `RtlVirtualUnwind`.
pub const UNW_DATA_RVA: u32 = 0x3500;
/// `.data` establisher-frame qword cleared by `RtlVirtualUnwind`.
pub const UNW_FRAME_RVA: u32 = 0x3510;
/// Marker byte `RtlVirtualUnwind` and `RtlUnwindEx` must leave in place.
pub const UNW_MARK: u8 = 0xA5;

/// IAT base of [`guest_program_cookie`].
pub const COOKIE_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_cookie`], in call order.
pub const COOKIE_NAMES: &[&str] = &[
    "EncodePointer",
    "DecodePointer",
    "IsDebuggerPresent",
    "SetErrorMode",
];
/// Value the cookie guest encodes.
pub const COOKIE_PLAIN: u64 = 0x11;

/// `.rdata` UTF-16 name `PATH` in [`guest_program_env`].
pub const ENV_NAME_RVA: u32 = 0x2300;
/// `.rdata` UTF-16 value `Game`.
pub const ENV_VALUE_RVA: u32 = 0x2320;
/// `.data` buffer filled by `GetEnvironmentVariableW`.
pub const ENV_BUF_RVA: u32 = 0x3000;
/// `.data` block filled by `GetEnvironmentStringsW`.
pub const ENV_BLOCK_RVA: u32 = 0x3300;
const ENV_BLOCK_CAP: u64 = 0x100;

/// `.data` critical section in [`guest_program_crt`].
pub const CRT_CRIT_RVA: u32 = 0x3000;
/// `.data` dword that receives the old page protection.
pub const CRT_OLD_PROT_RVA: u32 = 0x3040;
/// `.data` `STARTUPINFOW` in [`guest_program_startup`].
pub const STARTUPINFO_RVA: u32 = 0x3000;
/// `.data` wide-character output buffer.
pub const WIDE_OUT_RVA: u32 = 0x3180;
/// `.data` narrow output buffer.
pub const NARROW_OUT_RVA: u32 = 0x31A0;
/// `.rdata` narrow source `"Hi"`.
pub const NARROW_SRC_RVA: u32 = 0x2300;
/// `.data` `WNDCLASSEXW` in [`guest_program_window`].
pub const WNDCLASS_RVA: u32 = 0x3000;
/// `.data` `MSG` buffer.
pub const MSG_RVA: u32 = 0x3080;
/// `.rdata` UTF-16 class name and window title.
pub const CLASS_NAME_RVA: u32 = 0x2300;

/// The integer arguments of the Windows x64 calling convention.
///
/// `rsp` is the guest stack pointer at the call. An import call does not push
/// a return address, so argument 5 is at `rsp + 0x20` and argument 6 at `rsp + 0x28`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestArgs {
    pub rcx: u64,
    pub rdx: u64,
    pub r8: u64,
    pub r9: u64,
    pub rsp: u64,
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
    GetTickCount,
    QueryPerformanceFrequency,
    QueryPerformanceCounter,
    VirtualAlloc,
    GetModuleHandleA,
    GetModuleHandleW,
    LoadLibraryA,
    LoadLibraryW,
    GetProcAddress,
    GetProcessHeap,
    HeapAlloc,
    HeapFree,
    HeapReAlloc,
    TlsAlloc,
    TlsGetValue,
    TlsSetValue,
    TlsFree,
    InitializeCriticalSection,
    EnterCriticalSection,
    LeaveCriticalSection,
    DeleteCriticalSection,
    VirtualFree,
    VirtualProtect,
    GetCommandLineW,
    GetStartupInfoW,
    MultiByteToWideChar,
    WideCharToMultiByte,
    CreateFileW,
    ReadFile,
    CloseHandle,
    GetFileAttributesW,
    GetModuleFileNameW,
    GetFileSizeEx,
    SetFilePointer,
    FindFirstFileW,
    FindNextFileW,
    FindClose,
    GetCurrentDirectoryW,
    SetCurrentDirectoryW,
    GetFullPathNameW,
    GetCurrentProcessId,
    GetCurrentThreadId,
    GetSystemTimeAsFileTime,
    Sleep,
    CreateEventW,
    SetEvent,
    ResetEvent,
    WaitForSingleObject,
    GetEnvironmentVariableW,
    SetEnvironmentVariableW,
    GetEnvironmentStringsW,
    FreeEnvironmentStringsW,
    GetCurrentProcess,
    GetCurrentThread,
    WriteFile,
    GetFileAttributesExW,
    GetFileType,
    GetTempPathW,
    GetLocalTime,
    FileTimeToSystemTime,
    SystemTimeToFileTime,
    VirtualQuery,
    GetACP,
    GetOEMCP,
    IsValidCodePage,
    GetStdHandle,
    GetConsoleMode,
    SetConsoleMode,
    CreateDirectoryW,
    RemoveDirectoryW,
    DeleteFileW,
    CopyFileW,
    MoveFileW,
    MoveFileExW,
    SetEndOfFile,
    FlushFileBuffers,
    GetFileInformationByHandle,
    SetFilePointerEx,
    FindFirstFileExW,
    GetTempFileNameW,
    GetConsoleCP,
    SetStdHandle,
    ReadConsoleW,
    WriteConsoleW,
    GetCPInfo,
    GetStringTypeW,
    CompareStringW,
    TryEnterCriticalSection,
    CreateThread,
    GetModuleHandleExW,
    ReadConsoleA,
    SetConsoleCtrlHandler,
    CreatePipe,
    PeekNamedPipe,
    GetDriveTypeW,
    GetDiskFreeSpaceExW,
    GetDiskFreeSpaceW,
    CancelIo,
    GetOverlappedResult,
    DuplicateHandle,
    SetHandleInformation,
    IsValidLocale,
    GetLocaleInfoW,
    LCMapStringW,
    GetUserDefaultLCID,
    GetUserDefaultLangID,
    GetSystemDefaultLCID,
    GetSystemDefaultLangID,
    EnumSystemLocalesW,
    GetDateFormatW,
    GetTimeFormatW,
    GetComputerNameW,
    GetSystemDirectoryW,
    FormatMessageA,
    FormatMessageW,
    OutputDebugStringA,
    OutputDebugStringW,
    FileTimeToLocalFileTime,
    LocalFileTimeToFileTime,
    GetTimeZoneInformation,
    SystemTimeToTzSpecificLocalTime,
    RaiseException,
    SetUnhandledExceptionFilter,
    UnhandledExceptionFilter,
    AddVectoredExceptionHandler,
    RemoveVectoredExceptionHandler,
    RtlCaptureContext,
    RtlLookupFunctionEntry,
    RtlPcToFileHeader,
    RtlVirtualUnwind,
    RtlUnwindEx,
    EncodePointer,
    DecodePointer,
    IsDebuggerPresent,
    SetErrorMode,
    CreateTimerQueueTimer,
    GetLogicalProcessorInformation,
    CreateTimerQueue,
    InitializeSListHead,
    IsProcessorFeaturePresent,
    ChangeTimerQueueTimer,
    GetNativeSystemInfo,
    GetNumaHighestNodeNumber,
    RegisterWaitForSingleObject,
    DeleteTimerQueueTimer,
    UnregisterWait,
    GetVersionExW,
    InterlockedPopEntrySList,
    InterlockedPushEntrySList,
    InterlockedFlushSList,
    QueryDepthSList,
    UnregisterWaitEx,
    LocalFree,
    GetSystemInfo,
    QueueUserAPC,
    VerSetConditionMask,
    VerifyVersionInfoW,
    GlobalAlloc,
    GlobalLock,
    GlobalUnlock,
    LocalAlloc,
    GetProcessAffinityMask,
    SetProcessAffinityMask,
    DeleteFiber,
    ConvertFiberToThread,
    HeapSize,
    HeapQueryInformation,
    HeapLock,
    HeapWalk,
    RegisterClassExW,
    CreateWindowExW,
    PeekMessageW,
    ShowWindow,
    GetMessageW,
    DispatchMessageW,
    DefWindowProcW,
    SteamAPIInit,
    SteamAPIRestartAppIfNecessary,
    Unimplemented,
}

#[derive(Default)]
struct HeapState {
    next: u64,
    blocks: Vec<HeapBlock>,
    locks: u32,
    walk: usize,
}

impl HeapState {
    fn fresh() -> Self {
        Self { next: HEAP_BASE, blocks: Vec::new(), locks: 0, walk: 0 }
    }
}

struct HeapBlock {
    ptr: u64,
    size: u64,
    live: bool,
}

struct OpenFile {
    bytes: Vec<u8>,
    pos: usize,
    writable: bool,
    path: PathBuf,
}

struct FindCursor {
    entries: Vec<crate::files::ListedFile>,
    pos: usize,
}

struct HostEvent {
    event: GuestEvent,
    name: Option<String>,
}

struct EnvVar {
    name: String,
    value: String,
}

/// A `CreateThread` request. The start address is stored and is not called.
#[allow(dead_code)]
struct GuestThread {
    start: u64,
    param: u64,
    suspended: bool,
    id: u32,
}

/// One anonymous pipe. `ReadFile` and `WriteFile` do not use it yet.
#[allow(dead_code)]
struct GuestPipe {
    size: u32,
    read: u64,
    write: u64,
}

/// A `DuplicateHandle` result. The source is recorded and is not a second cursor.
#[allow(dead_code)]
struct GuestDup {
    handle: u64,
    source: u64,
}

/// A vectored handler. The callback is stored and is not called.
#[allow(dead_code)]
struct VehHandler {
    handle: u64,
    callback: u64,
}

/// A `ChangeTimerQueueTimer` request. No host timer is armed.
#[allow(dead_code)]
struct TimerChange {
    queue: u64,
    timer: u64,
    due: u32,
    period: u32,
}

/// A `RegisterWaitForSingleObject` request. The callback is never called.
#[allow(dead_code)]
struct GuestWait {
    handle: u64,
    object: u64,
    callback: u64,
    context: u64,
    timeout: u32,
    flags: u32,
}

/// A `DeleteTimerQueueTimer` request. No host timer is armed.
#[allow(dead_code)]
struct TimerDelete {
    queue: u64,
    timer: u64,
    completion: u64,
}

/// A `QueueUserAPC` request. The callback is stored and is not called.
#[allow(dead_code)]
struct GuestApc {
    thread: u64,
    callback: u64,
    data: u64,
}

/// A `GlobalAlloc` block. No guest memory is backed; only tokens are tracked.
#[allow(dead_code)]
struct GlobalBlock {
    handle: u64,
    ptr: u64,
    size: u64,
}

/// One thunk per IAT slot, plus a log of imports this runtime does not implement.
#[derive(Default)]
pub struct ThunkTable {
    slots: BTreeMap<u32, Slot>,
    log: Vec<String>,
    vm: VirtMap,
    heap: HeapState,
    steam: OfflineSteam,
    class_ready: bool,
    window_visible: bool,
    file_root: Option<PathBuf>,
    open_file: Option<OpenFile>,
    find: Option<FindCursor>,
    cwd: String,
    events: Vec<HostEvent>,
    env: Vec<EnvVar>,
    env_live: bool,
    console_mode: [u32; 3],
    std_handles: [u64; 3],
    console_in_pos: usize,
    console_out: String,
    threads: Vec<GuestThread>,
    ctrl_handlers: Vec<u64>,
    pipes: Vec<GuestPipe>,
    cancelled: Vec<u64>,
    dups: Vec<GuestDup>,
    info: Vec<(u64, u32)>,
    unhandled_filter: u64,
    veh: Vec<VehHandler>,
    veh_seq: u64,
    error_mode: u32,
    timer_queues: Vec<u64>,
    timers: Vec<u64>,
    timer_changes: Vec<TimerChange>,
    waits: Vec<GuestWait>,
    wait_seq: u64,
    timer_deletes: Vec<TimerDelete>,
    apcs: Vec<GuestApc>,
    globals: Vec<GlobalBlock>,
    global_ptr_next: u64,
    locals: Vec<GlobalBlock>,
    affinity_mask: u64,
    deleted_fibers: Vec<u64>,
    fiber_attached: bool,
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
        Ok(Self {
            slots,
            log: Vec::new(),
            vm: VirtMap::new(),
            heap: HeapState::fresh(),
            steam: OfflineSteam::new(0),
            class_ready: false,
            window_visible: false,
            file_root: None,
            open_file: None,
            find: None,
            cwd: String::new(),
            events: Vec::new(),
            env: Vec::new(),
            env_live: false,
            console_mode: [CONSOLE_MODE_INPUT, CONSOLE_MODE_OUTPUT, CONSOLE_MODE_OUTPUT],
            std_handles: STD_HANDLES,
            console_in_pos: 0,
            console_out: String::new(),
            threads: Vec::new(),
            ctrl_handlers: Vec::new(),
            pipes: Vec::new(),
            cancelled: Vec::new(),
            dups: Vec::new(),
            info: Vec::new(),
            unhandled_filter: 0,
            veh: Vec::new(),
            veh_seq: 0,
            error_mode: 0,
            timer_queues: Vec::new(),
            timers: Vec::new(),
            timer_changes: Vec::new(),
            waits: Vec::new(),
            wait_seq: 0,
            timer_deletes: Vec::new(),
            apcs: Vec::new(),
            globals: Vec::new(),
            global_ptr_next: GLOBAL_PTR_BASE,
            locals: Vec::new(),
            affinity_mask: SYSTEM_INFO_PROCESSOR_MASK,
            deleted_fibers: Vec::new(),
            fiber_attached: true,
        })
    }

    /// Directory `CreateFileW` and `GetFileAttributesW` read under.
    /// The path is absolute and is baked into the emitted C thunk.
    pub fn set_file_root(&mut self, root: &Path) {
        self.file_root = Some(root.to_path_buf());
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
                HostFn::GetTickCount => Action::GetTickCount,
                HostFn::QueryPerformanceFrequency => Action::QueryPerformanceFrequency,
                HostFn::QueryPerformanceCounter => Action::QueryPerformanceCounter,
                HostFn::VirtualAlloc => Action::VirtualAlloc,
                HostFn::GetModuleHandleA => Action::Module { wide: false, null_is_exe: true },
                HostFn::GetModuleHandleW => Action::Module { wide: true, null_is_exe: true },
                HostFn::LoadLibraryA => Action::Module { wide: false, null_is_exe: false },
                HostFn::LoadLibraryW => Action::Module { wide: true, null_is_exe: false },
                HostFn::GetProcAddress => Action::GetProcAddress,
                HostFn::GetProcessHeap => Action::GetProcessHeap,
                HostFn::HeapAlloc => Action::HeapAlloc,
                HostFn::HeapFree => Action::HeapFree,
                HostFn::HeapReAlloc => Action::HeapReAlloc,
                HostFn::TlsAlloc => Action::TlsAlloc,
                HostFn::TlsGetValue => Action::TlsGetValue,
                HostFn::TlsSetValue => Action::TlsSetValue,
                HostFn::TlsFree => Action::TlsFree,
                HostFn::InitializeCriticalSection => Action::InitializeCriticalSection,
                HostFn::EnterCriticalSection => Action::EnterCriticalSection,
                HostFn::LeaveCriticalSection => Action::LeaveCriticalSection,
                HostFn::DeleteCriticalSection => Action::DeleteCriticalSection,
                HostFn::VirtualFree => Action::VirtualFree,
                HostFn::VirtualProtect => Action::VirtualProtect,
                HostFn::GetCommandLineW => Action::GetCommandLineW,
                HostFn::GetStartupInfoW => Action::GetStartupInfoW,
                HostFn::MultiByteToWideChar => Action::MultiByteToWideChar,
                HostFn::WideCharToMultiByte => Action::WideCharToMultiByte,
                HostFn::CreateFileW => Action::CreateFileW,
                HostFn::ReadFile => Action::ReadFile,
                HostFn::CloseHandle => Action::CloseHandle,
                HostFn::GetFileAttributesW => Action::GetFileAttributesW,
                HostFn::GetModuleFileNameW => Action::GetModuleFileNameW,
                HostFn::GetFileSizeEx => Action::GetFileSizeEx,
                HostFn::SetFilePointer => Action::SetFilePointer,
                HostFn::FindFirstFileW => Action::FindFirstFileW,
                HostFn::FindNextFileW => Action::FindNextFileW,
                HostFn::FindClose => Action::FindClose,
                HostFn::GetCurrentDirectoryW => Action::GetCurrentDirectoryW,
                HostFn::SetCurrentDirectoryW => Action::SetCurrentDirectoryW,
                HostFn::GetFullPathNameW => Action::GetFullPathNameW,
                HostFn::GetCurrentProcessId => Action::GetCurrentProcessId,
                HostFn::GetCurrentThreadId => Action::GetCurrentThreadId,
                HostFn::GetSystemTimeAsFileTime => Action::GetSystemTimeAsFileTime,
                HostFn::Sleep => Action::Sleep,
                HostFn::CreateEventW => Action::CreateEventW,
                HostFn::SetEvent => Action::SetEvent,
                HostFn::ResetEvent => Action::ResetEvent,
                HostFn::WaitForSingleObject => Action::WaitForSingleObject,
                HostFn::GetEnvironmentVariableW => Action::GetEnvironmentVariableW,
                HostFn::SetEnvironmentVariableW => Action::SetEnvironmentVariableW,
                HostFn::GetEnvironmentStringsW => Action::GetEnvironmentStringsW,
                HostFn::FreeEnvironmentStringsW => Action::FreeEnvironmentStringsW,
                HostFn::GetCurrentProcess => Action::GetCurrentProcess,
                HostFn::GetCurrentThread => Action::GetCurrentThread,
                HostFn::WriteFile => Action::WriteFile,
                HostFn::GetFileAttributesExW => Action::GetFileAttributesExW,
                HostFn::GetFileType => Action::GetFileType,
                HostFn::GetTempPathW => Action::GetTempPathW,
                HostFn::GetLocalTime => Action::GetLocalTime,
                HostFn::FileTimeToSystemTime => Action::FileTimeToSystemTime,
                HostFn::SystemTimeToFileTime => Action::SystemTimeToFileTime,
                HostFn::VirtualQuery => Action::VirtualQuery,
                HostFn::GetACP => Action::GetACP,
                HostFn::GetOEMCP => Action::GetOEMCP,
                HostFn::IsValidCodePage => Action::IsValidCodePage,
                HostFn::GetStdHandle => Action::GetStdHandle,
                HostFn::GetConsoleMode => Action::GetConsoleMode,
                HostFn::SetConsoleMode => Action::SetConsoleMode,
                HostFn::CreateDirectoryW => Action::CreateDirectoryW,
                HostFn::RemoveDirectoryW => Action::RemoveDirectoryW,
                HostFn::DeleteFileW => Action::DeleteFileW,
                HostFn::CopyFileW => Action::CopyFileW,
                HostFn::MoveFileW => Action::MoveFileW,
                HostFn::MoveFileExW => Action::MoveFileExW,
                HostFn::SetEndOfFile => Action::SetEndOfFile,
                HostFn::FlushFileBuffers => Action::FlushFileBuffers,
                HostFn::GetFileInformationByHandle => Action::GetFileInformationByHandle,
                HostFn::SetFilePointerEx => Action::SetFilePointerEx,
                HostFn::FindFirstFileExW => Action::FindFirstFileExW,
                HostFn::GetTempFileNameW => Action::GetTempFileNameW,
                HostFn::GetConsoleCP => Action::GetConsoleCP,
                HostFn::SetStdHandle => Action::SetStdHandle,
                HostFn::ReadConsoleW => Action::ReadConsoleW,
                HostFn::WriteConsoleW => Action::WriteConsoleW,
                HostFn::GetCPInfo => Action::GetCPInfo,
                HostFn::GetStringTypeW => Action::GetStringTypeW,
                HostFn::CompareStringW => Action::CompareStringW,
                HostFn::TryEnterCriticalSection => Action::TryEnterCriticalSection,
                HostFn::CreateThread => Action::CreateThread,
                HostFn::GetModuleHandleExW => Action::GetModuleHandleExW,
                HostFn::ReadConsoleA => Action::ReadConsoleA,
                HostFn::SetConsoleCtrlHandler => Action::SetConsoleCtrlHandler,
                HostFn::CreatePipe => Action::CreatePipe,
                HostFn::PeekNamedPipe => Action::PeekNamedPipe,
                HostFn::GetDriveTypeW => Action::GetDriveTypeW,
                HostFn::GetDiskFreeSpaceExW => Action::GetDiskFreeSpaceExW,
                HostFn::GetDiskFreeSpaceW => Action::GetDiskFreeSpaceW,
                HostFn::CancelIo => Action::CancelIo,
                HostFn::GetOverlappedResult => Action::GetOverlappedResult,
                HostFn::DuplicateHandle => Action::DuplicateHandle,
                HostFn::SetHandleInformation => Action::SetHandleInformation,
                HostFn::IsValidLocale => Action::IsValidLocale,
                HostFn::GetLocaleInfoW => Action::GetLocaleInfoW,
                HostFn::LCMapStringW => Action::LCMapStringW,
                HostFn::GetUserDefaultLCID | HostFn::GetSystemDefaultLCID | HostFn::GetUserDefaultLangID
                | HostFn::GetSystemDefaultLangID => Action::DefaultLocale,
                HostFn::EnumSystemLocalesW => Action::EnumSystemLocalesW,
                HostFn::GetDateFormatW => Action::GetDateFormatW,
                HostFn::GetTimeFormatW => Action::GetTimeFormatW,
                HostFn::GetComputerNameW => Action::GetComputerNameW,
                HostFn::GetSystemDirectoryW => Action::GetSystemDirectoryW,
                HostFn::FormatMessageA => Action::FormatMessageA,
                HostFn::FormatMessageW => Action::FormatMessageW,
                HostFn::OutputDebugStringA => Action::OutputDebugStringA,
                HostFn::OutputDebugStringW => Action::OutputDebugStringW,
                HostFn::FileTimeToLocalFileTime => Action::FileTimeToLocalFileTime,
                HostFn::LocalFileTimeToFileTime => Action::LocalFileTimeToFileTime,
                HostFn::GetTimeZoneInformation => Action::GetTimeZoneInformation,
                HostFn::SystemTimeToTzSpecificLocalTime => Action::SystemTimeToTzSpecificLocalTime,
                HostFn::RaiseException => Action::RaiseException,
                HostFn::SetUnhandledExceptionFilter => Action::SetUnhandledExceptionFilter,
                HostFn::UnhandledExceptionFilter => Action::UnhandledExceptionFilter,
                HostFn::AddVectoredExceptionHandler => Action::AddVectoredExceptionHandler,
                HostFn::RemoveVectoredExceptionHandler => Action::RemoveVectoredExceptionHandler,
                HostFn::RtlCaptureContext => Action::RtlCaptureContext,
                HostFn::RtlLookupFunctionEntry => Action::RtlLookupFunctionEntry,
                HostFn::RtlPcToFileHeader => Action::RtlPcToFileHeader,
                HostFn::RtlVirtualUnwind => Action::RtlVirtualUnwind,
                HostFn::RtlUnwindEx => Action::RtlUnwindEx,
                HostFn::EncodePointer => Action::EncodePointer,
                HostFn::DecodePointer => Action::DecodePointer,
                HostFn::IsDebuggerPresent => Action::IsDebuggerPresent,
                HostFn::SetErrorMode => Action::SetErrorMode,
                HostFn::CreateTimerQueueTimer => Action::CreateTimerQueueTimer,
                HostFn::GetLogicalProcessorInformation => Action::GetLogicalProcessorInformation,
                HostFn::CreateTimerQueue => Action::CreateTimerQueue,
                HostFn::InitializeSListHead => Action::InitializeSListHead,
                HostFn::IsProcessorFeaturePresent => Action::IsProcessorFeaturePresent,
                HostFn::ChangeTimerQueueTimer => Action::ChangeTimerQueueTimer,
                HostFn::GetNativeSystemInfo => Action::GetNativeSystemInfo,
                HostFn::GetNumaHighestNodeNumber => Action::GetNumaHighestNodeNumber,
                HostFn::RegisterWaitForSingleObject => Action::RegisterWaitForSingleObject,
                HostFn::DeleteTimerQueueTimer => Action::DeleteTimerQueueTimer,
                HostFn::UnregisterWait => Action::UnregisterWait,
                HostFn::GetVersionExW => Action::GetVersionExW,
                HostFn::InterlockedPopEntrySList => Action::InterlockedPopEntrySList,
                HostFn::InterlockedPushEntrySList => Action::InterlockedPushEntrySList,
                HostFn::InterlockedFlushSList => Action::InterlockedFlushSList,
                HostFn::QueryDepthSList => Action::QueryDepthSList,
                HostFn::UnregisterWaitEx => Action::UnregisterWaitEx,
                HostFn::LocalFree => Action::LocalFree,
                HostFn::GetSystemInfo => Action::GetSystemInfo,
                HostFn::QueueUserAPC => Action::QueueUserAPC,
                HostFn::VerSetConditionMask => Action::VerSetConditionMask,
                HostFn::VerifyVersionInfoW => Action::VerifyVersionInfoW,
                HostFn::GlobalAlloc => Action::GlobalAlloc,
                HostFn::GlobalLock => Action::GlobalLock,
                HostFn::GlobalUnlock => Action::GlobalUnlock,
                HostFn::LocalAlloc => Action::LocalAlloc,
                HostFn::GetProcessAffinityMask => Action::GetProcessAffinityMask,
                HostFn::SetProcessAffinityMask => Action::SetProcessAffinityMask,
                HostFn::DeleteFiber => Action::DeleteFiber,
                HostFn::ConvertFiberToThread => Action::ConvertFiberToThread,
                HostFn::HeapSize => Action::HeapSize,
                HostFn::HeapQueryInformation => Action::HeapQueryInformation,
                HostFn::HeapLock => Action::HeapLock,
                HostFn::HeapWalk => Action::HeapWalk,
                HostFn::RegisterClassExW => Action::RegisterClassExW,
                HostFn::CreateWindowExW => Action::CreateWindowExW,
                HostFn::PeekMessageW => Action::PeekMessageW,
                HostFn::ShowWindow => Action::ShowWindow,
                HostFn::GetMessageW => Action::GetMessageW,
                HostFn::DispatchMessageW => Action::DispatchMessageW,
                HostFn::DefWindowProcW => Action::DefWindowProcW,
                HostFn::SteamAPIInit => Action::SteamAPIInit,
                HostFn::SteamAPIRestartAppIfNecessary => Action::SteamAPIRestartAppIfNecessary,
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
            Action::GetTickCount => clock::get_tick_count() as u64,
            Action::QueryPerformanceFrequency => query_performance(args, mem_base, mem, true),
            Action::QueryPerformanceCounter => query_performance(args, mem_base, mem, false),
            Action::VirtualAlloc => self.virtual_alloc(args),
            Action::Module { wide, null_is_exe } => open_module(args.rcx, mem_base, mem, wide, null_is_exe),
            Action::GetProcAddress => self.proc_address(args, mem_base, mem),
            Action::GetProcessHeap => HEAP_HANDLE,
            Action::HeapAlloc => self.heap_alloc(args.rcx, args.r8),
            Action::HeapFree => self.heap_free(args.rcx, args.r8),
            Action::HeapReAlloc => self.heap_realloc(args.rcx, args.r8, args.r9),
            Action::TlsAlloc => {
                let index = teb::tls_alloc();
                if index == teb::TLS_OUT_OF_INDEXES {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                }
                index as u64
            }
            Action::TlsGetValue => match teb::tls_get(args.rcx as u32) {
                Some(value) => {
                    teb::set_last_error(0);
                    value
                }
                None => {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            },
            Action::TlsSetValue => {
                if teb::tls_set(args.rcx as u32, args.rdx) {
                    1
                } else {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            }
            Action::TlsFree => {
                if teb::tls_free(args.rcx as u32) {
                    1
                } else {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    0
                }
            }
            Action::InitializeCriticalSection => crit_init(mem_base, mem, args.rcx),
            Action::EnterCriticalSection => crit_enter(mem_base, mem, args.rcx),
            Action::LeaveCriticalSection => crit_leave(mem_base, mem, args.rcx),
            Action::DeleteCriticalSection => crit_delete(mem_base, mem, args.rcx),
            Action::VirtualFree => self.virtual_free(args),
            Action::VirtualProtect => self.virtual_protect(args, mem_base, mem),
            Action::GetCommandLineW => command_line(mem_base, mem),
            Action::GetStartupInfoW => startup_info(mem_base, mem, args.rcx),
            Action::MultiByteToWideChar => convert_narrow(args, mem_base, mem, true),
            Action::WideCharToMultiByte => convert_narrow(args, mem_base, mem, false),
            Action::CreateFileW => self.create_file(args, mem_base, mem),
            Action::ReadFile => self.read_file(args, mem_base, mem),
            Action::CloseHandle => self.close_handle(args.rcx),
            Action::GetFileAttributesW => self.file_attributes(args, mem_base, mem),
            Action::GetModuleFileNameW => module_file_name(args, mem_base, mem),
            Action::GetFileSizeEx => self.file_size_ex(args, mem_base, mem),
            Action::SetFilePointer => self.set_file_pointer(args, mem_base, mem),
            Action::FindFirstFileW => self.find_first(args, mem_base, mem),
            Action::FindNextFileW => self.find_next(args, mem_base, mem),
            Action::FindClose => self.find_close(args.rcx),
            Action::GetCurrentDirectoryW => self.current_directory(args, mem_base, mem),
            Action::SetCurrentDirectoryW => self.set_directory(args, mem_base, mem),
            Action::GetFullPathNameW => self.full_path(args, mem_base, mem),
            Action::GetCurrentProcessId => u64::from(std::process::id()),
            Action::GetCurrentThreadId => u64::from(teb::current_thread_id()),
            Action::GetSystemTimeAsFileTime => system_time(mem_base, mem, args.rcx),
            Action::Sleep => {
                clock::sleep_ms(args.rcx as u32);
                0
            }
            Action::CreateEventW => self.create_event(args, mem_base, mem),
            Action::SetEvent => self.set_event(args.rcx),
            Action::ResetEvent => self.reset_event(args.rcx),
            Action::WaitForSingleObject => self.wait_event(args),
            Action::GetEnvironmentVariableW => self.env_get(args, mem_base, mem),
            Action::SetEnvironmentVariableW => self.env_set(args, mem_base, mem),
            Action::GetEnvironmentStringsW => self.env_strings(mem_base, mem),
            Action::FreeEnvironmentStringsW => self.env_free(mem_base, args.rcx),
            Action::GetCurrentProcess => CURRENT_PROCESS,
            Action::GetCurrentThread => CURRENT_THREAD,
            Action::WriteFile => self.write_file(args, mem_base, mem),
            Action::GetFileAttributesExW => self.file_attributes_ex(args, mem_base, mem),
            Action::GetFileType => self.file_type(args.rcx),
            Action::GetTempPathW => temp_path(args, mem_base, mem),
            Action::GetLocalTime => local_time(mem_base, mem, args.rcx),
            Action::FileTimeToSystemTime => file_time_to_system(args, mem_base, mem),
            Action::SystemTimeToFileTime => system_to_file_time(args, mem_base, mem),
            Action::VirtualQuery => self.virtual_query(args, mem_base, mem),
            Action::GetACP | Action::GetOEMCP => CP_UTF8,
            Action::IsValidCodePage => u64::from(args.rcx == CP_UTF8),
            Action::GetStdHandle => self.get_std_handle(args.rcx),
            Action::GetConsoleMode => self.console_mode(args, mem_base, mem),
            Action::SetConsoleMode => self.set_console_mode(args.rcx, args.rdx),
            Action::CreateDirectoryW => self.create_directory(args, mem_base, mem),
            Action::RemoveDirectoryW => self.remove_directory(args, mem_base, mem),
            Action::DeleteFileW => self.delete_file(args, mem_base, mem),
            Action::CopyFileW => self.copy_file(args, mem_base, mem),
            Action::MoveFileW => self.move_file(args, mem_base, mem, 0),
            Action::MoveFileExW => self.move_file(args, mem_base, mem, args.r8),
            Action::SetEndOfFile => self.set_end_of_file(args.rcx),
            Action::FlushFileBuffers => self.flush_buffers(args.rcx),
            Action::GetFileInformationByHandle => self.file_info(args, mem_base, mem),
            Action::SetFilePointerEx => self.set_file_pointer_ex(args, mem_base, mem),
            Action::FindFirstFileExW => self.find_first_ex(args, mem_base, mem),
            Action::GetTempFileNameW => self.temp_file_name(args, mem_base, mem),
            Action::GetConsoleCP => CP_UTF8,
            Action::SetStdHandle => self.set_std_handle(args.rcx, args.rdx),
            Action::ReadConsoleW => self.read_console(args, mem_base, mem),
            Action::WriteConsoleW => self.write_console(args, mem_base, mem),
            Action::GetCPInfo => cp_info(args, mem_base, mem),
            Action::GetStringTypeW => string_type(args, mem_base, mem),
            Action::CompareStringW => compare_string(args, mem_base, mem),
            Action::TryEnterCriticalSection => try_enter(mem_base, mem, args.rcx),
            Action::CreateThread => self.create_thread(args, mem_base, mem),
            Action::GetModuleHandleExW => module_handle_ex(args, mem_base, mem),
            Action::ReadConsoleA => self.read_console_a(args, mem_base, mem),
            Action::SetConsoleCtrlHandler => self.ctrl_handler(args.rcx, args.rdx),
            Action::CreatePipe => self.create_pipe(args, mem_base, mem),
            Action::PeekNamedPipe => self.peek_pipe(args, mem_base, mem),
            Action::GetDriveTypeW => self.drive_type(args, mem_base, mem),
            Action::GetDiskFreeSpaceExW => self.disk_space(args, mem_base, mem),
            Action::GetDiskFreeSpaceW => self.disk_free(args, mem_base, mem),
            Action::CancelIo => self.cancel_io(args.rcx),
            Action::GetOverlappedResult => self.overlapped_result(args, mem_base, mem),
            Action::DuplicateHandle => self.duplicate(args, mem_base, mem),
            Action::SetHandleInformation => self.set_information(args.rcx, args.rdx, args.r8),
            Action::IsValidLocale => is_valid_locale(args.rcx, args.rdx),
            Action::GetLocaleInfoW => locale_info(args, mem_base, mem),
            Action::LCMapStringW => map_string(args, mem_base, mem),
            Action::DefaultLocale => LOCALE_INVARIANT,
            Action::EnumSystemLocalesW => enum_locales(args.rcx, args.rdx),
            Action::GetDateFormatW => format_stamp(args, mem_base, mem, true),
            Action::GetTimeFormatW => format_stamp(args, mem_base, mem, false),
            Action::GetComputerNameW => computer_name(args, mem_base, mem),
            Action::GetSystemDirectoryW => system_directory(args, mem_base, mem),
            Action::FormatMessageA => format_message(args, mem_base, mem, false),
            Action::FormatMessageW => format_message(args, mem_base, mem, true),
            Action::OutputDebugStringA => self.debug_string(args, mem_base, mem, false),
            Action::OutputDebugStringW => self.debug_string(args, mem_base, mem, true),
            Action::FileTimeToLocalFileTime => copy_file_time(args.rcx, args.rdx, mem_base, mem),
            Action::LocalFileTimeToFileTime => copy_file_time(args.rcx, args.rdx, mem_base, mem),
            Action::GetTimeZoneInformation => time_zone_info(mem_base, mem, args.rcx),
            Action::SystemTimeToTzSpecificLocalTime => local_time_from_zone(args, mem_base, mem),
            Action::RaiseException => self.raise_exception(args, mem_base, mem),
            Action::SetUnhandledExceptionFilter => self.set_exception_filter(args.rcx),
            Action::UnhandledExceptionFilter => self.unhandled_exception(args.rcx, mem_base, mem),
            Action::AddVectoredExceptionHandler => self.add_vectored(args.rcx, args.rdx),
            Action::RemoveVectoredExceptionHandler => self.remove_vectored(args.rcx),
            Action::RtlCaptureContext => capture_context(mem_base, mem, args.rcx),
            Action::RtlLookupFunctionEntry => lookup_function(mem_base, mem, args.rcx, args.rdx, args.r8),
            Action::RtlPcToFileHeader => pc_to_file_header(mem_base, mem, args.rcx, args.rdx),
            Action::RtlVirtualUnwind => virtual_unwind(args, mem_base, mem),
            Action::RtlUnwindEx => self.unwind_ex(args, mem_base, mem),
            Action::EncodePointer => encode_pointer(args.rcx),
            Action::DecodePointer => encode_pointer(args.rcx),
            Action::IsDebuggerPresent => 0,
            Action::SetErrorMode => self.set_error_mode(args.rcx),
            Action::CreateTimerQueueTimer => self.create_timer_queue_timer(args, mem_base, mem),
            Action::GetLogicalProcessorInformation => self.logical_processor_information(args, mem_base, mem),
            Action::CreateTimerQueue => self.create_timer_queue(),
            Action::InitializeSListHead => self.initialize_slist_head(args, mem_base, mem),
            Action::IsProcessorFeaturePresent => processor_feature(args.rcx as u32),
            Action::ChangeTimerQueueTimer => self.change_timer_queue_timer(args),
            Action::GetNativeSystemInfo => self.native_system_info(args, mem_base, mem),
            Action::GetNumaHighestNodeNumber => self.numa_highest_node(args, mem_base, mem),
            Action::RegisterWaitForSingleObject => self.register_wait_for_single_object(args, mem_base, mem),
            Action::DeleteTimerQueueTimer => self.delete_timer_queue_timer(args),
            Action::UnregisterWait => self.unregister_wait(args.rcx),
            Action::GetVersionExW => self.version_ex_w(args, mem_base, mem),
            Action::InterlockedPopEntrySList => self.interlocked_pop_entry_slist(args, mem_base, mem),
            Action::InterlockedPushEntrySList => self.interlocked_push_entry_slist(args, mem_base, mem),
            Action::InterlockedFlushSList => self.interlocked_flush_slist(args, mem_base, mem),
            Action::QueryDepthSList => self.query_depth_slist(args, mem_base, mem),
            Action::UnregisterWaitEx => self.unregister_wait_ex(args),
            Action::LocalFree => self.local_free(args.rcx),
            Action::GetSystemInfo => self.native_system_info(args, mem_base, mem),
            Action::QueueUserAPC => self.queue_user_apc(args),
            Action::VerSetConditionMask => self.ver_set_condition_mask(args),
            Action::VerifyVersionInfoW => self.verify_version_info_w(args, mem_base, mem),
            Action::GlobalAlloc => self.global_alloc(args),
            Action::GlobalLock => self.global_lock(args.rcx),
            Action::GlobalUnlock => self.global_unlock(args.rcx),
            Action::LocalAlloc => self.local_alloc(args),
            Action::GetProcessAffinityMask => self.get_process_affinity_mask(args, mem_base, mem),
            Action::SetProcessAffinityMask => self.set_process_affinity_mask(args),
            Action::DeleteFiber => self.delete_fiber(args.rcx),
            Action::ConvertFiberToThread => self.convert_fiber_to_thread(),
            Action::HeapSize => self.heap_size(args),
            Action::HeapQueryInformation => self.heap_query_information(args, mem_base, mem),
            Action::HeapLock => self.heap_lock(args),
            Action::HeapWalk => self.heap_walk(args, mem_base, mem),
            Action::RegisterClassExW => self.register_class(args, mem_base, mem),
            Action::CreateWindowExW => self.create_window(args, mem_base, mem),
            Action::PeekMessageW => peek_message(mem_base, mem, args.rcx),
            Action::ShowWindow => self.show_window(args),
            Action::GetMessageW => get_message(mem_base, mem, args.rcx),
            Action::DispatchMessageW => dispatch_message(mem_base, mem, args.rcx),
            Action::DefWindowProcW => 0,
            Action::SteamAPIInit => {
                self.steam.api_init();
                1
            }
            Action::SteamAPIRestartAppIfNecessary => {
                let _ = self.steam.restart_app_if_necessary(args.rcx as u32);
                0
            }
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
        let mut out = emit_host_support(self.file_root.as_deref());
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
                HostFn::GetTickCount => {
                    out.push_str(
                        "      struct timespec ts;\n      if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) { g->gpr[0] = 0; break; }\n      g->gpr[0] = ((uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull) & 0xffffffffull;\n",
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
                        "      uint64_t base = host_virtual_alloc(g->gpr[2], g->gpr[8], (uint32_t)g->gpr[9]);\n      if (base == 0) host_last_error = 87;\n      g->gpr[0] = base;\n",
                    );
                }
                HostFn::GetProcessHeap => {
                    out.push_str(&format!("      g->gpr[0] = {HEAP_HANDLE}ull;\n"));
                }
                HostFn::HeapAlloc => out.push_str(&format!(
                    "      g->gpr[0] = host_heap_alloc(g->gpr[1], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = g->gpr[1] == {HEAP_HANDLE}ull ? {ERROR_INVALID_PARAMETER} : {ERROR_INVALID_HANDLE};\n"
                )),
                HostFn::HeapFree => out.push_str(&format!(
                    "      g->gpr[0] = host_heap_free(g->gpr[1], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = g->gpr[1] == {HEAP_HANDLE}ull ? {ERROR_INVALID_PARAMETER} : {ERROR_INVALID_HANDLE};\n"
                )),
                HostFn::HeapReAlloc => out.push_str(&format!(
                    "      g->gpr[0] = host_heap_realloc(g->gpr[1], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0 && g->gpr[9] != 0) host_last_error = g->gpr[1] == {HEAP_HANDLE}ull ? {ERROR_INVALID_PARAMETER} : {ERROR_INVALID_HANDLE};\n"
                )),
                HostFn::TlsAlloc => out.push_str(&format!(
                    "      g->gpr[0] = host_tls_alloc();\n      if (g->gpr[0] == 0xffffffffull) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::TlsGetValue => out.push_str(&format!(
                    "      if (g->gpr[1] >= 64 || !host_tls_used[g->gpr[1]]) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      host_last_error = 0;\n      g->gpr[0] = host_tls_value[g->gpr[1]];\n"
                )),
                HostFn::TlsSetValue => out.push_str(&format!(
                    "      if (g->gpr[1] >= 64 || !host_tls_used[g->gpr[1]]) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      host_tls_value[g->gpr[1]] = g->gpr[2];\n      g->gpr[0] = 1;\n"
                )),
                HostFn::TlsFree => out.push_str(&format!(
                    "      if (g->gpr[1] >= 64 || !host_tls_used[g->gpr[1]]) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      host_tls_used[g->gpr[1]] = 0;\n      host_tls_value[g->gpr[1]] = 0;\n      g->gpr[0] = 1;\n"
                )),
                HostFn::InitializeCriticalSection => out.push_str(&format!(
                    "      g->gpr[0] = host_crit_init(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::EnterCriticalSection => out.push_str(&format!(
                    "      g->gpr[0] = host_crit_enter(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::LeaveCriticalSection => out.push_str(&format!(
                    "      g->gpr[0] = host_crit_leave(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::DeleteCriticalSection => out.push_str(&format!(
                    "      g->gpr[0] = host_crit_delete(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::VirtualFree => out.push_str(&format!(
                    "      g->gpr[0] = host_virtual_free(g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::VirtualProtect => out.push_str(&format!(
                    "      g->gpr[0] = host_virtual_protect(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::GetCommandLineW => out.push_str(&format!(
                    "      if (g->mem_size < {}ull + {}ull) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = g->mem_base + {}ull;\n",
                    CMDLINE_RVA,
                    utf16_z(CMDLINE_TEXT).len(),
                    CMDLINE_RVA
                )),
                HostFn::GetStartupInfoW => out.push_str(&format!(
                    "      g->gpr[0] = host_startup_info(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::MultiByteToWideChar => out.push_str(&convert_case(true)),
                HostFn::WideCharToMultiByte => out.push_str(&convert_case(false)),
                HostFn::CreateFileW => out.push_str(&format!(
                    "      uint64_t disp = 0;\n      if (!host_read_u64(g, g->gpr[4] + 0x20ull, &disp)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = ~0ull; break; }}\n      g->gpr[0] = host_create_file(g, g->gpr[2], g->gpr[1], disp);\n      if (g->gpr[0] == ~0ull) host_last_error = host_io_error;\n"
                )),
                HostFn::ReadFile => out.push_str(&format!(
                    "      uint64_t overlapped = 1;\n      if (!host_read_u64(g, g->gpr[4] + 0x20ull, &overlapped) || overlapped != 0) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = host_read_file(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n"
                )),
                HostFn::CloseHandle => out.push_str(
                    "      g->gpr[0] = host_close_handle(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFileAttributesW => out.push_str(
                    "      g->gpr[0] = host_file_attributes(g, g->gpr[1]);\n      if (g->gpr[0] == 0xffffffffull) host_last_error = host_io_error;\n",
                ),
                HostFn::GetModuleFileNameW => out.push_str(
                    "      g->gpr[0] = host_module_file_name(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFileSizeEx => out.push_str(
                    "      g->gpr[0] = host_file_size(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetFilePointer => out.push_str(
                    "      g->gpr[0] = host_set_pointer(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0xffffffffull) host_last_error = host_io_error;\n",
                ),
                HostFn::FindFirstFileW => out.push_str(
                    "      g->gpr[0] = host_find_first(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == ~0ull) host_last_error = host_io_error;\n",
                ),
                HostFn::FindNextFileW => out.push_str(
                    "      g->gpr[0] = host_find_next(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FindClose => out.push_str(
                    "      g->gpr[0] = host_find_close(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetCurrentDirectoryW => out.push_str(
                    "      g->gpr[0] = host_get_cwd(g, (uint32_t)g->gpr[1], g->gpr[2]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetCurrentDirectoryW => out.push_str(
                    "      g->gpr[0] = host_set_cwd(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFullPathNameW => out.push_str(
                    "      g->gpr[0] = host_full_path(g, g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetCurrentProcessId => out.push_str("      g->gpr[0] = (uint64_t)getpid();\n"),
                HostFn::GetCurrentThreadId => out.push_str("      g->gpr[0] = 1ull;\n"),
                HostFn::GetSystemTimeAsFileTime => out.push_str(&format!(
                    "      if (!host_write_u64(g, g->gpr[1], host_filetime_now())) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = 0;\n"
                )),
                HostFn::Sleep => out.push_str(
                    "      if (g->gpr[1] != 0) { struct timespec req; req.tv_sec = (time_t)(g->gpr[1] / 1000ull); req.tv_nsec = (long)((g->gpr[1] % 1000ull) * 1000000ull); nanosleep(&req, 0); }\n      g->gpr[0] = 0;\n",
                ),
                HostFn::CreateEventW => out.push_str(
                    "      g->gpr[0] = host_create_event(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0 || host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetEvent => out.push_str(
                    "      g->gpr[0] = host_set_event(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::ResetEvent => out.push_str(
                    "      g->gpr[0] = host_reset_event(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::WaitForSingleObject => out.push_str(
                    "      g->gpr[0] = host_wait_event(g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0xffffffffull) host_last_error = host_io_error;\n",
                ),
                HostFn::GetEnvironmentVariableW => out.push_str(
                    "      g->gpr[0] = host_env_get(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetEnvironmentVariableW => out.push_str(
                    "      g->gpr[0] = host_env_set(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetEnvironmentStringsW => out.push_str(
                    "      g->gpr[0] = host_env_strings(g);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FreeEnvironmentStringsW => out.push_str(
                    "      g->gpr[0] = host_env_free(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetCurrentProcess => out.push_str("      g->gpr[0] = ~0ull;\n"),
                HostFn::GetCurrentThread => out.push_str("      g->gpr[0] = ~0ull - 1ull;\n"),
                HostFn::WriteFile => out.push_str(
                    "      g->gpr[0] = host_write_file(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFileAttributesExW => out.push_str(
                    "      g->gpr[0] = host_file_attributes_ex(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFileType => out.push_str(
                    "      g->gpr[0] = host_file_type(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetTempPathW => out.push_str(
                    "      g->gpr[0] = host_temp_path(g, (uint32_t)g->gpr[1], g->gpr[2]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetLocalTime => out.push_str(
                    "      g->gpr[0] = host_local_time(g, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FileTimeToSystemTime => out.push_str(
                    "      g->gpr[0] = host_file_to_system(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SystemTimeToFileTime => out.push_str(
                    "      g->gpr[0] = host_system_to_file(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::VirtualQuery => out.push_str(
                    "      g->gpr[0] = host_virtual_query(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetACP | HostFn::GetOEMCP => out.push_str(&format!("      g->gpr[0] = {CP_UTF8}ull;\n")),
                HostFn::IsValidCodePage => {
                    out.push_str(&format!("      g->gpr[0] = g->gpr[1] == {CP_UTF8}ull;\n"));
                }
                HostFn::GetStdHandle => out.push_str(
                    "      g->gpr[0] = host_std_handle((uint32_t)g->gpr[1]);\n      if (g->gpr[0] == ~0ull) host_last_error = host_io_error;\n",
                ),
                HostFn::GetConsoleMode => out.push_str(
                    "      g->gpr[0] = host_console_mode(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetConsoleMode => out.push_str(
                    "      g->gpr[0] = host_set_console_mode(g->gpr[1], (uint32_t)g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CreateDirectoryW => out.push_str(
                    "      g->gpr[0] = host_create_directory(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RemoveDirectoryW => out.push_str(
                    "      g->gpr[0] = host_remove_directory(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::DeleteFileW => out.push_str(
                    "      g->gpr[0] = host_delete_file(g, g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CopyFileW => out.push_str(
                    "      g->gpr[0] = host_copy_file(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::MoveFileW => out.push_str(
                    "      g->gpr[0] = host_move_file(g, g->gpr[1], g->gpr[2], 0);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::MoveFileExW => out.push_str(
                    "      g->gpr[0] = host_move_file(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetEndOfFile => out.push_str(
                    "      g->gpr[0] = host_set_end(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FlushFileBuffers => out.push_str(
                    "      g->gpr[0] = host_flush(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetFileInformationByHandle => out.push_str(
                    "      g->gpr[0] = host_file_info(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetFilePointerEx => out.push_str(
                    "      g->gpr[0] = host_set_pointer_ex(g, g->gpr[1], (int64_t)g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FindFirstFileExW => out.push_str(
                    "      g->gpr[0] = host_find_first_ex(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == ~0ull) host_last_error = host_io_error;\n",
                ),
                HostFn::GetTempFileNameW => out.push_str(
                    "      g->gpr[0] = host_temp_name(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetConsoleCP => out.push_str(&format!("      g->gpr[0] = {CP_UTF8}ull;\n")),
                HostFn::SetStdHandle => out.push_str(
                    "      g->gpr[0] = host_set_std_handle((uint32_t)g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::ReadConsoleW => out.push_str(
                    "      g->gpr[0] = host_read_console(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::WriteConsoleW => out.push_str(
                    "      g->gpr[0] = host_write_console(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetCPInfo => out.push_str(
                    "      g->gpr[0] = host_cp_info(g, (uint32_t)g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetStringTypeW => out.push_str(
                    "      g->gpr[0] = host_string_type(g, (uint32_t)g->gpr[1], g->gpr[2], (int)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CompareStringW => out.push_str(
                    "      g->gpr[0] = host_compare_string(g, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], (int)g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::TryEnterCriticalSection => out.push_str(
                    "      g->gpr[0] = host_try_enter(g, g->gpr[1]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CreateThread => out.push_str(
                    "      g->gpr[0] = host_create_thread(g, g->gpr[1], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetModuleHandleExW => out.push_str(
                    "      g->gpr[0] = host_module_ex(g, (uint32_t)g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::ReadConsoleA => out.push_str(
                    "      g->gpr[0] = host_read_console_a(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetConsoleCtrlHandler => out.push_str(
                    "      g->gpr[0] = host_set_ctrl(g->gpr[1], g->gpr[2] != 0);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CreatePipe => out.push_str(
                    "      g->gpr[0] = host_create_pipe(g, g->gpr[1], g->gpr[2], g->gpr[8], (uint32_t)g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::PeekNamedPipe => out.push_str(
                    "      g->gpr[0] = host_peek_pipe(g, g->gpr[1], g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetDriveTypeW => out.push_str("      g->gpr[0] = host_drive_type(g, g->gpr[1]);\n"),
                HostFn::GetDiskFreeSpaceExW => out.push_str(
                    "      g->gpr[0] = host_disk_space(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetDiskFreeSpaceW => out.push_str(
                    "      g->gpr[0] = host_disk_free(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CancelIo => out.push_str(
                    "      g->gpr[0] = host_cancel_io(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetOverlappedResult => out.push_str(
                    "      g->gpr[0] = host_overlapped(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::DuplicateHandle => out.push_str(
                    "      g->gpr[0] = host_duplicate(g, g->gpr[1], g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetHandleInformation => out.push_str(
                    "      g->gpr[0] = host_set_information(g->gpr[1], (uint32_t)g->gpr[2], (uint32_t)g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::IsValidLocale => out.push_str(
                    "      g->gpr[0] = host_valid_locale((uint32_t)g->gpr[1], (uint32_t)g->gpr[2]);\n",
                ),
                HostFn::GetLocaleInfoW => out.push_str(
                    "      g->gpr[0] = host_locale_info(g, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], (int)g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::LCMapStringW => out.push_str(
                    "      g->gpr[0] = host_map_string(g, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], (int)g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetUserDefaultLCID | HostFn::GetSystemDefaultLCID | HostFn::GetUserDefaultLangID
                | HostFn::GetSystemDefaultLangID => {
                    out.push_str(&format!("      g->gpr[0] = {LOCALE_INVARIANT}ull;\n"));
                }
                HostFn::EnumSystemLocalesW => out.push_str(
                    "      g->gpr[0] = host_enum_locales(g->gpr[1], (uint32_t)g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetDateFormatW => out.push_str(
                    "      g->gpr[0] = host_stamp(g, 1, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetTimeFormatW => out.push_str(
                    "      g->gpr[0] = host_stamp(g, 0, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8], g->gpr[9]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetComputerNameW => out.push_str(
                    "      g->gpr[0] = host_computer_name(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetSystemDirectoryW => out.push_str(
                    "      g->gpr[0] = host_system_directory(g, g->gpr[1], (uint32_t)g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FormatMessageA => out.push_str(
                    "      g->gpr[0] = host_format_message(g, 0, (uint32_t)g->gpr[1], g->gpr[2], (uint32_t)g->gpr[9]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FormatMessageW => out.push_str(
                    "      g->gpr[0] = host_format_message(g, 1, (uint32_t)g->gpr[1], g->gpr[2], (uint32_t)g->gpr[9]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::OutputDebugStringA => out.push_str(
                    "      g->gpr[0] = host_debug(g, 0, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::OutputDebugStringW => out.push_str(
                    "      g->gpr[0] = host_debug(g, 1, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::FileTimeToLocalFileTime | HostFn::LocalFileTimeToFileTime => out.push_str(
                    "      g->gpr[0] = host_copy_filetime(g, g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetTimeZoneInformation => out.push_str(
                    "      g->gpr[0] = host_time_zone(g, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SystemTimeToTzSpecificLocalTime => out.push_str(
                    "      g->gpr[0] = host_tz_local(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RaiseException => out.push_str(
                    "      g->gpr[0] = host_raise(g, (uint32_t)g->gpr[1], (uint32_t)g->gpr[2], (uint32_t)g->gpr[8], g->gpr[9]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetUnhandledExceptionFilter => out.push_str(
                    "      g->gpr[0] = host_set_filter(g->gpr[1]);\n",
                ),
                HostFn::UnhandledExceptionFilter => out.push_str(
                    "      g->gpr[0] = host_unhandled(g, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::AddVectoredExceptionHandler => out.push_str(
                    "      g->gpr[0] = host_add_veh((uint32_t)g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RemoveVectoredExceptionHandler => out.push_str(
                    "      g->gpr[0] = host_remove_veh(g->gpr[1]);\n      if (g->gpr[0] == 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RtlCaptureContext => out.push_str(
                    "      g->gpr[0] = host_capture(g, g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RtlLookupFunctionEntry => out.push_str(
                    "      g->gpr[0] = host_lookup(g, g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RtlPcToFileHeader => out.push_str(
                    "      g->gpr[0] = host_pc_header(g, g->gpr[1], g->gpr[2]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RtlVirtualUnwind => out.push_str(
                    "      g->gpr[0] = host_virtual_unwind(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RtlUnwindEx => out.push_str(
                    "      g->gpr[0] = host_unwind(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::EncodePointer | HostFn::DecodePointer => out.push_str(
                    "      g->gpr[0] = g->gpr[1] ^ host_pointer_cookie;\n",
                ),
                HostFn::IsDebuggerPresent => out.push_str("      g->gpr[0] = 0;\n"),
                HostFn::SetErrorMode => out.push_str(
                    "      g->gpr[0] = host_set_error_mode((uint32_t)g->gpr[1]);\n",
                ),
                HostFn::CreateTimerQueueTimer => out.push_str(
                    "      g->gpr[0] = host_create_timer_queue_timer(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetLogicalProcessorInformation => out.push_str(
                    "      g->gpr[0] = host_logical_processor_information(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::CreateTimerQueue => out.push_str(
                    "      g->gpr[0] = host_create_timer_queue();\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::InitializeSListHead => out.push_str(
                    "      g->gpr[0] = host_initialize_slist_head(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::IsProcessorFeaturePresent => out.push_str(
                    "      g->gpr[0] = host_processor_feature((uint32_t)g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::ChangeTimerQueueTimer => out.push_str(
                    "      g->gpr[0] = host_change_timer_queue_timer(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetNativeSystemInfo => out.push_str(
                    "      g->gpr[0] = host_native_system_info(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetNumaHighestNodeNumber => out.push_str(
                    "      g->gpr[0] = host_numa_highest_node(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RegisterWaitForSingleObject => out.push_str(
                    "      g->gpr[0] = host_register_wait(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::DeleteTimerQueueTimer => out.push_str(
                    "      g->gpr[0] = host_delete_timer_queue_timer(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::UnregisterWait => out.push_str(
                    "      g->gpr[0] = host_unregister_wait(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetVersionExW => out.push_str(
                    "      g->gpr[0] = host_version_ex_w(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::InterlockedPopEntrySList => out.push_str(
                    "      g->gpr[0] = host_slist_pop(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::InterlockedPushEntrySList => out.push_str(
                    "      g->gpr[0] = host_slist_push(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::InterlockedFlushSList => out.push_str(
                    "      g->gpr[0] = host_slist_flush(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::QueryDepthSList => out.push_str(
                    "      g->gpr[0] = host_slist_depth(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::UnregisterWaitEx => out.push_str(
                    "      g->gpr[0] = host_unregister_wait_ex(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::LocalFree => out.push_str(
                    "      g->gpr[0] = host_local_free(g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetSystemInfo => out.push_str(
                    "      g->gpr[0] = host_native_system_info(g);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::QueueUserAPC => out.push_str(
                    "      g->gpr[0] = host_queue_user_apc(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::VerSetConditionMask => out.push_str(
                    "      g->gpr[0] = host_ver_set_condition_mask(g->gpr[1], g->gpr[2], g->gpr[8]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::VerifyVersionInfoW => out.push_str(
                    "      g->gpr[0] = host_verify_version_info_w(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GlobalAlloc => out.push_str(
                    "      g->gpr[0] = host_global_alloc(g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GlobalLock => out.push_str(
                    "      g->gpr[0] = host_global_lock(g->gpr[1]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GlobalUnlock => out.push_str(
                    "      g->gpr[0] = host_global_unlock(g->gpr[1]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::LocalAlloc => out.push_str(
                    "      g->gpr[0] = host_local_alloc(g->gpr[1], g->gpr[2]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::GetProcessAffinityMask => out.push_str(
                    "      g->gpr[0] = host_get_process_affinity_mask(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::SetProcessAffinityMask => out.push_str(
                    "      g->gpr[0] = host_set_process_affinity_mask(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::DeleteFiber => out.push_str(
                    "      g->gpr[0] = host_delete_fiber(g->gpr[1]);\n      if (host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::ConvertFiberToThread => out.push_str(
                    "      g->gpr[0] = host_convert_fiber_to_thread();\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::HeapSize => out.push_str(
                    "      g->gpr[0] = host_heap_size(g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8]);\n      if (g->gpr[0] == ~0ull) host_last_error = host_io_error;\n",
                ),
                HostFn::HeapQueryInformation => out.push_str(
                    "      g->gpr[0] = host_heap_query(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::HeapLock => out.push_str(
                    "      g->gpr[0] = host_heap_lock(g->gpr[1]);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::HeapWalk => out.push_str(
                    "      g->gpr[0] = host_heap_walk(g);\n      if (g->gpr[0] == 0 && host_io_error != 0) host_last_error = host_io_error;\n",
                ),
                HostFn::RegisterClassExW => out.push_str(&format!(
                    "      g->gpr[0] = host_register_class(g, g->gpr[1]) ? {CLASS_ATOM}ull : 0;\n      if (g->gpr[0] == 0) host_last_error = {ERROR_INVALID_PARAMETER};\n"
                )),
                HostFn::CreateWindowExW => out.push_str(&format!(
                    "      if (!host_class_ready) {{ host_last_error = {ERROR_CANNOT_FIND_WND_CLASS}; g->gpr[0] = 0; break; }}\n      if (g->gpr[2] != {CLASS_ATOM}ull && g->gpr[2] <= 0xffffull) {{ host_last_error = {ERROR_CANNOT_FIND_WND_CLASS}; g->gpr[0] = 0; break; }}\n      host_window_visible = 1;\n      g->gpr[0] = {HWND_GUEST}ull;\n"
                )),
                HostFn::PeekMessageW => out.push_str(&format!(
                    "      if (!host_zero(g, g->gpr[1], 48)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = 0;\n"
                )),
                HostFn::ShowWindow => out.push_str(&format!(
                    "      if (!host_class_ready || g->gpr[1] != {HWND_GUEST}ull) {{ host_last_error = {ERROR_INVALID_WINDOW_HANDLE}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = (uint64_t)host_window_visible;\n      host_window_visible = g->gpr[2] != 0;\n"
                )),
                HostFn::GetMessageW => out.push_str(&format!(
                    "      if (!host_zero(g, g->gpr[1], 48)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = ~0ull; break; }}\n      g->gpr[0] = 0;\n"
                )),
                HostFn::DispatchMessageW => out.push_str(&format!(
                    "      uint64_t msg_off;\n      if (!host_range(g, g->gpr[1], 48, &msg_off)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = 0;\n"
                )),
                HostFn::DefWindowProcW => out.push_str("      g->gpr[0] = 0;\n"),
                HostFn::SteamAPIInit => out.push_str("      g->gpr[0] = 1;\n"),
                HostFn::SteamAPIRestartAppIfNecessary => out.push_str("      g->gpr[0] = 0;\n"),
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

    fn debug_string(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8], wide: bool) -> u64 {
        let text = if wide {
            match read_chars(mem_base, mem, args.rcx, -1) {
                Some(units) => String::from_utf16(&units).unwrap_or_default(),
                None => {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
            }
        } else {
            match read_narrow(mem_base, mem, args.rcx) {
                Some(bytes) => String::from_utf8(bytes).unwrap_or_default(),
                None => {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
            }
        };
        self.record(format!("debug: {text}"))
    }

    /// Records the exception and returns. Installed filters are not called.
    fn raise_exception(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let flags = args.rdx as u32;
        let nargs = args.r8 as u32;
        if flags & !EXCEPTION_NONCONTINUABLE != 0 || nargs > EXCEPTION_MAXIMUM_PARAMETERS {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if nargs > 0 && guest_off(mem_base, mem.len(), args.r9, u64::from(nargs) * 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.record(format!("raise: {:08x}", args.rcx as u32))
    }

    fn set_exception_filter(&mut self, filter: u64) -> u64 {
        let previous = self.unhandled_filter;
        self.unhandled_filter = filter;
        previous
    }

    /// Reads the exception code and returns `EXCEPTION_CONTINUE_SEARCH`. The filter is not called.
    fn unhandled_exception(&mut self, info: u64, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(record) = read_u64(mem_base, mem, info) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(context) = read_u64(mem_base, mem, info.wrapping_add(8)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if context == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(code) = read_u32(mem_base, mem, record) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        self.record(format!("unhandled: {code:08x}"))
    }

    fn add_vectored(&mut self, first: u64, callback: u64) -> u64 {
        if callback == 0 || self.veh.len() >= VEH_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let handle = VEH_HANDLE_BASE + self.veh_seq;
        self.veh_seq += 1;
        let handler = VehHandler { handle, callback };
        if first as u32 != 0 {
            self.veh.insert(0, handler);
        } else {
            self.veh.push(handler);
        }
        handle
    }

    fn remove_vectored(&mut self, handle: u64) -> u64 {
        let Some(index) = self.veh.iter().position(|handler| handler.handle == handle) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        self.veh.remove(index);
        1
    }

    /// Records the target IP and returns. The guest stack and context stay as they were.
    fn unwind_ex(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(context) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(history) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if context == 0 || guest_off(mem_base, mem.len(), context, CONTEXT_AMD64_CB).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if history != 0 && guest_off(mem_base, mem.len(), history, 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if args.r8 != 0 && guest_off(mem_base, mem.len(), args.r8, 4).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.record(format!("unwind: {:016x}", args.rdx))
    }

    fn set_error_mode(&mut self, mode: u64) -> u64 {
        let previous = u64::from(self.error_mode);
        self.error_mode = mode as u32;
        previous
    }

    /// Records a timer queue. No host thread is spawned and no host timer is armed.
    fn create_timer_queue(&mut self) -> u64 {
        if self.timer_queues.len() >= TIMER_QUEUE_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let handle = TIMER_QUEUE_HANDLE_BASE + self.timer_queues.len() as u64;
        self.timer_queues.push(handle);
        handle
    }

    /// Records a timer and writes its handle through `phNewTimer`.
    /// The guest callback is stored nowhere and is never called.
    fn create_timer_queue_timer(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if guest_off(mem_base, mem.len(), args.rcx, 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.timers.len() >= TIMER_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let handle = TIMER_HANDLE_BASE + self.timers.len() as u64;
        self.timers.push(handle);
        let _ = write_u64(mem_base, mem, args.rcx, handle);
        1
    }

    /// Returns one fixed synthetic processor record. The Mac topology is not read.
    /// A short buffer sets `ERROR_INSUFFICIENT_BUFFER` and writes the required count.
    fn logical_processor_information(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(len) = read_u32(mem_base, mem, args.rdx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if guest_off(mem_base, mem.len(), args.rcx, SYSTEM_LPI_CB).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if u64::from(len) < SYSTEM_LPI_CB {
            let _ = write_u32(mem_base, mem, args.rdx, SYSTEM_LPI_CB as u32);
            teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        let Some(off) = guest_off(mem_base, mem.len(), args.rcx, SYSTEM_LPI_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let region = &mut mem[off..off + SYSTEM_LPI_CB as usize];
        region.fill(0);
        region[..8].copy_from_slice(&SYSTEM_LPI_PROCESSOR_MASK.to_le_bytes());
        let _ = write_u32(mem_base, mem, args.rdx, SYSTEM_LPI_CB as u32);
        1
    }

    /// Zeroes a writable x64 `SLIST_HEADER` and returns 0 without changing last error.
    fn initialize_slist_head(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(off) = guest_off(mem_base, mem.len(), args.rcx, SLIST_HEADER_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        mem[off..off + SLIST_HEADER_CB as usize].fill(0);
        0
    }

    /// Records a timer change. No host timer is armed and no callback runs.
    /// The synthetic queue and timer handle namespaces are accepted.
    fn change_timer_queue_timer(&mut self, args: GuestArgs) -> u64 {
        let queue_ok = args.rcx >= TIMER_QUEUE_HANDLE_BASE
            && args.rcx < TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64;
        let timer_ok = args.rdx >= TIMER_HANDLE_BASE && args.rdx < TIMER_HANDLE_BASE + TIMER_CAP as u64;
        if !queue_ok || !timer_ok {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if self.timer_changes.len() >= TIMER_CHANGE_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        self.timer_changes.push(TimerChange {
            queue: args.rcx,
            timer: args.rdx,
            due: args.r8 as u32,
            period: args.r9 as u32,
        });
        1
    }

    /// Writes one fixed x64 `SYSTEM_INFO` and returns 0 without changing last error.
    /// The Mac topology is not read.
    fn native_system_info(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(off) = guest_off(mem_base, mem.len(), args.rcx, SYSTEM_INFO_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let region = &mut mem[off..off + SYSTEM_INFO_CB as usize];
        region.fill(0);
        region[0..2].copy_from_slice(&SYSTEM_INFO_ARCH.to_le_bytes());
        region[4..8].copy_from_slice(&SYSTEM_INFO_PAGE_SIZE.to_le_bytes());
        region[8..16].copy_from_slice(&SYSTEM_INFO_MIN_ADDR.to_le_bytes());
        region[16..24].copy_from_slice(&SYSTEM_INFO_MAX_ADDR.to_le_bytes());
        region[24..32].copy_from_slice(&SYSTEM_INFO_PROCESSOR_MASK.to_le_bytes());
        region[32..36].copy_from_slice(&SYSTEM_INFO_PROCESSORS.to_le_bytes());
        region[36..40].copy_from_slice(&SYSTEM_INFO_PROCESSOR_TYPE.to_le_bytes());
        region[40..44].copy_from_slice(&SYSTEM_INFO_GRANULARITY.to_le_bytes());
        region[44..46].copy_from_slice(&SYSTEM_INFO_LEVEL.to_le_bytes());
        region[46..48].copy_from_slice(&SYSTEM_INFO_REVISION.to_le_bytes());
        0
    }

    /// Writes the single synthetic NUMA node number (0) and returns 1.
    fn numa_highest_node(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if write_u32(mem_base, mem, args.rcx, NUMA_HIGHEST_NODE).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    /// Records a wait registration and writes its handle through `phNewWaitObject`.
    /// The callback is stored nowhere that runs it and no host wait starts.
    fn register_wait_for_single_object(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if guest_off(mem_base, mem.len(), args.rcx, 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if args.rdx == 0 {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if args.r8 == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(timeout) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(flags) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if self.waits.len() >= WAIT_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let handle = WAIT_HANDLE_BASE + self.wait_seq;
        self.wait_seq += 1;
        self.waits.push(GuestWait {
            handle,
            object: args.rdx,
            callback: args.r8,
            context: args.r9,
            timeout: timeout as u32,
            flags: flags as u32,
        });
        let _ = write_u64(mem_base, mem, args.rcx, handle);
        1
    }

    /// Unregisters a recorded wait and returns 1. The callback is not called.
    fn unregister_wait(&mut self, handle: u64) -> u64 {
        let Some(index) = self.waits.iter().position(|wait| wait.handle == handle) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        self.waits.swap_remove(index);
        1
    }

    /// Records a timer deletion. No host timer is armed or waited on.
    fn delete_timer_queue_timer(&mut self, args: GuestArgs) -> u64 {
        let queue_ok = args.rcx >= TIMER_QUEUE_HANDLE_BASE
            && args.rcx < TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64;
        let timer_ok = args.rdx >= TIMER_HANDLE_BASE && args.rdx < TIMER_HANDLE_BASE + TIMER_CAP as u64;
        if !queue_ok || !timer_ok {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if self.timer_deletes.len() >= TIMER_DELETE_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        self.timer_deletes.push(TimerDelete { queue: args.rcx, timer: args.rdx, completion: args.r8 });
        1
    }

    /// Writes one fixed Windows version record (10.0.19045, Win32 NT, workstation).
    /// Accepts `OSVERSIONINFOW` (276 bytes) and `OSVERSIONINFOEXW` (284 bytes).
    fn version_ex_w(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(len) = read_u32(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let size = match u64::from(len) {
            VERSION_W_CB => VERSION_W_CB,
            VERSION_EX_W_CB => VERSION_EX_W_CB,
            _ => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        };
        let Some(off) = guest_off(mem_base, mem.len(), args.rcx, size) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let region = &mut mem[off..off + size as usize];
        region[4..8].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
        region[8..12].copy_from_slice(&VERSION_MINOR.to_le_bytes());
        region[12..16].copy_from_slice(&VERSION_BUILD.to_le_bytes());
        region[16..20].copy_from_slice(&VERSION_PLATFORM.to_le_bytes());
        region[20..276].fill(0);
        if size == VERSION_EX_W_CB {
            region[276..278].copy_from_slice(&0u16.to_le_bytes());
            region[278..280].copy_from_slice(&0u16.to_le_bytes());
            region[280..282].copy_from_slice(&0u16.to_le_bytes());
            region[282] = VERSION_PRODUCT_TYPE;
            region[283] = 0;
        }
        1
    }

    /// Pops one entry from a synthetic x64 `SLIST_HEADER`.
    /// The header stores depth in the low 16 bits of qword0 and `head << 4`
    /// in qword1; each 8-byte entry stores its raw `Next` pointer. Success
    /// preserves last error, including an empty list, and bad pointers set
    /// `ERROR_INVALID_PARAMETER`.
    fn interlocked_pop_entry_slist(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(head_off) = guest_off(mem_base, mem.len(), args.rcx, SLIST_HEADER_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let depth = u16::from_le_bytes(mem[head_off..head_off + 2].try_into().unwrap());
        let packed = u64::from_le_bytes(mem[head_off + 8..head_off + 16].try_into().unwrap());
        let head = packed >> 4;
        if head == 0 {
            return 0;
        }
        let Some(entry_off) = guest_off(mem_base, mem.len(), head, SLIST_ENTRY_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let next = u64::from_le_bytes(mem[entry_off..entry_off + 8].try_into().unwrap());
        let new_depth = u64::from(depth.saturating_sub(1));
        mem[head_off..head_off + 8].copy_from_slice(&new_depth.to_le_bytes());
        mem[head_off + 8..head_off + 16].copy_from_slice(&(next << 4).to_le_bytes());
        head
    }

    /// Pushes an 8-byte entry onto a synthetic x64 `SLIST_HEADER` and returns
    /// the previous raw head pointer. Writes `ListEntry->Next` and preserves
    /// last error on success. Bad header or entry pointers set
    /// `ERROR_INVALID_PARAMETER`.
    fn interlocked_push_entry_slist(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(head_off) = guest_off(mem_base, mem.len(), args.rcx, SLIST_HEADER_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(entry_off) = guest_off(mem_base, mem.len(), args.rdx, SLIST_ENTRY_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let depth = u16::from_le_bytes(mem[head_off..head_off + 2].try_into().unwrap());
        let old_head = u64::from_le_bytes(mem[head_off + 8..head_off + 16].try_into().unwrap()) >> 4;
        mem[entry_off..entry_off + 8].copy_from_slice(&old_head.to_le_bytes());
        let new_depth = u64::from(depth.wrapping_add(1));
        mem[head_off..head_off + 8].copy_from_slice(&new_depth.to_le_bytes());
        mem[head_off + 8..head_off + 16].copy_from_slice(&(args.rdx << 4).to_le_bytes());
        old_head
    }

    /// Flushes a synthetic x64 `SLIST_HEADER`, zeroing its 16 bytes and
    /// returning the previous raw head pointer while preserving last error.
    fn interlocked_flush_slist(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(head_off) = guest_off(mem_base, mem.len(), args.rcx, SLIST_HEADER_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let packed = u64::from_le_bytes(mem[head_off + 8..head_off + 16].try_into().unwrap());
        mem[head_off..head_off + 16].fill(0);
        packed >> 4
    }

    /// Returns the low 16-bit depth from a synthetic x64 `SLIST_HEADER` and
    /// preserves last error. A bad header pointer sets
    /// `ERROR_INVALID_PARAMETER`.
    fn query_depth_slist(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(head_off) = guest_off(mem_base, mem.len(), args.rcx, SLIST_HEADER_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let depth = u16::from_le_bytes(mem[head_off..head_off + 2].try_into().unwrap());
        u64::from(depth)
    }

    /// Unregisters a recorded wait and optionally signals an existing synthetic
    /// completion event. CompletionEvent may be 0 or `INVALID_HANDLE`.
    /// Returns 1 preserving last error; an unknown wait or bad event sets
    /// `ERROR_INVALID_HANDLE` and leaves the wait registered.
    fn unregister_wait_ex(&mut self, args: GuestArgs) -> u64 {
        let Some(index) = self.waits.iter().position(|wait| wait.handle == args.rcx) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if args.rdx != 0 && args.rdx != INVALID_HANDLE {
            let Some(event) = self.event_index(args.rdx) else {
                teb::set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            };
            self.events[event].event.set();
        }
        self.waits.swap_remove(index);
        1
    }

    /// Frees no local memory: 0 returns 0 and preserves last error; any other
    /// pointer is returned and sets `ERROR_INVALID_HANDLE`.
    fn local_free(&mut self, handle: u64) -> u64 {
        if handle == 0 {
            return 0;
        }
        teb::set_last_error(ERROR_INVALID_HANDLE);
        handle
    }

    /// Records a user APC for the current or a recorded thread. The callback is
    /// stored and never called. Returns 1 preserving last error; a zero
    /// callback sets `ERROR_INVALID_PARAMETER`, an unknown thread sets
    /// `ERROR_INVALID_HANDLE`, and a full table sets `ERROR_NOT_ENOUGH_MEMORY`.
    fn queue_user_apc(&mut self, args: GuestArgs) -> u64 {
        if args.rcx == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let thread_ok = args.rdx == CURRENT_THREAD
            || (args.rdx >= THREAD_HANDLE_BASE
                && args.rdx < THREAD_HANDLE_BASE + THREAD_CAP as u64
                && ((args.rdx - THREAD_HANDLE_BASE) as usize) < self.threads.len());
        if !thread_ok {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if self.apcs.len() >= APC_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        self.apcs.push(GuestApc { thread: args.rdx, callback: args.rcx, data: args.r8 });
        1
    }

    /// Sets the 3-bit comparison condition in each selected type lane of a
    /// synthetic 64-bit condition mask and returns it without changing last
    /// error. Only the low 8 type bits and low 3 condition bits are used.
    fn ver_set_condition_mask(&mut self, args: GuestArgs) -> u64 {
        let type_mask = args.rdx as u32;
        let condition = u64::from(args.r8 as u8 & 7);
        let mut mask = args.rcx;
        for index in 0..8u32 {
            if type_mask & (1u32 << index) != 0 {
                let shift = 3 * index;
                mask = (mask & !(7u64 << shift)) | (condition << shift);
            }
        }
        mask
    }

    /// Compares a guest `OSVERSIONINFOEXW` with the fixed Windows version
    /// record using a type mask and 3-bit condition lanes. Returns 1 preserving
    /// last error on a match. A mismatch returns 0 with
    /// `ERROR_OLD_WIN_VERSION`; bad pointers, sizes, masks, or conditions set
    /// `ERROR_INVALID_PARAMETER`.
    fn verify_version_info_w(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(off) = guest_off(mem_base, mem.len(), args.rcx, VERSION_EX_W_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let size = u32::from_le_bytes(mem[off..off + 4].try_into().unwrap());
        if u64::from(size) != VERSION_EX_W_CB {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let type_mask = args.rdx as u32;
        if type_mask & !VER_TYPES != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let condition_mask = args.r8;
        let requested = [
            u32::from_le_bytes(mem[off + 8..off + 12].try_into().unwrap()),
            u32::from_le_bytes(mem[off + 4..off + 8].try_into().unwrap()),
            u32::from_le_bytes(mem[off + 12..off + 16].try_into().unwrap()),
            u32::from_le_bytes(mem[off + 16..off + 20].try_into().unwrap()),
            u32::from(u16::from_le_bytes(mem[off + 278..off + 280].try_into().unwrap())),
            u32::from(u16::from_le_bytes(mem[off + 276..off + 278].try_into().unwrap())),
            u32::from(u16::from_le_bytes(mem[off + 280..off + 282].try_into().unwrap())),
            u32::from(mem[off + 282]),
        ];
        let actual = [
            VERSION_MINOR,
            VERSION_MAJOR,
            VERSION_BUILD,
            VERSION_PLATFORM,
            0,
            0,
            0,
            u32::from(VERSION_PRODUCT_TYPE),
        ];
        for index in 0..8usize {
            if type_mask & (1u32 << index) == 0 {
                continue;
            }
            let condition = (condition_mask >> (3 * index)) & 7;
            let valid = if index == 6 {
                condition == VER_AND || condition == VER_OR
            } else if index == 7 {
                condition == VER_EQUAL
            } else {
                (VER_EQUAL..=VER_LESS_EQUAL).contains(&condition)
            };
            if !valid {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            let matched = if index == 6 {
                if condition == VER_AND {
                    (actual[index] & requested[index]) == requested[index]
                } else {
                    (actual[index] & requested[index]) != 0
                }
            } else if index == 7 {
                actual[index] == requested[index]
            } else {
                let lhs = u64::from(actual[index]);
                let rhs = u64::from(requested[index]);
                match condition {
                    VER_EQUAL => lhs == rhs,
                    VER_GREATER => lhs > rhs,
                    VER_GREATER_EQUAL => lhs >= rhs,
                    VER_LESS => lhs < rhs,
                    VER_LESS_EQUAL => lhs <= rhs,
                    _ => unreachable!(),
                }
            };
            if !matched {
                teb::set_last_error(ERROR_OLD_WIN_VERSION);
                return 0;
            }
        }
        1
    }

    /// Records one synthetic global block and returns its handle without
    /// changing last error. Fixed blocks use the pointer as the handle;
    /// moveable blocks get a separate handle. Bad flags or zero size set
    /// `ERROR_INVALID_PARAMETER`; a full table or overflow sets
    /// `ERROR_NOT_ENOUGH_MEMORY`.
    fn global_alloc(&mut self, args: GuestArgs) -> u64 {
        let flags = args.rcx as u32;
        let size = args.rdx;
        if flags & !GMEM_FLAGS != 0 || size == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.globals.len() >= GLOBAL_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let Some(bytes) = size.checked_add(GLOBAL_ALIGN - 1).map(|n| n & !(GLOBAL_ALIGN - 1)) else {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        };
        let ptr = self.global_ptr_next;
        let Some(next) = ptr.checked_add(bytes) else {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        };
        let handle = if flags & GMEM_MOVEABLE != 0 {
            GLOBAL_HANDLE_BASE + self.globals.len() as u64
        } else {
            ptr
        };
        self.global_ptr_next = next;
        self.globals.push(GlobalBlock { handle, ptr, size: bytes });
        handle
    }

    /// Returns the synthetic pointer for a recorded global handle while
    /// preserving last error. An unknown handle sets `ERROR_INVALID_HANDLE`.
    fn global_lock(&mut self, handle: u64) -> u64 {
        let Some(block) = self.globals.iter().find(|block| block.handle == handle) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        block.ptr
    }

    /// Returns 1 for a recorded global handle while preserving last error.
    fn global_unlock(&mut self, handle: u64) -> u64 {
        if self.globals.iter().any(|block| block.handle == handle) {
            1
        } else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            0
        }
    }

    /// Records a local allocation and returns its handle, mirroring
    /// [`Self::global_alloc`]. Fixed allocations use the pointer as the handle;
    /// non-fixed allocations use [`LOCAL_ALLOC_BASE`] plus the slot index.
    fn local_alloc(&mut self, args: GuestArgs) -> u64 {
        let flags = args.rcx as u32;
        let size = args.rdx;
        if flags & !(LMEM_FIXED | LMEM_ZEROINIT) != 0 || size == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.locals.len() >= LOCAL_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let Some(bytes) = size.checked_add(GLOBAL_ALIGN - 1).map(|n| n & !(GLOBAL_ALIGN - 1)) else {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        };
        let ptr = self.global_ptr_next;
        let Some(next) = ptr.checked_add(bytes) else {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        };
        let handle = if flags & LMEM_FIXED != 0 {
            ptr
        } else {
            LOCAL_ALLOC_BASE + self.locals.len() as u64
        };
        self.global_ptr_next = next;
        self.locals.push(GlobalBlock { handle, ptr, size: bytes });
        handle
    }

    /// Writes the fixed system mask and the recorded process mask through their
    /// out pointers and returns 1 while preserving last error. A handle other
    /// than the current process sets `ERROR_INVALID_HANDLE`; a bad pointer sets
    /// `ERROR_INVALID_PARAMETER`.
    fn get_process_affinity_mask(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rcx != CURRENT_PROCESS {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if guest_off(mem_base, mem.len(), args.rdx, 8).is_none()
            || guest_off(mem_base, mem.len(), args.r8, 8).is_none()
        {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let system = SYSTEM_INFO_PROCESSOR_MASK;
        let process = self.affinity_mask;
        let _ = write_u64(mem_base, mem, args.rdx, system);
        let _ = write_u64(mem_base, mem, args.r8, process);
        1
    }

    /// Records the process affinity mask and returns 1 while preserving last
    /// error. A handle other than the current process sets
    /// `ERROR_INVALID_HANDLE`; an empty mask or one with bits outside the
    /// fixed system mask sets `ERROR_INVALID_PARAMETER`.
    fn set_process_affinity_mask(&mut self, args: GuestArgs) -> u64 {
        if args.rcx != CURRENT_PROCESS {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if args.rdx == 0 || args.rdx & !SYSTEM_INFO_PROCESSOR_MASK != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.affinity_mask = args.rdx;
        1
    }

    /// Records a fiber pointer and returns 0. The pointer is not executed, and
    /// the host thread keeps running. A null pointer or a pointer already
    /// recorded sets `ERROR_INVALID_PARAMETER`. A full table sets
    /// `ERROR_NOT_ENOUGH_MEMORY`. Success preserves last error.
    fn delete_fiber(&mut self, fiber: u64) -> u64 {
        if fiber == 0 || self.deleted_fibers.contains(&fiber) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.deleted_fibers.len() >= FIBER_CAP {
            teb::set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        self.deleted_fibers.push(fiber);
        0
    }

    /// Clears the synthetic fiber state and returns 1 while preserving last
    /// error. A second call sets `ERROR_INVALID_PARAMETER` and returns 0. No
    /// host thread is created or destroyed.
    fn convert_fiber_to_thread(&mut self) -> u64 {
        if !self.fiber_attached {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.fiber_attached = false;
        1
    }

    /// Returns the aligned size of a live process-heap block. A heap other than
    /// the process heap sets `ERROR_INVALID_HANDLE` and returns `u64::MAX`. A
    /// non-zero flag or an unknown pointer sets `ERROR_INVALID_PARAMETER` and
    /// returns `u64::MAX`. Success preserves last error.
    fn heap_size(&mut self, args: GuestArgs) -> u64 {
        if args.rcx != HEAP_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return u64::MAX;
        }
        if args.rdx as u32 != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return u64::MAX;
        }
        match self.heap.blocks.iter().find(|block| block.live && block.ptr == args.r8) {
            Some(block) => block.size,
            None => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                u64::MAX
            }
        }
    }

    /// Writes a standard-heap compatibility value of 0. Class 0 is the only
    /// class. A short buffer sets `ERROR_INSUFFICIENT_BUFFER` and, when the
    /// return-length pointer is present, writes 4. A bad heap sets
    /// `ERROR_INVALID_HANDLE`. Any other bad argument sets
    /// `ERROR_INVALID_PARAMETER` and writes nothing. Success preserves last error.
    fn heap_query_information(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rcx != HEAP_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if args.rdx as u32 != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(retlen) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let short = args.r8 == 0 || args.r9 < 4;
        if short {
            if retlen != 0 && write_u64(mem_base, mem, retlen, 4).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if guest_off(mem_base, mem.len(), args.r8, 4).is_none()
            || (retlen != 0 && guest_off(mem_base, mem.len(), retlen, 8).is_none())
        {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let _ = write_u32(mem_base, mem, args.r8, 0);
        if retlen != 0 {
            let _ = write_u64(mem_base, mem, retlen, 4);
        }
        1
    }

    /// Records one process-heap lock and returns 1 while preserving last error.
    /// No host lock is taken. A different heap sets `ERROR_INVALID_HANDLE`.
    fn heap_lock(&mut self, args: GuestArgs) -> u64 {
        if args.rcx != HEAP_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        self.heap.locks = self.heap.locks.saturating_add(1);
        1
    }

    /// Writes the next live process-heap block into a 40-byte
    /// `PROCESS_HEAP_ENTRY` and returns 1. A zero `lpData` restarts the walk.
    /// Dead blocks are skipped. The end of the walk sets `ERROR_NO_MORE_ITEMS`
    /// and leaves the entry unchanged. A bad heap sets `ERROR_INVALID_HANDLE`.
    /// A short entry sets `ERROR_INVALID_PARAMETER`.
    fn heap_walk(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rcx != HEAP_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(off) = guest_off(mem_base, mem.len(), args.rdx, HEAP_ENTRY_CB) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let data = u64::from_le_bytes(mem[off..off + 8].try_into().unwrap());
        if data == 0 {
            self.heap.walk = 0;
        }
        let Some(index) = (self.heap.walk..self.heap.blocks.len()).find(|index| self.heap.blocks[*index].live) else {
            teb::set_last_error(ERROR_NO_MORE_ITEMS);
            return 0;
        };
        let ptr = self.heap.blocks[index].ptr;
        let size = self.heap.blocks[index].size as u32;
        mem[off..off + HEAP_ENTRY_CB as usize].fill(0);
        mem[off..off + 8].copy_from_slice(&ptr.to_le_bytes());
        mem[off + 8..off + 12].copy_from_slice(&size.to_le_bytes());
        mem[off + 14..off + 16].copy_from_slice(&PROCESS_HEAP_ENTRY_BUSY.to_le_bytes());
        self.heap.walk = index + 1;
        1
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

    fn heap_alloc(&mut self, heap: u64, size: u64) -> u64 {
        let ptr = self.heap_alloc_raw(heap, size);
        if ptr == 0 {
            teb::set_last_error(heap_error(heap));
        }
        ptr
    }

    fn heap_free(&mut self, heap: u64, ptr: u64) -> u64 {
        let ok = self.heap_free_raw(heap, ptr);
        if ok == 0 {
            teb::set_last_error(heap_error(heap));
        }
        ok
    }

    fn heap_realloc(&mut self, heap: u64, ptr: u64, size: u64) -> u64 {
        let next = self.heap_realloc_raw(heap, ptr, size);
        if next == 0 && size != 0 {
            teb::set_last_error(heap_error(heap));
        }
        next
    }

    fn heap_alloc_raw(&mut self, heap: u64, size: u64) -> u64 {
        if heap != HEAP_HANDLE || size == 0 || self.heap.blocks.len() >= 64 {
            return 0;
        }
        let Some(bytes) = size.checked_add(HEAP_ALIGN - 1).map(|n| n & !(HEAP_ALIGN - 1)) else {
            return 0;
        };
        let ptr = self.heap.next;
        let Some(next) = ptr.checked_add(bytes) else {
            return 0;
        };
        self.heap.next = next;
        self.heap.blocks.push(HeapBlock { ptr, size: bytes, live: true });
        ptr
    }

    fn heap_free_raw(&mut self, heap: u64, ptr: u64) -> u64 {
        if heap != HEAP_HANDLE {
            return 0;
        }
        let Some(block) = self.heap.blocks.iter_mut().find(|block| block.live && block.ptr == ptr) else {
            return 0;
        };
        block.live = false;
        1
    }

    fn heap_realloc_raw(&mut self, heap: u64, ptr: u64, size: u64) -> u64 {
        if ptr == 0 {
            return self.heap_alloc_raw(heap, size);
        }
        if self.heap_free_raw(heap, ptr) == 0 {
            return 0;
        }
        if size == 0 {
            return 0;
        }
        self.heap_alloc_raw(heap, size)
    }

    fn virtual_free(&mut self, args: GuestArgs) -> u64 {
        if args.r8 != MEM_RELEASE || args.rdx != 0 || self.vm.free(args.rcx).is_err() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn virtual_protect(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let fail = || {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            0
        };
        if args.rdx == 0 {
            return fail();
        }
        let is_base = self.vm.region(args.rcx).map(|region| region.base) == Some(args.rcx);
        if !is_base {
            return fail();
        }
        let Some(old) = self.vm.page_prot(args.rcx) else {
            return fail();
        };
        if write_u32(mem_base, mem, args.r9, page_from_prot(old)).is_none() {
            return fail();
        }
        if self.vm.protect(args.rcx, args.rdx, prot_from_page(args.r8 as u32)).is_err() {
            return fail();
        }
        1
    }

    /// `lpszClassName` is the pointer at offset 64 of `WNDCLASSEXW`.
    fn register_class(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let va = args.rcx;
        if read_u32(mem_base, mem, va) != Some(WNDCLASSEX_CB) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(name) = read_u64(mem_base, mem, va + 64) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if read_wstr(mem_base, mem, name).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.class_ready = true;
        CLASS_ATOM
    }

    fn create_window(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        if !self.class_ready || (args.rdx != CLASS_ATOM && args.rdx <= 0xFFFF) {
            teb::set_last_error(ERROR_CANNOT_FIND_WND_CLASS);
            return 0;
        }
        let title = read_wstr(mem_base, mem, args.r8).filter(|text| !text.is_empty()).unwrap_or_else(|| "er-window".to_string());
        let width = stack_u32(mem_base, mem, args.rsp, 0x30).filter(|n| *n > 0).unwrap_or(960);
        let height = stack_u32(mem_base, mem, args.rsp, 0x38).filter(|n| *n > 0).unwrap_or(540);
        match window::open_window(&title, width, height, 0) {
            Ok(()) => {
                self.window_visible = true;
                HWND_GUEST
            }
            Err(err) => {
                eprintln!("{err}");
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn show_window(&mut self, args: GuestArgs) -> u64 {
        if !self.class_ready || args.rcx != HWND_GUEST {
            teb::set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return 0;
        }
        let previous = u64::from(self.window_visible);
        self.window_visible = args.rdx != 0;
        previous
    }

    fn create_file(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let readable = (args.rdx & GENERIC_READ) != 0;
        let writable = (args.rdx & GENERIC_WRITE) != 0;
        if !readable && !writable {
            teb::set_last_error(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE;
        }
        let Some(disposition) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        };
        if disposition != OPEN_EXISTING && disposition != CREATE_ALWAYS {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        if disposition == CREATE_ALWAYS && !writable {
            teb::set_last_error(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE;
        }
        if self.open_file.is_some() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        let Some(root) = self.file_root.clone() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE;
        };
        let Some(path) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        };
        if disposition == CREATE_ALWAYS {
            return match crate::files::write_under(&root, &path, &[]) {
                Ok(full) => {
                    self.open_file = Some(OpenFile { bytes: Vec::new(), pos: 0, writable: true, path: full });
                    FILE_HANDLE
                }
                Err(err) => {
                    teb::set_last_error(io_error(&err));
                    INVALID_HANDLE
                }
            };
        }
        match crate::files::path_under(&root, &path) {
            Ok(full) => match std::fs::read(&full) {
                Ok(mut bytes) => {
                    bytes.truncate(FILE_READ_CAP);
                    self.open_file = Some(OpenFile { bytes, pos: 0, writable, path: full });
                    FILE_HANDLE
                }
                Err(err) => {
                    teb::set_last_error(io_error(&err));
                    INVALID_HANDLE
                }
            },
            Err(err) => {
                teb::set_last_error(io_error(&err));
                INVALID_HANDLE
            }
        }
    }

    fn write_file(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.open_file.is_none() || args.rcx != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if !self.open_file.as_ref().expect("open file").writable {
            teb::set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        let Some(overlapped) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if overlapped != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let count = usize::try_from(args.r8).unwrap_or(usize::MAX);
        let file = self.open_file.as_mut().expect("open file");
        let Some(end) = file.pos.checked_add(count) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if end > FILE_READ_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if count > 0 {
            let Some(off) = guest_off(mem_base, mem.len(), args.rdx, count as u64) else {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            };
            if file.bytes.len() < end {
                file.bytes.resize(end, 0);
            }
            file.bytes[file.pos..end].copy_from_slice(&mem[off..off + count]);
        }
        file.pos = end;
        let path = file.path.clone();
        let bytes = file.bytes.clone();
        if std::fs::write(&path, &bytes).is_err() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if write_u32(mem_base, mem, args.r9, count as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn file_attributes_ex(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rdx != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if !zero_guest(mem_base, mem, args.r8, FILE_ATTRIBUTE_DATA_CB) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let Some(path) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let full = match crate::files::path_under(root, &path) {
            Ok(full) => full,
            Err(err) => {
                teb::set_last_error(if err.kind() == io::ErrorKind::NotFound {
                    ERROR_FILE_NOT_FOUND
                } else {
                    io_error(&err)
                });
                return 0;
            }
        };
        let meta = match std::fs::metadata(&full) {
            Ok(meta) => meta,
            Err(err) => {
                teb::set_last_error(if err.kind() == io::ErrorKind::NotFound {
                    ERROR_FILE_NOT_FOUND
                } else {
                    io_error(&err)
                });
                return 0;
            }
        };
        let directory = meta.is_dir();
        let attr = if directory { 0x10u32 } else { 0x20 };
        let size = if directory { 0 } else { meta.len() };
        if write_u32(mem_base, mem, args.r8, attr).is_none()
            || write_u32(mem_base, mem, args.r8 + 28, (size >> 32) as u32).is_none()
            || write_u32(mem_base, mem, args.r8 + 32, size as u32).is_none()
        {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn file_type(&self, handle: u64) -> u64 {
        if self.open_file.is_some() && handle == FILE_HANDLE {
            return FILE_TYPE_DISK;
        }
        teb::set_last_error(ERROR_INVALID_HANDLE);
        0
    }

    fn virtual_query(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.r8 < MBI_CB || !zero_guest(mem_base, mem, args.rdx, MBI_CB) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let info = if let Some(found) = self.vm.query(args.rcx) {
            let protect = if found.committed { page_from_prot(found.prot) } else { 0 };
            let alloc_protect = found.alloc_prot.map(page_from_prot).unwrap_or(0);
            let state = if found.committed { MEM_COMMIT as u32 } else { MEM_RESERVE as u32 };
            Mbi {
                base: found.base,
                alloc_base: found.alloc_base,
                alloc_protect,
                region_size: found.region_size,
                state,
                protect,
                kind: MEM_PRIVATE,
            }
        } else if args.rcx >= mem_base && args.rcx < mem_base + mem.len() as u64 {
            Mbi {
                base: mem_base,
                alloc_base: mem_base,
                alloc_protect: PAGE_EXECUTE_READ,
                region_size: mem.len() as u64,
                state: MEM_COMMIT as u32,
                protect: PAGE_EXECUTE_READ,
                kind: MEM_IMAGE,
            }
        } else {
            Mbi {
                base: args.rcx & !0xFFFF,
                alloc_base: 0,
                alloc_protect: 0,
                region_size: 0x10000,
                state: MEM_FREE,
                protect: 0,
                kind: 0,
            }
        };
        if !write_mbi(mem_base, mem, args.rdx, &info) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        MBI_CB
    }

    fn console_mode(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(index) = self.std_slot(args.rcx) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if write_u32(mem_base, mem, args.rdx, self.console_mode[index]).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn set_console_mode(&mut self, handle: u64, mode: u64) -> u64 {
        let Some(index) = self.std_slot(handle) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        self.console_mode[index] = mode as u32;
        1
    }

    fn std_slot(&self, handle: u64) -> Option<usize> {
        self.std_handles.iter().position(|slot| *slot == handle)
    }

    fn get_std_handle(&self, id: u64) -> u64 {
        match id as u32 {
            STD_INPUT_HANDLE => self.std_handles[0],
            STD_OUTPUT_HANDLE => self.std_handles[1],
            STD_ERROR_HANDLE => self.std_handles[2],
            _ => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                INVALID_HANDLE
            }
        }
    }

    fn set_std_handle(&mut self, id: u64, handle: u64) -> u64 {
        let index = match id as u32 {
            STD_INPUT_HANDLE => 0,
            STD_OUTPUT_HANDLE => 1,
            STD_ERROR_HANDLE => 2,
            _ => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        };
        self.std_handles[index] = handle;
        1
    }

    fn read_console(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.std_slot(args.rcx) != Some(0) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(control) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if control != 0 || args.r9 == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let text = CONSOLE_INPUT.as_bytes();
        let avail = text.len().saturating_sub(self.console_in_pos);
        let n = (args.r8 as usize).min(avail);
        for (i, byte) in text[self.console_in_pos..self.console_in_pos + n].iter().enumerate() {
            if write_u16(mem_base, mem, args.rdx + (i as u64) * 2, u16::from(*byte)).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
        if write_u32(mem_base, mem, args.r9, n as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.console_in_pos += n;
        1
    }

    fn write_console(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let slot = self.std_slot(args.rcx);
        if slot != Some(1) && slot != Some(2) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(reserved) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if reserved != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let count = args.r8 as usize;
        if self.console_out.len().saturating_add(count) > CONSOLE_OUT_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let mut chars = String::new();
        for i in 0..count {
            let Some(unit) = read_u16(mem_base, mem, args.rdx + (i as u64) * 2) else {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            };
            if unit > 0x7F {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            chars.push(char::from(unit as u8));
        }
        if write_u32(mem_base, mem, args.r9, count as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.console_out.push_str(&chars);
        1
    }

    fn create_thread(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rcx != 0 || args.r8 == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(flags) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(id_ptr) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if flags != 0 && flags != CREATE_SUSPENDED {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.threads.len() >= THREAD_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let id = THREAD_ID_BASE + self.threads.len() as u32;
        if id_ptr != 0 && write_u32(mem_base, mem, id_ptr, id).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let handle = THREAD_HANDLE_BASE + self.threads.len() as u64;
        self.threads.push(GuestThread { start: args.r8, param: args.r9, suspended: flags == CREATE_SUSPENDED, id });
        handle
    }

    fn read_console_a(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.std_slot(args.rcx) != Some(0) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(control) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if control != 0 || args.r9 == 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let text = CONSOLE_INPUT.as_bytes();
        let avail = text.len().saturating_sub(self.console_in_pos);
        let n = (args.r8 as usize).min(avail);
        for (i, byte) in text[self.console_in_pos..self.console_in_pos + n].iter().enumerate() {
            if write_u8(mem_base, mem, args.rdx + i as u64, *byte).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
        if write_u32(mem_base, mem, args.r9, n as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.console_in_pos += n;
        1
    }

    fn ctrl_handler(&mut self, handler: u64, add: u64) -> u64 {
        if add != 0 {
            if self.ctrl_handlers.contains(&handler) {
                return 1;
            }
            if self.ctrl_handlers.len() >= CTRL_CAP {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            self.ctrl_handlers.push(handler);
            return 1;
        }
        let Some(index) = self.ctrl_handlers.iter().position(|slot| *slot == handler) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        self.ctrl_handlers.remove(index);
        1
    }

    fn create_pipe(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.r8 != 0 || args.r9 > PIPE_SIZE_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if self.pipes.len() >= PIPE_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if guest_off(mem_base, mem.len(), args.rcx, 8).is_none() || guest_off(mem_base, mem.len(), args.rdx, 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let size = if args.r9 == 0 { PIPE_DEFAULT } else { args.r9 as u32 };
        let read = PIPE_READ_BASE + (self.pipes.len() as u64) * 2;
        let write = read + 1;
        if write_u64(mem_base, mem, args.rcx, read).is_none() || write_u64(mem_base, mem, args.rdx, write).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.pipes.push(GuestPipe { size, read, write });
        1
    }

    fn is_pipe(&self, handle: u64) -> bool {
        self.pipes.iter().any(|pipe| pipe.read == handle || pipe.write == handle)
    }

    fn peek_pipe(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if !self.is_pipe(args.rcx) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(avail) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(left) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let ptrs = [args.r9, avail, left];
        if ptrs.into_iter().any(|ptr| ptr != 0 && guest_off(mem_base, mem.len(), ptr, 4).is_none()) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        for ptr in ptrs {
            if ptr != 0 && write_u32(mem_base, mem, ptr, 0).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
        1
    }

    fn drive_type(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            return DRIVE_NO_ROOT_DIR;
        };
        if args.rcx == 0 {
            return DRIVE_FIXED;
        }
        let Some(text) = read_wstr(mem_base, mem, args.rcx) else {
            return DRIVE_NO_ROOT_DIR;
        };
        if drive_root(&text) {
            return DRIVE_FIXED;
        }
        match crate::files::dir_under(root, &text) {
            Ok(_) => DRIVE_FIXED,
            Err(_) => DRIVE_NO_ROOT_DIR,
        }
    }

    fn disk_space(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        if args.rcx != 0 {
            let Some(text) = read_wstr(mem_base, mem, args.rcx) else {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            };
            if !text.is_empty() && !drive_root(&text) {
                if let Err(err) = crate::files::dir_under(root, &text) {
                    teb::set_last_error(dir_edit_error(&err, false));
                    return 0;
                }
            }
        }
        let slots = [(args.rdx, DISK_FREE), (args.r8, DISK_TOTAL), (args.r9, DISK_FREE)];
        if slots.into_iter().any(|(ptr, _)| ptr != 0 && guest_off(mem_base, mem.len(), ptr, 8).is_none()) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        for (ptr, value) in slots {
            if ptr != 0 && write_u64(mem_base, mem, ptr, value).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
        1
    }

    fn disk_free(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        if args.rcx != 0 {
            let Some(text) = read_wstr(mem_base, mem, args.rcx) else {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            };
            if !text.is_empty() && !drive_root(&text) {
                if let Err(err) = crate::files::dir_under(root, &text) {
                    teb::set_last_error(dir_edit_error(&err, false));
                    return 0;
                }
            }
        }
        let Some(total) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let slots = [
            (args.rdx, SECTORS_PER_CLUSTER),
            (args.r8, BYTES_PER_SECTOR),
            (args.r9, FREE_CLUSTERS),
            (total, TOTAL_CLUSTERS),
        ];
        if slots.iter().any(|(ptr, _)| *ptr != 0 && guest_off(mem_base, mem.len(), *ptr, 4).is_none()) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        for (ptr, value) in slots {
            if ptr != 0 && write_u32(mem_base, mem, ptr, value).is_none() {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
        1
    }

    fn io_handle(&self, handle: u64) -> bool {
        (self.open_file.is_some() && handle == FILE_HANDLE) || self.is_pipe(handle)
    }

    fn cancel_io(&mut self, handle: u64) -> u64 {
        if !self.io_handle(handle) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if self.cancelled.contains(&handle) {
            return 1;
        }
        if self.cancelled.len() >= CANCEL_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.cancelled.push(handle);
        1
    }

    /// No overlapped operation is started. `bWait` does not block.
    /// A cancelled handle reports `ERROR_OPERATION_ABORTED`. Any other live
    /// file or pipe handle reports `ERROR_IO_INCOMPLETE`. The byte count is not written.
    fn overlapped_result(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        if !self.io_handle(args.rcx) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let overlapped_ok = args.rdx != 0 && guest_off(mem_base, mem.len(), args.rdx, OVERLAPPED_CB).is_some();
        let count_ok = args.r8 != 0 && guest_off(mem_base, mem.len(), args.r8, 4).is_some();
        if !overlapped_ok || !count_ok {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        teb::set_last_error(if self.cancelled.contains(&args.rcx) {
            ERROR_OPERATION_ABORTED
        } else {
            ERROR_IO_INCOMPLETE
        });
        0
    }

    fn flag_value(&self, handle: u64) -> u32 {
        self.info.iter().find(|slot| slot.0 == handle).map(|slot| slot.1).unwrap_or(0)
    }

    fn store_flags(&mut self, handle: u64, flags: u32) -> bool {
        if let Some(slot) = self.info.iter_mut().find(|slot| slot.0 == handle) {
            slot.1 = flags;
            return true;
        }
        if self.info.len() >= FLAG_CAP {
            return false;
        }
        self.info.push((handle, flags));
        true
    }

    fn known_handle(&self, handle: u64) -> bool {
        self.io_handle(handle) || self.dups.iter().any(|dup| dup.handle == handle) || self.std_handles.contains(&handle)
    }

    fn duplicate(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rcx != CURRENT_PROCESS || args.r8 != CURRENT_PROCESS {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if !self.known_handle(args.rdx) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if guest_off(mem_base, mem.len(), args.r9, 8).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(access) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(inherit) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(options) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x30)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let access = access as u32;
        let options = options as u32;
        if options & !DUPLICATE_OPTIONS != 0 || (options & DUPLICATE_SAME_ACCESS == 0 && access != 0) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let close_source = options & DUPLICATE_CLOSE_SOURCE != 0;
        if close_source && (args.rdx != FILE_HANDLE || self.open_file.is_none()) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if close_source && self.flag_value(args.rdx) & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if self.dups.len() >= DUP_CAP || self.info.len() >= FLAG_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let handle = DUP_HANDLE_BASE + self.dups.len() as u64;
        if write_u64(mem_base, mem, args.r9, handle).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let flags = if (inherit as u32) != 0 { HANDLE_FLAG_INHERIT } else { 0 };
        self.dups.push(GuestDup { handle, source: args.rdx });
        if !self.store_flags(handle, flags) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if close_source {
            self.open_file = None;
        }
        1
    }

    fn set_information(&mut self, handle: u64, mask: u64, flags: u64) -> u64 {
        if !self.known_handle(handle) {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let mask = mask as u32;
        let flags = flags as u32;
        if mask & !HANDLE_FLAG_MASK != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let next = (self.flag_value(handle) & !mask) | (flags & mask);
        if !self.store_flags(handle, next) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn create_directory(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        if args.rdx != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let Some(path) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        match crate::files::create_dir_under(root, &path) {
            Ok(_) => 1,
            Err(err) => {
                teb::set_last_error(dir_edit_error(&err, false));
                0
            }
        }
    }

    fn remove_directory(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        self.edit_path(args.rcx, mem_base, mem, false)
    }

    fn delete_file(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        self.edit_path(args.rcx, mem_base, mem, true)
    }

    fn edit_path(&self, name: u64, mem_base: u64, mem: &[u8], file: bool) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let Some(path) = read_wstr(mem_base, mem, name) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let result = if file {
            crate::files::delete_file_under(root, &path)
        } else {
            crate::files::remove_dir_under(root, &path)
        };
        match result {
            Ok(()) => 1,
            Err(err) => {
                teb::set_last_error(dir_edit_error(&err, file));
                0
            }
        }
    }

    fn copy_file(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let (Some(src), Some(dst)) = (read_wstr(mem_base, mem, args.rcx), read_wstr(mem_base, mem, args.rdx)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        match crate::files::copy_under(root, &src, &dst, args.r8 != 0) {
            Ok(_) => 1,
            Err(err) => {
                teb::set_last_error(transfer_error(&err, true));
                0
            }
        }
    }

    fn move_file(&self, args: GuestArgs, mem_base: u64, mem: &[u8], flags: u64) -> u64 {
        if flags & !(MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let (Some(src), Some(dst)) = (read_wstr(mem_base, mem, args.rcx), read_wstr(mem_base, mem, args.rdx)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let replace = flags & MOVEFILE_REPLACE_EXISTING != 0;
        match crate::files::move_under(root, &src, &dst, replace) {
            Ok(()) => 1,
            Err(err) => {
                teb::set_last_error(transfer_error(&err, false));
                0
            }
        }
    }

    fn set_end_of_file(&mut self, handle: u64) -> u64 {
        let Some(file) = self.open_file.as_mut() else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if handle != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if !file.writable {
            teb::set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        if file.pos > FILE_READ_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let mut next = file.bytes.clone();
        if file.pos > next.len() {
            next.resize(file.pos, 0);
        } else {
            next.truncate(file.pos);
        }
        if std::fs::write(&file.path, &next).is_err() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        file.bytes = next;
        1
    }

    fn flush_buffers(&self, handle: u64) -> u64 {
        if self.open_file.is_some() && handle == FILE_HANDLE {
            return 1;
        }
        teb::set_last_error(ERROR_INVALID_HANDLE);
        0
    }

    fn file_info(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(file) = &self.open_file else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if args.rcx != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if !zero_guest(mem_base, mem, args.rdx, FILE_INFO_CB) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let size = file.bytes.len() as u64;
        let ok = write_u32(mem_base, mem, args.rdx, 0x20).is_some()
            && write_u32(mem_base, mem, args.rdx + 32, (size >> 32) as u32).is_some()
            && write_u32(mem_base, mem, args.rdx + 36, size as u32).is_some()
            && write_u32(mem_base, mem, args.rdx + 40, 1).is_some()
            && write_u32(mem_base, mem, args.rdx + 48, 1).is_some();
        if !ok {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn set_file_pointer_ex(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(file) = self.open_file.as_mut() else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if args.rcx != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let delta = args.rdx as i64;
        let origin = match args.r9 as u32 {
            FILE_BEGIN => 0,
            FILE_CURRENT => file.pos as i64,
            FILE_END => file.bytes.len() as i64,
            _ => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        };
        let Some(next) = origin.checked_add(delta) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if next < 0 || next > file.bytes.len() as i64 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if args.r8 != 0 && write_u64(mem_base, mem, args.r8, next as u64).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        file.pos = next as usize;
        1
    }

    fn find_first_ex(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.rdx > 1 || args.r9 != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        let Some(filter) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        };
        if filter != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        self.find_first(GuestArgs { rdx: args.r8, ..args }, mem_base, mem)
    }

    fn temp_file_name(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if args.r8 > 0xFFFF {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let (Some(path), Some(prefix)) = (read_wstr(mem_base, mem, args.rcx), read_wstr(mem_base, mem, args.rdx)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if prefix.is_empty() || prefix.contains(['/', '\\']) || prefix.contains("..") {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let dir = match crate::files::dir_under(root, &path) {
            Ok(dir) => dir,
            Err(err) => {
                teb::set_last_error(if err.kind() == io::ErrorKind::InvalidInput {
                    ERROR_INVALID_PARAMETER
                } else {
                    ERROR_PATH_NOT_FOUND
                });
                return 0;
            }
        };
        let prefix: String = prefix.chars().take(3).collect();
        let unique = args.r8 as u32;
        let id = if unique == 0 { 1 } else { unique };
        let leaf = format!("{prefix}{id:04x}.TMP");
        if unique == 0 && std::fs::write(dir.join(&leaf), b"").is_err() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let rel = dir.strip_prefix(root).unwrap_or(dir.as_path());
        let shown = display_path(&format!("{}/{leaf}", rel.to_string_lossy().replace('\\', "/")));
        match write_counted_wide(mem_base, mem, args.r9, TEMP_NAME_CHARS, &shown) {
            WideWrite::Ok(_) => u64::from(id),
            _ => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn read_file(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.open_file.is_none() || args.rcx != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let Some(overlapped) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if overlapped != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let n = {
            let file = self.open_file.as_mut().expect("open file");
            let remain = file.bytes.len().saturating_sub(file.pos);
            let n = (args.r8 as usize).min(remain);
            if n > 0 {
                let Some(off) = guest_off(mem_base, mem.len(), args.rdx, n as u64) else {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                };
                mem[off..off + n].copy_from_slice(&file.bytes[file.pos..file.pos + n]);
                file.pos += n;
            }
            n
        };
        if write_u32(mem_base, mem, args.r9, n as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn close_handle(&mut self, handle: u64) -> u64 {
        if handle == FILE_HANDLE && self.open_file.is_some() {
            if self.flag_value(handle) & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0 {
                teb::set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            self.open_file = None;
            return 1;
        }
        teb::set_last_error(ERROR_INVALID_HANDLE);
        0
    }

    fn file_attributes(&self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(root) = self.file_root.as_deref() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return INVALID_FILE_ATTRIBUTES;
        };
        let Some(path) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_FILE_ATTRIBUTES;
        };
        match crate::files::attributes_under(root, &path) {
            Ok(attr) => attr as u64,
            Err(err) => {
                teb::set_last_error(if err.kind() == io::ErrorKind::NotFound {
                    ERROR_FILE_NOT_FOUND
                } else {
                    io_error(&err)
                });
                INVALID_FILE_ATTRIBUTES
            }
        }
    }

    fn file_size_ex(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(file) = &self.open_file else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        if args.rcx != FILE_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if write_u64(mem_base, mem, args.rdx, file.bytes.len() as u64).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        1
    }

    fn set_file_pointer(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let fail = |code| {
            teb::set_last_error(code);
            INVALID_SET_FILE_POINTER
        };
        let Some(file) = self.open_file.as_mut() else {
            return fail(ERROR_INVALID_HANDLE);
        };
        if args.rcx != FILE_HANDLE {
            return fail(ERROR_INVALID_HANDLE);
        }
        let delta = if args.r8 == 0 {
            args.rdx as i32 as i64
        } else {
            let Some(high) = read_u32(mem_base, mem, args.r8) else {
                return fail(ERROR_INVALID_PARAMETER);
            };
            let bits = (u64::from(high) << 32) | u64::from(args.rdx as u32);
            bits as i64
        };
        let origin = match args.r9 as u32 {
            FILE_BEGIN => 0,
            FILE_CURRENT => file.pos as i64,
            FILE_END => file.bytes.len() as i64,
            _ => return fail(ERROR_INVALID_PARAMETER),
        };
        let next = origin + delta;
        if next < 0 || next > file.bytes.len() as i64 {
            return fail(ERROR_INVALID_PARAMETER);
        }
        file.pos = next as usize;
        if args.r8 != 0 && write_u32(mem_base, mem, args.r8, (next >> 32) as u32).is_none() {
            return fail(ERROR_INVALID_PARAMETER);
        }
        next as u32 as u64
    }

    fn find_first(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.find.is_some() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        let Some(root) = self.file_root.clone() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return INVALID_HANDLE;
        };
        let Some(pattern) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        };
        if guest_off(mem_base, mem.len(), args.rdx, FIND_DATA_CB).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        let entries = match crate::files::list_under(&root, &pattern) {
            Ok(entries) if entries.is_empty() => {
                teb::set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE;
            }
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                teb::set_last_error(ERROR_FILE_NOT_FOUND);
                return INVALID_HANDLE;
            }
            Err(err) => {
                teb::set_last_error(io_error(&err));
                return INVALID_HANDLE;
            }
        };
        if !write_find_data(mem_base, mem, args.rdx, &entries[0]) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return INVALID_HANDLE;
        }
        self.find = Some(FindCursor { entries, pos: 1 });
        FIND_HANDLE
    }

    fn find_next(&mut self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        if self.find.is_none() || args.rcx != FIND_HANDLE {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        let pos = self.find.as_ref().expect("find").pos;
        let len = self.find.as_ref().expect("find").entries.len();
        if pos >= len {
            teb::set_last_error(ERROR_NO_MORE_FILES);
            return 0;
        }
        let entry = self.find.as_ref().expect("find").entries[pos].clone();
        if !write_find_data(mem_base, mem, args.rdx, &entry) {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.find.as_mut().expect("find").pos = pos + 1;
        1
    }

    fn find_close(&mut self, handle: u64) -> u64 {
        if handle == FIND_HANDLE && self.find.take().is_some() {
            return 1;
        }
        teb::set_last_error(ERROR_INVALID_HANDLE);
        0
    }

    fn current_directory(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        match write_counted_wide(mem_base, mem, args.rdx, args.rcx, &display_path(&self.cwd)) {
            WideWrite::Ok(n) => n,
            WideWrite::Short(n) => {
                teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                n
            }
            WideWrite::Bad => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn set_directory(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(root) = self.file_root.clone() else {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        };
        let Some(text) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if text.is_empty() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let rel = normalize_cwd(&self.cwd, &text);
        let is_dir = if rel.is_empty() {
            std::fs::metadata(&root).map(|meta| meta.is_dir()).unwrap_or(false)
        } else {
            match crate::files::attributes_under(&root, &rel) {
                Ok(attr) => attr == 0x10,
                Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                Err(_) => {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
            }
        };
        if !is_dir {
            teb::set_last_error(ERROR_PATH_NOT_FOUND);
            return 0;
        }
        self.cwd = rel;
        1
    }

    fn full_path(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(text) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if text.is_empty() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let rel = normalize_cwd(&self.cwd, &text);
        let display = display_path(&rel);
        match write_counted_wide(mem_base, mem, args.r8, args.rdx, &display) {
            WideWrite::Ok(n) => {
                if args.r9 != 0 {
                    let part = if rel.is_empty() {
                        0
                    } else {
                        let index = display.rfind('\\').map(|at| at + 1).unwrap_or(0) as u64;
                        args.r8.wrapping_add(index.wrapping_mul(2))
                    };
                    if write_u64(mem_base, mem, args.r9, part).is_none() {
                        teb::set_last_error(ERROR_INVALID_PARAMETER);
                        return 0;
                    }
                }
                n
            }
            WideWrite::Short(n) => {
                teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                n
            }
            WideWrite::Bad => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn event_index(&self, handle: u64) -> Option<usize> {
        if handle < EVENT_HANDLE_BASE {
            return None;
        }
        let index = (handle - EVENT_HANDLE_BASE) as usize;
        if index >= self.events.len() {
            return None;
        }
        Some(index)
    }

    fn create_event(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        if args.rcx != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let name = if args.r9 == 0 {
            None
        } else {
            match read_wstr(mem_base, mem, args.r9) {
                Some(text) if !text.is_empty() && text.len() <= ENV_NAME_MAX => Some(text),
                _ => {
                    teb::set_last_error(ERROR_INVALID_PARAMETER);
                    return 0;
                }
            }
        };
        if let Some(name) = &name {
            if let Some(index) = self.events.iter().position(|event| event.name.as_deref() == Some(name.as_str())) {
                teb::set_last_error(ERROR_ALREADY_EXISTS);
                return EVENT_HANDLE_BASE + index as u64;
            }
        }
        if self.events.len() >= EVENT_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let index = self.events.len();
        self.events.push(HostEvent { event: GuestEvent::new(args.rdx != 0, args.r8 != 0), name });
        EVENT_HANDLE_BASE + index as u64
    }

    fn set_event(&self, handle: u64) -> u64 {
        let Some(index) = self.event_index(handle) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        self.events[index].event.set();
        1
    }

    fn reset_event(&self, handle: u64) -> u64 {
        let Some(index) = self.event_index(handle) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        };
        self.events[index].event.reset();
        1
    }

    fn wait_event(&self, args: GuestArgs) -> u64 {
        let Some(index) = self.event_index(args.rcx) else {
            teb::set_last_error(ERROR_INVALID_HANDLE);
            return WAIT_FAILED;
        };
        let timeout = std::time::Duration::from_millis(u64::from(args.rdx as u32));
        if self.events[index].event.wait_timeout(timeout) {
            WAIT_OBJECT_0
        } else {
            WAIT_TIMEOUT
        }
    }

    fn env_slot(&self, name: &str) -> Option<usize> {
        self.env.iter().position(|var| var.name.eq_ignore_ascii_case(name))
    }

    fn env_get(&self, args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
        let Some(name) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if name.is_empty() || name.len() > ENV_NAME_MAX || name.contains('=') {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(index) = self.env_slot(&name) else {
            teb::set_last_error(ERROR_ENVVAR_NOT_FOUND);
            return 0;
        };
        match write_counted_wide(mem_base, mem, args.rdx, args.r8, &self.env[index].value) {
            WideWrite::Ok(n) => n,
            WideWrite::Short(n) => {
                teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
                n
            }
            WideWrite::Bad => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                0
            }
        }
    }

    fn env_set(&mut self, args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
        let Some(name) = read_wstr(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if name.is_empty() || name.len() > ENV_NAME_MAX || name.contains('=') {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if args.rdx == 0 {
            if let Some(index) = self.env_slot(&name) {
                self.env.remove(index);
            }
            return 1;
        }
        let Some(value) = read_wstr(mem_base, mem, args.rdx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if value.len() > ENV_VALUE_MAX {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        if let Some(index) = self.env_slot(&name) {
            self.env[index].value = value;
            return 1;
        }
        if self.env.len() >= ENV_CAP {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        self.env.push(EnvVar { name, value });
        1
    }

    fn env_strings(&mut self, mem_base: u64, mem: &mut [u8]) -> u64 {
        let bytes = env_block_bytes(&self.env);
        if bytes.len() as u64 > ENV_BLOCK_CAP {
            teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        let va = mem_base + ENV_BLOCK_RVA as u64;
        let Some(off) = guest_off(mem_base, mem.len(), va, bytes.len() as u64) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        mem[off..off + bytes.len()].copy_from_slice(&bytes);
        self.env_live = true;
        va
    }

    fn env_free(&mut self, mem_base: u64, block: u64) -> u64 {
        if self.env_live && block == mem_base + ENV_BLOCK_RVA as u64 {
            self.env_live = false;
            return 1;
        }
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        0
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
    GetTickCount,
    QueryPerformanceFrequency,
    QueryPerformanceCounter,
    VirtualAlloc,
    Module { wide: bool, null_is_exe: bool },
    GetProcAddress,
    GetProcessHeap,
    HeapAlloc,
    HeapFree,
    HeapReAlloc,
    TlsAlloc,
    TlsGetValue,
    TlsSetValue,
    TlsFree,
    InitializeCriticalSection,
    EnterCriticalSection,
    LeaveCriticalSection,
    DeleteCriticalSection,
    VirtualFree,
    VirtualProtect,
    GetCommandLineW,
    GetStartupInfoW,
    MultiByteToWideChar,
    WideCharToMultiByte,
    CreateFileW,
    ReadFile,
    CloseHandle,
    GetFileAttributesW,
    GetModuleFileNameW,
    GetFileSizeEx,
    SetFilePointer,
    FindFirstFileW,
    FindNextFileW,
    FindClose,
    GetCurrentDirectoryW,
    SetCurrentDirectoryW,
    GetFullPathNameW,
    GetCurrentProcessId,
    GetCurrentThreadId,
    GetSystemTimeAsFileTime,
    Sleep,
    CreateEventW,
    SetEvent,
    ResetEvent,
    WaitForSingleObject,
    GetEnvironmentVariableW,
    SetEnvironmentVariableW,
    GetEnvironmentStringsW,
    FreeEnvironmentStringsW,
    GetCurrentProcess,
    GetCurrentThread,
    WriteFile,
    GetFileAttributesExW,
    GetFileType,
    GetTempPathW,
    GetLocalTime,
    FileTimeToSystemTime,
    SystemTimeToFileTime,
    VirtualQuery,
    GetACP,
    GetOEMCP,
    IsValidCodePage,
    GetStdHandle,
    GetConsoleMode,
    SetConsoleMode,
    CreateDirectoryW,
    RemoveDirectoryW,
    DeleteFileW,
    CopyFileW,
    MoveFileW,
    MoveFileExW,
    SetEndOfFile,
    FlushFileBuffers,
    GetFileInformationByHandle,
    SetFilePointerEx,
    FindFirstFileExW,
    GetTempFileNameW,
    GetConsoleCP,
    SetStdHandle,
    ReadConsoleW,
    WriteConsoleW,
    GetCPInfo,
    GetStringTypeW,
    CompareStringW,
    TryEnterCriticalSection,
    CreateThread,
    GetModuleHandleExW,
    ReadConsoleA,
    SetConsoleCtrlHandler,
    CreatePipe,
    PeekNamedPipe,
    GetDriveTypeW,
    GetDiskFreeSpaceExW,
    GetDiskFreeSpaceW,
    CancelIo,
    GetOverlappedResult,
    DuplicateHandle,
    SetHandleInformation,
    IsValidLocale,
    GetLocaleInfoW,
    LCMapStringW,
    DefaultLocale,
    EnumSystemLocalesW,
    GetDateFormatW,
    GetTimeFormatW,
    GetComputerNameW,
    GetSystemDirectoryW,
    FormatMessageA,
    FormatMessageW,
    OutputDebugStringA,
    OutputDebugStringW,
    FileTimeToLocalFileTime,
    LocalFileTimeToFileTime,
    GetTimeZoneInformation,
    SystemTimeToTzSpecificLocalTime,
    RaiseException,
    SetUnhandledExceptionFilter,
    UnhandledExceptionFilter,
    AddVectoredExceptionHandler,
    RemoveVectoredExceptionHandler,
    RtlCaptureContext,
    RtlLookupFunctionEntry,
    RtlPcToFileHeader,
    RtlVirtualUnwind,
    RtlUnwindEx,
    EncodePointer,
    DecodePointer,
    IsDebuggerPresent,
    SetErrorMode,
    CreateTimerQueueTimer,
    GetLogicalProcessorInformation,
    CreateTimerQueue,
    InitializeSListHead,
    IsProcessorFeaturePresent,
    ChangeTimerQueueTimer,
    GetNativeSystemInfo,
    GetNumaHighestNodeNumber,
    RegisterWaitForSingleObject,
    DeleteTimerQueueTimer,
    UnregisterWait,
    GetVersionExW,
    InterlockedPopEntrySList,
    InterlockedPushEntrySList,
    InterlockedFlushSList,
    QueryDepthSList,
    UnregisterWaitEx,
    LocalFree,
    GetSystemInfo,
    QueueUserAPC,
    VerSetConditionMask,
    VerifyVersionInfoW,
    GlobalAlloc,
    GlobalLock,
    GlobalUnlock,
    LocalAlloc,
    GetProcessAffinityMask,
    SetProcessAffinityMask,
    DeleteFiber,
    ConvertFiberToThread,
    HeapSize,
    HeapQueryInformation,
    HeapLock,
    HeapWalk,
    RegisterClassExW,
    CreateWindowExW,
    PeekMessageW,
    ShowWindow,
    GetMessageW,
    DispatchMessageW,
    DefWindowProcW,
    SteamAPIInit,
    SteamAPIRestartAppIfNecessary,
    Log(String),
}

/// Fixed processor feature set, matching `host_processor_feature` in the C thunk.
fn processor_feature(feature: u32) -> u64 {
    u64::from(matches!(
        feature,
        PF_COMPARE_EXCHANGE_DOUBLE
            | PF_XMMI_INSTRUCTIONS_AVAILABLE
            | PF_RDTSC_INSTRUCTION_AVAILABLE
            | PF_XMMI64_INSTRUCTIONS_AVAILABLE
            | PF_NX_ENABLED
            | PF_SSE3_INSTRUCTIONS_AVAILABLE
            | PF_COMPARE_EXCHANGE128
            | PF_XSAVE_ENABLED
            | PF_FASTFAIL_AVAILABLE
    ))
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

fn emit_host_support(file_root: Option<&Path>) -> String {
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
        "struct HostVm {{ uint64_t base; uint64_t reserve; uint32_t prot; int live; }};\nstatic HostVm host_vm[32];\nstatic int host_vm_n;\nstatic uint64_t host_vm_next = {}ull;\nstatic uint64_t host_tls_value[64];\nstatic unsigned char host_tls_used[64];\nstatic int host_class_ready;\nstatic int host_window_visible;\nstatic uint32_t host_io_error;\nstatic int host_file_open;\nstatic int host_file_writable;\nstatic int host_file_len;\nstatic int host_file_pos;\nstatic unsigned char host_file_bytes[4096];\nstatic char host_file_full[1024];\n",
        memory::VM_BASE
    ));
    match file_root {
        Some(path) => {
            let escaped = c_escape(&path.to_string_lossy());
            out.push_str(&format!(
                "static const char host_file_root_text[] = \"{escaped}\";\nstatic int host_file_root_set = 1;\nstatic const char* host_file_root = host_file_root_text;\n"
            ));
        }
        None => out.push_str("static int host_file_root_set;\nstatic const char* host_file_root;\n"),
    }
    out.push_str(&format!(
        "static uint64_t host_virtual_alloc(uint64_t size, uint64_t alloc_type, uint32_t prot) {{\n  const uint64_t page = {}ull;\n  const uint64_t gran = {}ull;\n  const uint64_t mask = {}ull;\n  if (size == 0 || (alloc_type & mask) == 0 || host_vm_n >= 32) return 0;\n  uint64_t requested = (size + page - 1ull) & ~(page - 1ull);\n  uint64_t reserve = (requested + gran - 1ull) & ~(gran - 1ull);\n  if (reserve < requested) return 0;\n  uint64_t base = host_vm_next;\n  if (base + reserve < base) return 0;\n  host_vm[host_vm_n].base = base;\n  host_vm[host_vm_n].reserve = reserve;\n  host_vm[host_vm_n].prot = prot;\n  host_vm[host_vm_n].live = 1;\n  host_vm_n++;\n  host_vm_next = base + reserve;\n  return base;\n}}\n",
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
    out.push_str(&format!(
        r#"static int host_read_u64(Guest* g, uint64_t va, uint64_t* outv) {{
  uint64_t off;
  if (!host_range(g, va, 8, &off)) return 0;
  memcpy(outv, g->mem + off, 8);
  return 1;
}}
static int host_read_u32(Guest* g, uint64_t va, uint32_t* outv) {{
  uint64_t off;
  if (!host_range(g, va, 4, &off)) return 0;
  memcpy(outv, g->mem + off, 4);
  return 1;
}}
static int host_write_u32(Guest* g, uint64_t va, uint32_t value) {{
  uint64_t off;
  if (!host_range(g, va, 4, &off)) return 0;
  memcpy(g->mem + off, &value, 4);
  return 1;
}}
static int host_write_u16(Guest* g, uint64_t va, uint16_t value) {{
  uint64_t off;
  if (!host_range(g, va, 2, &off)) return 0;
  memcpy(g->mem + off, &value, 2);
  return 1;
}}
static int host_zero(Guest* g, uint64_t va, uint64_t n) {{
  uint64_t off;
  if (!host_range(g, va, n, &off)) return 0;
  memset(g->mem + off, 0, (size_t)n);
  return 1;
}}
static int host_read_wstr(Guest* g, uint64_t va) {{
  if (va == 0) return 0;
  for (int n = 0; n < 260; n++) {{
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n * 2ull, 2, &off)) return 0;
    if (g->mem[off] == 0 && g->mem[off + 1] == 0) return 1;
    if (g->mem[off + 1] != 0 || g->mem[off] >= 0x80) return 0;
  }}
  return 0;
}}
struct HostHeapBlock {{ uint64_t ptr; uint64_t size; int live; }};
static HostHeapBlock host_heap_blocks[64];
static int host_heap_n;
static uint64_t host_heap_next = {heap_base}ull;
static int host_heap_find(uint64_t ptr) {{
  for (int i = 0; i < host_heap_n; i++) if (host_heap_blocks[i].live && host_heap_blocks[i].ptr == ptr) return i;
  return -1;
}}
static uint64_t host_heap_alloc(uint64_t heap, uint64_t size) {{
  if (heap != {heap_handle}ull || size == 0 || host_heap_n >= 64) return 0;
  uint64_t bytes = (size + 15ull) & ~15ull;
  uint64_t ptr = host_heap_next;
  if (ptr + bytes < ptr) return 0;
  host_heap_next = ptr + bytes;
  host_heap_blocks[host_heap_n].ptr = ptr;
  host_heap_blocks[host_heap_n].size = bytes;
  host_heap_blocks[host_heap_n].live = 1;
  host_heap_n++;
  return ptr;
}}
static uint64_t host_heap_free(uint64_t heap, uint64_t ptr) {{
  if (heap != {heap_handle}ull) return 0;
  int i = host_heap_find(ptr);
  if (i < 0) return 0;
  host_heap_blocks[i].live = 0;
  return 1;
}}
static uint64_t host_heap_realloc(uint64_t heap, uint64_t ptr, uint64_t size) {{
  if (ptr == 0) return host_heap_alloc(heap, size);
  if (host_heap_free(heap, ptr) == 0) return 0;
  if (size == 0) return 0;
  return host_heap_alloc(heap, size);
}}
static uint32_t host_tls_alloc(void) {{
  for (uint32_t i = 0; i < 64; i++) if (!host_tls_used[i]) {{ host_tls_used[i] = 1; host_tls_value[i] = 0; return i; }}
  return 0xffffffffu;
}}
static int host_crit_init(Guest* g, uint64_t va) {{
  if (!host_zero(g, va, 40)) return 0;
  if (!host_write_u32(g, va, 1)) return 0;
  return host_write_u32(g, va + 8, 0xffffffffu);
}}
static int host_crit_enter(Guest* g, uint64_t va) {{
  uint32_t live = 0;
  if (!host_read_u32(g, va, &live) || live != 1) return 0;
  if (!host_write_u32(g, va + 8, 0) || !host_write_u32(g, va + 12, 1)) return 0;
  return host_write_u64(g, va + 16, 1);
}}
static int host_crit_leave(Guest* g, uint64_t va) {{
  uint32_t live = 0;
  if (!host_read_u32(g, va, &live) || live != 1) return 0;
  if (!host_write_u32(g, va + 8, 0xffffffffu) || !host_write_u32(g, va + 12, 0)) return 0;
  return host_write_u64(g, va + 16, 0);
}}
static int host_crit_delete(Guest* g, uint64_t va) {{
  uint32_t live = 0;
  if (!host_read_u32(g, va, &live) || live != 1) return 0;
  return host_zero(g, va, 40);
}}
static int host_virtual_slot(uint64_t addr) {{
  for (int i = 0; i < host_vm_n; i++) if (host_vm[i].live && host_vm[i].base == addr) return i;
  return -1;
}}
static uint64_t host_virtual_free(uint64_t addr, uint64_t size, uint64_t free_type) {{
  if (free_type != {mem_release}ull || size != 0) return 0;
  int i = host_virtual_slot(addr);
  if (i < 0) return 0;
  host_vm[i].live = 0;
  return 1;
}}
static uint64_t host_virtual_protect(Guest* g, uint64_t addr, uint64_t size, uint32_t prot, uint64_t old_ptr) {{
  if (size == 0) return 0;
  int i = host_virtual_slot(addr);
  if (i < 0) return 0;
  if (!host_write_u32(g, old_ptr, host_vm[i].prot)) return 0;
  host_vm[i].prot = prot;
  return 1;
}}
static int host_startup_info(Guest* g, uint64_t va) {{
  uint32_t cb = 0;
  if (!host_read_u32(g, va, &cb) || cb != 104) return 0;
  return host_write_u16(g, va + 64, 1);
}}
static int host_convert(Guest* g, int to_wide, uint64_t src, int count, uint64_t dst, int cap) {{
  if (count < 0) {{
    count = 0;
    for (;;) {{
      uint64_t off;
      if (to_wide) {{
        if (!host_range(g, src + (uint64_t)count, 1, &off)) return -1;
        count++;
        if (g->mem[off] == 0) break;
      }} else {{
        if (!host_range(g, src + (uint64_t)count * 2ull, 2, &off)) return -1;
        count++;
        if (g->mem[off] == 0 && g->mem[off + 1] == 0) break;
      }}
      if (count > 256) return -1;
    }}
  }}
  if (cap == 0) return count;
  if (cap < count) return -2;
  for (int i = 0; i < count; i++) {{
    uint64_t so, wo;
    if (to_wide) {{
      if (!host_range(g, src + (uint64_t)i, 1, &so) || !host_range(g, dst + (uint64_t)i * 2ull, 2, &wo)) return -1;
      if (g->mem[so] >= 0x80) return -1;
      g->mem[wo] = g->mem[so];
      g->mem[wo + 1] = 0;
    }} else {{
      if (!host_range(g, src + (uint64_t)i * 2ull, 2, &so) || !host_range(g, dst + (uint64_t)i, 1, &wo)) return -1;
      if (g->mem[so + 1] != 0 || g->mem[so] >= 0x80) return -1;
      g->mem[wo] = g->mem[so];
    }}
  }}
  return count;
}}
static int host_register_class(Guest* g, uint64_t va) {{
  uint32_t cb = 0;
  uint64_t name = 0;
  if (!host_read_u32(g, va, &cb) || cb != 80) return 0;
  if (!host_read_u64(g, va + 64, &name) || !host_read_wstr(g, name)) return 0;
  host_class_ready = 1;
  return 1;
}}
static int host_simple_name(Guest* g, uint64_t va, char* buf, int cap) {{
  if (va == 0 || cap < 2) return 0;
  int n = 0;
  while (n + 1 < cap) {{
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n * 2ull, 2, &off)) return 0;
    unsigned char lo = g->mem[off];
    unsigned char hi = g->mem[off + 1];
    if (lo == 0 && hi == 0) {{
      buf[n] = 0;
      if (n == 0 || strchr(buf, '/') || strchr(buf, '\\') || strstr(buf, "..")) return 0;
      return 1;
    }}
    if (hi != 0 || lo < 0x20 || lo >= 0x80) return 0;
    buf[n++] = (char)lo;
  }}
  return 0;
}}
static int host_join_root(char* full, int cap, const char* name) {{
  if (!host_file_root_set || host_file_root == 0) return 0;
  int wrote = snprintf(full, (size_t)cap, "%s/%s", host_file_root, name);
  return wrote > 0 && wrote < cap;
}}
static uint64_t host_create_file(Guest* g, uint64_t access, uint64_t path, uint64_t disposition) {{
  host_io_error = 0;
  int can_read = (access & {generic_read}ull) != 0;
  int can_write = (access & {generic_write}ull) != 0;
  if (!can_read && !can_write) {{ host_io_error = {denied}; return ~0ull; }}
  if (disposition != {open_existing}ull && disposition != {create_always}ull) {{ host_io_error = {bad}; return ~0ull; }}
  if (disposition == {create_always}ull && !can_write) {{ host_io_error = {denied}; return ~0ull; }}
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return ~0ull; }}
  if (host_file_open) {{ host_io_error = {bad}; return ~0ull; }}
  char name[260];
  char full[1024];
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return ~0ull; }}
  if (disposition == {create_always}ull) {{
    FILE* created = fopen(full, "wb");
    if (!created) {{ host_io_error = {bad}; return ~0ull; }}
    fclose(created);
    host_file_len = 0;
    host_file_pos = 0;
    host_file_writable = 1;
    snprintf(host_file_full, 1024, "%s", full);
    host_file_open = 1;
    return {file_handle}ull;
  }}
  FILE* f = fopen(full, "rb");
  if (!f) {{ host_io_error = {not_found}; return ~0ull; }}
  size_t n = fread(host_file_bytes, 1, 4096, f);
  fclose(f);
  host_file_len = (int)n;
  host_file_pos = 0;
  host_file_writable = can_write;
  snprintf(host_file_full, 1024, "%s", full);
  host_file_open = 1;
  return {file_handle}ull;
}}
static uint64_t host_read_file(Guest* g, uint64_t handle, uint64_t dst, uint64_t want, uint64_t read_ptr) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t remain = host_file_len > host_file_pos ? (uint64_t)(host_file_len - host_file_pos) : 0;
  uint64_t n = want < remain ? want : remain;
  if (n > 0) {{
    uint64_t off;
    if (!host_range(g, dst, n, &off)) {{ host_io_error = {bad}; return 0; }}
    memcpy(g->mem + off, host_file_bytes + host_file_pos, (size_t)n);
  }}
  if (!host_write_u32(g, read_ptr, (uint32_t)n)) {{ host_io_error = {bad}; return 0; }}
  host_file_pos += (int)n;
  return 1;
}}
static uint64_t host_write_file(Guest* g, uint64_t handle, uint64_t src, uint64_t count, uint64_t written) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_file_writable) {{ host_io_error = {denied}; return 0; }}
  uint64_t overlapped = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &overlapped) || overlapped != 0) {{ host_io_error = {bad}; return 0; }}
  if (host_file_pos < 0 || host_file_pos > 4096 || count > (uint64_t)(4096 - host_file_pos)) {{ host_io_error = {bad}; return 0; }}
  if (count > 0) {{
    uint64_t off;
    if (!host_range(g, src, count, &off)) {{ host_io_error = {bad}; return 0; }}
    memcpy(host_file_bytes + host_file_pos, g->mem + off, (size_t)count);
  }}
  int end = host_file_pos + (int)count;
  if (end > host_file_len) host_file_len = end;
  host_file_pos = end;
  FILE* f = fopen(host_file_full, "wb");
  if (!f) {{ host_io_error = {bad}; return 0; }}
  if (host_file_len > 0 && fwrite(host_file_bytes, 1, (size_t)host_file_len, f) != (size_t)host_file_len) {{
    fclose(f);
    host_io_error = {bad};
    return 0;
  }}
  fclose(f);
  if (!host_write_u32(g, written, (uint32_t)count)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static int host_handle_protected(uint64_t handle);
static uint64_t host_close_handle(uint64_t handle) {{
  host_io_error = 0;
  if (host_file_open && handle == {file_handle}ull) {{
    if (host_handle_protected(handle)) {{ host_io_error = {bad_handle}; return 0; }}
    host_file_open = 0;
    host_file_len = 0;
    host_file_pos = 0;
    return 1;
  }}
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_file_attributes(Guest* g, uint64_t path) {{
  host_io_error = 0;
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0xffffffffull; }}
  char name[260];
  char full[1024];
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0xffffffffull; }}
  FILE* f = fopen(full, "rb");
  if (!f) {{ host_io_error = {not_found}; return 0xffffffffull; }}
  fclose(f);
  return 0x20ull;
}}
static uint64_t host_module_file_name(Guest* g, uint64_t module, uint64_t buf, uint32_t nsize) {{
  host_io_error = 0;
  if (module != 0 && module != g->mem_base) {{ host_io_error = {mod_missing}; return 0; }}
  const char* text = "{module_name}";
  uint32_t need = 10;
  uint32_t chars = nsize < need ? nsize : need;
  for (uint32_t i = 0; i < chars; i++) {{
    uint16_t unit = (i + 1u == need) ? 0 : (uint16_t)(unsigned char)text[i];
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, unit)) {{ host_io_error = {bad}; return 0; }}
  }}
  if (nsize < need) {{ host_io_error = {short_buf}; return nsize; }}
  return 9;
}}
"#,
        heap_base = HEAP_BASE,
        heap_handle = HEAP_HANDLE,
        mem_release = MEM_RELEASE,
        generic_read = GENERIC_READ,
        generic_write = GENERIC_WRITE,
        open_existing = OPEN_EXISTING,
        create_always = CREATE_ALWAYS,
        denied = ERROR_ACCESS_DENIED,
        bad = ERROR_INVALID_PARAMETER,
        missing_path = ERROR_PATH_NOT_FOUND,
        not_found = ERROR_FILE_NOT_FOUND,
        file_handle = FILE_HANDLE,
        bad_handle = ERROR_INVALID_HANDLE,
        mod_missing = ERROR_MOD_NOT_FOUND,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        module_name = CMDLINE_TEXT,
    ));
    out.push_str(&emit_walk_support());
    out.push_str(&emit_sync_support());
    out.push_str(&emit_extra_support());
    out.push_str(&emit_locale_support());
    out.push_str(&emit_transfer_support());
    out.push_str(&emit_conio_support());
    out.push_str(&emit_text_support());
    out.push_str(&emit_thread_support());
    out.push_str(&emit_pipe_support());
    out.push_str(&emit_disk_support());
    out.push_str(&emit_io_support());
    out.push_str(&emit_handle_support());
    out.push_str(&emit_map_support());
    out.push_str(&emit_date_support());
    out.push_str(&emit_sysinfo_support());
    out.push_str(&emit_debug_support());
    out.push_str(&emit_zone_support());
    out.push_str(&emit_exc_support());
    out.push_str(&emit_rtl_support());
    out.push_str(&emit_unwind_support());
    out.push_str(&emit_cookie_support());
    out.push_str(&emit_timer_queue_support());
    out.push_str(&emit_proc_info_support());
    out.push_str(&emit_wait_info_support());
    out.push_str(&emit_slist_support());
    out.push_str(&emit_cleanup_support());
    out.push_str(&emit_ver_global_support());
    out.push_str(&emit_fiber_support());
    out.push_str(&emit_heap_info_support());
    out
}

fn emit_walk_support() -> String {
    format!(
        r#"#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
static char host_find_name[64][260];
static int host_find_dir[64];
static uint64_t host_find_size[64];
static int host_find_n;
static int host_find_pos;
static int host_find_open;
static char host_cwd[260];
static uint64_t host_filetime_now(void) {{
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 10000000ull + (uint64_t)ts.tv_nsec / 100ull + 116444736000000000ull;
}}
static int host_wide_text(Guest* g, uint64_t va, char* buf, int cap) {{
  if (va == 0 || cap < 2) return 0;
  int n = 0;
  while (n + 1 < cap) {{
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n * 2ull, 2, &off)) return 0;
    unsigned char lo = g->mem[off];
    unsigned char hi = g->mem[off + 1];
    if (lo == 0 && hi == 0) {{ buf[n] = 0; return n > 0; }}
    if (hi != 0 || lo < 0x20 || lo >= 0x80) return 0;
    buf[n++] = (char)lo;
  }}
  return 0;
}}
static int host_norm(const char* in, char* out, int cap) {{
  char parts[32][260];
  int n = 0;
  const char* p = in;
  if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') p += 2;
  while (*p == '/' || *p == '\\') p++;
  while (*p) {{
    char comp[260];
    int k = 0;
    while (*p && *p != '/' && *p != '\\') {{ if (k + 1 < 260) comp[k++] = *p; p++; }}
    comp[k] = 0;
    while (*p == '/' || *p == '\\') p++;
    if (k == 0 || strcmp(comp, ".") == 0) continue;
    if (strcmp(comp, "..") == 0) {{ if (n > 0) n--; continue; }}
    if (n >= 32) return 0;
    snprintf(parts[n], 260, "%s", comp);
    n++;
  }}
  out[0] = 0;
  for (int i = 0; i < n; i++) {{
    if (i && (int)strlen(out) + 1 < cap) strcat(out, "/");
    if ((int)strlen(out) + (int)strlen(parts[i]) < cap) strcat(out, parts[i]);
  }}
  return 1;
}}
static void host_display(const char* rel, char* out, int cap) {{
  if (rel[0] == 0) {{ snprintf(out, (size_t)cap, "\\"); return; }}
  snprintf(out, (size_t)cap, "\\%s", rel);
  for (char* p = out; *p; ++p) if (*p == '/') *p = '\\';
}}
static void host_sort_find(void) {{
  for (int i = 1; i < host_find_n; i++) {{
    char name[260];
    int dir = host_find_dir[i];
    uint64_t size = host_find_size[i];
    memcpy(name, host_find_name[i], 260);
    int j = i;
    while (j > 0 && strcasecmp(host_find_name[j - 1], name) > 0) {{
      memcpy(host_find_name[j], host_find_name[j - 1], 260);
      host_find_dir[j] = host_find_dir[j - 1];
      host_find_size[j] = host_find_size[j - 1];
      j--;
    }}
    memcpy(host_find_name[j], name, 260);
    host_find_dir[j] = dir;
    host_find_size[j] = size;
  }}
}}
static int host_add_dir(const char* dirpath) {{
  DIR* d = opendir(dirpath);
  if (!d) return 0;
  struct dirent* ent;
  while ((ent = readdir(d)) != 0) {{
    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
    if (host_find_n >= 64) break;
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", dirpath, ent->d_name);
    struct stat st;
    int is_dir = 0;
    uint64_t size = 0;
    if (stat(full, &st) == 0) {{ is_dir = S_ISDIR(st.st_mode) ? 1 : 0; if (!is_dir) size = (uint64_t)st.st_size; }}
    snprintf(host_find_name[host_find_n], 260, "%s", ent->d_name);
    host_find_dir[host_find_n] = is_dir;
    host_find_size[host_find_n] = size;
    host_find_n++;
  }}
  closedir(d);
  host_sort_find();
  return 1;
}}
static int host_write_find(Guest* g, uint64_t va, int index) {{
  if (!host_zero(g, va, 592)) return 0;
  if (!host_write_u32(g, va, host_find_dir[index] ? 0x10u : 0x20u)) return 0;
  if (!host_write_u32(g, va + 28, (uint32_t)(host_find_size[index] >> 32))) return 0;
  if (!host_write_u32(g, va + 32, (uint32_t)host_find_size[index])) return 0;
  const char* name = host_find_name[index];
  for (int i = 0; name[i] && i < 259; i++) {{
    if (!host_write_u16(g, va + 44 + (uint64_t)i * 2ull, (uint16_t)(unsigned char)name[i])) return 0;
  }}
  return 1;
}}
static int host_list_star(const char* text) {{
  host_find_n = 0;
  if (strcmp(text, "*") == 0 || strcmp(text, "*.*") == 0) return host_add_dir(host_file_root);
  char norm[260];
  char copy[260];
  snprintf(copy, sizeof(copy), "%s", text);
  size_t n = strlen(copy);
  if (n >= 4 && strcmp(copy + n - 4, "\\*.*") == 0) copy[n - 4] = 0;
  else if (n >= 4 && strcmp(copy + n - 4, "/*.*") == 0) copy[n - 4] = 0;
  else if (n >= 2 && strcmp(copy + n - 2, "\\*") == 0) copy[n - 2] = 0;
  else if (n >= 2 && strcmp(copy + n - 2, "/*") == 0) copy[n - 2] = 0;
  if (!host_norm(copy, norm, 260)) return 0;
  char full[1024];
  if (norm[0] == 0) snprintf(full, sizeof(full), "%s", host_file_root);
  else snprintf(full, sizeof(full), "%s/%s", host_file_root, norm);
  struct stat st;
  if (stat(full, &st) != 0) return 0;
  if (S_ISDIR(st.st_mode)) return host_add_dir(full);
  const char* slash = strrchr(norm, '/');
  const char* base = slash ? slash + 1 : norm;
  snprintf(host_find_name[0], 260, "%s", base);
  host_find_dir[0] = 0;
  host_find_size[0] = (uint64_t)st.st_size;
  host_find_n = 1;
  return 1;
}}
static uint64_t host_find_first(Guest* g, uint64_t path, uint64_t data) {{
  host_io_error = 0;
  if (host_find_open) {{ host_io_error = {bad}; return ~0ull; }}
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return ~0ull; }}
  char text[260];
  if (!host_wide_text(g, path, text, 260)) {{ host_io_error = {bad}; return ~0ull; }}
  if (!host_list_star(text) || host_find_n == 0) {{ host_io_error = {not_found}; return ~0ull; }}
  if (!host_write_find(g, data, 0)) {{ host_io_error = {bad}; return ~0ull; }}
  host_find_pos = 1;
  host_find_open = 1;
  return {find_handle}ull;
}}
static uint64_t host_find_next(Guest* g, uint64_t handle, uint64_t data) {{
  host_io_error = 0;
  if (!host_find_open || handle != {find_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (host_find_pos >= host_find_n) {{ host_io_error = {no_more}; return 0; }}
  if (!host_write_find(g, data, host_find_pos)) {{ host_io_error = {bad}; return 0; }}
  host_find_pos++;
  return 1;
}}
static uint64_t host_find_close(uint64_t handle) {{
  host_io_error = 0;
  if (host_find_open && handle == {find_handle}ull) {{ host_find_open = 0; host_find_n = 0; host_find_pos = 0; return 1; }}
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_file_size(Guest* g, uint64_t handle, uint64_t ptr) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_write_u64(g, ptr, (uint64_t)host_file_len)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_set_pointer(Guest* g, uint64_t handle, uint64_t low, uint64_t high_ptr, uint64_t method) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0xffffffffull; }}
  int64_t delta = (int32_t)low;
  if (high_ptr != 0) {{
    uint32_t high = 0;
    if (!host_read_u32(g, high_ptr, &high)) {{ host_io_error = {bad}; return 0xffffffffull; }}
    delta = ((int64_t)(int32_t)high << 32) | (uint32_t)low;
  }}
  int64_t origin = 0;
  if (method == 0) origin = 0;
  else if (method == 1) origin = host_file_pos;
  else if (method == 2) origin = host_file_len;
  else {{ host_io_error = {bad}; return 0xffffffffull; }}
  int64_t next = origin + delta;
  if (next < 0 || next > host_file_len) {{ host_io_error = {bad}; return 0xffffffffull; }}
  host_file_pos = (int)next;
  if (high_ptr != 0 && !host_write_u32(g, high_ptr, (uint32_t)((uint64_t)next >> 32))) {{ host_io_error = {bad}; return 0xffffffffull; }}
  return (uint64_t)(uint32_t)next;
}}
static int host_join_cwd(const char* text, char* rel, int cap) {{
  char joined[520];
  int absolute = text[0] == '/' || text[0] == '\\' || (((text[0] >= 'A' && text[0] <= 'Z') || (text[0] >= 'a' && text[0] <= 'z')) && text[1] == ':');
  if (absolute || host_cwd[0] == 0) snprintf(joined, sizeof(joined), "%s", text);
  else snprintf(joined, sizeof(joined), "%s/%s", host_cwd, text);
  return host_norm(joined, rel, cap);
}}
static uint64_t host_write_display(Guest* g, uint64_t buf, uint32_t cap, const char* text) {{
  uint32_t n = (uint32_t)strlen(text);
  if (cap < n + 1) {{ host_io_error = {short_buf}; return (uint64_t)n + 1ull; }}
  for (uint32_t i = 0; i <= n; i++) {{
    uint16_t unit = i == n ? 0 : (uint16_t)(unsigned char)text[i];
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, unit)) {{ host_io_error = {bad}; return 0; }}
  }}
  return n;
}}
static uint64_t host_get_cwd(Guest* g, uint32_t cap, uint64_t buf) {{
  host_io_error = 0;
  char text[260];
  host_display(host_cwd, text, 260);
  return host_write_display(g, buf, cap, text);
}}
static uint64_t host_set_cwd(Guest* g, uint64_t path) {{
  host_io_error = 0;
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  char text[260];
  char rel[260];
  if (!host_wide_text(g, path, text, 260) || !host_join_cwd(text, rel, 260)) {{ host_io_error = {bad}; return 0; }}
  char full[1024];
  if (rel[0] == 0) snprintf(full, sizeof(full), "%s", host_file_root);
  else snprintf(full, sizeof(full), "%s/%s", host_file_root, rel);
  struct stat st;
  if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode)) {{ host_io_error = {missing_path}; return 0; }}
  snprintf(host_cwd, sizeof(host_cwd), "%s", rel);
  return 1;
}}
static uint64_t host_full_path(Guest* g, uint64_t name, uint32_t cap, uint64_t buf, uint64_t part_ptr) {{
  host_io_error = 0;
  char text[260];
  char rel[260];
  if (!host_wide_text(g, name, text, 260) || !host_join_cwd(text, rel, 260)) {{ host_io_error = {bad}; return 0; }}
  char shown[260];
  host_display(rel, shown, 260);
  uint64_t n = host_write_display(g, buf, cap, shown);
  if (host_io_error != 0) return n;
  if (part_ptr != 0) {{
    int slash = -1;
    for (int i = 0; shown[i]; i++) if (shown[i] == '\\') slash = i;
    uint64_t part = 0;
    if (slash >= 0 && shown[slash + 1]) part = buf + (uint64_t)(slash + 1) * 2ull;
    if (!host_write_u64(g, part_ptr, part)) {{ host_io_error = {bad}; return 0; }}
  }}
  return n;
}}
"#,
        bad = ERROR_INVALID_PARAMETER,
        missing_path = ERROR_PATH_NOT_FOUND,
        not_found = ERROR_FILE_NOT_FOUND,
        bad_handle = ERROR_INVALID_HANDLE,
        no_more = ERROR_NO_MORE_FILES,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        find_handle = FIND_HANDLE,
        file_handle = FILE_HANDLE,
    )
}

fn emit_sync_support() -> String {
    format!(
        r#"static int host_event_manual[{event_cap}];
static int host_event_on[{event_cap}];
static int host_event_used[{event_cap}];
static char host_event_name[{event_cap}][64];
static int host_event_named[{event_cap}];
static char host_env_name[{env_cap}][64];
static char host_env_value[{env_cap}][192];
static int host_env_used[{env_cap}];
static int host_env_live;
static uint64_t host_event_at(int index) {{
  return {event_base}ull + (uint64_t)index;
}}
static int host_event_slot(uint64_t handle) {{
  if (handle < {event_base}ull) return -1;
  uint64_t index = handle - {event_base}ull;
  if (index >= {event_cap} || !host_event_used[index]) return -1;
  return (int)index;
}}
static uint64_t host_create_event(Guest* g, uint64_t attrs, uint64_t manual, uint64_t initial, uint64_t name) {{
  host_io_error = 0;
  if (attrs != 0) {{ host_io_error = {bad}; return 0; }}
  char text[64];
  int named = 0;
  if (name != 0) {{
    if (!host_wide_text(g, name, text, 64)) {{ host_io_error = {bad}; return 0; }}
    named = 1;
    for (int i = 0; i < {event_cap}; i++) {{
      if (host_event_used[i] && host_event_named[i] && strcmp(host_event_name[i], text) == 0) {{
        host_io_error = {exists};
        return host_event_at(i);
      }}
    }}
  }}
  int slot = -1;
  for (int i = 0; i < {event_cap}; i++) if (!host_event_used[i]) {{ slot = i; break; }}
  if (slot < 0) {{ host_io_error = {bad}; return 0; }}
  host_event_used[slot] = 1;
  host_event_manual[slot] = manual != 0;
  host_event_on[slot] = initial != 0;
  host_event_named[slot] = named;
  if (named) snprintf(host_event_name[slot], 64, "%s", text);
  return host_event_at(slot);
}}
static uint64_t host_set_event(uint64_t handle) {{
  host_io_error = 0;
  int slot = host_event_slot(handle);
  if (slot < 0) {{ host_io_error = {bad_handle}; return 0; }}
  host_event_on[slot] = 1;
  return 1;
}}
static uint64_t host_reset_event(uint64_t handle) {{
  host_io_error = 0;
  int slot = host_event_slot(handle);
  if (slot < 0) {{ host_io_error = {bad_handle}; return 0; }}
  host_event_on[slot] = 0;
  return 1;
}}
static uint64_t host_wait_event(uint64_t handle, uint64_t ms) {{
  host_io_error = 0;
  int slot = host_event_slot(handle);
  if (slot < 0) {{ host_io_error = {bad_handle}; return 0xffffffffull; }}
  if (!host_event_on[slot] && (uint32_t)ms != 0) {{
    struct timespec req;
    req.tv_sec = (time_t)((uint32_t)ms / 1000u);
    req.tv_nsec = (long)(((uint32_t)ms % 1000u) * 1000000u);
    nanosleep(&req, 0);
  }}
  if (host_event_on[slot]) {{
    if (!host_event_manual[slot]) host_event_on[slot] = 0;
    return 0;
  }}
  return {timeout}ull;
}}
static int host_wide_allow_empty(Guest* g, uint64_t va, char* buf, int cap) {{
  if (va == 0 || cap < 2) return 0;
  int n = 0;
  while (n + 1 < cap) {{
    uint64_t off;
    if (!host_range(g, va + (uint64_t)n * 2ull, 2, &off)) return 0;
    unsigned char lo = g->mem[off];
    unsigned char hi = g->mem[off + 1];
    if (lo == 0 && hi == 0) {{ buf[n] = 0; return 1; }}
    if (hi != 0 || lo < 0x20 || lo >= 0x80) return 0;
    buf[n++] = (char)lo;
  }}
  return 0;
}}
static int host_env_find(const char* name) {{
  for (int i = 0; i < {env_cap}; i++) {{
    if (host_env_used[i] && strcasecmp(host_env_name[i], name) == 0) return i;
  }}
  return -1;
}}
static uint64_t host_env_get(Guest* g, uint64_t name, uint64_t buf, uint32_t cap) {{
  host_io_error = 0;
  char text[64];
  if (!host_wide_text(g, name, text, 64) || strchr(text, '=') != 0) {{ host_io_error = {bad}; return 0; }}
  int slot = host_env_find(text);
  if (slot < 0) {{ host_io_error = {missing_env}; return 0; }}
  uint32_t n = (uint32_t)strlen(host_env_value[slot]);
  if (cap < n + 1) {{ host_io_error = {short_buf}; return (uint64_t)n + 1ull; }}
  for (uint32_t i = 0; i <= n; i++) {{
    uint16_t unit = i == n ? 0 : (uint16_t)(unsigned char)host_env_value[slot][i];
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, unit)) {{ host_io_error = {bad}; return 0; }}
  }}
  return n;
}}
static uint64_t host_env_set(Guest* g, uint64_t name, uint64_t value) {{
  host_io_error = 0;
  char text[64];
  if (!host_wide_text(g, name, text, 64) || strchr(text, '=') != 0) {{ host_io_error = {bad}; return 0; }}
  int slot = host_env_find(text);
  if (value == 0) {{
    if (slot >= 0) host_env_used[slot] = 0;
    return 1;
  }}
  char stored[192];
  if (!host_wide_allow_empty(g, value, stored, 192)) {{ host_io_error = {bad}; return 0; }}
  if (slot < 0) {{
    for (int i = 0; i < {env_cap}; i++) if (!host_env_used[i]) {{ slot = i; break; }}
    if (slot < 0) {{ host_io_error = {bad}; return 0; }}
    snprintf(host_env_name[slot], 64, "%s", text);
    host_env_used[slot] = 1;
  }}
  snprintf(host_env_value[slot], 192, "%s", stored);
  return 1;
}}
static int host_env_putc(Guest* g, uint64_t va, uint64_t* at, uint16_t unit) {{
  if (*at + 2 > {block_cap}) {{ host_io_error = {short_buf}; return 0; }}
  if (!host_write_u16(g, va + *at, unit)) {{ host_io_error = {bad}; return 0; }}
  *at += 2;
  return 1;
}}
static uint64_t host_env_strings(Guest* g) {{
  host_io_error = 0;
  int order[{env_cap}];
  int n = 0;
  for (int i = 0; i < {env_cap}; i++) if (host_env_used[i]) order[n++] = i;
  for (int i = 1; i < n; i++) {{
    int key = order[i];
    int j = i;
    while (j > 0 && strcmp(host_env_name[order[j - 1]], host_env_name[key]) > 0) {{
      order[j] = order[j - 1];
      j--;
    }}
    order[j] = key;
  }}
  uint64_t va = g->mem_base + {block_rva}ull;
  uint64_t at = 0;
  for (int k = 0; k < n; k++) {{
    const char* key = host_env_name[order[k]];
    const char* val = host_env_value[order[k]];
    for (int i = 0; key[i]; i++) if (!host_env_putc(g, va, &at, (uint16_t)(unsigned char)key[i])) return 0;
    if (!host_env_putc(g, va, &at, (uint16_t)'=')) return 0;
    for (int i = 0; val[i]; i++) if (!host_env_putc(g, va, &at, (uint16_t)(unsigned char)val[i])) return 0;
    if (!host_env_putc(g, va, &at, 0)) return 0;
  }}
  if (!host_env_putc(g, va, &at, 0)) return 0;
  host_env_live = 1;
  return va;
}}
static uint64_t host_env_free(Guest* g, uint64_t block) {{
  host_io_error = 0;
  if (!host_env_live || block != g->mem_base + {block_rva}ull) {{ host_io_error = {bad}; return 0; }}
  host_env_live = 0;
  return 1;
}}
"#,
        event_cap = EVENT_CAP,
        env_cap = ENV_CAP,
        event_base = EVENT_HANDLE_BASE,
        bad = ERROR_INVALID_PARAMETER,
        bad_handle = ERROR_INVALID_HANDLE,
        exists = ERROR_ALREADY_EXISTS,
        missing_env = ERROR_ENVVAR_NOT_FOUND,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        timeout = WAIT_TIMEOUT,
        block_cap = ENV_BLOCK_CAP,
        block_rva = ENV_BLOCK_RVA,
    )
}

fn emit_extra_support() -> String {
    format!(
        r#"static int host_read_u16(Guest* g, uint64_t va, uint16_t* outv) {{
  uint64_t off;
  if (!host_range(g, va, 2, &off)) return 0;
  memcpy(outv, g->mem + off, 2);
  return 1;
}}
static uint64_t host_file_type(uint64_t handle) {{
  host_io_error = 0;
  if (host_file_open && handle == {file_handle}ull) return 1;
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_temp_path(Guest* g, uint32_t nsize, uint64_t buf) {{
  host_io_error = 0;
  const char* text = "\\Temp\\";
  uint32_t need = 7;
  if (nsize < need) {{ host_io_error = {short_buf}; return need; }}
  for (uint32_t i = 0; i < need; i++) {{
    uint16_t unit = (i + 1u == need) ? 0 : (uint16_t)(unsigned char)text[i];
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, unit)) {{ host_io_error = {bad}; return 0; }}
  }}
  return 6;
}}
static uint64_t host_file_attributes_ex(Guest* g, uint64_t path, uint64_t level, uint64_t buf) {{
  host_io_error = 0;
  if (level != 0) {{ host_io_error = {bad}; return 0; }}
  if (!host_zero(g, buf, 36)) {{ host_io_error = {bad}; return 0; }}
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  char name[260];
  char full[1024];
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0; }}
  struct stat st;
  if (stat(full, &st) != 0) {{ host_io_error = {not_found}; return 0; }}
  uint32_t attr = S_ISDIR(st.st_mode) ? 0x10u : 0x20u;
  uint64_t size = S_ISDIR(st.st_mode) ? 0 : (uint64_t)st.st_size;
  if (!host_write_u32(g, buf, attr) || !host_write_u32(g, buf + 28, (uint32_t)(size >> 32)) || !host_write_u32(g, buf + 32, (uint32_t)size)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static void host_civil_from_days(int64_t z, int* y, unsigned* m, unsigned* d) {{
  z += 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  unsigned doe = (unsigned)(z - era * 146097);
  unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int yy = (int)yoe + (int)era * 400;
  unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  unsigned mp = (5 * doy + 2) / 153;
  unsigned dd = doy - (153 * mp + 2) / 5 + 1;
  unsigned mm = mp < 10 ? mp + 3 : mp - 9;
  *y = yy + (mm <= 2);
  *m = mm;
  *d = dd;
}}
static int64_t host_days_from_civil(int y, unsigned m, unsigned d) {{
  y -= m <= 2;
  int era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400);
  unsigned shifted = m > 2 ? m - 3 : m + 9;
  unsigned doy = (153 * shifted + 2) / 5 + d - 1;
  unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return (int64_t)era * 146097 + (int64_t)doe - 719468;
}}
static int host_write_system(Guest* g, uint64_t va, const uint16_t* fields) {{
  if (!host_zero(g, va, 16)) return 0;
  for (int i = 0; i < 8; i++) {{
    if (!host_write_u16(g, va + (uint64_t)i * 2ull, fields[i])) return 0;
  }}
  return 1;
}}
static uint64_t host_local_time(Guest* g, uint64_t buf) {{
  host_io_error = 0;
  time_t now = time(0);
  struct tm parts;
  if (now == (time_t)-1 || gmtime_r(&now, &parts) == 0) {{ host_io_error = {bad}; return 0; }}
  uint16_t fields[8];
  fields[0] = (uint16_t)(parts.tm_year + 1900);
  fields[1] = (uint16_t)(parts.tm_mon + 1);
  fields[2] = (uint16_t)parts.tm_wday;
  fields[3] = (uint16_t)parts.tm_mday;
  fields[4] = (uint16_t)parts.tm_hour;
  fields[5] = (uint16_t)parts.tm_min;
  fields[6] = (uint16_t)parts.tm_sec;
  fields[7] = 0;
  if (!host_write_system(g, buf, fields)) {{ host_io_error = {bad}; return 0; }}
  return 0;
}}
static int host_ticks_to_fields(uint64_t ticks, uint16_t* fields) {{
  const uint64_t day = 864000000000ull;
  if (ticks / day > 20000000ull) return 0;
  int64_t unix_days = (int64_t)(ticks / day) - 134774;
  int y;
  unsigned m, d;
  host_civil_from_days(unix_days, &y, &m, &d);
  if (y < 1601 || y > 30827) return 0;
  uint64_t rem = ticks % day;
  fields[0] = (uint16_t)y;
  fields[1] = (uint16_t)m;
  int64_t dow = unix_days + 4;
  int wd = (int)(dow % 7);
  if (wd < 0) wd += 7;
  fields[2] = (uint16_t)wd;
  fields[3] = (uint16_t)d;
  fields[4] = (uint16_t)(rem / 36000000000ull);
  rem %= 36000000000ull;
  fields[5] = (uint16_t)(rem / 600000000ull);
  rem %= 600000000ull;
  fields[6] = (uint16_t)(rem / 10000000ull);
  fields[7] = (uint16_t)((rem % 10000000ull) / 10000ull);
  return 1;
}}
static uint64_t host_file_to_system(Guest* g, uint64_t src, uint64_t dst) {{
  host_io_error = 0;
  uint64_t ticks = 0;
  uint16_t fields[8];
  if (!host_read_u64(g, src, &ticks) || !host_ticks_to_fields(ticks, fields) || !host_write_system(g, dst, fields)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_system_to_file(Guest* g, uint64_t src, uint64_t dst) {{
  host_io_error = 0;
  uint16_t fields[8];
  for (int i = 0; i < 8; i++) {{
    if (!host_read_u16(g, src + (uint64_t)i * 2ull, &fields[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  if (fields[0] < 1601 || fields[0] > 30827 || fields[1] < 1 || fields[1] > 12 || fields[3] == 0) {{ host_io_error = {bad}; return 0; }}
  if (fields[4] > 23 || fields[5] > 59 || fields[6] > 59 || fields[7] > 999) {{ host_io_error = {bad}; return 0; }}
  int64_t unix_days = host_days_from_civil((int)fields[0], fields[1], fields[3]);
  int y;
  unsigned m, d;
  host_civil_from_days(unix_days, &y, &m, &d);
  if (y != (int)fields[0] || m != fields[1] || d != fields[3]) {{ host_io_error = {bad}; return 0; }}
  int64_t days = unix_days + 134774;
  if (days < 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t ticks = (uint64_t)days * 864000000000ull;
  ticks += (uint64_t)fields[4] * 36000000000ull;
  ticks += (uint64_t)fields[5] * 600000000ull;
  ticks += (uint64_t)fields[6] * 10000000ull;
  ticks += (uint64_t)fields[7] * 10000ull;
  if (!host_write_u64(g, dst, ticks)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_virtual_query(Guest* g, uint64_t addr, uint64_t buf, uint64_t len) {{
  host_io_error = 0;
  if (len < 48 || !host_zero(g, buf, 48)) {{ host_io_error = {bad}; return 0; }}
  uint64_t base = 0, alloc = 0, region = 0x10000;
  uint32_t alloc_prot = 0, state = 0x10000u, protect = 0, kind = 0;
  int found = 0;
  for (int i = 0; i < host_vm_n; i++) {{
    if (!host_vm[i].live) continue;
    if (addr >= host_vm[i].base && addr < host_vm[i].base + host_vm[i].reserve) {{
      base = alloc = host_vm[i].base;
      region = host_vm[i].reserve;
      alloc_prot = protect = host_vm[i].prot;
      state = 0x1000u;
      kind = 0x20000u;
      found = 1;
      break;
    }}
  }}
  if (!found && addr >= g->mem_base && addr < g->mem_base + g->mem_size) {{
    base = alloc = g->mem_base;
    region = g->mem_size;
    alloc_prot = protect = 0x20u;
    state = 0x1000u;
    kind = 0x1000000u;
    found = 1;
  }}
  if (!found) base = addr & ~0xffffull;
  if (!host_write_u64(g, buf, base) || !host_write_u64(g, buf + 8, alloc) || !host_write_u32(g, buf + 16, alloc_prot)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (!host_write_u64(g, buf + 24, region) || !host_write_u32(g, buf + 32, state) || !host_write_u32(g, buf + 36, protect) || !host_write_u32(g, buf + 40, kind)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 48;
}}
"#,
        file_handle = FILE_HANDLE,
        bad_handle = ERROR_INVALID_HANDLE,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        bad = ERROR_INVALID_PARAMETER,
        missing_path = ERROR_PATH_NOT_FOUND,
        not_found = ERROR_FILE_NOT_FOUND,
    )
}

fn emit_locale_support() -> String {
    format!(
        r#"#include <errno.h>
static uint32_t host_con_mode[3] = {{ {mode_in}, {mode_out}, {mode_out} }};
static uint64_t host_std_value[3] = {{ {stdin_handle}ull, {stdout_handle}ull, {stderr_handle}ull }};
static int host_con_in_pos;
static char host_con_out[{out_cap}];
static int host_con_out_n;
static uint64_t host_std_handle(uint32_t id) {{
  host_io_error = 0;
  if (id == {std_in}u) return host_std_value[0];
  if (id == {std_out}u) return host_std_value[1];
  if (id == {std_err}u) return host_std_value[2];
  host_io_error = {bad};
  return ~0ull;
}}
static int host_con_slot(uint64_t handle) {{
  if (handle == host_std_value[0]) return 0;
  if (handle == host_std_value[1]) return 1;
  if (handle == host_std_value[2]) return 2;
  return -1;
}}
static uint64_t host_set_std_handle(uint32_t id, uint64_t handle) {{
  host_io_error = 0;
  int slot = -1;
  if (id == {std_in}u) slot = 0;
  else if (id == {std_out}u) slot = 1;
  else if (id == {std_err}u) slot = 2;
  if (slot < 0) {{ host_io_error = {bad}; return 0; }}
  host_std_value[slot] = handle;
  return 1;
}}
static uint64_t host_console_mode(Guest* g, uint64_t handle, uint64_t buf) {{
  host_io_error = 0;
  int slot = host_con_slot(handle);
  if (slot < 0) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_write_u32(g, buf, host_con_mode[slot])) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_set_console_mode(uint64_t handle, uint32_t mode) {{
  host_io_error = 0;
  int slot = host_con_slot(handle);
  if (slot < 0) {{ host_io_error = {bad_handle}; return 0; }}
  host_con_mode[slot] = mode;
  return 1;
}}
static int host_root_name(Guest* g, uint64_t path, char* full) {{
  char name[260];
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_create_directory(Guest* g, uint64_t path, uint64_t security) {{
  host_io_error = 0;
  if (security != 0) {{ host_io_error = {bad}; return 0; }}
  char full[1024];
  if (!host_root_name(g, path, full)) return 0;
  if (mkdir(full, 0755) != 0) {{
    host_io_error = errno == EEXIST ? {exists} : {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_remove_directory(Guest* g, uint64_t path) {{
  host_io_error = 0;
  char full[1024];
  if (!host_root_name(g, path, full)) return 0;
  if (rmdir(full) != 0) {{
    if (errno == ENOENT) host_io_error = {missing_path};
    else if (errno == ENOTEMPTY) host_io_error = {not_empty};
    else if (errno == ENOTDIR) host_io_error = {not_dir};
    else host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_delete_file(Guest* g, uint64_t path) {{
  host_io_error = 0;
  char full[1024];
  if (!host_root_name(g, path, full)) return 0;
  if (unlink(full) != 0) {{
    if (errno == ENOENT) host_io_error = {not_found};
    else if (errno == EPERM || errno == EISDIR) host_io_error = {denied};
    else host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
"#,
        mode_in = CONSOLE_MODE_INPUT,
        mode_out = CONSOLE_MODE_OUTPUT,
        std_in = STD_INPUT_HANDLE,
        std_out = STD_OUTPUT_HANDLE,
        std_err = STD_ERROR_HANDLE,
        stdin_handle = STDIN_HANDLE,
        stdout_handle = STDOUT_HANDLE,
        stderr_handle = STDERR_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        bad_handle = ERROR_INVALID_HANDLE,
        missing_path = ERROR_PATH_NOT_FOUND,
        exists = ERROR_ALREADY_EXISTS,
        not_empty = ERROR_DIR_NOT_EMPTY,
        not_dir = ERROR_DIRECTORY,
        not_found = ERROR_FILE_NOT_FOUND,
        denied = ERROR_ACCESS_DENIED,
        out_cap = CONSOLE_OUT_CAP,
    )
}

fn emit_transfer_support() -> String {
    format!(
        r#"static uint64_t host_copy_file(Guest* g, uint64_t src, uint64_t dst, uint64_t fail_if) {{
  host_io_error = 0;
  char from[1024];
  char to[1024];
  if (!host_root_name(g, src, from) || !host_root_name(g, dst, to)) return 0;
  struct stat st;
  if (stat(from, &st) != 0) {{ host_io_error = {not_found}; return 0; }}
  if (S_ISDIR(st.st_mode)) {{ host_io_error = {denied}; return 0; }}
  if (fail_if != 0 && stat(to, &st) == 0) {{ host_io_error = {file_exists}; return 0; }}
  FILE* in = fopen(from, "rb");
  if (!in) {{ host_io_error = {not_found}; return 0; }}
  FILE* out = fopen(to, "wb");
  if (!out) {{ fclose(in); host_io_error = {bad}; return 0; }}
  char buf[4096];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {{
    if (fwrite(buf, 1, n, out) != n) {{ fclose(in); fclose(out); host_io_error = {bad}; return 0; }}
  }}
  fclose(in);
  fclose(out);
  return 1;
}}
static uint64_t host_move_file(Guest* g, uint64_t src, uint64_t dst, uint64_t flags) {{
  host_io_error = 0;
  if ((flags & ~3ull) != 0) {{ host_io_error = {bad}; return 0; }}
  char from[1024];
  char to[1024];
  if (!host_root_name(g, src, from) || !host_root_name(g, dst, to)) return 0;
  struct stat st;
  if (stat(from, &st) != 0) {{ host_io_error = {not_found}; return 0; }}
  if (stat(to, &st) == 0) {{
    if ((flags & 1ull) == 0) {{ host_io_error = {exists}; return 0; }}
    if (S_ISDIR(st.st_mode)) {{ host_io_error = {denied}; return 0; }}
    if (unlink(to) != 0) {{ host_io_error = {bad}; return 0; }}
  }}
  if (rename(from, to) != 0) {{
    if (errno == EEXIST) host_io_error = {exists};
    else if (errno == ENOENT) host_io_error = {not_found};
    else host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_set_end(uint64_t handle) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_file_writable) {{ host_io_error = {denied}; return 0; }}
  if (host_file_pos < 0 || host_file_pos > 4096) {{ host_io_error = {bad}; return 0; }}
  if (host_file_pos > host_file_len) memset(host_file_bytes + host_file_len, 0, (size_t)(host_file_pos - host_file_len));
  host_file_len = host_file_pos;
  FILE* f = fopen(host_file_full, "wb");
  if (!f) {{ host_io_error = {bad}; return 0; }}
  if (host_file_len > 0 && fwrite(host_file_bytes, 1, (size_t)host_file_len, f) != (size_t)host_file_len) {{
    fclose(f);
    host_io_error = {bad};
    return 0;
  }}
  fclose(f);
  return 1;
}}
static uint64_t host_flush(uint64_t handle) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  return 1;
}}
static uint64_t host_file_info(Guest* g, uint64_t handle, uint64_t buf) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_zero(g, buf, 52)) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u32(g, buf, 0x20u)) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u32(g, buf + 32, (uint32_t)((uint64_t)host_file_len >> 32))) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u32(g, buf + 36, (uint32_t)host_file_len)) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u32(g, buf + 40, 1u)) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u32(g, buf + 48, 1u)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_set_pointer_ex(Guest* g, uint64_t handle, int64_t dist, uint64_t outp, uint64_t method) {{
  host_io_error = 0;
  if (!host_file_open || handle != {file_handle}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (dist > 4096 || dist < -4096) {{ host_io_error = {bad}; return 0; }}
  int64_t origin = 0;
  if (method == 0) origin = 0;
  else if (method == 1) origin = host_file_pos;
  else if (method == 2) origin = host_file_len;
  else {{ host_io_error = {bad}; return 0; }}
  int64_t next = origin + dist;
  if (next < 0 || next > host_file_len) {{ host_io_error = {bad}; return 0; }}
  if (outp != 0 && !host_write_u64(g, outp, (uint64_t)next)) {{ host_io_error = {bad}; return 0; }}
  host_file_pos = (int)next;
  return 1;
}}
static uint64_t host_find_first_ex(Guest* g, uint64_t path, uint64_t level, uint64_t data, uint64_t op) {{
  host_io_error = 0;
  if (level > 1ull || op != 0) {{ host_io_error = {bad}; return ~0ull; }}
  uint64_t filter = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &filter) || filter != 0) {{ host_io_error = {bad}; return ~0ull; }}
  return host_find_first(g, path, data);
}}
static uint64_t host_temp_name(Guest* g, uint64_t path, uint64_t prefix, uint32_t unique, uint64_t buf) {{
  host_io_error = 0;
  if (unique > 0xffffu) {{ host_io_error = {bad}; return 0; }}
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  char name[260];
  char pre[260];
  char full[1024];
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0; }}
  struct stat st;
  if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode)) {{ host_io_error = {missing_path}; return 0; }}
  if (!host_simple_name(g, prefix, pre, 260)) {{ host_io_error = {bad}; return 0; }}
  pre[3] = 0;
  uint32_t id = unique == 0 ? 1u : unique;
  char leaf[16];
  snprintf(leaf, sizeof(leaf), "%s%04x.TMP", pre, id);
  if (unique == 0) {{
    char made[1100];
    int wrote = snprintf(made, sizeof(made), "%s/%s", full, leaf);
    if (wrote <= 0 || wrote >= (int)sizeof(made)) {{ host_io_error = {bad}; return 0; }}
    FILE* created = fopen(made, "wb");
    if (!created) {{ host_io_error = {bad}; return 0; }}
    fclose(created);
  }}
  char rel[520];
  char shown[260];
  snprintf(rel, sizeof(rel), "%s/%s", name, leaf);
  host_display(rel, shown, 260);
  if (host_write_display(g, buf, 260, shown) == 0 || host_io_error != 0) return 0;
  return id;
}}
"#,
        not_found = ERROR_FILE_NOT_FOUND,
        denied = ERROR_ACCESS_DENIED,
        file_exists = ERROR_FILE_EXISTS,
        exists = ERROR_ALREADY_EXISTS,
        bad = ERROR_INVALID_PARAMETER,
        file_handle = FILE_HANDLE,
        bad_handle = ERROR_INVALID_HANDLE,
        missing_path = ERROR_PATH_NOT_FOUND,
    )
}

fn emit_conio_support() -> String {
    format!(
        r#"static uint64_t host_read_console(Guest* g, uint64_t handle, uint64_t buf, uint32_t count, uint64_t read_ptr) {{
  host_io_error = 0;
  if (host_con_slot(handle) != 0) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t control = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &control) || control != 0 || read_ptr == 0) {{ host_io_error = {bad}; return 0; }}
  const char* text = "{input}";
  int avail = (int)strlen(text) - host_con_in_pos;
  if (avail < 0) avail = 0;
  int n = (int)count < avail ? (int)count : avail;
  for (int i = 0; i < n; i++) {{
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, (uint16_t)(unsigned char)text[host_con_in_pos + i])) {{ host_io_error = {bad}; return 0; }}
  }}
  if (!host_write_u32(g, read_ptr, (uint32_t)n)) {{ host_io_error = {bad}; return 0; }}
  host_con_in_pos += n;
  return 1;
}}
static uint64_t host_write_console(Guest* g, uint64_t handle, uint64_t buf, uint32_t count, uint64_t written) {{
  host_io_error = 0;
  int slot = host_con_slot(handle);
  if (slot != 1 && slot != 2) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t reserved = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &reserved) || reserved != 0) {{ host_io_error = {bad}; return 0; }}
  if (host_con_out_n < 0 || count > (uint32_t)({out_cap} - host_con_out_n)) {{ host_io_error = {bad}; return 0; }}
  for (uint32_t i = 0; i < count; i++) {{
    uint16_t unit = 0;
    if (!host_read_u16(g, buf + (uint64_t)i * 2ull, &unit) || unit > 0x7fu) {{ host_io_error = {bad}; return 0; }}
    host_con_out[host_con_out_n + (int)i] = (char)unit;
  }}
  if (!host_write_u32(g, written, count)) {{ host_io_error = {bad}; return 0; }}
  host_con_out_n += (int)count;
  return 1;
}}
"#,
        bad_handle = ERROR_INVALID_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        input = CONSOLE_INPUT,
        out_cap = CONSOLE_OUT_CAP,
    )
}

fn emit_text_support() -> String {
    format!(
        r#"static int host_read_chars(Guest* g, uint64_t src, int cch, uint16_t* out, int* nout) {{
  if (cch < -1 || cch > {cap}) return 0;
  if (cch == 0) {{ *nout = 0; return 1; }}
  if (src == 0) return 0;
  int n = 0;
  if (cch == -1) {{
    for (int i = 0; i < {cap}; i++) {{
      uint16_t unit = 0;
      if (!host_read_u16(g, src + (uint64_t)i * 2ull, &unit)) return 0;
      if (unit == 0) {{ *nout = n; return 1; }}
      if (unit > 0x7fu) return 0;
      out[n++] = unit;
    }}
    uint16_t end = 1;
    if (!host_read_u16(g, src + (uint64_t){cap} * 2ull, &end) || end != 0) return 0;
    *nout = n;
    return 1;
  }}
  for (int i = 0; i < cch; i++) {{
    uint16_t unit = 0;
    if (!host_read_u16(g, src + (uint64_t)i * 2ull, &unit) || unit > 0x7fu) return 0;
    out[n++] = unit;
  }}
  *nout = n;
  return 1;
}}
static uint16_t host_ctype1(uint16_t unit) {{
  unsigned char b = (unsigned char)unit;
  uint16_t flags = {defined};
  if (b >= 'A' && b <= 'Z') flags = (uint16_t)(flags | {upper} | {alpha});
  if (b >= 'a' && b <= 'z') flags = (uint16_t)(flags | {lower} | {alpha});
  if (b >= '0' && b <= '9') flags = (uint16_t)(flags | {digit});
  if ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'F') || (b >= 'a' && b <= 'f')) flags = (uint16_t)(flags | {xdigit});
  if (b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r') flags = (uint16_t)(flags | {space});
  if (b == ' ' || b == '\t') flags = (uint16_t)(flags | {blank});
  if (b < 0x20 || b == 0x7f) flags = (uint16_t)(flags | {cntrl});
  if ((b >= 0x21 && b <= 0x2f) || (b >= 0x3a && b <= 0x40) || (b >= 0x5b && b <= 0x60) || (b >= 0x7b && b <= 0x7e)) flags = (uint16_t)(flags | {punct});
  return flags;
}}
static uint64_t host_cp_info(Guest* g, uint32_t page, uint64_t info) {{
  host_io_error = 0;
  if (page != 0 && page != {page}u) {{ host_io_error = {bad}; return 0; }}
  if (!host_zero(g, info, {cb}ull) || !host_write_u32(g, info, 4u) || !host_write_u16(g, info + 4ull, 0x003fu)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_string_type(Guest* g, uint32_t info, uint64_t src, int cch, uint64_t dst) {{
  host_io_error = 0;
  if (info != 1u) {{ host_io_error = {bad}; return 0; }}
  uint16_t chars[{cap}];
  int n = 0;
  if (!host_read_chars(g, src, cch, chars, &n)) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < n; i++) {{
    if (!host_write_u16(g, dst + (uint64_t)i * 2ull, host_ctype1(chars[i]))) {{ host_io_error = {bad}; return 0; }}
  }}
  return 1;
}}
static uint64_t host_compare_string(Guest* g, uint32_t locale, uint32_t flags, uint64_t src, int cch) {{
  host_io_error = 0;
  if (locale != 0 && locale != {invariant}u) {{ host_io_error = {bad}; return 0; }}
  if (flags != 0 && flags != 1u) {{ host_io_error = {bad}; return 0; }}
  uint64_t src2 = 0;
  uint64_t cch2q = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &src2) || !host_read_u64(g, g->gpr[4] + 0x28ull, &cch2q)) {{
    host_io_error = {bad};
    return 0;
  }}
  uint16_t left[{cap}];
  uint16_t right[{cap}];
  int n1 = 0;
  int n2 = 0;
  if (!host_read_chars(g, src, cch, left, &n1) || !host_read_chars(g, src2, (int)cch2q, right, &n2)) {{
    host_io_error = {bad};
    return 0;
  }}
  int n = n1 < n2 ? n1 : n2;
  for (int i = 0; i < n; i++) {{
    uint16_t a = left[i];
    uint16_t b = right[i];
    if (flags == 1u) {{
      if (a >= 'A' && a <= 'Z') a = (uint16_t)(a + 0x20);
      if (b >= 'A' && b <= 'Z') b = (uint16_t)(b + 0x20);
    }}
    if (a < b) return 1;
    if (a > b) return 3;
  }}
  if (n1 < n2) return 1;
  if (n1 > n2) return 3;
  return 2;
}}
"#,
        cap = NAME_CAP,
        defined = C1_DEFINED,
        upper = C1_UPPER,
        lower = C1_LOWER,
        alpha = C1_ALPHA,
        digit = C1_DIGIT,
        xdigit = C1_XDIGIT,
        space = C1_SPACE,
        blank = C1_BLANK,
        cntrl = C1_CNTRL,
        punct = C1_PUNCT,
        page = CP_UTF8,
        cb = CPINFO_CB,
        invariant = LOCALE_INVARIANT,
        bad = ERROR_INVALID_PARAMETER,
    )
}

fn emit_thread_support() -> String {
    format!(
        r#"static uint64_t host_thread_start[{cap}];
static uint64_t host_thread_param[{cap}];
static int host_thread_suspended[{cap}];
static int host_thread_n;
static uint64_t host_try_enter(Guest* g, uint64_t va) {{
  host_io_error = 0;
  uint32_t live = 0;
  uint64_t owner = 0;
  uint32_t recursion = 0;
  if (!host_read_u32(g, va, &live) || live != 1u || !host_read_u64(g, va + 16ull, &owner) || !host_read_u32(g, va + 12ull, &recursion)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (owner == 0) {{
    if (!host_write_u32(g, va + 8ull, 0) || !host_write_u32(g, va + 12ull, 1) || !host_write_u64(g, va + 16ull, 1)) {{
      host_io_error = {bad};
      return 0;
    }}
    return 1;
  }}
  if (owner != 1) return 0;
  if (recursion == 0xffffffffu || !host_write_u32(g, va + 12ull, recursion + 1u)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_create_thread(Guest* g, uint64_t attr, uint64_t start, uint64_t param) {{
  host_io_error = 0;
  if (attr != 0 || start == 0 || host_thread_n >= {cap}) {{ host_io_error = {bad}; return 0; }}
  uint64_t flags = 1;
  uint64_t idp = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &flags) || !host_read_u64(g, g->gpr[4] + 0x28ull, &idp)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (flags != 0 && flags != {suspended}ull) {{ host_io_error = {bad}; return 0; }}
  uint32_t id = {id_base}u + (uint32_t)host_thread_n;
  if (idp != 0 && !host_write_u32(g, idp, id)) {{ host_io_error = {bad}; return 0; }}
  host_thread_start[host_thread_n] = start;
  host_thread_param[host_thread_n] = param;
  host_thread_suspended[host_thread_n] = flags == {suspended}ull;
  host_thread_n++;
  return {handle_base}ull + (uint64_t)(host_thread_n - 1);
}}
static uint64_t host_module_ex(Guest* g, uint32_t flags, uint64_t name, uint64_t outp) {{
  host_io_error = 0;
  if ((flags & ~{flag_mask}u) != 0 || outp == 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t handle = 0;
  if ((flags & {from_address}u) != 0) {{
    if (name >= g->mem_base && name < g->mem_base + g->mem_size) handle = g->mem_base;
    else if (name == {kernel32}ull) handle = {kernel32}ull;
    else if (name == {kernelbase}ull) handle = {kernelbase}ull;
    else {{ host_io_error = {missing}; return 0; }}
  }} else if (name == 0) {{
    handle = g->mem_base;
  }} else {{
    handle = host_module(g, name, 1);
    if (handle == 0) {{ host_io_error = {missing}; return 0; }}
  }}
  if (!host_write_u64(g, outp, handle)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
"#,
        bad = ERROR_INVALID_PARAMETER,
        cap = THREAD_CAP,
        suspended = CREATE_SUSPENDED,
        id_base = THREAD_ID_BASE,
        handle_base = THREAD_HANDLE_BASE,
        flag_mask = MODULE_EX_FLAGS,
        from_address = MODULE_EX_FROM_ADDRESS,
        kernel32 = MODULE_KERNEL32,
        kernelbase = MODULE_KERNELBASE,
        missing = ERROR_MOD_NOT_FOUND,
    )
}

fn emit_pipe_support() -> String {
    format!(
        r#"static uint64_t host_ctrl_list[{ctrl_cap}];
static int host_ctrl_n;
static uint64_t host_pipe_size[{pipe_cap}];
static int host_pipe_n;
static int host_write_u8(Guest* g, uint64_t va, unsigned char value) {{
  uint64_t off;
  if (!host_range(g, va, 1, &off)) return 0;
  g->mem[off] = value;
  return 1;
}}
static uint64_t host_read_console_a(Guest* g, uint64_t handle, uint64_t buf, uint32_t count, uint64_t read_ptr) {{
  host_io_error = 0;
  if (host_con_slot(handle) != 0) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t control = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &control) || control != 0 || read_ptr == 0) {{ host_io_error = {bad}; return 0; }}
  const char* text = "{input}";
  int avail = (int)strlen(text) - host_con_in_pos;
  if (avail < 0) avail = 0;
  int n = (int)count < avail ? (int)count : avail;
  for (int i = 0; i < n; i++) {{
    if (!host_write_u8(g, buf + (uint64_t)i, (unsigned char)text[host_con_in_pos + i])) {{ host_io_error = {bad}; return 0; }}
  }}
  if (!host_write_u32(g, read_ptr, (uint32_t)n)) {{ host_io_error = {bad}; return 0; }}
  host_con_in_pos += n;
  return 1;
}}
static uint64_t host_set_ctrl(uint64_t handler, int add) {{
  host_io_error = 0;
  if (add) {{
    for (int i = 0; i < host_ctrl_n; i++) if (host_ctrl_list[i] == handler) return 1;
    if (host_ctrl_n >= {ctrl_cap}) {{ host_io_error = {bad}; return 0; }}
    host_ctrl_list[host_ctrl_n++] = handler;
    return 1;
  }}
  for (int i = 0; i < host_ctrl_n; i++) {{
    if (host_ctrl_list[i] != handler) continue;
    for (int j = i; j + 1 < host_ctrl_n; j++) host_ctrl_list[j] = host_ctrl_list[j + 1];
    host_ctrl_n--;
    return 1;
  }}
  host_io_error = {bad};
  return 0;
}}
static uint64_t host_create_pipe(Guest* g, uint64_t read_ptr, uint64_t write_ptr, uint64_t attr, uint32_t size) {{
  host_io_error = 0;
  if (attr != 0 || size > {size_cap}u || host_pipe_n >= {pipe_cap}) {{ host_io_error = {bad}; return 0; }}
  uint64_t ignore = 0;
  if (!host_range(g, read_ptr, 8, &ignore) || !host_range(g, write_ptr, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  uint32_t used = size == 0 ? {default_size}u : size;
  uint64_t read = {read_base}ull + (uint64_t)host_pipe_n * 2ull;
  if (!host_write_u64(g, read_ptr, read) || !host_write_u64(g, write_ptr, read + 1ull)) {{ host_io_error = {bad}; return 0; }}
  host_pipe_size[host_pipe_n++] = used;
  return 1;
}}
"#,
        ctrl_cap = CTRL_CAP,
        pipe_cap = PIPE_CAP,
        bad_handle = ERROR_INVALID_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        input = CONSOLE_INPUT,
        size_cap = PIPE_SIZE_CAP,
        default_size = PIPE_DEFAULT,
        read_base = PIPE_READ_BASE,
    )
}

fn emit_disk_support() -> String {
    format!(
        r#"static int host_is_pipe(uint64_t handle) {{
  if (handle < {read_base}ull || host_pipe_n <= 0) return 0;
  return handle - {read_base}ull < (uint64_t)host_pipe_n * 2ull;
}}
static int host_drive_root_text(const char* name) {{
  if (name[0] == 0) return 1;
  if ((name[0] == '\\' || name[0] == '/') && name[1] == 0) return 1;
  int letter = (name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z');
  if (letter && name[1] == ':' && (name[2] == 0 || ((name[2] == '\\' || name[2] == '/') && name[3] == 0))) return 1;
  return 0;
}}
static uint64_t host_peek_pipe(Guest* g, uint64_t handle, uint64_t buf, uint32_t size, uint64_t read_ptr) {{
  host_io_error = 0;
  (void)buf;
  (void)size;
  if (!host_is_pipe(handle)) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t avail = 1;
  uint64_t left = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &avail) || !host_read_u64(g, g->gpr[4] + 0x28ull, &left)) {{
    host_io_error = {bad};
    return 0;
  }}
  uint64_t ptrs[3] = {{ read_ptr, avail, left }};
  uint64_t ignore = 0;
  for (int i = 0; i < 3; i++) {{
    if (ptrs[i] != 0 && !host_range(g, ptrs[i], 4, &ignore)) {{ host_io_error = {bad}; return 0; }}
  }}
  for (int i = 0; i < 3; i++) {{
    if (ptrs[i] != 0 && !host_write_u32(g, ptrs[i], 0)) {{ host_io_error = {bad}; return 0; }}
  }}
  return 1;
}}
static uint64_t host_drive_type(Guest* g, uint64_t path) {{
  if (!host_file_root_set) return {no_root};
  if (path == 0) return {fixed};
  uint16_t first = 1;
  if (!host_read_u16(g, path, &first)) return {no_root};
  if (first == 0) return {fixed};
  char name[260];
  if (!host_wide_text(g, path, name, 260)) return {no_root};
  if (host_drive_root_text(name)) return {fixed};
  char full[1024];
  if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) return {no_root};
  struct stat st;
  if (stat(full, &st) != 0 || !S_ISDIR(st.st_mode)) return {no_root};
  return {fixed};
}}
static uint64_t host_disk_space(Guest* g, uint64_t path, uint64_t free_ptr, uint64_t total_ptr, uint64_t total_free_ptr) {{
  host_io_error = 0;
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  int named = 0;
  if (path != 0) {{
    uint16_t first = 1;
    if (!host_read_u16(g, path, &first)) {{ host_io_error = {bad}; return 0; }}
    if (first != 0) {{
      char shown[260];
      if (!host_wide_text(g, path, shown, 260)) {{ host_io_error = {bad}; return 0; }}
      if (!host_drive_root_text(shown)) {{
        char name[260];
        char full[1024];
        if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0; }}
        struct stat st;
        if (stat(full, &st) != 0) {{ host_io_error = {missing_path}; return 0; }}
        if (!S_ISDIR(st.st_mode)) {{ host_io_error = {not_dir}; return 0; }}
        named = 1;
      }}
    }}
  }}
  if (!named) {{
    struct stat st;
    if (stat(host_file_root, &st) != 0 || !S_ISDIR(st.st_mode)) {{ host_io_error = {missing_path}; return 0; }}
  }}
  uint64_t ptrs[3] = {{ free_ptr, total_ptr, total_free_ptr }};
  uint64_t vals[3] = {{ {free_bytes}ull, {total_bytes}ull, {free_bytes}ull }};
  uint64_t ignore = 0;
  for (int i = 0; i < 3; i++) {{
    if (ptrs[i] != 0 && !host_range(g, ptrs[i], 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  }}
  for (int i = 0; i < 3; i++) {{
    if (ptrs[i] != 0 && !host_write_u64(g, ptrs[i], vals[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  return 1;
}}
"#,
        read_base = PIPE_READ_BASE,
        bad_handle = ERROR_INVALID_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        no_root = DRIVE_NO_ROOT_DIR,
        fixed = DRIVE_FIXED,
        missing_path = ERROR_PATH_NOT_FOUND,
        not_dir = ERROR_DIRECTORY,
        free_bytes = DISK_FREE,
        total_bytes = DISK_TOTAL,
    )
}

fn emit_io_support() -> String {
    format!(
        r#"static uint64_t host_cancelled[8];
static int host_cancelled_n;
static int host_io_handle(uint64_t handle) {{
  if (host_file_open && handle == {file_handle}ull) return 1;
  return host_is_pipe(handle);
}}
static int host_was_cancelled(uint64_t handle) {{
  for (int i = 0; i < host_cancelled_n; i++) if (host_cancelled[i] == handle) return 1;
  return 0;
}}
static uint64_t host_disk_free(Guest* g, uint64_t path, uint64_t sectors_ptr, uint64_t bytes_ptr, uint64_t free_ptr) {{
  host_io_error = 0;
  if (!host_file_root_set) {{ host_io_error = {missing_path}; return 0; }}
  int named = 0;
  if (path != 0) {{
    uint16_t first = 1;
    if (!host_read_u16(g, path, &first)) {{ host_io_error = {bad}; return 0; }}
    if (first != 0) {{
      char shown[260];
      if (!host_wide_text(g, path, shown, 260)) {{ host_io_error = {bad}; return 0; }}
      if (!host_drive_root_text(shown)) {{
        char name[260];
        char full[1024];
        if (!host_simple_name(g, path, name, 260) || !host_join_root(full, 1024, name)) {{ host_io_error = {bad}; return 0; }}
        struct stat st;
        if (stat(full, &st) != 0) {{ host_io_error = {missing_path}; return 0; }}
        if (!S_ISDIR(st.st_mode)) {{ host_io_error = {not_dir}; return 0; }}
        named = 1;
      }}
    }}
  }}
  if (!named) {{
    struct stat st;
    if (stat(host_file_root, &st) != 0 || !S_ISDIR(st.st_mode)) {{ host_io_error = {missing_path}; return 0; }}
  }}
  uint64_t total_ptr = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &total_ptr)) {{ host_io_error = {bad}; return 0; }}
  uint64_t ptrs[4] = {{ sectors_ptr, bytes_ptr, free_ptr, total_ptr }};
  uint32_t vals[4] = {{ {sectors}u, {bytes}u, {free_clusters}u, {total_clusters}u }};
  uint64_t ignore = 0;
  for (int i = 0; i < 4; i++) {{
    if (ptrs[i] != 0 && !host_range(g, ptrs[i], 4, &ignore)) {{ host_io_error = {bad}; return 0; }}
  }}
  for (int i = 0; i < 4; i++) {{
    if (ptrs[i] != 0 && !host_write_u32(g, ptrs[i], vals[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  return 1;
}}
static uint64_t host_cancel_io(uint64_t handle) {{
  host_io_error = 0;
  if (!host_io_handle(handle)) {{ host_io_error = {bad_handle}; return 0; }}
  if (host_was_cancelled(handle)) return 1;
  if (host_cancelled_n >= {cancel_cap}) {{ host_io_error = {bad}; return 0; }}
  host_cancelled[host_cancelled_n++] = handle;
  return 1;
}}
static uint64_t host_overlapped(Guest* g, uint64_t handle, uint64_t overlapped, uint64_t count_ptr, uint64_t wait_flag) {{
  host_io_error = 0;
  (void)wait_flag;
  if (!host_io_handle(handle)) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t ignore = 0;
  if (overlapped == 0 || !host_range(g, overlapped, {overlapped_cb}ull, &ignore) || count_ptr == 0 || !host_range(g, count_ptr, 4, &ignore)) {{
    host_io_error = {bad};
    return 0;
  }}
  host_io_error = host_was_cancelled(handle) ? {aborted}u : {incomplete}u;
  return 0;
}}
"#,
        file_handle = FILE_HANDLE,
        missing_path = ERROR_PATH_NOT_FOUND,
        bad = ERROR_INVALID_PARAMETER,
        not_dir = ERROR_DIRECTORY,
        sectors = SECTORS_PER_CLUSTER,
        bytes = BYTES_PER_SECTOR,
        free_clusters = FREE_CLUSTERS,
        total_clusters = TOTAL_CLUSTERS,
        bad_handle = ERROR_INVALID_HANDLE,
        cancel_cap = CANCEL_CAP,
        overlapped_cb = OVERLAPPED_CB,
        aborted = ERROR_OPERATION_ABORTED,
        incomplete = ERROR_IO_INCOMPLETE,
    )
}

fn emit_handle_support() -> String {
    format!(
        r#"static uint64_t host_dup_source[4];
static uint64_t host_dup_handle[4];
static int host_dup_n;
static uint64_t host_flag_handle[16];
static uint32_t host_flag_value[16];
static int host_flag_n;
static uint32_t host_flag_get(uint64_t handle) {{
  for (int i = 0; i < host_flag_n; i++) if (host_flag_handle[i] == handle) return host_flag_value[i];
  return 0;
}}
static int host_store_flags(uint64_t handle, uint32_t flags) {{
  for (int i = 0; i < host_flag_n; i++) {{
    if (host_flag_handle[i] == handle) {{ host_flag_value[i] = flags; return 1; }}
  }}
  if (host_flag_n >= {flag_cap}) return 0;
  host_flag_handle[host_flag_n] = handle;
  host_flag_value[host_flag_n++] = flags;
  return 1;
}}
static int host_handle_protected(uint64_t handle) {{
  return (host_flag_get(handle) & {protect}u) != 0;
}}
static int host_is_dup(uint64_t handle) {{
  for (int i = 0; i < host_dup_n; i++) if (host_dup_handle[i] == handle) return 1;
  return 0;
}}
static int host_is_std(uint64_t handle) {{
  for (int i = 0; i < 3; i++) if (host_std_value[i] == handle) return 1;
  return 0;
}}
static int host_known_handle(uint64_t handle) {{
  return host_io_handle(handle) || host_is_dup(handle) || host_is_std(handle);
}}
static uint64_t host_duplicate(Guest* g, uint64_t process, uint64_t source, uint64_t target_process, uint64_t out_ptr) {{
  host_io_error = 0;
  if (process != {current}ull || target_process != {current}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if (!host_known_handle(source)) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t ignore = 0;
  if (!host_range(g, out_ptr, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  uint64_t access = 1;
  uint64_t inherit = 1;
  uint64_t options = 1;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &access) || !host_read_u64(g, g->gpr[4] + 0x28ull, &inherit) || !host_read_u64(g, g->gpr[4] + 0x30ull, &options)) {{
    host_io_error = {bad};
    return 0;
  }}
  uint32_t access32 = (uint32_t)access;
  uint32_t options32 = (uint32_t)options;
  if ((options32 & ~{options_mask}u) != 0 || ((options32 & {same_access}u) == 0 && access32 != 0)) {{ host_io_error = {bad}; return 0; }}
  int close_source = (options32 & {close_source}u) != 0;
  if (close_source && (source != {file_handle}ull || !host_file_open)) {{ host_io_error = {bad}; return 0; }}
  if (close_source && host_handle_protected(source)) {{ host_io_error = {bad_handle}; return 0; }}
  if (host_dup_n >= {dup_cap} || host_flag_n >= {flag_cap}) {{ host_io_error = {bad}; return 0; }}
  uint64_t handle = {dup_base}ull + (uint64_t)host_dup_n;
  if (!host_write_u64(g, out_ptr, handle)) {{ host_io_error = {bad}; return 0; }}
  uint32_t flags = ((uint32_t)inherit) != 0 ? {inherit_flag}u : 0;
  host_dup_source[host_dup_n] = source;
  host_dup_handle[host_dup_n++] = handle;
  if (host_dup_source[host_dup_n - 1] != source || !host_store_flags(handle, flags)) {{ host_io_error = {bad}; return 0; }}
  if (close_source) {{
    host_file_open = 0;
    host_file_len = 0;
    host_file_pos = 0;
  }}
  return 1;
}}
static uint64_t host_set_information(uint64_t handle, uint32_t mask, uint32_t flags) {{
  host_io_error = 0;
  if (!host_known_handle(handle)) {{ host_io_error = {bad_handle}; return 0; }}
  if ((mask & ~{flag_mask}u) != 0) {{ host_io_error = {bad}; return 0; }}
  uint32_t next = (host_flag_get(handle) & ~mask) | (flags & mask);
  if (!host_store_flags(handle, next)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
"#,
        flag_cap = FLAG_CAP,
        protect = HANDLE_FLAG_PROTECT_FROM_CLOSE,
        current = CURRENT_PROCESS,
        bad_handle = ERROR_INVALID_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        options_mask = DUPLICATE_OPTIONS,
        same_access = DUPLICATE_SAME_ACCESS,
        close_source = DUPLICATE_CLOSE_SOURCE,
        file_handle = FILE_HANDLE,
        dup_cap = DUP_CAP,
        dup_base = DUP_HANDLE_BASE,
        inherit_flag = HANDLE_FLAG_INHERIT,
        flag_mask = HANDLE_FLAG_MASK,
    )
}

fn emit_map_support() -> String {
    format!(
        r#"static int host_locale_ok(uint32_t locale) {{
  return locale == 0 || locale == {invariant}u;
}}
static const char* host_locale_text(uint32_t kind) {{
  uint32_t extra = kind & 0xffff0000u;
  if (extra != 0 && extra != {no_user}u) return 0;
  uint32_t id = kind & 0xffffu;
  if (id == {language}u) return "007F";
  if (id == {codepage}u) return "65001";
  if (id == {iso}u) return "iv";
  return 0;
}}
static uint64_t host_write_units(Guest* g, uint64_t dest, int cch, const uint16_t* units, int need) {{
  if (cch == 0) return (uint64_t)need;
  if (cch < 0 || cch > {cap}) {{ host_io_error = {bad}; return 0; }}
  if (cch < need) {{ host_io_error = {short_buf}; return 0; }}
  uint64_t ignore = 0;
  if (dest == 0 || !host_range(g, dest, (uint64_t)need * 2ull, &ignore)) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < need; i++) {{
    if (!host_write_u16(g, dest + (uint64_t)i * 2ull, units[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  return (uint64_t)need;
}}
static uint64_t host_valid_locale(uint32_t locale, uint32_t flags) {{
  if (!host_locale_ok(locale) || (flags != {installed}u && flags != {supported}u)) return 0;
  return 1;
}}
static uint64_t host_locale_info(Guest* g, uint32_t locale, uint32_t kind, uint64_t dest, int cch) {{
  host_io_error = 0;
  if (!host_locale_ok(locale)) {{ host_io_error = {bad}; return 0; }}
  const char* text = host_locale_text(kind);
  if (!text) {{ host_io_error = {bad}; return 0; }}
  uint16_t units[8];
  int need = 0;
  for (int i = 0; text[i] != 0 && need < 7; i++) units[need++] = (uint16_t)(unsigned char)text[i];
  units[need++] = 0;
  return host_write_units(g, dest, cch, units, need);
}}
static uint64_t host_map_string(Guest* g, uint32_t locale, uint32_t flags, uint64_t src, int cch) {{
  host_io_error = 0;
  if (!host_locale_ok(locale)) {{ host_io_error = {bad}; return 0; }}
  uint32_t body = flags & ~{linguistic}u;
  if ((body & ~{case_mask}u) != 0) {{ host_io_error = {bad}; return 0; }}
  int lower = (body & {lower_flag}u) != 0;
  int upper = (body & {upper_flag}u) != 0;
  if (lower == upper || cch == 0) {{ host_io_error = {bad}; return 0; }}
  uint16_t chars[{cap} + 1];
  int n = 0;
  if (!host_read_chars(g, src, cch, chars, &n)) {{ host_io_error = {bad}; return 0; }}
  uint64_t dest = 0;
  uint64_t cch_dest = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &dest) || !host_read_u64(g, g->gpr[4] + 0x28ull, &cch_dest)) {{
    host_io_error = {bad};
    return 0;
  }}
  for (int i = 0; i < n; i++) {{
    uint16_t unit = chars[i];
    if (upper) {{
      if (unit >= 'a' && unit <= 'z') unit = (uint16_t)(unit - 0x20);
    }} else if (unit >= 'A' && unit <= 'Z') {{
      unit = (uint16_t)(unit + 0x20);
    }}
    chars[i] = unit;
  }}
  if (cch == -1) chars[n++] = 0;
  return host_write_units(g, dest, (int)cch_dest, chars, n);
}}
"#,
        invariant = LOCALE_INVARIANT,
        no_user = LOCALE_NOUSEROVERRIDE,
        language = LOCALE_ILANGUAGE,
        codepage = LOCALE_IDEFAULTCODEPAGE,
        iso = LOCALE_SISO639LANGNAME,
        cap = NAME_CAP,
        bad = ERROR_INVALID_PARAMETER,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        installed = LCID_INSTALLED,
        supported = LCID_SUPPORTED,
        linguistic = LCMAP_LINGUISTIC_CASING,
        case_mask = LCMAP_LOWERCASE | LCMAP_UPPERCASE,
        lower_flag = LCMAP_LOWERCASE,
        upper_flag = LCMAP_UPPERCASE,
    )
}

fn emit_date_support() -> String {
    format!(
        r#"static int host_leap(int year) {{
  return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
}}
static int host_fields_ok(const uint16_t* f) {{
  int year = f[0];
  int month = f[1];
  int day = f[3];
  if (year < 1601 || year > 30827 || month < 1 || month > 12) return 0;
  if (f[4] > 23 || f[5] > 59 || f[6] > 59 || f[7] > 999) return 0;
  static const int mdays[13] = {{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}};
  int max = mdays[month];
  if (month == 2 && host_leap(year)) max = 29;
  return day >= 1 && day <= max;
}}
static int host_now_fields(uint16_t* f) {{
  time_t now = time(0);
  struct tm parts;
  if (now == (time_t)-1 || gmtime_r(&now, &parts) == 0) return 0;
  f[0] = (uint16_t)(parts.tm_year + 1900);
  f[1] = (uint16_t)(parts.tm_mon + 1);
  f[2] = (uint16_t)parts.tm_wday;
  f[3] = (uint16_t)parts.tm_mday;
  f[4] = (uint16_t)parts.tm_hour;
  f[5] = (uint16_t)parts.tm_min;
  f[6] = (uint16_t)parts.tm_sec;
  f[7] = 0;
  return 1;
}}
static int host_read_fields(Guest* g, uint64_t when, uint16_t* f) {{
  if (when == 0) return host_now_fields(f);
  for (int i = 0; i < 8; i++) {{
    if (!host_read_u16(g, when + (uint64_t)i * 2ull, &f[i])) return 0;
  }}
  return host_fields_ok(f);
}}
static void host_put_width(uint16_t* out, int* n, unsigned value, int width) {{
  char tmp[8];
  int i = 0;
  unsigned rest = value;
  if (rest == 0) tmp[i++] = '0';
  while (rest > 0 && i < 8) {{
    tmp[i++] = (char)('0' + rest % 10);
    rest /= 10;
  }}
  while (i < width && i < 8) tmp[i++] = '0';
  while (i > 0) out[(*n)++] = (uint16_t)(unsigned char)tmp[--i];
}}
static int host_date_kind(uint32_t flags) {{
  uint32_t body = flags & ~{no_user}u;
  if ((body & ~{date_mask}u) != 0) return 0;
  if (body == 0 || body == {short_date}u) return 1;
  if (body == {long_date}u) return 2;
  if (body == {year_month}u) return 3;
  return 0;
}}
static int host_time_kind(uint32_t flags) {{
  uint32_t body = flags & ~{no_user}u;
  if ((body & ~{time_mask}u) != 0) return 0;
  if ((body & {no_minutes}u) != 0) return 3;
  if ((body & {no_seconds}u) != 0) return 2;
  return 1;
}}
static uint64_t host_enum_locales(uint64_t callback, uint32_t flags) {{
  if (callback == 0 || (flags != {installed}u && flags != {supported}u)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 1;
}}
static uint64_t host_stamp(Guest* g, int date, uint32_t locale, uint32_t flags, uint64_t when, uint64_t format) {{
  host_io_error = 0;
  if (!host_locale_ok(locale) || format != 0) {{ host_io_error = {bad}; return 0; }}
  int kind = date ? host_date_kind(flags) : host_time_kind(flags);
  if (kind == 0) {{ host_io_error = {bad}; return 0; }}
  uint16_t fields[8];
  if (!host_read_fields(g, when, fields)) {{ host_io_error = {bad}; return 0; }}
  uint16_t units[16];
  int n = 0;
  if (date) {{
    if (kind == 1) {{
      host_put_width(units, &n, fields[1], 2);
      units[n++] = '/';
      host_put_width(units, &n, fields[3], 2);
      units[n++] = '/';
      host_put_width(units, &n, fields[0], 4);
    }} else if (kind == 2) {{
      host_put_width(units, &n, fields[0], 4);
      units[n++] = '-';
      host_put_width(units, &n, fields[1], 2);
      units[n++] = '-';
      host_put_width(units, &n, fields[3], 2);
    }} else {{
      host_put_width(units, &n, fields[0], 4);
      units[n++] = '-';
      host_put_width(units, &n, fields[1], 2);
    }}
  }} else {{
    host_put_width(units, &n, fields[4], 2);
    if (kind != 3) {{
      units[n++] = ':';
      host_put_width(units, &n, fields[5], 2);
      if (kind != 2) {{
        units[n++] = ':';
        host_put_width(units, &n, fields[6], 2);
      }}
    }}
  }}
  units[n++] = 0;
  uint64_t dest = 0;
  uint64_t cch = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &dest) || !host_read_u64(g, g->gpr[4] + 0x28ull, &cch)) {{
    host_io_error = {bad};
    return 0;
  }}
  return host_write_units(g, dest, (int)cch, units, n);
}}
"#,
        no_user = LOCALE_NOUSEROVERRIDE,
        date_mask = DATE_SHORTDATE | DATE_LONGDATE | DATE_YEARMONTH,
        short_date = DATE_SHORTDATE,
        long_date = DATE_LONGDATE,
        year_month = DATE_YEARMONTH,
        time_mask = TIME_NOMINUTESORSECONDS | TIME_NOSECONDS | TIME_NOTIMEMARKER | TIME_FORCE24HOURFORMAT,
        no_minutes = TIME_NOMINUTESORSECONDS,
        no_seconds = TIME_NOSECONDS,
        installed = LCID_INSTALLED,
        supported = LCID_SUPPORTED,
        bad = ERROR_INVALID_PARAMETER,
    )
}

fn emit_sysinfo_support() -> String {
    let dir = SYSTEM_DIR.replace('\\', "\\\\");
    format!(
        r#"static uint64_t host_computer_name(Guest* g, uint64_t buf, uint64_t size_ptr) {{
  host_io_error = 0;
  uint32_t size = 0;
  if (!host_read_u32(g, size_ptr, &size)) {{ host_io_error = {bad}; return 0; }}
  if (size < 3u) {{
    if (!host_write_u32(g, size_ptr, 3u)) {{ host_io_error = {bad}; return 0; }}
    host_io_error = {overflow};
    return 0;
  }}
  uint64_t ignore = 0;
  if (buf == 0 || !host_range(g, buf, 6, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (!host_write_u16(g, buf, {first}) || !host_write_u16(g, buf + 2ull, {second}) || !host_write_u16(g, buf + 4ull, 0)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (!host_write_u32(g, size_ptr, 2u)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_system_directory(Guest* g, uint64_t buf, uint32_t size) {{
  host_io_error = 0;
  static const char path[] = "{dir}";
  int need = (int)sizeof(path);
  if (size < (uint32_t)need) return (uint64_t)need;
  uint64_t ignore = 0;
  if (buf == 0 || !host_range(g, buf, (uint64_t)need * 2ull, &ignore)) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < need; i++) {{
    if (!host_write_u16(g, buf + (uint64_t)i * 2ull, (uint16_t)(unsigned char)path[i])) {{
      host_io_error = {bad};
      return 0;
    }}
  }}
  return (uint64_t)(need - 1);
}}
"#,
        bad = ERROR_INVALID_PARAMETER,
        overflow = ERROR_BUFFER_OVERFLOW,
        first = u16::from(COMPUTER_NAME.as_bytes()[0]),
        second = u16::from(COMPUTER_NAME.as_bytes()[1]),
        dir = dir,
    )
}

fn emit_debug_support() -> String {
    format!(
        r#"static int host_read_narrow(Guest* g, uint64_t src, char* text, int cap, int* n) {{
  int i = 0;
  for (;;) {{
    if (i == cap) return 0;
    uint64_t off;
    if (!host_range(g, src + (uint64_t)i, 1, &off)) return 0;
    unsigned char b = g->mem[off];
    if (b == 0) {{ text[i] = 0; *n = i; return 1; }}
    if (b > 0x7fu) return 0;
    text[i++] = (char)b;
  }}
}}
static uint64_t host_format_message(Guest* g, int wide, uint32_t flags, uint64_t src, uint32_t lang) {{
  host_io_error = 0;
  if (flags != {flags}u || lang != 0) {{ host_io_error = {bad}; return 0; }}
  uint16_t units[{cap} + 1];
  int n = 0;
  if (wide) {{
    if (!host_read_chars(g, src, -1, units, &n)) {{ host_io_error = {bad}; return 0; }}
  }} else {{
    char text[{cap} + 1];
    if (!host_read_narrow(g, src, text, {cap}, &n)) {{ host_io_error = {bad}; return 0; }}
    for (int i = 0; i < n; i++) units[i] = (uint16_t)(unsigned char)text[i];
  }}
  units[n] = 0;
  uint64_t dest = 0;
  uint64_t size = 0;
  uint64_t args = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &dest) || !host_read_u64(g, g->gpr[4] + 0x28ull, &size) || !host_read_u64(g, g->gpr[4] + 0x30ull, &args)) {{
    host_io_error = {bad};
    return 0;
  }}
  (void)args;
  int need = n + 1;
  if (size < (uint64_t)need) {{ host_io_error = {short_buf}; return 0; }}
  uint64_t ignore = 0;
  uint64_t bytes = wide ? (uint64_t)need * 2ull : (uint64_t)need;
  if (dest == 0 || !host_range(g, dest, bytes, &ignore)) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < need; i++) {{
    if (wide) {{
      if (!host_write_u16(g, dest + (uint64_t)i * 2ull, units[i])) {{ host_io_error = {bad}; return 0; }}
    }} else if (!host_write_u8(g, dest + (uint64_t)i, (unsigned char)units[i])) {{
      host_io_error = {bad};
      return 0;
    }}
  }}
  return (uint64_t)n;
}}
static uint64_t host_debug(Guest* g, int wide, uint64_t src) {{
  host_io_error = 0;
  char text[{cap} + 1];
  int n = 0;
  if (wide) {{
    uint16_t units[{cap}];
    if (!host_read_chars(g, src, -1, units, &n)) {{ host_io_error = {bad}; return 0; }}
    for (int i = 0; i < n; i++) text[i] = (char)units[i];
  }} else if (!host_read_narrow(g, src, text, {cap}, &n)) {{
    host_io_error = {bad};
    return 0;
  }}
  text[n] = 0;
  fprintf(stderr, "debug: %s\n", text);
  return 0;
}}
"#,
        flags = FORMAT_MESSAGE_FLAGS,
        bad = ERROR_INVALID_PARAMETER,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        cap = NAME_CAP,
    )
}

fn emit_zone_support() -> String {
    format!(
        r#"static uint64_t host_copy_filetime(Guest* g, uint64_t src, uint64_t dest) {{
  host_io_error = 0;
  uint64_t ticks = 0;
  if (!host_read_u64(g, src, &ticks) || !host_write_u64(g, dest, ticks)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_time_zone(Guest* g, uint64_t dest) {{
  host_io_error = 0;
  if (!host_zero(g, dest, {cb}ull)) {{ host_io_error = {bad}; return {invalid}ull; }}
  return {unknown}ull;
}}
static uint64_t host_tz_local(Guest* g, uint64_t zone, uint64_t utc, uint64_t local) {{
  host_io_error = 0;
  if (zone != 0) {{
    uint64_t ignore = 0;
    uint32_t bias = 0;
    uint32_t standard = 0;
    if (!host_range(g, zone, {cb}ull, &ignore) || !host_read_u32(g, zone, &bias) || !host_read_u32(g, zone + {standard_off}ull, &standard)) {{
      host_io_error = {bad};
      return 0;
    }}
    if (bias != 0 || standard != 0) {{ host_io_error = {bad}; return 0; }}
  }}
  uint16_t fields[8];
  for (int i = 0; i < 8; i++) {{
    if (!host_read_u16(g, utc + (uint64_t)i * 2ull, &fields[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  if (!host_fields_ok(fields)) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < 8; i++) {{
    if (!host_write_u16(g, local + (uint64_t)i * 2ull, fields[i])) {{ host_io_error = {bad}; return 0; }}
  }}
  return 1;
}}
"#,
        bad = ERROR_INVALID_PARAMETER,
        cb = TZ_INFO_CB,
        invalid = TIME_ZONE_ID_INVALID,
        unknown = TIME_ZONE_ID_UNKNOWN,
        standard_off = TZ_STANDARD_BIAS,
    )
}

fn emit_exc_support() -> String {
    format!(
        r#"static uint64_t host_unhandled_filter;
static uint64_t host_veh_cb[{cap}];
static uint64_t host_veh_cookie[{cap}];
static int host_veh_n;
static uint64_t host_veh_seq;
static uint64_t host_raise(Guest* g, uint32_t code, uint32_t flags, uint32_t nargs, uint64_t args) {{
  host_io_error = 0;
  if ((flags & ~{noncontinuable}u) != 0 || nargs > {max_args}u) {{ host_io_error = {bad}; return 0; }}
  if (nargs > 0) {{
    uint64_t ignore = 0;
    if (!host_range(g, args, (uint64_t)nargs * 8ull, &ignore)) {{ host_io_error = {bad}; return 0; }}
  }}
  fprintf(stderr, "raise: %08x\n", code);
  return 0;
}}
static uint64_t host_set_filter(uint64_t next) {{
  uint64_t prev = host_unhandled_filter;
  host_unhandled_filter = next;
  return prev;
}}
static uint64_t host_unhandled(Guest* g, uint64_t info) {{
  host_io_error = 0;
  uint64_t record = 0;
  uint64_t context = 0;
  uint32_t code = 0;
  if (!host_read_u64(g, info, &record) || !host_read_u64(g, info + 8ull, &context) || context == 0 || !host_read_u32(g, record, &code)) {{
    host_io_error = {bad};
    return 0;
  }}
  fprintf(stderr, "unhandled: %08x\n", code);
  return 0;
}}
static uint64_t host_add_veh(uint32_t first, uint64_t callback) {{
  host_io_error = 0;
  if (callback == 0 || host_veh_n >= {cap}) {{ host_io_error = {bad}; return 0; }}
  uint64_t cookie = {base}ull + host_veh_seq;
  host_veh_seq++;
  int at = host_veh_n;
  if (first != 0) {{
    int i;
    for (i = host_veh_n; i > 0; i--) {{
      host_veh_cb[i] = host_veh_cb[i - 1];
      host_veh_cookie[i] = host_veh_cookie[i - 1];
    }}
    at = 0;
  }}
  host_veh_cb[at] = callback;
  host_veh_cookie[at] = cookie;
  host_veh_n++;
  return cookie;
}}
static uint64_t host_remove_veh(uint64_t handle) {{
  host_io_error = 0;
  int i;
  for (i = 0; i < host_veh_n; i++) {{
    if (host_veh_cookie[i] == handle) {{
      int j;
      for (j = i; j + 1 < host_veh_n; j++) {{
        host_veh_cb[j] = host_veh_cb[j + 1];
        host_veh_cookie[j] = host_veh_cookie[j + 1];
      }}
      host_veh_n--;
      return 1;
    }}
  }}
  host_io_error = {bad};
  return 0;
}}
"#,
        cap = VEH_CAP,
        noncontinuable = EXCEPTION_NONCONTINUABLE,
        max_args = EXCEPTION_MAXIMUM_PARAMETERS,
        bad = ERROR_INVALID_PARAMETER,
        base = VEH_HANDLE_BASE,
    )
}

fn emit_rtl_support() -> String {
    format!(
        r#"static uint64_t host_capture(Guest* g, uint64_t dest) {{
  host_io_error = 0;
  if (!host_zero(g, dest, {cb}ull) || !host_write_u32(g, dest + {flags_off}ull, {flags}u)) {{
    host_io_error = {bad};
    return 0;
  }}
  return 0;
}}
static uint64_t host_pc_base(Guest* g, uint64_t pc) {{
  if (pc >= g->mem_base && pc < g->mem_base + g->mem_size) return g->mem_base;
  return 0;
}}
static uint64_t host_lookup(Guest* g, uint64_t pc, uint64_t image_base, uint64_t history) {{
  host_io_error = 0;
  if (history != 0) {{
    uint64_t ignore = 0;
    if (!host_range(g, history, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  }}
  if (image_base != 0 && !host_write_u64(g, image_base, host_pc_base(g, pc))) {{
    host_io_error = {bad};
    return 0;
  }}
  return 0;
}}
static uint64_t host_pc_header(Guest* g, uint64_t pc, uint64_t base_ptr) {{
  host_io_error = 0;
  uint64_t base = host_pc_base(g, pc);
  if (!host_write_u64(g, base_ptr, base)) {{ host_io_error = {bad}; return 0; }}
  return base;
}}
"#,
        cb = CONTEXT_AMD64_CB,
        flags_off = CONTEXT_FLAGS_OFF,
        flags = CONTEXT_AMD64,
        bad = ERROR_INVALID_PARAMETER,
    )
}

fn emit_unwind_support() -> String {
    format!(
        r#"static uint64_t host_virtual_unwind(Guest* g) {{
  host_io_error = 0;
  if (((uint32_t)g->gpr[1] & ~{mask}u) != 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t context = 0, data = 0, frame = 0, pointers = 0, ignore = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &context) || !host_read_u64(g, g->gpr[4] + 0x28ull, &data) || !host_read_u64(g, g->gpr[4] + 0x30ull, &frame) || !host_read_u64(g, g->gpr[4] + 0x38ull, &pointers)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (g->gpr[9] != 0 && !host_range(g, g->gpr[9], 4, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (context != 0 && !host_range(g, context, {cb}ull, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (pointers != 0 && !host_range(g, pointers, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (data != 0 && !host_range(g, data, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (frame != 0 && !host_range(g, frame, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (data != 0 && !host_write_u64(g, data, 0)) {{ host_io_error = {bad}; return 0; }}
  if (frame != 0 && !host_write_u64(g, frame, 0)) {{ host_io_error = {bad}; return 0; }}
  return 0;
}}
static uint64_t host_unwind(Guest* g) {{
  host_io_error = 0;
  uint64_t context = 0, history = 0, ignore = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &context) || !host_read_u64(g, g->gpr[4] + 0x28ull, &history)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (context == 0 || !host_range(g, context, {cb}ull, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (history != 0 && !host_range(g, history, 8, &ignore)) {{ host_io_error = {bad}; return 0; }}
  if (g->gpr[8] != 0 && !host_range(g, g->gpr[8], 4, &ignore)) {{ host_io_error = {bad}; return 0; }}
  fprintf(stderr, "unwind: %016llx\n", (unsigned long long)g->gpr[2]);
  return 0;
}}
"#,
        mask = UNW_FLAG_MASK,
        bad = ERROR_INVALID_PARAMETER,
        cb = CONTEXT_AMD64_CB,
    )
}

fn emit_cookie_support() -> String {
    format!(
        r#"static const uint64_t host_pointer_cookie = 0x{cookie:x}ull;
static uint32_t host_error_mode;
static uint64_t host_set_error_mode(uint32_t mode) {{
  uint32_t prev = host_error_mode;
  host_error_mode = mode;
  return prev;
}}
"#,
        cookie = POINTER_COOKIE,
    )
}

fn emit_timer_queue_support() -> String {
    format!(
        r#"static uint64_t host_timer_queue_handles[{qcap}];
static int host_timer_queue_n;
static uint64_t host_timer_handles[{tcap}];
static int host_timer_n;
static uint64_t host_create_timer_queue(void) {{
  host_io_error = 0;
  if (host_timer_queue_n >= {qcap}) {{ host_io_error = {oom}; return 0; }}
  uint64_t handle = {qbase}ull + (uint64_t)host_timer_queue_n;
  host_timer_queue_handles[host_timer_queue_n++] = handle;
  return handle;
}}
static uint64_t host_create_timer_queue_timer(Guest* g) {{
  host_io_error = 0;
  uint64_t off;
  if (!host_range(g, g->gpr[1], 8, &off)) {{ host_io_error = {bad}; return 0; }}
  if (host_timer_n >= {tcap}) {{ host_io_error = {oom}; return 0; }}
  uint64_t handle = {tbase}ull + (uint64_t)host_timer_n;
  host_timer_handles[host_timer_n++] = handle;
  memcpy(g->mem + off, &handle, 8);
  return 1;
}}
static uint64_t host_logical_processor_information(Guest* g) {{
  host_io_error = 0;
  uint64_t lenoff;
  if (!host_range(g, g->gpr[2], 4, &lenoff)) {{ host_io_error = {bad}; return 0; }}
  uint32_t len;
  memcpy(&len, g->mem + lenoff, 4);
  uint64_t bufoff;
  if (!host_range(g, g->gpr[1], {cb}ull, &bufoff)) {{ host_io_error = {bad}; return 0; }}
  if ((uint64_t)len < {cb}ull) {{
    uint32_t need = {cb}u;
    memcpy(g->mem + lenoff, &need, 4);
    host_io_error = {short};
    return 0;
  }}
  memset(g->mem + bufoff, 0, {cb}u);
  uint64_t mask = {mask}ull;
  memcpy(g->mem + bufoff, &mask, 8);
  uint32_t done = {cb}u;
  memcpy(g->mem + lenoff, &done, 4);
  return 1;
}}
static uint64_t host_initialize_slist_head(Guest* g) {{
  host_io_error = 0;
  uint64_t off;
  if (!host_range(g, g->gpr[1], {slist}ull, &off)) {{ host_io_error = {bad}; return 0; }}
  memset(g->mem + off, 0, {slist}u);
  return 0;
}}
"#,
        qcap = TIMER_QUEUE_CAP,
        tcap = TIMER_CAP,
        oom = ERROR_NOT_ENOUGH_MEMORY,
        bad = ERROR_INVALID_PARAMETER,
        short = ERROR_INSUFFICIENT_BUFFER,
        qbase = TIMER_QUEUE_HANDLE_BASE,
        tbase = TIMER_HANDLE_BASE,
        cb = SYSTEM_LPI_CB,
        mask = SYSTEM_LPI_PROCESSOR_MASK,
        slist = SLIST_HEADER_CB,
    )
}

fn emit_proc_info_support() -> String {
    format!(
        r#"static uint64_t host_timer_change_queue[{ccap}];
static uint64_t host_timer_change_timer[{ccap}];
static uint32_t host_timer_change_due[{ccap}];
static uint32_t host_timer_change_period[{ccap}];
static int host_timer_change_n;
static uint64_t host_processor_feature(uint32_t feature) {{
  host_io_error = 0;
  switch (feature) {{
    case {pf_cx8}u:
    case {pf_sse}u:
    case {pf_rdtsc}u:
    case {pf_sse2}u:
    case {pf_nx}u:
    case {pf_sse3}u:
    case {pf_cx16}u:
    case {pf_xsave}u:
    case {pf_fastfail}u:
      return 1;
    default:
      return 0;
  }}
}}
static uint64_t host_change_timer_queue_timer(Guest* g) {{
  host_io_error = 0;
  uint64_t queue = g->gpr[1];
  uint64_t timer = g->gpr[2];
  if (queue < {qbase}ull || queue >= {qend}ull || timer < {tbase}ull || timer >= {tend}ull) {{
    host_io_error = {bad_handle};
    return 0;
  }}
  if (host_timer_change_n >= {ccap}) {{ host_io_error = {oom}; return 0; }}
  int i = host_timer_change_n++;
  host_timer_change_queue[i] = queue;
  host_timer_change_timer[i] = timer;
  host_timer_change_due[i] = (uint32_t)g->gpr[8];
  host_timer_change_period[i] = (uint32_t)g->gpr[9];
  return 1;
}}
static uint64_t host_native_system_info(Guest* g) {{
  host_io_error = 0;
  uint64_t off;
  if (!host_range(g, g->gpr[1], {scb}ull, &off)) {{ host_io_error = {bad}; return 0; }}
  memset(g->mem + off, 0, {scb}u);
  uint16_t arch = {arch}u;
  memcpy(g->mem + off, &arch, 2);
  uint32_t page = {page}u;
  memcpy(g->mem + off + 4, &page, 4);
  uint64_t minimum = {min}ull;
  memcpy(g->mem + off + 8, &minimum, 8);
  uint64_t maximum = {max}ull;
  memcpy(g->mem + off + 16, &maximum, 8);
  uint64_t mask = {mask}ull;
  memcpy(g->mem + off + 24, &mask, 8);
  uint32_t procs = {procs}u;
  memcpy(g->mem + off + 32, &procs, 4);
  uint32_t ptype = {ptype}u;
  memcpy(g->mem + off + 36, &ptype, 4);
  uint32_t gran = {gran}u;
  memcpy(g->mem + off + 40, &gran, 4);
  uint16_t level = {level}u;
  memcpy(g->mem + off + 44, &level, 2);
  return 0;
}}
static uint64_t host_numa_highest_node(Guest* g) {{
  host_io_error = 0;
  uint64_t off;
  if (!host_range(g, g->gpr[1], 4, &off)) {{ host_io_error = {bad}; return 0; }}
  uint32_t node = {node}u;
  memcpy(g->mem + off, &node, 4);
  return 1;
}}
"#,
        ccap = TIMER_CHANGE_CAP,
        pf_cx8 = PF_COMPARE_EXCHANGE_DOUBLE,
        pf_sse = PF_XMMI_INSTRUCTIONS_AVAILABLE,
        pf_rdtsc = PF_RDTSC_INSTRUCTION_AVAILABLE,
        pf_sse2 = PF_XMMI64_INSTRUCTIONS_AVAILABLE,
        pf_nx = PF_NX_ENABLED,
        pf_sse3 = PF_SSE3_INSTRUCTIONS_AVAILABLE,
        pf_cx16 = PF_COMPARE_EXCHANGE128,
        pf_xsave = PF_XSAVE_ENABLED,
        pf_fastfail = PF_FASTFAIL_AVAILABLE,
        qbase = TIMER_QUEUE_HANDLE_BASE,
        qend = TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64,
        tbase = TIMER_HANDLE_BASE,
        tend = TIMER_HANDLE_BASE + TIMER_CAP as u64,
        bad_handle = ERROR_INVALID_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        oom = ERROR_NOT_ENOUGH_MEMORY,
        scb = SYSTEM_INFO_CB,
        arch = SYSTEM_INFO_ARCH,
        page = SYSTEM_INFO_PAGE_SIZE,
        min = SYSTEM_INFO_MIN_ADDR,
        max = SYSTEM_INFO_MAX_ADDR,
        mask = SYSTEM_INFO_PROCESSOR_MASK,
        procs = SYSTEM_INFO_PROCESSORS,
        ptype = SYSTEM_INFO_PROCESSOR_TYPE,
        gran = SYSTEM_INFO_GRANULARITY,
        level = SYSTEM_INFO_LEVEL,
        node = NUMA_HIGHEST_NODE,
    )
}

fn emit_wait_info_support() -> String {
    format!(
        r#"static uint64_t host_wait_handles[{wcap}];
static uint64_t host_wait_object[{wcap}];
static uint64_t host_wait_callback[{wcap}];
static uint64_t host_wait_context[{wcap}];
static uint32_t host_wait_timeout[{wcap}];
static uint32_t host_wait_flags[{wcap}];
static int host_wait_n;
static uint64_t host_wait_seq;
static uint64_t host_timer_delete_queue[{dcap}];
static uint64_t host_timer_delete_timer[{dcap}];
static uint64_t host_timer_delete_completion[{dcap}];
static int host_timer_delete_n;
static uint64_t host_register_wait(Guest* g) {{
  host_io_error = 0;
  uint64_t phoff;
  if (!host_range(g, g->gpr[1], 8, &phoff)) {{ host_io_error = {bad}; return 0; }}
  uint64_t object = g->gpr[2];
  uint64_t callback = g->gpr[8];
  if (object == 0) {{ host_io_error = {bad_handle}; return 0; }}
  if (callback == 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t timeout = 0, flags = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &timeout) || !host_read_u64(g, g->gpr[4] + 0x28ull, &flags)) {{
    host_io_error = {bad};
    return 0;
  }}
  if (host_wait_n >= {wcap}) {{ host_io_error = {oom}; return 0; }}
  uint64_t handle = {wbase}ull + host_wait_seq++;
  int i = host_wait_n++;
  host_wait_handles[i] = handle;
  host_wait_object[i] = object;
  host_wait_callback[i] = callback;
  host_wait_context[i] = g->gpr[9];
  host_wait_timeout[i] = (uint32_t)timeout;
  host_wait_flags[i] = (uint32_t)flags;
  memcpy(g->mem + phoff, &handle, 8);
  return 1;
}}
static uint64_t host_unregister_wait(Guest* g) {{
  host_io_error = 0;
  uint64_t handle = g->gpr[1];
  for (int i = 0; i < host_wait_n; i++) {{
    if (host_wait_handles[i] == handle) {{
      int last = --host_wait_n;
      host_wait_handles[i] = host_wait_handles[last];
      host_wait_object[i] = host_wait_object[last];
      host_wait_callback[i] = host_wait_callback[last];
      host_wait_context[i] = host_wait_context[last];
      host_wait_timeout[i] = host_wait_timeout[last];
      host_wait_flags[i] = host_wait_flags[last];
      return 1;
    }}
  }}
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_delete_timer_queue_timer(Guest* g) {{
  host_io_error = 0;
  uint64_t queue = g->gpr[1];
  uint64_t timer = g->gpr[2];
  if (queue < {qbase}ull || queue >= {qend}ull || timer < {tbase}ull || timer >= {tend}ull) {{
    host_io_error = {bad_handle};
    return 0;
  }}
  if (host_timer_delete_n >= {dcap}) {{ host_io_error = {oom}; return 0; }}
  int i = host_timer_delete_n++;
  host_timer_delete_queue[i] = queue;
  host_timer_delete_timer[i] = timer;
  host_timer_delete_completion[i] = g->gpr[8];
  return 1;
}}
static uint64_t host_version_ex_w(Guest* g) {{
  host_io_error = 0;
  uint32_t len = 0;
  if (!host_read_u32(g, g->gpr[1], &len)) {{ host_io_error = {bad}; return 0; }}
  uint64_t size = 0;
  if (len == {wcb}u) size = {wcb}ull;
  else if (len == {excb}u) size = {excb}ull;
  else {{ host_io_error = {bad}; return 0; }}
  uint64_t off;
  if (!host_range(g, g->gpr[1], size, &off)) {{ host_io_error = {bad}; return 0; }}
  uint32_t major = {major}u, minor = {minor}u, build = {build}u, platform = {platform}u;
  memcpy(g->mem + off + 4, &major, 4);
  memcpy(g->mem + off + 8, &minor, 4);
  memcpy(g->mem + off + 12, &build, 4);
  memcpy(g->mem + off + 16, &platform, 4);
  memset(g->mem + off + 20, 0, 256);
  if (size == {excb}ull) {{
    uint16_t zero = 0;
    memcpy(g->mem + off + 276, &zero, 2);
    memcpy(g->mem + off + 278, &zero, 2);
    memcpy(g->mem + off + 280, &zero, 2);
    g->mem[off + 282] = {product};
    g->mem[off + 283] = 0;
  }}
  return 1;
}}
"#,
        wcap = WAIT_CAP,
        dcap = TIMER_DELETE_CAP,
        bad = ERROR_INVALID_PARAMETER,
        bad_handle = ERROR_INVALID_HANDLE,
        oom = ERROR_NOT_ENOUGH_MEMORY,
        wbase = WAIT_HANDLE_BASE,
        qbase = TIMER_QUEUE_HANDLE_BASE,
        qend = TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64,
        tbase = TIMER_HANDLE_BASE,
        tend = TIMER_HANDLE_BASE + TIMER_CAP as u64,
        wcb = VERSION_W_CB,
        excb = VERSION_EX_W_CB,
        major = VERSION_MAJOR,
        minor = VERSION_MINOR,
        build = VERSION_BUILD,
        platform = VERSION_PLATFORM,
        product = VERSION_PRODUCT_TYPE,
    )
}

fn emit_slist_support() -> String {
    format!(
        r#"static uint64_t host_slist_pop(Guest* g) {{
  host_io_error = 0;
  uint64_t hoff;
  if (!host_range(g, g->gpr[1], {slist}ull, &hoff)) {{ host_io_error = {bad}; return 0; }}
  uint16_t depth = 0;
  memcpy(&depth, g->mem + hoff, 2);
  uint64_t packed = 0;
  memcpy(&packed, g->mem + hoff + 8, 8);
  uint64_t head = packed >> 4;
  if (head == 0) return 0;
  uint64_t eoff;
  if (!host_range(g, head, {entry}ull, &eoff)) {{ host_io_error = {bad}; return 0; }}
  uint64_t next = 0;
  memcpy(&next, g->mem + eoff, 8);
  uint16_t newdepth = depth > 0 ? (uint16_t)(depth - 1) : 0;
  uint64_t dq = (uint64_t)newdepth;
  memcpy(g->mem + hoff, &dq, 8);
  uint64_t packed_next = next << 4;
  memcpy(g->mem + hoff + 8, &packed_next, 8);
  return head;
}}
static uint64_t host_slist_push(Guest* g) {{
  host_io_error = 0;
  uint64_t hoff;
  uint64_t eoff;
  if (!host_range(g, g->gpr[1], {slist}ull, &hoff)) {{ host_io_error = {bad}; return 0; }}
  if (!host_range(g, g->gpr[2], {entry}ull, &eoff)) {{ host_io_error = {bad}; return 0; }}
  uint16_t depth = 0;
  memcpy(&depth, g->mem + hoff, 2);
  uint64_t packed = 0;
  memcpy(&packed, g->mem + hoff + 8, 8);
  uint64_t old_head = packed >> 4;
  memcpy(g->mem + eoff, &old_head, 8);
  uint16_t newdepth = (uint16_t)(depth + 1);
  uint64_t dq = (uint64_t)newdepth;
  memcpy(g->mem + hoff, &dq, 8);
  uint64_t entry = g->gpr[2];
  uint64_t packed_entry = entry << 4;
  memcpy(g->mem + hoff + 8, &packed_entry, 8);
  return old_head;
}}
static uint64_t host_slist_flush(Guest* g) {{
  host_io_error = 0;
  uint64_t hoff;
  if (!host_range(g, g->gpr[1], {slist}ull, &hoff)) {{ host_io_error = {bad}; return 0; }}
  uint64_t packed = 0;
  memcpy(&packed, g->mem + hoff + 8, 8);
  uint64_t head = packed >> 4;
  memset(g->mem + hoff, 0, {slist});
  return head;
}}
static uint64_t host_slist_depth(Guest* g) {{
  host_io_error = 0;
  uint64_t hoff;
  if (!host_range(g, g->gpr[1], {slist}ull, &hoff)) {{ host_io_error = {bad}; return 0; }}
  uint16_t depth = 0;
  memcpy(&depth, g->mem + hoff, 2);
  return depth;
}}
"#,
        slist = SLIST_HEADER_CB,
        entry = SLIST_ENTRY_CB,
        bad = ERROR_INVALID_PARAMETER,
    )
}

fn emit_cleanup_support() -> String {
    format!(
        r#"static uint64_t host_apc_thread[{acap}];
static uint64_t host_apc_callback[{acap}];
static uint64_t host_apc_data[{acap}];
static int host_apc_n;
static uint64_t host_unregister_wait_ex(Guest* g) {{
  host_io_error = 0;
  uint64_t handle = g->gpr[1];
  int found = -1;
  for (int i = 0; i < host_wait_n; i++) {{
    if (host_wait_handles[i] == handle) {{ found = i; break; }}
  }}
  if (found < 0) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t completion = g->gpr[2];
  if (completion != 0 && completion != {invalid}ull) {{
    int slot = host_event_slot(completion);
    if (slot < 0) {{ host_io_error = {bad_handle}; return 0; }}
    host_event_on[slot] = 1;
  }}
  int last = --host_wait_n;
  host_wait_handles[found] = host_wait_handles[last];
  host_wait_object[found] = host_wait_object[last];
  host_wait_callback[found] = host_wait_callback[last];
  host_wait_context[found] = host_wait_context[last];
  host_wait_timeout[found] = host_wait_timeout[last];
  host_wait_flags[found] = host_wait_flags[last];
  return 1;
}}
static uint64_t host_local_free(uint64_t handle) {{
  host_io_error = 0;
  if (handle == 0) return 0;
  host_io_error = {bad_handle};
  return handle;
}}
static uint64_t host_queue_user_apc(Guest* g) {{
  host_io_error = 0;
  uint64_t callback = g->gpr[1];
  uint64_t thread = g->gpr[2];
  if (callback == 0) {{ host_io_error = {bad}; return 0; }}
  if (thread != {current}ull) {{
    if (thread < {tbase}ull || thread >= {tend}ull) {{ host_io_error = {bad_handle}; return 0; }}
    uint64_t index = thread - {tbase}ull;
    if (index >= (uint64_t)host_thread_n) {{ host_io_error = {bad_handle}; return 0; }}
  }}
  if (host_apc_n >= {acap}) {{ host_io_error = {oom}; return 0; }}
  int i = host_apc_n++;
  host_apc_thread[i] = thread;
  host_apc_callback[i] = callback;
  host_apc_data[i] = g->gpr[8];
  return 1;
}}
"#,
        acap = APC_CAP,
        bad = ERROR_INVALID_PARAMETER,
        bad_handle = ERROR_INVALID_HANDLE,
        oom = ERROR_NOT_ENOUGH_MEMORY,
        invalid = INVALID_HANDLE,
        current = CURRENT_THREAD,
        tbase = THREAD_HANDLE_BASE,
        tend = THREAD_HANDLE_BASE + THREAD_CAP as u64,
    )
}

fn emit_ver_global_support() -> String {
    format!(
        r#"static int host_ver_compare(uint64_t actual, uint64_t wanted, uint64_t cond) {{
  switch (cond) {{
    case {equal}: return actual == wanted;
    case {greater}: return actual > wanted;
    case {greater_equal}: return actual >= wanted;
    case {less}: return actual < wanted;
    case {less_equal}: return actual <= wanted;
    default: return 0;
  }}
}}
static uint64_t host_ver_set_condition_mask(uint64_t mask, uint64_t type_mask, uint64_t condition) {{
  host_io_error = 0;
  uint32_t types = (uint32_t)type_mask;
  uint64_t cond = condition & 7ull;
  for (uint32_t i = 0; i < 8; i++) {{
    if ((types & (1u << i)) != 0) {{
      unsigned shift = 3u * i;
      mask = (mask & ~(7ull << shift)) | (cond << shift);
    }}
  }}
  return mask;
}}
static uint64_t host_verify_version_info_w(Guest* g) {{
  host_io_error = 0;
  uint64_t off;
  if (!host_range(g, g->gpr[1], {excb}ull, &off)) {{ host_io_error = {bad}; return 0; }}
  uint32_t size = 0;
  memcpy(&size, g->mem + off, 4);
  if ((uint64_t)size != {excb}ull) {{ host_io_error = {bad}; return 0; }}
  uint32_t type_mask = (uint32_t)g->gpr[2];
  if ((type_mask & ~0xFFu) != 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t condition_mask = g->gpr[8];
  for (uint32_t i = 0; i < 8; i++) {{
    if ((type_mask & (1u << i)) == 0) continue;
    uint64_t cond = (condition_mask >> (3u * i)) & 7ull;
    uint64_t wanted = 0;
    uint64_t actual = 0;
    if (i == 0) {{
      uint32_t v = 0; memcpy(&v, g->mem + off + 8, 4); wanted = v; actual = {minor};
    }} else if (i == 1) {{
      uint32_t v = 0; memcpy(&v, g->mem + off + 4, 4); wanted = v; actual = {major};
    }} else if (i == 2) {{
      uint32_t v = 0; memcpy(&v, g->mem + off + 12, 4); wanted = v; actual = {build};
    }} else if (i == 3) {{
      uint32_t v = 0; memcpy(&v, g->mem + off + 16, 4); wanted = v; actual = {platform};
    }} else if (i == 4) {{
      uint16_t v = 0; memcpy(&v, g->mem + off + 278, 2); wanted = v; actual = 0;
    }} else if (i == 5) {{
      uint16_t v = 0; memcpy(&v, g->mem + off + 276, 2); wanted = v; actual = 0;
    }} else if (i == 6) {{
      uint16_t v = 0; memcpy(&v, g->mem + off + 280, 2); wanted = v; actual = 0;
    }} else {{
      wanted = g->mem[off + 282]; actual = {product};
    }}
    int matched = 0;
    if (i == 6) {{
      if (cond != {and_c} && cond != {or_c}) {{ host_io_error = {bad}; return 0; }}
      matched = cond == {and_c} ? ((actual & wanted) == wanted) : ((actual & wanted) != 0);
    }} else if (i == 7) {{
      if (cond != {equal}) {{ host_io_error = {bad}; return 0; }}
      matched = actual == wanted;
    }} else {{
      if (cond < {equal} || cond > {le}) {{ host_io_error = {bad}; return 0; }}
      matched = host_ver_compare(actual, wanted, cond);
    }}
    if (!matched) {{ host_io_error = {old}; return 0; }}
  }}
  return 1;
}}
static uint64_t host_global_handles[{gcap}];
static uint64_t host_global_ptrs[{gcap}];
static int host_global_n;
static uint64_t host_global_next = {gbase}ull;
static uint64_t host_global_alloc(uint64_t raw_flags, uint64_t size) {{
  host_io_error = 0;
  uint32_t flags = (uint32_t)raw_flags;
  if ((flags & ~{gflags}u) != 0 || size == 0) {{ host_io_error = {bad}; return 0; }}
  if (host_global_n >= {gcap}) {{ host_io_error = {oom}; return 0; }}
  if (size > {max_size}ull) {{ host_io_error = {oom}; return 0; }}
  uint64_t bytes = (size + {am1}ull) & ~{am1}ull;
  uint64_t ptr = host_global_next;
  if (ptr + bytes < ptr) {{ host_io_error = {oom}; return 0; }}
  int i = host_global_n++;
  uint64_t handle = ptr;
  if ((flags & {moveable}ull) != 0) handle = {hbase}ull + (uint64_t)i;
  host_global_handles[i] = handle;
  host_global_ptrs[i] = ptr;
  host_global_next = ptr + bytes;
  return handle;
}}
static uint64_t host_global_lock(uint64_t handle) {{
  host_io_error = 0;
  for (int i = 0; i < host_global_n; i++) {{
    if (host_global_handles[i] == handle) return host_global_ptrs[i];
  }}
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_global_unlock(uint64_t handle) {{
  host_io_error = 0;
  for (int i = 0; i < host_global_n; i++) {{
    if (host_global_handles[i] == handle) return 1;
  }}
  host_io_error = {bad_handle};
  return 0;
}}
static uint64_t host_local_handles[{lcap}];
static uint64_t host_local_ptrs[{lcap}];
static int host_local_n;
static uint64_t host_local_alloc(uint64_t raw_flags, uint64_t size) {{
  host_io_error = 0;
  uint32_t flags = (uint32_t)raw_flags;
  if ((flags & ~{lflags}u) != 0 || size == 0) {{ host_io_error = {bad}; return 0; }}
  if (host_local_n >= {lcap}) {{ host_io_error = {oom}; return 0; }}
  if (size > {max_size}ull) {{ host_io_error = {oom}; return 0; }}
  uint64_t bytes = (size + {am1}ull) & ~{am1}ull;
  uint64_t ptr = host_global_next;
  if (ptr + bytes < ptr) {{ host_io_error = {oom}; return 0; }}
  int i = host_local_n++;
  uint64_t handle = ptr;
  if ((flags & {fixed}ull) == 0) handle = {lbase}ull + (uint64_t)i;
  host_local_handles[i] = handle;
  host_local_ptrs[i] = ptr;
  host_global_next = ptr + bytes;
  return handle;
}}
static uint64_t host_affinity_mask = {sys_mask}ull;
static uint64_t host_get_process_affinity_mask(Guest* g) {{
  host_io_error = 0;
  if (g->gpr[1] != {current}ull) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t soff = 0, poff = 0;
  if (!host_range(g, g->gpr[2], 8, &soff) || !host_range(g, g->gpr[8], 8, &poff)) {{
    host_io_error = {bad};
    return 0;
  }}
  uint64_t system = {sys_mask}ull;
  uint64_t process = host_affinity_mask;
  memcpy(g->mem + soff, &system, 8);
  memcpy(g->mem + poff, &process, 8);
  return 1;
}}
static uint64_t host_set_process_affinity_mask(Guest* g) {{
  host_io_error = 0;
  if (g->gpr[1] != {current}ull) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t mask = g->gpr[2];
  if (mask == 0 || (mask & ~{sys_mask}ull) != 0) {{ host_io_error = {bad}; return 0; }}
  host_affinity_mask = mask;
  return 1;
}}
"#,
        equal = VER_EQUAL,
        greater = VER_GREATER,
        greater_equal = VER_GREATER_EQUAL,
        less = VER_LESS,
        less_equal = VER_LESS_EQUAL,
        and_c = VER_AND,
        or_c = VER_OR,
        le = VER_LESS_EQUAL,
        old = ERROR_OLD_WIN_VERSION,
        bad = ERROR_INVALID_PARAMETER,
        excb = VERSION_EX_W_CB,
        minor = VERSION_MINOR,
        major = VERSION_MAJOR,
        build = VERSION_BUILD,
        platform = VERSION_PLATFORM,
        product = VERSION_PRODUCT_TYPE,
        gcap = GLOBAL_CAP,
        gflags = GMEM_FLAGS,
        oom = ERROR_NOT_ENOUGH_MEMORY,
        max_size = u64::MAX - (GLOBAL_ALIGN - 1),
        am1 = GLOBAL_ALIGN - 1,
        moveable = GMEM_MOVEABLE,
        hbase = GLOBAL_HANDLE_BASE,
        gbase = GLOBAL_PTR_BASE,
        lcap = LOCAL_CAP,
        lflags = LMEM_FIXED | LMEM_ZEROINIT,
        fixed = LMEM_FIXED,
        lbase = LOCAL_ALLOC_BASE,
        current = CURRENT_PROCESS,
        sys_mask = SYSTEM_INFO_PROCESSOR_MASK,
        bad_handle = ERROR_INVALID_HANDLE,
    )
}

fn emit_fiber_support() -> String {
    format!(
        r#"static uint64_t host_deleted_fibers[{cap}];
static int host_deleted_fiber_n;
static int host_fiber_attached = 1;
static uint64_t host_delete_fiber(uint64_t fiber) {{
  host_io_error = 0;
  if (fiber == 0) {{ host_io_error = {bad}; return 0; }}
  for (int i = 0; i < host_deleted_fiber_n; ++i) {{
    if (host_deleted_fibers[i] == fiber) {{ host_io_error = {bad}; return 0; }}
  }}
  if (host_deleted_fiber_n >= {cap}) {{ host_io_error = {oom}; return 0; }}
  host_deleted_fibers[host_deleted_fiber_n++] = fiber;
  return 0;
}}
static uint64_t host_convert_fiber_to_thread(void) {{
  host_io_error = 0;
  if (!host_fiber_attached) {{ host_io_error = {bad}; return 0; }}
  host_fiber_attached = 0;
  return 1;
}}
"#,
        cap = FIBER_CAP,
        bad = ERROR_INVALID_PARAMETER,
        oom = ERROR_NOT_ENOUGH_MEMORY,
    )
}

fn emit_heap_info_support() -> String {
    format!(
        r#"static int host_heap_locks;
static int host_heap_walk_pos;
static uint64_t host_heap_size(uint64_t heap, uint32_t flags, uint64_t ptr) {{
  host_io_error = 0;
  if (heap != {heap}ull) {{ host_io_error = {bad_handle}; return ~0ull; }}
  if (flags != 0) {{ host_io_error = {bad}; return ~0ull; }}
  int i = host_heap_find(ptr);
  if (i < 0) {{ host_io_error = {bad}; return ~0ull; }}
  return host_heap_blocks[i].size;
}}
static uint64_t host_heap_query(Guest* g) {{
  host_io_error = 0;
  if (g->gpr[1] != {heap}ull) {{ host_io_error = {bad_handle}; return 0; }}
  if ((uint32_t)g->gpr[2] != 0) {{ host_io_error = {bad}; return 0; }}
  uint64_t retlen = 0;
  if (!host_read_u64(g, g->gpr[4] + 0x20ull, &retlen)) {{ host_io_error = {bad}; return 0; }}
  int short_buf = g->gpr[8] == 0 || g->gpr[9] < 4ull;
  if (short_buf) {{
    if (retlen != 0 && !host_write_u64(g, retlen, 4)) {{ host_io_error = {bad}; return 0; }}
    host_io_error = {short_buf};
    return 0;
  }}
  uint64_t off = 0, ignore = 0;
  if (!host_range(g, g->gpr[8], 4, &off) || (retlen != 0 && !host_range(g, retlen, 8, &ignore))) {{
    host_io_error = {bad};
    return 0;
  }}
  uint32_t zero = 0;
  memcpy(g->mem + off, &zero, 4);
  if (retlen != 0 && !host_write_u64(g, retlen, 4)) {{ host_io_error = {bad}; return 0; }}
  return 1;
}}
static uint64_t host_heap_lock(uint64_t heap) {{
  host_io_error = 0;
  if (heap != {heap}ull) {{ host_io_error = {bad_handle}; return 0; }}
  host_heap_locks++;
  return 1;
}}
static uint64_t host_heap_walk(Guest* g) {{
  host_io_error = 0;
  if (g->gpr[1] != {heap}ull) {{ host_io_error = {bad_handle}; return 0; }}
  uint64_t off = 0;
  if (!host_range(g, g->gpr[2], {entry}ull, &off)) {{ host_io_error = {bad}; return 0; }}
  uint64_t data = 0;
  memcpy(&data, g->mem + off, 8);
  if (data == 0) host_heap_walk_pos = 0;
  for (int i = host_heap_walk_pos; i < host_heap_n; i++) {{
    if (!host_heap_blocks[i].live) continue;
    uint64_t ptr = host_heap_blocks[i].ptr;
    uint32_t cb = (uint32_t)host_heap_blocks[i].size;
    uint16_t flags = {busy};
    memset(g->mem + off, 0, {entry}u);
    memcpy(g->mem + off, &ptr, 8);
    memcpy(g->mem + off + 8, &cb, 4);
    memcpy(g->mem + off + 14, &flags, 2);
    host_heap_walk_pos = i + 1;
    return 1;
  }}
  host_io_error = {done};
  return 0;
}}
"#,
        heap = HEAP_HANDLE,
        bad = ERROR_INVALID_PARAMETER,
        bad_handle = ERROR_INVALID_HANDLE,
        short_buf = ERROR_INSUFFICIENT_BUFFER,
        entry = HEAP_ENTRY_CB,
        busy = PROCESS_HEAP_ENTRY_BUSY,
        done = ERROR_NO_MORE_ITEMS,
    )
}

fn encode_pointer(value: u64) -> u64 {
    value ^ POINTER_COOKIE
}

fn convert_case(to_wide: bool) -> String {
    format!(
        "      if (g->gpr[1] != 0 && g->gpr[1] != {CP_UTF8}ull) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      if (g->gpr[2] != 0) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      uint64_t dst = 0, capv = 0;\n      if (!host_read_u64(g, g->gpr[4] + 0x20ull, &dst) || !host_read_u64(g, g->gpr[4] + 0x28ull, &capv)) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      int n = host_convert(g, {to_wide}, g->gpr[8], (int)g->gpr[9], dst, (int)capv);\n      if (n == -2) {{ host_last_error = {ERROR_INSUFFICIENT_BUFFER}; g->gpr[0] = 0; break; }}\n      if (n < 0) {{ host_last_error = {ERROR_INVALID_PARAMETER}; g->gpr[0] = 0; break; }}\n      g->gpr[0] = (uint64_t)n;\n",
        to_wide = u8::from(to_wide)
    )
}

fn host_fn(dll: &str, symbol: &ImportSymbol) -> HostFn {
    let ImportSymbol::Name { name, .. } = symbol else {
        return HostFn::Unimplemented;
    };
    let stem = dll_stem(dll);
    match (stem.as_str(), name.as_str()) {
        ("kernel32" | "kernelbase", "SetLastError") => HostFn::SetLastError,
        ("kernel32" | "kernelbase", "GetLastError") => HostFn::GetLastError,
        ("kernel32" | "kernelbase", "GetTickCount64") => HostFn::GetTickCount64,
        ("kernel32" | "kernelbase", "GetTickCount") => HostFn::GetTickCount,
        ("kernel32" | "kernelbase", "QueryPerformanceFrequency") => HostFn::QueryPerformanceFrequency,
        ("kernel32" | "kernelbase", "QueryPerformanceCounter") => HostFn::QueryPerformanceCounter,
        ("kernel32" | "kernelbase", "VirtualAlloc") => HostFn::VirtualAlloc,
        ("kernel32" | "kernelbase", "VirtualFree") => HostFn::VirtualFree,
        ("kernel32" | "kernelbase", "VirtualProtect") => HostFn::VirtualProtect,
        ("kernel32" | "kernelbase", "GetModuleHandleA") => HostFn::GetModuleHandleA,
        ("kernel32" | "kernelbase", "GetModuleHandleW") => HostFn::GetModuleHandleW,
        ("kernel32" | "kernelbase", "LoadLibraryA") => HostFn::LoadLibraryA,
        ("kernel32" | "kernelbase", "LoadLibraryW") => HostFn::LoadLibraryW,
        ("kernel32" | "kernelbase", "GetProcAddress") => HostFn::GetProcAddress,
        ("kernel32" | "kernelbase", "GetProcessHeap") => HostFn::GetProcessHeap,
        ("kernel32" | "kernelbase", "HeapAlloc") => HostFn::HeapAlloc,
        ("kernel32" | "kernelbase", "HeapFree") => HostFn::HeapFree,
        ("kernel32" | "kernelbase", "HeapReAlloc") => HostFn::HeapReAlloc,
        ("kernel32" | "kernelbase", "TlsAlloc") => HostFn::TlsAlloc,
        ("kernel32" | "kernelbase", "TlsGetValue") => HostFn::TlsGetValue,
        ("kernel32" | "kernelbase", "TlsSetValue") => HostFn::TlsSetValue,
        ("kernel32" | "kernelbase", "TlsFree") => HostFn::TlsFree,
        ("kernel32" | "kernelbase", "InitializeCriticalSection") => HostFn::InitializeCriticalSection,
        ("kernel32" | "kernelbase", "EnterCriticalSection") => HostFn::EnterCriticalSection,
        ("kernel32" | "kernelbase", "LeaveCriticalSection") => HostFn::LeaveCriticalSection,
        ("kernel32" | "kernelbase", "DeleteCriticalSection") => HostFn::DeleteCriticalSection,
        ("kernel32" | "kernelbase", "GetCommandLineW") => HostFn::GetCommandLineW,
        ("kernel32" | "kernelbase", "GetStartupInfoW") => HostFn::GetStartupInfoW,
        ("kernel32" | "kernelbase", "MultiByteToWideChar") => HostFn::MultiByteToWideChar,
        ("kernel32" | "kernelbase", "WideCharToMultiByte") => HostFn::WideCharToMultiByte,
        ("kernel32" | "kernelbase", "CreateFileW") => HostFn::CreateFileW,
        ("kernel32" | "kernelbase", "ReadFile") => HostFn::ReadFile,
        ("kernel32" | "kernelbase", "CloseHandle") => HostFn::CloseHandle,
        ("kernel32" | "kernelbase", "GetFileAttributesW") => HostFn::GetFileAttributesW,
        ("kernel32" | "kernelbase", "GetModuleFileNameW") => HostFn::GetModuleFileNameW,
        ("kernel32" | "kernelbase", "GetFileSizeEx") => HostFn::GetFileSizeEx,
        ("kernel32" | "kernelbase", "SetFilePointer") => HostFn::SetFilePointer,
        ("kernel32" | "kernelbase", "FindFirstFileW") => HostFn::FindFirstFileW,
        ("kernel32" | "kernelbase", "FindNextFileW") => HostFn::FindNextFileW,
        ("kernel32" | "kernelbase", "FindClose") => HostFn::FindClose,
        ("kernel32" | "kernelbase", "GetCurrentDirectoryW") => HostFn::GetCurrentDirectoryW,
        ("kernel32" | "kernelbase", "SetCurrentDirectoryW") => HostFn::SetCurrentDirectoryW,
        ("kernel32" | "kernelbase", "GetFullPathNameW") => HostFn::GetFullPathNameW,
        ("kernel32" | "kernelbase", "GetCurrentProcessId") => HostFn::GetCurrentProcessId,
        ("kernel32" | "kernelbase", "GetCurrentThreadId") => HostFn::GetCurrentThreadId,
        ("kernel32" | "kernelbase", "GetSystemTimeAsFileTime") => HostFn::GetSystemTimeAsFileTime,
        ("kernel32" | "kernelbase", "Sleep") => HostFn::Sleep,
        ("kernel32" | "kernelbase", "CreateEventW") => HostFn::CreateEventW,
        ("kernel32" | "kernelbase", "SetEvent") => HostFn::SetEvent,
        ("kernel32" | "kernelbase", "ResetEvent") => HostFn::ResetEvent,
        ("kernel32" | "kernelbase", "WaitForSingleObject") => HostFn::WaitForSingleObject,
        ("kernel32" | "kernelbase", "GetEnvironmentVariableW") => HostFn::GetEnvironmentVariableW,
        ("kernel32" | "kernelbase", "SetEnvironmentVariableW") => HostFn::SetEnvironmentVariableW,
        ("kernel32" | "kernelbase", "GetEnvironmentStringsW") => HostFn::GetEnvironmentStringsW,
        ("kernel32" | "kernelbase", "FreeEnvironmentStringsW") => HostFn::FreeEnvironmentStringsW,
        ("kernel32" | "kernelbase", "GetCurrentProcess") => HostFn::GetCurrentProcess,
        ("kernel32" | "kernelbase", "GetCurrentThread") => HostFn::GetCurrentThread,
        ("kernel32" | "kernelbase", "WriteFile") => HostFn::WriteFile,
        ("kernel32" | "kernelbase", "GetFileAttributesExW") => HostFn::GetFileAttributesExW,
        ("kernel32" | "kernelbase", "GetFileType") => HostFn::GetFileType,
        ("kernel32" | "kernelbase", "GetTempPathW") => HostFn::GetTempPathW,
        ("kernel32" | "kernelbase", "GetLocalTime") => HostFn::GetLocalTime,
        ("kernel32" | "kernelbase", "FileTimeToSystemTime") => HostFn::FileTimeToSystemTime,
        ("kernel32" | "kernelbase", "SystemTimeToFileTime") => HostFn::SystemTimeToFileTime,
        ("kernel32" | "kernelbase", "VirtualQuery") => HostFn::VirtualQuery,
        ("kernel32" | "kernelbase", "GetACP") => HostFn::GetACP,
        ("kernel32" | "kernelbase", "GetOEMCP") => HostFn::GetOEMCP,
        ("kernel32" | "kernelbase", "IsValidCodePage") => HostFn::IsValidCodePage,
        ("kernel32" | "kernelbase", "GetStdHandle") => HostFn::GetStdHandle,
        ("kernel32" | "kernelbase", "GetConsoleMode") => HostFn::GetConsoleMode,
        ("kernel32" | "kernelbase", "SetConsoleMode") => HostFn::SetConsoleMode,
        ("kernel32" | "kernelbase", "CreateDirectoryW") => HostFn::CreateDirectoryW,
        ("kernel32" | "kernelbase", "RemoveDirectoryW") => HostFn::RemoveDirectoryW,
        ("kernel32" | "kernelbase", "DeleteFileW") => HostFn::DeleteFileW,
        ("kernel32" | "kernelbase", "CopyFileW") => HostFn::CopyFileW,
        ("kernel32" | "kernelbase", "MoveFileW") => HostFn::MoveFileW,
        ("kernel32" | "kernelbase", "MoveFileExW") => HostFn::MoveFileExW,
        ("kernel32" | "kernelbase", "SetEndOfFile") => HostFn::SetEndOfFile,
        ("kernel32" | "kernelbase", "FlushFileBuffers") => HostFn::FlushFileBuffers,
        ("kernel32" | "kernelbase", "GetFileInformationByHandle") => HostFn::GetFileInformationByHandle,
        ("kernel32" | "kernelbase", "SetFilePointerEx") => HostFn::SetFilePointerEx,
        ("kernel32" | "kernelbase", "FindFirstFileExW") => HostFn::FindFirstFileExW,
        ("kernel32" | "kernelbase", "GetTempFileNameW") => HostFn::GetTempFileNameW,
        ("kernel32" | "kernelbase", "GetConsoleCP") => HostFn::GetConsoleCP,
        ("kernel32" | "kernelbase", "SetStdHandle") => HostFn::SetStdHandle,
        ("kernel32" | "kernelbase", "ReadConsoleW") => HostFn::ReadConsoleW,
        ("kernel32" | "kernelbase", "WriteConsoleW") => HostFn::WriteConsoleW,
        ("kernel32" | "kernelbase", "GetCPInfo") => HostFn::GetCPInfo,
        ("kernel32" | "kernelbase", "GetStringTypeW") => HostFn::GetStringTypeW,
        ("kernel32" | "kernelbase", "CompareStringW") => HostFn::CompareStringW,
        ("kernel32" | "kernelbase", "TryEnterCriticalSection") => HostFn::TryEnterCriticalSection,
        ("kernel32" | "kernelbase", "CreateThread") => HostFn::CreateThread,
        ("kernel32" | "kernelbase", "GetModuleHandleExW") => HostFn::GetModuleHandleExW,
        ("kernel32" | "kernelbase", "ReadConsoleA") => HostFn::ReadConsoleA,
        ("kernel32" | "kernelbase", "SetConsoleCtrlHandler") => HostFn::SetConsoleCtrlHandler,
        ("kernel32" | "kernelbase", "CreatePipe") => HostFn::CreatePipe,
        ("kernel32" | "kernelbase", "PeekNamedPipe") => HostFn::PeekNamedPipe,
        ("kernel32" | "kernelbase", "GetDriveTypeW") => HostFn::GetDriveTypeW,
        ("kernel32" | "kernelbase", "GetDiskFreeSpaceExW") => HostFn::GetDiskFreeSpaceExW,
        ("kernel32" | "kernelbase", "GetDiskFreeSpaceW") => HostFn::GetDiskFreeSpaceW,
        ("kernel32" | "kernelbase", "CancelIo") => HostFn::CancelIo,
        ("kernel32" | "kernelbase", "GetOverlappedResult") => HostFn::GetOverlappedResult,
        ("kernel32" | "kernelbase", "DuplicateHandle") => HostFn::DuplicateHandle,
        ("kernel32" | "kernelbase", "SetHandleInformation") => HostFn::SetHandleInformation,
        ("kernel32" | "kernelbase", "IsValidLocale") => HostFn::IsValidLocale,
        ("kernel32" | "kernelbase", "GetLocaleInfoW") => HostFn::GetLocaleInfoW,
        ("kernel32" | "kernelbase", "LCMapStringW") => HostFn::LCMapStringW,
        ("kernel32" | "kernelbase", "GetUserDefaultLCID") => HostFn::GetUserDefaultLCID,
        ("kernel32" | "kernelbase", "GetUserDefaultLangID") => HostFn::GetUserDefaultLangID,
        ("kernel32" | "kernelbase", "GetSystemDefaultLCID") => HostFn::GetSystemDefaultLCID,
        ("kernel32" | "kernelbase", "GetSystemDefaultLangID") => HostFn::GetSystemDefaultLangID,
        ("kernel32" | "kernelbase", "EnumSystemLocalesW") => HostFn::EnumSystemLocalesW,
        ("kernel32" | "kernelbase", "GetDateFormatW") => HostFn::GetDateFormatW,
        ("kernel32" | "kernelbase", "GetTimeFormatW") => HostFn::GetTimeFormatW,
        ("kernel32" | "kernelbase", "GetComputerNameW") => HostFn::GetComputerNameW,
        ("kernel32" | "kernelbase", "GetSystemDirectoryW") => HostFn::GetSystemDirectoryW,
        ("kernel32" | "kernelbase", "FormatMessageA") => HostFn::FormatMessageA,
        ("kernel32" | "kernelbase", "FormatMessageW") => HostFn::FormatMessageW,
        ("kernel32" | "kernelbase", "OutputDebugStringA") => HostFn::OutputDebugStringA,
        ("kernel32" | "kernelbase", "OutputDebugStringW") => HostFn::OutputDebugStringW,
        ("kernel32" | "kernelbase", "FileTimeToLocalFileTime") => HostFn::FileTimeToLocalFileTime,
        ("kernel32" | "kernelbase", "LocalFileTimeToFileTime") => HostFn::LocalFileTimeToFileTime,
        ("kernel32" | "kernelbase", "GetTimeZoneInformation") => HostFn::GetTimeZoneInformation,
        ("kernel32" | "kernelbase", "SystemTimeToTzSpecificLocalTime") => HostFn::SystemTimeToTzSpecificLocalTime,
        ("kernel32" | "kernelbase", "RaiseException") => HostFn::RaiseException,
        ("kernel32" | "kernelbase", "SetUnhandledExceptionFilter") => HostFn::SetUnhandledExceptionFilter,
        ("kernel32" | "kernelbase", "UnhandledExceptionFilter") => HostFn::UnhandledExceptionFilter,
        ("kernel32" | "kernelbase", "AddVectoredExceptionHandler") => HostFn::AddVectoredExceptionHandler,
        ("kernel32" | "kernelbase", "RemoveVectoredExceptionHandler") => HostFn::RemoveVectoredExceptionHandler,
        ("kernel32" | "kernelbase", "RtlCaptureContext") => HostFn::RtlCaptureContext,
        ("kernel32" | "kernelbase", "RtlLookupFunctionEntry") => HostFn::RtlLookupFunctionEntry,
        ("kernel32" | "kernelbase", "RtlPcToFileHeader") => HostFn::RtlPcToFileHeader,
        ("kernel32" | "kernelbase", "RtlVirtualUnwind") => HostFn::RtlVirtualUnwind,
        ("kernel32" | "kernelbase", "RtlUnwindEx") => HostFn::RtlUnwindEx,
        ("kernel32" | "kernelbase", "EncodePointer") => HostFn::EncodePointer,
        ("kernel32" | "kernelbase", "DecodePointer") => HostFn::DecodePointer,
        ("kernel32" | "kernelbase", "IsDebuggerPresent") => HostFn::IsDebuggerPresent,
        ("kernel32" | "kernelbase", "SetErrorMode") => HostFn::SetErrorMode,
        ("kernel32" | "kernelbase", "CreateTimerQueueTimer") => HostFn::CreateTimerQueueTimer,
        ("kernel32" | "kernelbase", "GetLogicalProcessorInformation") => HostFn::GetLogicalProcessorInformation,
        ("kernel32" | "kernelbase", "CreateTimerQueue") => HostFn::CreateTimerQueue,
        ("kernel32" | "kernelbase", "InitializeSListHead") => HostFn::InitializeSListHead,
        ("kernel32" | "kernelbase", "IsProcessorFeaturePresent") => HostFn::IsProcessorFeaturePresent,
        ("kernel32" | "kernelbase", "ChangeTimerQueueTimer") => HostFn::ChangeTimerQueueTimer,
        ("kernel32" | "kernelbase", "GetNativeSystemInfo") => HostFn::GetNativeSystemInfo,
        ("kernel32" | "kernelbase", "GetNumaHighestNodeNumber") => HostFn::GetNumaHighestNodeNumber,
        ("kernel32" | "kernelbase", "RegisterWaitForSingleObject") => HostFn::RegisterWaitForSingleObject,
        ("kernel32" | "kernelbase", "DeleteTimerQueueTimer") => HostFn::DeleteTimerQueueTimer,
        ("kernel32" | "kernelbase", "UnregisterWait") => HostFn::UnregisterWait,
        ("kernel32" | "kernelbase", "GetVersionExW") => HostFn::GetVersionExW,
        ("kernel32" | "kernelbase", "InterlockedPopEntrySList") => HostFn::InterlockedPopEntrySList,
        ("kernel32" | "kernelbase", "InterlockedPushEntrySList") => HostFn::InterlockedPushEntrySList,
        ("kernel32" | "kernelbase", "InterlockedFlushSList") => HostFn::InterlockedFlushSList,
        ("kernel32" | "kernelbase", "QueryDepthSList") => HostFn::QueryDepthSList,
        ("kernel32" | "kernelbase", "UnregisterWaitEx") => HostFn::UnregisterWaitEx,
        ("kernel32" | "kernelbase", "LocalFree") => HostFn::LocalFree,
        ("kernel32" | "kernelbase", "GetSystemInfo") => HostFn::GetSystemInfo,
        ("kernel32" | "kernelbase", "QueueUserAPC") => HostFn::QueueUserAPC,
        ("kernel32" | "kernelbase", "VerSetConditionMask") => HostFn::VerSetConditionMask,
        ("kernel32" | "kernelbase", "VerifyVersionInfoW") => HostFn::VerifyVersionInfoW,
        ("kernel32" | "kernelbase", "GlobalAlloc") => HostFn::GlobalAlloc,
        ("kernel32" | "kernelbase", "GlobalLock") => HostFn::GlobalLock,
        ("kernel32" | "kernelbase", "GlobalUnlock") => HostFn::GlobalUnlock,
        ("kernel32" | "kernelbase", "LocalAlloc") => HostFn::LocalAlloc,
        ("kernel32" | "kernelbase", "GetProcessAffinityMask") => HostFn::GetProcessAffinityMask,
        ("kernel32" | "kernelbase", "SetProcessAffinityMask") => HostFn::SetProcessAffinityMask,
        ("kernel32" | "kernelbase", "DeleteFiber") => HostFn::DeleteFiber,
        ("kernel32" | "kernelbase", "ConvertFiberToThread") => HostFn::ConvertFiberToThread,
        ("kernel32" | "kernelbase", "HeapSize") => HostFn::HeapSize,
        ("kernel32" | "kernelbase", "HeapQueryInformation") => HostFn::HeapQueryInformation,
        ("kernel32" | "kernelbase", "HeapLock") => HostFn::HeapLock,
        ("kernel32" | "kernelbase", "HeapWalk") => HostFn::HeapWalk,
        ("user32", "RegisterClassExW") => HostFn::RegisterClassExW,
        ("user32", "CreateWindowExW") => HostFn::CreateWindowExW,
        ("user32", "PeekMessageW") => HostFn::PeekMessageW,
        ("user32", "ShowWindow") => HostFn::ShowWindow,
        ("user32", "GetMessageW") => HostFn::GetMessageW,
        ("user32", "DispatchMessageW") => HostFn::DispatchMessageW,
        ("user32", "DefWindowProcW") => HostFn::DefWindowProcW,
        ("steam_api64", "SteamAPI_Init") => HostFn::SteamAPIInit,
        ("steam_api64", "SteamAPI_RestartAppIfNecessary") => HostFn::SteamAPIRestartAppIfNecessary,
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

fn page_from_prot(prot: Prot) -> u32 {
    match (prot.read, prot.write, prot.execute) {
        (true, true, true) => 0x40,
        (true, true, false) => 0x04,
        (true, false, true) => 0x20,
        (true, false, false) => 0x02,
        _ => 0x01,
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

fn drive_root(text: &str) -> bool {
    let trimmed = text.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() == 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

fn heap_error(heap: u64) -> u32 {
    if heap == HEAP_HANDLE { ERROR_INVALID_PARAMETER } else { ERROR_INVALID_HANDLE }
}

fn guest_off(mem_base: u64, len: usize, va: u64, n: u64) -> Option<usize> {
    if n == 0 || va < mem_base {
        return None;
    }
    let off = (va - mem_base) as usize;
    let n = usize::try_from(n).ok()?;
    if off.checked_add(n)? > len {
        return None;
    }
    Some(off)
}

fn read_u32(mem_base: u64, mem: &[u8], va: u64) -> Option<u32> {
    let off = guest_off(mem_base, mem.len(), va, 4)?;
    Some(u32::from_le_bytes(mem[off..off + 4].try_into().ok()?))
}

fn read_u64(mem_base: u64, mem: &[u8], va: u64) -> Option<u64> {
    let off = guest_off(mem_base, mem.len(), va, 8)?;
    Some(u64::from_le_bytes(mem[off..off + 8].try_into().ok()?))
}

fn write_u32(mem_base: u64, mem: &mut [u8], va: u64, value: u32) -> Option<()> {
    let off = guest_off(mem_base, mem.len(), va, 4)?;
    mem[off..off + 4].copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn write_u16(mem_base: u64, mem: &mut [u8], va: u64, value: u16) -> Option<()> {
    let off = guest_off(mem_base, mem.len(), va, 2)?;
    mem[off..off + 2].copy_from_slice(&value.to_le_bytes());
    Some(())
}

fn write_u8(mem_base: u64, mem: &mut [u8], va: u64, value: u8) -> Option<()> {
    let off = guest_off(mem_base, mem.len(), va, 1)?;
    mem[off] = value;
    Some(())
}

fn zero_guest(mem_base: u64, mem: &mut [u8], va: u64, n: u64) -> bool {
    let Some(off) = guest_off(mem_base, mem.len(), va, n) else {
        return false;
    };
    mem[off..off + n as usize].fill(0);
    true
}

fn ctype1(unit: u16) -> u16 {
    let byte = unit as u8;
    let ch = byte as char;
    let mut flags = C1_DEFINED;
    if ch.is_ascii_uppercase() {
        flags |= C1_UPPER | C1_ALPHA;
    }
    if ch.is_ascii_lowercase() {
        flags |= C1_LOWER | C1_ALPHA;
    }
    if ch.is_ascii_digit() {
        flags |= C1_DIGIT;
    }
    if ch.is_ascii_hexdigit() {
        flags |= C1_XDIGIT;
    }
    if ch.is_ascii_whitespace() {
        flags |= C1_SPACE;
    }
    if byte == b' ' || byte == b'\t' {
        flags |= C1_BLANK;
    }
    if ch.is_ascii_control() {
        flags |= C1_CNTRL;
    }
    if ch.is_ascii_punctuation() {
        flags |= C1_PUNCT;
    }
    flags
}

fn fold_ascii(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) { unit + 0x20 } else { unit }
}

/// Reads `cch` UTF-16 units. `-1` stops at NUL and keeps at most [`NAME_CAP`] units.
fn read_chars(mem_base: u64, mem: &[u8], src: u64, cch: i32) -> Option<Vec<u16>> {
    if cch < -1 || cch > NAME_CAP as i32 {
        return None;
    }
    if cch == 0 {
        return Some(Vec::new());
    }
    if src == 0 {
        return None;
    }
    let mut out = Vec::new();
    if cch == -1 {
        for i in 0..NAME_CAP {
            let unit = read_u16(mem_base, mem, src + (i as u64) * 2)?;
            if unit == 0 {
                return Some(out);
            }
            if unit > 0x7F {
                return None;
            }
            out.push(unit);
        }
        return if read_u16(mem_base, mem, src + (NAME_CAP as u64) * 2)? == 0 { Some(out) } else { None };
    }
    for i in 0..cch as usize {
        let unit = read_u16(mem_base, mem, src + (i as u64) * 2)?;
        if unit > 0x7F {
            return None;
        }
        out.push(unit);
    }
    Some(out)
}

fn cp_info(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let page = args.rcx as u32;
    if page != 0 && u64::from(page) != CP_UTF8 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if !zero_guest(mem_base, mem, args.rdx, CPINFO_CB)
        || write_u32(mem_base, mem, args.rdx, 4).is_none()
        || write_u16(mem_base, mem, args.rdx + 4, u16::from(b'?')).is_none()
    {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn string_type(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if args.rcx as u32 != CT_CTYPE1 as u32 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(chars) = read_chars(mem_base, mem, args.rdx, args.r8 as i32) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let bytes = (chars.len() as u64).saturating_mul(2);
    if bytes != 0 && guest_off(mem_base, mem.len(), args.r9, bytes).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (i, unit) in chars.iter().enumerate() {
        if write_u16(mem_base, mem, args.r9 + (i as u64) * 2, ctype1(*unit)).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    1
}

fn compare_string(args: GuestArgs, mem_base: u64, mem: &[u8]) -> u64 {
    let locale = args.rcx as u32;
    if locale != 0 && u64::from(locale) != LOCALE_INVARIANT {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let flags = args.rdx as u32;
    if flags != 0 && u64::from(flags) != NORM_IGNORECASE {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(src2) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(cch2) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(left) = read_chars(mem_base, mem, args.r8, args.r9 as i32) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(right) = read_chars(mem_base, mem, src2, cch2 as i32) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let ignore = u64::from(flags) == NORM_IGNORECASE;
    let n = left.len().min(right.len());
    for i in 0..n {
        let a = if ignore { fold_ascii(left[i]) } else { left[i] };
        let b = if ignore { fold_ascii(right[i]) } else { right[i] };
        if a < b {
            return CSTR_LESS_THAN;
        }
        if a > b {
            return CSTR_GREATER_THAN;
        }
    }
    if left.len() < right.len() {
        return CSTR_LESS_THAN;
    }
    if left.len() > right.len() {
        return CSTR_GREATER_THAN;
    }
    CSTR_EQUAL
}

fn accepted_locale(locale: u32) -> bool {
    locale == 0 || u64::from(locale) == LOCALE_INVARIANT
}

fn is_valid_locale(locale: u64, flags: u64) -> u64 {
    let flags = flags as u32;
    let ok = accepted_locale(locale as u32) && (flags == LCID_INSTALLED || flags == LCID_SUPPORTED);
    u64::from(ok)
}

fn locale_text(kind: u32) -> Option<&'static str> {
    let extra = kind & 0xFFFF_0000;
    if extra != 0 && extra != LOCALE_NOUSEROVERRIDE {
        return None;
    }
    match kind & 0xFFFF {
        LOCALE_ILANGUAGE => Some("007F"),
        LOCALE_IDEFAULTCODEPAGE => Some("65001"),
        LOCALE_SISO639LANGNAME => Some("iv"),
        _ => None,
    }
}

fn map_case(flags: u32) -> Option<bool> {
    let body = flags & !LCMAP_LINGUISTIC_CASING;
    if body & !(LCMAP_LOWERCASE | LCMAP_UPPERCASE) != 0 {
        return None;
    }
    let lower = body & LCMAP_LOWERCASE != 0;
    let upper = body & LCMAP_UPPERCASE != 0;
    if lower == upper {
        return None;
    }
    Some(upper)
}

fn map_ascii(unit: u16, upper: bool) -> u16 {
    if upper {
        if (b'a' as u16..=b'z' as u16).contains(&unit) { unit - 0x20 } else { unit }
    } else {
        fold_ascii(unit)
    }
}

fn write_units(mem_base: u64, mem: &mut [u8], dest: u64, cch: i32, units: &[u16]) -> Result<u64, u32> {
    let need = units.len();
    if cch == 0 {
        return Ok(need as u64);
    }
    if cch < 0 || cch > NAME_CAP as i32 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if (cch as usize) < need || dest == 0 || guest_off(mem_base, mem.len(), dest, (need as u64) * 2).is_none() {
        return Err(if (cch as usize) < need { ERROR_INSUFFICIENT_BUFFER } else { ERROR_INVALID_PARAMETER });
    }
    for (i, unit) in units.iter().enumerate() {
        if write_u16(mem_base, mem, dest + (i as u64) * 2, *unit).is_none() {
            return Err(ERROR_INVALID_PARAMETER);
        }
    }
    Ok(need as u64)
}

fn locale_info(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if !accepted_locale(args.rcx as u32) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(text) = locale_text(args.rdx as u32) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    match write_units(mem_base, mem, args.r8, args.r9 as i32, &units) {
        Ok(n) => n,
        Err(err) => {
            teb::set_last_error(err);
            0
        }
    }
}

fn map_string(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if !accepted_locale(args.rcx as u32) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(upper) = map_case(args.rdx as u32) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let cch = args.r9 as i32;
    if cch == 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(chars) = read_chars(mem_base, mem, args.r8, cch) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(dest) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(cch_dest) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let mut units: Vec<u16> = chars.into_iter().map(|unit| map_ascii(unit, upper)).collect();
    if cch == -1 {
        units.push(0);
    }
    match write_units(mem_base, mem, dest, cch_dest as i32, &units) {
        Ok(n) => n,
        Err(err) => {
            teb::set_last_error(err);
            0
        }
    }
}

fn push_width(out: &mut Vec<u16>, value: u32, width: usize) {
    let text = format!("{value:0width$}");
    out.extend(text.bytes().map(u16::from));
}

fn push_ascii(out: &mut Vec<u16>, text: &str) {
    out.extend(text.bytes().map(u16::from));
}

/// Long date and year-month stay numeric. This subset has no weekday or month names.
fn date_units(fields: &clock::SystemTimeFields, flags: u32) -> Option<Vec<u16>> {
    let body = flags & !LOCALE_NOUSEROVERRIDE;
    let mask = DATE_SHORTDATE | DATE_LONGDATE | DATE_YEARMONTH;
    if body & !mask != 0 {
        return None;
    }
    let mut out = Vec::new();
    match body {
        0 | DATE_SHORTDATE => {
            push_width(&mut out, u32::from(fields.month), 2);
            push_ascii(&mut out, "/");
            push_width(&mut out, u32::from(fields.day), 2);
            push_ascii(&mut out, "/");
            push_width(&mut out, u32::from(fields.year), 4);
        }
        DATE_LONGDATE => {
            push_width(&mut out, u32::from(fields.year), 4);
            push_ascii(&mut out, "-");
            push_width(&mut out, u32::from(fields.month), 2);
            push_ascii(&mut out, "-");
            push_width(&mut out, u32::from(fields.day), 2);
        }
        DATE_YEARMONTH => {
            push_width(&mut out, u32::from(fields.year), 4);
            push_ascii(&mut out, "-");
            push_width(&mut out, u32::from(fields.month), 2);
        }
        _ => return None,
    }
    out.push(0);
    Some(out)
}

fn time_units(fields: &clock::SystemTimeFields, flags: u32) -> Option<Vec<u16>> {
    let body = flags & !LOCALE_NOUSEROVERRIDE;
    let mask = TIME_NOMINUTESORSECONDS | TIME_NOSECONDS | TIME_NOTIMEMARKER | TIME_FORCE24HOURFORMAT;
    if body & !mask != 0 {
        return None;
    }
    let mut out = Vec::new();
    push_width(&mut out, u32::from(fields.hour), 2);
    if body & TIME_NOMINUTESORSECONDS == 0 {
        push_ascii(&mut out, ":");
        push_width(&mut out, u32::from(fields.minute), 2);
        if body & TIME_NOSECONDS == 0 {
            push_ascii(&mut out, ":");
            push_width(&mut out, u32::from(fields.second), 2);
        }
    }
    out.push(0);
    Some(out)
}

fn enum_locales(callback: u64, flags: u64) -> u64 {
    let flags = flags as u32;
    if callback == 0 || (flags != LCID_INSTALLED && flags != LCID_SUPPORTED) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn format_stamp(args: GuestArgs, mem_base: u64, mem: &mut [u8], date: bool) -> u64 {
    if !accepted_locale(args.rcx as u32) || args.r9 != 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let probe = clock::SystemTimeFields {
        year: 2020,
        month: 1,
        day_of_week: 0,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
        milliseconds: 0,
    };
    let flags = args.rdx as u32;
    if (if date { date_units(&probe, flags) } else { time_units(&probe, flags) }).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let fields = if args.r8 == 0 {
        match clock::local_system_time() {
            Some(fields) => fields,
            None => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
    } else {
        match read_system_time(mem_base, mem, args.r8) {
            Some(fields) => fields,
            None => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
    };
    if clock::system_time_to_file_time(&fields).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(units) = (if date { date_units(&fields, flags) } else { time_units(&fields, flags) }) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(dest) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(cch) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    match write_units(mem_base, mem, dest, cch as i32, &units) {
        Ok(n) => n,
        Err(err) => {
            teb::set_last_error(err);
            0
        }
    }
}

fn write_wide(mem_base: u64, mem: &mut [u8], dest: u64, units: &[u16]) -> bool {
    guest_off(mem_base, mem.len(), dest, units.len() as u64 * 2).is_some()
        && units.iter().enumerate().all(|(index, unit)| write_u16(mem_base, mem, dest + index as u64 * 2, *unit).is_some())
}

fn computer_name(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let mut units: Vec<u16> = COMPUTER_NAME.encode_utf16().collect();
    let chars = units.len();
    units.push(0);
    let Some(size) = read_u32(mem_base, mem, args.rdx) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if (size as usize) < units.len() {
        if write_u32(mem_base, mem, args.rdx, units.len() as u32).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        teb::set_last_error(ERROR_BUFFER_OVERFLOW);
        return 0;
    }
    if args.rcx == 0 || !write_wide(mem_base, mem, args.rcx, &units) || write_u32(mem_base, mem, args.rdx, chars as u32).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn system_directory(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let mut units: Vec<u16> = SYSTEM_DIR.encode_utf16().collect();
    let chars = units.len() as u64;
    units.push(0);
    let size = args.rdx as u32;
    if (size as usize) < units.len() {
        return units.len() as u64;
    }
    if args.rcx == 0 || !write_wide(mem_base, mem, args.rcx, &units) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    chars
}

fn read_narrow(mem_base: u64, mem: &[u8], src: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let off = guest_off(mem_base, mem.len(), src + out.len() as u64, 1)?;
        let byte = mem[off];
        if byte == 0 {
            return Some(out);
        }
        if byte > 0x7F || out.len() == NAME_CAP {
            return None;
        }
        out.push(byte);
    }
}

/// Copies the caller string. `FORMAT_MESSAGE_FROM_STRING` is required, so there is no system message table.
fn format_message(args: GuestArgs, mem_base: u64, mem: &mut [u8], wide: bool) -> u64 {
    if args.rcx as u32 != FORMAT_MESSAGE_FLAGS || args.r9 as u32 != 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let units = if wide {
        match read_chars(mem_base, mem, args.rdx, -1) {
            Some(units) => units,
            None => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
    } else {
        match read_narrow(mem_base, mem, args.rdx) {
            Some(bytes) => bytes.into_iter().map(u16::from).collect(),
            None => {
                teb::set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
        }
    };
    let Some(dest) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(size) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if read_u64(mem_base, mem, args.rsp.wrapping_add(0x30)).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut stored = units;
    stored.push(0);
    if (size as usize) < stored.len() {
        teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let width = if wide { 2u64 } else { 1 };
    if dest == 0 || guest_off(mem_base, mem.len(), dest, stored.len() as u64 * width).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (index, unit) in stored.iter().enumerate() {
        let ok = if wide {
            write_u16(mem_base, mem, dest + index as u64 * 2, *unit).is_some()
        } else {
            write_u8(mem_base, mem, dest + index as u64, *unit as u8).is_some()
        };
        if !ok {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    (stored.len() - 1) as u64
}

fn copy_file_time(src: u64, dest: u64, mem_base: u64, mem: &mut [u8]) -> u64 {
    let Some(ticks) = read_u64(mem_base, mem, src) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if write_u64(mem_base, mem, dest, ticks).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn time_zone_info(mem_base: u64, mem: &mut [u8], dest: u64) -> u64 {
    if !zero_guest(mem_base, mem, dest, TZ_INFO_CB) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return TIME_ZONE_ID_INVALID;
    }
    TIME_ZONE_ID_UNKNOWN
}

/// Local time is UTC. A supplied zone is accepted only when both bias fields are zero.
fn local_time_from_zone(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if args.rcx != 0 {
        if guest_off(mem_base, mem.len(), args.rcx, TZ_INFO_CB).is_none() {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        let Some(bias) = read_u32(mem_base, mem, args.rcx) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        let Some(standard) = read_u32(mem_base, mem, args.rcx + TZ_STANDARD_BIAS) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        if bias as i32 != 0 || standard as i32 != 0 {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    let Some(fields) = read_system_time(mem_base, mem, args.rdx) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if clock::system_time_to_file_time(&fields).is_none() || !write_system_time(mem_base, mem, args.r8, &fields) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn image_base_for_pc(mem_base: u64, mem_len: usize, pc: u64) -> u64 {
    let end = mem_base.saturating_add(mem_len as u64);
    if pc >= mem_base && pc < end { mem_base } else { 0 }
}

/// Zeros an AMD64 `CONTEXT` and sets `ContextFlags` to `CONTEXT_AMD64`. No guest registers are captured.
fn capture_context(mem_base: u64, mem: &mut [u8], dest: u64) -> u64 {
    if !zero_guest(mem_base, mem, dest, CONTEXT_AMD64_CB) || write_u32(mem_base, mem, dest + CONTEXT_FLAGS_OFF, CONTEXT_AMD64).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    0
}

/// There is no `.xdata`. A PC inside the guest image stores that image base and still returns NULL.
fn lookup_function(mem_base: u64, mem: &mut [u8], pc: u64, image_base: u64, history: u64) -> u64 {
    if history != 0 && guest_off(mem_base, mem.len(), history, 8).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let base = image_base_for_pc(mem_base, mem.len(), pc);
    if image_base != 0 && write_u64(mem_base, mem, image_base, base).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    0
}

fn stack_slot(mem_base: u64, mem: &[u8], rsp: u64, disp: u64) -> Option<u64> {
    read_u64(mem_base, mem, rsp.wrapping_add(disp))
}

/// Returns no handler. Handler data and the establisher frame are cleared. The context is not changed.
fn virtual_unwind(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if args.rcx as u32 & !UNW_FLAG_MASK != 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(context) = stack_slot(mem_base, mem, args.rsp, 0x20) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(handler_data) = stack_slot(mem_base, mem, args.rsp, 0x28) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(frame) = stack_slot(mem_base, mem, args.rsp, 0x30) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(pointers) = stack_slot(mem_base, mem, args.rsp, 0x38) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if args.r9 != 0 && guest_off(mem_base, mem.len(), args.r9, 4).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if context != 0 && guest_off(mem_base, mem.len(), context, CONTEXT_AMD64_CB).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if pointers != 0 && guest_off(mem_base, mem.len(), pointers, 8).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if handler_data != 0 && guest_off(mem_base, mem.len(), handler_data, 8).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if frame != 0 && guest_off(mem_base, mem.len(), frame, 8).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if handler_data != 0 && write_u64(mem_base, mem, handler_data, 0).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if frame != 0 && write_u64(mem_base, mem, frame, 0).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    0
}

fn pc_to_file_header(mem_base: u64, mem: &mut [u8], pc: u64, base_ptr: u64) -> u64 {
    let base = image_base_for_pc(mem_base, mem.len(), pc);
    if write_u64(mem_base, mem, base_ptr, base).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    base
}

fn stack_u32(mem_base: u64, mem: &[u8], rsp: u64, disp: u64) -> Option<u32> {
    read_u64(mem_base, mem, rsp.wrapping_add(disp)).map(|value| value as u32)
}

fn crit_live(mem_base: u64, mem: &[u8], va: u64) -> bool {
    read_u32(mem_base, mem, va) == Some(1)
}

fn crit_init(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !zero_guest(mem_base, mem, va, CS_SIZE) || write_u32(mem_base, mem, va, 1).is_none() || write_u32(mem_base, mem, va + 8, 0xFFFF_FFFF).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn crit_enter(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !crit_live(mem_base, mem, va)
        || write_u32(mem_base, mem, va + 8, 0).is_none()
        || write_u32(mem_base, mem, va + 12, 1).is_none()
        || write_u64(mem_base, mem, va + 16, 1).is_none()
    {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn try_enter(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !crit_live(mem_base, mem, va) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(owner) = read_u64(mem_base, mem, va + 16) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if owner == 0 {
        return crit_enter(mem_base, mem, va);
    }
    if owner != 1 {
        return 0;
    }
    let Some(recursion) = read_u32(mem_base, mem, va + 12) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(next) = recursion.checked_add(1) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if write_u32(mem_base, mem, va + 12, next).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn module_handle_ex(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let flags = args.rcx as u32;
    if flags & !MODULE_EX_FLAGS != 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let handle = if flags & MODULE_EX_FROM_ADDRESS != 0 {
        if args.rdx >= mem_base && args.rdx.wrapping_sub(mem_base) < mem.len() as u64 {
            mem_base
        } else if args.rdx == MODULE_KERNEL32 {
            MODULE_KERNEL32
        } else if args.rdx == MODULE_KERNELBASE {
            MODULE_KERNELBASE
        } else {
            teb::set_last_error(ERROR_MOD_NOT_FOUND);
            return 0;
        }
    } else if args.rdx == 0 {
        mem_base
    } else {
        match read_wstr(mem_base, mem, args.rdx).as_deref().and_then(known_module) {
            Some(handle) => handle,
            None => {
                teb::set_last_error(ERROR_MOD_NOT_FOUND);
                return 0;
            }
        }
    };
    if write_u64(mem_base, mem, args.r8, handle).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn crit_leave(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !crit_live(mem_base, mem, va)
        || write_u32(mem_base, mem, va + 8, 0xFFFF_FFFF).is_none()
        || write_u32(mem_base, mem, va + 12, 0).is_none()
        || write_u64(mem_base, mem, va + 16, 0).is_none()
    {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn crit_delete(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !crit_live(mem_base, mem, va) || !zero_guest(mem_base, mem, va, CS_SIZE) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn command_line(mem_base: u64, mem: &[u8]) -> u64 {
    let bytes = utf16_z(CMDLINE_TEXT);
    let off = CMDLINE_RVA as usize;
    if mem.get(off..off + bytes.len()) != Some(bytes.as_slice()) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    mem_base.wrapping_add(CMDLINE_RVA as u64)
}

fn startup_info(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if guest_off(mem_base, mem.len(), va, STARTUPINFO_CB as u64).is_none() || read_u32(mem_base, mem, va) != Some(STARTUPINFO_CB) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if write_u32(mem_base, mem, va + 60, 0).is_none() || write_u16(mem_base, mem, va + 64, 1).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

enum ConvertErr {
    Short,
    Bad,
}

fn convert_narrow(args: GuestArgs, mem_base: u64, mem: &mut [u8], to_wide: bool) -> u64 {
    if (args.rcx != 0 && args.rcx != CP_UTF8) || args.rdx != 0 {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(dst) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x20)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(capv) = read_u64(mem_base, mem, args.rsp.wrapping_add(0x28)) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    match convert_bytes(mem_base, mem, to_wide, args.r8, args.r9 as i32, dst, capv as i32) {
        Ok(n) => n as u64,
        Err(ConvertErr::Short) => {
            teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
            0
        }
        Err(ConvertErr::Bad) => {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

fn convert_bytes(mem_base: u64, mem: &mut [u8], to_wide: bool, src: u64, mut count: i32, dst: u64, cap: i32) -> Result<i32, ConvertErr> {
    if count < 0 {
        count = 0;
        loop {
            if to_wide {
                let off = guest_off(mem_base, mem.len(), src.wrapping_add(count as u64), 1).ok_or(ConvertErr::Bad)?;
                count += 1;
                if mem[off] == 0 {
                    break;
                }
            } else {
                let off = guest_off(mem_base, mem.len(), src.wrapping_add((count as u64).wrapping_mul(2)), 2).ok_or(ConvertErr::Bad)?;
                count += 1;
                if mem[off] == 0 && mem[off + 1] == 0 {
                    break;
                }
            }
            if count > 256 {
                return Err(ConvertErr::Bad);
            }
        }
    }
    if cap == 0 {
        return Ok(count);
    }
    if cap < count {
        return Err(ConvertErr::Short);
    }
    for i in 0..count {
        let i = i as u64;
        if to_wide {
            let so = guest_off(mem_base, mem.len(), src.wrapping_add(i), 1).ok_or(ConvertErr::Bad)?;
            let wo = guest_off(mem_base, mem.len(), dst.wrapping_add(i.wrapping_mul(2)), 2).ok_or(ConvertErr::Bad)?;
            if mem[so] >= 0x80 {
                return Err(ConvertErr::Bad);
            }
            mem[wo] = mem[so];
            mem[wo + 1] = 0;
        } else {
            let so = guest_off(mem_base, mem.len(), src.wrapping_add(i.wrapping_mul(2)), 2).ok_or(ConvertErr::Bad)?;
            let wo = guest_off(mem_base, mem.len(), dst.wrapping_add(i), 1).ok_or(ConvertErr::Bad)?;
            if mem[so + 1] != 0 || mem[so] >= 0x80 {
                return Err(ConvertErr::Bad);
            }
            mem[wo] = mem[so];
        }
    }
    Ok(count)
}

fn peek_message(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !zero_guest(mem_base, mem, va, 48) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    0
}

fn get_message(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if !zero_guest(mem_base, mem, va, 48) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return u64::MAX;
    }
    0
}

fn dispatch_message(mem_base: u64, mem: &[u8], va: u64) -> u64 {
    if guest_off(mem_base, mem.len(), va, 48).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    0
}

fn module_file_name(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    if args.rcx != 0 && args.rcx != mem_base {
        teb::set_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    let wide = utf16_z(CMDLINE_TEXT);
    let units = wide.len() / 2;
    let nsize = args.r8 as usize;
    let chars = nsize.min(units);
    if chars > 0 {
        let bytes = chars * 2;
        let Some(off) = guest_off(mem_base, mem.len(), args.rdx, bytes as u64) else {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        };
        mem[off..off + bytes].copy_from_slice(&wide[..bytes]);
    }
    if nsize < units {
        teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return nsize as u64;
    }
    (units - 1) as u64
}

fn transfer_error(err: &io::Error, copy: bool) -> u32 {
    match err.kind() {
        io::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        io::ErrorKind::AlreadyExists => {
            if copy {
                ERROR_FILE_EXISTS
            } else {
                ERROR_ALREADY_EXISTS
            }
        }
        io::ErrorKind::PermissionDenied | io::ErrorKind::IsADirectory => ERROR_ACCESS_DENIED,
        io::ErrorKind::InvalidInput => ERROR_INVALID_PARAMETER,
        _ => io_error(err),
    }
}

fn dir_edit_error(err: &io::Error, deleting_file: bool) -> u32 {
    match err.kind() {
        io::ErrorKind::NotFound => {
            if deleting_file { ERROR_FILE_NOT_FOUND } else { ERROR_PATH_NOT_FOUND }
        }
        io::ErrorKind::AlreadyExists => ERROR_ALREADY_EXISTS,
        io::ErrorKind::PermissionDenied | io::ErrorKind::IsADirectory => ERROR_ACCESS_DENIED,
        io::ErrorKind::NotADirectory => ERROR_DIRECTORY,
        io::ErrorKind::DirectoryNotEmpty => ERROR_DIR_NOT_EMPTY,
        io::ErrorKind::InvalidInput => ERROR_INVALID_PARAMETER,
        _ => io_error(err),
    }
}

fn io_error(err: &io::Error) -> u32 {
    match err.kind() {
        io::ErrorKind::NotFound => ERROR_FILE_NOT_FOUND,
        io::ErrorKind::PermissionDenied => ERROR_ACCESS_DENIED,
        _ => ERROR_INVALID_PARAMETER,
    }
}

fn system_time(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    if write_u64(mem_base, mem, va, clock::system_time_as_file_time()).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
    }
    0
}

fn temp_path(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    match write_counted_wide(mem_base, mem, args.rdx, args.rcx, TEMP_PATH) {
        WideWrite::Ok(n) => n,
        WideWrite::Short(n) => {
            teb::set_last_error(ERROR_INSUFFICIENT_BUFFER);
            n
        }
        WideWrite::Bad => {
            teb::set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

fn local_time(mem_base: u64, mem: &mut [u8], va: u64) -> u64 {
    let Some(fields) = clock::local_system_time() else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if !write_system_time(mem_base, mem, va, &fields) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
    }
    0
}

fn file_time_to_system(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let Some(ticks) = read_u64(mem_base, mem, args.rcx) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(fields) = clock::file_time_to_system_time(ticks) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if !write_system_time(mem_base, mem, args.rdx, &fields) {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn system_to_file_time(args: GuestArgs, mem_base: u64, mem: &mut [u8]) -> u64 {
    let Some(fields) = read_system_time(mem_base, mem, args.rcx) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let Some(ticks) = clock::system_time_to_file_time(&fields) else {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if write_u64(mem_base, mem, args.rdx, ticks).is_none() {
        teb::set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}

fn write_system_time(mem_base: u64, mem: &mut [u8], va: u64, fields: &clock::SystemTimeFields) -> bool {
    if !zero_guest(mem_base, mem, va, 16) {
        return false;
    }
    let words = [
        fields.year,
        fields.month,
        fields.day_of_week,
        fields.day,
        fields.hour,
        fields.minute,
        fields.second,
        fields.milliseconds,
    ];
    words.iter().enumerate().all(|(index, word)| write_u16(mem_base, mem, va + index as u64 * 2, *word).is_some())
}

fn read_system_time(mem_base: u64, mem: &[u8], va: u64) -> Option<clock::SystemTimeFields> {
    let word = |off| read_u16(mem_base, mem, va + off);
    Some(clock::SystemTimeFields {
        year: word(0)?,
        month: word(2)?,
        day_of_week: word(4)?,
        day: word(6)?,
        hour: word(8)?,
        minute: word(10)?,
        second: word(12)?,
        milliseconds: word(14)?,
    })
}

fn read_u16(mem_base: u64, mem: &[u8], va: u64) -> Option<u16> {
    let off = guest_off(mem_base, mem.len(), va, 2)?;
    Some(u16::from_le_bytes(mem[off..off + 2].try_into().ok()?))
}

struct Mbi {
    base: u64,
    alloc_base: u64,
    alloc_protect: u32,
    region_size: u64,
    state: u32,
    protect: u32,
    kind: u32,
}

fn write_mbi(mem_base: u64, mem: &mut [u8], va: u64, info: &Mbi) -> bool {
    write_u64(mem_base, mem, va, info.base).is_some()
        && write_u64(mem_base, mem, va + 8, info.alloc_base).is_some()
        && write_u32(mem_base, mem, va + 16, info.alloc_protect).is_some()
        && write_u64(mem_base, mem, va + 24, info.region_size).is_some()
        && write_u32(mem_base, mem, va + 32, info.state).is_some()
        && write_u32(mem_base, mem, va + 36, info.protect).is_some()
        && write_u32(mem_base, mem, va + 40, info.kind).is_some()
}

fn write_find_data(mem_base: u64, mem: &mut [u8], va: u64, entry: &crate::files::ListedFile) -> bool {
    if !zero_guest(mem_base, mem, va, FIND_DATA_CB) {
        return false;
    }
    let attr = if entry.directory { 0x10u32 } else { 0x20 };
    if write_u32(mem_base, mem, va, attr).is_none()
        || write_u32(mem_base, mem, va + 28, (entry.size >> 32) as u32).is_none()
        || write_u32(mem_base, mem, va + 32, entry.size as u32).is_none()
    {
        return false;
    }
    let wide = utf16_z(&entry.name);
    if wide.len() > 520 {
        return false;
    }
    let Some(off) = guest_off(mem_base, mem.len(), va + FIND_NAME_OFF, wide.len() as u64) else {
        return false;
    };
    mem[off..off + wide.len()].copy_from_slice(&wide);
    true
}

enum WideWrite {
    Ok(u64),
    Short(u64),
    Bad,
}

fn write_counted_wide(mem_base: u64, mem: &mut [u8], buf: u64, cap_chars: u64, text: &str) -> WideWrite {
    let units = text.encode_utf16().count() as u64;
    let need = units + 1;
    if cap_chars < need {
        return WideWrite::Short(need);
    }
    let wide = utf16_z(text);
    let Some(off) = guest_off(mem_base, mem.len(), buf, wide.len() as u64) else {
        return WideWrite::Bad;
    };
    mem[off..off + wide.len()].copy_from_slice(&wide);
    WideWrite::Ok(units)
}

fn display_path(rel: &str) -> String {
    if rel.is_empty() {
        "\\".to_string()
    } else {
        format!("\\{}", rel.replace('/', "\\"))
    }
}

fn normalize_cwd(cwd: &str, text: &str) -> String {
    let slash = text.replace('\\', "/");
    let absolute = slash.starts_with('/')
        || (slash.len() >= 2 && slash.as_bytes()[1] == b':' && slash.as_bytes()[0].is_ascii_alphabetic());
    let joined = if absolute || cwd.is_empty() { slash } else { format!("{cwd}/{slash}") };
    crate::files::normalize_win_path(&joined)
}

fn env_block_bytes(env: &[EnvVar]) -> Vec<u8> {
    let mut vars: Vec<&EnvVar> = env.iter().collect();
    vars.sort_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
    let mut wide = Vec::new();
    for var in vars {
        for unit in format!("{}={}", var.name, var.value).encode_utf16() {
            wide.extend_from_slice(&unit.to_le_bytes());
        }
        wide.extend_from_slice(&0u16.to_le_bytes());
    }
    wide.extend_from_slice(&0u16.to_le_bytes());
    wide
}

fn utf16_z(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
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

    fn lea_rex(&mut self, rex: u8, modrm: u8, target: u32) {
        let disp = self.rip_disp(7, target);
        self.bytes(&[rex, 0x8D, modrm]);
        self.bytes(&disp);
    }

    fn mov_rcx_u64(&mut self, imm: u64) {
        self.bytes(&[0x48, 0xB9]);
        self.bytes(&imm.to_le_bytes());
    }

    fn mov_eax_rip(&mut self, target: u32) {
        let disp = self.rip_disp(6, target);
        self.bytes(&[0x8B, 0x05]);
        self.bytes(&disp);
    }

    fn movzx_eax_word_rip(&mut self, target: u32) {
        let disp = self.rip_disp(7, target);
        self.bytes(&[0x0F, 0xB7, 0x05]);
        self.bytes(&disp);
    }

    fn movzx_eax_byte_rip(&mut self, target: u32) {
        let disp = self.rip_disp(7, target);
        self.bytes(&[0x0F, 0xB6, 0x05]);
        self.bytes(&disp);
    }

    fn mov_dword_rip(&mut self, target: u32, imm: u32) {
        let disp = self.rip_disp(10, target);
        self.bytes(&[0xC7, 0x05]);
        self.bytes(&disp);
        self.bytes(&imm.to_le_bytes());
    }

    fn store_rsp_rax(&mut self, disp: u8) {
        self.bytes(&[0x48, 0x89, 0x44, 0x24, disp]);
    }

    fn cmp_rax_u64(&mut self, imm: u64, fail: &mut Vec<usize>) {
        self.mov_rcx_u64(imm);
        self.bytes(&[0x48, 0x39, 0xC8]);
        fail.push(self.jcc32(5));
    }

    fn cmp_rax_i8(&mut self, imm: u8, fail: &mut Vec<usize>) {
        self.bytes(&[0x48, 0x83, 0xF8, imm]);
        fail.push(self.jcc32(5));
    }

    fn fail_if_rax_zero(&mut self, fail: &mut Vec<usize>) {
        self.bytes(&[0x48, 0x85, 0xC0]);
        fail.push(self.jcc32(4));
    }

    fn fail_if_rax_nonzero(&mut self, fail: &mut Vec<usize>) {
        self.bytes(&[0x48, 0x85, 0xC0]);
        fail.push(self.jcc32(5));
    }

    fn ret_42(mut self, fail: Vec<usize>) -> Vec<u8> {
        self.bytes(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);
        let fail_rva = self.rva();
        for at in fail {
            self.patch(at, fail_rva);
        }
        self.bytes(&[0x33, 0xC0, 0xC3]);
        self.code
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

/// Synthetic program that checks the process heap, TLS, a critical section,
/// and VirtualProtect. The clang guest compares the first TLS index with 0.
/// This is not a game binary.
pub fn guest_program_crt() -> Vec<u8> {
    build_guest("KERNEL32.dll", CRT_NAMES, &crt_code(), &[], &[])
}

fn crt_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| CRT_IAT + index * 8;

    a.call_iat(slot(0));
    a.cmp_rax_u64(HEAP_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.mov_imm32(true, 0, 0x20);
    a.call_iat(slot(1));
    a.cmp_rax_u64(HEAP_BASE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC5]);

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2, 0x49, 0x89, 0xE8]);
    a.mov_imm32(true, 1, 0x40);
    a.call_iat(slot(2));
    a.cmp_rax_u64(HEAP_BASE + 0x20, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC5]);

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2, 0x49, 0x89, 0xE8]);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    a.call_iat(slot(4));
    a.fail_if_rax_nonzero(&mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, 42);
    a.call_iat(slot(5));
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(6));
    a.cmp_rax_i8(42, &mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(7));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, CRT_CRIT_RVA);
    a.call_iat(slot(8));
    a.fail_if_rax_zero(&mut fail);
    a.mov_eax_rip(CRT_CRIT_RVA + 8);
    a.bytes(&[0x83, 0xF8, 0xFF]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, CRT_CRIT_RVA);
    a.call_iat(slot(9));
    a.fail_if_rax_zero(&mut fail);
    a.mov_eax_rip(CRT_CRIT_RVA + 12);
    a.bytes(&[0x83, 0xF8, 0x01]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, CRT_CRIT_RVA);
    a.call_iat(slot(10));
    a.fail_if_rax_zero(&mut fail);
    a.mov_eax_rip(CRT_CRIT_RVA + 8);
    a.bytes(&[0x83, 0xF8, 0xFF]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, CRT_CRIT_RVA);
    a.call_iat(slot(11));
    a.fail_if_rax_zero(&mut fail);
    a.mov_eax_rip(CRT_CRIT_RVA + 8);
    a.bytes(&[0x85, 0xC0]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, 0x1000);
    a.mov_imm32(true, 0, (MEM_COMMIT | MEM_RESERVE) as u32);
    a.mov_imm32(true, 1, PAGE_READWRITE);
    a.call_iat(slot(12));
    a.cmp_rax_u64(memory::VM_BASE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.mov_imm32(false, 2, 0x1000);
    a.mov_imm32(true, 0, 0x02);
    a.lea_rex(0x4C, 0x0D, CRT_OLD_PROT_RVA);
    a.call_iat(slot(13));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(CRT_OLD_PROT_RVA);
    a.bytes(&[0x83, 0xF8, 0x04]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.mov_imm32(true, 0, MEM_RELEASE as u32);
    a.call_iat(slot(14));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that checks startup info, the command line, and narrow/wide
/// conversion. This is not a game binary.
pub fn guest_program_startup() -> Vec<u8> {
    let wide = utf16_z(CMDLINE_TEXT);
    build_guest(
        "KERNEL32.dll",
        STARTUP_NAMES,
        &startup_code(),
        &[(NARROW_SRC_RVA, b"Hi\0")],
        &[(CMDLINE_RVA, wide.as_slice())],
    )
}

fn startup_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| STARTUP_IAT + index * 8;

    a.mov_dword_rip(STARTUPINFO_RVA, STARTUPINFO_CB);
    a.lea(0x0D, STARTUPINFO_RVA);
    a.call_iat(slot(0));
    a.fail_if_rax_zero(&mut fail);
    a.movzx_eax_word_rip(STARTUPINFO_RVA + 64);
    a.bytes(&[0x83, 0xF8, 0x01]);
    fail.push(a.jcc32(5));

    a.call_iat(slot(1));
    a.cmp_rax_u64(GUEST_IMAGE_BASE + CMDLINE_RVA as u64, &mut fail);
    a.movzx_eax_word_rip(CMDLINE_RVA);
    a.bytes(&[0x83, 0xF8, b'g']);
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9, 0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, NARROW_SRC_RVA);
    a.mov_imm32(true, 1, 0xFFFF_FFFF);
    a.lea(0x05, WIDE_OUT_RVA);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 8);
    a.store_rsp_rax(0x28);
    a.call_iat(slot(2));
    a.cmp_rax_i8(3, &mut fail);
    a.movzx_eax_word_rip(WIDE_OUT_RVA);
    a.bytes(&[0x83, 0xF8, b'H']);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(WIDE_OUT_RVA + 2);
    a.bytes(&[0x83, 0xF8, b'i']);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(WIDE_OUT_RVA + 4);
    a.bytes(&[0x85, 0xC0]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9, 0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, WIDE_OUT_RVA);
    a.mov_imm32(true, 1, 0xFFFF_FFFF);
    a.lea(0x05, NARROW_OUT_RVA);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 8);
    a.store_rsp_rax(0x28);
    a.call_iat(slot(3));
    a.cmp_rax_i8(3, &mut fail);
    a.movzx_eax_byte_rip(NARROW_OUT_RVA);
    a.bytes(&[0x83, 0xF8, b'H']);
    fail.push(a.jcc32(5));
    a.ret_42(fail)
}

/// Synthetic program that registers a window class, creates a window, and
/// peeks an empty queue. This is not a game binary.
pub fn guest_program_window() -> Vec<u8> {
    let name = utf16_z("ErWindow");
    let mut wnd = [0u8; WNDCLASSEX_CB as usize];
    wnd[0..4].copy_from_slice(&WNDCLASSEX_CB.to_le_bytes());
    let name_va = GUEST_IMAGE_BASE + CLASS_NAME_RVA as u64;
    wnd[64..72].copy_from_slice(&name_va.to_le_bytes());
    build_guest("USER32.dll", WINDOW_NAMES, &window_code(), &[(CLASS_NAME_RVA, name.as_slice())], &[(WNDCLASS_RVA, &wnd)])
}

fn window_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| WINDOW_IAT + index * 8;

    a.lea(0x0D, WNDCLASS_RVA);
    a.call_iat(slot(0));
    a.bytes(&[0x48, 0x81, 0xF8]);
    a.bytes(&(CLASS_ATOM as u32).to_le_bytes());
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, CLASS_ATOM as u32);
    a.lea_rex(0x4C, 0x05, CLASS_NAME_RVA);
    a.mov_imm32(true, 1, 0x00CF_0000);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.store_rsp_rax(0x28);
    a.mov_imm32(false, 0, 960);
    a.store_rsp_rax(0x30);
    a.mov_imm32(false, 0, 540);
    a.store_rsp_rax(0x38);
    a.call_iat(slot(1));
    a.cmp_rax_u64(HWND_GUEST, &mut fail);

    a.lea(0x0D, MSG_RVA);
    a.call_iat(slot(2));
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that calls the offline Steam exports. This is not a game binary.
pub fn guest_program_steam() -> Vec<u8> {
    build_guest("steam_api64.dll", STEAM_NAMES, &steam_code(), &[], &[])
}

fn steam_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.call_iat(STEAM_IAT);
    a.cmp_rax_i8(1, &mut fail);
    a.mov_imm32(false, 1, 1_245_620);
    a.call_iat(STEAM_IAT + 8);
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that reads `guest.txt` and asks for the module file name.
/// This is not a game binary.
pub fn guest_program_file() -> Vec<u8> {
    let path = utf16_z("guest.txt");
    let missing = utf16_z("nope.txt");
    build_guest(
        "KERNEL32.dll",
        FILE_NAMES,
        &file_code(),
        &[(FILE_PATH_RVA, path.as_slice()), (FILE_MISSING_RVA, missing.as_slice())],
        &[],
    )
}

fn file_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| FILE_IAT + index * 8;

    a.lea(0x0D, FILE_PATH_RVA);
    a.mov_imm32(false, 2, GENERIC_READ as u32);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.mov_imm32(false, 0, OPEN_EXISTING as u32);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.call_iat(slot(0));
    a.cmp_rax_u64(FILE_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, FILE_BUF_RVA);
    a.mov_imm32(true, 0, 8);
    a.lea_rex(0x4C, 0x0D, FILE_READ_RVA);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(FILE_READ_RVA);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));
    a.movzx_eax_byte_rip(FILE_BUF_RVA);
    a.bytes(&[0x83, 0xF8, b'H']);
    fail.push(a.jcc32(5));
    a.movzx_eax_byte_rip(FILE_BUF_RVA + 1);
    a.bytes(&[0x83, 0xF8, b'i']);
    fail.push(a.jcc32(5));

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, FILE_PATH_RVA);
    a.call_iat(slot(3));
    a.bytes(&[0x83, 0xF8, 0x20]);
    fail.push(a.jcc32(5));
    a.lea(0x0D, FILE_MISSING_RVA);
    a.call_iat(slot(3));
    a.bytes(&[0x83, 0xF8, 0xFF]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9]);
    a.lea(0x15, FILE_NAME_RVA);
    a.mov_imm32(true, 0, 64);
    a.call_iat(slot(4));
    a.cmp_rax_i8(9, &mut fail);
    a.movzx_eax_word_rip(FILE_NAME_RVA);
    a.bytes(&[0x83, 0xF8, b'g']);
    fail.push(a.jcc32(5));
    a.ret_42(fail)
}

/// Synthetic program that calls `GetTickCount` twice. This is not a game binary.
pub fn guest_program_tick() -> Vec<u8> {
    build_guest("KERNEL32.dll", TICK_NAMES, &tick_code(), &[], &[])
}

fn tick_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.call_iat(TICK_IAT);
    a.bytes(&[0x89, 0xC3]);
    a.call_iat(TICK_IAT);
    a.bytes(&[0x39, 0xD8]);
    fail.push(a.jcc32(2));
    a.ret_42(fail)
}

/// Synthetic program that creates a window and walks an empty message queue.
/// This is not a game binary. The Rust thunk opens the AppKit window.
pub fn guest_program_message() -> Vec<u8> {
    let name = utf16_z("ErWindow");
    let mut wnd = [0u8; WNDCLASSEX_CB as usize];
    wnd[0..4].copy_from_slice(&WNDCLASSEX_CB.to_le_bytes());
    let name_va = GUEST_IMAGE_BASE + CLASS_NAME_RVA as u64;
    wnd[64..72].copy_from_slice(&name_va.to_le_bytes());
    build_guest(
        "USER32.dll",
        MSG_NAMES,
        &message_code(),
        &[(CLASS_NAME_RVA, name.as_slice())],
        &[(WNDCLASS_RVA, &wnd)],
    )
}

fn message_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| MSG_IAT + index * 8;

    a.lea(0x0D, WNDCLASS_RVA);
    a.call_iat(slot(0));
    a.bytes(&[0x48, 0x81, 0xF8]);
    a.bytes(&(CLASS_ATOM as u32).to_le_bytes());
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, CLASS_ATOM as u32);
    a.lea_rex(0x4C, 0x05, CLASS_NAME_RVA);
    a.mov_imm32(true, 1, 0x00CF_0000);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.store_rsp_rax(0x28);
    a.mov_imm32(false, 0, 960);
    a.store_rsp_rax(0x30);
    a.mov_imm32(false, 0, 540);
    a.store_rsp_rax(0x38);
    a.call_iat(slot(1));
    a.cmp_rax_u64(HWND_GUEST, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.mov_imm32(false, 2, 1);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, MSG_RVA);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.lea(0x0D, MSG_RVA);
    a.call_iat(slot(4));
    a.fail_if_rax_nonzero(&mut fail);
    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(5));
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that sizes `guest.txt` and lists the root. This is not a game binary.
pub fn guest_program_dir() -> Vec<u8> {
    let path = utf16_z("guest.txt");
    let star = utf16_z("*");
    build_guest(
        "KERNEL32.dll",
        DIR_NAMES,
        &dir_code(),
        &[(DIR_PATH_RVA, path.as_slice()), (DIR_STAR_RVA, star.as_slice())],
        &[],
    )
}

fn dir_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| DIR_IAT + index * 8;

    a.lea(0x0D, DIR_PATH_RVA);
    a.mov_imm32(false, 2, GENERIC_READ as u32);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.mov_imm32(false, 0, OPEN_EXISTING as u32);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.call_iat(slot(0));
    a.cmp_rax_u64(FILE_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, DIR_SIZE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(DIR_SIZE_RVA);
    a.cmp_rax_i8(2, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.mov_imm32(false, 2, 1);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.bytes(&[0x33, 0xD2, 0x45, 0x33, 0xC0]);
    a.mov_imm32(true, 1, FILE_END);
    a.call_iat(slot(2));
    a.cmp_rax_i8(2, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, DIR_STAR_RVA);
    a.lea(0x15, DIR_FIND_RVA);
    a.call_iat(slot(4));
    a.cmp_rax_u64(FIND_HANDLE, &mut fail);
    a.movzx_eax_word_rip(DIR_FIND_RVA + FIND_NAME_OFF as u32);
    a.bytes(&[0x83, 0xF8, b'g']);
    fail.push(a.jcc32(5));

    a.mov_rcx_u64(FIND_HANDLE);
    a.lea(0x15, DIR_FIND_RVA);
    a.call_iat(slot(5));
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(DIR_FIND_RVA + FIND_NAME_OFF as u32);
    a.bytes(&[0x83, 0xF8, b'N']);
    fail.push(a.jcc32(5));

    a.mov_rcx_u64(FIND_HANDLE);
    a.lea(0x15, DIR_FIND_RVA);
    a.call_iat(slot(5));
    a.fail_if_rax_nonzero(&mut fail);

    a.mov_rcx_u64(FIND_HANDLE);
    a.call_iat(slot(6));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that changes the current directory. This is not a game binary.
pub fn guest_program_path() -> Vec<u8> {
    let game = utf16_z("Game");
    let up = utf16_z("..");
    let file = utf16_z("Save.DAT");
    build_guest(
        "KERNEL32.dll",
        PATH_NAMES,
        &path_code(),
        &[
            (PATH_GAME_RVA, game.as_slice()),
            (PATH_DOTDOT_RVA, up.as_slice()),
            (PATH_FILE_RVA, file.as_slice()),
        ],
        &[],
    )
}

fn path_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| PATH_IAT + index * 8;

    a.mov_imm32(false, 1, 16);
    a.lea(0x15, PATH_CWD_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(PATH_CWD_RVA);
    a.bytes(&[0x83, 0xF8, b'\\']);
    fail.push(a.jcc32(5));

    a.lea(0x0D, PATH_GAME_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    a.mov_imm32(false, 1, 16);
    a.lea(0x15, PATH_CWD_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(5, &mut fail);
    a.movzx_eax_word_rip(PATH_CWD_RVA + 2);
    a.bytes(&[0x83, 0xF8, b'G']);
    fail.push(a.jcc32(5));

    a.lea(0x0D, PATH_FILE_RVA);
    a.mov_imm32(false, 2, 32);
    a.lea_rex(0x4C, 0x05, PATH_FULL_RVA);
    a.lea_rex(0x4C, 0x0D, PATH_PART_RVA);
    a.call_iat(slot(2));
    a.cmp_rax_i8(14, &mut fail);
    a.mov_rax_rip(PATH_PART_RVA);
    a.cmp_rax_u64(GUEST_IMAGE_BASE + PATH_FULL_RVA as u64 + 12, &mut fail);

    a.lea(0x0D, PATH_DOTDOT_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    a.mov_imm32(false, 1, 16);
    a.lea(0x15, PATH_CWD_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that checks the process id, the thread id, the file time, and `Sleep(0)`.
/// This is not a game binary.
pub fn guest_program_proc() -> Vec<u8> {
    build_guest("KERNEL32.dll", PROC_NAMES, &proc_code(), &[], &[])
}

fn proc_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| PROC_IAT + index * 8;

    a.call_iat(slot(0));
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x89, 0xC3]);
    a.call_iat(slot(0));
    a.bytes(&[0x39, 0xD8]);
    fail.push(a.jcc32(5));

    a.call_iat(slot(1));
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x89, 0xC3]);
    a.call_iat(slot(1));
    a.bytes(&[0x39, 0xD8]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, PROC_TIME_RVA);
    a.call_iat(slot(2));
    a.mov_rax_rip(PROC_TIME_RVA);
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.lea(0x0D, PROC_TIME_RVA);
    a.call_iat(slot(2));
    a.mov_rax_rip(PROC_TIME_RVA);
    a.bytes(&[0x48, 0x39, 0xD8]);
    fail.push(a.jcc32(2));

    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that creates an auto-reset event and a manual-reset event.
/// This is not a game binary. Waits use a zero timeout.
pub fn guest_program_event() -> Vec<u8> {
    build_guest("KERNEL32.dll", EVENT_NAMES, &event_code(), &[], &[])
}

fn event_fail_timeout(a: &mut Asm, fail: &mut Vec<usize>) {
    a.mov_imm32(false, 1, WAIT_TIMEOUT as u32);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
}

fn event_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| EVENT_IAT + index * 8;

    a.bytes(&[0x33, 0xC9, 0x33, 0xD2]);
    a.mov_imm32(true, 0, 1);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    event_fail_timeout(&mut a, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, 1);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x48, 0x39, 0xD8]);
    fail.push(a.jcc32(4));
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    event_fail_timeout(&mut a, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2]);
    a.call_iat(slot(3));
    event_fail_timeout(&mut a, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that sets and reads one environment variable.
/// This is not a game binary. The block is private to the thunk table.
pub fn guest_program_env() -> Vec<u8> {
    let name = utf16_z("PATH");
    let value = utf16_z("Game");
    build_guest(
        "KERNEL32.dll",
        ENV_NAMES,
        &env_code(),
        &[(ENV_NAME_RVA, name.as_slice()), (ENV_VALUE_RVA, value.as_slice())],
        &[],
    )
}

fn env_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| ENV_IAT + index * 8;

    a.lea(0x0D, ENV_NAME_RVA);
    a.lea(0x15, ENV_BUF_RVA);
    a.mov_imm32(true, 0, 16);
    a.call_iat(slot(0));
    a.fail_if_rax_nonzero(&mut fail);

    a.lea(0x0D, ENV_NAME_RVA);
    a.lea(0x15, ENV_VALUE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, ENV_NAME_RVA);
    a.lea(0x15, ENV_BUF_RVA);
    a.mov_imm32(true, 0, 16);
    a.call_iat(slot(0));
    a.cmp_rax_i8(4, &mut fail);
    a.movzx_eax_word_rip(ENV_BUF_RVA);
    a.bytes(&[0x83, 0xF8, b'G']);
    fail.push(a.jcc32(5));

    a.lea(0x0D, ENV_NAME_RVA);
    a.lea(0x15, ENV_BUF_RVA);
    a.mov_imm32(true, 0, 2);
    a.call_iat(slot(0));
    a.cmp_rax_i8(5, &mut fail);

    a.call_iat(slot(2));
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.cmp_rax_u64(GUEST_IMAGE_BASE + ENV_BLOCK_RVA as u64, &mut fail);
    a.movzx_eax_word_rip(ENV_BLOCK_RVA);
    a.bytes(&[0x83, 0xF8, b'P']);
    fail.push(a.jcc32(5));
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, ENV_NAME_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, ENV_NAME_RVA);
    a.lea(0x15, ENV_BUF_RVA);
    a.mov_imm32(true, 0, 16);
    a.call_iat(slot(0));
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that checks the process and thread pseudo-handles.
/// This is not a game binary.
pub fn guest_program_pseudo() -> Vec<u8> {
    build_guest("KERNEL32.dll", PSEUDO_NAMES, &pseudo_code(), &[], &[])
}

fn pseudo_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.call_iat(PSEUDO_IAT);
    a.cmp_rax_i8(0xFF, &mut fail);
    a.call_iat(PSEUDO_IAT);
    a.cmp_rax_i8(0xFF, &mut fail);
    a.call_iat(PSEUDO_IAT + 8);
    a.cmp_rax_i8(0xFE, &mut fail);
    a.call_iat(PSEUDO_IAT + 8);
    a.cmp_rax_i8(0xFE, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that writes `out.txt` and reads a temp path and file attributes.
/// This is not a game binary.
pub fn guest_program_write() -> Vec<u8> {
    let guest = utf16_z("guest.txt");
    let out_name = utf16_z("out.txt");
    build_guest(
        "KERNEL32.dll",
        WRITE_NAMES,
        &write_code(),
        &[
            (WRITE_GUEST_RVA, guest.as_slice()),
            (WRITE_OUT_RVA, out_name.as_slice()),
            (WRITE_BYTES_RVA, b"Yo"),
        ],
        &[],
    )
}

fn write_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| WRITE_IAT + index * 8;

    a.mov_imm32(false, 1, 32);
    a.lea(0x15, WRITE_TEMP_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(6, &mut fail);
    a.movzx_eax_word_rip(WRITE_TEMP_RVA);
    a.bytes(&[0x83, 0xF8, b'\\']);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(WRITE_TEMP_RVA + 2);
    a.bytes(&[0x83, 0xF8, b'T']);
    fail.push(a.jcc32(5));

    a.lea(0x0D, WRITE_GUEST_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, WRITE_ATTR_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(WRITE_ATTR_RVA);
    a.bytes(&[0x83, 0xF8, 0x20]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(WRITE_ATTR_RVA + 32);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, WRITE_OUT_RVA);
    a.mov_imm32(false, 2, GENERIC_WRITE as u32);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.mov_imm32(false, 0, CREATE_ALWAYS as u32);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.call_iat(slot(2));
    a.cmp_rax_u64(FILE_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, WRITE_BYTES_RVA);
    a.mov_imm32(true, 0, 2);
    a.lea_rex(0x4C, 0x0D, WRITE_COUNT_RVA);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(WRITE_COUNT_RVA);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(4));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(5));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that converts the Unix epoch and reads the UTC year.
/// This is not a game binary.
pub fn guest_program_time() -> Vec<u8> {
    let ticks = clock::UNIX_EPOCH_FILETIME.to_le_bytes();
    build_guest("KERNEL32.dll", TIME_NAMES, &time_code(), &[], &[(TIME_FILE_RVA, &ticks)])
}

fn time_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| TIME_IAT + index * 8;

    a.lea(0x0D, TIME_LOCAL_RVA);
    a.call_iat(slot(0));
    a.movzx_eax_word_rip(TIME_LOCAL_RVA);
    a.mov_imm32(false, 1, 2020);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(2));

    a.lea(0x0D, TIME_FILE_RVA);
    a.lea(0x15, TIME_SYS_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(TIME_SYS_RVA);
    a.mov_imm32(false, 1, 1970);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(TIME_SYS_RVA + 2);
    a.bytes(&[0x83, 0xF8, 0x01]);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(TIME_SYS_RVA + 6);
    a.bytes(&[0x83, 0xF8, 0x01]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, TIME_SYS_RVA);
    a.lea(0x15, TIME_OUT_RVA);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(TIME_OUT_RVA);
    a.cmp_rax_u64(clock::UNIX_EPOCH_FILETIME, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that queries the image with `VirtualQuery`. This is not a game binary.
pub fn guest_program_query() -> Vec<u8> {
    build_guest("KERNEL32.dll", QUERY_NAMES, &query_code(), &[], &[(QUERY_BYTE_RVA, &[1])])
}

fn query_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.lea(0x0D, QUERY_BYTE_RVA);
    a.lea(0x15, QUERY_MBI_RVA);
    a.mov_imm32(true, 0, MBI_CB as u32);
    a.call_iat(QUERY_IAT);
    a.cmp_rax_i8(MBI_CB as u8, &mut fail);
    a.mov_eax_rip(QUERY_MBI_RVA + 32);
    a.mov_imm32(false, 1, MEM_COMMIT as u32);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(QUERY_MBI_RVA + 40);
    a.mov_imm32(false, 1, MEM_IMAGE);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.ret_42(fail)
}

/// Synthetic program that checks the UTF-8 code page. This is not a game binary.
pub fn guest_program_cp() -> Vec<u8> {
    build_guest("KERNEL32.dll", CP_NAMES, &cp_code(), &[], &[])
}

fn cp_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.call_iat(CP_IAT);
    a.cmp_rax_u64(CP_UTF8, &mut fail);
    a.call_iat(CP_IAT + 8);
    a.cmp_rax_u64(CP_UTF8, &mut fail);
    a.mov_imm32(false, 1, CP_UTF8 as u32);
    a.call_iat(CP_IAT + 16);
    a.cmp_rax_i8(1, &mut fail);
    a.mov_imm32(false, 1, 1);
    a.call_iat(CP_IAT + 16);
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that reads and changes the input console mode. This is not a game binary.
pub fn guest_program_console() -> Vec<u8> {
    build_guest("KERNEL32.dll", CONSOLE_NAMES, &console_code(), &[], &[])
}

fn console_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| CONSOLE_IAT + index * 8;
    a.mov_imm32(false, 1, STD_INPUT_HANDLE);
    a.call_iat(slot(0));
    a.cmp_rax_u64(STDIN_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, CONSOLE_MODE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(CONSOLE_MODE_RVA);
    a.bytes(&[0x83, 0xF8, CONSOLE_MODE_INPUT as u8]);
    fail.push(a.jcc32(5));
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.mov_imm32(false, 2, 0x0F);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, CONSOLE_MODE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(CONSOLE_MODE_RVA);
    a.bytes(&[0x83, 0xF8, 0x0F]);
    fail.push(a.jcc32(5));
    a.mov_imm32(false, 1, STD_OUTPUT_HANDLE);
    a.call_iat(slot(0));
    a.cmp_rax_u64(STDOUT_HANDLE, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that creates a directory, deletes a file, and removes the directory.
/// This is not a game binary.
pub fn guest_program_mkdir() -> Vec<u8> {
    let dir = utf16_z("Save");
    let file = utf16_z("note.txt");
    build_guest(
        "KERNEL32.dll",
        MKDIR_NAMES,
        &mkdir_code(),
        &[(MKDIR_DIR_RVA, dir.as_slice()), (MKDIR_FILE_RVA, file.as_slice())],
        &[],
    )
}

fn mkdir_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| MKDIR_IAT + index * 8;
    a.lea(0x0D, MKDIR_DIR_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.lea(0x0D, MKDIR_FILE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.lea(0x0D, MKDIR_DIR_RVA);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that copies a file and renames it twice. This is not a game binary.
pub fn guest_program_copy() -> Vec<u8> {
    let src = utf16_z("guest.txt");
    let copy = utf16_z("copy.txt");
    let moved = utf16_z("moved.txt");
    let final_name = utf16_z("final.txt");
    build_guest(
        "KERNEL32.dll",
        COPY_NAMES,
        &copy_code(),
        &[
            (COPY_SRC_RVA, src.as_slice()),
            (COPY_COPY_RVA, copy.as_slice()),
            (COPY_MOVED_RVA, moved.as_slice()),
            (COPY_FINAL_RVA, final_name.as_slice()),
        ],
        &[],
    )
}

fn copy_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| COPY_IAT + index * 8;
    a.lea(0x0D, COPY_SRC_RVA);
    a.lea(0x15, COPY_COPY_RVA);
    a.bytes(&[0x45, 0x33, 0xC0]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.lea(0x0D, COPY_COPY_RVA);
    a.lea(0x15, COPY_MOVED_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.lea(0x0D, COPY_MOVED_RVA);
    a.lea(0x15, COPY_FINAL_RVA);
    a.bytes(&[0x45, 0x33, 0xC0]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that truncates an open file and reads its information.
/// This is not a game binary.
pub fn guest_program_end() -> Vec<u8> {
    let path = utf16_z("guest.txt");
    build_guest("KERNEL32.dll", END_NAMES, &end_code(), &[(END_PATH_RVA, path.as_slice())], &[])
}

fn end_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| END_IAT + index * 8;
    a.lea(0x0D, END_PATH_RVA);
    a.mov_imm32(false, 2, (GENERIC_READ | GENERIC_WRITE) as u32);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.mov_imm32(false, 0, OPEN_EXISTING as u32);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.call_iat(slot(0));
    a.cmp_rax_u64(FILE_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, END_INFO_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(END_INFO_RVA);
    a.bytes(&[0x83, 0xF8, 0x20]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(END_INFO_RVA + 36);
    a.fail_if_rax_nonzero(&mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(4));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that seeks, lists, and forms a temp name. This is not a game binary.
pub fn guest_program_search() -> Vec<u8> {
    let path = utf16_z("guest.txt");
    let star = utf16_z("*");
    let dir = utf16_z("Game");
    let prefix = utf16_z("er");
    build_guest(
        "KERNEL32.dll",
        SEARCH_NAMES,
        &search_code(),
        &[
            (SEARCH_PATH_RVA, path.as_slice()),
            (SEARCH_STAR_RVA, star.as_slice()),
            (SEARCH_DIR_RVA, dir.as_slice()),
            (SEARCH_PREFIX_RVA, prefix.as_slice()),
        ],
        &[],
    )
}

fn search_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| SEARCH_IAT + index * 8;
    a.lea(0x0D, SEARCH_PATH_RVA);
    a.mov_imm32(false, 2, GENERIC_READ as u32);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.mov_imm32(false, 0, OPEN_EXISTING as u32);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.call_iat(slot(0));
    a.cmp_rax_u64(FILE_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.mov_imm32(false, 2, 1);
    a.lea_rex(0x4C, 0x05, SEARCH_PTR_RVA);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(SEARCH_PTR_RVA);
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, SEARCH_STAR_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, SEARCH_DATA_RVA);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.store_rsp_rax(0x28);
    a.call_iat(slot(3));
    a.cmp_rax_u64(FIND_HANDLE, &mut fail);

    a.mov_rcx_u64(FIND_HANDLE);
    a.call_iat(slot(4));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, SEARCH_DIR_RVA);
    a.lea(0x15, SEARCH_PREFIX_RVA);
    a.mov_imm32(true, 0, 1);
    a.lea_rex(0x4C, 0x0D, SEARCH_DATA_RVA);
    a.call_iat(slot(5));
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(SEARCH_DATA_RVA);
    a.bytes(&[0x83, 0xF8, b'\\']);
    fail.push(a.jcc32(5));
    a.ret_42(fail)
}

/// Synthetic program that reads and writes the console. This is not a game binary.
pub fn guest_program_conio() -> Vec<u8> {
    let text = utf16_z("Yo");
    build_guest("KERNEL32.dll", CONIO_NAMES, &conio_code(), &[(CONIO_TEXT_RVA, text.as_slice())], &[])
}

fn conio_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| CONIO_IAT + index * 8;
    a.call_iat(slot(0));
    a.cmp_rax_u64(CP_UTF8, &mut fail);

    a.mov_imm32(false, 1, STD_INPUT_HANDLE);
    a.call_iat(slot(1));
    a.cmp_rax_u64(STDIN_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, CONIO_BUF_RVA);
    a.mov_imm32(true, 0, 2);
    a.lea_rex(0x4C, 0x0D, CONIO_COUNT_RVA);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(CONIO_COUNT_RVA);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(CONIO_BUF_RVA);
    a.bytes(&[0x83, 0xF8, b'H']);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(CONIO_BUF_RVA + 2);
    a.bytes(&[0x83, 0xF8, b'i']);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 1, STD_OUTPUT_HANDLE);
    a.call_iat(slot(1));
    a.cmp_rax_u64(STDOUT_HANDLE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.lea(0x15, CONIO_TEXT_RVA);
    a.mov_imm32(true, 0, 2);
    a.lea_rex(0x4C, 0x0D, CONIO_COUNT_RVA);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(CONIO_COUNT_RVA);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 1, STD_OUTPUT_HANDLE);
    a.mov_imm32(false, 2, CONIO_STDOUT as u32);
    a.call_iat(slot(4));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_imm32(false, 1, STD_OUTPUT_HANDLE);
    a.call_iat(slot(1));
    a.cmp_rax_u64(CONIO_STDOUT, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that fills a `CPINFO`, classifies `A`, and compares it with `a`.
pub fn guest_program_locale() -> Vec<u8> {
    let upper = utf16_z("A");
    let lower = utf16_z("a");
    build_guest(
        "KERNEL32.dll",
        LOCALE_NAMES,
        &locale_code(),
        &[(LOCALE_UPPER_RVA, upper.as_slice()), (LOCALE_LOWER_RVA, lower.as_slice())],
        &[],
    )
}

fn locale_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| LOCALE_IAT + index * 8;
    a.mov_imm32(false, 1, CP_UTF8 as u32);
    a.lea(0x15, LOCALE_INFO_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(LOCALE_INFO_RVA);
    a.bytes(&[0x83, 0xF8, 0x04]);
    fail.push(a.jcc32(5));
    a.movzx_eax_byte_rip(LOCALE_INFO_RVA + 4);
    a.bytes(&[0x83, 0xF8, b'?']);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 1, CT_CTYPE1 as u32);
    a.lea(0x15, LOCALE_UPPER_RVA);
    a.mov_imm32(true, 0, 1);
    a.lea_rex(0x4C, 0x0D, LOCALE_TYPE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(LOCALE_TYPE_RVA);
    // 0x0381 does not fit in a signed imm8.
    a.mov_imm32(false, 1, (C1_UPPER | C1_XDIGIT | C1_ALPHA | C1_DEFINED) as u32);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));

    a.lea(0x0D, LOCALE_LOWER_RVA);
    a.bytes(&[0x48, 0x89, 0xCB]);
    a.bytes(&[0x33, 0xC9]);
    a.bytes(&[0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, LOCALE_UPPER_RVA);
    a.mov_imm32(true, 1, 1);
    a.bytes(&[0x48, 0x89, 0xD8]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 1);
    a.store_rsp_rax(0x28);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, NORM_IGNORECASE as u32);
    a.lea_rex(0x4C, 0x05, LOCALE_UPPER_RVA);
    a.mov_imm32(true, 1, 1);
    a.bytes(&[0x48, 0x89, 0xD8]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 1);
    a.store_rsp_rax(0x28);
    a.call_iat(slot(2));
    a.cmp_rax_i8(2, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that tries a critical section, records a thread, and looks up `kernel32`.
/// `CreateThread` does not run the start address.
pub fn guest_program_thread() -> Vec<u8> {
    let name = utf16_z("kernel32");
    build_guest("KERNEL32.dll", THREAD_NAMES, &thread_code(), &[(THREAD_NAME_RVA, name.as_slice())], &[])
}

fn thread_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| THREAD_IAT + index * 8;
    a.lea(0x0D, THREAD_CRIT_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.lea(0x0D, THREAD_CRIT_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(THREAD_CRIT_RVA + 12);
    a.bytes(&[0x83, 0xF8, 0x01]);
    fail.push(a.jcc32(5));
    a.lea(0x0D, THREAD_CRIT_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(THREAD_CRIT_RVA + 12);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 0, CREATE_SUSPENDED as u32);
    a.store_rsp_rax(0x20);
    a.lea(0x0D, THREAD_ID_RVA);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x28);
    a.bytes(&[0x33, 0xC9, 0x33, 0xD2]);
    a.mov_imm32(true, 0, 1);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot(2));
    a.cmp_rax_u64(THREAD_HANDLE_BASE, &mut fail);
    a.mov_eax_rip(THREAD_ID_RVA);
    a.mov_imm32(false, 1, THREAD_ID_BASE);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 1, MODULE_EX_UNCHANGED);
    a.lea(0x15, THREAD_NAME_RVA);
    a.lea_rex(0x4C, 0x05, THREAD_MOD_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(THREAD_MOD_RVA);
    a.cmp_rax_u64(MODULE_KERNEL32, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that reads narrow console input, records a control handler, and opens a pipe.
/// The handler is not called.
pub fn guest_program_pipe() -> Vec<u8> {
    build_guest("KERNEL32.dll", PIPE_NAMES, &pipe_code(), &[], &[])
}

fn pipe_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| PIPE_IAT + index * 8;
    a.mov_rcx_u64(STDIN_HANDLE);
    a.lea(0x15, PIPE_BUF_RVA);
    a.mov_imm32(true, 0, 2);
    a.lea_rex(0x4C, 0x0D, PIPE_COUNT_RVA);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(PIPE_COUNT_RVA);
    a.bytes(&[0x83, 0xF8, 0x02]);
    fail.push(a.jcc32(5));
    a.movzx_eax_byte_rip(PIPE_BUF_RVA);
    a.bytes(&[0x83, 0xF8, b'H']);
    fail.push(a.jcc32(5));
    a.movzx_eax_byte_rip(PIPE_BUF_RVA + 1);
    a.bytes(&[0x83, 0xF8, b'i']);
    fail.push(a.jcc32(5));

    a.mov_imm32(false, 1, 1);
    a.mov_imm32(false, 2, 1);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    a.lea(0x0D, PIPE_READ_RVA);
    a.lea(0x15, PIPE_WRITE_RVA);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(PIPE_READ_RVA);
    a.cmp_rax_u64(PIPE_READ_BASE, &mut fail);
    a.mov_rax_rip(PIPE_WRITE_RVA);
    a.cmp_rax_u64(PIPE_READ_BASE + 1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that peeks an empty pipe and reads a fixed disk.
/// The pipe still has no bytes to read.
pub fn guest_program_disk() -> Vec<u8> {
    build_guest("KERNEL32.dll", DISK_NAMES, &disk_code(), &[], &[])
}

fn disk_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| DISK_IAT + index * 8;
    a.lea(0x0D, DISK_READ_RVA);
    a.lea(0x15, DISK_WRITE_RVA);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);

    a.mov_rax_rip(DISK_READ_RVA);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.lea(0x0D, DISK_PEEK_RVA + 4);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x20);
    a.lea(0x0D, DISK_PEEK_RVA + 8);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x28);
    a.bytes(&[0x48, 0x89, 0xD9, 0x33, 0xD2, 0x45, 0x33, 0xC0]);
    a.lea_rex(0x4C, 0x0D, DISK_PEEK_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(DISK_PEEK_RVA);
    a.bytes(&[0x85, 0xC0]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(DISK_PEEK_RVA + 4);
    a.bytes(&[0x85, 0xC0]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(DISK_PEEK_RVA + 8);
    a.bytes(&[0x85, 0xC0]);
    fail.push(a.jcc32(5));

    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(DRIVE_FIXED as u8, &mut fail);

    a.bytes(&[0x33, 0xC9]);
    a.lea(0x15, DISK_FREE_RVA);
    a.lea_rex(0x4C, 0x05, DISK_TOTAL_RVA);
    a.lea_rex(0x4C, 0x0D, DISK_TOTAL_FREE_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(DISK_FREE_RVA);
    a.cmp_rax_u64(DISK_FREE, &mut fail);
    a.mov_rax_rip(DISK_TOTAL_RVA);
    a.cmp_rax_u64(DISK_TOTAL, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that reads cluster counts and records a cancelled pipe.
/// `GetOverlappedResult` does not complete an operation.
pub fn guest_program_io() -> Vec<u8> {
    build_guest("KERNEL32.dll", IO_NAMES, &io_code(), &[], &[])
}

fn io_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| IO_IAT + index * 8;
    a.lea(0x0D, IO_READ_RVA);
    a.lea(0x15, IO_WRITE_RVA);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(IO_READ_RVA);
    a.cmp_rax_u64(PIPE_READ_BASE, &mut fail);

    a.lea(0x0D, IO_TOTAL_RVA);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC9]);
    a.lea(0x15, IO_SECTORS_RVA);
    a.lea_rex(0x4C, 0x05, IO_BYTES_RVA);
    a.lea_rex(0x4C, 0x0D, IO_FREE_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(IO_SECTORS_RVA);
    a.cmp_rax_i8(SECTORS_PER_CLUSTER as u8, &mut fail);
    a.mov_eax_rip(IO_BYTES_RVA);
    a.mov_imm32(false, 1, BYTES_PER_SECTOR);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(IO_FREE_RVA);
    a.mov_imm32(false, 1, FREE_CLUSTERS);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(IO_TOTAL_RVA);
    a.mov_imm32(false, 1, TOTAL_CLUSTERS);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));

    a.mov_rax_rip(IO_READ_RVA);
    a.bytes(&[0x48, 0x89, 0xC1]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    a.mov_rax_rip(IO_READ_RVA);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.lea(0x15, IO_OVERLAPPED_RVA);
    a.lea_rex(0x4C, 0x05, IO_TRANSFERRED_RVA);
    a.bytes(&[0x45, 0x33, 0xC9, 0x48, 0x89, 0xD9]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_eax_rip(IO_TRANSFERRED_RVA);
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

/// Synthetic program that duplicates a pipe inside the current process.
/// The copy is a recorded handle, not a second cursor.
pub fn guest_program_handle() -> Vec<u8> {
    build_guest("KERNEL32.dll", HANDLE_NAMES, &handle_code(), &[], &[])
}

fn handle_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| HANDLE_IAT + index * 8;
    a.lea(0x0D, HANDLE_READ_RVA);
    a.lea(0x15, HANDLE_WRITE_RVA);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);

    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 1);
    a.store_rsp_rax(0x28);
    a.mov_imm32(false, 0, DUPLICATE_SAME_ACCESS);
    a.store_rsp_rax(0x30);
    a.mov_rax_rip(HANDLE_READ_RVA);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.lea_rex(0x4C, 0x0D, HANDLE_DUP_RVA);
    a.mov_rcx_u64(CURRENT_PROCESS);
    a.bytes(&[0x49, 0x89, 0xC8, 0x48, 0x89, 0xDA]);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(HANDLE_DUP_RVA);
    a.cmp_rax_u64(DUP_HANDLE_BASE, &mut fail);

    a.mov_rax_rip(HANDLE_DUP_RVA);
    a.bytes(&[0x48, 0x89, 0xC1]);
    a.mov_imm32(false, 2, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    a.mov_imm32(true, 0, HANDLE_FLAG_PROTECT_FROM_CLOSE);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that accepts the invariant locale, reads its language tag, and lowercases `Ab`.
pub fn guest_program_map() -> Vec<u8> {
    let src = utf16_z("Ab");
    build_guest("KERNEL32.dll", MAP_NAMES, &map_code(), &[(MAP_SRC_RVA, src.as_slice())], &[])
}

fn map_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| MAP_IAT + index * 8;
    a.mov_imm32(false, 1, LOCALE_INVARIANT as u32);
    a.mov_imm32(false, 2, LCID_SUPPORTED);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);

    a.mov_imm32(false, 1, LOCALE_INVARIANT as u32);
    a.mov_imm32(false, 2, LOCALE_SISO639LANGNAME);
    a.lea_rex(0x4C, 0x05, MAP_INFO_RVA);
    a.mov_imm32(true, 1, 8);
    a.call_iat(slot(1));
    a.cmp_rax_i8(3, &mut fail);
    a.movzx_eax_word_rip(MAP_INFO_RVA);
    a.cmp_rax_i8(b'i', &mut fail);
    a.movzx_eax_word_rip(MAP_INFO_RVA + 2);
    a.cmp_rax_i8(b'v', &mut fail);
    a.movzx_eax_word_rip(MAP_INFO_RVA + 4);
    a.cmp_rax_i8(0, &mut fail);

    a.lea(0x0D, MAP_DEST_RVA);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 3);
    a.store_rsp_rax(0x28);
    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, LCMAP_LOWERCASE);
    a.lea_rex(0x4C, 0x05, MAP_SRC_RVA);
    a.mov_imm32(true, 1, 0xFFFF_FFFF);
    a.call_iat(slot(2));
    a.cmp_rax_i8(3, &mut fail);
    a.movzx_eax_word_rip(MAP_DEST_RVA);
    a.cmp_rax_i8(b'a', &mut fail);
    a.movzx_eax_word_rip(MAP_DEST_RVA + 2);
    a.cmp_rax_i8(b'b', &mut fail);
    a.movzx_eax_word_rip(MAP_DEST_RVA + 4);
    a.cmp_rax_i8(0, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that reads the user and system locale ids.
/// Both are the invariant locale.
pub fn guest_program_lcid() -> Vec<u8> {
    build_guest("KERNEL32.dll", LCID_NAMES, &lcid_code(), &[], &[])
}

fn lcid_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    for index in 0..LCID_NAMES.len() as u32 {
        a.call_iat(LCID_IAT + index * 8);
        a.cmp_rax_i8(LOCALE_INVARIANT as u8, &mut fail);
    }
    a.ret_42(fail)
}

/// Synthetic program that enumerates the invariant locale and formats one `SYSTEMTIME`.
/// The callback is not called. Long date and year-month stay numeric.
pub fn guest_program_date() -> Vec<u8> {
    let mut stamp = Vec::new();
    for word in [2020u16, 1, 4, 2, 3, 4, 5, 6] {
        stamp.extend_from_slice(&word.to_le_bytes());
    }
    build_guest("KERNEL32.dll", DATE_NAMES, &date_code(), &[(DATE_ST_RVA, stamp.as_slice())], &[])
}

fn expect_ascii(a: &mut Asm, fail: &mut Vec<usize>, rva: u32, text: &str) {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    for (index, unit) in units.into_iter().enumerate() {
        a.movzx_eax_word_rip(rva + index as u32 * 2);
        a.cmp_rax_i8(unit as u8, fail);
    }
}

fn stamp_call(a: &mut Asm, fail: &mut Vec<usize>, out: u32, locale: u32, flags: u32, when: Option<u32>, slot: u32, count: u8) {
    a.lea(0x0D, out);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 16);
    a.store_rsp_rax(0x28);
    if locale == 0 {
        a.bytes(&[0x33, 0xC9]);
    } else {
        a.mov_imm32(false, 1, locale);
    }
    a.mov_imm32(false, 2, flags);
    match when {
        Some(rva) => a.lea_rex(0x4C, 0x05, rva),
        None => a.bytes(&[0x45, 0x33, 0xC0]),
    }
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot);
    a.cmp_rax_i8(count, fail);
}

fn date_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let date = DATE_IAT + 8;
    let time = DATE_IAT + 16;
    a.mov_imm32(false, 1, 1);
    a.mov_imm32(false, 2, LCID_SUPPORTED);
    a.call_iat(DATE_IAT);
    a.cmp_rax_i8(1, &mut fail);
    stamp_call(&mut a, &mut fail, DATE_OUT_RVA, 0, DATE_SHORTDATE, Some(DATE_ST_RVA), date, 11);
    expect_ascii(&mut a, &mut fail, DATE_OUT_RVA, "01/02/2020");
    stamp_call(&mut a, &mut fail, DATE_OUT_RVA, LOCALE_INVARIANT as u32, DATE_LONGDATE, Some(DATE_ST_RVA), date, 11);
    a.movzx_eax_word_rip(DATE_OUT_RVA);
    a.cmp_rax_i8(b'2', &mut fail);
    a.movzx_eax_word_rip(DATE_OUT_RVA + 8);
    a.cmp_rax_i8(b'-', &mut fail);
    stamp_call(&mut a, &mut fail, DATE_OUT_RVA, 0, DATE_YEARMONTH, Some(DATE_ST_RVA), date, 8);
    a.movzx_eax_word_rip(DATE_OUT_RVA);
    a.cmp_rax_i8(b'2', &mut fail);
    stamp_call(&mut a, &mut fail, DATE_OUT_RVA, 0, DATE_SHORTDATE, None, date, 11);
    stamp_call(&mut a, &mut fail, STAMP_OUT_RVA, LOCALE_INVARIANT as u32, TIME_FORCE24HOURFORMAT, Some(DATE_ST_RVA), time, 9);
    expect_ascii(&mut a, &mut fail, STAMP_OUT_RVA, "03:04:05");
    stamp_call(&mut a, &mut fail, STAMP_OUT_RVA, 0, TIME_NOSECONDS, Some(DATE_ST_RVA), time, 6);
    stamp_call(&mut a, &mut fail, STAMP_OUT_RVA, 0, TIME_NOMINUTESORSECONDS, Some(DATE_ST_RVA), time, 3);
    a.ret_42(fail)
}

/// Synthetic program that reads the fixed computer name and system directory.
pub fn guest_program_sysinfo() -> Vec<u8> {
    build_guest("KERNEL32.dll", SYSINFO_NAMES, &sysinfo_code(), &[], &[])
}

fn sysinfo_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.mov_dword_rip(SYSINFO_SIZE_RVA, 2);
    a.lea(0x0D, SYSINFO_NAME_RVA);
    a.lea(0x15, SYSINFO_SIZE_RVA);
    a.call_iat(SYSINFO_IAT);
    a.cmp_rax_i8(0, &mut fail);
    a.mov_eax_rip(SYSINFO_SIZE_RVA);
    a.cmp_rax_i8(3, &mut fail);
    a.mov_dword_rip(SYSINFO_SIZE_RVA, 8);
    a.lea(0x0D, SYSINFO_NAME_RVA);
    a.lea(0x15, SYSINFO_SIZE_RVA);
    a.call_iat(SYSINFO_IAT);
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(SYSINFO_SIZE_RVA);
    a.cmp_rax_i8(2, &mut fail);
    expect_ascii(&mut a, &mut fail, SYSINFO_NAME_RVA, COMPUTER_NAME);
    a.lea(0x0D, SYSINFO_DIR_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.call_iat(SYSINFO_IAT + 8);
    a.mov_imm32(false, 1, (SYSTEM_DIR.encode_utf16().count() + 1) as u32);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(SYSINFO_DIR_RVA);
    a.cmp_rax_i8(0, &mut fail);
    a.lea(0x0D, SYSINFO_DIR_RVA);
    a.mov_imm32(false, 2, 32);
    a.call_iat(SYSINFO_IAT + 8);
    a.mov_imm32(false, 1, SYSTEM_DIR.encode_utf16().count() as u32);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    expect_ascii(&mut a, &mut fail, SYSINFO_DIR_RVA, SYSTEM_DIR);
    a.ret_42(fail)
}

/// Synthetic program that copies a caller message and records a debug string.
/// There is no system message table.
pub fn guest_program_debug() -> Vec<u8> {
    let wide = utf16_z("Hi");
    let narrow = b"Hi\0".to_vec();
    build_guest(
        "KERNEL32.dll",
        DEBUG_NAMES,
        &debug_code(),
        &[(DEBUG_SRC_W_RVA, wide.as_slice()), (DEBUG_SRC_A_RVA, narrow.as_slice())],
        &[],
    )
}

fn debug_format(a: &mut Asm, fail: &mut Vec<usize>, out: u32, src: u32, slot: u32) {
    a.lea(0x0D, out);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(0x20);
    a.mov_imm32(false, 0, 8);
    a.store_rsp_rax(0x28);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x30);
    a.mov_imm32(false, 1, FORMAT_MESSAGE_FLAGS);
    a.lea(0x15, src);
    a.bytes(&[0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(slot);
    a.cmp_rax_i8(2, fail);
}

fn debug_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    debug_format(&mut a, &mut fail, DEBUG_OUT_W_RVA, DEBUG_SRC_W_RVA, DEBUG_IAT);
    expect_ascii(&mut a, &mut fail, DEBUG_OUT_W_RVA, "Hi");
    a.lea(0x0D, DEBUG_SRC_W_RVA);
    a.call_iat(DEBUG_IAT + 8);
    a.cmp_rax_i8(0, &mut fail);
    debug_format(&mut a, &mut fail, DEBUG_OUT_A_RVA, DEBUG_SRC_A_RVA, DEBUG_IAT + 16);
    a.movzx_eax_byte_rip(DEBUG_OUT_A_RVA);
    a.cmp_rax_i8(b'H', &mut fail);
    a.movzx_eax_byte_rip(DEBUG_OUT_A_RVA + 1);
    a.cmp_rax_i8(b'i', &mut fail);
    a.movzx_eax_byte_rip(DEBUG_OUT_A_RVA + 2);
    a.cmp_rax_i8(0, &mut fail);
    a.lea(0x0D, DEBUG_SRC_A_RVA);
    a.call_iat(DEBUG_IAT + 24);
    a.cmp_rax_i8(0, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that copies a file time through UTC and reads a zero time zone.
pub fn guest_program_zone() -> Vec<u8> {
    let file = clock::UNIX_EPOCH_FILETIME.to_le_bytes();
    let mut stamp = Vec::new();
    for word in [2020u16, 1, 4, 2, 3, 4, 5, 6] {
        stamp.extend_from_slice(&word.to_le_bytes());
    }
    build_guest(
        "KERNEL32.dll",
        ZONE_NAMES,
        &zone_code(),
        &[(ZONE_FILE_RVA, file.as_slice()), (ZONE_ST_RVA, stamp.as_slice())],
        &[],
    )
}

fn zone_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.lea(0x0D, ZONE_FILE_RVA);
    a.lea(0x15, ZONE_LOCAL_RVA);
    a.call_iat(ZONE_IAT);
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(ZONE_FILE_RVA);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.mov_rax_rip(ZONE_LOCAL_RVA);
    a.bytes(&[0x48, 0x39, 0xD8]);
    fail.push(a.jcc32(5));
    a.lea(0x0D, ZONE_FILE_RVA);
    a.lea(0x15, ZONE_BACK_RVA);
    a.call_iat(ZONE_IAT + 8);
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(ZONE_BACK_RVA);
    a.bytes(&[0x48, 0x39, 0xD8]);
    fail.push(a.jcc32(5));
    a.lea(0x0D, ZONE_INFO_RVA);
    a.call_iat(ZONE_IAT + 16);
    a.cmp_rax_i8(0, &mut fail);
    a.mov_eax_rip(ZONE_INFO_RVA);
    a.cmp_rax_i8(0, &mut fail);
    a.bytes(&[0x33, 0xC9]);
    a.lea(0x15, ZONE_ST_RVA);
    a.lea_rex(0x4C, 0x05, ZONE_SYS_RVA);
    a.call_iat(ZONE_IAT + 24);
    a.cmp_rax_i8(1, &mut fail);
    a.movzx_eax_word_rip(ZONE_SYS_RVA);
    a.mov_imm32(false, 1, 2020);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.movzx_eax_word_rip(ZONE_SYS_RVA + 6);
    a.cmp_rax_i8(2, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that records an exception filter and does not call it.
pub fn guest_program_exc() -> Vec<u8> {
    let record = GUEST_IMAGE_BASE + EXC_RECORD_RVA as u64;
    let mut info = Vec::new();
    info.extend_from_slice(&record.to_le_bytes());
    info.extend_from_slice(&record.to_le_bytes());
    build_guest(
        "KERNEL32.dll",
        EXC_NAMES,
        &exc_code(),
        &[(EXC_HANDLER_RVA, &[0xC3])],
        &[(EXC_INFO_RVA, info.as_slice()), (EXC_RECORD_RVA, &EXC_CODE.to_le_bytes())],
    )
}

fn exc_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.mov_imm32(false, 1, EXC_CODE);
    a.bytes(&[0x33, 0xD2, 0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(EXC_IAT);
    a.fail_if_rax_nonzero(&mut fail);
    a.lea(0x0D, EXC_HANDLER_RVA);
    a.call_iat(EXC_IAT + 8);
    a.fail_if_rax_nonzero(&mut fail);
    a.lea(0x0D, EXC_INFO_RVA);
    a.call_iat(EXC_IAT + 16);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_imm32(false, 1, 1);
    a.lea(0x15, EXC_HANDLER_RVA);
    a.call_iat(EXC_IAT + 24);
    a.fail_if_rax_zero(&mut fail);
    a.bytes(&[0x48, 0x89, 0xC3, 0x48, 0x89, 0xD9]);
    a.call_iat(EXC_IAT + 32);
    a.cmp_rax_i8(1, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that captures an empty context and finds no unwind entry.
pub fn guest_program_rtl() -> Vec<u8> {
    build_guest("KERNEL32.dll", RTL_NAMES, &rtl_code(), &[], &[])
}

fn rtl_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.lea(0x0D, RTL_CTX_RVA);
    a.call_iat(RTL_IAT);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_eax_rip(RTL_CTX_RVA + CONTEXT_FLAGS_OFF as u32);
    a.mov_imm32(false, 1, CONTEXT_AMD64);
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.mov_eax_rip(RTL_CTX_RVA + CONTEXT_RIP_OFF as u32);
    a.cmp_rax_i8(0, &mut fail);
    a.mov_rcx_u64(GUEST_IMAGE_BASE);
    a.lea(0x15, RTL_BASE_RVA);
    a.bytes(&[0x45, 0x33, 0xC0]);
    a.call_iat(RTL_IAT + 8);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(RTL_BASE_RVA);
    a.cmp_rax_u64(GUEST_IMAGE_BASE, &mut fail);
    a.mov_rcx_u64(GUEST_IMAGE_BASE);
    a.lea(0x15, RTL_BASE_RVA);
    a.call_iat(RTL_IAT + 16);
    a.cmp_rax_u64(GUEST_IMAGE_BASE, &mut fail);
    a.ret_42(fail)
}

/// Synthetic program that asks for an unwind and keeps the context byte.
pub fn guest_program_unw() -> Vec<u8> {
    build_guest("KERNEL32.dll", UNW_NAMES, &unw_code(), &[], &[(UNW_CTX_RVA, &[UNW_MARK])])
}

fn unw_store(a: &mut Asm, rva: u32, disp: u8) {
    a.lea(0x0D, rva);
    a.bytes(&[0x48, 0x89, 0xC8]);
    a.store_rsp_rax(disp);
}

fn unw_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.mov_dword_rip(UNW_DATA_RVA, 0xFFFF_FFFF);
    a.mov_dword_rip(UNW_FRAME_RVA, 0xFFFF_FFFF);
    unw_store(&mut a, UNW_CTX_RVA, 0x20);
    unw_store(&mut a, UNW_DATA_RVA, 0x28);
    unw_store(&mut a, UNW_FRAME_RVA, 0x30);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x38);
    a.mov_rcx_u64(GUEST_IMAGE_BASE);
    a.bytes(&[0x48, 0x89, 0xCA, 0x49, 0x89, 0xC8, 0x33, 0xC9, 0x45, 0x33, 0xC9]);
    a.call_iat(UNW_IAT);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(UNW_DATA_RVA);
    a.cmp_rax_i8(0, &mut fail);
    a.mov_rax_rip(UNW_FRAME_RVA);
    a.cmp_rax_i8(0, &mut fail);
    a.movzx_eax_byte_rip(UNW_CTX_RVA);
    a.mov_imm32(false, 1, u32::from(UNW_MARK));
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.mov_rcx_u64(GUEST_IMAGE_BASE);
    a.bytes(&[0x48, 0x89, 0xCA, 0x33, 0xC9, 0x45, 0x33, 0xC0, 0x45, 0x33, 0xC9]);
    a.call_iat(UNW_IAT + 8);
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_byte_rip(UNW_CTX_RVA);
    a.mov_imm32(false, 1, u32::from(UNW_MARK));
    a.bytes(&[0x39, 0xC8]);
    fail.push(a.jcc32(5));
    a.ret_42(fail)
}

/// Synthetic program that round-trips a pointer cookie and reads no debugger.
pub fn guest_program_cookie() -> Vec<u8> {
    build_guest("KERNEL32.dll", COOKIE_NAMES, &cookie_code(), &[], &[])
}

fn cookie_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    a.mov_imm32(false, 1, COOKIE_PLAIN as u32);
    a.call_iat(COOKIE_IAT);
    a.bytes(&[0x48, 0x89, 0xC3]);
    a.cmp_rax_u64(POINTER_COOKIE ^ COOKIE_PLAIN, &mut fail);
    a.bytes(&[0x48, 0x89, 0xD9]);
    a.call_iat(COOKIE_IAT + 8);
    a.cmp_rax_u64(COOKIE_PLAIN, &mut fail);
    a.bytes(&[0x33, 0xC9]);
    a.call_iat(COOKIE_IAT + 16);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_imm32(false, 1, 1);
    a.call_iat(COOKIE_IAT + 24);
    a.fail_if_rax_nonzero(&mut fail);
    a.ret_42(fail)
}

fn hint_span(name: &str) -> u32 {
    let n = 2 + name.len() + 1;
    (n + (n & 1)) as u32
}

fn build_guest(dll: &str, names: &[&str], code: &[u8], rdata: &[(u32, &[u8])], data: &[(u32, &[u8])]) -> Vec<u8> {
    assert!(code.len() <= 0x400, "code is {} bytes", code.len());
    let lfanew = 0x80usize;
    let opt_size = PE32PLUS_FIXED_SIZE + 16 * DATA_DIRECTORY_SIZE;
    let sec_off = lfanew + 4 + COFF_HEADER_SIZE + opt_size;
    let headers = 0x400usize;
    let text_raw = 0x400usize;
    let rdata_raw = 0x800usize;
    let data_raw = 0xC00usize;
    let raw_size = 0x400usize;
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
    file[text_raw..text_raw + code.len()].copy_from_slice(code);

    let n = names.len();
    let int_rva = 0x2028u32;
    let iat = int_rva + ((n + 1) * 8) as u32;
    let iat_end = iat + (n * 8) as u32;
    let dll_rva = (iat_end + 15) & !15;
    let mut hint = dll_rva + 32;
    let mut hints = Vec::with_capacity(n);
    for name in names {
        hints.push(hint);
        hint += hint_span(name);
    }
    assert!(hint <= 0x2400, "import names end at {hint:#x}");
    for (rva, _) in rdata {
        assert!(*rva >= hint, "rdata {rva:#x} overlaps import names ending {hint:#x}");
    }

    let r = rdata_raw;
    put32(&mut file, r, int_rva);
    put32(&mut file, r + 12, dll_rva);
    put32(&mut file, r + 16, iat);
    for (i, hint_rva) in hints.iter().enumerate() {
        put64(&mut file, r + (int_rva - 0x2000) as usize + i * 8, *hint_rva as u64);
        put64(&mut file, r + (iat - 0x2000) as usize + i * 8, *hint_rva as u64);
    }
    write_cstr(&mut file, r + (dll_rva - 0x2000) as usize, dll.as_bytes());
    for (name, hint_rva) in names.iter().zip(hints.iter()) {
        write_hint_name(&mut file, r + (*hint_rva - 0x2000) as usize, name.as_bytes());
    }
    for (rva, bytes) in rdata {
        let off = r + (*rva - 0x2000) as usize;
        file[off..off + bytes.len()].copy_from_slice(bytes);
    }
    for (rva, bytes) in data {
        let off = data_raw + (*rva - 0x3000) as usize;
        file[off..off + bytes.len()].copy_from_slice(bytes);
    }
    file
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

/// IAT base of [`guest_program_timer_queue`].
pub const TIMER_QUEUE_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_timer_queue`], in call order.
pub const TIMER_QUEUE_NAMES: &[&str] = &[
    "CreateTimerQueueTimer",
    "GetLogicalProcessorInformation",
    "CreateTimerQueue",
    "InitializeSListHead",
];
/// `.data` handle written by `CreateTimerQueueTimer`.
pub const TIMER_QUEUE_TIMER_RVA: u32 = 0x3000;
/// `.data` dword used as `GetLogicalProcessorInformation` `ReturnLength`.
pub const TIMER_QUEUE_LEN_RVA: u32 = 0x3008;
/// `.data` one `SYSTEM_LOGICAL_PROCESSOR_INFORMATION` record.
pub const TIMER_QUEUE_INFO_RVA: u32 = 0x3010;
/// `.data` x64 `SLIST_HEADER` zeroed by `InitializeSListHead`.
pub const TIMER_QUEUE_SLIST_RVA: u32 = 0x3040;

/// Synthetic program that records a timer queue and a timer, reads one fixed
/// processor record, and zeroes an SList head. No host timer is armed.
pub fn guest_program_timer_queue() -> Vec<u8> {
    let slist = [0xFFu8; SLIST_HEADER_CB as usize];
    build_guest(
        "KERNEL32.dll",
        TIMER_QUEUE_NAMES,
        &timer_queue_code(),
        &[],
        &[(TIMER_QUEUE_SLIST_RVA, slist.as_slice())],
    )
}

fn timer_queue_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| TIMER_QUEUE_IAT + index * 8;

    // CreateTimerQueueTimer(phNewTimer, TimerQueue=0, Callback=0, Parameter=0,
    //                       DueTime=0, Period=0, Flags=0). No callback runs.
    a.mov_imm32(false, 0, 0);
    a.store_rsp_rax(0x20);
    a.store_rsp_rax(0x28);
    a.store_rsp_rax(0x30);
    a.lea(0x0D, TIMER_QUEUE_TIMER_RVA);
    a.bytes(&[0x33, 0xD2]);
    a.bytes(&[0x45, 0x33, 0xC0]);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(TIMER_QUEUE_TIMER_RVA);
    a.cmp_rax_u64(TIMER_HANDLE_BASE, &mut fail);

    // GetLogicalProcessorInformation: a short buffer reports the required 32 bytes.
    a.mov_dword_rip(TIMER_QUEUE_LEN_RVA, 8);
    a.lea(0x0D, TIMER_QUEUE_INFO_RVA);
    a.lea(0x15, TIMER_QUEUE_LEN_RVA);
    a.call_iat(slot(1));
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_eax_rip(TIMER_QUEUE_LEN_RVA);
    a.cmp_rax_i8(SYSTEM_LPI_CB as u8, &mut fail);

    // A full buffer receives one synthetic processor record.
    a.mov_dword_rip(TIMER_QUEUE_LEN_RVA, SYSTEM_LPI_CB as u32);
    a.lea(0x0D, TIMER_QUEUE_INFO_RVA);
    a.lea(0x15, TIMER_QUEUE_LEN_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(TIMER_QUEUE_LEN_RVA);
    a.cmp_rax_i8(SYSTEM_LPI_CB as u8, &mut fail);
    a.mov_rax_rip(TIMER_QUEUE_INFO_RVA);
    a.cmp_rax_u64(SYSTEM_LPI_PROCESSOR_MASK, &mut fail);
    a.mov_eax_rip(TIMER_QUEUE_INFO_RVA + 8);
    a.fail_if_rax_nonzero(&mut fail);

    // CreateTimerQueue() returns the first queue handle.
    a.call_iat(slot(2));
    a.cmp_rax_u64(TIMER_QUEUE_HANDLE_BASE, &mut fail);

    // InitializeSListHead zeroes the 16-byte SLIST_HEADER and returns 0.
    a.lea(0x0D, TIMER_QUEUE_SLIST_RVA);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(TIMER_QUEUE_SLIST_RVA);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(TIMER_QUEUE_SLIST_RVA + 8);
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_proc_info`].
pub const PROC_INFO_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_proc_info`], in call order.
pub const PROC_INFO_NAMES: &[&str] = &[
    "IsProcessorFeaturePresent",
    "ChangeTimerQueueTimer",
    "GetNativeSystemInfo",
    "GetNumaHighestNodeNumber",
];
/// `.data` x64 `SYSTEM_INFO` written by `GetNativeSystemInfo`.
pub const PROC_INFO_SYSINFO_RVA: u32 = 0x3000;
/// `.data` dword written by `GetNumaHighestNodeNumber`.
pub const PROC_INFO_NUMA_RVA: u32 = 0x3040;

/// Synthetic program that checks a fixed processor feature, records a timer
/// change, reads one fixed `SYSTEM_INFO`, and reads the single node number.
pub fn guest_program_proc_info() -> Vec<u8> {
    let sysinfo = [0xFFu8; SYSTEM_INFO_CB as usize];
    let numa = [0xFFu8; 4];
    build_guest(
        "KERNEL32.dll",
        PROC_INFO_NAMES,
        &proc_info_code(),
        &[],
        &[
            (PROC_INFO_SYSINFO_RVA, sysinfo.as_slice()),
            (PROC_INFO_NUMA_RVA, numa.as_slice()),
        ],
    )
}

fn proc_info_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| PROC_INFO_IAT + index * 8;

    // IsProcessorFeaturePresent(PF_SSE3_INSTRUCTIONS_AVAILABLE) returns 1.
    a.mov_imm32(false, 1, PF_SSE3_INSTRUCTIONS_AVAILABLE);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);

    // ChangeTimerQueueTimer(queue, timer, 100, 10) records the change and returns 1.
    a.mov_rcx_u64(TIMER_QUEUE_HANDLE_BASE);
    a.bytes(&[0x48, 0xBA]);
    a.bytes(&TIMER_HANDLE_BASE.to_le_bytes());
    a.mov_imm32(true, 0, 100);
    a.mov_imm32(true, 1, 10);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    // GetNativeSystemInfo writes the fixed 48-byte x64 SYSTEM_INFO.
    a.lea(0x0D, PROC_INFO_SYSINFO_RVA);
    a.call_iat(slot(2));
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_word_rip(PROC_INFO_SYSINFO_RVA);
    a.cmp_rax_i8(SYSTEM_INFO_ARCH as u8, &mut fail);
    a.mov_eax_rip(PROC_INFO_SYSINFO_RVA + 4);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_PAGE_SIZE), &mut fail);
    a.mov_rax_rip(PROC_INFO_SYSINFO_RVA + 8);
    a.cmp_rax_u64(SYSTEM_INFO_MIN_ADDR, &mut fail);
    a.mov_rax_rip(PROC_INFO_SYSINFO_RVA + 16);
    a.cmp_rax_u64(SYSTEM_INFO_MAX_ADDR, &mut fail);
    a.mov_rax_rip(PROC_INFO_SYSINFO_RVA + 24);
    a.cmp_rax_u64(SYSTEM_INFO_PROCESSOR_MASK, &mut fail);
    a.mov_eax_rip(PROC_INFO_SYSINFO_RVA + 32);
    a.cmp_rax_i8(SYSTEM_INFO_PROCESSORS as u8, &mut fail);
    a.mov_eax_rip(PROC_INFO_SYSINFO_RVA + 36);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_PROCESSOR_TYPE), &mut fail);
    a.mov_eax_rip(PROC_INFO_SYSINFO_RVA + 40);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_GRANULARITY), &mut fail);
    a.movzx_eax_word_rip(PROC_INFO_SYSINFO_RVA + 44);
    a.cmp_rax_i8(SYSTEM_INFO_LEVEL as u8, &mut fail);
    a.movzx_eax_word_rip(PROC_INFO_SYSINFO_RVA + 46);
    a.fail_if_rax_nonzero(&mut fail);

    // GetNumaHighestNodeNumber writes 0 and returns 1.
    a.lea(0x0D, PROC_INFO_NUMA_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(PROC_INFO_NUMA_RVA);
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_wait_info`].
pub const WAIT_INFO_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_wait_info`], in call order.
pub const WAIT_INFO_NAMES: &[&str] = &[
    "RegisterWaitForSingleObject",
    "DeleteTimerQueueTimer",
    "UnregisterWait",
    "GetVersionExW",
];
/// `.data` wait handle written by `RegisterWaitForSingleObject`.
pub const WAIT_INFO_WAIT_RVA: u32 = 0x3000;
/// `.data` x64 `OSVERSIONINFOEXW` written by `GetVersionExW`.
pub const WAIT_INFO_VERS_RVA: u32 = 0x3040;

/// Synthetic program that records a wait, deletes a timer, unregisters the
/// wait, and reads one fixed Windows version record. No callback runs.
pub fn guest_program_wait_info() -> Vec<u8> {
    let wait = [0xFFu8; 8];
    let version = [0xFFu8; VERSION_EX_W_CB as usize];
    build_guest(
        "KERNEL32.dll",
        WAIT_INFO_NAMES,
        &wait_info_code(),
        &[],
        &[
            (WAIT_INFO_WAIT_RVA, wait.as_slice()),
            (WAIT_INFO_VERS_RVA, version.as_slice()),
        ],
    )
}

fn wait_info_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| WAIT_INFO_IAT + index * 8;

    // RegisterWaitForSingleObject(&wait, 0x60, 0x2000, 0, 1000, 0) returns 1.
    a.mov_imm32(false, 0, 1000);
    a.store_rsp_rax(0x20);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x28);
    a.lea(0x0D, WAIT_INFO_WAIT_RVA);
    a.mov_imm32(false, 2, 0x60);
    a.mov_imm32(true, 0, 0x2000);
    a.bytes(&[0x45, 0x33, 0xC9]);
    a.call_iat(slot(0));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(WAIT_INFO_WAIT_RVA);
    a.cmp_rax_u64(WAIT_HANDLE_BASE, &mut fail);

    // DeleteTimerQueueTimer(queue, timer, 0) records the deletion and returns 1.
    a.mov_rcx_u64(TIMER_QUEUE_HANDLE_BASE);
    a.bytes(&[0x48, 0xBA]);
    a.bytes(&TIMER_HANDLE_BASE.to_le_bytes());
    a.mov_imm32(true, 0, 0);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    // UnregisterWait consumes the recorded wait handle and returns 1.
    a.mov_rax_rip(WAIT_INFO_WAIT_RVA);
    a.bytes(&[0x48, 0x89, 0xC1]);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);

    // GetVersionExW writes the fixed OSVERSIONINFOEXW fields.
    a.mov_dword_rip(WAIT_INFO_VERS_RVA, VERSION_EX_W_CB as u32);
    a.lea(0x0D, WAIT_INFO_VERS_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(WAIT_INFO_VERS_RVA);
    a.cmp_rax_u64(VERSION_EX_W_CB, &mut fail);
    a.mov_eax_rip(WAIT_INFO_VERS_RVA + 4);
    a.cmp_rax_i8(VERSION_MAJOR as u8, &mut fail);
    a.mov_eax_rip(WAIT_INFO_VERS_RVA + 8);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_eax_rip(WAIT_INFO_VERS_RVA + 12);
    a.cmp_rax_u64(u64::from(VERSION_BUILD), &mut fail);
    a.mov_eax_rip(WAIT_INFO_VERS_RVA + 16);
    a.cmp_rax_i8(VERSION_PLATFORM as u8, &mut fail);
    a.mov_rax_rip(WAIT_INFO_VERS_RVA + 20);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(WAIT_INFO_VERS_RVA + 268);
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_word_rip(WAIT_INFO_VERS_RVA + 276);
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_word_rip(WAIT_INFO_VERS_RVA + 280);
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_byte_rip(WAIT_INFO_VERS_RVA + 282);
    a.cmp_rax_i8(VERSION_PRODUCT_TYPE, &mut fail);
    a.movzx_eax_byte_rip(WAIT_INFO_VERS_RVA + 283);
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_slist`].
pub const SLIST_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_slist`], in call order.
pub const SLIST_NAMES: &[&str] = &[
    "InterlockedPopEntrySList",
    "InterlockedPushEntrySList",
    "InterlockedFlushSList",
    "QueryDepthSList",
];
/// `.data` x64 `SLIST_HEADER` used by the SList thunks.
pub const SLIST_HEADER_RVA: u32 = 0x3000;
/// `.data` first 8-byte `SLIST_ENTRY`.
pub const SLIST_ENTRY1_RVA: u32 = 0x3040;
/// `.data` second 8-byte `SLIST_ENTRY`.
pub const SLIST_ENTRY2_RVA: u32 = 0x3050;

/// Synthetic program that pushes two entries, queries depth, pops, flushes,
/// then checks an empty list. The header packs depth in qword0's low 16 bits
/// and `head << 4` in qword1; entries hold a raw 8-byte Next pointer.
pub fn guest_program_slist() -> Vec<u8> {
    let header = [0u8; SLIST_HEADER_CB as usize];
    let entry = [0xFFu8; SLIST_ENTRY_CB as usize];
    build_guest(
        "KERNEL32.dll",
        SLIST_NAMES,
        &slist_code(),
        &[],
        &[
            (SLIST_HEADER_RVA, header.as_slice()),
            (SLIST_ENTRY1_RVA, entry.as_slice()),
            (SLIST_ENTRY2_RVA, entry.as_slice()),
        ],
    )
}

fn slist_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| SLIST_IAT + index * 8;
    let entry1_va = GUEST_IMAGE_BASE + SLIST_ENTRY1_RVA as u64;
    let entry2_va = GUEST_IMAGE_BASE + SLIST_ENTRY2_RVA as u64;

    // Push entry1: old head 0, depth 1, packed head, Next = 0.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.lea(0x15, SLIST_ENTRY1_RVA);
    a.call_iat(slot(1));
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA);
    a.cmp_rax_u64(1, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA + 8);
    a.cmp_rax_u64(entry1_va << 4, &mut fail);
    a.mov_rax_rip(SLIST_ENTRY1_RVA);
    a.fail_if_rax_nonzero(&mut fail);

    // QueryDepthSList reports one entry.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    // Push entry2: old head entry1, depth 2, entry2.Next = entry1.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.lea(0x15, SLIST_ENTRY2_RVA);
    a.call_iat(slot(1));
    a.cmp_rax_u64(entry1_va, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA);
    a.cmp_rax_u64(2, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA + 8);
    a.cmp_rax_u64(entry2_va << 4, &mut fail);
    a.mov_rax_rip(SLIST_ENTRY2_RVA);
    a.cmp_rax_u64(entry1_va, &mut fail);

    // Pop returns entry2 and leaves entry1 at the head with depth 1.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.call_iat(slot(0));
    a.cmp_rax_u64(entry2_va, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA);
    a.cmp_rax_u64(1, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA + 8);
    a.cmp_rax_u64(entry1_va << 4, &mut fail);

    // Flush returns entry1 and zeroes all 16 header bytes.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.call_iat(slot(2));
    a.cmp_rax_u64(entry1_va, &mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA);
    a.fail_if_rax_nonzero(&mut fail);
    a.mov_rax_rip(SLIST_HEADER_RVA + 8);
    a.fail_if_rax_nonzero(&mut fail);

    // An empty list reports depth 0 and pops 0.
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);
    a.lea(0x0D, SLIST_HEADER_RVA);
    a.call_iat(slot(0));
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_cleanup`].
pub const CLEANUP_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_cleanup`], in call order.
pub const CLEANUP_NAMES: &[&str] = &[
    "UnregisterWaitEx",
    "LocalFree",
    "GetSystemInfo",
    "QueueUserAPC",
];
/// `.data` x64 `SYSTEM_INFO` written by `GetSystemInfo`.
pub const CLEANUP_SYSINFO_RVA: u32 = 0x3000;

/// Synthetic program that checks an unknown wait cleanup, an empty local free,
/// one fixed `SYSTEM_INFO`, and a recorded user APC for the current thread.
/// No callback runs.
pub fn guest_program_cleanup() -> Vec<u8> {
    let sysinfo = [0xFFu8; SYSTEM_INFO_CB as usize];
    build_guest(
        "KERNEL32.dll",
        CLEANUP_NAMES,
        &cleanup_code(),
        &[],
        &[(CLEANUP_SYSINFO_RVA, sysinfo.as_slice())],
    )
}

fn cleanup_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| CLEANUP_IAT + index * 8;

    // UnregisterWaitEx(0, 0) returns 0 for an unknown wait.
    a.bytes(&[0x33, 0xC9, 0x33, 0xD2]);
    a.call_iat(slot(0));
    a.fail_if_rax_nonzero(&mut fail);

    // LocalFree(0) returns 0.
    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(1));
    a.fail_if_rax_nonzero(&mut fail);

    // GetSystemInfo writes the fixed 48-byte x64 SYSTEM_INFO.
    a.lea(0x0D, CLEANUP_SYSINFO_RVA);
    a.call_iat(slot(2));
    a.fail_if_rax_nonzero(&mut fail);
    a.movzx_eax_word_rip(CLEANUP_SYSINFO_RVA);
    a.cmp_rax_i8(SYSTEM_INFO_ARCH as u8, &mut fail);
    a.mov_eax_rip(CLEANUP_SYSINFO_RVA + 4);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_PAGE_SIZE), &mut fail);
    a.mov_rax_rip(CLEANUP_SYSINFO_RVA + 8);
    a.cmp_rax_u64(SYSTEM_INFO_MIN_ADDR, &mut fail);
    a.mov_rax_rip(CLEANUP_SYSINFO_RVA + 16);
    a.cmp_rax_u64(SYSTEM_INFO_MAX_ADDR, &mut fail);
    a.mov_rax_rip(CLEANUP_SYSINFO_RVA + 24);
    a.cmp_rax_u64(SYSTEM_INFO_PROCESSOR_MASK, &mut fail);
    a.mov_eax_rip(CLEANUP_SYSINFO_RVA + 32);
    a.cmp_rax_i8(SYSTEM_INFO_PROCESSORS as u8, &mut fail);
    a.mov_eax_rip(CLEANUP_SYSINFO_RVA + 36);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_PROCESSOR_TYPE), &mut fail);
    a.mov_eax_rip(CLEANUP_SYSINFO_RVA + 40);
    a.cmp_rax_u64(u64::from(SYSTEM_INFO_GRANULARITY), &mut fail);
    a.movzx_eax_word_rip(CLEANUP_SYSINFO_RVA + 44);
    a.cmp_rax_i8(SYSTEM_INFO_LEVEL as u8, &mut fail);
    a.movzx_eax_word_rip(CLEANUP_SYSINFO_RVA + 46);
    a.fail_if_rax_nonzero(&mut fail);

    // QueueUserAPC(0x2000, current thread, 0x55) records the APC and returns 1.
    a.mov_rcx_u64(0x2000);
    a.bytes(&[0x48, 0xBA]);
    a.bytes(&CURRENT_THREAD.to_le_bytes());
    a.mov_imm32(true, 0, 0x55);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_ver_global`].
pub const VER_GLOBAL_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_ver_global`], in call order.
pub const VER_GLOBAL_NAMES: &[&str] = &[
    "VerSetConditionMask",
    "VerifyVersionInfoW",
    "GlobalAlloc",
    "GlobalLock",
];
/// `.data` x64 `OSVERSIONINFOEXW` checked by `VerifyVersionInfoW`.
pub const VER_GLOBAL_INFO_RVA: u32 = 0x3000;

/// Synthetic program that sets a major/minor condition mask, verifies the
/// fixed version record, records a moveable global allocation, and locks it.
pub fn guest_program_ver_global() -> Vec<u8> {
    let mut info = vec![0u8; VERSION_EX_W_CB as usize];
    info[0..4].copy_from_slice(&(VERSION_EX_W_CB as u32).to_le_bytes());
    info[4..8].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
    info[8..12].copy_from_slice(&VERSION_MINOR.to_le_bytes());
    info[12..16].copy_from_slice(&VERSION_BUILD.to_le_bytes());
    info[16..20].copy_from_slice(&VERSION_PLATFORM.to_le_bytes());
    info[276..278].copy_from_slice(&0u16.to_le_bytes());
    info[278..280].copy_from_slice(&0u16.to_le_bytes());
    info[280..282].copy_from_slice(&0u16.to_le_bytes());
    info[282] = VERSION_PRODUCT_TYPE;
    build_guest(
        "KERNEL32.dll",
        VER_GLOBAL_NAMES,
        &ver_global_code(),
        &[],
        &[(VER_GLOBAL_INFO_RVA, info.as_slice())],
    )
}

fn ver_global_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| VER_GLOBAL_IAT + index * 8;
    let type_mask = VER_MAJORVERSION | VER_MINORVERSION;
    let cond_mask = (VER_GREATER_EQUAL << 3) | VER_GREATER_EQUAL;

    // VerSetConditionMask(0, major|minor, >=) writes both lanes and returns 0x1b.
    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, type_mask);
    a.mov_imm32(true, 0, VER_GREATER_EQUAL as u32);
    a.call_iat(slot(0));
    a.cmp_rax_u64(cond_mask, &mut fail);

    // VerifyVersionInfoW accepts the fixed 10.0 record against 10.0.
    a.lea(0x0D, VER_GLOBAL_INFO_RVA);
    a.mov_imm32(false, 2, type_mask);
    a.mov_imm32(true, 0, cond_mask as u32);
    a.call_iat(slot(1));
    a.cmp_rax_i8(1, &mut fail);

    // GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64) returns the first handle.
    a.mov_imm32(false, 1, (GMEM_MOVEABLE | GMEM_ZEROINIT) as u32);
    a.mov_imm32(false, 2, 64);
    a.call_iat(slot(2));
    a.cmp_rax_u64(GLOBAL_HANDLE_BASE, &mut fail);

    // GlobalLock returns the first synthetic pointer.
    a.mov_rcx_u64(GLOBAL_HANDLE_BASE);
    a.call_iat(slot(3));
    a.cmp_rax_u64(GLOBAL_PTR_BASE, &mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_local_affinity`].
pub const LOCAL_AFFINITY_IAT: u32 = 0x2050;
/// KERNEL32 names imported by [`guest_program_local_affinity`], in call order.
pub const LOCAL_AFFINITY_NAMES: &[&str] = &[
    "GlobalUnlock",
    "LocalAlloc",
    "GetProcessAffinityMask",
    "SetProcessAffinityMask",
];
/// `.data` process affinity mask written by `GetProcessAffinityMask`.
pub const LOCAL_AFFINITY_PROCESS_RVA: u32 = 0x3000;
/// `.data` system affinity mask written by `GetProcessAffinityMask`.
pub const LOCAL_AFFINITY_SYSTEM_RVA: u32 = 0x3008;

/// Synthetic program that checks an unknown global unlock, records fixed and
/// non-fixed local allocations, reads the fixed affinity masks, and updates
/// the process mask.
pub fn guest_program_local_affinity() -> Vec<u8> {
    let process = [0xFFu8; 8];
    let system = [0xFFu8; 8];
    build_guest(
        "KERNEL32.dll",
        LOCAL_AFFINITY_NAMES,
        &local_affinity_code(),
        &[],
        &[
            (LOCAL_AFFINITY_PROCESS_RVA, process.as_slice()),
            (LOCAL_AFFINITY_SYSTEM_RVA, system.as_slice()),
        ],
    )
}

fn local_affinity_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| LOCAL_AFFINITY_IAT + index * 8;

    // GlobalUnlock(0) returns 0 for an unknown global handle.
    a.bytes(&[0x33, 0xC9]);
    a.call_iat(slot(0));
    a.fail_if_rax_nonzero(&mut fail);

    // LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 32) returns the first pointer.
    a.mov_imm32(false, 1, (LMEM_FIXED | LMEM_ZEROINIT) as u32);
    a.mov_imm32(false, 2, 32);
    a.call_iat(slot(1));
    a.cmp_rax_u64(GLOBAL_PTR_BASE, &mut fail);

    // LocalAlloc(0, 16) returns the first local handle base plus the slot index.
    a.bytes(&[0x33, 0xC9]);
    a.mov_imm32(false, 2, 16);
    a.call_iat(slot(1));
    a.cmp_rax_u64(LOCAL_ALLOC_BASE + 1, &mut fail);

    // GetProcessAffinityMask writes the fixed system and process masks.
    a.mov_rcx_u64(CURRENT_PROCESS);
    a.lea(0x15, LOCAL_AFFINITY_PROCESS_RVA);
    a.lea_rex(0x4C, 0x05, LOCAL_AFFINITY_SYSTEM_RVA);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(LOCAL_AFFINITY_PROCESS_RVA);
    a.cmp_rax_u64(SYSTEM_INFO_PROCESSOR_MASK, &mut fail);
    a.mov_rax_rip(LOCAL_AFFINITY_SYSTEM_RVA);
    a.cmp_rax_u64(SYSTEM_INFO_PROCESSOR_MASK, &mut fail);

    // SetProcessAffinityMask accepts the fixed single-processor mask.
    a.mov_rcx_u64(CURRENT_PROCESS);
    a.mov_imm32(false, 2, SYSTEM_INFO_PROCESSOR_MASK as u32);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    // An empty mask fails.
    a.mov_rcx_u64(CURRENT_PROCESS);
    a.bytes(&[0x33, 0xD2]);
    a.call_iat(slot(3));
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_fiber`].
pub const FIBER_IAT: u32 = 0x2040;
/// KERNEL32 names imported by [`guest_program_fiber`], in call order.
pub const FIBER_NAMES: &[&str] = &["DeleteFiber", "ConvertFiberToThread"];

/// Synthetic program that records one fiber pointer and clears fiber state.
/// No host thread is created or destroyed.
pub fn guest_program_fiber() -> Vec<u8> {
    build_guest("KERNEL32.dll", FIBER_NAMES, &fiber_code(), &[], &[])
}

fn fiber_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();

    // DeleteFiber(0x11) records the pointer and returns 0.
    a.mov_imm32(false, 1, FIBER_SAMPLE as u32);
    a.call_iat(FIBER_IAT);
    a.fail_if_rax_nonzero(&mut fail);

    // ConvertFiberToThread() clears fiber state and returns 1.
    a.bytes(&[0x33, 0xC9]);
    a.call_iat(FIBER_IAT + 8);
    a.fail_if_rax_zero(&mut fail);

    a.ret_42(fail)
}

/// IAT base of [`guest_program_heap_info`].
pub const HEAP_INFO_IAT: u32 = 0x2058;
/// KERNEL32 names imported by [`guest_program_heap_info`], in call order.
pub const HEAP_INFO_NAMES: &[&str] = &[
    "HeapAlloc",
    "HeapSize",
    "HeapQueryInformation",
    "HeapLock",
    "HeapWalk",
];
/// `.data` `PROCESS_HEAP_ENTRY` filled by `HeapWalk`.
pub const HEAP_INFO_ENTRY_RVA: u32 = 0x3000;
/// `.data` compatibility dword written by `HeapQueryInformation`.
pub const HEAP_INFO_CLASS_RVA: u32 = 0x3030;

/// Synthetic program that sizes one heap block, reads a standard heap class,
/// locks the process heap, and walks that one block.
pub fn guest_program_heap_info() -> Vec<u8> {
    let entry = [0u8; HEAP_ENTRY_CB as usize];
    let class = [0xFFu8; 4];
    build_guest(
        "KERNEL32.dll",
        HEAP_INFO_NAMES,
        &heap_info_code(),
        &[],
        &[
            (HEAP_INFO_ENTRY_RVA, entry.as_slice()),
            (HEAP_INFO_CLASS_RVA, class.as_slice()),
        ],
    )
}

fn heap_info_code() -> Vec<u8> {
    let mut a = Asm { code: Vec::new() };
    let mut fail = Vec::new();
    let slot = |index: u32| HEAP_INFO_IAT + index * 8;

    // HeapAlloc(process heap, 0, 16) returns the first aligned pointer.
    a.mov_rcx_u64(HEAP_HANDLE);
    a.bytes(&[0x33, 0xD2]);
    a.mov_imm32(true, 0, 16);
    a.call_iat(slot(0));
    a.cmp_rax_u64(HEAP_BASE, &mut fail);
    a.bytes(&[0x48, 0x89, 0xC3]);

    // HeapSize(process heap, 0, ptr) returns the 16-byte aligned size.
    a.mov_rcx_u64(HEAP_HANDLE);
    a.bytes(&[0x33, 0xD2]);
    a.bytes(&[0x49, 0x89, 0xD8]);
    a.call_iat(slot(1));
    a.cmp_rax_u64(16, &mut fail);

    // HeapQueryInformation writes compatibility 0 and returns 1.
    a.mov_rcx_u64(HEAP_HANDLE);
    a.bytes(&[0x33, 0xD2]);
    a.lea_rex(0x4C, 0x05, HEAP_INFO_CLASS_RVA);
    a.mov_imm32(true, 1, 4);
    a.bytes(&[0x33, 0xC0]);
    a.store_rsp_rax(0x20);
    a.call_iat(slot(2));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_eax_rip(HEAP_INFO_CLASS_RVA);
    a.fail_if_rax_nonzero(&mut fail);

    // HeapLock records one lock and returns 1.
    a.mov_rcx_u64(HEAP_HANDLE);
    a.call_iat(slot(3));
    a.cmp_rax_i8(1, &mut fail);

    // HeapWalk returns the live block, then reports no more entries.
    a.mov_rcx_u64(HEAP_HANDLE);
    a.lea(0x15, HEAP_INFO_ENTRY_RVA);
    a.call_iat(slot(4));
    a.cmp_rax_i8(1, &mut fail);
    a.mov_rax_rip(HEAP_INFO_ENTRY_RVA);
    a.cmp_rax_u64(HEAP_BASE, &mut fail);
    a.mov_rcx_u64(HEAP_HANDLE);
    a.lea(0x15, HEAP_INFO_ENTRY_RVA);
    a.call_iat(slot(4));
    a.fail_if_rax_nonzero(&mut fail);

    a.ret_42(fail)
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

    fn import_names(file: &[u8]) -> Vec<String> {
        let img = pe64::parse(file).unwrap();
        assert!(img.warnings.is_empty(), "{:?}", img.warnings);
        assert_eq!(img.optional.size_of_image, 0x4000);
        assert_eq!(img.sections.len(), 3);
        let report = parse_import_report(&img, file);
        assert!(report.imports.warnings.is_empty(), "{:?}", report.imports.warnings);
        assert_eq!(report.imports.dlls.len(), 1);
        report.imports.dlls[0]
            .symbols
            .iter()
            .map(|s| match s {
                ImportSymbol::Name { name, .. } => name.clone(),
                ImportSymbol::Ordinal(n) => panic!("unexpected ordinal {n}"),
            })
            .collect()
    }

    fn flat_guest(file: &[u8]) -> Vec<u8> {
        let mut mem = vec![0u8; 0x4000];
        mem[0x2000..0x2400].copy_from_slice(&file[0x800..0xC00]);
        mem[0x3000..0x3400].copy_from_slice(&file[0xC00..0x1000]);
        mem
    }

    #[test]
    fn crt_thunks_cover_heap_tls_critsec_and_protect() {
        let _reset = ResetLastError;
        let file = guest_program_crt();
        assert_eq!(file.len(), 0x1000);
        assert_eq!(import_names(&file), CRT_NAMES);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        assert_eq!(table.slots.len(), CRT_NAMES.len());
        let base = GUEST_IMAGE_BASE;
        let mut mem = vec![0u8; 0x4000];

        assert_eq!(table.invoke(CRT_IAT, GuestArgs::default(), base, &mut mem), HEAP_HANDLE);
        let bad_heap = GuestArgs { rcx: 1, r8: 0x20, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 8, bad_heap, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        let zero = GuestArgs { rcx: HEAP_HANDLE, r8: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 8, zero, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let alloc = GuestArgs { rcx: HEAP_HANDLE, r8: 0x20, ..GuestArgs::default() };
        let first = table.invoke(CRT_IAT + 8, alloc, base, &mut mem);
        assert_eq!(first, HEAP_BASE);
        let realloc = GuestArgs { rcx: HEAP_HANDLE, r8: first, r9: 0x40, ..GuestArgs::default() };
        let second = table.invoke(CRT_IAT + 16, realloc, base, &mut mem);
        assert_eq!(second, HEAP_BASE + 0x20);
        let free = GuestArgs { rcx: HEAP_HANDLE, r8: second, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 24, free, base, &mut mem), 1);
        let missing = GuestArgs { rcx: HEAP_HANDLE, r8: second, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 24, missing, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());

        // Cargo reuses test threads, so the first TLS index is not assumed to be 0.
        // The clang guest compares TlsAlloc with 0 because its table starts empty.
        let index = table.invoke(CRT_IAT + 32, GuestArgs::default(), base, &mut mem);
        assert_ne!(index, teb::TLS_OUT_OF_INDEXES as u64);
        teb::set_last_error(7);
        let set = GuestArgs { rcx: index, rdx: 42, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 40, set, base, &mut mem), 1);
        let got = table.invoke(CRT_IAT + 48, GuestArgs { rcx: index, ..GuestArgs::default() }, base, &mut mem);
        assert_eq!(got, 42);
        assert_eq!(teb::get_last_error(), 0);
        assert_eq!(table.invoke(CRT_IAT + 56, GuestArgs { rcx: index, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(CRT_IAT + 48, GuestArgs { rcx: index, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let crit = base + CRT_CRIT_RVA as u64;
        assert_eq!(table.invoke(CRT_IAT + 64, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let crit_args = GuestArgs { rcx: crit, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 64, crit_args, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 1);
        assert_eq!(i32::from_le_bytes(mem[0x3008..0x300C].try_into().unwrap()), -1);
        assert_eq!(u32::from_le_bytes(mem[0x300C..0x3010].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()), 0);
        assert_eq!(table.invoke(CRT_IAT + 72, crit_args, base, &mut mem), 1);
        assert_eq!(i32::from_le_bytes(mem[0x3008..0x300C].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(mem[0x300C..0x3010].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()), 1);
        assert_eq!(table.invoke(CRT_IAT + 80, crit_args, base, &mut mem), 1);
        assert_eq!(i32::from_le_bytes(mem[0x3008..0x300C].try_into().unwrap()), -1);
        assert_eq!(table.invoke(CRT_IAT + 88, crit_args, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3008..0x300C].try_into().unwrap()), 0);

        let alloc = GuestArgs { rdx: 0x1000, r8: MEM_COMMIT | MEM_RESERVE, r9: 0x04, ..GuestArgs::default() };
        let vm = table.invoke(CRT_IAT + 96, alloc, base, &mut mem);
        assert_ne!(vm, 0);
        let old = base + CRT_OLD_PROT_RVA as u64;
        let protect = GuestArgs { rcx: vm, rdx: 0x1000, r8: 0x02, r9: old, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 104, protect, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3040..0x3044].try_into().unwrap()), 4);
        let prot = table.vm.page_prot(vm).unwrap();
        assert!(prot.read && !prot.write);
        let release = GuestArgs { rcx: vm, rdx: 0, r8: MEM_RELEASE, ..GuestArgs::default() };
        assert_eq!(table.invoke(CRT_IAT + 112, release, base, &mut mem), 1);
        assert!(table.vm.region(vm).is_none());
        assert!(table.log().is_empty());
    }

    #[test]
    fn startup_thunks_cover_command_line_and_conversion() {
        let _reset = ResetLastError;
        let file = guest_program_startup();
        assert_eq!(import_names(&file), STARTUP_NAMES);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let info = base + STARTUPINFO_RVA as u64;
        assert_eq!(table.invoke(STARTUP_IAT, GuestArgs { rcx: info, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3000..0x3004].copy_from_slice(&STARTUPINFO_CB.to_le_bytes());
        assert_eq!(table.invoke(STARTUP_IAT, GuestArgs { rcx: info, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(u16::from_le_bytes(mem[0x3040..0x3042].try_into().unwrap()), 1);

        assert_eq!(table.invoke(STARTUP_IAT + 8, GuestArgs::default(), base, &mut [0u8; 16]), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(STARTUP_IAT + 8, GuestArgs::default(), base, &mut mem), base + CMDLINE_RVA as u64);
        assert_eq!(teb::get_last_error(), 7);

        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&(base + WIDE_OUT_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&8u64.to_le_bytes());
        let convert = GuestArgs {
            rcx: 0,
            rdx: 0,
            r8: base + NARROW_SRC_RVA as u64,
            r9: 0xFFFF_FFFF,
            rsp,
        };
        assert_eq!(table.invoke(STARTUP_IAT + 16, convert, base, &mut mem), 3);
        assert_eq!(&mem[0x3180..0x3186], &[0x48, 0x00, 0x69, 0x00, 0x00, 0x00]);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + NARROW_OUT_RVA as u64).to_le_bytes());
        let back = GuestArgs { r8: base + WIDE_OUT_RVA as u64, ..convert };
        assert_eq!(table.invoke(STARTUP_IAT + 24, back, base, &mut mem), 3);
        assert_eq!(mem[0x31A0], b'H');

        let short = GuestArgs { ..convert };
        mem[0x3E28..0x3E30].copy_from_slice(&1u64.to_le_bytes());
        mem[0x3E20..0x3E28].copy_from_slice(&(base + WIDE_OUT_RVA as u64).to_le_bytes());
        assert_eq!(table.invoke(STARTUP_IAT + 16, short, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        let page = GuestArgs { rcx: 1, ..convert };
        assert_eq!(table.invoke(STARTUP_IAT + 16, page, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn window_thunks_open_the_appkit_window() {
        let _reset = ResetLastError;
        let file = guest_program_window();
        assert_eq!(import_names(&file), WINDOW_NAMES);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        assert_eq!(table.invoke(WINDOW_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(
            table.invoke(WINDOW_IAT + 8, GuestArgs { rdx: CLASS_ATOM, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_CANNOT_FIND_WND_CLASS);
        assert!(table.log().is_empty());

        let class = GuestArgs { rcx: base + WNDCLASS_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(WINDOW_IAT, class, base, &mut mem), CLASS_ATOM);
        let rsp = base + 0x3E00;
        mem[0x3E30..0x3E38].copy_from_slice(&960u64.to_le_bytes());
        mem[0x3E38..0x3E40].copy_from_slice(&540u64.to_le_bytes());
        let create = GuestArgs {
            rdx: CLASS_ATOM,
            r8: base + CLASS_NAME_RVA as u64,
            r9: 0x00CF_0000,
            rsp,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(WINDOW_IAT + 8, create, base, &mut mem), HWND_GUEST);
        teb::set_last_error(7);
        let msg = base + MSG_RVA as u64;
        assert_eq!(table.invoke(WINDOW_IAT + 16, GuestArgs { rcx: msg, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(&mem[0x3080..0x3080 + 48], &[0u8; 48]);
        assert_eq!(table.invoke(WINDOW_IAT + 16, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn steam_thunks_init_offline_and_do_not_restart() {
        let _reset = ResetLastError;
        let file = guest_program_steam();
        assert_eq!(import_names(&file), STEAM_NAMES);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let mut mem = vec![0u8; 0x4000];
        assert_eq!(table.invoke(STEAM_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), 1);
        assert!(table.steam.is_inited());
        assert!(!table.steam.is_steam_running());
        let restart = GuestArgs { rcx: 1_245_620, ..GuestArgs::default() };
        assert_eq!(table.invoke(STEAM_IAT + 8, restart, GUEST_IMAGE_BASE, &mut mem), 0);
        assert!(table.steam.is_inited());
        assert!(table.log().is_empty());
    }

    fn put_wstr(mem: &mut [u8], rva: usize, text: &str) {
        let bytes = utf16_z(text);
        mem[rva..rva + bytes.len()].copy_from_slice(&bytes);
    }

    #[test]
    fn file_thunks_read_under_the_root_and_name_the_module() {
        let _reset = ResetLastError;
        let file = guest_program_file();
        assert_eq!(file.len(), 0x1000);
        assert!(file_code().len() <= 0x400, "code {}", file_code().len());
        assert_eq!(import_names(&file), FILE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, FILE_IAT);

        let root = std::env::temp_dir().join(format!("er-runtime-file-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Game")).unwrap();
        std::fs::create_dir_all(root.join("Folder")).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
        std::fs::write(root.join("Game").join("Save.DAT"), b"slot").unwrap();

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let path = base + FILE_PATH_RVA as u64;
        let open = GuestArgs { rcx: path, rdx: GENERIC_READ, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT, open, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        table.set_file_root(&root);
        let denied = GuestArgs { rcx: path, rdx: 0, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT, denied, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_ACCESS_DENIED);
        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(table.invoke(FILE_IAT, open, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        assert_eq!(table.invoke(FILE_IAT, open, base, &mut mem), FILE_HANDLE);
        assert_eq!(table.invoke(FILE_IAT, open, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        let read = GuestArgs {
            rcx: FILE_HANDLE,
            rdx: base + FILE_BUF_RVA as u64,
            r8: 8,
            r9: base + FILE_READ_RVA as u64,
            rsp,
        };
        assert_eq!(table.invoke(FILE_IAT + 8, read, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].fill(0);
        assert_eq!(table.invoke(FILE_IAT + 8, read, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 2);
        assert_eq!(&mem[0x3000..0x3002], b"Hi");
        assert_eq!(table.invoke(FILE_IAT + 8, read, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(table.invoke(FILE_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(FILE_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(FILE_IAT + 8, read, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        assert_eq!(table.invoke(FILE_IAT + 24, GuestArgs { rcx: path, ..GuestArgs::default() }, base, &mut mem), 0x20);
        let missing = base + FILE_MISSING_RVA as u64;
        assert_eq!(
            table.invoke(FILE_IAT + 24, GuestArgs { rcx: missing, ..GuestArgs::default() }, base, &mut mem),
            INVALID_FILE_ATTRIBUTES
        );
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);
        put_wstr(&mut mem, 0x2500, "Folder");
        assert_eq!(
            table.invoke(FILE_IAT + 24, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem),
            0x10
        );
        put_wstr(&mut mem, 0x2500, r"game\save.dat");
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let nested = GuestArgs { rcx: base + 0x2500, rdx: GENERIC_READ, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT, nested, base, &mut mem), FILE_HANDLE);
        mem[0x3E20..0x3E28].fill(0);
        let nested_read = GuestArgs { rdx: base + 0x3060, r8: 4, r9: base + FILE_READ_RVA as u64, ..read };
        assert_eq!(table.invoke(FILE_IAT + 8, nested_read, base, &mut mem), 1);
        assert_eq!(&mem[0x3060..0x3064], b"slot");
        assert_eq!(table.invoke(FILE_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        teb::set_last_error(7);
        let name = GuestArgs { rcx: 0, rdx: base + FILE_NAME_RVA as u64, r8: 64, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT + 32, name, base, &mut mem), 9);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u16::from_le_bytes(mem[0x3040..0x3042].try_into().unwrap()), u16::from(b'g'));
        let short = GuestArgs { rcx: base, rdx: base + 0x3100, r8: 4, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT + 32, short, base, &mut mem), 4);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(&mem[0x3100..0x3108], &[b'g', 0, b'u', 0, b'e', 0, b's', 0]);
        let other = GuestArgs { rcx: 99, rdx: base + FILE_NAME_RVA as u64, r8: 64, ..GuestArgs::default() };
        assert_eq!(table.invoke(FILE_IAT + 32, other, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_MOD_NOT_FOUND);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tick_thunk_returns_the_low_32_bits() {
        let _reset = ResetLastError;
        let file = guest_program_tick();
        assert_eq!(import_names(&file), TICK_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, TICK_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let mut mem = vec![0u8; 16];
        let first = table.invoke(TICK_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem);
        let second = table.invoke(TICK_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem);
        assert!(second >= first);
        assert_eq!(first >> 32, 0);
        assert!(table.log().is_empty());
        let c = table.emit_host_import();
        assert!(c.contains("& 0xffffffffull"));
        assert!(!c.contains("strcmp(buf, \"GetTickCount\")"));
    }

    #[test]
    fn message_thunks_show_dispatch_and_default_the_window() {
        let _reset = ResetLastError;
        let file = guest_program_message();
        assert!(message_code().len() <= 0x400, "code {}", message_code().len());
        assert_eq!(import_names(&file), MSG_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, MSG_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let show = GuestArgs { rcx: HWND_GUEST, rdx: 1, ..GuestArgs::default() };
        assert_eq!(table.invoke(MSG_IAT + 16, show, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_WINDOW_HANDLE);

        let class = GuestArgs { rcx: base + WNDCLASS_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(MSG_IAT, class, base, &mut mem), CLASS_ATOM);
        let wrong = GuestArgs { rcx: 1, rdx: 1, ..GuestArgs::default() };
        assert_eq!(table.invoke(MSG_IAT + 16, wrong, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_WINDOW_HANDLE);

        let rsp = base + 0x3E00;
        mem[0x3E30..0x3E38].copy_from_slice(&960u64.to_le_bytes());
        mem[0x3E38..0x3E40].copy_from_slice(&540u64.to_le_bytes());
        let create = GuestArgs {
            rdx: CLASS_ATOM,
            r8: base + CLASS_NAME_RVA as u64,
            r9: 0x00CF_0000,
            rsp,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(MSG_IAT + 8, create, base, &mut mem), HWND_GUEST);
        assert_eq!(table.invoke(MSG_IAT + 16, show, base, &mut mem), 1);
        let hide = GuestArgs { rcx: HWND_GUEST, rdx: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(MSG_IAT + 16, hide, base, &mut mem), 1);
        assert_eq!(table.invoke(MSG_IAT + 16, show, base, &mut mem), 0);

        teb::set_last_error(7);
        let msg = base + MSG_RVA as u64;
        assert_eq!(table.invoke(MSG_IAT + 24, GuestArgs { rcx: msg, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(&mem[0x3080..0x3080 + 48], &[0u8; 48]);
        assert_eq!(table.invoke(MSG_IAT + 24, GuestArgs::default(), base, &mut mem), u64::MAX);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(MSG_IAT + 32, GuestArgs { rcx: msg, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(MSG_IAT + 32, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(MSG_IAT + 40, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.log().is_empty());
    }

    fn word_at(mem: &[u8], rva: usize) -> u16 {
        u16::from_le_bytes(mem[rva..rva + 2].try_into().unwrap())
    }

    #[test]
    fn dir_thunks_size_seek_and_list_the_root() {
        let _reset = ResetLastError;
        let file = guest_program_dir();
        assert_eq!(file.len(), 0x1000);
        assert!(dir_code().len() <= 0x400, "code {}", dir_code().len());
        assert_eq!(import_names(&file), DIR_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, DIR_IAT);

        let root = std::env::temp_dir().join(format!("er-runtime-dir-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
        std::fs::write(root.join("Note.dat"), b"ab").unwrap();

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let find = GuestArgs { rcx: base + DIR_STAR_RVA as u64, rdx: base + DIR_FIND_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 32, find, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        table.set_file_root(&root);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let open = GuestArgs { rcx: base + DIR_PATH_RVA as u64, rdx: GENERIC_READ, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT, open, base, &mut mem), FILE_HANDLE);
        let size = GuestArgs { rcx: FILE_HANDLE, rdx: base + DIR_SIZE_RVA as u64, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DIR_IAT + 8, size, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3280..0x3288].try_into().unwrap()), 2);
        assert_eq!(table.invoke(DIR_IAT + 8, GuestArgs { rcx: 1, ..size }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(DIR_IAT + 8, GuestArgs { rdx: 0, ..size }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let begin = GuestArgs { rcx: FILE_HANDLE, rdx: 1, r8: 0, r9: u64::from(FILE_BEGIN), ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 16, begin, base, &mut mem), 1);
        let end = GuestArgs { rcx: FILE_HANDLE, rdx: 0, r9: u64::from(FILE_END), ..begin };
        assert_eq!(table.invoke(DIR_IAT + 16, end, base, &mut mem), 2);
        let back = GuestArgs { rdx: u64::from(u32::MAX), r9: u64::from(FILE_BEGIN), ..begin };
        assert_eq!(table.invoke(DIR_IAT + 16, back, base, &mut mem), INVALID_SET_FILE_POINTER);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let bad_method = GuestArgs { rdx: 0, r9: 9, ..begin };
        assert_eq!(table.invoke(DIR_IAT + 16, bad_method, base, &mut mem), INVALID_SET_FILE_POINTER);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let high_va = base + 0x3300;
        mem[0x3300..0x3304].copy_from_slice(&u32::MAX.to_le_bytes());
        mem[0x3304..0x3308].fill(0);
        let from_end = GuestArgs { rcx: FILE_HANDLE, rdx: u64::from(u32::MAX), r8: high_va, r9: u64::from(FILE_END), ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 16, from_end, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3300..0x3304].try_into().unwrap()), 0);
        assert_eq!(
            table.invoke(DIR_IAT + 16, GuestArgs { rcx: 1, ..from_end }, base, &mut mem),
            INVALID_SET_FILE_POINTER
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(DIR_IAT + 24, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        assert_eq!(table.invoke(DIR_IAT + 32, find, base, &mut mem), FIND_HANDLE);
        assert_eq!(word_at(&mem, 0x3000 + FIND_NAME_OFF as usize), u16::from(b'g'));
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 0x20);
        assert_eq!(table.invoke(DIR_IAT + 32, find, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let next = GuestArgs { rcx: FIND_HANDLE, rdx: base + DIR_FIND_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 40, next, base, &mut mem), 1);
        assert_eq!(word_at(&mem, 0x3000 + FIND_NAME_OFF as usize), u16::from(b'N'));
        assert_eq!(table.invoke(DIR_IAT + 40, next, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NO_MORE_FILES);
        assert_eq!(table.invoke(DIR_IAT + 24, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(DIR_IAT + 48, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(DIR_IAT + 48, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        std::fs::create_dir_all(root.join("Game")).unwrap();
        put_wstr(&mut mem, 0x2500, r"Game\*");
        let game = GuestArgs { rcx: base + 0x2500, rdx: base + DIR_FIND_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 32, game, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);
        std::fs::write(root.join("Game").join("Save.DAT"), b"slot").unwrap();
        assert_eq!(table.invoke(DIR_IAT + 32, game, base, &mut mem), FIND_HANDLE);
        assert_eq!(word_at(&mem, 0x3000 + FIND_NAME_OFF as usize), u16::from(b'S'));
        assert_eq!(table.invoke(DIR_IAT + 48, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        put_wstr(&mut mem, 0x2500, "guest.txt");
        let one = GuestArgs { rcx: base + 0x2500, rdx: base + DIR_FIND_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(DIR_IAT + 32, one, base, &mut mem), FIND_HANDLE);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 2);
        assert_eq!(table.invoke(DIR_IAT + 48, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        put_wstr(&mut mem, 0x2500, "missing.dat");
        assert_eq!(table.invoke(DIR_IAT + 32, one, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);
        put_wstr(&mut mem, 0x2500, r"guest.txt\*");
        assert_eq!(table.invoke(DIR_IAT + 32, one, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, "");
        assert_eq!(table.invoke(DIR_IAT + 32, one, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_thunks_join_the_current_directory() {
        let _reset = ResetLastError;
        let file = guest_program_path();
        assert!(path_code().len() <= 0x400, "code {}", path_code().len());
        assert_eq!(import_names(&file), PATH_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, PATH_IAT);

        let root = std::env::temp_dir().join(format!("er-runtime-path-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Game").join("Folder")).unwrap();
        std::fs::write(root.join("Game").join("Save.DAT"), b"slot").unwrap();

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let cwd = GuestArgs { rcx: 16, rdx: base + PATH_CWD_RVA as u64, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(word_at(&mem, 0x3000), u16::from(b'\\'));
        assert_eq!(table.invoke(PATH_IAT, GuestArgs { rcx: 0, ..cwd }, base, &mut mem), 2);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(table.invoke(PATH_IAT, GuestArgs { rcx: 16, rdx: 0, ..cwd }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(
            table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + PATH_GAME_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        table.set_file_root(&root);
        assert_eq!(
            table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + PATH_GAME_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 5);
        assert_eq!(word_at(&mem, 0x3002), u16::from(b'G'));
        assert_eq!(table.invoke(PATH_IAT, GuestArgs { rcx: 2, ..cwd }, base, &mut mem), 6);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);

        put_wstr(&mut mem, 0x2500, "Folder");
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 12);
        put_wstr(&mut mem, 0x2500, "..");
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 5);

        let full = GuestArgs {
            rcx: base + PATH_FILE_RVA as u64,
            rdx: 32,
            r8: base + PATH_FULL_RVA as u64,
            r9: 0,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(PATH_IAT + 16, full, base, &mut mem), 14);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(word_at(&mem, 0x3100 + 12), u16::from(b'S'));
        let with_part = GuestArgs { r9: base + PATH_PART_RVA as u64, ..full };
        assert_eq!(table.invoke(PATH_IAT + 16, with_part, base, &mut mem), 14);
        assert_eq!(u64::from_le_bytes(mem[0x3200..0x3208].try_into().unwrap()), base + PATH_FULL_RVA as u64 + 12);
        assert_eq!(table.invoke(PATH_IAT + 16, GuestArgs { rdx: 4, ..full }, base, &mut mem), 15);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);

        put_wstr(&mut mem, 0x2500, "Save.DAT");
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        put_wstr(&mut mem, 0x2500, "");
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + PATH_DOTDOT_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 1);
        assert_eq!(table.invoke(PATH_IAT + 8, GuestArgs { rcx: base + PATH_DOTDOT_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PATH_IAT, cwd, base, &mut mem), 1);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn proc_thunks_report_ids_filetime_and_sleep() {
        let _reset = ResetLastError;
        let file = guest_program_proc();
        assert!(proc_code().len() <= 0x400, "code {}", proc_code().len());
        assert_eq!(import_names(&file), PROC_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, PROC_IAT);

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let pid = table.invoke(PROC_IAT, GuestArgs::default(), base, &mut mem);
        assert_eq!(pid, u64::from(std::process::id()));
        assert_eq!(pid >> 32, 0);
        assert_ne!(pid, 0);
        assert_eq!(table.invoke(PROC_IAT, GuestArgs::default(), base, &mut mem), pid);
        let tid = table.invoke(PROC_IAT + 8, GuestArgs::default(), base, &mut mem);
        assert_ne!(tid, 0);
        assert_eq!(tid, u64::from(teb::current_thread_id()));
        assert_eq!(table.invoke(PROC_IAT + 8, GuestArgs::default(), base, &mut mem), tid);

        let when = GuestArgs { rcx: base + PROC_TIME_RVA as u64, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(PROC_IAT + 16, when, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        let first = u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap());
        assert_ne!(first, 0);
        assert_eq!(table.invoke(PROC_IAT + 16, when, base, &mut mem), 0);
        let second = u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap());
        assert!(second >= first);
        assert_eq!(table.invoke(PROC_IAT + 16, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        teb::set_last_error(7);
        assert_eq!(table.invoke(PROC_IAT + 24, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        let c = table.emit_host_import();
        assert!(c.contains("getpid()"));
        assert!(!c.contains("strcmp(buf, \"GetCurrentProcessId\")"));
        assert!(!c.contains("strcmp(buf, \"GetCurrentThreadId\")"));
        assert!(!c.contains("strcmp(buf, \"GetSystemTimeAsFileTime\")"));
        assert!(!c.contains("strcmp(buf, \"Sleep\")"));
        assert!(c.contains("strcmp(buf, \"GetProcAddress\")"));
        assert!(table.log().is_empty());
    }

    fn wide_block(mem: &[u8], rva: usize) -> String {
        let mut out = String::new();
        let mut at = rva;
        loop {
            let unit = word_at(mem, at);
            at += 2;
            if unit == 0 {
                if word_at(mem, at) == 0 {
                    break;
                }
                out.push('\0');
            } else {
                out.push(char::from_u32(u32::from(unit)).unwrap());
            }
        }
        out
    }

    #[test]
    fn event_thunks_signal_and_wait_without_blocking() {
        let _reset = ResetLastError;
        let file = guest_program_event();
        assert!(event_code().len() <= 0x400, "code {}", event_code().len());
        assert_eq!(import_names(&file), EVENT_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, EVENT_IAT);

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let bad = GuestArgs { rcx: 1, r8: 1, ..GuestArgs::default() };
        assert_eq!(table.invoke(EVENT_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        put_wstr(&mut mem, 0x2500, "Ready");
        let ready = GuestArgs { r8: 1, r9: base + 0x2500, ..GuestArgs::default() };
        let handle = table.invoke(EVENT_IAT, ready, base, &mut mem);
        assert_eq!(handle, EVENT_HANDLE_BASE);
        teb::set_last_error(7);
        let again = GuestArgs { rdx: 1, r9: base + 0x2500, ..GuestArgs::default() };
        assert_eq!(table.invoke(EVENT_IAT, again, base, &mut mem), handle);
        assert_eq!(teb::get_last_error(), ERROR_ALREADY_EXISTS);

        let wait = GuestArgs { rcx: handle, ..GuestArgs::default() };
        assert_eq!(table.invoke(EVENT_IAT + 24, wait, base, &mut mem), WAIT_OBJECT_0);
        assert_eq!(table.invoke(EVENT_IAT + 24, wait, base, &mut mem), WAIT_TIMEOUT);
        assert_eq!(table.invoke(EVENT_IAT + 8, wait, base, &mut mem), 1);
        assert_eq!(table.invoke(EVENT_IAT + 24, wait, base, &mut mem), WAIT_OBJECT_0);
        assert_eq!(table.invoke(EVENT_IAT + 24, GuestArgs { rcx: 0, ..wait }, base, &mut mem), WAIT_FAILED);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(EVENT_IAT + 8, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(EVENT_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        let manual = GuestArgs { rdx: 1, ..GuestArgs::default() };
        let second = table.invoke(EVENT_IAT, manual, base, &mut mem);
        assert_ne!(second, handle);
        let hold = GuestArgs { rcx: second, ..GuestArgs::default() };
        assert_eq!(table.invoke(EVENT_IAT + 24, hold, base, &mut mem), WAIT_TIMEOUT);
        assert_eq!(table.invoke(EVENT_IAT + 24, GuestArgs { rdx: 1, ..hold }, base, &mut mem), WAIT_TIMEOUT);
        assert_eq!(table.invoke(EVENT_IAT + 8, hold, base, &mut mem), 1);
        assert_eq!(table.invoke(EVENT_IAT + 24, hold, base, &mut mem), WAIT_OBJECT_0);
        assert_eq!(table.invoke(EVENT_IAT + 24, hold, base, &mut mem), WAIT_OBJECT_0);
        assert_eq!(table.invoke(EVENT_IAT + 16, hold, base, &mut mem), 1);
        assert_eq!(table.invoke(EVENT_IAT + 24, hold, base, &mut mem), WAIT_TIMEOUT);

        let mut made = 2;
        while made < EVENT_CAP {
            let next = table.invoke(EVENT_IAT, GuestArgs::default(), base, &mut mem);
            assert_ne!(next, 0);
            made += 1;
        }
        assert_eq!(table.invoke(EVENT_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn env_thunks_keep_a_private_block() {
        let _reset = ResetLastError;
        let file = guest_program_env();
        assert!(env_code().len() <= 0x400, "code {}", env_code().len());
        assert_eq!(import_names(&file), ENV_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, ENV_IAT);

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let get = GuestArgs { rcx: base + ENV_NAME_RVA as u64, rdx: base + ENV_BUF_RVA as u64, r8: 16, ..GuestArgs::default() };
        assert_eq!(table.invoke(ENV_IAT, get, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ENVVAR_NOT_FOUND);
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { rcx: 0, ..get }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, "");
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { rcx: base + 0x2500, ..get }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, "A=B");
        assert_eq!(table.invoke(ENV_IAT + 8, GuestArgs { rcx: base + 0x2500, rdx: base + ENV_VALUE_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        teb::set_last_error(7);
        let set = GuestArgs { rcx: base + ENV_NAME_RVA as u64, rdx: base + ENV_VALUE_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(ENV_IAT + 8, set, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(ENV_IAT, get, base, &mut mem), 4);
        assert_eq!(word_at(&mem, 0x3000), u16::from(b'G'));
        put_wstr(&mut mem, 0x2500, "path");
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { rcx: base + 0x2500, ..get }, base, &mut mem), 4);
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { r8: 2, ..get }, base, &mut mem), 5);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { r8: 0, ..get }, base, &mut mem), 5);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);

        put_wstr(&mut mem, 0x2500, "EMPTY");
        put_wstr(&mut mem, 0x2580, "");
        assert_eq!(
            table.invoke(ENV_IAT + 8, GuestArgs { rcx: base + 0x2500, rdx: base + 0x2580, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        teb::set_last_error(7);
        assert_eq!(table.invoke(ENV_IAT, GuestArgs { rcx: base + 0x2500, ..get }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        put_wstr(&mut mem, 0x2600, "AAA");
        put_wstr(&mut mem, 0x2680, "Z");
        assert_eq!(
            table.invoke(ENV_IAT + 8, GuestArgs { rcx: base + 0x2600, rdx: base + 0x2680, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        let block = table.invoke(ENV_IAT + 16, GuestArgs::default(), base, &mut mem);
        assert_eq!(block, base + ENV_BLOCK_RVA as u64);
        assert_eq!(wide_block(&mem, ENV_BLOCK_RVA as usize), "AAA=Z\0EMPTY=\0PATH=Game");
        assert_eq!(table.invoke(ENV_IAT + 24, GuestArgs { rcx: block, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(ENV_IAT + 24, GuestArgs { rcx: block, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        assert_eq!(table.invoke(ENV_IAT + 8, GuestArgs { rcx: base + ENV_NAME_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(ENV_IAT, get, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ENVVAR_NOT_FOUND);
        assert_eq!(table.invoke(ENV_IAT + 8, GuestArgs { rcx: base + ENV_NAME_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);

        let mut added = 0;
        for index in 0..20 {
            put_wstr(&mut mem, 0x2700, &format!("N{index}"));
            let result = table.invoke(
                ENV_IAT + 8,
                GuestArgs { rcx: base + 0x2700, rdx: base + 0x2680, ..GuestArgs::default() },
                base,
                &mut mem,
            );
            if result == 0 {
                break;
            }
            added += 1;
        }
        assert_eq!(added, 14);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn pseudo_handles_are_the_current_process_and_thread() {
        let _reset = ResetLastError;
        let file = guest_program_pseudo();
        assert!(pseudo_code().len() <= 0x400, "code {}", pseudo_code().len());
        assert_eq!(import_names(&file), PSEUDO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, PSEUDO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let mut mem = flat_guest(&file);
        teb::set_last_error(7);
        assert_eq!(table.invoke(PSEUDO_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CURRENT_PROCESS);
        assert_eq!(table.invoke(PSEUDO_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CURRENT_PROCESS);
        assert_eq!(table.invoke(PSEUDO_IAT + 8, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CURRENT_THREAD);
        assert_eq!(table.invoke(PSEUDO_IAT + 8, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CURRENT_THREAD);
        assert_eq!(teb::get_last_error(), 7);
        let c = table.emit_host_import();
        assert!(c.contains("g->gpr[0] = ~0ull;\n"));
        assert!(c.contains("g->gpr[0] = ~0ull - 1ull;\n"));
        assert!(!c.contains("strcmp(buf, \"GetCurrentProcess\")"));
        assert!(!c.contains("strcmp(buf, \"GetCurrentThread\")"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn write_thunks_store_a_file_and_report_attributes() {
        let _reset = ResetLastError;
        let file = guest_program_write();
        assert!(write_code().len() <= 0x400, "code {}", write_code().len());
        assert_eq!(import_names(&file), WRITE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, WRITE_IAT);

        let root = std::env::temp_dir().join(format!("er-runtime-write-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Folder")).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();

        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        teb::set_last_error(7);
        let temp = GuestArgs { rcx: 32, rdx: base + WRITE_TEMP_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(WRITE_IAT, temp, base, &mut mem), 6);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(word_at(&mem, WRITE_TEMP_RVA as usize), u16::from(b'\\'));
        assert_eq!(word_at(&mem, WRITE_TEMP_RVA as usize + 2), u16::from(b'T'));
        assert_eq!(table.invoke(WRITE_IAT, GuestArgs { rcx: 0, ..temp }, base, &mut mem), 7);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(table.invoke(WRITE_IAT, GuestArgs { rcx: 6, ..temp }, base, &mut mem), 7);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(table.invoke(WRITE_IAT, GuestArgs { rdx: 0, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let attr = GuestArgs {
            rcx: base + WRITE_GUEST_RVA as u64,
            rdx: 0,
            r8: base + WRITE_ATTR_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(WRITE_IAT + 8, attr, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        table.set_file_root(&root);
        assert_eq!(table.invoke(WRITE_IAT + 8, GuestArgs { rdx: 1, ..attr }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(WRITE_IAT + 8, GuestArgs { r8: base + 0x3FF0, ..attr }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(WRITE_IAT + 8, attr, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3100..0x3104].try_into().unwrap()), 0x20);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(mem[0x3104..0x3108].try_into().unwrap()), 0);
        put_wstr(&mut mem, 0x2500, "Folder");
        assert_eq!(
            table.invoke(WRITE_IAT + 8, GuestArgs { rcx: base + 0x2500, ..attr }, base, &mut mem),
            1
        );
        assert_eq!(u32::from_le_bytes(mem[0x3100..0x3104].try_into().unwrap()), 0x10);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), 0);
        put_wstr(&mut mem, 0x2500, "missing.txt");
        assert_eq!(table.invoke(WRITE_IAT + 8, GuestArgs { rcx: base + 0x2500, ..attr }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);

        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let open = GuestArgs {
            rcx: base + WRITE_GUEST_RVA as u64,
            rdx: GENERIC_READ,
            rsp,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(WRITE_IAT + 16, open, base, &mut mem), FILE_HANDLE);
        mem[0x3E20..0x3E28].fill(0);
        let write = GuestArgs {
            rcx: FILE_HANDLE,
            rdx: base + WRITE_BYTES_RVA as u64,
            r8: 2,
            r9: base + WRITE_COUNT_RVA as u64,
            rsp,
        };
        assert_eq!(table.invoke(WRITE_IAT + 24, write, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ACCESS_DENIED);
        assert_eq!(table.invoke(WRITE_IAT + 32, GuestArgs { rcx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        teb::set_last_error(7);
        assert_eq!(table.invoke(WRITE_IAT + 32, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(WRITE_IAT + 40, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        mem[0x3E20..0x3E28].copy_from_slice(&CREATE_ALWAYS.to_le_bytes());
        let created = GuestArgs { rcx: base + WRITE_OUT_RVA as u64, rdx: GENERIC_WRITE, ..open };
        assert_eq!(table.invoke(WRITE_IAT + 16, created, base, &mut mem), FILE_HANDLE);
        mem[0x3E20..0x3E28].fill(0);
        assert_eq!(table.invoke(WRITE_IAT + 24, write, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3140..0x3144].try_into().unwrap()), 2);
        assert_eq!(std::fs::read(root.join("out.txt")).unwrap(), b"Yo");
        assert_eq!(table.invoke(WRITE_IAT + 24, GuestArgs { r8: 4095, ..write }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(std::fs::read(root.join("out.txt")).unwrap(), b"Yo");
        assert_eq!(table.invoke(WRITE_IAT + 40, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn time_thunks_convert_the_unix_epoch() {
        let _reset = ResetLastError;
        let file = guest_program_time();
        assert!(time_code().len() <= 0x400, "code {}", time_code().len());
        assert_eq!(import_names(&file), TIME_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, TIME_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        assert_eq!(table.invoke(TIME_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(TIME_IAT, GuestArgs { rcx: base + TIME_LOCAL_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        let year = word_at(&mem, TIME_LOCAL_RVA as usize);
        let month = word_at(&mem, TIME_LOCAL_RVA as usize + 2);
        assert!(year >= 2020);
        assert!((1..=12).contains(&month));

        assert_eq!(
            table.invoke(TIME_IAT + 8, GuestArgs { rcx: 0, rdx: base + TIME_SYS_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3060..0x3068].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            table.invoke(TIME_IAT + 8, GuestArgs { rcx: base + 0x3060, rdx: base + TIME_SYS_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        let convert = GuestArgs { rcx: base + TIME_FILE_RVA as u64, rdx: base + TIME_SYS_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIME_IAT + 8, convert, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(word_at(&mem, TIME_SYS_RVA as usize), 1970);
        assert_eq!(word_at(&mem, TIME_SYS_RVA as usize + 2), 1);
        assert_eq!(word_at(&mem, TIME_SYS_RVA as usize + 4), 4);
        assert_eq!(word_at(&mem, TIME_SYS_RVA as usize + 6), 1);
        assert_eq!(table.invoke(TIME_IAT + 16, GuestArgs { rcx: base + TIME_SYS_RVA as u64, rdx: base + TIME_OUT_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3050..0x3058].try_into().unwrap()), clock::UNIX_EPOCH_FILETIME);
        assert_eq!(teb::get_last_error(), 7);

        let bad = clock::SystemTimeFields {
            year: 1970,
            month: 2,
            day_of_week: 0,
            day: 31,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        assert!(write_system_time(base, &mut mem, base + 0x3080, &bad));
        assert_eq!(
            table.invoke(TIME_IAT + 16, GuestArgs { rcx: base + 0x3080, rdx: base + TIME_OUT_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn query_thunk_describes_the_image_and_a_reservation() {
        let _reset = ResetLastError;
        let file = guest_program_query();
        assert!(query_code().len() <= 0x400, "code {}", query_code().len());
        assert_eq!(import_names(&file), QUERY_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, QUERY_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let mbi = base + QUERY_MBI_RVA as u64;
        teb::set_last_error(7);
        let image = GuestArgs { rcx: base + QUERY_BYTE_RVA as u64, rdx: mbi, r8: MBI_CB, ..GuestArgs::default() };
        assert_eq!(table.invoke(QUERY_IAT, image, base, &mut mem), MBI_CB);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), MEM_COMMIT as u32);
        assert_eq!(u32::from_le_bytes(mem[0x3128..0x312C].try_into().unwrap()), MEM_IMAGE);
        assert_eq!(table.invoke(QUERY_IAT, GuestArgs { r8: 47, ..image }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(QUERY_IAT, GuestArgs { rdx: 0, ..image }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        teb::set_last_error(7);
        let free = GuestArgs { rcx: 0x1000, ..image };
        assert_eq!(table.invoke(QUERY_IAT, free, base, &mut mem), MBI_CB);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), MEM_FREE);

        let alloc = table.vm.alloc(0x1000, true, Prot::rw()).unwrap();
        let committed = GuestArgs { rcx: alloc, ..image };
        assert_eq!(table.invoke(QUERY_IAT, committed, base, &mut mem), MBI_CB);
        assert_eq!(u64::from_le_bytes(mem[0x3100..0x3108].try_into().unwrap()), alloc);
        assert_eq!(u64::from_le_bytes(mem[0x3118..0x3120].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), MEM_COMMIT as u32);
        assert_eq!(u32::from_le_bytes(mem[0x3124..0x3128].try_into().unwrap()), PAGE_READWRITE);
        assert_eq!(u32::from_le_bytes(mem[0x3128..0x312C].try_into().unwrap()), MEM_PRIVATE);
        let reserved = GuestArgs { rcx: alloc + 4096, ..image };
        assert_eq!(table.invoke(QUERY_IAT, reserved, base, &mut mem), MBI_CB);
        assert_eq!(u32::from_le_bytes(mem[0x3120..0x3124].try_into().unwrap()), MEM_RESERVE as u32);
        assert_eq!(u32::from_le_bytes(mem[0x3124..0x3128].try_into().unwrap()), 0);
        assert!(table.log().is_empty());
    }

    #[test]
    fn cp_thunks_report_utf8() {
        let _reset = ResetLastError;
        let file = guest_program_cp();
        assert!(cp_code().len() <= 0x400, "code {}", cp_code().len());
        assert_eq!(import_names(&file), CP_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, CP_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let mut mem = flat_guest(&file);
        teb::set_last_error(7);
        assert_eq!(table.invoke(CP_IAT, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CP_UTF8);
        assert_eq!(table.invoke(CP_IAT + 8, GuestArgs::default(), GUEST_IMAGE_BASE, &mut mem), CP_UTF8);
        assert_eq!(table.invoke(CP_IAT + 16, GuestArgs { rcx: CP_UTF8, ..GuestArgs::default() }, GUEST_IMAGE_BASE, &mut mem), 1);
        assert_eq!(table.invoke(CP_IAT + 16, GuestArgs { rcx: 0, ..GuestArgs::default() }, GUEST_IMAGE_BASE, &mut mem), 0);
        assert_eq!(table.invoke(CP_IAT + 16, GuestArgs { rcx: 1252, ..GuestArgs::default() }, GUEST_IMAGE_BASE, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.log().is_empty());
    }

    #[test]
    fn console_thunks_keep_a_mode_per_standard_handle() {
        let _reset = ResetLastError;
        let file = guest_program_console();
        assert!(console_code().len() <= 0x400, "code {}", console_code().len());
        assert_eq!(import_names(&file), CONSOLE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, CONSOLE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        assert_eq!(table.invoke(CONSOLE_IAT, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(CONSOLE_IAT, GuestArgs { rcx: u64::from(STD_INPUT_HANDLE), ..GuestArgs::default() }, base, &mut mem), STDIN_HANDLE);
        assert_eq!(table.invoke(CONSOLE_IAT, GuestArgs { rcx: u64::from(STD_OUTPUT_HANDLE), ..GuestArgs::default() }, base, &mut mem), STDOUT_HANDLE);
        assert_eq!(table.invoke(CONSOLE_IAT, GuestArgs { rcx: u64::from(STD_ERROR_HANDLE), ..GuestArgs::default() }, base, &mut mem), STDERR_HANDLE);
        assert_eq!(teb::get_last_error(), 7);
        let mode = GuestArgs { rcx: STDIN_HANDLE, rdx: base + CONSOLE_MODE_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(CONSOLE_IAT + 8, mode, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), CONSOLE_MODE_INPUT);
        assert_eq!(table.invoke(CONSOLE_IAT + 8, GuestArgs { rcx: STDOUT_HANDLE, ..mode }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), CONSOLE_MODE_OUTPUT);
        assert_eq!(table.invoke(CONSOLE_IAT + 8, GuestArgs { rdx: 0, ..mode }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(CONSOLE_IAT + 8, GuestArgs { rcx: FILE_HANDLE, ..mode }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        teb::set_last_error(7);
        assert_eq!(table.invoke(CONSOLE_IAT + 16, GuestArgs { rcx: STDIN_HANDLE, rdx: 0x11, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(CONSOLE_IAT + 8, mode, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 0x11);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(CONSOLE_IAT + 16, GuestArgs { rcx: 1, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(table.log().is_empty());
    }

    #[test]
    fn mkdir_thunks_create_delete_and_remove_under_the_root() {
        let _reset = ResetLastError;
        let file = guest_program_mkdir();
        assert!(mkdir_code().len() <= 0x400, "code {}", mkdir_code().len());
        assert_eq!(import_names(&file), MKDIR_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, MKDIR_IAT);
        let root = std::env::temp_dir().join(format!("er-runtime-mkdir-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("note.txt"), b"x").unwrap();
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let dir = GuestArgs { rcx: base + MKDIR_DIR_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(MKDIR_IAT, dir, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        assert_eq!(table.invoke(MKDIR_IAT, GuestArgs { rdx: 1, ..dir }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        table.set_file_root(&root);
        teb::set_last_error(7);
        assert_eq!(table.invoke(MKDIR_IAT, dir, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(root.join("Save").is_dir());
        assert_eq!(table.invoke(MKDIR_IAT, dir, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ALREADY_EXISTS);
        put_wstr(&mut mem, 0x2500, r"..\..\nope");
        assert_eq!(table.invoke(MKDIR_IAT, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, r"Missing\Child");
        assert_eq!(table.invoke(MKDIR_IAT, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        let note = GuestArgs { rcx: base + MKDIR_FILE_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(MKDIR_IAT + 8, note, base, &mut mem), 1);
        assert!(!root.join("note.txt").exists());
        assert_eq!(table.invoke(MKDIR_IAT + 8, note, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);
        assert_eq!(table.invoke(MKDIR_IAT + 8, dir, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ACCESS_DENIED);
        assert_eq!(table.invoke(MKDIR_IAT + 16, note, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        std::fs::write(root.join("note.txt"), b"x").unwrap();
        assert_eq!(table.invoke(MKDIR_IAT + 16, note, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_DIRECTORY);
        assert_eq!(table.invoke(MKDIR_IAT + 16, dir, base, &mut mem), 1);
        assert!(!root.join("Save").exists());
        std::fs::create_dir(root.join("Save")).unwrap();
        std::fs::write(root.join("Save").join("a.txt"), b"z").unwrap();
        assert_eq!(table.invoke(MKDIR_IAT + 16, dir, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_DIR_NOT_EMPTY);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn wide_text(mem: &[u8], rva: usize) -> String {
        let mut out = String::new();
        let mut at = rva;
        while at + 1 < mem.len() {
            let unit = u16::from_le_bytes([mem[at], mem[at + 1]]);
            if unit == 0 {
                break;
            }
            out.push(char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'));
            at += 2;
        }
        out
    }

    #[test]
    fn copy_thunks_transfer_files_under_the_root() {
        let _reset = ResetLastError;
        let file = guest_program_copy();
        assert!(copy_code().len() <= 0x400, "code {}", copy_code().len());
        assert_eq!(import_names(&file), COPY_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, COPY_IAT);
        let root = std::env::temp_dir().join(format!("er-runtime-copy-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
        std::fs::create_dir(root.join("Save")).unwrap();
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let src = GuestArgs { rcx: base + COPY_SRC_RVA as u64, rdx: base + COPY_COPY_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(COPY_IAT, src, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        table.set_file_root(&root);
        put_wstr(&mut mem, 0x2500, "missing.txt");
        assert_eq!(
            table.invoke(COPY_IAT, GuestArgs { rcx: base + 0x2500, ..src }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_FILE_NOT_FOUND);
        put_wstr(&mut mem, 0x2500, "Save");
        assert_eq!(
            table.invoke(COPY_IAT, GuestArgs { rcx: base + 0x2500, ..src }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_ACCESS_DENIED);
        put_wstr(&mut mem, 0x2500, r"..\..\nope");
        assert_eq!(
            table.invoke(COPY_IAT, GuestArgs { rcx: base + 0x2500, ..src }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(COPY_IAT, src, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(std::fs::read(root.join("copy.txt")).unwrap(), b"Hi");
        assert_eq!(table.invoke(COPY_IAT, GuestArgs { r8: 1, ..src }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_FILE_EXISTS);
        std::fs::write(root.join("moved.txt"), b"old").unwrap();
        let collide = GuestArgs { rcx: base + COPY_COPY_RVA as u64, rdx: base + COPY_MOVED_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(COPY_IAT + 8, collide, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ALREADY_EXISTS);
        assert_eq!(
            table.invoke(COPY_IAT + 16, GuestArgs { r8: 4, ..collide }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(COPY_IAT + 16, GuestArgs { r8: 1, ..collide }, base, &mut mem), 1);
        assert!(!root.join("copy.txt").exists());
        assert_eq!(std::fs::read(root.join("moved.txt")).unwrap(), b"Hi");
        let finish = GuestArgs { rcx: base + COPY_MOVED_RVA as u64, rdx: base + COPY_FINAL_RVA as u64, r8: MOVEFILE_COPY_ALLOWED, ..GuestArgs::default() };
        assert_eq!(table.invoke(COPY_IAT + 16, finish, base, &mut mem), 1);
        assert_eq!(std::fs::read(root.join("final.txt")).unwrap(), b"Hi");
        assert!(!root.join("moved.txt").exists());
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn end_thunks_truncate_and_describe_the_open_file() {
        let _reset = ResetLastError;
        let file = guest_program_end();
        assert!(end_code().len() <= 0x400, "code {}", end_code().len());
        assert_eq!(import_names(&file), END_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, END_IAT);
        let root = std::env::temp_dir().join(format!("er-runtime-end-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let path = base + END_PATH_RVA as u64;
        let open = GuestArgs { rcx: path, rdx: GENERIC_READ, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(END_IAT, open, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        table.set_file_root(&root);
        assert_eq!(table.invoke(END_IAT, open, base, &mut mem), FILE_HANDLE);
        assert_eq!(table.invoke(END_IAT + 8, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_ACCESS_DENIED);
        assert_eq!(std::fs::read(root.join("guest.txt")).unwrap(), b"Hi");
        assert_eq!(table.invoke(END_IAT + 32, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        let writable = GuestArgs { rcx: path, rdx: GENERIC_READ | GENERIC_WRITE, rsp, ..GuestArgs::default() };
        assert_eq!(table.invoke(END_IAT, writable, base, &mut mem), FILE_HANDLE);
        teb::set_last_error(7);
        assert_eq!(table.invoke(END_IAT + 8, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(std::fs::read(root.join("guest.txt")).unwrap().is_empty());
        assert_eq!(table.invoke(END_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        let info = GuestArgs { rcx: FILE_HANDLE, rdx: base + END_INFO_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(END_IAT + 24, info, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 0x20);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(mem[0x3024..0x3028].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(mem[0x3028..0x302C].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3030..0x3034].try_into().unwrap()), 1);
        assert_eq!(table.invoke(END_IAT + 8, GuestArgs { rcx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(END_IAT + 16, GuestArgs { rcx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(END_IAT + 24, GuestArgs { rcx: 1, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(END_IAT + 24, GuestArgs { rdx: 0, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(END_IAT + 32, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn search_thunks_seek_list_and_name_a_temp_file() {
        let _reset = ResetLastError;
        let file = guest_program_search();
        assert!(search_code().len() <= 0x400, "code {}", search_code().len());
        assert_eq!(import_names(&file), SEARCH_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, SEARCH_IAT);
        let root = std::env::temp_dir().join(format!("er-runtime-search-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Game")).unwrap();
        std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&OPEN_EXISTING.to_le_bytes());
        let open = GuestArgs { rcx: base + SEARCH_PATH_RVA as u64, rdx: GENERIC_READ, rsp, ..GuestArgs::default() };
        let temp_early = GuestArgs {
            rcx: base + SEARCH_DIR_RVA as u64,
            rdx: base + SEARCH_PREFIX_RVA as u64,
            r8: 1,
            r9: base + SEARCH_DATA_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(SEARCH_IAT + 40, temp_early, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        table.set_file_root(&root);
        assert_eq!(table.invoke(SEARCH_IAT, open, base, &mut mem), FILE_HANDLE);
        let seek = GuestArgs {
            rcx: FILE_HANDLE,
            rdx: 1,
            r8: base + SEARCH_PTR_RVA as u64,
            r9: u64::from(FILE_BEGIN),
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(SEARCH_IAT + 8, seek, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap()), 1);
        assert_eq!(table.invoke(SEARCH_IAT + 8, GuestArgs { r8: 0, r9: u64::from(FILE_CURRENT), rdx: 0, ..seek }, base, &mut mem), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap()), 1);
        assert_eq!(table.invoke(SEARCH_IAT + 8, GuestArgs { rdx: 5, r9: u64::from(FILE_BEGIN), ..seek }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 8, GuestArgs { r9: 3, ..seek }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 8, GuestArgs { rcx: 1, ..seek }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(SEARCH_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        let data = base + SEARCH_DATA_RVA as u64;
        let found = GuestArgs { rcx: base + SEARCH_STAR_RVA as u64, rdx: 0, r8: data, r9: 0, rsp, ..GuestArgs::default() };
        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(table.invoke(SEARCH_IAT + 24, found, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(table.invoke(SEARCH_IAT + 24, GuestArgs { rdx: 2, ..found }, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 24, GuestArgs { r9: 1, ..found }, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 24, found, base, &mut mem), FIND_HANDLE);
        assert_eq!(table.invoke(SEARCH_IAT + 24, GuestArgs { rdx: 1, ..found }, base, &mut mem), INVALID_HANDLE);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 32, GuestArgs { rcx: FIND_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);

        let temp = GuestArgs {
            rcx: base + SEARCH_DIR_RVA as u64,
            rdx: base + SEARCH_PREFIX_RVA as u64,
            r8: 1,
            r9: data,
            ..GuestArgs::default()
        };
        put_wstr(&mut mem, 0x2500, "Missing");
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { rcx: base + 0x2500, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { rcx: 0, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, r"..\..\nope");
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { rcx: base + 0x2500, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2520, "");
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { rdx: base + 0x2520, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { r8: 0x1_0000, ..temp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(SEARCH_IAT + 40, temp, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(wide_text(&mem, SEARCH_DATA_RVA as usize), r"\Game\er0001.TMP");
        assert!(!root.join("Game").join("er0001.TMP").exists());
        assert_eq!(table.invoke(SEARCH_IAT + 40, GuestArgs { r8: 0, ..temp }, base, &mut mem), 1);
        assert_eq!(std::fs::read(root.join("Game").join("er0001.TMP")).unwrap(), b"");
        put_wstr(&mut mem, 0x2520, "toolong");
        assert_eq!(
            table.invoke(SEARCH_IAT + 40, GuestArgs { rdx: base + 0x2520, r8: 2, ..temp }, base, &mut mem),
            2
        );
        assert_eq!(wide_text(&mem, SEARCH_DATA_RVA as usize), r"\Game\too0002.TMP");
        assert!(!root.join("Game").join("too0002.TMP").exists());
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn conio_thunks_read_write_and_replace_stdout() {
        let _reset = ResetLastError;
        let file = guest_program_conio();
        assert!(conio_code().len() <= 0x400, "code {}", conio_code().len());
        assert_eq!(import_names(&file), CONIO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, CONIO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(CONIO_IAT, GuestArgs::default(), base, &mut mem), CP_UTF8);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(
            table.invoke(CONIO_IAT + 8, GuestArgs { rcx: u64::from(STD_INPUT_HANDLE), ..GuestArgs::default() }, base, &mut mem),
            STDIN_HANDLE
        );
        let read = GuestArgs {
            rcx: STDIN_HANDLE,
            rdx: base + CONIO_BUF_RVA as u64,
            r8: 2,
            r9: base + CONIO_COUNT_RVA as u64,
            rsp,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(CONIO_IAT + 16, read, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 2);
        assert_eq!(wide_text(&mem, CONIO_BUF_RVA as usize), "Hi");
        assert_eq!(table.invoke(CONIO_IAT + 16, read, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(table.invoke(CONIO_IAT + 16, GuestArgs { rcx: STDOUT_HANDLE, ..read }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(table.invoke(CONIO_IAT + 16, read, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());

        let write = GuestArgs {
            rcx: STDOUT_HANDLE,
            rdx: base + CONIO_TEXT_RVA as u64,
            r8: 2,
            r9: base + CONIO_COUNT_RVA as u64,
            rsp,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(CONIO_IAT + 24, write, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.console_out, "Yo");
        assert_eq!(table.invoke(CONIO_IAT + 24, GuestArgs { rcx: STDERR_HANDLE, ..write }, base, &mut mem), 1);
        assert_eq!(table.console_out, "YoYo");
        assert_eq!(table.invoke(CONIO_IAT + 24, GuestArgs { rcx: STDIN_HANDLE, ..write }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(table.invoke(CONIO_IAT + 24, write, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.console_out, "YoYo");
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            table.invoke(CONIO_IAT + 32, GuestArgs { rcx: 0, rdx: CONIO_STDOUT, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(
                CONIO_IAT + 32,
                GuestArgs { rcx: u64::from(STD_OUTPUT_HANDLE), rdx: CONIO_STDOUT, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(
            table.invoke(CONIO_IAT + 8, GuestArgs { rcx: u64::from(STD_OUTPUT_HANDLE), ..GuestArgs::default() }, base, &mut mem),
            CONIO_STDOUT
        );
        assert_eq!(table.invoke(CONIO_IAT + 24, write, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        let replaced = GuestArgs { rcx: CONIO_STDOUT, rdx: base + CONIO_COUNT_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.console_mode(replaced, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), CONSOLE_MODE_OUTPUT);
        assert_eq!(table.console_mode(GuestArgs { rcx: STDOUT_HANDLE, ..replaced }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(table.log().is_empty());
    }

    #[test]
    fn locale_thunks_classify_and_compare() {
        let _reset = ResetLastError;
        let file = guest_program_locale();
        assert!(locale_code().len() <= 0x400, "code {}", locale_code().len());
        assert_eq!(import_names(&file), LOCALE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, LOCALE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        let lower = base + LOCALE_LOWER_RVA as u64;
        mem[0x3E20..0x3E28].copy_from_slice(&lower.to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&1u64.to_le_bytes());
        let info = base + LOCALE_INFO_RVA as u64;
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(LOCALE_IAT, GuestArgs { rcx: CP_UTF8, rdx: info, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 4);
        assert_eq!(mem[0x3004], b'?');
        assert_eq!(mem[0x3005], 0);
        assert!(mem[0x3006..0x3012].iter().all(|byte| *byte == 0));
        mem[0x3000..0x3012].fill(0xAB);
        assert_eq!(table.invoke(LOCALE_IAT, GuestArgs { rcx: 0, rdx: info, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3000..0x3004].try_into().unwrap()), 4);
        assert_eq!(mem[0x3004], b'?');
        mem[0x3000..0x3012].fill(0xAB);
        assert_eq!(
            table.invoke(LOCALE_IAT, GuestArgs { rcx: 1252, rdx: info, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(mem[0x3000..0x3012].iter().all(|byte| *byte == 0xAB));
        assert_eq!(
            table.invoke(LOCALE_IAT, GuestArgs { rcx: CP_UTF8, rdx: 0, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let kind = GuestArgs {
            rcx: CT_CTYPE1,
            rdx: base + LOCALE_UPPER_RVA as u64,
            r8: 1,
            r9: base + LOCALE_TYPE_RVA as u64,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCALE_IAT + 8, kind, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u16::from_le_bytes(mem[0x3020..0x3022].try_into().unwrap()), 0x0381);
        assert_eq!(table.invoke(LOCALE_IAT + 8, GuestArgs { rcx: 2, ..kind }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(u16::from_le_bytes(mem[0x3020..0x3022].try_into().unwrap()), 0x0381);
        assert_eq!(table.invoke(LOCALE_IAT + 8, GuestArgs { r8: 0, r9: 0, ..kind }, base, &mut mem), 1);
        put_wstr(&mut mem, 0x2500, "Ab");
        assert_eq!(
            table.invoke(
                LOCALE_IAT + 8,
                GuestArgs { rdx: base + 0x2500, r8: 0xFFFF_FFFF, r9: base + 0x3040, ..kind },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(u16::from_le_bytes(mem[0x3040..0x3042].try_into().unwrap()), 0x0381);
        assert_eq!(
            u16::from_le_bytes(mem[0x3042..0x3044].try_into().unwrap()),
            C1_LOWER | C1_XDIGIT | C1_ALPHA | C1_DEFINED
        );
        mem[0x2560] = 0x80;
        mem[0x2561] = 0;
        assert_eq!(
            table.invoke(LOCALE_IAT + 8, GuestArgs { rdx: base + 0x2560, r8: 1, ..kind }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(LOCALE_IAT + 8, GuestArgs { r8: -2i32 as u32 as u64, ..kind }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let cmp = GuestArgs {
            rcx: 0,
            rdx: 0,
            r8: base + LOCALE_UPPER_RVA as u64,
            r9: 1,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCALE_IAT + 16, cmp, base, &mut mem), CSTR_LESS_THAN);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(LOCALE_IAT + 16, GuestArgs { rdx: NORM_IGNORECASE, ..cmp }, base, &mut mem), CSTR_EQUAL);
        assert_eq!(
            table.invoke(LOCALE_IAT + 16, GuestArgs { rcx: LOCALE_INVARIANT, rdx: NORM_IGNORECASE, ..cmp }, base, &mut mem),
            CSTR_EQUAL
        );
        assert_eq!(table.invoke(LOCALE_IAT + 16, GuestArgs { rcx: 1, ..cmp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(LOCALE_IAT + 16, GuestArgs { rdx: 3, ..cmp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(LOCALE_IAT + 16, GuestArgs { r9: 0, ..cmp }, base, &mut mem), CSTR_LESS_THAN);
        put_wstr(&mut mem, 0x2580, "AB");
        mem[0x3E20..0x3E28].copy_from_slice(&(base + 0x2580).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(table.invoke(LOCALE_IAT + 16, cmp, base, &mut mem), CSTR_LESS_THAN);
        mem[0x3E28..0x3E30].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(
            table.invoke(LOCALE_IAT + 16, GuestArgs { r8: base + 0x2580, r9: 2, ..cmp }, base, &mut mem),
            CSTR_GREATER_THAN
        );
        assert_eq!(table.invoke(LOCALE_IAT + 16, GuestArgs { rsp: 0, ..cmp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn thread_thunks_try_a_section_record_a_thread_and_find_kernel32() {
        let _reset = ResetLastError;
        let file = guest_program_thread();
        assert!(thread_code().len() <= 0x400, "code {}", thread_code().len());
        assert_eq!(import_names(&file), THREAD_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, THREAD_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        let crit = base + THREAD_CRIT_RVA as u64;
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(THREAD_IAT, GuestArgs { rcx: crit, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(THREAD_IAT + 8, GuestArgs { rcx: crit, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x300C..0x3010].try_into().unwrap()), 1);
        assert_eq!(table.invoke(THREAD_IAT + 8, GuestArgs { rcx: crit, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x300C..0x3010].try_into().unwrap()), 2);
        mem[0x3010..0x3018].copy_from_slice(&2u64.to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(THREAD_IAT + 8, GuestArgs { rcx: crit, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(THREAD_IAT + 8, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3E20..0x3E28].copy_from_slice(&CREATE_SUSPENDED.to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&(base + THREAD_ID_RVA as u64).to_le_bytes());
        let made = GuestArgs { rcx: 0, rdx: 0, r8: 1, r9: 0x42, rsp };
        teb::set_last_error(7);
        assert_eq!(table.invoke(THREAD_IAT + 16, made, base, &mut mem), THREAD_HANDLE_BASE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3040..0x3044].try_into().unwrap()), THREAD_ID_BASE);
        assert_eq!(table.threads.len(), 1);
        assert!(table.threads[0].suspended);
        assert_eq!(table.threads[0].start, 1);
        assert_eq!(table.threads[0].param, 0x42);
        assert_eq!(table.threads[0].id, THREAD_ID_BASE);
        assert_eq!(table.invoke(THREAD_IAT + 16, GuestArgs { r8: 0, ..made }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.threads.len(), 1);
        mem[0x3E20..0x3E28].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(table.invoke(THREAD_IAT + 16, made, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(table.invoke(THREAD_IAT + 16, GuestArgs { r9: 7, ..made }, base, &mut mem), THREAD_HANDLE_BASE + 1);
        assert!(!table.threads[1].suspended);
        assert_eq!(table.threads[1].param, 7);
        for index in 2..THREAD_CAP {
            assert_eq!(table.invoke(THREAD_IAT + 16, made, base, &mut mem), THREAD_HANDLE_BASE + index as u64);
        }
        assert_eq!(table.invoke(THREAD_IAT + 16, made, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let lookup = GuestArgs {
            rcx: u64::from(MODULE_EX_UNCHANGED),
            rdx: base + THREAD_NAME_RVA as u64,
            r8: base + THREAD_MOD_RVA as u64,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(THREAD_IAT + 24, lookup, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3048..0x3050].try_into().unwrap()), MODULE_KERNEL32);
        assert_eq!(table.invoke(THREAD_IAT + 24, GuestArgs { rdx: 0, ..lookup }, base, &mut mem), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3048..0x3050].try_into().unwrap()), base);
        assert_eq!(
            table.invoke(
                THREAD_IAT + 24,
                GuestArgs { rcx: u64::from(MODULE_EX_FROM_ADDRESS), rdx: base + 0x100, ..lookup },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(u64::from_le_bytes(mem[0x3048..0x3050].try_into().unwrap()), base);
        assert_eq!(
            table.invoke(
                THREAD_IAT + 24,
                GuestArgs { rcx: u64::from(MODULE_EX_FROM_ADDRESS), rdx: MODULE_KERNELBASE, ..lookup },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(u64::from_le_bytes(mem[0x3048..0x3050].try_into().unwrap()), MODULE_KERNELBASE);
        put_wstr(&mut mem, 0x2500, "missing");
        assert_eq!(
            table.invoke(THREAD_IAT + 24, GuestArgs { rcx: 0, rdx: base + 0x2500, ..lookup }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_MOD_NOT_FOUND);
        assert_eq!(table.invoke(THREAD_IAT + 24, GuestArgs { rcx: 8, ..lookup }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(THREAD_IAT + 24, GuestArgs { r8: 0, ..lookup }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn pipe_thunks_read_narrow_input_record_a_handler_and_open_a_pipe() {
        let _reset = ResetLastError;
        let file = guest_program_pipe();
        assert!(pipe_code().len() <= 0x400, "code {}", pipe_code().len());
        assert_eq!(import_names(&file), PIPE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, PIPE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        let read = GuestArgs {
            rcx: STDIN_HANDLE,
            rdx: base + PIPE_BUF_RVA as u64,
            r8: 0,
            r9: base + PIPE_COUNT_RVA as u64,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(PIPE_IAT, read, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(table.invoke(PIPE_IAT, GuestArgs { r8: 2, ..read }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 2);
        assert_eq!(&mem[0x3000..0x3002], b"Hi");
        assert_eq!(table.invoke(PIPE_IAT, GuestArgs { r8: 2, ..read }, base, &mut mem), 1);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(table.invoke(PIPE_IAT, GuestArgs { rcx: STDOUT_HANDLE, r8: 2, ..read }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        mem[0x3E20..0x3E28].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(table.invoke(PIPE_IAT, GuestArgs { r8: 2, ..read }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());

        mem[0x3100] = 0xAB;
        let handler = base + 0x3100;
        teb::set_last_error(7);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 1, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 1, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.ctrl_handlers, vec![1]);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: handler, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(mem[0x3100], 0xAB);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 1, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.ctrl_handlers, vec![handler]);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 1, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 2, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 3, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 4, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(PIPE_IAT + 8, GuestArgs { rcx: 5, rdx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.ctrl_handlers.len(), CTRL_CAP);

        let opened = GuestArgs {
            rcx: base + PIPE_READ_RVA as u64,
            rdx: base + PIPE_WRITE_RVA as u64,
            r8: 0,
            r9: 0,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(PIPE_IAT + 16, opened, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3040..0x3048].try_into().unwrap()), PIPE_READ_BASE);
        assert_eq!(u64::from_le_bytes(mem[0x3048..0x3050].try_into().unwrap()), PIPE_READ_BASE + 1);
        assert_eq!(table.pipes[0].size, PIPE_DEFAULT);
        assert_eq!(table.invoke(PIPE_IAT + 16, GuestArgs { r8: 1, ..opened }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.pipes.len(), 1);
        assert_eq!(table.invoke(PIPE_IAT + 16, GuestArgs { rcx: 0, ..opened }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(PIPE_IAT + 16, GuestArgs { r9: PIPE_SIZE_CAP + 1, ..opened }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(PIPE_IAT + 16, GuestArgs { r9: 8, ..opened }, base, &mut mem), 1);
        assert_eq!(table.pipes[1].size, 8);
        assert_eq!(table.pipes[1].read, PIPE_READ_BASE + 2);
        assert_eq!(table.invoke(PIPE_IAT + 16, opened, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn disk_thunks_peek_an_empty_pipe_and_report_fixed_space() {
        let _reset = ResetLastError;
        let file = guest_program_disk();
        assert!(disk_code().len() <= 0x400, "code {}", disk_code().len());
        assert_eq!(import_names(&file), DISK_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, DISK_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        teb::set_last_error(7);
        assert_eq!(table.invoke(DISK_IAT + 16, GuestArgs::default(), base, &mut mem), DRIVE_NO_ROOT_DIR);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(DISK_IAT + 24, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        let root = std::env::temp_dir().join(format!("er-runtime-disk-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        table.set_file_root(&root);
        let opened = GuestArgs {
            rcx: base + DISK_READ_RVA as u64,
            rdx: base + DISK_WRITE_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(DISK_IAT, opened, base, &mut mem), 1);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + DISK_PEEK_RVA as u64 + 4).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&(base + DISK_PEEK_RVA as u64 + 8).to_le_bytes());
        let peek = GuestArgs {
            rcx: PIPE_READ_BASE,
            rdx: 0,
            r8: 4,
            r9: base + DISK_PEEK_RVA as u64,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DISK_IAT + 8, peek, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3020..0x3024].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(mem[0x3024..0x3028].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(mem[0x3028..0x302C].try_into().unwrap()), 0);
        assert_eq!(table.invoke(DISK_IAT + 8, GuestArgs { rcx: STDOUT_HANDLE, ..peek }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(DISK_IAT + 8, GuestArgs { rsp: 0, ..peek }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        teb::set_last_error(7);
        assert_eq!(table.invoke(DISK_IAT + 16, GuestArgs::default(), base, &mut mem), DRIVE_FIXED);
        assert_eq!(teb::get_last_error(), 7);
        put_wstr(&mut mem, 0x2500, "Game");
        assert_eq!(
            table.invoke(DISK_IAT + 16, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem),
            DRIVE_NO_ROOT_DIR
        );
        assert_eq!(teb::get_last_error(), 7);
        std::fs::create_dir(root.join("Game")).unwrap();
        assert_eq!(
            table.invoke(DISK_IAT + 16, GuestArgs { rcx: base + 0x2500, ..GuestArgs::default() }, base, &mut mem),
            DRIVE_FIXED
        );
        put_wstr(&mut mem, 0x2520, r"C:\");
        assert_eq!(
            table.invoke(DISK_IAT + 16, GuestArgs { rcx: base + 0x2520, ..GuestArgs::default() }, base, &mut mem),
            DRIVE_FIXED
        );
        std::fs::write(root.join("note.txt"), b"Hi").unwrap();
        put_wstr(&mut mem, 0x2540, "note.txt");
        assert_eq!(
            table.invoke(DISK_IAT + 16, GuestArgs { rcx: base + 0x2540, ..GuestArgs::default() }, base, &mut mem),
            DRIVE_NO_ROOT_DIR
        );

        let space = GuestArgs {
            rcx: 0,
            rdx: base + DISK_FREE_RVA as u64,
            r8: base + DISK_TOTAL_RVA as u64,
            r9: base + DISK_TOTAL_FREE_RVA as u64,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DISK_IAT + 24, space, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3030..0x3038].try_into().unwrap()), DISK_FREE);
        assert_eq!(u64::from_le_bytes(mem[0x3038..0x3040].try_into().unwrap()), DISK_TOTAL);
        assert_eq!(u64::from_le_bytes(mem[0x3040..0x3048].try_into().unwrap()), DISK_FREE);
        assert_eq!(table.invoke(DISK_IAT + 24, GuestArgs { rdx: 0, r8: 0, r9: 0, ..space }, base, &mut mem), 1);
        assert_eq!(
            table.invoke(DISK_IAT + 24, GuestArgs { rcx: base + 0x2500, ..space }, base, &mut mem),
            1
        );
        assert_eq!(
            table.invoke(DISK_IAT + 24, GuestArgs { rcx: base + 0x2540, ..space }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_DIRECTORY);
        put_wstr(&mut mem, 0x2560, "Missing");
        assert_eq!(
            table.invoke(DISK_IAT + 24, GuestArgs { rcx: base + 0x2560, ..space }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        put_wstr(&mut mem, 0x2580, r"..\..");
        assert_eq!(
            table.invoke(DISK_IAT + 24, GuestArgs { rcx: base + 0x2580, ..space }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(DISK_IAT + 24, GuestArgs { rdx: 1, ..space }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn io_thunks_report_clusters_and_reject_overlapped_io() {
        let _reset = ResetLastError;
        assert_eq!(
            u64::from(SECTORS_PER_CLUSTER) * u64::from(BYTES_PER_SECTOR) * u64::from(FREE_CLUSTERS),
            DISK_FREE
        );
        assert_eq!(
            u64::from(SECTORS_PER_CLUSTER) * u64::from(BYTES_PER_SECTOR) * u64::from(TOTAL_CLUSTERS),
            DISK_TOTAL
        );
        let file = guest_program_io();
        assert!(io_code().len() <= 0x400, "code {}", io_code().len());
        assert_eq!(import_names(&file), IO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, IO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        let free = GuestArgs {
            rcx: 0,
            rdx: base + IO_SECTORS_RVA as u64,
            r8: base + IO_BYTES_RVA as u64,
            r9: base + IO_FREE_RVA as u64,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(IO_IAT + 8, free, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);

        let root = std::env::temp_dir().join(format!("er-runtime-io-thunk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        table.set_file_root(&root);
        let opened = GuestArgs {
            rcx: base + IO_READ_RVA as u64,
            rdx: base + IO_WRITE_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(IO_IAT, opened, base, &mut mem), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3000..0x3008].try_into().unwrap()), PIPE_READ_BASE);

        for off in [0x3010usize, 0x3014, 0x3018, 0x301C] {
            mem[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        }
        mem[0x3E20..0x3E28].copy_from_slice(&(base + IO_TOTAL_RVA as u64).to_le_bytes());
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rdx: 1, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(u32::from_le_bytes(mem[0x3014..0x3018].try_into().unwrap()), 0xFFFF_FFFF);
        assert_eq!(u32::from_le_bytes(mem[0x301C..0x3020].try_into().unwrap()), 0xFFFF_FFFF);

        teb::set_last_error(7);
        assert_eq!(table.invoke(IO_IAT + 8, free, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u32::from_le_bytes(mem[0x3010..0x3014].try_into().unwrap()), SECTORS_PER_CLUSTER);
        assert_eq!(u32::from_le_bytes(mem[0x3014..0x3018].try_into().unwrap()), BYTES_PER_SECTOR);
        assert_eq!(u32::from_le_bytes(mem[0x3018..0x301C].try_into().unwrap()), FREE_CLUSTERS);
        assert_eq!(u32::from_le_bytes(mem[0x301C..0x3020].try_into().unwrap()), TOTAL_CLUSTERS);
        mem[0x3E20..0x3E28].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            table.invoke(IO_IAT + 8, GuestArgs { rdx: 0, r8: 0, r9: 0, rsp, ..GuestArgs::default() }, base, &mut mem),
            1
        );

        put_wstr(&mut mem, 0x2500, "Game");
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2500, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        std::fs::create_dir(root.join("Game")).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2500, ..free }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        put_wstr(&mut mem, 0x2520, r"C:\");
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2520, ..free }, base, &mut mem), 1);
        std::fs::write(root.join("note.txt"), b"Hi").unwrap();
        put_wstr(&mut mem, 0x2540, "note.txt");
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2540, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_DIRECTORY);
        put_wstr(&mut mem, 0x2560, "Missing");
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2560, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_PATH_NOT_FOUND);
        put_wstr(&mut mem, 0x2580, r"..\..");
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rcx: base + 0x2580, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(IO_IAT + 8, GuestArgs { rsp: 0, ..free }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3040..0x3044].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let result = GuestArgs {
            rcx: PIPE_READ_BASE,
            rdx: base + IO_OVERLAPPED_RVA as u64,
            r8: base + IO_TRANSFERRED_RVA as u64,
            r9: 0,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(IO_IAT + 24, result, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_IO_INCOMPLETE);
        assert_eq!(u32::from_le_bytes(mem[0x3040..0x3044].try_into().unwrap()), 0xFFFF_FFFF);
        assert_eq!(
            table.invoke(IO_IAT + 16, GuestArgs { rcx: STDOUT_HANDLE, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { rcx: STDOUT_HANDLE, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { rdx: 0, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { r8: 0, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(u32::from_le_bytes(mem[0x3040..0x3044].try_into().unwrap()), 0xFFFF_FFFF);

        teb::set_last_error(7);
        assert_eq!(
            table.invoke(IO_IAT + 16, GuestArgs { rcx: PIPE_READ_BASE, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.cancelled, vec![PIPE_READ_BASE]);
        assert_eq!(
            table.invoke(IO_IAT + 16, GuestArgs { rcx: PIPE_READ_BASE, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(table.cancelled, vec![PIPE_READ_BASE]);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { r9: 1, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_OPERATION_ABORTED);
        assert_eq!(u32::from_le_bytes(mem[0x3040..0x3044].try_into().unwrap()), 0xFFFF_FFFF);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { rcx: PIPE_READ_BASE + 1, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_IO_INCOMPLETE);

        table.open_file = Some(OpenFile { bytes: Vec::new(), pos: 0, writable: false, path: root.join("unused") });
        assert_eq!(table.invoke(IO_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert!(table.cancelled.contains(&FILE_HANDLE));
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { rcx: FILE_HANDLE, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_OPERATION_ABORTED);
        table.open_file = None;
        assert_eq!(table.invoke(IO_IAT + 16, GuestArgs { rcx: FILE_HANDLE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(IO_IAT + 24, GuestArgs { rcx: FILE_HANDLE, ..result }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(table.log().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn handle_thunks_duplicate_in_process_and_record_flags() {
        fn flags_of(table: &ThunkTable, handle: u64) -> u32 {
            table.info.iter().find(|slot| slot.0 == handle).map(|slot| slot.1).unwrap_or(0)
        }
        fn put_stack(mem: &mut [u8], access: u64, inherit: u64, options: u64) {
            mem[0x3E20..0x3E28].copy_from_slice(&access.to_le_bytes());
            mem[0x3E28..0x3E30].copy_from_slice(&inherit.to_le_bytes());
            mem[0x3E30..0x3E38].copy_from_slice(&options.to_le_bytes());
        }

        let _reset = ResetLastError;
        let file = guest_program_handle();
        assert!(handle_code().len() <= 0x400, "code {}", handle_code().len());
        assert_eq!(import_names(&file), HANDLE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, HANDLE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3010..0x3018].copy_from_slice(&u64::MAX.to_le_bytes());
        put_stack(&mut mem, 0, 0, u64::from(DUPLICATE_SAME_ACCESS));
        let missing = GuestArgs {
            rcx: CURRENT_PROCESS,
            rdx: FILE_HANDLE,
            r8: CURRENT_PROCESS,
            r9: base + HANDLE_DUP_RVA as u64,
            rsp,
        };
        assert_eq!(table.invoke(HANDLE_IAT + 8, missing, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()), u64::MAX);

        let opened = GuestArgs {
            rcx: base + HANDLE_READ_RVA as u64,
            rdx: base + HANDLE_WRITE_RVA as u64,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(HANDLE_IAT, opened, base, &mut mem), 1);
        let pipe = GuestArgs { rdx: PIPE_READ_BASE, ..missing };
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { rcx: 0, ..pipe }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { r8: CURRENT_THREAD, ..pipe }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { r9: 0, ..pipe }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { rsp: 0, ..pipe }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_stack(&mut mem, 0, 0, 4);
        assert_eq!(table.invoke(HANDLE_IAT + 8, pipe, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_stack(&mut mem, 1, 0, 0);
        assert_eq!(table.invoke(HANDLE_IAT + 8, pipe, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()), u64::MAX);

        put_stack(&mut mem, 0x1234, 1, u64::from(DUPLICATE_SAME_ACCESS));
        teb::set_last_error(7);
        assert_eq!(table.invoke(HANDLE_IAT + 8, pipe, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3010..0x3018].try_into().unwrap()), DUP_HANDLE_BASE);
        assert_eq!(table.dups[0].handle, DUP_HANDLE_BASE);
        assert_eq!(table.dups[0].source, PIPE_READ_BASE);
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE), HANDLE_FLAG_INHERIT);

        let protect = u64::from(HANDLE_FLAG_PROTECT_FROM_CLOSE);
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: DUP_HANDLE_BASE, rdx: protect, r8: protect, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE), HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: DUP_HANDLE_BASE, rdx: 0, r8: 0xFF, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE), HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: DUP_HANDLE_BASE, rdx: 4, r8: 4, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE), HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE);
        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: 1, rdx: protect, r8: protect, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(
            table.invoke(
                HANDLE_IAT + 16,
                GuestArgs { rcx: DUP_HANDLE_BASE, rdx: u64::from(HANDLE_FLAG_INHERIT), r8: 0, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE), HANDLE_FLAG_PROTECT_FROM_CLOSE);

        mem[0x3020..0x3028].fill(0xFF);
        put_stack(&mut mem, 0, 0, u64::from(DUPLICATE_CLOSE_SOURCE));
        let second = GuestArgs { r9: base + 0x3020, ..pipe };
        assert_eq!(table.invoke(HANDLE_IAT + 8, second, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.dups.len(), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3020..0x3028].try_into().unwrap()), u64::MAX);

        put_stack(&mut mem, 0, 0, 0);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { rdx: STDOUT_HANDLE, ..second }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u64::from_le_bytes(mem[0x3020..0x3028].try_into().unwrap()), DUP_HANDLE_BASE + 1);
        assert_eq!(table.dups[1].source, STDOUT_HANDLE);
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE + 1), 0);

        table.open_file = Some(OpenFile { bytes: Vec::new(), pos: 0, writable: false, path: std::path::PathBuf::from("unused") });
        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: FILE_HANDLE, rdx: protect, r8: protect, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(table.close_handle(FILE_HANDLE), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(table.open_file.is_some());
        mem[0x3028..0x3030].fill(0xFF);
        put_stack(&mut mem, 0, 0, u64::from(DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS));
        let file_dup = GuestArgs { rdx: FILE_HANDLE, r9: base + 0x3028, ..pipe };
        assert_eq!(table.invoke(HANDLE_IAT + 8, file_dup, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(table.open_file.is_some());
        assert_eq!(table.dups.len(), 2);
        assert_eq!(u64::from_le_bytes(mem[0x3028..0x3030].try_into().unwrap()), u64::MAX);

        assert_eq!(
            table.invoke(HANDLE_IAT + 16, GuestArgs { rcx: FILE_HANDLE, rdx: protect, r8: 0, ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(table.close_handle(FILE_HANDLE), 1);
        assert!(table.open_file.is_none());
        table.open_file = Some(OpenFile { bytes: Vec::new(), pos: 0, writable: false, path: std::path::PathBuf::from("unused") });
        put_stack(&mut mem, 0, 1, u64::from(DUPLICATE_CLOSE_SOURCE | DUPLICATE_SAME_ACCESS));
        teb::set_last_error(7);
        assert_eq!(table.invoke(HANDLE_IAT + 8, file_dup, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.open_file.is_none());
        assert_eq!(u64::from_le_bytes(mem[0x3028..0x3030].try_into().unwrap()), DUP_HANDLE_BASE + 2);
        assert_eq!(table.dups[2].source, FILE_HANDLE);
        assert_eq!(flags_of(&table, DUP_HANDLE_BASE + 2), HANDLE_FLAG_INHERIT);
        assert_eq!(table.invoke(HANDLE_IAT + 8, file_dup, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        mem[0x3030..0x3038].fill(0xFF);
        put_stack(&mut mem, 0, 0, u64::from(DUPLICATE_SAME_ACCESS));
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { rdx: DUP_HANDLE_BASE, r9: base + 0x3030, ..pipe }, base, &mut mem), 1);
        assert_eq!(u64::from_le_bytes(mem[0x3030..0x3038].try_into().unwrap()), DUP_HANDLE_BASE + 3);
        assert_eq!(table.dups.len(), 4);
        mem[0x3038..0x3040].fill(0xFF);
        assert_eq!(table.invoke(HANDLE_IAT + 8, GuestArgs { rdx: DUP_HANDLE_BASE, r9: base + 0x3038, ..pipe }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.dups.len(), 4);
        assert_eq!(u64::from_le_bytes(mem[0x3038..0x3040].try_into().unwrap()), u64::MAX);
        assert!(table.log().is_empty());
    }

    #[test]
    fn map_thunks_accept_the_invariant_locale_and_lowercase() {
        let _reset = ResetLastError;
        let file = guest_program_map();
        assert!(map_code().len() <= 0x400, "code {}", map_code().len());
        assert_eq!(import_names(&file), MAP_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, MAP_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;

        teb::set_last_error(7);
        assert_eq!(
            table.invoke(MAP_IAT, GuestArgs { rcx: 0, rdx: u64::from(LCID_INSTALLED), ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(
            table.invoke(MAP_IAT, GuestArgs { rcx: LOCALE_INVARIANT, rdx: u64::from(LCID_SUPPORTED), ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(
            table.invoke(MAP_IAT, GuestArgs { rcx: 0x1_0000_007F, rdx: u64::from(LCID_INSTALLED), ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(
            table.invoke(MAP_IAT, GuestArgs { rcx: 0x409, rdx: u64::from(LCID_INSTALLED), ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(
            table.invoke(MAP_IAT, GuestArgs { rcx: LOCALE_INVARIANT, rdx: 0, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), 7);

        mem[0x3000..0x3020].fill(0xFF);
        let info = GuestArgs {
            rcx: LOCALE_INVARIANT,
            rdx: u64::from(LOCALE_IDEFAULTCODEPAGE),
            r8: base + MAP_INFO_RVA as u64,
            r9: 0,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(MAP_IAT + 8, info, base, &mut mem), 6);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { r9: 5, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { r9: 6, ..info }, base, &mut mem), 6);
        assert_eq!(wide_text(&mem, 0x3000), "65001");
        assert_eq!(
            table.invoke(
                MAP_IAT + 8,
                GuestArgs { rdx: u64::from(LOCALE_ILANGUAGE | LOCALE_NOUSEROVERRIDE), r9: 8, ..info },
                base,
                &mut mem
            ),
            5
        );
        assert_eq!(wide_text(&mem, 0x3000), "007F");
        assert_eq!(
            table.invoke(MAP_IAT + 8, GuestArgs { rdx: u64::from(LOCALE_SISO639LANGNAME), r9: 8, ..info }, base, &mut mem),
            3
        );
        assert_eq!(wide_text(&mem, 0x3000), "iv");
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { rcx: 0x409, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { rdx: 2, r9: 8, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { r8: 0, r9: 8, ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(MAP_IAT + 8, GuestArgs { r9: u64::from(u32::MAX), ..info }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        put_wstr(&mut mem, 0x2500, "Ab");
        mem[0x3020..0x3040].fill(0xFF);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + MAP_DEST_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&2u64.to_le_bytes());
        let map = GuestArgs {
            rcx: 0,
            rdx: u64::from(LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING),
            r8: base + 0x2500,
            r9: 2,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(MAP_IAT + 16, map, base, &mut mem), 2);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u16::from_le_bytes(mem[0x3020..0x3022].try_into().unwrap()), u16::from(b'a'));
        assert_eq!(u16::from_le_bytes(mem[0x3022..0x3024].try_into().unwrap()), u16::from(b'b'));
        mem[0x3020..0x3040].fill(0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            table.invoke(MAP_IAT + 16, GuestArgs { rdx: u64::from(LCMAP_UPPERCASE), r9: u64::from(u32::MAX), ..map }, base, &mut mem),
            3
        );
        assert_eq!(mem[0x3020], 0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(
            table.invoke(MAP_IAT + 16, GuestArgs { rdx: u64::from(LCMAP_UPPERCASE), r9: u64::from(u32::MAX), ..map }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(mem[0x3020], 0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(
            table.invoke(MAP_IAT + 16, GuestArgs { rdx: u64::from(LCMAP_UPPERCASE), r9: u64::from(u32::MAX), ..map }, base, &mut mem),
            3
        );
        assert_eq!(wide_text(&mem, 0x3020), "AB");
        assert_eq!(table.invoke(MAP_IAT + 16, GuestArgs { rcx: 0x409, ..map }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(MAP_IAT + 16, GuestArgs { rdx: 0, ..map }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(
            table.invoke(MAP_IAT + 16, GuestArgs { rdx: u64::from(LCMAP_LOWERCASE | LCMAP_UPPERCASE), ..map }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(MAP_IAT + 16, GuestArgs { r9: 0, ..map }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x2520] = 0x80;
        mem[0x2521] = 0;
        mem[0x3020..0x3040].fill(0xFF);
        assert_eq!(table.invoke(MAP_IAT + 16, GuestArgs { r8: base + 0x2520, r9: 1, ..map }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3020], 0xFF);
        assert_eq!(table.invoke(MAP_IAT + 16, GuestArgs { rsp: 0, ..map }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn lcid_thunks_report_the_invariant_locale() {
        let _reset = ResetLastError;
        let file = guest_program_lcid();
        assert!(lcid_code().len() <= 0x400, "code {}", lcid_code().len());
        assert_eq!(import_names(&file), LCID_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, LCID_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        for index in 0..LCID_NAMES.len() {
            teb::set_last_error(7);
            assert_eq!(
                table.invoke(
                    LCID_IAT + index as u32 * 8,
                    GuestArgs { rcx: 0xDEAD, ..GuestArgs::default() },
                    base,
                    &mut mem
                ),
                LOCALE_INVARIANT
            );
            assert_eq!(teb::get_last_error(), 7);
        }
        assert!(table.log().is_empty());
    }

    #[test]
    fn date_thunks_enumerate_and_format_a_numeric_stamp() {
        let _reset = ResetLastError;
        let file = guest_program_date();
        assert!(date_code().len() <= 0x400, "code {}", date_code().len());
        assert_eq!(import_names(&file), DATE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, DATE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;

        teb::set_last_error(7);
        assert_eq!(
            table.invoke(DATE_IAT, GuestArgs { rcx: 1, rdx: u64::from(LCID_SUPPORTED), ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(
            table.invoke(DATE_IAT, GuestArgs { rcx: 1, rdx: u64::from(LCID_INSTALLED), ..GuestArgs::default() }, base, &mut mem),
            1
        );
        assert_eq!(table.invoke(DATE_IAT, GuestArgs { rcx: 1, rdx: 0x1_0000_0002, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(DATE_IAT, GuestArgs { rcx: 0, rdx: u64::from(LCID_SUPPORTED), ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(DATE_IAT, GuestArgs { rcx: 1, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(DATE_IAT, GuestArgs { rcx: 1, rdx: 3, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        fn put_stamp(mem: &mut [u8], rva: usize, words: [u16; 8]) {
            for (index, word) in words.iter().enumerate() {
                mem[rva + index * 2..rva + index * 2 + 2].copy_from_slice(&word.to_le_bytes());
            }
        }
        mem[0x3000..0x3040].fill(0xFF);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + DATE_OUT_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&16u64.to_le_bytes());
        let stamp = GuestArgs {
            rcx: LOCALE_INVARIANT,
            rdx: u64::from(DATE_SHORTDATE | LOCALE_NOUSEROVERRIDE),
            r8: base + DATE_ST_RVA as u64,
            r9: 0,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DATE_IAT + 8, stamp, base, &mut mem), 11);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(wide_text(&mem, 0x3000), "01/02/2020");
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rdx: u64::from(DATE_LONGDATE), ..stamp }, base, &mut mem), 11);
        assert_eq!(wide_text(&mem, 0x3000), "2020-01-02");
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rdx: u64::from(DATE_YEARMONTH), ..stamp }, base, &mut mem), 8);
        assert_eq!(wide_text(&mem, 0x3000), "2020-01");
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rdx: 0, ..stamp }, base, &mut mem), 11);
        assert_eq!(wide_text(&mem, 0x3000), "01/02/2020");
        put_stamp(&mut mem, 0x2500, [2020, 2, 99, 29, 0, 0, 0, 0]);
        assert_eq!(
            table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, rdx: u64::from(DATE_SHORTDATE), ..stamp }, base, &mut mem),
            11
        );
        assert_eq!(wide_text(&mem, 0x3000), "02/29/2020");
        put_stamp(&mut mem, 0x2500, [2000, 2, 0, 29, 0, 0, 0, 0]);
        assert_eq!(
            table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, rdx: u64::from(DATE_SHORTDATE), ..stamp }, base, &mut mem),
            11
        );
        assert_eq!(wide_text(&mem, 0x3000), "02/29/2000");

        mem[0x3000..0x3040].fill(0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(table.invoke(DATE_IAT + 8, stamp, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(mem[0x3000], 0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&0u64.to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(DATE_IAT + 8, stamp, base, &mut mem), 11);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(mem[0x3000], 0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&16u64.to_le_bytes());
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rcx: 0x409, ..stamp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r9: 1, ..stamp }, base, &mut mem), 0);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rdx: u64::from(DATE_SHORTDATE | DATE_LONGDATE), ..stamp }, base, &mut mem), 0);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rdx: 0x100, ..stamp }, base, &mut mem), 0);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: 1, rdx: u64::from(DATE_SHORTDATE), ..stamp }, base, &mut mem), 0);
        assert_eq!(mem[0x3000], 0xFF);
        put_stamp(&mut mem, 0x2500, [2020, 2, 0, 31, 0, 0, 0, 0]);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, ..stamp }, base, &mut mem), 0);
        assert_eq!(mem[0x3000], 0xFF);
        put_stamp(&mut mem, 0x2500, [1900, 2, 0, 29, 0, 0, 0, 0]);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, ..stamp }, base, &mut mem), 0);
        put_stamp(&mut mem, 0x2500, [2020, 1, 0, 2, 24, 0, 0, 0]);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, ..stamp }, base, &mut mem), 0);
        put_stamp(&mut mem, 0x2500, [2020, 1, 0, 2, 3, 4, 5, 1000]);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: base + 0x2500, ..stamp }, base, &mut mem), 0);
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { rsp: 0, ..stamp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3000], 0xFF);

        let before = super::clock::local_system_time().unwrap();
        mem[0x3E28..0x3E30].copy_from_slice(&16u64.to_le_bytes());
        assert_eq!(table.invoke(DATE_IAT + 8, GuestArgs { r8: 0, rdx: u64::from(DATE_SHORTDATE), ..stamp }, base, &mut mem), 11);
        let after = super::clock::local_system_time().unwrap();
        let text = wide_text(&mem, 0x3000);
        let rendered = |fields: super::clock::SystemTimeFields| {
            let units = date_units(&fields, DATE_SHORTDATE).unwrap();
            String::from_utf16(&units[..units.len() - 1]).unwrap()
        };
        assert!(text == rendered(before) || text == rendered(after), "{text} vs {} / {}", rendered(before), rendered(after));

        mem[0x3020..0x3040].fill(0xFF);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + STAMP_OUT_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&16u64.to_le_bytes());
        let timed = GuestArgs {
            rcx: 0,
            rdx: u64::from(TIME_FORCE24HOURFORMAT | TIME_NOTIMEMARKER),
            r8: base + DATE_ST_RVA as u64,
            r9: 0,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DATE_IAT + 16, timed, base, &mut mem), 9);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(wide_text(&mem, 0x3020), "03:04:05");
        assert_eq!(table.invoke(DATE_IAT + 16, GuestArgs { rdx: u64::from(TIME_NOSECONDS), ..timed }, base, &mut mem), 6);
        assert_eq!(wide_text(&mem, 0x3020), "03:04");
        assert_eq!(
            table.invoke(DATE_IAT + 16, GuestArgs { rdx: u64::from(TIME_NOMINUTESORSECONDS | TIME_NOSECONDS), ..timed }, base, &mut mem),
            3
        );
        assert_eq!(wide_text(&mem, 0x3020), "03");
        mem[0x3020..0x3040].fill(0xFF);
        assert_eq!(table.invoke(DATE_IAT + 16, GuestArgs { rdx: 0x10, ..timed }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3020], 0xFF);
        assert_eq!(table.invoke(DATE_IAT + 16, GuestArgs { r9: base + 0x2500, ..timed }, base, &mut mem), 0);
        assert_eq!(mem[0x3020], 0xFF);
        assert!(table.log().is_empty());
    }

    #[test]
    fn sysinfo_thunks_return_a_fixed_name_and_directory() {
        let _reset = ResetLastError;
        let file = guest_program_sysinfo();
        assert!(sysinfo_code().len() <= 0x400, "code {}", sysinfo_code().len());
        assert_eq!(import_names(&file), SYSINFO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, SYSINFO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        mem[0x3000..0x30C0].fill(0xFF);
        write_u32(base, &mut mem, base + SYSINFO_SIZE_RVA as u64, 2).unwrap();
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(
                SYSINFO_IAT,
                GuestArgs { rcx: base + SYSINFO_NAME_RVA as u64, rdx: base + SYSINFO_SIZE_RVA as u64, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_BUFFER_OVERFLOW);
        assert_eq!(read_u32(base, &mem, base + SYSINFO_SIZE_RVA as u64), Some(3));
        assert_eq!(mem[0x3000], 0xFF);
        write_u32(base, &mut mem, base + SYSINFO_SIZE_RVA as u64, 8).unwrap();
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(
                SYSINFO_IAT,
                GuestArgs { rcx: base + SYSINFO_NAME_RVA as u64, rdx: base + SYSINFO_SIZE_RVA as u64, ..GuestArgs::default() },
                base,
                &mut mem
            ),
            1
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, base + SYSINFO_SIZE_RVA as u64), Some(2));
        assert_eq!(wide_text(&mem, SYSINFO_NAME_RVA as usize), COMPUTER_NAME);
        mem[0x3000..0x3010].fill(0xFF);
        write_u32(base, &mut mem, base + SYSINFO_SIZE_RVA as u64, 8).unwrap();
        assert_eq!(
            table.invoke(SYSINFO_IAT, GuestArgs { rcx: 0, rdx: base + SYSINFO_SIZE_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(read_u32(base, &mem, base + SYSINFO_SIZE_RVA as u64), Some(8));
        assert_eq!(table.invoke(SYSINFO_IAT, GuestArgs { rcx: base + 0x3000, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3040..0x30C0].fill(0xFF);
        teb::set_last_error(7);
        let dir = GuestArgs { rcx: base + SYSINFO_DIR_RVA as u64, rdx: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(SYSINFO_IAT + 8, dir, base, &mut mem), (SYSTEM_DIR.encode_utf16().count() + 1) as u64);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(mem[0x3040], 0xFF);
        assert_eq!(table.invoke(SYSINFO_IAT + 8, GuestArgs { rdx: SYSTEM_DIR.encode_utf16().count() as u64, ..dir }, base, &mut mem), (SYSTEM_DIR.encode_utf16().count() + 1) as u64);
        assert_eq!(mem[0x3040], 0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(SYSINFO_IAT + 8, GuestArgs { rdx: 32, ..dir }, base, &mut mem), SYSTEM_DIR.encode_utf16().count() as u64);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(wide_text(&mem, SYSINFO_DIR_RVA as usize), SYSTEM_DIR);
        mem[0x3040..0x30C0].fill(0xFF);
        assert_eq!(table.invoke(SYSINFO_IAT + 8, GuestArgs { rcx: 0, rdx: 32, ..dir }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3040], 0xFF);
        assert!(table.log().is_empty());
    }

    #[test]
    fn debug_thunks_copy_a_caller_string_and_record_output() {
        let _reset = ResetLastError;
        let file = guest_program_debug();
        assert!(debug_code().len() <= 0x400, "code {}", debug_code().len());
        assert_eq!(import_names(&file), DEBUG_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, DEBUG_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        mem[0x3000..0x3120].fill(0xFF);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + DEBUG_OUT_W_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&8u64.to_le_bytes());
        mem[0x3E30..0x3E38].copy_from_slice(&0u64.to_le_bytes());
        let message = GuestArgs {
            rcx: u64::from(FORMAT_MESSAGE_FLAGS),
            rdx: base + DEBUG_SRC_W_RVA as u64,
            r8: 0x111,
            r9: 0,
            rsp,
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DEBUG_IAT, message, base, &mut mem), 2);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(wide_text(&mem, DEBUG_OUT_W_RVA as usize), "Hi");
        mem[0x3000..0x3020].fill(0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(table.invoke(DEBUG_IAT, message, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(mem[0x3000], 0xFF);
        mem[0x3E28..0x3E30].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(table.invoke(DEBUG_IAT, GuestArgs { rcx: u64::from(FORMAT_MESSAGE_FROM_STRING), ..message }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(DEBUG_IAT, GuestArgs { r9: 0x409, ..message }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        put_wstr(&mut mem, 0x2500, "A%1");
        assert_eq!(
            table.invoke(DEBUG_IAT, GuestArgs { rdx: base + 0x2500, ..message }, base, &mut mem),
            3
        );
        assert_eq!(wide_text(&mem, DEBUG_OUT_W_RVA as usize), "A%1");
        mem[0x2520] = 0;
        mem[0x2521] = 0;
        mem[0x3000..0x3020].fill(0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(DEBUG_IAT, GuestArgs { rdx: base + 0x2520, ..message }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(u16::from_le_bytes(mem[0x3000..0x3002].try_into().unwrap()), 0);
        mem[0x2540] = 0x80;
        mem[0x2541] = 0;
        mem[0x2542] = 0;
        mem[0x2543] = 0;
        mem[0x3000..0x3020].fill(0xFF);
        assert_eq!(table.invoke(DEBUG_IAT, GuestArgs { rdx: base + 0x2540, ..message }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(DEBUG_IAT, GuestArgs { rsp: 0, ..message }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        teb::set_last_error(7);
        assert_eq!(
            table.invoke(DEBUG_IAT + 8, GuestArgs { rcx: base + DEBUG_SRC_W_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.log(), ["debug: Hi".to_string()]);
        assert_eq!(table.invoke(DEBUG_IAT + 8, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.log(), ["debug: Hi".to_string()]);

        mem[0x3100..0x3120].fill(0xFF);
        mem[0x3E20..0x3E28].copy_from_slice(&(base + DEBUG_OUT_A_RVA as u64).to_le_bytes());
        mem[0x3E28..0x3E30].copy_from_slice(&8u64.to_le_bytes());
        let narrow = GuestArgs { rdx: base + DEBUG_SRC_A_RVA as u64, ..message };
        teb::set_last_error(7);
        assert_eq!(table.invoke(DEBUG_IAT + 16, narrow, base, &mut mem), 2);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(&mem[0x3100..0x3103], b"Hi\0");
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(DEBUG_IAT + 24, GuestArgs { rcx: base + DEBUG_SRC_A_RVA as u64, ..GuestArgs::default() }, base, &mut mem),
            0
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.log(), ["debug: Hi".to_string(), "debug: Hi".to_string()]);
    }

    #[test]
    fn zone_thunks_keep_local_time_at_utc() {
        let _reset = ResetLastError;
        let file = guest_program_zone();
        assert!(zone_code().len() <= 0x400, "code {}", zone_code().len());
        assert_eq!(import_names(&file), ZONE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, ZONE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let epoch = clock::UNIX_EPOCH_FILETIME;
        assert_eq!(read_u64(base, &mem, base + ZONE_FILE_RVA as u64), Some(epoch));

        mem[0x3000..0x3018].fill(0xFF);
        teb::set_last_error(7);
        let copy = GuestArgs { rcx: base + ZONE_FILE_RVA as u64, rdx: base + ZONE_LOCAL_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(ZONE_IAT, copy, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, base + ZONE_LOCAL_RVA as u64), Some(epoch));
        mem[0x3010..0x3018].fill(0xFF);
        assert_eq!(table.invoke(ZONE_IAT, GuestArgs { rcx: 0, rdx: base + ZONE_BACK_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3010], 0xFF);
        assert_eq!(table.invoke(ZONE_IAT + 8, GuestArgs { rcx: base + ZONE_FILE_RVA as u64, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        write_u64(base, &mut mem, base + 0x2500, u64::MAX).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(ZONE_IAT + 8, GuestArgs { rcx: base + 0x2500, rdx: base + ZONE_BACK_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, base + ZONE_BACK_RVA as u64), Some(u64::MAX));
        teb::set_last_error(7);
        assert_eq!(table.invoke(ZONE_IAT + 8, GuestArgs { rcx: base + ZONE_FILE_RVA as u64, rdx: base + ZONE_BACK_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, base + ZONE_BACK_RVA as u64), Some(epoch));

        assert_eq!(table.invoke(ZONE_IAT + 16, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), TIME_ZONE_ID_INVALID);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[0x3100..0x3100 + TZ_INFO_CB as usize].fill(0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(ZONE_IAT + 16, GuestArgs { rcx: base + ZONE_INFO_RVA as u64, ..GuestArgs::default() }, base, &mut mem), TIME_ZONE_ID_UNKNOWN);
        assert_eq!(teb::get_last_error(), 7);
        assert!(mem[0x3100..0x3100 + TZ_INFO_CB as usize].iter().all(|byte| *byte == 0));
        assert_eq!(table.invoke(ZONE_IAT + 16, GuestArgs { rcx: base + 0x3F60, ..GuestArgs::default() }, base, &mut mem), TIME_ZONE_ID_INVALID);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3200..0x3210].fill(0xFF);
        teb::set_last_error(7);
        let local = GuestArgs { rcx: 0, rdx: base + ZONE_ST_RVA as u64, r8: base + ZONE_SYS_RVA as u64, ..GuestArgs::default() };
        assert_eq!(table.invoke(ZONE_IAT + 24, local, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(&mem[0x3200..0x3210], &mem[0x2320..0x2330]);
        mem[0x3300..0x3300 + TZ_INFO_CB as usize].fill(0);
        write_u32(base, &mut mem, base + 0x3300, 60).unwrap();
        mem[0x3200..0x3210].fill(0xFF);
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { rcx: base + 0x3300, ..local }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3200], 0xFF);
        write_u32(base, &mut mem, base + 0x3300, 0).unwrap();
        write_u32(base, &mut mem, base + 0x3300 + TZ_STANDARD_BIAS, 0).unwrap();
        write_u32(base, &mut mem, base + 0x3300 + 168, 60).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { rcx: base + 0x3300, ..local }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u16(base, &mem, base + ZONE_SYS_RVA as u64), Some(2020));
        assert_eq!(read_u16(base, &mem, base + ZONE_SYS_RVA as u64 + 6), Some(2));
        write_u32(base, &mut mem, base + 0x3300 + TZ_STANDARD_BIAS, 60).unwrap();
        mem[0x3200..0x3210].fill(0xFF);
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { rcx: base + 0x3300, ..local }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3200], 0xFF);
        for (index, word) in [2020u16, 2, 0, 31, 0, 0, 0, 0].iter().enumerate() {
            write_u16(base, &mut mem, base + 0x2500 + index as u64 * 2, *word).unwrap();
        }
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { rcx: 0, rdx: base + 0x2500, ..local }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3200], 0xFF);
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { rcx: base + 0x3F60, rdx: base + ZONE_ST_RVA as u64, ..local }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(ZONE_IAT + 24, GuestArgs { r8: 0, ..local }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn exc_thunks_record_a_filter_and_do_not_call_it() {
        let _reset = ResetLastError;
        let file = guest_program_exc();
        assert!(exc_code().len() <= 0x400, "code {}", exc_code().len());
        assert_eq!(import_names(&file), EXC_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, EXC_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let handler = base + EXC_HANDLER_RVA as u64;
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT + 8, GuestArgs { rcx: handler, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT + 8, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), handler);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT + 8, GuestArgs { rcx: handler, ..GuestArgs::default() }, base, &mut mem), 0);

        let raised = GuestArgs { rcx: u64::from(EXC_CODE), rdx: 0, r8: 0, r9: 0, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT, raised, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT, GuestArgs { rdx: 2, ..raised }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(EXC_IAT, GuestArgs { r8: 16, ..raised }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        write_u64(base, &mut mem, base + 0x2500, 0x11).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT, GuestArgs { rdx: 1, r8: 1, r9: base + 0x2500, ..raised }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT, GuestArgs { r8: 1, r9: 0, ..raised }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.log(), ["raise: c0000005".to_string(), "raise: c0000005".to_string()]);

        mem[0x3000..0x3010].fill(0xFF);
        assert_eq!(table.invoke(EXC_IAT + 16, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(EXC_IAT + 16, GuestArgs { rcx: base + EXC_INFO_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let record = base + EXC_RECORD_RVA as u64;
        write_u64(base, &mut mem, base + EXC_INFO_RVA as u64, record).unwrap();
        write_u64(base, &mut mem, base + EXC_INFO_RVA as u64 + 8, 0).unwrap();
        assert_eq!(table.invoke(EXC_IAT + 16, GuestArgs { rcx: base + EXC_INFO_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        write_u64(base, &mut mem, base + EXC_INFO_RVA as u64 + 8, record).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT + 16, GuestArgs { rcx: base + EXC_INFO_RVA as u64, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.log(), ["raise: c0000005".to_string(), "raise: c0000005".to_string(), "unhandled: c0000005".to_string()]);

        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 1, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 0, rdx: 0x11, ..GuestArgs::default() }, base, &mut mem), VEH_HANDLE_BASE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 1, rdx: 0x22, ..GuestArgs::default() }, base, &mut mem), VEH_HANDLE_BASE + 1);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 0, rdx: 0x33, ..GuestArgs::default() }, base, &mut mem), VEH_HANDLE_BASE + 2);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 0, rdx: 0x44, ..GuestArgs::default() }, base, &mut mem), VEH_HANDLE_BASE + 3);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 0, rdx: 0x55, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(EXC_IAT + 32, GuestArgs { rcx: VEH_HANDLE_BASE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(EXC_IAT + 32, GuestArgs { rcx: VEH_HANDLE_BASE, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(EXC_IAT + 32, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.invoke(EXC_IAT + 24, GuestArgs { rcx: 0, rdx: 0x66, ..GuestArgs::default() }, base, &mut mem), VEH_HANDLE_BASE + 4);
        assert_eq!(table.invoke(EXC_IAT + 32, GuestArgs { rcx: VEH_HANDLE_BASE + 1, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.log().iter().filter(|line| line.starts_with("unimplemented")).count(), 0);
    }

    #[test]
    fn rtl_thunks_capture_an_empty_context_and_find_no_entry() {
        let _reset = ResetLastError;
        let file = guest_program_rtl();
        assert!(rtl_code().len() <= 0x400, "code {}", rtl_code().len());
        assert_eq!(import_names(&file), RTL_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, RTL_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let ctx = base + RTL_CTX_RVA as u64;
        mem[0x3000..0x3000 + CONTEXT_AMD64_CB as usize].fill(0xFF);
        assert_eq!(table.invoke(RTL_IAT, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3000], 0xFF);
        assert_eq!(table.invoke(RTL_IAT, GuestArgs { rcx: base + 0x3F00, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT, GuestArgs { rcx: ctx, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, ctx + CONTEXT_FLAGS_OFF), Some(CONTEXT_AMD64));
        assert_eq!(read_u64(base, &mem, ctx + CONTEXT_RIP_OFF), Some(0));
        assert!(mem[0x3000..0x3030].iter().all(|byte| *byte == 0));
        assert!(mem[0x3034..0x3000 + CONTEXT_AMD64_CB as usize].iter().all(|byte| *byte == 0));

        let out = base + RTL_BASE_RVA as u64;
        mem[0x3500..0x3508].fill(0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT + 8, GuestArgs { rcx: base, rdx: 0, r8: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(mem[0x3500], 0xFF);
        assert_eq!(table.invoke(RTL_IAT + 8, GuestArgs { rcx: base, rdx: out, r8: base + 0x3FFC, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT + 8, GuestArgs { rcx: base + 0x3FFF, rdx: out, r8: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, out), Some(base));
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT + 8, GuestArgs { rcx: base + 0x4000, rdx: out, r8: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, out), Some(0));
        assert_eq!(table.invoke(RTL_IAT + 8, GuestArgs { rcx: base, rdx: base + 0x3FFC, r8: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        mem[0x3500..0x3508].fill(0xFF);
        assert_eq!(table.invoke(RTL_IAT + 16, GuestArgs { rcx: base, rdx: 0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT + 16, GuestArgs { rcx: 1, rdx: out, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, out), Some(0));
        teb::set_last_error(7);
        assert_eq!(table.invoke(RTL_IAT + 16, GuestArgs { rcx: base + 0x1000, rdx: out, ..GuestArgs::default() }, base, &mut mem), base);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, out), Some(base));
        assert!(table.log().is_empty());
    }

    #[test]
    fn unw_thunks_return_no_handler_and_keep_the_context() {
        let _reset = ResetLastError;
        let file = guest_program_unw();
        assert!(unw_code().len() <= 0x400, "code {}", unw_code().len());
        assert_eq!(import_names(&file), UNW_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, UNW_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        let ctx = base + UNW_CTX_RVA as u64;
        let data = base + UNW_DATA_RVA as u64;
        let frame = base + UNW_FRAME_RVA as u64;
        let stack = |mem: &mut [u8], context, handler_data, establisher, pointers| {
            write_u64(base, mem, rsp + 0x20, context).unwrap();
            write_u64(base, mem, rsp + 0x28, handler_data).unwrap();
            write_u64(base, mem, rsp + 0x30, establisher).unwrap();
            write_u64(base, mem, rsp + 0x38, pointers).unwrap();
        };
        stack(&mut mem, ctx, data, frame, 0);
        mem[0x3000] = UNW_MARK;
        mem[0x3500..0x3508].fill(0xFF);
        mem[0x3510..0x3518].fill(0xFF);
        let call = GuestArgs { rcx: 0, rdx: base, r8: base, r9: 0, rsp };
        assert_eq!(table.invoke(UNW_IAT, GuestArgs { rcx: 8, ..call }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        assert_eq!(table.invoke(UNW_IAT, GuestArgs { rsp: 0, ..call }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        assert_eq!(table.invoke(UNW_IAT, GuestArgs { r9: base + 0x3FFD, ..call }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        stack(&mut mem, base + 0x3F00, data, frame, 0);
        assert_eq!(table.invoke(UNW_IAT, call, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(mem[0x3500], 0xFF);
        stack(&mut mem, ctx, data, frame, 0);
        teb::set_last_error(7);
        assert_eq!(table.invoke(UNW_IAT, call, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, data), Some(0));
        assert_eq!(read_u64(base, &mem, frame), Some(0));
        assert_eq!(mem[0x3000], UNW_MARK);
        mem[0x3500..0x3508].fill(0xFF);
        stack(&mut mem, 0, 0, frame, 0);
        teb::set_last_error(7);
        assert_eq!(table.invoke(UNW_IAT, call, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, frame), Some(0));
        assert_eq!(mem[0x3500], 0xFF);

        stack(&mut mem, 0, 0, 0, 0);
        assert_eq!(table.invoke(UNW_IAT + 8, GuestArgs { rcx: 0, rdx: base, r8: 0, r9: 0, rsp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
        stack(&mut mem, ctx, base + 0x3FFC, 0, 0);
        assert_eq!(table.invoke(UNW_IAT + 8, GuestArgs { rcx: 0, rdx: base, r8: 0, r9: 0, rsp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
        stack(&mut mem, ctx, 0, 0, 0);
        teb::set_last_error(7);
        assert_eq!(table.invoke(UNW_IAT + 8, GuestArgs { rcx: 0, rdx: base, r8: 0, r9: 0, rsp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(mem[0x3000], UNW_MARK);
        assert_eq!(table.log(), [format!("unwind: {base:016x}")]);
        assert_eq!(table.invoke(UNW_IAT + 8, GuestArgs { r8: base + 0x3FFD, rcx: 0, rdx: base, r9: 0, rsp }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.log().len(), 1);
    }

    #[test]
    fn cookie_thunks_round_trip_a_pointer_and_report_no_debugger() {
        let _reset = ResetLastError;
        let file = guest_program_cookie();
        assert!(cookie_code().len() <= 0x400, "code {}", cookie_code().len());
        assert_eq!(import_names(&file), COOKIE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, COOKIE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        teb::set_last_error(7);
        assert_eq!(table.invoke(COOKIE_IAT, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), POINTER_COOKIE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(COOKIE_IAT + 8, GuestArgs { rcx: POINTER_COOKIE, ..GuestArgs::default() }, base, &mut mem), 0);
        let coded = POINTER_COOKIE ^ COOKIE_PLAIN;
        assert_eq!(table.invoke(COOKIE_IAT, GuestArgs { rcx: COOKIE_PLAIN, ..GuestArgs::default() }, base, &mut mem), coded);
        assert_eq!(table.invoke(COOKIE_IAT + 8, GuestArgs { rcx: coded, ..GuestArgs::default() }, base, &mut mem), COOKIE_PLAIN);
        assert_eq!(table.invoke(COOKIE_IAT + 8, GuestArgs { rcx: COOKIE_PLAIN, ..GuestArgs::default() }, base, &mut mem), coded);
        teb::set_last_error(7);
        assert_eq!(table.invoke(COOKIE_IAT + 16, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(COOKIE_IAT + 24, GuestArgs { rcx: 1, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(COOKIE_IAT + 24, GuestArgs { rcx: 0x8000, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.invoke(COOKIE_IAT + 24, GuestArgs { rcx: 0x1_0000_0005, ..GuestArgs::default() }, base, &mut mem), 0x8000);
        assert_eq!(table.invoke(COOKIE_IAT + 24, GuestArgs { rcx: 0, ..GuestArgs::default() }, base, &mut mem), 5);
        assert!(table.log().is_empty());
    }

    #[test]
    fn timer_queue_thunks_record_timers_read_processor_info_and_zero_slist() {
        let _reset = ResetLastError;
        let file = guest_program_timer_queue();
        assert!(timer_queue_code().len() <= 0x400, "code {}", timer_queue_code().len());
        assert_eq!(import_names(&file), TIMER_QUEUE_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, TIMER_QUEUE_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);

        // CreateTimerQueueTimer writes a timer handle and preserves last error.
        teb::set_last_error(7);
        let timer_ptr = base + u64::from(TIMER_QUEUE_TIMER_RVA);
        let args = GuestArgs { rcx: timer_ptr, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, timer_ptr), Some(TIMER_HANDLE_BASE));
        let bad = GuestArgs { rcx: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        // GetLogicalProcessorInformation: short buffer reports the 32-byte need.
        teb::set_last_error(7);
        let info = base + u64::from(TIMER_QUEUE_INFO_RVA);
        let len = base + u64::from(TIMER_QUEUE_LEN_RVA);
        write_u32(base, &mut mem, len, 8);
        let args = GuestArgs { rcx: info, rdx: len, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 8, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(read_u32(base, &mem, len), Some(SYSTEM_LPI_CB as u32));
        assert_eq!(read_u64(base, &mem, info), Some(0));

        // Full buffer writes one synthetic record and preserves last error.
        teb::set_last_error(7);
        write_u32(base, &mut mem, len, SYSTEM_LPI_CB as u32);
        let args = GuestArgs { rcx: info, rdx: len, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 8, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, info), Some(SYSTEM_LPI_PROCESSOR_MASK));
        assert_eq!(read_u32(base, &mem, info + 8), Some(0));
        assert_eq!(read_u32(base, &mem, len), Some(SYSTEM_LPI_CB as u32));
        assert!(mem[0x3010 + 12..0x3010 + 32].iter().all(|byte| *byte == 0));

        // Bad buffer and bad length pointer both set ERROR_INVALID_PARAMETER.
        let args = GuestArgs { rcx: 0, rdx: len, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 8, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let args = GuestArgs { rcx: info, rdx: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 8, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        // CreateTimerQueue yields increasing handles and preserves last error.
        teb::set_last_error(7);
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 16, GuestArgs::default(), base, &mut mem), TIMER_QUEUE_HANDLE_BASE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 16, GuestArgs::default(), base, &mut mem), TIMER_QUEUE_HANDLE_BASE + 1);
        assert_eq!(teb::get_last_error(), 7);

        // InitializeSListHead zeroes 16 bytes, returns 0, and preserves last error.
        let slist = base + u64::from(TIMER_QUEUE_SLIST_RVA);
        assert!(mem[TIMER_QUEUE_SLIST_RVA as usize..TIMER_QUEUE_SLIST_RVA as usize + 16]
            .iter()
            .all(|byte| *byte == 0xFF));
        teb::set_last_error(7);
        let args = GuestArgs { rcx: slist, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 24, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert!(mem[TIMER_QUEUE_SLIST_RVA as usize..TIMER_QUEUE_SLIST_RVA as usize + 16]
            .iter()
            .all(|byte| *byte == 0));
        let args = GuestArgs { rcx: 0, ..GuestArgs::default() };
        assert_eq!(table.invoke(TIMER_QUEUE_IAT + 24, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn proc_info_thunks_report_fixed_features_system_info_and_node() {
        let _reset = ResetLastError;
        let file = guest_program_proc_info();
        assert!(proc_info_code().len() <= 0x400, "code {}", proc_info_code().len());
        assert_eq!(import_names(&file), PROC_INFO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, PROC_INFO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);

        // IsProcessorFeaturePresent reports a fixed feature set without touching last error.
        for feature in [
            PF_COMPARE_EXCHANGE_DOUBLE,
            PF_XMMI_INSTRUCTIONS_AVAILABLE,
            PF_RDTSC_INSTRUCTION_AVAILABLE,
            PF_XMMI64_INSTRUCTIONS_AVAILABLE,
            PF_NX_ENABLED,
            PF_SSE3_INSTRUCTIONS_AVAILABLE,
            PF_COMPARE_EXCHANGE128,
            PF_XSAVE_ENABLED,
            PF_FASTFAIL_AVAILABLE,
        ] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: u64::from(feature), ..GuestArgs::default() };
            assert_eq!(table.invoke(PROC_INFO_IAT, args, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
        }
        for feature in [0u32, 3, 7, 39, 40, 41] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: u64::from(feature), ..GuestArgs::default() };
            assert_eq!(table.invoke(PROC_INFO_IAT, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), 7);
        }

        // ChangeTimerQueueTimer records the update and preserves last error.
        teb::set_last_error(7);
        let change = GuestArgs {
            rcx: TIMER_QUEUE_HANDLE_BASE + 1,
            rdx: TIMER_HANDLE_BASE + 2,
            r8: 123,
            r9: 45,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(PROC_INFO_IAT + 8, change, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.timer_changes.len(), 1);
        assert_eq!(table.timer_changes[0].queue, TIMER_QUEUE_HANDLE_BASE + 1);
        assert_eq!(table.timer_changes[0].timer, TIMER_HANDLE_BASE + 2);
        assert_eq!(table.timer_changes[0].due, 123);
        assert_eq!(table.timer_changes[0].period, 45);
        for bad in [
            GuestArgs { rcx: 0, rdx: TIMER_HANDLE_BASE, ..GuestArgs::default() },
            GuestArgs { rcx: TIMER_QUEUE_HANDLE_BASE, rdx: 0, ..GuestArgs::default() },
            GuestArgs {
                rcx: TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64,
                rdx: TIMER_HANDLE_BASE,
                ..GuestArgs::default()
            },
            GuestArgs {
                rcx: TIMER_QUEUE_HANDLE_BASE,
                rdx: TIMER_HANDLE_BASE + TIMER_CAP as u64,
                ..GuestArgs::default()
            },
        ] {
            assert_eq!(table.invoke(PROC_INFO_IAT + 8, bad, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        }
        while table.timer_changes.len() < TIMER_CHANGE_CAP {
            assert_eq!(table.invoke(PROC_INFO_IAT + 8, change, base, &mut mem), 1);
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(PROC_INFO_IAT + 8, change, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);

        // GetNativeSystemInfo writes the fixed 48-byte record and preserves last error.
        mem[0x3000..0x3030].fill(0xFF);
        let info = base + u64::from(PROC_INFO_SYSINFO_RVA);
        teb::set_last_error(7);
        let args = GuestArgs { rcx: info, ..GuestArgs::default() };
        assert_eq!(table.invoke(PROC_INFO_IAT + 16, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u16(base, &mem, info), Some(SYSTEM_INFO_ARCH));
        assert_eq!(read_u16(base, &mem, info + 2), Some(0));
        assert_eq!(read_u32(base, &mem, info + 4), Some(SYSTEM_INFO_PAGE_SIZE));
        assert_eq!(read_u64(base, &mem, info + 8), Some(SYSTEM_INFO_MIN_ADDR));
        assert_eq!(read_u64(base, &mem, info + 16), Some(SYSTEM_INFO_MAX_ADDR));
        assert_eq!(read_u64(base, &mem, info + 24), Some(SYSTEM_INFO_PROCESSOR_MASK));
        assert_eq!(read_u32(base, &mem, info + 32), Some(SYSTEM_INFO_PROCESSORS));
        assert_eq!(read_u32(base, &mem, info + 36), Some(SYSTEM_INFO_PROCESSOR_TYPE));
        assert_eq!(read_u32(base, &mem, info + 40), Some(SYSTEM_INFO_GRANULARITY));
        assert_eq!(read_u16(base, &mem, info + 44), Some(SYSTEM_INFO_LEVEL));
        assert_eq!(read_u16(base, &mem, info + 46), Some(SYSTEM_INFO_REVISION));
        for bad in [0, base + 0x3FE0] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad, ..GuestArgs::default() };
            assert_eq!(table.invoke(PROC_INFO_IAT + 16, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }

        // GetNumaHighestNodeNumber writes 0 and preserves last error on success.
        let node = base + u64::from(PROC_INFO_NUMA_RVA);
        assert_eq!(read_u32(base, &mem, node), Some(0xFFFF_FFFF));
        teb::set_last_error(7);
        let args = GuestArgs { rcx: node, ..GuestArgs::default() };
        assert_eq!(table.invoke(PROC_INFO_IAT + 24, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, node), Some(NUMA_HIGHEST_NODE));
        for bad in [0, base + 0x3FFD] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad, ..GuestArgs::default() };
            assert_eq!(table.invoke(PROC_INFO_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        assert!(table.log().is_empty());
    }

    #[test]
    fn wait_info_thunks_record_waits_delete_timers_and_report_version() {
        let _reset = ResetLastError;
        let file = guest_program_wait_info();
        assert!(wait_info_code().len() <= 0x400, "code {}", wait_info_code().len());
        assert_eq!(import_names(&file), WAIT_INFO_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, WAIT_INFO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        put64(&mut mem, 0x3E20, 1000);
        put64(&mut mem, 0x3E28, 0);
        let wait_ptr = base + u64::from(WAIT_INFO_WAIT_RVA);

        // RegisterWaitForSingleObject writes a wait handle and preserves last error.
        teb::set_last_error(7);
        let reg = GuestArgs { rcx: wait_ptr, rdx: 0x60, r8: 0x2000, r9: 0x77, rsp };
        assert_eq!(table.invoke(WAIT_INFO_IAT, reg, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, wait_ptr), Some(WAIT_HANDLE_BASE));
        assert_eq!(table.waits.len(), 1);
        assert_eq!(table.waits[0].handle, WAIT_HANDLE_BASE);
        assert_eq!(table.waits[0].object, 0x60);
        assert_eq!(table.waits[0].callback, 0x2000);
        assert_eq!(table.waits[0].context, 0x77);
        assert_eq!(table.waits[0].timeout, 1000);
        assert_eq!(table.waits[0].flags, 0);

        // Bad pointer, object, callback, and stack fail without recording.
        let bad = GuestArgs { rcx: 0, ..reg };
        assert_eq!(table.invoke(WAIT_INFO_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let bad = GuestArgs { rdx: 0, ..reg };
        assert_eq!(table.invoke(WAIT_INFO_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        let bad = GuestArgs { r8: 0, ..reg };
        assert_eq!(table.invoke(WAIT_INFO_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        let bad = GuestArgs { rsp: 0, ..reg };
        assert_eq!(table.invoke(WAIT_INFO_IAT, bad, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.waits.len(), 1);

        // UnregisterWait removes the wait and preserves last error.
        teb::set_last_error(7);
        let unreg = GuestArgs { rcx: WAIT_HANDLE_BASE, ..GuestArgs::default() };
        assert_eq!(table.invoke(WAIT_INFO_IAT + 16, unreg, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.waits.is_empty());
        assert_eq!(table.invoke(WAIT_INFO_IAT + 16, unreg, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.invoke(WAIT_INFO_IAT + 16, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        // The table caps waits and never reuses a sequence number.
        for index in 0..WAIT_CAP {
            teb::set_last_error(7);
            assert_eq!(table.invoke(WAIT_INFO_IAT, reg, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
            assert_eq!(read_u64(base, &mem, wait_ptr), Some(WAIT_HANDLE_BASE + 1 + index as u64));
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(WAIT_INFO_IAT, reg, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);

        // DeleteTimerQueueTimer records queue, timer, and completion event.
        teb::set_last_error(7);
        let del = GuestArgs {
            rcx: TIMER_QUEUE_HANDLE_BASE + 2,
            rdx: TIMER_HANDLE_BASE + 3,
            r8: EVENT_HANDLE_BASE,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(WAIT_INFO_IAT + 8, del, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.timer_deletes.len(), 1);
        assert_eq!(table.timer_deletes[0].queue, TIMER_QUEUE_HANDLE_BASE + 2);
        assert_eq!(table.timer_deletes[0].timer, TIMER_HANDLE_BASE + 3);
        assert_eq!(table.timer_deletes[0].completion, EVENT_HANDLE_BASE);
        for bad in [
            GuestArgs { rcx: 0, rdx: TIMER_HANDLE_BASE, ..GuestArgs::default() },
            GuestArgs { rcx: TIMER_QUEUE_HANDLE_BASE, rdx: 0, ..GuestArgs::default() },
            GuestArgs {
                rcx: TIMER_QUEUE_HANDLE_BASE + TIMER_QUEUE_CAP as u64,
                rdx: TIMER_HANDLE_BASE,
                ..GuestArgs::default()
            },
            GuestArgs {
                rcx: TIMER_QUEUE_HANDLE_BASE,
                rdx: TIMER_HANDLE_BASE + TIMER_CAP as u64,
                ..GuestArgs::default()
            },
        ] {
            assert_eq!(table.invoke(WAIT_INFO_IAT + 8, bad, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        }
        while table.timer_deletes.len() < TIMER_DELETE_CAP {
            assert_eq!(table.invoke(WAIT_INFO_IAT + 8, del, base, &mut mem), 1);
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(WAIT_INFO_IAT + 8, del, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);

        // GetVersionExW accepts OSVERSIONINFOW (276) and OSVERSIONINFOEXW (284).
        let vers = base + u64::from(WAIT_INFO_VERS_RVA);
        let start = WAIT_INFO_VERS_RVA as usize;
        assert!(mem[start..start + 284].iter().all(|byte| *byte == 0xFF));
        write_u32(base, &mut mem, vers, VERSION_W_CB as u32).unwrap();
        teb::set_last_error(7);
        let args = GuestArgs { rcx: vers, ..GuestArgs::default() };
        assert_eq!(table.invoke(WAIT_INFO_IAT + 24, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, vers), Some(VERSION_W_CB as u32));
        assert_eq!(read_u32(base, &mem, vers + 4), Some(VERSION_MAJOR));
        assert_eq!(read_u32(base, &mem, vers + 8), Some(VERSION_MINOR));
        assert_eq!(read_u32(base, &mem, vers + 12), Some(VERSION_BUILD));
        assert_eq!(read_u32(base, &mem, vers + 16), Some(VERSION_PLATFORM));
        assert!(mem[start + 20..start + 276].iter().all(|byte| *byte == 0));
        assert!(mem[start + 276..start + 284].iter().all(|byte| *byte == 0xFF));

        mem[start..start + 284].fill(0xFF);
        write_u32(base, &mut mem, vers, VERSION_EX_W_CB as u32).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(WAIT_INFO_IAT + 24, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, vers), Some(VERSION_EX_W_CB as u32));
        assert_eq!(read_u32(base, &mem, vers + 4), Some(VERSION_MAJOR));
        assert_eq!(read_u32(base, &mem, vers + 8), Some(VERSION_MINOR));
        assert_eq!(read_u32(base, &mem, vers + 12), Some(VERSION_BUILD));
        assert_eq!(read_u32(base, &mem, vers + 16), Some(VERSION_PLATFORM));
        assert!(mem[start + 20..start + 276].iter().all(|byte| *byte == 0));
        assert!(mem[start + 276..start + 282].iter().all(|byte| *byte == 0));
        assert_eq!(mem[start + 282], VERSION_PRODUCT_TYPE);
        assert_eq!(mem[start + 283], 0);

        // Bad size and bad pointers fail with ERROR_INVALID_PARAMETER.
        for bad_size in [0u32, 1, 275, 285, 0xFFFF_FFFF] {
            write_u32(base, &mut mem, vers, bad_size).unwrap();
            teb::set_last_error(7);
            assert_eq!(table.invoke(WAIT_INFO_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        for bad in [0, base + 0x3FFE] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad, ..GuestArgs::default() };
            assert_eq!(table.invoke(WAIT_INFO_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        write_u32(base, &mut mem, base + 0x3FFC, VERSION_W_CB as u32).unwrap();
        teb::set_last_error(7);
        let args = GuestArgs { rcx: base + 0x3FFC, ..GuestArgs::default() };
        assert_eq!(table.invoke(WAIT_INFO_IAT + 24, args, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.log().is_empty());
    }

    #[test]
    fn slist_thunks_push_pop_flush_and_query_depth() {
        let _reset = ResetLastError;
        let file = guest_program_slist();
        assert!(slist_code().len() <= 0x400, "code {}", slist_code().len());
        assert_eq!(import_names(&file), SLIST_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, SLIST_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let header = base + u64::from(SLIST_HEADER_RVA);
        let entry1 = base + u64::from(SLIST_ENTRY1_RVA);
        let entry2 = base + u64::from(SLIST_ENTRY2_RVA);
        let hs = SLIST_HEADER_RVA as usize;
        let e1s = SLIST_ENTRY1_RVA as usize;
        let e2s = SLIST_ENTRY2_RVA as usize;

        // Push entry1: old head 0, depth 1, packed head, entry1.Next = 0.
        teb::set_last_error(7);
        let push1 = GuestArgs { rcx: header, rdx: entry1, ..GuestArgs::default() };
        assert_eq!(table.invoke(SLIST_IAT + 8, push1, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, header), Some(1));
        assert_eq!(read_u64(base, &mem, header + 8), Some(entry1 << 4));
        assert_eq!(read_u64(base, &mem, entry1), Some(0));

        // QueryDepthSList reports the low 16 bits and preserves last error.
        teb::set_last_error(7);
        let q = GuestArgs { rcx: header, ..GuestArgs::default() };
        assert_eq!(table.invoke(SLIST_IAT + 24, q, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);

        // Push entry2: old head entry1, depth 2, entry2.Next = entry1.
        teb::set_last_error(7);
        let push2 = GuestArgs { rcx: header, rdx: entry2, ..GuestArgs::default() };
        assert_eq!(table.invoke(SLIST_IAT + 8, push2, base, &mut mem), entry1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, header), Some(2));
        assert_eq!(read_u64(base, &mem, header + 8), Some(entry2 << 4));
        assert_eq!(read_u64(base, &mem, entry2), Some(entry1));

        // Pop returns entry2 and leaves entry1 at the head with depth 1.
        teb::set_last_error(7);
        assert_eq!(table.invoke(SLIST_IAT, q, base, &mut mem), entry2);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, header), Some(1));
        assert_eq!(read_u64(base, &mem, header + 8), Some(entry1 << 4));

        // Flush returns entry1 and zeroes all 16 header bytes.
        teb::set_last_error(7);
        assert_eq!(table.invoke(SLIST_IAT + 16, q, base, &mut mem), entry1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(mem[hs..hs + 16].iter().all(|byte| *byte == 0));

        // An empty list reports depth 0, pops 0, and flushes 0.
        for (slot, expected) in [(24u32, 0u64), (0, 0), (16, 0)] {
            teb::set_last_error(7);
            assert_eq!(table.invoke(SLIST_IAT + slot, q, base, &mut mem), expected);
            assert_eq!(teb::get_last_error(), 7);
        }
        assert!(mem[hs..hs + 16].iter().all(|byte| *byte == 0));

        // QueryDepthSList ignores the upper bits of qword0.
        mem[hs..hs + 8].copy_from_slice(&0xDEAD_0000_0003u64.to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(SLIST_IAT + 24, q, base, &mut mem), 3);
        assert_eq!(teb::get_last_error(), 7);
        mem[hs..hs + 16].fill(0);
        mem[e1s..e1s + 8].fill(0xFF);
        mem[e2s..e2s + 8].fill(0xFF);

        // Bad header and entry pointers set ERROR_INVALID_PARAMETER.
        for bad_header in [0u64, base + 0x3FF8] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad_header, rdx: entry1, ..GuestArgs::default() };
            assert_eq!(table.invoke(SLIST_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
            let args = GuestArgs { rcx: bad_header, rdx: entry1, ..GuestArgs::default() };
            assert_eq!(table.invoke(SLIST_IAT, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
            let args = GuestArgs { rcx: bad_header, rdx: entry1, ..GuestArgs::default() };
            assert_eq!(table.invoke(SLIST_IAT + 16, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
            let args = GuestArgs { rcx: bad_header, ..GuestArgs::default() };
            assert_eq!(table.invoke(SLIST_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        for bad_entry in [0u64, base + 0x3FFC] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: header, rdx: bad_entry, ..GuestArgs::default() };
            assert_eq!(table.invoke(SLIST_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        assert!(mem[hs..hs + 16].iter().all(|byte| *byte == 0));
        assert!(mem[e1s..e1s + 8].iter().all(|byte| *byte == 0xFF));

        // A packed head outside guest memory fails pop without mutating the header.
        mem[hs..hs + 2].copy_from_slice(&1u16.to_le_bytes());
        let packed_bad = (base + 0x3FFC) << 4;
        mem[hs + 8..hs + 16].copy_from_slice(&packed_bad.to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(SLIST_IAT, q, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(read_u64(base, &mem, header), Some(1));
        assert_eq!(read_u64(base, &mem, header + 8), Some(packed_bad));

        let c = table.emit_host_import();
        assert!(c.contains("host_slist_pop(g)"));
        assert!(c.contains("host_slist_push(g)"));
        assert!(c.contains("host_slist_flush(g)"));
        assert!(c.contains("host_slist_depth(g)"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn cleanup_thunks_unregister_waits_free_locally_report_system_info_and_queue_apcs() {
        let _reset = ResetLastError;
        let file = guest_program_cleanup();
        assert!(cleanup_code().len() <= 0x400, "code {}", cleanup_code().len());
        assert_eq!(import_names(&file), CLEANUP_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, CLEANUP_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let wait = |handle: u64| GuestWait {
            handle,
            object: 0x60,
            callback: 0x2000,
            context: 0x77,
            timeout: 1000,
            flags: 0,
        };

        // UnregisterWaitEx removes a recorded wait and signals an existing
        // completion event while preserving last error.
        table.events.push(HostEvent { event: GuestEvent::new(false, false), name: None });
        table.waits.push(wait(WAIT_HANDLE_BASE + 5));
        teb::set_last_error(7);
        let args = GuestArgs {
            rcx: WAIT_HANDLE_BASE + 5,
            rdx: EVENT_HANDLE_BASE,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(CLEANUP_IAT, args, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.waits.is_empty());
        assert!(table.events[0].event.wait_timeout(std::time::Duration::ZERO));
        assert!(!table.events[0].event.wait_timeout(std::time::Duration::ZERO));

        // CompletionEvent 0 and INVALID_HANDLE are accepted without signaling.
        for completion in [0u64, INVALID_HANDLE] {
            table.events[0].event.reset();
            table.waits.push(wait(WAIT_HANDLE_BASE + 6));
            teb::set_last_error(7);
            let args = GuestArgs {
                rcx: WAIT_HANDLE_BASE + 6,
                rdx: completion,
                ..GuestArgs::default()
            };
            assert_eq!(table.invoke(CLEANUP_IAT, args, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
            assert!(table.waits.is_empty());
            assert!(!table.events[0].event.wait_timeout(std::time::Duration::ZERO));
        }

        // Unknown waits fail with ERROR_INVALID_HANDLE.
        teb::set_last_error(7);
        assert_eq!(table.invoke(CLEANUP_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        // An invalid completion event fails and leaves the wait registered.
        table.waits.push(wait(WAIT_HANDLE_BASE + 7));
        for bad_event in [EVENT_HANDLE_BASE + 1, 0xDEAD] {
            let bad = GuestArgs {
                rcx: WAIT_HANDLE_BASE + 7,
                rdx: bad_event,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            assert_eq!(table.invoke(CLEANUP_IAT, bad, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
            assert_eq!(table.waits.len(), 1);
        }

        // CompletionEvent 0 succeeds once; a duplicate fails.
        teb::set_last_error(7);
        let ok = GuestArgs { rcx: WAIT_HANDLE_BASE + 7, ..GuestArgs::default() };
        assert_eq!(table.invoke(CLEANUP_IAT, ok, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(table.waits.is_empty());
        teb::set_last_error(7);
        assert_eq!(table.invoke(CLEANUP_IAT, ok, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        // LocalFree(0) returns 0 preserving last error; any other pointer is
        // returned and sets ERROR_INVALID_HANDLE.
        teb::set_last_error(7);
        assert_eq!(table.invoke(CLEANUP_IAT + 8, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        teb::set_last_error(7);
        let free = GuestArgs { rcx: 0x1234, ..GuestArgs::default() };
        assert_eq!(table.invoke(CLEANUP_IAT + 8, free, base, &mut mem), 0x1234);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        // GetSystemInfo writes the fixed 48-byte x64 SYSTEM_INFO and returns 0,
        // preserving last error.
        let sysinfo = base + u64::from(CLEANUP_SYSINFO_RVA);
        let start = CLEANUP_SYSINFO_RVA as usize;
        assert!(mem[start..start + SYSTEM_INFO_CB as usize].iter().all(|byte| *byte == 0xFF));
        teb::set_last_error(7);
        let info = GuestArgs { rcx: sysinfo, ..GuestArgs::default() };
        assert_eq!(table.invoke(CLEANUP_IAT + 16, info, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u16(base, &mem, sysinfo), Some(SYSTEM_INFO_ARCH));
        assert_eq!(read_u32(base, &mem, sysinfo + 4), Some(SYSTEM_INFO_PAGE_SIZE));
        assert_eq!(read_u64(base, &mem, sysinfo + 8), Some(SYSTEM_INFO_MIN_ADDR));
        assert_eq!(read_u64(base, &mem, sysinfo + 16), Some(SYSTEM_INFO_MAX_ADDR));
        assert_eq!(read_u64(base, &mem, sysinfo + 24), Some(SYSTEM_INFO_PROCESSOR_MASK));
        assert_eq!(read_u32(base, &mem, sysinfo + 32), Some(SYSTEM_INFO_PROCESSORS));
        assert_eq!(read_u32(base, &mem, sysinfo + 36), Some(SYSTEM_INFO_PROCESSOR_TYPE));
        assert_eq!(read_u32(base, &mem, sysinfo + 40), Some(SYSTEM_INFO_GRANULARITY));
        assert_eq!(read_u16(base, &mem, sysinfo + 44), Some(SYSTEM_INFO_LEVEL));
        assert_eq!(read_u16(base, &mem, sysinfo + 46), Some(SYSTEM_INFO_REVISION));

        // Bad SYSTEM_INFO pointers fail with ERROR_INVALID_PARAMETER.
        for bad in [0u64, base + 0x3FFE] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad, ..GuestArgs::default() };
            assert_eq!(table.invoke(CLEANUP_IAT + 16, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }

        // QueueUserAPC records the callback, current/recorded thread, and data
        // and returns 1 while preserving last error.
        teb::set_last_error(7);
        let apc = GuestArgs {
            rcx: 0x2000,
            rdx: CURRENT_THREAD,
            r8: 0x55,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(CLEANUP_IAT + 24, apc, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.apcs.len(), 1);
        assert_eq!(table.apcs[0].thread, CURRENT_THREAD);
        assert_eq!(table.apcs[0].callback, 0x2000);
        assert_eq!(table.apcs[0].data, 0x55);

        // A zero callback sets ERROR_INVALID_PARAMETER without recording.
        teb::set_last_error(7);
        let no_callback = GuestArgs { rcx: 0, ..apc };
        assert_eq!(table.invoke(CLEANUP_IAT + 24, no_callback, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.apcs.len(), 1);

        // Unknown threads fail with ERROR_INVALID_HANDLE without recording.
        for bad_thread in [0u64, THREAD_HANDLE_BASE, CURRENT_PROCESS, THREAD_HANDLE_BASE + THREAD_CAP as u64] {
            teb::set_last_error(7);
            let bad = GuestArgs { rdx: bad_thread, ..apc };
            assert_eq!(table.invoke(CLEANUP_IAT + 24, bad, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        }
        assert_eq!(table.apcs.len(), 1);

        // A recorded thread handle is accepted.
        table.threads.push(GuestThread { start: 0x3000, param: 0, suspended: false, id: 100 });
        let recorded = GuestArgs { rdx: THREAD_HANDLE_BASE, r8: 0x99, ..apc };
        teb::set_last_error(7);
        assert_eq!(table.invoke(CLEANUP_IAT + 24, recorded, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.apcs.len(), 2);
        assert_eq!(table.apcs[1].thread, THREAD_HANDLE_BASE);
        assert_eq!(table.apcs[1].callback, 0x2000);
        assert_eq!(table.apcs[1].data, 0x99);
        teb::set_last_error(7);
        let gone = GuestArgs { rdx: THREAD_HANDLE_BASE + 1, ..apc };
        assert_eq!(table.invoke(CLEANUP_IAT + 24, gone, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);

        // The APC table caps at APC_CAP and reports out of memory.
        while table.apcs.len() < APC_CAP {
            teb::set_last_error(7);
            assert_eq!(table.invoke(CLEANUP_IAT + 24, apc, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(CLEANUP_IAT + 24, apc, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        assert_eq!(table.apcs.len(), APC_CAP);

        let c = table.emit_host_import();
        assert!(c.contains("host_unregister_wait_ex(g)"));
        assert!(c.contains("host_local_free(g->gpr[1])"));
        assert!(c.contains("host_native_system_info(g)"));
        assert!(c.contains("host_queue_user_apc(g)"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn ver_global_thunks_compare_fixed_version_and_track_global_blocks() {
        let _reset = ResetLastError;
        let file = guest_program_ver_global();
        assert!(ver_global_code().len() <= 0x400, "code {}", ver_global_code().len());
        assert_eq!(import_names(&file), VER_GLOBAL_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, VER_GLOBAL_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let info = base + u64::from(VER_GLOBAL_INFO_RVA);
        let is = VER_GLOBAL_INFO_RVA as usize;
        let type_mask = VER_MAJORVERSION | VER_MINORVERSION;

        // VerSetConditionMask updates selected lanes and preserves other bits
        // and last error.
        let cond = GuestArgs {
            rcx: 0,
            rdx: u64::from(type_mask),
            r8: VER_GREATER_EQUAL,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(VER_GLOBAL_IAT, cond, base, &mut mem),
            (VER_GREATER_EQUAL << 3) | VER_GREATER_EQUAL
        );
        assert_eq!(teb::get_last_error(), 7);
        for index in 0..8u32 {
            let initial = 0xFFFF_FFFF_FFFF_FFFFu64;
            let condition = 0x0Au64;
            let args = GuestArgs {
                rcx: initial,
                rdx: u64::from(1u32 << index),
                r8: condition,
                ..GuestArgs::default()
            };
            let shift = 3 * index;
            let expected = (initial & !(7u64 << shift)) | ((condition & 7) << shift);
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT, args, base, &mut mem), expected);
            assert_eq!(teb::get_last_error(), 7);
        }
        teb::set_last_error(7);
        let high = GuestArgs { rcx: 0, rdx: 0x100, r8: 300, ..GuestArgs::default() };
        assert_eq!(table.invoke(VER_GLOBAL_IAT, high, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        let low = GuestArgs {
            rcx: 0,
            rdx: u64::from(VER_MAJORVERSION),
            r8: 0x0A,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(VER_GLOBAL_IAT, low, base, &mut mem), VER_GREATER << 3);
        assert_eq!(teb::get_last_error(), 7);

        // VerifyVersionInfoW matches the fixed 10.0.19045.2 record and preserves
        // last error.
        let mask = (VER_GREATER_EQUAL << 3) | VER_GREATER_EQUAL;
        let verify = GuestArgs {
            rcx: info,
            rdx: u64::from(type_mask),
            r8: mask,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, verify, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);

        // Numeric conditions compare the requested field against the fixed value.
        for (wanted, condition, expect) in [
            (10u32, VER_EQUAL, 1u64),
            (9, VER_EQUAL, 0),
            (9, VER_GREATER, 1),
            (10, VER_GREATER, 0),
            (10, VER_GREATER_EQUAL, 1),
            (11, VER_GREATER_EQUAL, 0),
            (11, VER_LESS, 1),
            (10, VER_LESS, 0),
            (10, VER_LESS_EQUAL, 1),
            (9, VER_LESS_EQUAL, 0),
        ] {
            write_u32(base, &mut mem, info + 4, wanted).unwrap();
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(VER_MAJORVERSION),
                r8: condition << 3,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), expect);
            if expect == 1 {
                assert_eq!(teb::get_last_error(), 7);
            } else {
                assert_eq!(teb::get_last_error(), ERROR_OLD_WIN_VERSION);
            }
        }
        write_u32(base, &mut mem, info + 4, VERSION_MAJOR).unwrap();

        // Minor, build, and platform fields use their own lanes and offsets.
        for (index, offset, actual) in [
            (0u32, 8usize, VERSION_MINOR),
            (2, 12, VERSION_BUILD),
            (3, 16, VERSION_PLATFORM),
        ] {
            let lane = VER_EQUAL << (3 * index);
            write_u32(base, &mut mem, info + offset as u64, actual).unwrap();
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(1u32 << index),
                r8: lane,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
            write_u32(base, &mut mem, info + offset as u64, actual + 1).unwrap();
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_OLD_WIN_VERSION);
            write_u32(base, &mut mem, info + offset as u64, actual).unwrap();
        }
        for (index, offset) in [(4u32, 278usize), (5, 276)] {
            let lane = VER_EQUAL << (3 * index);
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(1u32 << index),
                r8: lane,
                ..GuestArgs::default()
            };
            mem[is + offset..is + offset + 2].copy_from_slice(&0u16.to_le_bytes());
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 1);
            assert_eq!(teb::get_last_error(), 7);
            mem[is + offset..is + offset + 2].copy_from_slice(&1u16.to_le_bytes());
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_OLD_WIN_VERSION);
            mem[is + offset..is + offset + 2].copy_from_slice(&0u16.to_le_bytes());
        }

        // Suite mask accepts AND/OR only; product type accepts EQUAL only.
        let suite = GuestArgs {
            rcx: info,
            rdx: u64::from(VER_SUITENAME),
            r8: VER_AND << 18,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, suite, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        for condition in [VER_OR, VER_EQUAL, VER_GREATER, VER_LESS, 0] {
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(VER_SUITENAME),
                r8: condition << 18,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            if condition == VER_OR || condition == 0 {
                assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
                assert_eq!(
                    teb::get_last_error(),
                    if condition == VER_OR { ERROR_OLD_WIN_VERSION } else { ERROR_INVALID_PARAMETER }
                );
            } else {
                assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
                assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
            }
        }
        mem[is + 280..is + 282].copy_from_slice(&1u16.to_le_bytes());
        for condition in [VER_AND, VER_OR] {
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(VER_SUITENAME),
                r8: condition << 18,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_OLD_WIN_VERSION);
        }
        mem[is + 280..is + 282].copy_from_slice(&0u16.to_le_bytes());

        let product = GuestArgs {
            rcx: info,
            rdx: u64::from(VER_PRODUCT_TYPE),
            r8: VER_EQUAL << 21,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, product, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        mem[is + 282] = 2;
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, product, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_OLD_WIN_VERSION);
        mem[is + 282] = VERSION_PRODUCT_TYPE;
        let bad_product = GuestArgs {
            rcx: info,
            rdx: u64::from(VER_PRODUCT_TYPE),
            r8: VER_GREATER_EQUAL << 21,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, bad_product, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        // Bad sizes, pointers, type masks, and unset/invalid conditions set
        // ERROR_INVALID_PARAMETER.
        mem[is..is + 4].copy_from_slice(&(VERSION_W_CB as u32).to_le_bytes());
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, verify, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        mem[is..is + 4].copy_from_slice(&(VERSION_EX_W_CB as u32).to_le_bytes());
        for bad in [0u64, base + 0x3FFE] {
            let args = GuestArgs { rcx: bad, ..verify };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        for (tmask, cmask) in [
            (0x100u32, 0u64),
            (VER_MAJORVERSION, 0),
            (VER_MAJORVERSION, VER_AND << 3),
            (VER_PRODUCT_TYPE, 0),
        ] {
            let args = GuestArgs {
                rcx: info,
                rdx: u64::from(tmask),
                r8: cmask,
                ..GuestArgs::default()
            };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        // An empty type mask matches without looking at conditions.
        let empty = GuestArgs { rcx: info, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 8, empty, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);

        // GlobalAlloc records aligned blocks and GlobalLock returns their
        // pointer while preserving last error.
        let alloc = |flags: u32, size: u64| GuestArgs {
            rcx: u64::from(flags),
            rdx: size,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        let ghnd = alloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 64);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, ghnd, base, &mut mem), GLOBAL_HANDLE_BASE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.globals.len(), 1);
        assert_eq!(table.globals[0].handle, GLOBAL_HANDLE_BASE);
        assert_eq!(table.globals[0].ptr, GLOBAL_PTR_BASE);
        assert_eq!(table.globals[0].size, 64);
        let lock = GuestArgs { rcx: GLOBAL_HANDLE_BASE, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 24, lock, base, &mut mem), GLOBAL_PTR_BASE);
        assert_eq!(teb::get_last_error(), 7);

        // A fixed allocation returns and locks the same aligned pointer.
        teb::set_last_error(7);
        let fixed = alloc(GMEM_ZEROINIT, 17);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, fixed, base, &mut mem), GLOBAL_PTR_BASE + 64);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.globals.len(), 2);
        assert_eq!(table.globals[1].handle, GLOBAL_PTR_BASE + 64);
        assert_eq!(table.globals[1].ptr, GLOBAL_PTR_BASE + 64);
        assert_eq!(table.globals[1].size, 32);
        let lock_fixed = GuestArgs { rcx: GLOBAL_PTR_BASE + 64, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 24, lock_fixed, base, &mut mem), GLOBAL_PTR_BASE + 64);
        assert_eq!(teb::get_last_error(), 7);

        // Unknown handles fail with ERROR_INVALID_HANDLE.
        for bad in [0u64, GLOBAL_HANDLE_BASE + 1, 0x1234] {
            let args = GuestArgs { rcx: bad, ..GuestArgs::default() };
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        }

        // Invalid flags, zero sizes, and overflows fail without recording.
        let next = table.global_ptr_next;
        for (flags, size) in [
            (1u32, 8u64),
            (0x80, 8),
            (0x100, 8),
            (GMEM_ZEROINIT, 0),
            (GMEM_MOVEABLE, 0),
        ] {
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, alloc(flags, size), base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        for size in [u64::MAX, u64::MAX - (GLOBAL_ALIGN - 1)] {
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, alloc(GMEM_ZEROINIT, size), base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        }
        assert_eq!(table.globals.len(), 2);
        assert_eq!(table.global_ptr_next, next);

        // The block table caps at GLOBAL_CAP and reports out of memory.
        while table.globals.len() < GLOBAL_CAP {
            let ptr = table.global_ptr_next;
            teb::set_last_error(7);
            assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, alloc(GMEM_ZEROINIT, 1), base, &mut mem), ptr);
            assert_eq!(teb::get_last_error(), 7);
            assert_eq!(table.global_ptr_next, ptr + 16);
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(VER_GLOBAL_IAT + 16, alloc(GMEM_ZEROINIT, 1), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        assert_eq!(table.globals.len(), GLOBAL_CAP);

        let c = table.emit_host_import();
        assert!(c.contains("host_ver_set_condition_mask(g->gpr[1], g->gpr[2], g->gpr[8])"));
        assert!(c.contains("host_verify_version_info_w(g)"));
        assert!(c.contains("host_global_alloc(g->gpr[1], g->gpr[2])"));
        assert!(c.contains("host_global_lock(g->gpr[1])"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn local_affinity_thunks_track_local_blocks_unlock_and_affinity() {
        let _reset = ResetLastError;
        let file = guest_program_local_affinity();
        assert!(local_affinity_code().len() <= 0x400, "code {}", local_affinity_code().len());
        assert_eq!(import_names(&file), LOCAL_AFFINITY_NAMES);
        let img = pe64::parse(&file).unwrap();
        let report = parse_import_report(&img, &file);
        assert_eq!(report.imports.dlls[0].iat_rva, LOCAL_AFFINITY_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);

        // GlobalUnlock rejects unknown handles and preserves last error on
        // recorded global handles.
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        table.globals.push(GlobalBlock { handle: GLOBAL_HANDLE_BASE, ptr: GLOBAL_PTR_BASE, size: 16 });
        let unlock = GuestArgs { rcx: GLOBAL_HANDLE_BASE, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT, unlock, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);

        // LocalAlloc records aligned fixed and non-fixed blocks while
        // preserving last error.
        let alloc = |flags: u32, size: u64| GuestArgs {
            rcx: u64::from(flags),
            rdx: size,
            ..GuestArgs::default()
        };
        teb::set_last_error(7);
        assert_eq!(
            table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(LMEM_FIXED | LMEM_ZEROINIT, 32), base, &mut mem),
            GLOBAL_PTR_BASE
        );
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.locals.len(), 1);
        assert_eq!(table.locals[0].handle, GLOBAL_PTR_BASE);
        assert_eq!(table.locals[0].ptr, GLOBAL_PTR_BASE);
        assert_eq!(table.locals[0].size, 32);
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(0, 17), base, &mut mem), LOCAL_ALLOC_BASE + 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.locals.len(), 2);
        assert_eq!(table.locals[1].handle, LOCAL_ALLOC_BASE + 1);
        assert_eq!(table.locals[1].ptr, GLOBAL_PTR_BASE + 32);
        assert_eq!(table.locals[1].size, 32);

        // Invalid flags, zero sizes, and overflows fail without recording.
        let next = table.global_ptr_next;
        for (flags, size) in [
            (0x80u32, 8u64),
            (LMEM_FIXED | LMEM_ZEROINIT, 0),
            (LMEM_ZEROINIT, 0),
        ] {
            teb::set_last_error(7);
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(flags, size), base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        for size in [u64::MAX, u64::MAX - (GLOBAL_ALIGN - 1)] {
            teb::set_last_error(7);
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(LMEM_FIXED, size), base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        }
        assert_eq!(table.locals.len(), 2);
        assert_eq!(table.global_ptr_next, next);

        // The local table caps at LOCAL_CAP and reports out of memory.
        while table.locals.len() < LOCAL_CAP {
            let ptr = table.global_ptr_next;
            teb::set_last_error(7);
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(LMEM_FIXED, 1), base, &mut mem), ptr);
            assert_eq!(teb::get_last_error(), 7);
            assert_eq!(table.global_ptr_next, ptr + 16);
        }
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 8, alloc(LMEM_FIXED, 1), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        assert_eq!(table.locals.len(), LOCAL_CAP);

        // GetProcessAffinityMask writes the fixed system and recorded process
        // masks and preserves last error.
        let process = base + u64::from(LOCAL_AFFINITY_PROCESS_RVA);
        let system = base + u64::from(LOCAL_AFFINITY_SYSTEM_RVA);
        let get = GuestArgs { rcx: CURRENT_PROCESS, rdx: process, r8: system, ..GuestArgs::default() };
        let plus = LOCAL_AFFINITY_PROCESS_RVA as usize;
        let sis = LOCAL_AFFINITY_SYSTEM_RVA as usize;
        teb::set_last_error(7);
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 16, get, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, process), Some(SYSTEM_INFO_PROCESSOR_MASK));
        assert_eq!(read_u64(base, &mem, system), Some(SYSTEM_INFO_PROCESSOR_MASK));

        // A handle other than the current process sets ERROR_INVALID_HANDLE.
        for bad in [0u64, CURRENT_THREAD, 0x1234] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: bad, ..get };
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 16, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        }

        // Bad pointers set ERROR_INVALID_PARAMETER without writing.
        mem[plus..plus + 8].fill(0xFF);
        mem[sis..sis + 8].fill(0xFF);
        for (p, s) in [
            (0u64, system),
            (process, 0),
            (base + 0x3FFE, system),
            (process, base + 0x3FFE),
        ] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: CURRENT_PROCESS, rdx: p, r8: s, ..GuestArgs::default() };
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 16, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        }
        assert!(mem[plus..plus + 8].iter().all(|byte| *byte == 0xFF));
        assert!(mem[sis..sis + 8].iter().all(|byte| *byte == 0xFF));

        // SetProcessAffinityMask accepts the single fixed processor mask and
        // rejects bad handles, empty masks, and masks outside the system mask.
        teb::set_last_error(7);
        let set_ok = GuestArgs { rcx: CURRENT_PROCESS, rdx: 1, ..GuestArgs::default() };
        assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 24, set_ok, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.affinity_mask, 1);
        for (handle, mask, error) in [
            (0u64, 1u64, ERROR_INVALID_HANDLE),
            (0x1234, 1, ERROR_INVALID_HANDLE),
            (CURRENT_PROCESS, 0, ERROR_INVALID_PARAMETER),
            (CURRENT_PROCESS, 2, ERROR_INVALID_PARAMETER),
            (CURRENT_PROCESS, u64::MAX, ERROR_INVALID_PARAMETER),
        ] {
            teb::set_last_error(7);
            let args = GuestArgs { rcx: handle, rdx: mask, ..GuestArgs::default() };
            assert_eq!(table.invoke(LOCAL_AFFINITY_IAT + 24, args, base, &mut mem), 0);
            assert_eq!(teb::get_last_error(), error);
        }
        assert_eq!(table.affinity_mask, 1);

        let c = table.emit_host_import();
        assert!(c.contains("host_global_unlock(g->gpr[1])"));
        assert!(c.contains("host_local_alloc(g->gpr[1], g->gpr[2])"));
        assert!(c.contains("host_get_process_affinity_mask(g)"));
        assert!(c.contains("host_set_process_affinity_mask(g)"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn fiber_thunks_record_a_pointer_and_clear_fiber_state() {
        let _guard = ResetLastError;
        let file = guest_program_fiber();
        assert!(fiber_code().len() <= 0x400, "code {}", fiber_code().len());
        let img = pe64::parse(&file).unwrap();
        assert!(img.warnings.is_empty(), "{:?}", img.warnings);
        let report = parse_import_report(&img, &file);
        assert!(report.imports.warnings.is_empty(), "{:?}", report.imports.warnings);
        assert_eq!(import_names(&file), FIBER_NAMES);
        assert_eq!(report.imports.dlls[0].iat_rva, FIBER_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        assert!(table.fiber_attached);

        teb::set_last_error(7);
        assert_eq!(table.invoke(FIBER_IAT, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(table.deleted_fibers.is_empty());

        teb::set_last_error(7);
        let sample = GuestArgs { rcx: FIBER_SAMPLE, ..GuestArgs::default() };
        assert_eq!(table.invoke(FIBER_IAT, sample, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.deleted_fibers, vec![FIBER_SAMPLE]);

        teb::set_last_error(7);
        assert_eq!(table.invoke(FIBER_IAT, sample, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.deleted_fibers.len(), 1);

        teb::set_last_error(7);
        assert_eq!(table.invoke(FIBER_IAT, GuestArgs { rcx: 0x22, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), 7);
        for index in 2..FIBER_CAP {
            let ptr = 0x30 + index as u64;
            assert_eq!(
                table.invoke(FIBER_IAT, GuestArgs { rcx: ptr, ..GuestArgs::default() }, base, &mut mem),
                0
            );
        }
        assert_eq!(table.deleted_fibers.len(), FIBER_CAP);
        teb::set_last_error(7);
        assert_eq!(table.invoke(FIBER_IAT, GuestArgs { rcx: 0x99, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NOT_ENOUGH_MEMORY);
        assert_eq!(table.deleted_fibers.len(), FIBER_CAP);

        teb::set_last_error(7);
        assert_eq!(table.invoke(FIBER_IAT + 8, GuestArgs::default(), base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert!(!table.fiber_attached);
        assert_eq!(table.invoke(FIBER_IAT + 8, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let c = table.emit_host_import();
        assert!(c.contains("host_delete_fiber(g->gpr[1])"));
        assert!(c.contains("host_convert_fiber_to_thread()"));
        assert!(table.log().is_empty());
    }

    #[test]
    fn heap_info_thunks_size_query_lock_and_walk_the_process_heap() {
        let _guard = ResetLastError;
        let file = guest_program_heap_info();
        assert!(heap_info_code().len() <= 0x400, "code {}", heap_info_code().len());
        let img = pe64::parse(&file).unwrap();
        assert!(img.warnings.is_empty(), "{:?}", img.warnings);
        let report = parse_import_report(&img, &file);
        assert!(report.imports.warnings.is_empty(), "{:?}", report.imports.warnings);
        assert_eq!(import_names(&file), HEAP_INFO_NAMES);
        assert_eq!(report.imports.dlls[0].iat_rva, HEAP_INFO_IAT);
        let mut table = ThunkTable::from_pe(&file).unwrap();
        let base = GUEST_IMAGE_BASE;
        let mut mem = flat_guest(&file);
        let rsp = base + 0x3E00;
        let ret_slot = rsp + 0x20;
        let class = base + u64::from(HEAP_INFO_CLASS_RVA);
        let entry = base + u64::from(HEAP_INFO_ENTRY_RVA);
        let class_off = HEAP_INFO_CLASS_RVA as usize;

        let alloc = |size: u64| GuestArgs { rcx: HEAP_HANDLE, rdx: 0, r8: size, ..GuestArgs::default() };
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT, alloc(16), base, &mut mem), HEAP_BASE);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.heap.blocks[0].size, 16);

        teb::set_last_error(7);
        let size_of = |ptr: u64, flags: u64| GuestArgs {
            rcx: HEAP_HANDLE,
            rdx: flags,
            r8: ptr,
            ..GuestArgs::default()
        };
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, size_of(HEAP_BASE, 0), base, &mut mem), 16);
        assert_eq!(teb::get_last_error(), 7);
        let tiny = table.invoke(HEAP_INFO_IAT, alloc(1), base, &mut mem);
        assert_eq!(tiny, HEAP_BASE + 16);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, size_of(tiny, 0), base, &mut mem), 16);

        teb::set_last_error(7);
        let bad_heap = GuestArgs { rcx: 0, rdx: 0, r8: HEAP_BASE, ..GuestArgs::default() };
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, bad_heap, base, &mut mem), u64::MAX);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, size_of(HEAP_BASE, 1), base, &mut mem), u64::MAX);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert_eq!(table.heap_free_raw(HEAP_HANDLE, tiny), 1);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, size_of(tiny, 0), base, &mut mem), u64::MAX);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 8, size_of(0x1234, 0), base, &mut mem), u64::MAX);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let query = |class_id: u64, buf: u64, len: u64| GuestArgs {
            rcx: HEAP_HANDLE,
            rdx: class_id,
            r8: buf,
            r9: len,
            rsp,
        };
        write_u64(base, &mut mem, ret_slot, 0).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, GuestArgs { rcx: 0, ..query(0, class, 4) }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert!(mem[class_off..class_off + 4].iter().all(|byte| *byte == 0xFF));

        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, query(1, class, 4), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(mem[class_off..class_off + 4].iter().all(|byte| *byte == 0xFF));

        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, GuestArgs { rsp: 0, ..query(0, class, 4) }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let ret_buf = base + 0x3100;
        write_u64(base, &mut mem, ret_slot, ret_buf).unwrap();
        mem[0x3100..0x3108].fill(0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, query(0, 0, 4), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(read_u64(base, &mem, ret_buf), Some(4));
        assert!(mem[class_off..class_off + 4].iter().all(|byte| *byte == 0xFF));

        mem[0x3100..0x3108].fill(0xFF);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, query(0, class, 2), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INSUFFICIENT_BUFFER);
        assert_eq!(read_u64(base, &mem, ret_buf), Some(4));
        assert!(mem[class_off..class_off + 4].iter().all(|byte| *byte == 0xFF));

        write_u64(base, &mut mem, ret_slot, base + 0x3FFC).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, query(0, class, 4), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);
        assert!(mem[class_off..class_off + 4].iter().all(|byte| *byte == 0xFF));

        write_u64(base, &mut mem, ret_slot, 0).unwrap();
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 16, query(0, class, 4), base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u32(base, &mem, class), Some(0));

        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 24, GuestArgs { rcx: HEAP_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(table.heap.locks, 1);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 24, GuestArgs { rcx: HEAP_HANDLE, ..GuestArgs::default() }, base, &mut mem), 1);
        assert_eq!(table.heap.locks, 2);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 24, GuestArgs::default(), base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(table.heap.locks, 2);

        mem[HEAP_INFO_ENTRY_RVA as usize..HEAP_INFO_ENTRY_RVA as usize + 40].fill(0);
        table.heap.walk = 9;
        teb::set_last_error(7);
        let walk = GuestArgs { rcx: HEAP_HANDLE, rdx: entry, ..GuestArgs::default() };
        assert_eq!(table.invoke(HEAP_INFO_IAT + 32, walk, base, &mut mem), 1);
        assert_eq!(teb::get_last_error(), 7);
        assert_eq!(read_u64(base, &mem, entry), Some(HEAP_BASE));
        assert_eq!(read_u32(base, &mem, entry + 8), Some(16));
        assert_eq!(u16::from_le_bytes(mem[HEAP_INFO_ENTRY_RVA as usize + 14..HEAP_INFO_ENTRY_RVA as usize + 16].try_into().unwrap()), PROCESS_HEAP_ENTRY_BUSY);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 32, walk, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_NO_MORE_ITEMS);
        assert_eq!(read_u64(base, &mem, entry), Some(HEAP_BASE));

        mem[HEAP_INFO_ENTRY_RVA as usize..HEAP_INFO_ENTRY_RVA as usize + 8].fill(0);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 32, walk, base, &mut mem), 1);
        assert_eq!(read_u64(base, &mem, entry), Some(HEAP_BASE));

        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 32, GuestArgs { rcx: 0, rdx: entry, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_HANDLE);
        teb::set_last_error(7);
        assert_eq!(table.invoke(HEAP_INFO_IAT + 32, GuestArgs { rcx: HEAP_HANDLE, rdx: base + 0x3FF0, ..GuestArgs::default() }, base, &mut mem), 0);
        assert_eq!(teb::get_last_error(), ERROR_INVALID_PARAMETER);

        let c = table.emit_host_import();
        assert!(c.contains("host_heap_size(g->gpr[1], (uint32_t)g->gpr[2], g->gpr[8])"));
        assert!(c.contains("host_heap_query(g)"));
        assert!(c.contains("host_heap_lock(g->gpr[1])"));
        assert!(c.contains("host_heap_walk(g)"));
        assert!(table.log().is_empty());
    }
}
