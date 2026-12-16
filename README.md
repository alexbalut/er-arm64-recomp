# er-arm64-recomp

Clean-room static recompilation toolchain targeting **Elden Ring PC
(Windows x86-64 / Direct3D 12) -> macOS Apple Silicon (ARM64 / Metal)**, for
**offline single-player**.

The goal is ahead-of-time static recompilation of the game's x86-64 code into
native ARM64 code, linked against runtime shims (Win32/CRT/Steam stubs and a
DX12-to-Metal translation layer), to avoid Wine/CrossOver/GPTK runtime
translation overhead.

**Status: Phase 1 in progress.** The PE32+ inspector (er-pe-inspect) reports
headers, sections, imports (including delay-load imports) and exception
directory functions, plus architecture and roadmap docs. No lifting, runtime
or graphics code exists yet.

## Clean-room and anti-cheat policy

- This repository contains **recompilation tooling, runtime shim interfaces
  and documentation only**.
- It contains **no copyrighted game binaries, assets, dumps or decompiler
  output**. You supply your own legally obtained local Steam installation and
  run the tools against it locally. Do not commit game files; .gitignore
  excludes common game/binary extensions.
- **No EAC bypasses.** Easy Anti-Cheat and other protections/DRM are out of
  scope. Nothing here bypasses, disables, patches or evades them. Online play
  is not a goal.
- Licensing is left to the repository owner; no license file is included.

## Repository layout

~~~text
.
├── Cargo.toml              # Rust workspace (zero external crates)
├── crates/
│   ├── pe64/               # PE32+ parser library (+ tests/parse.rs)
│   ├── pe-inspect/         # er-pe-inspect CLI (+ tests/cli.rs)
│   ├── lifter/             # skeleton: discovery, x86-64 decode, IR lifting
│   └── runtime/            # skeleton: Win32/CRT/Steam/D3D12->Metal runtime
└── docs/
    ├── ARCHITECTURE.md     # pipeline, runtime, graphics, memory model, blockers
    └── ROADMAP.md          # phased milestones
~~~

## Build and test

Requires Rust (stable, tested with 1.85). No external crates, so builds work
offline.

~~~sh
cargo build --workspace
cargo test --workspace
cargo build --release
~~~

## CLI usage

~~~sh
cargo build --release
./target/release/er-pe-inspect <path-to-pe64-file> [OPTIONS]
./target/release/er-pe-inspect --help
~~~

~~~text
USAGE:
    er-pe-inspect <path> [OPTIONS]
    er-pe-inspect --help | --version

OPTIONS:
    --imports        List imported DLLs and functions (import directory and
                     delay-load import directory), with totals
    --functions      Summarize RUNTIME_FUNCTION entries from the exception
                     directory (.pdata): total count and count per section.
                     Text output lists entries only with --limit N or --all
    --summary-only   With --functions: omit the entry listing (also in JSON)
    --limit N        With --functions: list at most N entries
    --all            With --functions: list every entry in text output
    --json           Print the result as JSON
    -h, --help       Show this help
    -V, --version    Show version
~~~

**Default report** (no --imports/--functions): DOS, COFF and PE32+ optional
headers (including SizeOfCode, SizeOfInitializedData and
SizeOfUninitializedData), all 16 data directories with the section each one
lands in, and the section table with index, permissions and flags. It ends
with informational notes: duplicate section names, data directories outside
their conventional section (Import -> .idata/.rdata, Exception -> .pdata,
BaseReloc -> .reloc, Resource -> .rsrc, TLS -> .tls/.rdata/.data, and similar),
and the entry point section with its index.

**--imports**: walks IMAGE_IMPORT_DESCRIPTORs (directory 1), using
OriginalFirstThunk and falling back to FirstThunk (the IAT) when it is zero.
Thunks are 64-bit: the high bit means import by ordinal, otherwise the value is
a hint/name RVA. Delay-load imports (directory 13) are handled too, both
RVA-based (attributes bit 0 set) and old VA-based descriptors (converted by
subtracting ImageBase). Per-directory and grand totals are printed. Malformed
entries become warnings, never panics; at most 65,536 thunks are read per DLL.

**--functions**: reads the exception directory (directory 3) as 12-byte
RUNTIME_FUNCTION entries (BeginAddress, EndAddress, UnwindInfoAddress) and
reports the owning section of each entry. Output is a count summary plus a
per-section summary keyed by section index and name (names can repeat, e.g.
two .text sections). Text output omits the entry list unless --limit N or
--all is given; JSON includes all entries unless --summary-only is given.
Warnings flag unsorted entries, begin >= end, entries outside any section,
and the number of chained unwind entries is counted.

Exit codes: 0 success, 1 unreadable or invalid/non-PE32+ file, 2 usage error.
PE32 (32-bit) images are rejected with a clear message.

All fixtures used by the tests are synthetic and built inside the tests.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
