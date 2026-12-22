# er-arm64-recomp

Clean-room static recompilation toolchain targeting **Elden Ring PC
(Windows x86-64 / Direct3D 12) -> macOS Apple Silicon (ARM64 / Metal)**, for
**offline single-player**.

The goal is ahead-of-time static recompilation of the game's x86-64 code into
native ARM64 code, linked against runtime shims (Win32/CRT/Steam stubs and a
DX12-to-Metal translation layer), to avoid Wine/CrossOver/GPTK runtime
translation overhead.

**Status: Phase 2 prototype done, Phase 3 started.** The inspector reads
PE32+ metadata and the read-only protection measurements. The lifter decodes
a core x86-64 / SSE / AVX subset (including mul/div, cdqe, leave, xchg, and
two jump-table shapes), lifts it to IR, interprets it, and emits
C++ that clang compiles for ARM64. The runtime loads a synthetic image,
keeps a per-thread TEB, resolves an import thunk table (last-error, timing,
the process heap, TLS, critical sections, virtual memory, command line and
startup info, narrow/wide conversion, a USER32 window and a short message
loop, one read-only file, a directory walk, the current directory,
`GetTickCount`, process and thread ids, events, a private environment block,
process and thread pseudo-handles, a writable file, UTC time conversion,
`VirtualQuery`, UTF-8 code pages, console modes, directory edits, file
transfer, end-of-file info, an extended search, console input and output,
locale info, a recorded thread, narrow console input, an anonymous pipe, a disk-space query, a cluster count, a duplicated handle, an invariant locale, default locale ids, a numeric date and time, a fixed computer name, a caller-string message, a UTC file time, a recorded exception filter, an empty context, an unwind call, a pointer cookie, a recorded timer queue and processor record, processor features, fixed system info, and a single NUMA node, a registered wait and fixed version record, lock-free SList entries, wait cleanup, local free, fixed system info, and user APCs, condition masks, version checks, global allocation, and global locks, global unlock, local allocation, and process affinity masks, a recorded fiber, a heap walk, module lookup, and offline
`SteamAPI_Init` / `SteamAPI_RestartAppIfNecessary`; other imports are
logged), and `er-window` opens an AppKit window. Fifty small synthetic Windows
x64 programs are recompiled and run on Apple Silicon.
LLVM IR, D3D12-to-Metal, and playing the game are not done. The 6–12 month
/ 1–3 year timeline still holds.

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
│   ├── lifter/             # decoder, IR, interpreter, C++ codegen (er-lift)
│   └── runtime/            # loader, TEB, kernel32 subset, window (er-window)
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

The tool opens the input file read-only and never modifies it.

| Option | Description |
| --- | --- |
| --imports | Imported DLLs and functions (import and delay-load directories), with totals |
| --functions | .pdata RUNTIME_FUNCTION summary and per-section counts |
| --summary-only | With --functions: omit the entry listing (also in JSON); with --detours: omit the patched-function list |
| --limit N | With --functions: list at most N entries |
| --all | With --functions: list every entry in text output |
| --exports | Export directory: DLL name, ordinal base, names, ordinals, RVAs, forwarders |
| --relocs | Base relocations: blocks, counts by type, fixup targets per section, directory location |
| --tls | TLS directory (IMAGE_TLS_DIRECTORY64) and callback list |
| --debug | Debug directory entries; CodeView RSDS GUID, age and PDB path |
| --version-info | RT_VERSION resource: fixed versions and StringFileInfo strings |
| --hash | SHA-256 of the whole file and of each section's raw data |
| --entropy | Shannon entropy per section; 4 KiB block statistics for executable sections (heuristic) |
| --entropy-map FMT | Per-block entropy map. FMT is json or csv. csv alone prints a CSV document |
| --xrefs | Heuristic scan for E8/E9 direct calls/jumps and FF 15/FF 25 indirect calls/jumps |
| --xref-density | E8/E9 site density inside and outside .pdata ranges |
| --xrefs-pdata-only | With --xrefs: scan only bytes inside .pdata function ranges (default: all bytes) |
| --xrefs-plausible | With --xrefs: also count direct targets that are .pdata function starts |
| --xrefs-from N | Source section index for the --xrefs detail view (default: largest executable section), and for --detours, --stubs and --pairing |
| --xrefs-to M | Target section index for the --xrefs detail view (default: every other executable section), and for --detours, --stubs and --pairing |
| --top N | With --xrefs: number of top source functions or source buckets in the detail view; with --stubs: number of clusters (default 20) |
| --detours | Heuristic: for each primary .pdata function in the source section, count direct E8/E9 sites targeting the target section (clean = 0, patched = 1+); histogram, code bytes, site position classes, double-count measurement |
| --list-patched | With --detours: list every patched function (begin, end, site count, site offsets) |
| --stubs | Heuristic: cluster the distinct targets of source-to-target direct sites by a normalized window decoded with a small length decoder |
| --stub-window N | With --stubs: window size in bytes (default 32, 1 to 256) |
| --pairing | Heuristic: reverse-direction return pairing (reverse targets equal to a forward site + 5), with near-misses |
| --bucket N | With --xrefs: bucket size for the detail view when the source section has no .pdata (default 65536; power of two, at least 4096) |
| --all-analysis | Run every analysis; full listings of functions and exports are omitted unless --functions/--exports is also given |
| --json | Print the result as JSON |
| -h, --help | Show help |
| -V, --version | Show version |

Without any analysis option, the header, data directory and section report is
printed, including informational notes (duplicate section names, data
directories outside their usual section, entry point section). This default
report stays cheap. The Certificate directory (index 4) holds a **file
offset**, not an RVA; it is shown as a file offset with a check that
offset + size is within the file (and whether it ends at EOF).

--xrefs is a byte-pattern heuristic, not a disassembly. It reports the scan
mode, a matrix of direct call/jmp sites by (source section index, target
section index), separate counts for targets outside the image or in
non-executable sections, indirect-slot statistics, and a false-positive
estimate (number of E8/E9 bytes, in-range rate, expected rate for random
rel32 values, and a control measurement on non-executable sections).

For --detours, --stubs and --pairing the default source is the largest
executable section covered by .pdata and the default target is the largest
other executable section without .pdata (override with --xrefs-from/--xrefs-to).
--detours counts by primary function: chained .pdata fragments are merged into
the entry they chain to, and each site is attributed once. It also reports how
many sites lie in more than one raw .pdata entry. By default the text output
omits the patched-function list; --list-patched prints it and --json includes
it unless --summary-only is given.

--stubs normalizes each target window: rel8/rel32, disp32 and imm32/imm64
fields are masked. When the length decoder meets an unknown or truncated
opcode it stops and masks the rest of the window (heuristic), so partially
decoded windows cluster by their decoded prefix only. Clusters use the
normalized masked bytes; the opcode/ModRM skeleton cluster count is printed
for comparison. Masked hex samples are read from the local input file at run
time and are never stored in the repository; all fixtures are synthetic.

In the --xrefs detail view, when the source section has no .pdata, sources are
grouped into address buckets instead of an empty function table. When the
source has no .pdata and the target has .pdata (reverse direction), the return
pairing is printed as well; --pairing prints it on its own.

--entropy interpretation hint (heuristic): typical x86-64 code is around
5.5-6.5 bits/byte; compressed or encrypted data is usually above 7.5.

Exit codes: 0 success, 1 unreadable or invalid/non-PE32+ file, 2 usage error.
PE32 (32-bit) images are rejected with a clear message.

`--entropy-map`, `--xref-density`, `--detours`, `--stubs`, and `--pairing`
print a version key (SHA-256, COFF timestamp, file size, image base) so two
game versions can be compared. They are measurements. They do not unpack,
decrypt, or repair anything.

All fixtures used by the tests are synthetic and built inside the tests.

## Lifter and window

~~~sh
cargo run -p lifter --bin er-lift -- --self-test
cargo run -p runtime --bin er-window -- --check
~~~

`er-lift --self-test` lifts `mov rax, rcx; add rax, rdx; ret` and checks the
interpreter. `er-window --check` loads a synthetic PE32+ (relocations and a
recorded TLS callback), installs a TEB, opens a window, and closes it.
`er-window` without `--check` leaves the window up for two seconds.
`cargo test -p runtime --test recomp` recompiles fifty synthetic Windows x64
programs to ARM64 and runs them. They check last-error, the performance
frequency, VirtualAlloc, module lookup, the process heap, TLS, a critical
section, VirtualProtect, startup info, the command line, narrow/wide
conversion, a USER32 window class, `GetTickCount`, a read-only file, a
directory listing, the current directory, process and thread ids, an event,
an environment block, process and thread pseudo-handles, a written file, a
time conversion, VirtualQuery, a UTF-8 code page, a console mode, a directory
edit, a copied file, a truncated file, a temp name, a console read, a locale compare, a recorded thread, an anonymous pipe, a disk-space query, a cluster count, a duplicated handle, an invariant locale, default locale ids, a numeric date and time, a fixed computer name, a caller-string message, a UTC file time, a recorded exception filter, an empty context, an unwind call, a pointer cookie, a recorded timer queue and processor record, processor features, fixed system info, and a single NUMA node, a registered wait and fixed version record, lock-free SList entries, wait cleanup, local free, fixed system info, and user APCs, condition masks, version checks, global allocation, and global locks, global unlock, local allocation, and process affinity masks, a recorded fiber, a heap walk, an empty message queue,
and offline Steam init. These tools do not read
a game file. D3D12 is not started.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
