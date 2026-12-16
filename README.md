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
| --xrefs | Heuristic scan for E8/E9 direct calls/jumps and FF 15/FF 25 indirect calls/jumps |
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

All fixtures used by the tests are synthetic and built inside the tests.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
