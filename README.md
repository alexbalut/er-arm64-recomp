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
| --summary-only | With --functions: omit the entry listing (also in JSON) |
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
| --xrefs-from N | With --xrefs: source section index for the detail view (default: largest executable section) |
| --xrefs-to M | With --xrefs: target section index for the detail view (default: every other executable section) |
| --top N | With --xrefs: number of top source functions in the detail view (default 20) |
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

--entropy interpretation hint (heuristic): typical x86-64 code is around
5.5-6.5 bits/byte; compressed or encrypted data is usually above 7.5.

Exit codes: 0 success, 1 unreadable or invalid/non-PE32+ file, 2 usage error.
PE32 (32-bit) images are rejected with a clear message.

All fixtures used by the tests are synthetic and built inside the tests.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
