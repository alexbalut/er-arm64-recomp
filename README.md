# er-arm64-recomp

Clean-room static recompilation toolchain targeting **Elden Ring PC
(Windows x86-64 / Direct3D 12) -> macOS Apple Silicon (ARM64 / Metal)**, for
**offline single-player**.

The goal is ahead-of-time static recompilation of the game's x86-64 code into
native ARM64 code, linked against runtime shims (Win32/CRT/Steam stubs and a
DX12-to-Metal translation layer), to avoid Wine/CrossOver/GPTK runtime
translation overhead.

**Status: v0 scaffold.** A working PE32+ header/section inspector
(er-pe-inspect), library and tests, plus architecture and roadmap docs. No
lifting, runtime or graphics code exists yet.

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
cargo run -p pe-inspect -- <path-to-pe64-file> [--json]
cargo run -p pe-inspect -- --help
~~~

or, after a release build:

~~~sh
./target/release/er-pe-inspect <path-to-pe64-file> [--json]
~~~

er-pe-inspect prints:

- DOS header: e_lfanew.
- COFF file header: machine, section count, timestamp, optional header size,
  characteristics (decoded).
- PE32+ optional header: linker version, entry point RVA and its section,
  image base, alignments, sizes, checksum, subsystem, DLL characteristics
  (decoded), stack/heap sizes, number of data directories.
- Data directories: all 16 standard entries (Export, Import, Resource,
  Exception/.pdata, Certificate, BaseReloc, Debug, Architecture, GlobalPtr,
  TLS, LoadConfig, BoundImport, IAT, DelayImport, CLR Runtime, Reserved).
- Section table: name, virtual size/address, raw size/pointer, permissions
  (r/w/x) and decoded characteristics.
- Warnings for anomalies (non-AMD64 machine, raw data past end of file, etc).

Exit codes: 0 success, 1 unreadable or invalid/non-PE32+ file, 2 usage error.
PE32 (32-bit) images are rejected with a clear message.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/ROADMAP.md](docs/ROADMAP.md)
