# Roadmap

Phased plan for the clean-room static recompilation toolchain (Elden Ring PC,
Windows x86-64 / DX12 -> macOS Apple Silicon ARM64 / Metal), offline
single-player only. See ARCHITECTURE.md for the technical design.

Policy for every phase: no game binaries, assets or derived dumps are
committed; no EAC or DRM bypass work.

## Phase 0 - v0: PE64 inspector (done)

- [x] Rust workspace with zero external crates: pe64, pe-inspect, lifter
      (skeleton), runtime (skeleton).
- [x] PE32+ parser: DOS header, PE signature, COFF header, PE32+ optional
      header, data directories, section table with R/W/X decoding.
- [x] er-pe-inspect CLI with text and --json output and clean errors.
- [x] Unit tests on synthetic PE64 images, including malformed inputs.
- [x] Architecture and roadmap documents.

Exit criteria: cargo test --workspace passes; CLI inspects a PE32+ file.

## Phase 1 - Directory parsing and metadata

Status: partially done. Implemented: import directory and delay-load import
directory parsing (--imports), exception directory / .pdata function listing
with per-section counts (--functions), duplicate section name notes, data
directory placement notes, and entry point section reporting. Still open:
exports, relocations, TLS, LoadConfig, debug/version metadata and SHA-256
binary identification.

- [x] Import directory: imported DLLs and function names/ordinals, IAT
      fallback; delay-load imports (RVA-based and VA-based).
- [x] Exception directory: .pdata RUNTIME_FUNCTION table -> function list with
      owning section (chained unwind entries counted; .xdata details pending).
- [ ] Section data access and RVA-to-file-offset mapping hardened for edge
      cases (virtual size vs raw size, overlapping sections).
- [ ] Export directory.
- [ ] .xdata unwind info details (prologue codes, chained entries resolved).
- [ ] Base relocations (.reloc), TLS directory (callbacks, template),
      LoadConfig (CFG tables, security cookie).
- [ ] Debug directory (CodeView PDB GUID/age) and version resource.
- [ ] Binary identification: SHA-256 of the input plus version metadata, used
      to key manifests (patch drift).
- [ ] Extend er-pe-inspect with more views (exports, relocations, TLS);
      imports and functions are available as --imports and --functions.

Exit criteria: function boundary list from .pdata for a user-supplied local
binary, with import list; reproducible on synthetic fixtures in tests.

## Phase 2 - x86-64 decoder and lifter prototype

- [ ] x86-64 decoder for the integer instruction set, then SSE/AVX (VEX/EVEX).
- [ ] Recursive-descent disassembly from discovered function entries; jump
      table recovery.
- [ ] IR definition with explicit flags, registers, memory operands and
      memory-ordering annotations.
- [ ] Lifter for a core subset; interpreter for the IR for differential
      testing against x86-64 execution (e.g. under emulation) on small
      synthetic programs built by the project, not game code.
- [ ] Indirect branch/call dispatch table design.
- [ ] Code generation experiment: emit C++ for lifted functions and compile
      for ARM64 on macOS.

Exit criteria: small synthetic x86-64 test programs lift, compile to ARM64 and
produce identical results.

## Phase 3 - Win32 / CRT runtime bring-up

- [ ] Image loader: map sections, apply relocations, set up TLS and run TLS
      callbacks.
- [ ] Emulated TEB and GS-relative access lowering; per-thread state.
- [ ] Import thunk table; unimplemented-import logging.
- [ ] Core kernel32 shims: memory (VirtualAlloc/Protect/Free with 4 KB guest
      vs 16 KB host pages), files, paths, timing, environment.
- [ ] Threading and synchronisation primitives.
- [ ] MSVC CRT startup subset, heap, and SEH/C++ exception support plan.
- [ ] Offline Steamworks stub for startup-required calls.
- [ ] Milestone: a small synthetic Windows x64 console program (built by the
      project) recompiled and running on Apple Silicon, then gradually more of
      the game's startup path using the user's local install.

## Phase 4 - DX12-to-Metal and shaders

- [ ] Survey existing D3D12-on-Metal translation layers; decide reuse vs shim.
- [ ] DXGI factory/adapter/swapchain -> CAMetalLayer.
- [ ] Device, queues, command lists, fences.
- [ ] Root signatures, descriptor heaps, resource binding via argument buffers.
- [ ] Resources, heaps, barriers.
- [ ] Pipeline state objects; PSO cache.
- [ ] Shader translation: DXIL via Metal Shader Converter; DXBC path via
      conversion or SPIR-V -> MSL; offline cache built from the user's local
      files.
- [ ] Milestone: a triangle / clear-screen sample using D3D12 calls rendered
      through Metal on Apple Silicon.

## Phase 5 - Integration, input/audio, profiling

- [ ] Window, message loop, keyboard/mouse/controller input shims.
- [ ] Audio shims (XAudio2/WASAPI -> CoreAudio).
- [ ] Save-data paths and configuration.
- [ ] Tracing for unresolved indirect targets and unimplemented imports.
- [ ] Profiling on Apple Silicon (Instruments), memory-order relaxation where
      proven safe, SIMD tuning.
- [ ] Version support matrix keyed by binary SHA-256.

## Open questions

- C++ emission vs LLVM IR for code generation.
- Whether to reuse an existing D3D12-to-Metal layer and under what license.
- Metal Shader Converter redistribution terms.
- How much of the game's startup depends on components outside the main
  executable.
