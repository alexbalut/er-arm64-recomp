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

Status: done.

- [x] Import directory and delay-load imports (--imports).
- [x] Exception directory: .pdata RUNTIME_FUNCTION table with per-section counts (--functions).
- [x] Export directory, including forwarders (--exports).
- [x] Base relocations: blocks, types, fixup targets per section (--relocs).
- [x] TLS directory and callbacks (--tls).
- [x] Debug directory and CodeView RSDS (--debug).
- [x] Version resource RT_VERSION (--version-info).
- [x] SHA-256 of the file and of each section's raw data (--hash), for keying manifests by binary version.
- [x] Certificate directory reported as a file offset.
- [x] Layout notes: duplicate section names, directories outside their usual section, entry point section.

## Phase 1.5 - Protection-region measurement (analysis only)

Goal: measure, without modifying anything, where code and data look unusual,
to inform later function discovery. Read-only, static measurement only: no
patching, unpacking, decryption, protection removal, or anti-cheat interaction.

- [x] --entropy: per-section Shannon entropy and per-4 KiB block statistics for executable sections.
- [x] --xrefs: heuristic direct/indirect call and jump scan between executable sections, with
      false-positive estimates, an optional .pdata-only scan mode and a plausibility filter.
- [x] --detours: per primary .pdata function, count of direct E8/E9 sites into the target section
      (clean vs patched, histogram, code bytes, entry/near-entry/mid positions, sites outside
      functions, chained/overlapping double-count measurement), with JSON and --list-patched.
- [x] --stubs: heuristic clustering of distinct target windows using a small x86-64 length decoder
      with masking of relative, displacement and immediate fields; decoded vs partial share,
      top clusters, top-10/top-50 coverage, high-entropy vs normal target blocks; JSON.
- [x] --xrefs detail view: address buckets when the source section has no .pdata (--bucket),
      and reverse-direction return pairing (also --pairing).
- [ ] Per-block entropy map exported as JSON/CSV for plotting.
- [ ] Compare xref density inside and outside .pdata ranges.
- [ ] Summaries keyed by binary SHA-256 so results for different game versions can be compared.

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
