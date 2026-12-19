# Architecture

This document describes the planned pipeline for statically recompiling a
Windows x86-64 / Direct3D 12 game executable (Elden Ring PC) into a native
macOS Apple Silicon (ARM64 / Metal) application for **offline single-player**.

It is a design document. v0 implements only the PE32+ header/section inspector
(er-pe-inspect); later phases are described so the work can be planned and
reviewed before code exists.

## Policy boundaries

- **Clean-room.** The repository contains recompilation tooling, runtime shim
  interfaces and documentation only. It never contains game binaries, assets,
  decrypted data, or decompiler output derived from the game. All analysis is
  performed by the user on their own legally obtained local Steam installation,
  on their own machine.
- **No anti-cheat circumvention.** Easy Anti-Cheat (EAC) and any other
  protection are out of scope. Nothing here bypasses, disables, patches, or
  evades EAC, DRM, or integrity checks. The project targets offline
  single-player use with the user's own files.
- **Interoperability shims are reimplementations** of documented OS/API
  behaviour (Win32, MSVC CRT, DXGI/D3D12, Steamworks public API surface needed
  for offline play), not copies of vendor code.

## 1. Pipeline overview

~~~text
 user's local eldenring.exe (PE32+)
        |
        v
 [1] PE64/COFF ingestion ........ pe64 crate (v0: headers, directories, sections)
        |
        v
 [2] CFG & function discovery ... .pdata/.xdata unwind info, exports, entry point,
        |                         jump tables, user symbol manifests
        v
 [3] x86-64 decode & IR lifting . lifter crate
        |
        v
 [4] Code generation ............ C++ or LLVM IR -> ARM64 object code
        |
        v
 [5] Mach-O ARM64 linking ....... + runtime shims (Win32/CRT/Steam/D3D12->Metal)
        |
        v
 native macOS .app
~~~

### 1.1 PE64/COFF ingestion

The input is a PE32+ image: DOS header ("MZ", e_lfanew), "PE\0\0" signature,
COFF file header (machine 0x8664 for AMD64), PE32+ optional header (magic
0x20B) and section table. Relevant optional-header fields:

- AddressOfEntryPoint, ImageBase, SectionAlignment, FileAlignment,
  SizeOfImage, SizeOfHeaders, DllCharacteristics (ASLR / DYNAMIC_BASE,
  HIGH_ENTROPY_VA, NX_COMPAT, GUARD_CF).
- Data directories: **Export**, **Import** (and delay-load imports, IAT),
  **Exception** (the .pdata table), **BaseReloc**, **TLS**, **LoadConfig**
  (CFG tables, security cookie), **Debug** (CodeView record with PDB GUID and
  age, used for version identification), Resource.

Sections of interest: .text (code), .rdata (read-only data, import tables,
vtables, jump tables), .data, .pdata (exception directory), .xdata
(unwind info), .reloc, .tls, and resource sections.

The parser validates structure and bounds and reports anomalies as
warnings. Phase 1 reads the directory contents (imports, exports, relocations,
TLS, debug, version, exception directory). Phase 1.5 adds read-only entropy,
cross-reference, detour, stub, and jump-back measurements.

### 1.2 CFG and function discovery

Static recompilation needs to know where every function starts and which bytes
are code versus data.

- **.pdata / .xdata.** On x64 Windows, every non-leaf function has a
  RUNTIME_FUNCTION entry in .pdata: { BeginAddress, EndAddress,
  UnwindInfoAddress } (RVAs), sorted by BeginAddress. The unwind info in
  .xdata describes prologue codes and, via flags, chained unwind info or
  exception/termination handlers. This gives reliable function boundaries for
  the great majority of compiler-generated functions, including the pieces of
  functions split by optimisation (chained entries).
- **Leaf functions** may have no .pdata entry. They are found from direct
  call targets, the entry point, TLS callbacks, exports, exception handlers,
  and pointers stored in data (vtables, callback tables).
- **Jump tables.** switch statements compile to indirect jumps through
  tables in .rdata/.text (typical pattern: jmp [table + index*8] or a
  RIP-relative table of 32-bit offsets). Recovery uses pattern matching on the
  dispatch sequence plus bounds checks on the index, validated against
  .pdata ranges.
- **Symbol manifests.** Optional, user-generated files (e.g. exported from the
  user's own analysis tools) listing function starts, known jump tables, and
  names. Manifests are keyed to a specific binary version by SHA-256 (see
  section 5.2). No manifests or analysis output are stored in this repository.

### 1.3 x86-64 decoding and IR lifting

- Decode the variable-length x86-64 instruction stream (legacy prefixes, REX,
  VEX/EVEX for SSE/AVX used by game math and SIMD code).
- Lift each instruction into a target-independent IR with explicit modelling
  of: the general-purpose registers, RIP-relative addressing, the RFLAGS
  (ZF/SF/CF/OF/PF/AF) which many instructions read lazily, x87/SSE/AVX
  registers, and the Windows x64 calling convention (RCX, RDX, R8, R9, XMM0-3,
  32-byte shadow space, callee-saved RBX, RBP, RDI, RSI, R12-R15, XMM6-15).
- **Lowering strategy options:**
  1. Emit portable **C/C++** where each guest function becomes a host function
     operating on an explicit CPU state struct. Simple to build, relies on the
     host compiler (clang) for ARM64 optimisation.
  2. Emit **LLVM IR** and let LLVM optimise and generate ARM64. Better
     optimisation potential, larger toolchain dependency.

The Phase 2 prototype uses option 1. LLVM IR is still an open question.
- Guest registers should map to host registers/locals as far as possible;
  flags can be computed lazily or eliminated when dead.
- Guest memory accesses become accesses into the mapped guest address space
  (section 4), with ordering annotations where required.

### 1.4 ARM64 / Mach-O linking

Generated object files are linked with the runtime shims into a Mach-O ARM64
executable, packaged as a .app bundle and ad-hoc signed locally by the user
(Apple Silicon requires code signatures to execute). Code signing is a local
build step on the user's Mac; no signing assets live in the repo.

## 2. Win32 / CRT / Steam stub runtime

Recompiled game code calls imported DLLs through the IAT. The runtime provides
reimplementations (or thunks) for those imports, resolved at link time or by a
name-to-function table built from the import directory.

### 2.1 TEB / GS-relative TLS

Windows x64 user code reaches the Thread Environment Block through the GS
segment: gs:[0x30] is the TEB self pointer, gs:[0x58] is the
ThreadLocalStoragePointer array, gs:[0x08]/gs:[0x10] are stack
base/limit, and TLS slots are reached through the TLS pointer array. Exception
handling and the CRT read LastError, the stack limits and the SEH state from
the TEB.

On ARM64 macOS there is no GS segment. Lifted GS-relative accesses must be
rewritten to load a per-thread runtime TEB structure, located via a reserved
register or pthread TLS (pthread_key / thread-local variables). Each guest
thread gets its own emulated TEB.

Static TLS: the PE TLS directory lists TLS callbacks and the TLS template; the
loader must allocate TLS slots per thread and run TLS callbacks for the
process and for each new thread.

### 2.2 SEH / VEH and C++ exceptions

x64 Windows uses **table-based** exception handling: .pdata/.xdata plus
language-specific handler data; C++ exceptions use _CxxThrowException and
the handler tables (FuncInfo) reached through unwind info. Vectored exception
handlers (AddVectoredExceptionHandler) and unhandled exception filters also
exist.

Options for the runtime:
- Translate guest exceptions into a runtime dispatcher that walks the guest
  unwind tables and calls the lifted handler/funclet code; or
- Map faults (access violations, divide by zero) delivered as Mach exceptions
  or POSIX signals into the guest exception model.

Stack unwinding must understand the **guest** frame layout, so the recompiled
code needs metadata mapping host return addresses back to guest RIPs, or must
keep guest unwind information alongside.

### 2.3 Filesystem, case-sensitivity and save paths

- Windows paths use backslashes, drive letters and are case-insensitive;
  macOS paths use slashes and APFS is case-insensitive by default but can be
  formatted case-sensitive. The shim normalises separators and resolves
  case-insensitively when needed.
- Win32 file APIs to shim: CreateFileW, ReadFile, WriteFile,
  SetFilePointerEx, GetFileAttributesW, FindFirstFileW/FindNextFileW,
  overlapped I/O, memory-mapped files (CreateFileMappingW, MapViewOfFile).
- Save data and configuration live under %APPDATA% (e.g.
  SHGetKnownFolderPath(FOLDERID_RoamingAppData)); the shim maps these to a
  directory under ~/Library/Application Support/. Registry reads
  (RegOpenKeyEx, RegQueryValueEx) are served from a small in-memory or
  file-backed stub.
- The game's archives are read from the user's local install directory; the
  runtime never bundles or redistributes them.

### 2.4 Threading and synchronisation primitives

- Threads: CreateThread, _beginthreadex, thread priorities and affinity,
  TlsAlloc/TlsGetValue, Sleep, SwitchToThread.
- Synchronisation: critical sections, SRW locks, mutexes, events, semaphores,
  condition variables, WaitForSingleObject(Ex) / WaitForMultipleObjects,
  interlocked operations, InitOnceExecuteOnce.
- Timing: QueryPerformanceCounter/QueryPerformanceFrequency,
  GetTickCount64, timeGetTime; mapped to mach_absolute_time /
  clock_gettime_nsec_np. Apple Silicon timebase differs from the x86 TSC, so
  conversions must use the reported frequency.
- These map onto pthreads, Grand Central Dispatch primitives, or os_unfair
  locks, preserving Windows semantics (e.g. recursive critical sections,
  auto/manual-reset events, wait timeouts and WAIT_ABANDONED).

### 2.5 Offline single-player Steamworks stub

The game imports steam_api64.dll. For offline single-player the runtime can
provide a stub implementation of the subset of the public Steamworks API the
game requires at startup (initialisation, app-id/user identity, local storage
paths, achievements as local state), returning benign results for online-only
features (matchmaking, networking, overlay). This is an API-compatibility
stub for local offline play; it does not circumvent ownership checks or DRM,
and the user runs it against their own installed copy.

## 3. Graphics and shaders

### 3.1 DX12-to-Metal translation layer

Direct3D 12 and DXGI calls are translated to Metal. Existing open-source
translation layers (e.g. Metal-based D3D12 implementations in the
Wine/GPTK ecosystem) are relevant references; whether to reuse one or write a
shim is a Phase 4 decision.

| D3D12 / DXGI concept | Metal mapping / notes |
| --- | --- |
| ID3D12Device, feature levels, capability queries | MTLDevice; report capabilities Metal actually supports |
| Command queue (direct/compute/copy) | MTLCommandQueue; D3D12 queues of different types can map to one or more Metal queues |
| Command allocator / command list | MTLCommandBuffer + render/compute/blit encoders; D3D12 lists are recorded then submitted, Metal encoders are tied to a command buffer |
| Root signatures, root constants, root descriptors | Metal argument buffers / direct buffer and texture bindings; root constants become setBytes |
| Descriptor heaps (CBV/SRV/UAV, sampler, RTV, DSV) | Argument buffers, MTLTexture views, sampler states; descriptor indexing needs bindless argument buffers |
| Resource barriers / states | Metal tracks hazards automatically for most resources; explicit fences (MTLFence, events) needed for some UAV/aliasing cases; split/aliasing barriers need care |
| Pipeline State Objects (graphics/compute) | MTLRenderPipelineState / MTLComputePipelineState; includes blend, raster, depth-stencil state, vertex layout, render target formats |
| Resources, heaps, placed/reserved resources | MTLBuffer / MTLTexture, MTLHeap; placed resources map to heap offsets; tiled/reserved resources have limited Metal support |
| Swap chain (IDXGISwapChain) | CAMetalLayer attached to a window/view; present maps to presentDrawable |
| Fences / queries | MTLSharedEvent, MTLCounterSampleBuffer (timestamp queries have hardware limitations) |
| Indirect drawing, ExecuteIndirect | Indirect command buffers (MTLIndirectCommandBuffer) |

Coordinate and convention differences: D3D clip space has depth in [0, 1]
(same as Metal), but texture origin and some winding/front-face conventions
need checking per pipeline state. D3D12 also allows more flexible resource
state transitions than Metal exposes.

### 3.2 DXBC / DXIL shader translation

The game ships compiled shaders as DXBC (Shader Model 5.x) and/or DXIL
(Shader Model 6.x). They must become Metal shaders.

- **Apple Metal Shader Converter** converts DXIL to Metal IR (AIR) libraries,
  offline or at runtime, and defines an ABI for resource binding that pairs
  with argument buffers. It is distributed by Apple for macOS; licensing and
  redistribution terms must be checked before bundling.
- **DXBC path:** DXBC (SM5) can be converted to DXIL or translated directly by
  third-party translators; alternatively DXBC -> SPIR-V -> MSL via open-source
  tools (e.g. SPIRV-Cross for SPIR-V to MSL). Each hop can lose or change
  semantics (e.g. precise math, dynamic indexing, wave operations).
- **Runtime translation vs offline:** offline translation of the shaders found
  in the user's local game files produces a Metal library cache; runtime
  translation handles shaders only discovered at pipeline creation. Shaders
  are derived from the user's own files on their machine and are not
  committed.
- **PSO caching:** pipeline creation is expensive. Cache compiled pipeline
  states keyed by a hash of (shader bytecode, root signature, render state,
  formats) on disk (MTLBinaryArchive where applicable) so subsequent
  launches skip recompilation and avoid stutter.

## 4. Memory model and threading

### 4.1 x86-64 TSO vs ARM64 weak ordering

- x86-64 implements **Total Store Order**: loads are not reordered with loads,
  stores are not reordered with stores, and a load is not reordered before an
  earlier store, except that a later load may pass an earlier store to a
  different address (store-load reordering). Aligned loads and stores up to 64
  bits are atomic. Games and middleware often rely on this implicitly,
  without explicit barriers.
- ARM64 is **weakly ordered**: loads and stores can be reordered unless
  constrained by dependencies or barriers (DMB, LDAR/STLR acquire/release).
  Code that is correct on x86 by accident of TSO can break on ARM64.

Mitigations:
- Lift plain memory accesses with ordering strong enough to preserve x86
  semantics (e.g. acquire loads / release stores), and translate LOCK-prefixed
  instructions and MFENCE to full barriers. This is correct but costs
  performance.
- Optimise later using escape/alias and thread-sharing analysis to relax
  orderings proven unnecessary.
- **Apple Silicon TSO mode.** Apple Silicon cores support an x86-style TSO
  mode, exposed to processes through Rosetta; it is not a documented public
  interface for arbitrary native code and should not be relied upon. The
  design assumes the standard ARM64 weak model.

Atomics: LOCK CMPXCHG, XADD, etc. map to ARM64 LSE atomics (CAS, LDADD, ...)
available on Apple Silicon, or to LL/SC loops.

### 4.2 4 KB vs 16 KB pages

- Windows x64 uses 4 KB pages; allocation granularity for VirtualAlloc
  reservations is 64 KB.
- Apple Silicon macOS uses **16 KB pages**.
- Consequences: guest code that assumes 4 KB page granularity for protection
  changes (VirtualProtect), guard pages, or PAGE_GUARD-based stack growth
  cannot be mapped one-to-one. The runtime must track protection at 4 KB
  guest granularity in software where hardware granularity is coarser, and
  round reservations to host pages conservatively.
- W^X / JIT permissions: macOS on Apple Silicon enforces W^X and requires
  MAP_JIT plus pthread_jit_write_protect_np for JIT. Ahead-of-time
  recompilation avoids generating code at runtime, which is one of its
  motivations; see section 5.1 for guest code that generates code itself.

### 4.3 Virtual address space layout

- Windows x64 user space is large and ASLR-enabled; 64-bit EXEs commonly
  prefer ImageBase 0x140000000.
- On ARM64 macOS the user address space layout and available VA bits differ,
  and the lower range and shared regions are arranged differently.
- Strategy: reserve a contiguous host region for the guest image at load time
  and apply base relocations (.reloc) if the preferred base is unavailable,
  or compile RIP-relative and absolute references to be relocatable. Keep a
  mapping between guest virtual addresses (pointers stored in guest data,
  vtables, jump tables) and host addresses, since guest data contains 64-bit
  pointers that must remain meaningful.
- Pointer identity matters for indirect calls: a function pointer stored by
  guest code is a guest address, which cannot be called directly on the host;
  see section 5.3.

## 5. Known blockers and mitigations

### 5.1 Dynamic, JIT or packed code

Static recompilation assumes code is present and discoverable in the image.
Code that is generated, decrypted, or modified at runtime (JIT engines,
self-modifying code, runtime unpacking or protection stubs) has no static
representation. Mitigations: detect writable+executable sections and runtime
writes to code pages; if such code exists, handle it with an interpreter or a
carefully scoped dynamic translation fallback (subject to macOS W^X rules),
or treat it as unsupported. Protection/anti-tamper mechanisms are **not**
bypassed.

### 5.2 Game patch drift

Game updates change code layout, function boundaries and addresses. Every
analysis artifact (function lists, jump tables, manifests, shader caches) is
keyed by the SHA-256 of the exact input binary and by version metadata (PE
timestamp, Debug directory PDB GUID/age, file version resource). The toolchain
refuses or warns when inputs do not match the manifest version, and discovery
is re-run per supported version.

### 5.3 Indirect control flow and virtual calls

Indirect calls and jumps (call rax, call [vtable+n], function pointers,
callbacks registered with the OS) target guest addresses. The generated code
needs a dispatch mechanism: a lookup table from guest address to recompiled
host function (built from discovered functions), with a fallback for unknown
targets. Returns from callbacks into runtime shims must also translate back.
Mis-predicted or undiscovered targets are a major source of runtime failures
and need tracing support.

### 5.4 EAC

Easy Anti-Cheat is explicitly **out of scope**. This project does not bypass,
disable, patch or evade EAC or any other anti-cheat or DRM, and does not
support online play. Whether the game can run offline without its anti-cheat
components is a property of the user's own installation and is not modified by
this project.

### 5.5 Input and audio shims

- Input: XInput / DirectInput / Raw Input / Windows messages (WM_KEYDOWN,
  WM_INPUT) map to GameController framework, keyboard and mouse events.
  Window and message loop (CreateWindowEx, PeekMessage, DispatchMessage) map
  to AppKit.
- Audio: XAudio2 / WASAPI map to CoreAudio / AVAudioEngine, including format
  conversion and callback timing.

### 5.6 Other risks

- SIMD coverage: AVX/AVX2 instructions need ARM64 NEON equivalents with
  matching semantics (including floating-point edge cases and MXCSR rounding
  modes).
- x87 and denormal handling differences.
- Exception-driven control flow and structured error handling in middleware.
- Performance: correctness-first lifting produces slower code than native;
  profiling on Apple Silicon (Instruments) guides later optimisation.
