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
- [x] Per-block entropy map exported as JSON/CSV for plotting (`--entropy-map json|csv`).
- [x] Compare xref density inside and outside .pdata ranges (`--xref-density`).
- [x] Summaries keyed by binary SHA-256 so results for different game versions can be compared.
- [x] Separate read-only short-stub and jump-back ranges (`pe64::opaque`). The lifter refuses
      those ranges. Nothing is patched, unpacked, or repaired.

## Phase 2 - x86-64 decoder and lifter prototype

Status: prototype done for a wider core subset (mul/div, cdqe/cqo, leave, xchg,
andps/orps, packed i32 add/sub, and two jump tables). EVEX and a full
instruction set are not in this prototype.

- [x] x86-64 decoder for the integer core, then a SSE and AVX VEX subset (no EVEX yet).
- [x] Discovery from the entry point and .pdata, plus two jump-table patterns
      (`cmp` / `jae` / `lea` / `movsxd` / `add` / `jmp`, and
      `cmp` / `jae` / `lea` / `jmp qword [base+idx*8]` of absolute addresses).
      Opaque ranges from Phase 1.5 are refused, not repaired.
- [x] IR with explicit flags, registers, memory operands, and memory-ordering annotations.
- [x] Lifter for that subset and an IR interpreter. This Mac cannot run x86-64
      natively, so the check is hand-computed results, the interpreter, and
      clang-compiled ARM64, on synthetic programs only.
- [x] Indirect-branch dispatch table (`er_dispatch`). Unrecovered indirect
      targets stay unresolved.
- [x] Code generation: emit C++ and compile it with the system clang for ARM64.
      LLVM IR remains an open question.

Exit criteria: met for the synthetic suite (`cargo test -p lifter` and
`er-lift --self-test`). This is not the game.

## Phase 3 - Win32 / CRT runtime bring-up

Status: started. A window can open. Fifty synthetic programs recompile and run. Game startup is not done.

- [x] Image loader: map sections, apply DIR64 and HIGHLOW relocations, copy the
      TLS template, and record TLS callback addresses. Callback bytes are not executed.
- [x] Emulated TEB (stack base/limit, self, TLS pointer, last-error) on each host thread.
- [x] Import thunk table; unimplemented-import logging. Implemented names:
      last-error, GetTickCount64, QueryPerformanceCounter,
      QueryPerformanceFrequency, VirtualAlloc, VirtualFree, VirtualProtect,
      GetProcessHeap, HeapAlloc, HeapFree, HeapReAlloc, TlsAlloc,
      TlsGetValue, TlsSetValue, TlsFree, InitializeCriticalSection,
      EnterCriticalSection, LeaveCriticalSection, DeleteCriticalSection,
      GetCommandLineW, GetStartupInfoW, MultiByteToWideChar,
      WideCharToMultiByte, GetModuleHandleA/W, LoadLibraryA/W,
      GetProcAddress, RegisterClassExW, CreateWindowExW, PeekMessageW,
      ShowWindow, GetMessageW, DispatchMessageW, DefWindowProcW,
      CreateFileW, ReadFile, CloseHandle, GetFileAttributesW,
      GetModuleFileNameW, GetFileSizeEx, SetFilePointer, FindFirstFileW,
      FindNextFileW, FindClose, GetCurrentDirectoryW, SetCurrentDirectoryW,
      GetFullPathNameW, GetCurrentProcessId, GetCurrentThreadId,
      GetSystemTimeAsFileTime, Sleep, CreateEventW, SetEvent, ResetEvent,
      WaitForSingleObject, GetEnvironmentVariableW, SetEnvironmentVariableW,
      GetEnvironmentStringsW, FreeEnvironmentStringsW, GetCurrentProcess,
      GetCurrentThread, WriteFile, GetFileAttributesExW, GetFileType,
      GetTempPathW, GetLocalTime, FileTimeToSystemTime, SystemTimeToFileTime,
      VirtualQuery, GetACP, GetOEMCP, IsValidCodePage, GetStdHandle,
      GetConsoleMode, SetConsoleMode, CreateDirectoryW, RemoveDirectoryW,
      DeleteFileW, CopyFileW, MoveFileW, MoveFileExW, SetEndOfFile,
      FlushFileBuffers, GetFileInformationByHandle, SetFilePointerEx,
      FindFirstFileExW, GetTempFileNameW, GetConsoleCP, SetStdHandle,
      ReadConsoleW, WriteConsoleW, GetCPInfo, GetStringTypeW, CompareStringW,
      TryEnterCriticalSection, CreateThread, GetModuleHandleExW, ReadConsoleA,
      SetConsoleCtrlHandler, CreatePipe, PeekNamedPipe, GetDiskFreeSpaceExW,
      GetDriveTypeW, GetDiskFreeSpaceW, CancelIo, GetOverlappedResult,
      DuplicateHandle, SetHandleInformation, IsValidLocale, GetLocaleInfoW,
      LCMapStringW, GetUserDefaultLCID, GetUserDefaultLangID,
      GetSystemDefaultLCID, GetSystemDefaultLangID, EnumSystemLocalesW,
      GetDateFormatW, GetTimeFormatW, GetComputerNameW, GetSystemDirectoryW,
      FormatMessageA, FormatMessageW, OutputDebugStringA, OutputDebugStringW,
      FileTimeToLocalFileTime, LocalFileTimeToFileTime, GetTimeZoneInformation,
      SystemTimeToTzSpecificLocalTime, RaiseException, SetUnhandledExceptionFilter,
      UnhandledExceptionFilter, AddVectoredExceptionHandler,
      RemoveVectoredExceptionHandler, RtlCaptureContext, RtlLookupFunctionEntry,
      RtlPcToFileHeader, RtlVirtualUnwind, RtlUnwindEx, EncodePointer, DecodePointer,
      IsDebuggerPresent, SetErrorMode, CreateTimerQueueTimer,
      GetLogicalProcessorInformation, CreateTimerQueue, InitializeSListHead,
      IsProcessorFeaturePresent, ChangeTimerQueueTimer, GetNativeSystemInfo,
      GetNumaHighestNodeNumber, RegisterWaitForSingleObject,
      DeleteTimerQueueTimer, UnregisterWait, GetVersionExW,
      InterlockedPopEntrySList, InterlockedPushEntrySList,
      InterlockedFlushSList, QueryDepthSList, UnregisterWaitEx,
      LocalFree, GetSystemInfo, QueueUserAPC,
      VerSetConditionMask, VerifyVersionInfoW, GlobalAlloc, GlobalLock,
      GlobalUnlock, LocalAlloc, GetProcessAffinityMask,
      SetProcessAffinityMask, DeleteFiber, ConvertFiberToThread, HeapSize,
      HeapQueryInformation, HeapLock, HeapWalk, GetTickCount,
      SteamAPI_Init, and
      SteamAPI_RestartAppIfNecessary.
- [x] Core kernel32 subset: virtual memory tracked at 4 KB guest pages, 64 KB
      reserve granularity, and host-page rounding; backslash paths with
      case-insensitive lookup; QueryPerformanceCounter, GetTickCount64, and
      GetTickCount; one read-only file (`CreateFileW`, `ReadFile`,
      `CloseHandle`, `GetFileAttributesW`, `GetModuleFileNameW`), its size
      and file pointer (`GetFileSizeEx`, `SetFilePointer`), a directory walk
      (`FindFirstFileW`, `FindNextFileW`, `FindClose`), the current directory
      (`GetCurrentDirectoryW`, `SetCurrentDirectoryW`, `GetFullPathNameW`),
      and process/time (`GetCurrentProcessId`, `GetCurrentThreadId`,
      `GetSystemTimeAsFileTime`, `Sleep`), an event (`CreateEventW`,
      `SetEvent`, `ResetEvent`, `WaitForSingleObject`), a private environment
      block, the `GetCurrentProcess` / `GetCurrentThread` pseudo-handles,
      a writable file (`WriteFile`, `GetFileAttributesExW`, `GetFileType`,
      `GetTempPathW`), UTC time conversion (`GetLocalTime`,
      `FileTimeToSystemTime`, `SystemTimeToFileTime`), `VirtualQuery`,
      UTF-8 code pages (`GetACP`, `GetOEMCP`, `IsValidCodePage`), console
      modes (`GetStdHandle`, `GetConsoleMode`, `SetConsoleMode`),
      directory edits (`CreateDirectoryW`, `RemoveDirectoryW`, `DeleteFileW`),
      file transfer (`CopyFileW`, `MoveFileW`, `MoveFileExW`), end-of-file
      info (`SetEndOfFile`, `FlushFileBuffers`, `GetFileInformationByHandle`),
      and extended search (`SetFilePointerEx`, `FindFirstFileExW`,
      `GetTempFileNameW`), console input and output (`GetConsoleCP`,
      `SetStdHandle`, `ReadConsoleW`, `WriteConsoleW`), locale info
      (`GetCPInfo`, `GetStringTypeW`, `CompareStringW`), a thread record
      (`TryEnterCriticalSection`, `CreateThread`, `GetModuleHandleExW`), and
      narrow console input (`ReadConsoleA`, `SetConsoleCtrlHandler`, `CreatePipe`),
      and a pipe peek with disk space (`PeekNamedPipe`, `GetDiskFreeSpaceExW`,
      `GetDriveTypeW`), and overlapped handles (`GetDiskFreeSpaceW`, `CancelIo`,
      `GetOverlappedResult`), and handle flags (`DuplicateHandle`,
      `SetHandleInformation`), and locale mapping (`IsValidLocale`,
      `GetLocaleInfoW`, `LCMapStringW`), and default locale ids
      (`GetUserDefaultLCID`, `GetUserDefaultLangID`, `GetSystemDefaultLCID`,
      `GetSystemDefaultLangID`), and numeric date and time formats
      (`EnumSystemLocalesW`, `GetDateFormatW`, `GetTimeFormatW`), and a fixed
      computer name and system directory (`GetComputerNameW`, `GetSystemDirectoryW`),
      and caller-string format messages (`FormatMessageA`, `FormatMessageW`,
      `OutputDebugStringA`, `OutputDebugStringW`), and local file time
      (`FileTimeToLocalFileTime`, `LocalFileTimeToFileTime`,
      `GetTimeZoneInformation`, `SystemTimeToTzSpecificLocalTime`), and
      recorded exception filters (`RaiseException`, `SetUnhandledExceptionFilter`,
      `UnhandledExceptionFilter`, `AddVectoredExceptionHandler`,
      `RemoveVectoredExceptionHandler`), and an empty context
      (`RtlCaptureContext`, `RtlLookupFunctionEntry`, `RtlPcToFileHeader`), and
      unwind calls that do not walk a stack (`RtlVirtualUnwind`, `RtlUnwindEx`), and
      a process cookie (`EncodePointer`, `DecodePointer`, `IsDebuggerPresent`,
      `SetErrorMode`), and timer and processor info
      (`CreateTimerQueueTimer`, `GetLogicalProcessorInformation`,
      `CreateTimerQueue`, `InitializeSListHead`), and processor features,
      fixed system info, and one NUMA node (`IsProcessorFeaturePresent`,
      `ChangeTimerQueueTimer`, `GetNativeSystemInfo`,
      `GetNumaHighestNodeNumber`), and a recorded wait and fixed version
      record (`RegisterWaitForSingleObject`, `DeleteTimerQueueTimer`,
      `UnregisterWait`, `GetVersionExW`), and lock-free SList entries
      (`InterlockedPopEntrySList`, `InterlockedPushEntrySList`,
      `InterlockedFlushSList`, `QueryDepthSList`), and wait cleanup, local
      free, fixed system info, and user APCs (`UnregisterWaitEx`, `LocalFree`,
      `GetSystemInfo`, `QueueUserAPC`), and condition masks, version checks,
      global allocation, and global locks (`VerSetConditionMask`,
      `VerifyVersionInfoW`, `GlobalAlloc`, `GlobalLock`), and global unlock,
      local allocation, and process affinity masks (`GlobalUnlock`, `LocalAlloc`,
      `GetProcessAffinityMask`, `SetProcessAffinityMask`), and fiber cleanup
      (`DeleteFiber`, `ConvertFiberToThread`), and heap queries (`HeapSize`,
      `HeapQueryInformation`, `HeapLock`, `HeapWalk`).
- [x] A guest thread with its own TEB, and an auto-reset event.
- [x] CRT startup hook that records TLS callbacks and calls a host main.
      Exception support is a RVA-range dispatcher, not .xdata unwind or C++ exceptions.
- [x] Offline Steam stand-in: `SteamAPI_Init` returns true, the client is
      reported not running, `SteamAPI_RestartAppIfNecessary` returns false,
      and there is no network and no ownership check.
- [x] `er-window` loads the synthetic image, installs a TEB, and opens an
      AppKit window. `--check` confirms the window is visible and closes it.
- [x] Milestone: a small synthetic Windows x64 program recompiled and running
      on Apple Silicon.
- [ ] Gradually more of the game's startup path, using the user's local install.
      Game bytes stay out of the repo. Still open: `HeapUnlock` and waits
      (`InitializeCriticalSectionAndSpinCount`, `WaitForSingleObjectEx`,
      `WaitForMultipleObjects`, `WaitForMultipleObjectsEx`) plus the remaining
      kernel32 role groups. The
      synthetic startup thunks above are not the game image. Do not lift the game image
      or start Phase 4. Static d3d12 imports are `D3D12SerializeRootSignature`
      plus ordinals `#101` and `#102`. dxgi imports `CreateDXGIFactory` and
      `CreateDXGIFactory1`. Device creation is not a static import. EOS
      delay-load anti-cheat stays unimplemented.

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

- C++ emission vs LLVM IR for code generation. The Phase 2 prototype emits C++. LLVM IR is still open.
- Whether to reuse an existing D3D12-to-Metal layer and under what license.
- Metal Shader Converter redistribution terms.
- How much of the game's startup depends on components outside the main
  executable.
