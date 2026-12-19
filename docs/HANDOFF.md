# Handoff

Clean-room static recompiler: Windows x86-64 / D3D12 Elden Ring to macOS Apple Silicon ARM64 / Metal. Offline single-player only. Repository: <https://github.com/alexbalut/er-arm64-recomp>. Workspace root: `/Users/alexanderbalut/games/er-arm64-recomp`. The parent `games/` directory has no `Cargo.toml`.

HEAD on `origin/main` when this file was written: `cc7ec3b` (`Add pointer cookie and error mode thunks.`). Forty-one synthetic programs recompile and run. Phase 3 is in progress. The game image is unlifted. Phase 4 is unchecked. There is no title screen and no D3D12 device.

Read `docs/ROADMAP.md` with this file. Leave `docs/ARCHITECTURE.md` as it is.

## Next slice

One synthetic program, four kernel32 names, in this order:

1. `CreateTimerQueueTimer`
2. `GetLogicalProcessorInformation`
3. `CreateTimerQueue`
4. `InitializeSListHead`

That is the open startup line in `docs/ROADMAP.md`. After it lands, take the next small group from [Other kernel32 imports](#other-kernel32-imports) in the same order. Re-read the census before naming any group this file does not already list.

Narrow behavior, matching earlier thunks:

- Record timer queues and timers. Do not spawn a host thread, do not arm a host timer, and do not call the guest callback. `CreateThread` already works this way.
- `GetLogicalProcessorInformation` returns one fixed synthetic processor record, identical on the Rust side and the clang side. Do not ask the Mac for topology. Confirm the x64 struct size before writing the guest. A short buffer sets `ERROR_INSUFFICIENT_BUFFER` (122) and writes the required byte count. A bad pointer sets `ERROR_INVALID_PARAMETER` (87).
- `InitializeSListHead` is a void API. On success, zero a writable x64 `SLIST_HEADER` (confirm the 16-byte size) and return 0 in `rax` without changing last error. A short pointer sets 87 and returns 0.
- Success paths must not clobber last error. When success returns 0, use the `host_io_error` pattern and copy it only when it is non-zero.
- Pick handle bases that do not collide with values already in `crates/runtime/src/imports.rs` (heap `0x10`, window `0x30`, events `0x60`, std handles `0x70`–`0x72`, console `0x80`, duplicates `0xB0`–`0xB3`, vectored handlers `0xC0`).

## Hard rules

- Synthetic programs only. Do not re-read `eldenring.exe`. Do not lift the game image.
- Do not commit anything under `eldenring/`, the census, dumps, or decompiler output.
- No anti-cheat, EAC, DRM, or online play. Do not stub or bypass `EOSSDK-Win64-Shipping.dll`.
- Do not start Phase 4. Do not pick a D3D12-to-Metal layer. LLVM IR stays open. The prototype emitter stays C++.
- Zero external crates. Rust 2021. Workspace version `0.0.1`. No `cc` crate. System clang.
- Do not `#include <atomic>`. Fences use `__atomic_thread_fence`.
- The lifter crate must not depend on the runtime crate. Runtime tests may take the lifter as a dev-dependency.
- `status()` stays exactly: `runtime: phase 3 (loader, TEB, kernel32 subset, import thunks, offline Steam stub, window). D3D12/Metal is not started.`
- `planned_subsystems().len()` stays 8.
- Do not add new names to `EXPORTS` (still `GetLastError` `0x10001` through `GetProcAddress` `0x1000B`).
- Do not rustfmt the tree. Do not rewrite `docs/ARCHITECTURE.md`.
- Do not change `crates/pe64/src/flow.rs`, `crates/runtime/src/seh.rs`, or `objc/window.m`.
- Window close stays `setReleasedWhenClosed:NO`.
- Do not run `crates/runtime/tests/window_check.rs` unless a full runtime or workspace test is required. Do not run bare `cargo test -p runtime` or `cargo test --workspace`.
- CLI exit codes stay 0 success, 1 bad file, 2 usage.
- Unknown imports log `unimplemented import: …` and return 0. Do not panic. Do not execute guest bytes. A failed lookup of an implemented name must not log `unimplemented import`.
- Do not claim the game runs, a title screen, a D3D device, or full SEH. The RVA-range dispatcher in `seh.rs` is unchanged. Filters and unwind thunks do not call it and do not call guest callbacks.
- Timeline remains about 6–12 months to a title screen and 1–3 years to fully playable.
- `Rol`, `Ror`, `Int3`, `Hlt`, and `Ud2` stay unsupported. `48 3D` is not an accumulator compare. Use `48 81 F8 imm32`, or `48 B9` plus `48 39 C8`, or `48 83 F8 imm8`.
- REA is a local scout only. It is not installed and it is not pointed at the game.
- Do not force-push. If a push is rejected, fetch and rebase, then push.

## Census

Import names live outside the git repo:

`/Users/alexanderbalut/games/eldenring-import-census.md`

Read-only PE import census of the local install. 23 normal DLLs, 461 functions, plus one delay-load DLL (`EOSSDK-Win64-Shipping.dll`, 32 functions). `GetProcAddress` and `LoadLibraryA` / `LoadLibraryW` are imported, so names resolved at runtime are absent. Device creation is not a static import.

The lists below were taken from that file on 2026-12-19. Re-read it before each new group. Do not invent ordinal names. `WS2_32`, `OLEAUT32`, `WLDAP32`, `XINPUT1_4`, and `d3d12` slots that the census prints as `#N` stay ordinals until a Windows import library or SDK header is checked. Record that source in the commit message.

`GetTickCount64` and `SetCurrentDirectoryW` are implemented in the runtime and are absent from the game's static import list. Leave them in place.

## How to land one slice

Work in `crates/runtime/src/imports.rs` and `crates/runtime/tests/recomp.rs`, then `docs/ROADMAP.md` and `README.md`.

Insert each new API after `SetErrorMode` and before `RegisterClassExW` in all of these, and keep kernel32 and kernelbase on the same names:

- `HostFn`
- `Action`
- the `HostFn` to `Action` map
- `invoke`
- the C emit arm inside `host_import`
- the name match

Call a new `emit_*_support` from `emit_host_support`, after `emit_cookie_support`. Helpers that must see last error set file-scope `host_io_error`. The arm copies it. Helpers are emitted before `host_import`. A static function used before its definition needs a file-scope prototype.

`build_guest(dll, names, code, rdata, data)` builds the synthetic PE. One section, image base `0x140000000`, entry RVA `0x1000`, mapped size `0x4000`. `.data` raw size is `0x400` (RVA `0x3000`–`0x3400`). Data initializers past that panic, because the file is only `0x1000` bytes. Bytes from `0x3400` to `0x4000` are writable at runtime through `map_flat`. The unwind guest writes those with `mov_dword_rip` instead of a data initializer.

IAT slot RVA for a new image, when every thunk parses: n=1 `0x2038`, n=2 `0x2040`, n=3 `0x2048`, n=4 `0x2050`, n=5 `0x2058`, n=6 `0x2060`, n=7 `0x2068`. The same numbers belong to different images. Hint names must end at or before `0x2400`. `int_rva` is `0x2028`.

`Ir::Import` is not a terminator. `jmp [iat]` is not lowered. The IR interpreter returns an error on `Import` by design. The recomp tests do not use the interpreter for the import milestone. The check is hand-computed results, the Rust thunk, and `clang -arch arm64 -O2 -std=c++17`.

Guest GPRs: `rax` 0, `rcx` 1, `rdx` 2, `rbx` 3, `rsp` 4, `rbp` 5, `r8` 8, `r9` 9. An import does not push a return address, so stack argument 5 is `[rsp+0x20]`, then `+0x28`, `+0x30`, `+0x38`. The runner sets `rsp` to `mem_base + mem_size - 0x100` (RVA `0x3F00`). A unit test that needs stack arguments sets `rsp` to `GUEST_IMAGE_BASE + 0x3E00` and writes the qword at memory offset `0x3E20`.

`cmp_rax_u64` clobbers `rcx` (`48 B9` plus `48 39 C8`). Save `rax` in `rbx` first when the next call needs the old `rax` in `rcx`. 32-bit GPR writes zero-extend. `as i32` from `u64` keeps the low 32 bits. Windows x64 DWORD and `int` arguments are the low 32 bits.

The guest ends in `ret_42`. Each name is called once so `slots(iat, names)` matches. A name called twice must appear twice in the expected import list. The clang harness rejects stderr that contains `unimplemented import`. A recorded line such as `unwind: …` is allowed.

A guest VA range is in bounds when `off + n == len`. A 4-byte probe at RVA `0x3FFC` fits. `0x3FFD` does not. An 8-byte probe at `0x3FFC` does not.

Docs for that commit:

- `docs/ROADMAP.md`: bump the program count, add the names to the implemented-thunk paragraph and the kernel bullet, and move the open startup line to the following census names.
- `README.md`: bump both “forty-one” sentences (the status paragraph and the recomp-test paragraph) and add a short phrase to both prose lists.

Commit from the repo root. Subject like `Add timer queue and processor info thunks.` Body:

```text
One more synthetic program runs on ARM64. Game startup and D3D12 stay open.
```

Write the message to `/tmp/er-commit-msg.txt`, commit with `git commit -F`, delete the file, then `git push origin main`. After the push, update `/Users/alexanderbalut/.grok/memory-v2/workspaces/games-9f786902/topics/er-arm64-recomp-next-slice.md` so Done is the slice that shipped and Next is the following census names. Do not edit `MEMORY.md`.

## Tests

Prefix every cargo and git command with `cd /Users/alexanderbalut/games/er-arm64-recomp`. Do not run two cargo commands against the same target directory in parallel. `cargo test -- --exact` that matches nothing exits 0. Filter with a unique substring, then run the full suite.

After code changes:

```sh
cargo test -p runtime --lib --offline
cargo test -p runtime --test recomp --offline
cargo test -p lifter --offline
cargo run -p lifter --bin er-lift --offline -- --self-test
cargo check -p runtime --offline
```

`er-lift --self-test` prints `self-test ok  (rax 42)`. A docs-only follow-up does not need another full run. File, directory, copy, search, disk, and I/O guests need a file root. The later guests (console I/O through the pointer cookie) do not.

## Kernel32 still open

78 of the 214 static kernel32 names are unimplemented. The role sections in the census mix done and open names. These are the open ones.

### Other kernel32 imports

Do these after the next slice, in this order, about four related names per program:

- `IsProcessorFeaturePresent`
- `ChangeTimerQueueTimer`
- `GetNativeSystemInfo`
- `GetNumaHighestNodeNumber`
- `RegisterWaitForSingleObject`
- `DeleteTimerQueueTimer`
- `UnregisterWait`
- `GetVersionExW`
- `InterlockedPopEntrySList`
- `InterlockedPushEntrySList`
- `InterlockedFlushSList`
- `QueryDepthSList`
- `UnregisterWaitEx`
- `LocalFree`
- `GetSystemInfo`
- `QueueUserAPC`
- `VerSetConditionMask`
- `VerifyVersionInfoW`
- `GlobalAlloc`
- `GlobalLock`
- `GlobalUnlock`
- `LocalAlloc`
- `GetProcessAffinityMask`
- `SetProcessAffinityMask`
- `DeleteFiber`
- `ConvertFiberToThread`

Keep the same narrow style: record waits, do not run APCs, do not create fibers, and use a fixed processor and version record so Rust and clang match.

### Earlier role groups, still open

These were skipped while the startup tail moved forward. Fill them after the list above, still one small program per commit.

Heap (5): `HeapSize`, `HeapQueryInformation`, `HeapLock`, `HeapWalk`, `HeapUnlock`.

Waits (7): `InitializeCriticalSectionAndSpinCount`, `WaitForSingleObjectEx`, `WaitForMultipleObjects`, `WaitForMultipleObjectsEx`, `SignalObjectAndWait`, `SleepEx`, `SwitchToThread`.

Mutexes and semaphores (9): `CreateEventA`, `CreateEventExA`, `PulseEvent`, `CreateMutexA`, `CreateMutexW`, `ReleaseMutex`, `CreateSemaphoreA`, `CreateSemaphoreW`, `ReleaseSemaphore`.

Threads and process (20): `ExitThread`, `ExitProcess`, `TerminateProcess`, `TerminateThread`, `GetCommandLineA`, `GetModuleFileNameA`, `GetModuleHandleExA`, `GetExitCodeProcess`, `GetExitCodeThread`, `SuspendThread`, `ResumeThread`, `OpenThread`, `SetThreadPriority`, `GetThreadPriority`, `SetThreadAffinityMask`, `SetThreadIdealProcessor`, `GetThreadTimes`, `GetThreadContext`, `FreeLibraryAndExitThread`, `CreateProcessW`.

`CreateThread` records a thread and does not run the start address. Keep that. `ExitProcess` and `TerminateProcess` must not kill the host process.

Virtual memory (1): `GlobalMemoryStatus`.

Libraries (3): `FreeLibrary`, `LoadLibraryExA`, `LoadLibraryExW`.

Files (3): `CreateFileA`, `SetFileAttributesW`, `ReadDirectoryChangesW`.

## Other DLLs

Leave these until the kernel32 names above are done, unless the user asks for one. Phase 4 stays unchecked even though `d3d12` and `dxgi` appear here.

| DLL | Still open | Notes |
| --- | --- | --- |
| `d3d12.dll` | `D3D12SerializeRootSignature`, `#102`, `#101` | Phase 4. Device creation is not a static import. |
| `dxgi.dll` | `CreateDXGIFactory1`, `CreateDXGIFactory` | Phase 4. |
| `WINHTTP.dll` | 14 names, `WinHttpSetStatusCallback` through `WinHttpReceiveResponse` | No sockets and no network. |
| `bink2w64.dll` | 24 names, `BinkPause` through `BinkSetSoundSystem2` | |
| `amd_ags_x64.dll` | `agsDeInit`, `agsSetDisplayMode`, `agsInit` | |
| `WS2_32.dll` | 41 slots, 30 of them ordinals, plus `WSASocketW`, `freeaddrinfo`, `inet_ntop`, `WSACloseEvent`, `WSACreateEvent`, `WSAEnumNetworkEvents`, `WSAEventSelect`, `WSAWaitForMultipleEvents`, `inet_pton`, `getnameinfo`, `getaddrinfo` | Do not invent the ordinal names. No sockets. |
| `oo2core_6_win64.dll` | six `OodleLZ` names | |
| `WINMM.dll` | `timeGetTime`, `timeEndPeriod`, `timeBeginPeriod` | |
| `steam_api64.dll` | 11 names besides the two below | Offline only. No network and no ownership check. |
| `CRYPT32.dll` | seven `Cert*` names | |
| `USER32.dll` | 56 names | Seven are already implemented. See below. |
| `GDI32.dll` | `CreateBitmap`, `DeleteObject` | |
| `ADVAPI32.dll` | 24 names, `CryptAcquireContextA` through `CryptSetHashParam` | |
| `SHELL32.dll` | `SHGetFolderPathW`, `DragQueryFileW`, `DragAcceptFiles`, `DragFinish`, `CommandLineToArgvW` | |
| `ole32.dll` | nine names, `PropVariantClear` through `CoInitialize` | |
| `OLEAUT32.dll` | `#9`, `#6`, `#2` | Do not invent the names. |
| `IMM32.dll` | `ImmDisableIME` | |
| `SETUPAPI.dll` | five `SetupDi*` names | |
| `WLDAP32.dll` | 16 ordinals | Do not invent the names. No network. |
| `XINPUT1_4.dll` | `#3`, `#2` | Do not invent the names. |
| `DINPUT8.dll` | `DirectInput8Create` | |
| `EOSSDK-Win64-Shipping.dll` | 32 delay-load names | Stay unimplemented. Do not stub or bypass them. |

Steam already implemented: `SteamAPI_Init` (returns true, client reported not running) and `SteamAPI_RestartAppIfNecessary` (returns false).

USER32 already implemented: `RegisterClassExW`, `CreateWindowExW`, `PeekMessageW`, `ShowWindow`, `GetMessageW`, `DispatchMessageW`, `DefWindowProcW`. The other 56 census names are open, from `SetWindowLongW` through `FindWindowW`. `lpszClassName` stays at `WNDCLASSEXW` offset 64. AppKit work off the main thread stays on the helper process in the existing window code.

`start_protected_game.exe` is a different binary. Its imports are not the game thunk list.

## Behavior that must stay

- Local time is UTC. There is no timezone database. `SystemTimeToTzSpecificLocalTime` accepts a zone only when `Bias` and `StandardBias` are both zero. `DaylightBias` is ignored.
- Exception filters and vectored handlers are stored and never called. The vectored list holds at most 4 live callbacks. Handles start at `0xC0` and are not reused.
- `RtlCaptureContext` zeros a `0x4D0`-byte `CONTEXT` and sets `ContextFlags` at offset `0x30` to `0x00100000`. `Rip` stays 0. No guest registers are captured.
- `RtlLookupFunctionEntry` returns NULL. `RtlPcToFileHeader` returns the image base only for a PC inside the mapped image.
- `RtlVirtualUnwind` returns NULL and clears optional handler-data and establisher-frame qwords. It does not modify `CONTEXT`. `RtlUnwindEx` records `unwind: ` plus the target IP and does not change control flow.
- `EncodePointer` and `DecodePointer` XOR with `0xA5A55A5AA5A55A5A`. `IsDebuggerPresent` returns 0. `SetErrorMode` stores the low 32 bits.
- `FormatMessageA` / `FormatMessageW` accept only flags `0x600` and language 0, and copy the caller string.
- Computer name is `ER`. System directory is `C:\Windows\System32`.
- The four LCID getters return `0x7F` and do not set last error. `LCMapStringW` folds ASCII case only.
- `CloseHandle` is file-only, plus the protect-from-close rejection. `CancelIo` holds at most 8 requests. `GetOverlappedResult` never waits.
- `HeapReAlloc` of size 0 after a successful free returns 0 and does not set last error.
- C and Rust environment tables are private and start empty. Event names are case-sensitive on the C side. Environment names are case-insensitive. The C find listing caps at 64 entries. C virtual-memory reservations are one committed region.

## Phase 4 and 5

Leave both unchecked until the user starts them.

Phase 4 is the D3D12-to-Metal survey, DXGI to `CAMetalLayer`, device and queues, root signatures, resources, pipeline state, and DXIL through the Metal Shader Converter. Milestone would be a triangle. Do not begin that work from this handoff.

Phase 5 is input, audio, save paths, unresolved-branch tracing, and profiling.

Open questions that stay open: C++ versus LLVM IR, which D3D12-to-Metal layer to reuse, Metal Shader Converter redistribution terms, and how much of startup lives outside the main executable.
