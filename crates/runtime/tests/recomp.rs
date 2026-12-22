//! Recompile a synthetic Windows x64 program and run it on ARM64.
//! The program is not a game binary. Guest bytes are not executed as x86.

use std::process::Command;

use lifter::ir::Ir;
use lifter::{emit_suite, function_map, lift_image, map_flat, Case};
use runtime::imports::{
    guest_program, guest_program_crt, guest_program_dir, guest_program_env, guest_program_event, guest_program_file,
    guest_program_conio, guest_program_console, guest_program_cookie, guest_program_copy, guest_program_cp, guest_program_end,
    guest_program_date, guest_program_debug, guest_program_disk, guest_program_exc, guest_program_handle, guest_program_io, guest_program_lcid, guest_program_locale, guest_program_map, guest_program_pipe, guest_program_rtl, guest_program_sysinfo, guest_program_unw, guest_program_zone,
    guest_program_thread,
    guest_program_message,
    guest_program_mkdir, guest_program_os, guest_program_search,
    guest_program_path, guest_program_proc, guest_program_pseudo,
    guest_program_query, guest_program_startup, guest_program_steam, guest_program_tick, guest_program_time,
    guest_program_timer_queue, guest_program_window, guest_program_write, CRT_IAT, CRT_NAMES, DIR_IAT,
    guest_program_proc_info, PROC_INFO_IAT, PROC_INFO_NAMES,
    guest_program_wait_info, WAIT_INFO_IAT, WAIT_INFO_NAMES,
    guest_program_slist, SLIST_IAT, SLIST_NAMES,
    guest_program_cleanup, CLEANUP_IAT, CLEANUP_NAMES,
    guest_program_ver_global, VER_GLOBAL_IAT, VER_GLOBAL_NAMES,
    guest_program_local_affinity, LOCAL_AFFINITY_IAT, LOCAL_AFFINITY_NAMES,
    guest_program_fiber, FIBER_IAT, FIBER_NAMES,
    guest_program_heap_info, HEAP_INFO_IAT, HEAP_INFO_NAMES,
    DIR_NAMES, ENV_IAT, ENV_NAMES, EVENT_IAT, EVENT_NAMES, FILE_IAT,
    FILE_NAMES, GUEST_ENTRY_RVA,
    GUEST_IAT_DOES_NOT_EXIST, GUEST_IAT_GET_LAST_ERROR, GUEST_IAT_SET_LAST_ERROR, MSG_IAT, MSG_NAMES, OS_FREQ_RVA,
    OS_IAT_GET_MODULE_HANDLE_A, OS_IAT_GET_PROC_ADDRESS, OS_IAT_LOAD_LIBRARY_A, OS_IAT_QPC, OS_IAT_QPF, OS_IAT_VIRTUAL_ALLOC,
    CONIO_IAT, CONIO_NAMES, CONSOLE_IAT, CONSOLE_NAMES, COOKIE_IAT, COOKIE_NAMES, COPY_IAT, COPY_NAMES, CP_IAT, CP_NAMES, END_IAT, END_NAMES,
    DATE_IAT, DATE_NAMES, DEBUG_IAT, DEBUG_NAMES, DISK_IAT, DISK_NAMES, EXC_IAT, EXC_NAMES, HANDLE_IAT, HANDLE_NAMES, IO_IAT, IO_NAMES, LCID_IAT, LCID_NAMES, LOCALE_IAT, LOCALE_NAMES, MAP_IAT, MAP_NAMES, PIPE_IAT, RTL_IAT, RTL_NAMES, SYSINFO_IAT, SYSINFO_NAMES, UNW_IAT, UNW_NAMES, ZONE_IAT, ZONE_NAMES,
    PIPE_NAMES, THREAD_IAT, THREAD_NAMES,
    MKDIR_IAT, MKDIR_NAMES,
    PATH_IAT, PATH_NAMES, PROC_IAT, PROC_NAMES, SEARCH_IAT, SEARCH_NAMES,
    PSEUDO_IAT, PSEUDO_NAMES, QUERY_IAT, QUERY_NAMES, STARTUP_IAT, STARTUP_NAMES, STEAM_IAT, STEAM_NAMES,
    TICK_IAT, TICK_NAMES, TIME_IAT, TIME_NAMES, WRITE_IAT, WRITE_NAMES,
    TIMER_QUEUE_IAT, TIMER_QUEUE_NAMES,
    WINDOW_IAT, WINDOW_NAMES, ThunkTable,
};

#[test]
fn synthetic_guest_recompiles_and_returns_42() {
    let image = guest_program();
    let table = ThunkTable::from_pe(&image).expect("thunks");
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
    assert_eq!(unsupported, 0, "{:?}", module.functions);
    assert_eq!(module.entry, GUEST_ENTRY_RVA);

    let mut imports = Vec::new();
    for func in &module.functions {
        for insn in &func.insns {
            for op in &insn.ops {
                if let Ir::Import { iat_rva } = op {
                    imports.push(*iat_rva);
                }
            }
        }
    }
    assert_eq!(imports, vec![GUEST_IAT_SET_LAST_ERROR, GUEST_IAT_GET_LAST_ERROR, GUEST_IAT_DOES_NOT_EXIST]);

    let (base, mem) = map_flat(&image).expect("map");
    let case = Case {
        name: "guest".into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: [0; 16],
        xmm0: 0,
        xmm1: 0,
        xmm2: 0,
        mem,
        mem_base: base,
        gs30: 0,
        expect_rax: Some(42),
        expect_rdx: None,
        expect_xmm0: None,
        expect_mem: None,
    };
    let mut cpp = String::from("#include <time.h>\n");
    cpp.push_str(&emit_suite(&[case]));
    cpp.push_str(&table.emit_host_import());
    assert!(cpp.contains("host_import(g, 0x2058u)"));
    assert!(cpp.contains(&format!("static void guest_f_{GUEST_ENTRY_RVA:x}")));

    let dir = std::env::temp_dir().join(format!("er-recomp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guest.cpp");
    let bin = dir.join("guest");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(compile.status.success(), "clang failed\n{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&bin).output().expect("run");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "guest failed\nstderr {stderr}\nstdout {}", String::from_utf8_lossy(&run.stdout));
    assert!(stderr.contains("unimplemented import: KERNEL32.dll!DoesNotExist"), "{stderr}");
}

#[test]
fn os_guest_recompiles_and_checks_pointer_thunks() {
    let image = guest_program_os();
    let table = ThunkTable::from_pe(&image).expect("thunks");
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
    assert_eq!(unsupported, 0, "{:?}", module.functions);
    assert_eq!(module.entry, GUEST_ENTRY_RVA);

    let mut imports = Vec::new();
    for func in &module.functions {
        for insn in &func.insns {
            for op in &insn.ops {
                if let Ir::Import { iat_rva } = op {
                    imports.push(*iat_rva);
                }
            }
        }
    }
    assert_eq!(
        imports,
        vec![
            OS_IAT_QPF,
            OS_IAT_QPC,
            OS_IAT_VIRTUAL_ALLOC,
            OS_IAT_GET_MODULE_HANDLE_A,
            OS_IAT_GET_PROC_ADDRESS,
            OS_IAT_LOAD_LIBRARY_A,
        ]
    );

    let (base, mem) = map_flat(&image).expect("map");
    let freq = runtime::clock::query_performance_frequency();
    let case = Case {
        name: "osguest".into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: [0; 16],
        xmm0: 0,
        xmm1: 0,
        xmm2: 0,
        mem,
        mem_base: base,
        gs30: 0,
        expect_rax: Some(42),
        expect_rdx: None,
        expect_xmm0: None,
        expect_mem: Some((base + OS_FREQ_RVA as u64, freq)),
    };
    let mut cpp = String::from("#include <time.h>\n");
    cpp.push_str(&emit_suite(&[case]));
    cpp.push_str(&table.emit_host_import());

    let dir = std::env::temp_dir().join(format!("er-recomp-os-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guest.cpp");
    let bin = dir.join("guest");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(compile.status.success(), "clang failed\n{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&bin).output().expect("run");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "guest failed\nstderr {stderr}\nstdout {}",
        String::from_utf8_lossy(&run.stdout)
    );
    assert!(!stderr.contains("unimplemented import"), "{stderr}");
}

fn slots(base: u32, names: &[&str]) -> Vec<u32> {
    (0..names.len() as u32).map(|index| base + index * 8).collect()
}

fn recomp_returns_42(stem: &str, image: Vec<u8>, imports: &[u32]) {
    recomp_with_root(stem, image, imports, None);
}

fn recomp_with_root(stem: &str, image: Vec<u8>, imports: &[u32], file_root: Option<&std::path::Path>) {
    let mut table = ThunkTable::from_pe(&image).expect("thunks");
    if let Some(root) = file_root {
        table.set_file_root(root);
    }
    let module = lift_image(&image).unwrap_or_else(|e| panic!("lift: {e}"));
    let unsupported: usize = module.functions.iter().map(|f| f.unsupported).sum();
    assert_eq!(unsupported, 0, "{:?}", module.functions);
    assert_eq!(module.entry, GUEST_ENTRY_RVA);

    let mut got = Vec::new();
    for func in &module.functions {
        for insn in &func.insns {
            for op in &insn.ops {
                if let Ir::Import { iat_rva } = op {
                    got.push(*iat_rva);
                }
            }
        }
    }
    assert_eq!(got, imports, "{stem}");

    let (base, mem) = map_flat(&image).expect("map");
    let case = Case {
        name: stem.into(),
        funcs: function_map(&module),
        entry: module.entry,
        image_base: module.image_base,
        gpr: [0; 16],
        xmm0: 0,
        xmm1: 0,
        xmm2: 0,
        mem,
        mem_base: base,
        gs30: 0,
        expect_rax: Some(42),
        expect_rdx: None,
        expect_xmm0: None,
        expect_mem: None,
    };
    let mut cpp = String::from("#include <time.h>\n");
    cpp.push_str(&emit_suite(&[case]));
    cpp.push_str(&table.emit_host_import());

    let dir = std::env::temp_dir().join(format!("er-recomp-{stem}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("guest.cpp");
    let bin = dir.join("guest");
    std::fs::write(&src, &cpp).unwrap();
    let compile = Command::new("clang")
        .args(["-arch", "arm64", "-O2", "-std=c++17", "-o"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("clang");
    assert!(compile.status.success(), "clang failed\n{}", String::from_utf8_lossy(&compile.stderr));
    let run = Command::new(&bin).output().expect("run");
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "guest failed\nstderr {stderr}\nstdout {}",
        String::from_utf8_lossy(&run.stdout)
    );
    assert!(!stderr.contains("unimplemented import"), "{stderr}");
}

#[test]
fn crt_guest_recompiles_and_checks_heap_tls_and_protect() {
    recomp_returns_42("crt", guest_program_crt(), &slots(CRT_IAT, CRT_NAMES));
}

#[test]
fn startup_guest_recompiles_and_checks_strings() {
    recomp_returns_42("startup", guest_program_startup(), &slots(STARTUP_IAT, STARTUP_NAMES));
}

#[test]
fn window_guest_recompiles_and_checks_user32() {
    recomp_returns_42("window", guest_program_window(), &slots(WINDOW_IAT, WINDOW_NAMES));
}

#[test]
fn steam_guest_recompiles_and_checks_offline_init() {
    recomp_returns_42("steam", guest_program_steam(), &slots(STEAM_IAT, STEAM_NAMES));
}

#[test]
fn file_guest_recompiles_and_reads_guest_txt() {
    let root = std::env::temp_dir().join(format!("er-recomp-file-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    let names = slots(FILE_IAT, FILE_NAMES);
    let imports = [names[0], names[1], names[2], names[3], names[3], names[4]];
    recomp_with_root("file", guest_program_file(), &imports, Some(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn tick_guest_recompiles_and_compares_two_counts() {
    let imports = slots(TICK_IAT, TICK_NAMES);
    recomp_returns_42("tick", guest_program_tick(), &[imports[0], imports[0]]);
}

#[test]
fn message_guest_recompiles_and_checks_the_queue() {
    recomp_returns_42("message", guest_program_message(), &slots(MSG_IAT, MSG_NAMES));
}

#[test]
fn dir_guest_recompiles_and_lists_the_root() {
    let root = std::env::temp_dir().join(format!("er-recomp-dir-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    std::fs::write(root.join("Note.dat"), b"ab").unwrap();
    let names = slots(DIR_IAT, DIR_NAMES);
    let imports = [names[0], names[1], names[2], names[2], names[3], names[4], names[5], names[5], names[6]];
    recomp_with_root("dir", guest_program_dir(), &imports, Some(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn path_guest_recompiles_and_changes_directory() {
    let root = std::env::temp_dir().join(format!("er-recomp-path-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("Game")).unwrap();
    let names = slots(PATH_IAT, PATH_NAMES);
    let imports = [names[0], names[1], names[0], names[2], names[1], names[0]];
    recomp_with_root("path", guest_program_path(), &imports, Some(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn proc_guest_recompiles_and_checks_ids() {
    let names = slots(PROC_IAT, PROC_NAMES);
    let imports = [names[0], names[0], names[1], names[1], names[2], names[2], names[3]];
    recomp_returns_42("proc", guest_program_proc(), &imports);
}

#[test]
fn event_guest_recompiles_and_waits() {
    let names = slots(EVENT_IAT, EVENT_NAMES);
    let imports = [names[0], names[3], names[3], names[1], names[3], names[0], names[3], names[1], names[3], names[3], names[2], names[3]];
    recomp_returns_42("event", guest_program_event(), &imports);
}

#[test]
fn env_guest_recompiles_and_reads_path() {
    let names = slots(ENV_IAT, ENV_NAMES);
    let imports = [names[0], names[1], names[0], names[0], names[2], names[3], names[1], names[0]];
    recomp_returns_42("env", guest_program_env(), &imports);
}

#[test]
fn pseudo_guest_recompiles_and_checks_handles() {
    let names = slots(PSEUDO_IAT, PSEUDO_NAMES);
    let imports = [names[0], names[0], names[1], names[1]];
    recomp_returns_42("pseudo", guest_program_pseudo(), &imports);
}

#[test]
fn write_guest_recompiles_and_writes_a_file() {
    let root = std::env::temp_dir().join(format!("er-recomp-write-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    recomp_with_root("write", guest_program_write(), &slots(WRITE_IAT, WRITE_NAMES), Some(&root));
    assert_eq!(std::fs::read(root.join("out.txt")).unwrap(), b"Yo");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn time_guest_recompiles_and_converts_the_epoch() {
    recomp_returns_42("time", guest_program_time(), &slots(TIME_IAT, TIME_NAMES));
}

#[test]
fn query_guest_recompiles_and_reads_the_image() {
    recomp_returns_42("query", guest_program_query(), &slots(QUERY_IAT, QUERY_NAMES));
}

#[test]
fn cp_guest_recompiles_and_checks_utf8() {
    let names = slots(CP_IAT, CP_NAMES);
    let imports = [names[0], names[1], names[2], names[2]];
    recomp_returns_42("cp", guest_program_cp(), &imports);
}

#[test]
fn console_guest_recompiles_and_sets_the_input_mode() {
    let names = slots(CONSOLE_IAT, CONSOLE_NAMES);
    let imports = [names[0], names[1], names[2], names[1], names[0]];
    recomp_returns_42("console", guest_program_console(), &imports);
}

#[test]
fn mkdir_guest_recompiles_and_edits_the_root() {
    let root = std::env::temp_dir().join(format!("er-recomp-mkdir-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("note.txt"), b"x").unwrap();
    recomp_with_root("mkdir", guest_program_mkdir(), &slots(MKDIR_IAT, MKDIR_NAMES), Some(&root));
    assert!(!root.join("note.txt").exists());
    assert!(!root.join("Save").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn copy_guest_recompiles_and_renames_under_the_root() {
    let root = std::env::temp_dir().join(format!("er-recomp-copy-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    recomp_with_root("copy", guest_program_copy(), &slots(COPY_IAT, COPY_NAMES), Some(&root));
    assert_eq!(std::fs::read(root.join("final.txt")).unwrap(), b"Hi");
    assert!(!root.join("copy.txt").exists());
    assert!(!root.join("moved.txt").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn end_guest_recompiles_and_truncates_the_file() {
    let root = std::env::temp_dir().join(format!("er-recomp-end-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    recomp_with_root("end", guest_program_end(), &slots(END_IAT, END_NAMES), Some(&root));
    assert!(std::fs::read(root.join("guest.txt")).unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn conio_guest_recompiles_and_reads_the_console() {
    let names = slots(CONIO_IAT, CONIO_NAMES);
    let imports = [names[0], names[1], names[2], names[1], names[3], names[4], names[1]];
    recomp_returns_42("conio", guest_program_conio(), &imports);
}

#[test]
fn locale_guest_recompiles_and_compares_strings() {
    let names = slots(LOCALE_IAT, LOCALE_NAMES);
    let imports = [names[0], names[1], names[2], names[2]];
    recomp_returns_42("locale", guest_program_locale(), &imports);
}

#[test]
fn thread_guest_recompiles_and_records_a_suspended_thread() {
    let names = slots(THREAD_IAT, THREAD_NAMES);
    let imports = [names[0], names[1], names[1], names[2], names[3]];
    recomp_returns_42("thread", guest_program_thread(), &imports);
}

#[test]
fn pipe_guest_recompiles_and_opens_a_pipe() {
    recomp_returns_42("pipe", guest_program_pipe(), &slots(PIPE_IAT, PIPE_NAMES));
}

#[test]
fn disk_guest_recompiles_and_reads_free_space() {
    let root = std::env::temp_dir().join(format!("er-recomp-disk-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    recomp_with_root("disk", guest_program_disk(), &slots(DISK_IAT, DISK_NAMES), Some(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn io_guest_recompiles_and_cancels_a_pipe() {
    let root = std::env::temp_dir().join(format!("er-recomp-io-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    recomp_with_root("io", guest_program_io(), &slots(IO_IAT, IO_NAMES), Some(&root));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn handle_guest_recompiles_and_duplicates_a_pipe() {
    recomp_returns_42("handle", guest_program_handle(), &slots(HANDLE_IAT, HANDLE_NAMES));
}

#[test]
fn map_guest_recompiles_and_lowercases_ab() {
    recomp_returns_42("map", guest_program_map(), &slots(MAP_IAT, MAP_NAMES));
}

#[test]
fn lcid_guest_recompiles_and_reads_the_invariant_locale() {
    recomp_returns_42("lcid", guest_program_lcid(), &slots(LCID_IAT, LCID_NAMES));
}

#[test]
fn date_guest_recompiles_and_formats_a_stamp() {
    let names = slots(DATE_IAT, DATE_NAMES);
    let imports = [names[0], names[1], names[1], names[1], names[1], names[2], names[2], names[2]];
    recomp_returns_42("date", guest_program_date(), &imports);
}

#[test]
fn sysinfo_guest_recompiles_and_reads_the_fixed_name() {
    let names = slots(SYSINFO_IAT, SYSINFO_NAMES);
    let imports = [names[0], names[0], names[1], names[1]];
    recomp_returns_42("sysinfo", guest_program_sysinfo(), &imports);
}

#[test]
fn debug_guest_recompiles_and_copies_hi() {
    recomp_returns_42("debug", guest_program_debug(), &slots(DEBUG_IAT, DEBUG_NAMES));
}

#[test]
fn zone_guest_recompiles_and_keeps_utc() {
    recomp_returns_42("zone", guest_program_zone(), &slots(ZONE_IAT, ZONE_NAMES));
}

#[test]
fn exc_guest_recompiles_and_records_a_filter() {
    recomp_returns_42("exc", guest_program_exc(), &slots(EXC_IAT, EXC_NAMES));
}

#[test]
fn rtl_guest_recompiles_and_finds_no_unwind_entry() {
    recomp_returns_42("rtl", guest_program_rtl(), &slots(RTL_IAT, RTL_NAMES));
}

#[test]
fn unw_guest_recompiles_and_keeps_the_context() {
    recomp_returns_42("unw", guest_program_unw(), &slots(UNW_IAT, UNW_NAMES));
}

#[test]
fn cookie_guest_recompiles_and_round_trips_a_pointer() {
    recomp_returns_42("cookie", guest_program_cookie(), &slots(COOKIE_IAT, COOKIE_NAMES));
}

#[test]
fn search_guest_recompiles_and_names_a_temp_file() {
    let root = std::env::temp_dir().join(format!("er-recomp-search-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("Game")).unwrap();
    std::fs::write(root.join("guest.txt"), b"Hi").unwrap();
    recomp_with_root("search", guest_program_search(), &slots(SEARCH_IAT, SEARCH_NAMES), Some(&root));
    assert!(!root.join("Game").join("er0001.TMP").exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn timer_queue_guest_recompiles_and_records_timers() {
    let names = slots(TIMER_QUEUE_IAT, TIMER_QUEUE_NAMES);
    let imports = [names[0], names[1], names[1], names[2], names[3]];
    recomp_returns_42("timer_queue", guest_program_timer_queue(), &imports);
}

#[test]
fn proc_info_guest_recompiles_and_reports_fixed_system_info() {
    recomp_returns_42("proc_info", guest_program_proc_info(), &slots(PROC_INFO_IAT, PROC_INFO_NAMES));
}

#[test]
fn wait_info_guest_recompiles_and_reports_fixed_version() {
    recomp_returns_42("wait_info", guest_program_wait_info(), &slots(WAIT_INFO_IAT, WAIT_INFO_NAMES));
}

#[test]
fn slist_guest_recompiles_and_round_trips_entries() {
    let names = slots(SLIST_IAT, SLIST_NAMES);
    let imports = [names[1], names[3], names[1], names[0], names[2], names[3], names[0]];
    recomp_returns_42("slist", guest_program_slist(), &imports);
}

#[test]
fn cleanup_guest_recompiles_and_records_apcs() {
    recomp_returns_42("cleanup", guest_program_cleanup(), &slots(CLEANUP_IAT, CLEANUP_NAMES));
}

#[test]
fn ver_global_guest_recompiles_and_checks_conditions_and_global_locks() {
    recomp_returns_42("ver_global", guest_program_ver_global(), &slots(VER_GLOBAL_IAT, VER_GLOBAL_NAMES));
}

#[test]
fn local_affinity_guest_recompiles_and_tracks_memory_and_masks() {
    let names = slots(LOCAL_AFFINITY_IAT, LOCAL_AFFINITY_NAMES);
    let imports = [names[0], names[1], names[1], names[2], names[3], names[3]];
    recomp_returns_42("local_affinity", guest_program_local_affinity(), &imports);
}

#[test]
fn fiber_guest_recompiles_and_records_a_fiber() {
    recomp_returns_42("fiber", guest_program_fiber(), &slots(FIBER_IAT, FIBER_NAMES));
}

#[test]
fn heap_info_guest_recompiles_and_walks_one_block() {
    let names = slots(HEAP_INFO_IAT, HEAP_INFO_NAMES);
    let imports = [names[0], names[1], names[2], names[3], names[4], names[4]];
    recomp_returns_42("heap_info", guest_program_heap_info(), &imports);
}
