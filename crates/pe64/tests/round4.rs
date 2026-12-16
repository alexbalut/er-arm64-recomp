#[path = "common/round4.rs"]
mod fx;
use pe64::*;

fn load() -> (Vec<u8>, PeImage) {
    let b = fx::build();
    let img = parse(&b).expect("parse");
    (b, img)
}

#[test]
fn default_pair_selection() {
    let (b, img) = load();
    let s = flow::select_pair(&img, &b, None, None).unwrap();
    assert_eq!((s.from, s.to), (0, 2));
}

#[test]
fn detours_counts_primary_functions() {
    let (b, img) = load();
    let r = flow::analyze_detours(&img, &b, None, None);
    assert_eq!((r.from, r.to), (Some(0), Some(2)));
    assert_eq!(r.raw_pdata_entries, 9);
    assert_eq!(r.chained_entries, 2);
    assert_eq!(r.unresolved_chains, 0);
    // 9 raw entries - 2 chained fragments merged = 7 primaries
    assert_eq!(r.functions, 7);
    assert_eq!(r.clean, 1);
    assert_eq!(r.patched, 6);
    assert_eq!(r.sites_total, 11);
    assert_eq!(r.sites_outside_functions, 1);
    assert_eq!(r.sites_at_entry, 1);
    assert_eq!(r.sites_near_entry, 1);
    assert_eq!(r.sites_mid, 8);
    // histogram: functions with 1 site: entry, near, fragment, overlap = 4; 2 sites: 1; 4 sites: 1
    assert_eq!(r.histogram, [4, 1, 0, 1, 0, 0]);
    // the overlapping chained entry makes one site lie in two raw entries, but one primary
    assert_eq!(r.sites_in_multiple_raw_entries, 1);
    assert_eq!(r.sites_in_multiple_primaries, 0);
    // clean bytes: 0x40; patched: rest of primaries' ranges
    assert_eq!(r.clean_bytes, 0x40);
    let f = r.patched_functions.iter().find(|f| f.begin == 0x1140).unwrap();
    assert_eq!(f.end, 0x11C0);
    assert_eq!(f.offsets, vec![0x50]);
    let f = r.patched_functions.iter().find(|f| f.begin == 0x1300).unwrap();
    assert_eq!(f.site_count, 4);
    assert_eq!(f.offsets, vec![0x10, 0x30, 0x50, 0x70]);
}

#[test]
fn stubs_cluster_shapes_despite_different_rel32() {
    let (b, img) = load();
    let r = flow::analyze_stubs(&img, &b, None, None, 32, 20);
    // distinct targets: 4000,4020,4040,4060,4080,4100,5100 = 7
    assert_eq!(r.distinct_targets, 7);
    assert_eq!(r.readable_targets, 7);
    let a = r.clusters.iter().find(|c| c.pattern.starts_with("48 8D 64 24 F8 9C 50 E9 ?? ?? ?? ??")).unwrap();
    assert_eq!(a.count, 4, "{:?}", r.clusters.iter().map(|c| (&c.pattern, c.count)).collect::<Vec<_>>());
    let bb = r.clusters.iter().find(|c| c.pattern.starts_with("50 51 48 B8")).unwrap();
    assert_eq!(bb.count, 2);
    assert!(bb.pattern.contains("48 B8 ?? ?? ?? ?? ?? ?? ?? ??"), "{}", bb.pattern);
    assert_eq!(r.partially_decoded, 1);
    assert_eq!(r.fully_decoded, 6);
    assert!(r.pattern_clusters <= 3);
    assert_eq!(r.clusters[0].count, 4);
    assert!(r.targets_high_entropy_blocks >= 1, "high {} normal {}", r.targets_high_entropy_blocks, r.targets_normal_blocks);
    assert_eq!(r.targets_high_entropy_blocks + r.targets_normal_blocks, 7);
}

#[test]
fn buckets_for_source_without_pdata() {
    let (b, img) = load();
    assert!(!flow::section_has_pdata(&img, &b, 2));
    assert!(flow::section_has_pdata(&img, &b, 0));
    let r = flow::analyze_buckets(&img, &b, 2, 0, 4096, 20);
    assert_eq!(r.sites, 5);
    assert_eq!(r.distinct_targets, 5);
    assert_eq!(r.buckets_with_sites, 2);
    assert_eq!(r.top[0], (0x4000, 4, 4));
    let r2 = flow::analyze_buckets(&img, &b, 2, 0, 65536, 20);
    assert_eq!(r2.buckets_with_sites, 1);
    assert_eq!(r.top[1], (0x5000, 1, 1));
}

#[test]
fn pairing_rate() {
    let (b, img) = load();
    let r = flow::analyze_pairing(&img, &b, None, None);
    assert_eq!((r.a, r.b), (Some(0), Some(2)));
    assert_eq!(r.forward_sites, 11);
    assert_eq!(r.reverse_sites, 5);
    assert_eq!(r.reverse_sites_paired, 2);
    assert_eq!(r.reverse_distinct_targets, 5);
    assert_eq!(r.reverse_distinct_paired, 2);
    assert_eq!(r.forward_sites_with_return, 2);
    assert_eq!(r.reverse_sites_near_miss, 1);
    assert_eq!(r.reverse_distinct_near_miss, 1);
}

#[test]
fn window_reads_are_bounds_checked() {
    let (b, img) = load();
    let w = flow::read_window(&img, &b, 0x61F0, 32);
    assert_eq!(w.len(), 16);
    assert!(flow::read_window(&img, &b, 0x7FFF_0000, 32).is_empty());
}
