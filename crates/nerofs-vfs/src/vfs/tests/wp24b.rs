// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! WP-2.4b tests: semantic profiles (`Posix`, `Windows`, `Mixed`), Unicode 18.0 casefold/NFD index
//! (`C`, `ADR-0015`), `PC-10..PC-16`, `PC-88`, `TM-PT-05`, zero-plaintext verification of encrypted
//! `C` keys/values, `prop_casefold_idempotent` (10,000+ strings), and crash-point verification on
//! both `SimData` and `ObjectData`.

use std::ops::Bound;
use std::sync::Arc;

use nerofs_core::ErrorKind;
use nerofs_core::crypto::{DatasetKey, DomainKey};
use nerofs_core::id::{DomainId, InodeId};
use nerofs_core::rand::{Rng, SeededRng};
use nerofs_core::time::ManualClock;
use nerofs_journal::dir::JournalDir;
use nerofs_journal::sim::{CrashMode as DirCrash, SimDir};
use nerofs_metadata::engine::{MetadataEngine, ReadTxn};
use nerofs_metadata::mem::MemEngine;
use nerofs_metadata::schema::{
    PREFIX_CASEFOLD, PREFIX_COOKIE, PREFIX_DIRENT, SemanticProfile, SmbNameCheck, SmbNameReason,
    fold_name_bytes, fold_name_key, is_smb_representable, smb_map_private_use,
    smb_unmap_private_use, validate_utf16_name,
};
use nerofs_storage::object::cdc::ChunkPolicy;
use nerofs_storage::object::tier::{LocalTier, SimObject, SimObjectCrashMode};

use super::crash::Stack;
use super::{DATASET, START_NANOS, dyn_clock, kind, manual_options, root};
use crate::crypto::DatasetCrypto;
use crate::data_object::ObjectData;
use crate::vfs::{Vfs, VfsOptions};

const ROOT: InodeId = InodeId::ROOT;
type ObjVfs = Vfs<MemEngine, SimDir, ObjectData<SimObject>>;

fn make_crypto(seed: u64) -> Arc<DatasetCrypto> {
    let mut rng = SeededRng::new(seed);
    let dk = DatasetKey::random(&mut rng).unwrap();
    let domk = DomainKey::random(&mut rng).unwrap();
    Arc::new(
        DatasetCrypto::new_single_domain(
            DATASET,
            DomainId::from_bytes([0x4B; 16]),
            &dk,
            &domk,
            Box::new(SeededRng::new(seed.wrapping_add(1))),
        )
        .unwrap(),
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_prefix(engine: &MemEngine, prefix: u8) -> usize {
    let r = engine.read().unwrap();
    r.range(
        Bound::Included(&[prefix][..]),
        Bound::Excluded(&[prefix + 1][..]),
        usize::MAX,
    )
    .unwrap()
    .len()
}

fn all_raw_bytes(engine: &MemEngine, dir: &SimDir) -> Vec<u8> {
    let mut out = Vec::new();
    let r = engine.read().unwrap();
    for (k, v) in r
        .range(Bound::Unbounded, Bound::Unbounded, usize::MAX)
        .unwrap()
    {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    for name in dir.list().unwrap() {
        let f = dir.open(&name).unwrap();
        out.extend_from_slice(&nerofs_journal::dir::JournalFile::read_all(&f).unwrap());
    }
    out
}

fn profile_opts(profile: SemanticProfile, crypto: Option<Arc<DatasetCrypto>>) -> VfsOptions {
    VfsOptions {
        profile,
        crypto,
        ..manual_options()
    }
}

struct ObjStack {
    engine: Arc<MemEngine>,
    dir: SimDir,
    pack_backend: SimObject,
    clock: Arc<ManualClock>,
}

impl ObjStack {
    fn new() -> Self {
        Self {
            engine: Arc::new(MemEngine::new()),
            dir: SimDir::new(),
            pack_backend: SimObject::new(),
            clock: Arc::new(ManualClock::new(START_NANOS)),
        }
    }

    fn open(&self, opts: VfsOptions) -> ObjVfs {
        let tier = LocalTier::open(self.pack_backend.clone(), DATASET, 64 << 20, 64 << 10).unwrap();
        let data = Arc::new(ObjectData::new(
            tier,
            DATASET,
            opts.crypto.clone(),
            ChunkPolicy::TestSmallFastCdc,
            1 << 30,
        ));
        Vfs::open(
            Arc::clone(&self.engine),
            self.dir.clone(),
            data,
            DATASET,
            dyn_clock(&self.clock),
            opts,
        )
        .unwrap()
    }
}

#[test]
fn pc10_utf8_and_utf16_surrogate_rules() {
    let r = root();
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    // Non-UTF-8 refused on create, NotFound on lookup.
    assert_eq!(
        kind(v.create(&r, ROOT, &[0xFF, 0xFE], 0o644)),
        ErrorKind::InvalidArgument
    );
    assert_eq!(kind(v.lookup(&r, ROOT, &[0xFF, 0xFE])), ErrorKind::NotFound);
    // Unpaired UTF-16 surrogates refused.
    assert_eq!(
        kind(validate_utf16_name(&[b'a' as u16, 0xD800])),
        ErrorKind::InvalidArgument
    );
    assert_eq!(
        kind(validate_utf16_name(&[0xDC01])),
        ErrorKind::InvalidArgument
    );
    // Valid surrogate pair round-trips.
    let emoji = validate_utf16_name(&[0xD83D, 0xDE80]).unwrap();
    let created = v.create(&r, ROOT, &emoji, 0o644).unwrap();
    assert_eq!(v.lookup(&r, ROOT, &emoji).unwrap().ino, created.ino);
    v.close().unwrap();
}

#[test]
fn pc11_pc12_pc13_casefold_nfd_collision_and_zero_plaintext() {
    let r = root();
    for profile in [SemanticProfile::Windows, SemanticProfile::Mixed] {
        for enc in [false, true] {
            let crypto = enc.then(|| make_crypto(if enc { 101 } else { 0 }));
            let s = Stack::new();
            let opts = profile_opts(profile, crypto.clone());
            let v = s.open(opts.clone()).unwrap();
            assert_eq!(v.profile(), profile);
            assert!(v.pathconf().case_insensitive);
            assert!(v.pathconf().case_preserving);

            // Create NFC file and verify NFD & uppercase lookup resolve to it.
            let nfc = "Caf\u{00E9}_CANARY_9821".as_bytes();
            let nfd = "cafe\u{0301}_canary_9821".as_bytes();
            let f = v.create(&r, ROOT, nfc, 0o644).unwrap();
            assert_eq!(v.lookup(&r, ROOT, nfd).unwrap().ino, f.ino);
            assert_eq!(
                v.lookup(&r, ROOT, "CAF\u{00C9}_CANARY_9821".as_bytes())
                    .unwrap()
                    .ino,
                f.ino
            );

            // Collision refused on create, mkdir, symlink, link (PC-13).
            assert_eq!(
                kind(v.create(&r, ROOT, nfd, 0o644)),
                ErrorKind::AlreadyExists
            );
            assert_eq!(
                kind(v.mkdir(&r, ROOT, "CAF\u{00C9}_CANARY_9821".as_bytes(), 0o755)),
                ErrorKind::AlreadyExists
            );
            assert_eq!(
                kind(v.symlink(&r, ROOT, nfd, b"/tmp")),
                ErrorKind::AlreadyExists
            );
            assert_eq!(kind(v.link(&r, f.ino, ROOT, nfd)), ErrorKind::AlreadyExists);

            // Exclusive create retransmission finds the same inode & keeps stored spelling.
            let ver = [0xAA; 8];
            let (ex, created) = v
                .create_exclusive(&r, ROOT, b"ExclCase.txt", 0o644, ver)
                .unwrap();
            assert!(created);
            let (ex2, created2) = v
                .create_exclusive(&r, ROOT, b"exclcase.txt", 0o644, ver)
                .unwrap();
            assert!(!created2);
            assert_eq!(ex.ino, ex2.ino);
            let page = v.readdir(&r, ROOT, 0, 0, 100).unwrap();
            assert!(page.entries.iter().any(|e| e.name == b"ExclCase.txt"));
            assert!(page.entries.iter().any(|e| e.name == nfc));

            v.checkpoint().unwrap();
            assert_eq!(
                count_prefix(&s.engine.inner, PREFIX_DIRENT),
                count_prefix(&s.engine.inner, PREFIX_CASEFOLD)
            );
            assert_eq!(
                count_prefix(&s.engine.inner, PREFIX_DIRENT),
                count_prefix(&s.engine.inner, PREFIX_COOKIE)
            );

            if enc {
                let raw = all_raw_bytes(&s.engine.inner, &s.dir);
                assert!(!contains_subslice(&raw, b"CANARY_9821"));
                assert!(!contains_subslice(&raw, b"canary_9821"));
                assert!(!contains_subslice(&raw, b"ExclCase"));
                assert!(!contains_subslice(&raw, b"exclcase"));
            }

            // Unlink by alternate case removes D, R, and C cleanly.
            v.unlink(&r, ROOT, nfd).unwrap();
            v.unlink(&r, ROOT, b"EXCLCASE.TXT").unwrap();
            v.checkpoint().unwrap();
            assert_eq!(count_prefix(&s.engine.inner, PREFIX_DIRENT), 0);
            assert_eq!(count_prefix(&s.engine.inner, PREFIX_COOKIE), 0);
            assert_eq!(count_prefix(&s.engine.inner, PREFIX_CASEFOLD), 0);
            v.close().unwrap();

            // Reopening with wrong profile fails with InvalidConfig.
            let err = s.open(profile_opts(SemanticProfile::Posix, crypto));
            assert_eq!(kind(err), ErrorKind::InvalidConfig);
        }
    }
}

#[test]
fn case_only_rename_and_cross_case_replace_rename() {
    let r = root();
    for enc in [false, true] {
        let crypto = enc.then(|| make_crypto(if enc { 202 } else { 0 }));
        let s = Stack::new();
        let opts = profile_opts(SemanticProfile::Windows, crypto);
        let v = s.open(opts.clone()).unwrap();

        let f1 = v.create(&r, ROOT, b"FooBar.txt", 0o644).unwrap();
        // Same-directory case-only rename updates stored spelling atomically.
        v.rename(&r, ROOT, b"FooBar.txt", ROOT, b"foobar.txt")
            .unwrap();
        assert_eq!(v.lookup(&r, ROOT, b"FOOBAR.TXT").unwrap().ino, f1.ino);
        let page = v.readdir(&r, ROOT, 0, 0, 100).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, b"foobar.txt");

        // Cross-case replacing rename: rename `other` onto `FOOBAR.TXT` (existing `foobar.txt`).
        let f2 = v.create(&r, ROOT, b"other", 0o644).unwrap();
        v.rename(&r, ROOT, b"other", ROOT, b"FOOBAR.TXT").unwrap();
        assert_eq!(v.lookup(&r, ROOT, b"foobar.txt").unwrap().ino, f2.ino);
        let page = v.readdir(&r, ROOT, 0, 0, 100).unwrap();
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].name, b"FOOBAR.TXT");
        assert_eq!(kind(v.getattr(f1.ino)), ErrorKind::Stale);

        v.checkpoint().unwrap();
        assert_eq!(count_prefix(&s.engine.inner, PREFIX_DIRENT), 1);
        assert_eq!(count_prefix(&s.engine.inner, PREFIX_COOKIE), 1);
        assert_eq!(count_prefix(&s.engine.inner, PREFIX_CASEFOLD), 1);
        v.close().unwrap();

        // Reopen verifies persistence & zero dangling keys.
        let v = s.open(opts).unwrap();
        assert_eq!(v.lookup(&r, ROOT, b"FoObAr.TxT").unwrap().ino, f2.ino);
        v.close().unwrap();
    }
}

#[test]
fn pc14_pc88_profile_switch_preflight_refusal_and_migration() {
    let r = root();
    let crypto = make_crypto(303);
    let s = Stack::new();
    let v = s
        .open(profile_opts(
            SemanticProfile::Posix,
            Some(Arc::clone(&crypto)),
        ))
        .unwrap();
    assert_eq!(v.profile(), SemanticProfile::Posix);
    assert!(!v.pathconf().case_insensitive);

    v.create(&r, ROOT, b"Readme.md", 0o644).unwrap();
    v.create(&r, ROOT, b"readme.md", 0o644).unwrap();
    v.create(&r, ROOT, b"bad:name", 0o644).unwrap();

    // Preflight POSIX -> Windows flags both collision and Windows-illegal name.
    let pf = v
        .preflight_profile_switch(SemanticProfile::Windows)
        .unwrap();
    assert!(!pf.is_clean());
    assert_eq!(pf.collisions.len(), 1);
    assert_eq!(pf.windows_illegal.len(), 1);
    assert_eq!(
        kind(v.switch_profile(SemanticProfile::Mixed)),
        ErrorKind::AlreadyExists
    );
    assert_eq!(
        kind(v.switch_profile(SemanticProfile::Windows)),
        ErrorKind::AlreadyExists
    );

    // Resolve collision, keep `bad:name`: Mixed succeeds, Windows still refuses.
    v.unlink(&r, ROOT, b"readme.md").unwrap();
    let pf_win = v
        .preflight_profile_switch(SemanticProfile::Windows)
        .unwrap();
    assert!(!pf_win.is_clean());
    assert_eq!(
        kind(v.switch_profile(SemanticProfile::Windows)),
        ErrorKind::InvalidArgument
    );
    assert!(
        v.preflight_profile_switch(SemanticProfile::Mixed)
            .unwrap()
            .is_clean()
    );
    v.switch_profile(SemanticProfile::Mixed).unwrap();
    assert_eq!(v.profile(), SemanticProfile::Mixed);
    assert!(v.pathconf().case_insensitive);
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_CASEFOLD), 2);
    assert!(v.lookup(&r, ROOT, b"README.MD").is_ok());

    // Switch back to Posix -> clears index C completely.
    v.switch_profile(SemanticProfile::Posix).unwrap();
    assert_eq!(v.profile(), SemanticProfile::Posix);
    assert_eq!(count_prefix(&s.engine.inner, PREFIX_CASEFOLD), 0);
    v.close().unwrap();

    // Reopen confirms Posix persisted cleanly.
    let v = s
        .open(profile_opts(SemanticProfile::Posix, Some(crypto)))
        .unwrap();
    assert_eq!(v.profile(), SemanticProfile::Posix);
    v.close().unwrap();
}

#[test]
fn pc15_posix_smb_lookup_exact_unique_and_ambiguous_not_found() {
    let r = root();
    let s = Stack::new();
    let v = s.open(manual_options()).unwrap();
    let a = v.create(&r, ROOT, b"Unique.txt", 0o644).unwrap();
    let b1 = v.create(&r, ROOT, b"Dup.txt", 0o644).unwrap();
    let b2 = v.create(&r, ROOT, b"dup.txt", 0o644).unwrap();

    // Unique casefold match succeeds.
    assert_eq!(
        v.lookup_smb_compat(&r, ROOT, b"unique.txt").unwrap().ino,
        a.ino
    );
    // Exact match wins even when another spelling collides.
    assert_eq!(
        v.lookup_smb_compat(&r, ROOT, b"Dup.txt").unwrap().ino,
        b1.ino
    );
    assert_eq!(
        v.lookup_smb_compat(&r, ROOT, b"dup.txt").unwrap().ino,
        b2.ino
    );
    // Ambiguous non-exact match returns NotFound (PC-15).
    assert_eq!(
        kind(v.lookup_smb_compat(&r, ROOT, b"DUP.TXT")),
        ErrorKind::NotFound
    );
    let cols = v.directory_casefold_collisions(ROOT).unwrap();
    assert_eq!(cols.len(), 1);
    assert_eq!(
        cols[0].names,
        vec![b"Dup.txt".to_vec(), b"dup.txt".to_vec()]
    );
    v.close().unwrap();
}

#[test]
fn pc16_windows_illegal_names_predicate_mapping_and_refusal() {
    let r = root();
    let s = Stack::new();
    let v = s
        .open(profile_opts(SemanticProfile::Windows, None))
        .unwrap();
    for bad in [
        &b"a\\b"[..],
        b"a:b",
        b"a*b",
        b"a?b",
        b"a\"b",
        b"a<b>c",
        b"a|b",
        b"space ",
        b"dot.",
        b"CON",
        b"prn.txt",
        b"lpt1",
        b"ctrl\x07",
    ] {
        assert_eq!(
            kind(v.create(&r, ROOT, bad, 0o644)),
            ErrorKind::InvalidArgument,
            "expected refusal for {bad:?}"
        );
    }
    assert_eq!(
        is_smb_representable(b"con.log"),
        SmbNameCheck::Unrepresentable(SmbNameReason::ReservedDeviceName)
    );
    let mapped = smb_map_private_use("foo:bar*baz");
    assert!(is_smb_representable(mapped.as_bytes()).is_representable());
    assert_eq!(smb_unmap_private_use(&mapped), "foo:bar*baz");
    v.close().unwrap();
}

#[test]
fn prop_casefold_idempotent_and_sec_unicode_collision() {
    // TM-PT-05 edge cases.
    assert_eq!(fold_name_key("caf\u{00E9}"), fold_name_key("cafe\u{0301}"));
    assert_eq!(fold_name_key("\u{03A3}"), fold_name_key("\u{03C2}"));
    assert_eq!(fold_name_key("I"), fold_name_key("i"));
    assert_ne!(fold_name_key("\u{0130}"), fold_name_key("i"));
    assert_ne!(fold_name_key("\u{0131}"), fold_name_key("i"));
    assert_ne!(fold_name_key("\u{00DF}"), fold_name_key("ss"));
    // Slash lookalikes stay distinct from ASCII '/'.
    assert_ne!(fold_name_key("\u{2044}"), fold_name_key("/"));
    assert_ne!(fold_name_key("\u{FF0F}"), fold_name_key("/"));

    // 10,000+ generated Unicode strings asserting strict idempotence.
    let alphabet: &[char] = &[
        'a', 'A', 'z', 'Z', 'i', 'I', '\u{0130}', '\u{0131}', 'e', 'E', '\u{00E9}', '\u{00C9}',
        '\u{0301}', '\u{0308}', '\u{0323}', '\u{03A3}', '\u{03C3}', '\u{03C2}', '\u{00DF}',
        '\u{1E9E}', '\u{212A}', 'k', 'K', '\u{00C5}', '\u{00E5}', '\u{030A}', '0', '_', '-',
    ];
    let mut rng = SeededRng::new(2_026_240);
    let mut next_usize = |bound: usize| -> usize {
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut b).unwrap();
        (u64::from_le_bytes(b) as usize) % bound
    };
    for _ in 0..10_000 {
        let len = 1 + next_usize(12);
        let mut s = String::with_capacity(len * 2);
        for _ in 0..len {
            s.push(alphabet[next_usize(alphabet.len())]);
        }
        let f1 = fold_name_key(&s);
        let f1_str = std::str::from_utf8(&f1).unwrap();
        let f2 = fold_name_key(f1_str);
        assert_eq!(f1, f2, "casefold not idempotent for {s:?}");
        assert_eq!(fold_name_bytes(s.as_bytes()).unwrap(), f1);
    }
}

#[test]
fn casefold_crash_points_create_rename_and_switch_profile() {
    let r = root();
    let crypto = make_crypto(404);
    let os = ObjStack::new();
    let mut rng = SeededRng::new(909);

    let opts = profile_opts(SemanticProfile::Mixed, Some(Arc::clone(&crypto)));
    let v = os.open(opts.clone());
    let a = v.create(&r, ROOT, b"Alpha.txt", 0o644).unwrap();
    let b = v.create(&r, ROOT, b"Beta.txt", 0o644).unwrap();
    v.rename(&r, ROOT, b"Alpha.txt", ROOT, b"alpha.txt")
        .unwrap();
    v.rename(&r, ROOT, b"Beta.txt", ROOT, b"ALPHA.TXT").unwrap();
    // Crash right after uncheckpointed case-only & cross-case replacing renames!
    drop(v);
    os.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
    os.pack_backend
        .crash(SimObjectCrashMode::PowerLoss)
        .unwrap();

    let v = os.open(opts);
    assert_eq!(v.lookup(&r, ROOT, b"alpha.txt").unwrap().ino, b.ino);
    assert_eq!(kind(v.getattr(a.ino)), ErrorKind::Stale);
    let page = v.readdir(&r, ROOT, 0, 0, 100).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, b"ALPHA.TXT");
    v.checkpoint().unwrap();
    assert_eq!(count_prefix(&os.engine, PREFIX_DIRENT), 1);
    assert_eq!(count_prefix(&os.engine, PREFIX_COOKIE), 1);
    assert_eq!(count_prefix(&os.engine, PREFIX_CASEFOLD), 1);

    // Switch to Posix and crash immediately.
    v.switch_profile(SemanticProfile::Posix).unwrap();
    drop(v);
    os.dir.crash(DirCrash::ProcessKill, &mut rng).unwrap();
    let v = os.open(profile_opts(SemanticProfile::Posix, Some(crypto)));
    assert_eq!(v.profile(), SemanticProfile::Posix);
    assert_eq!(count_prefix(&os.engine, PREFIX_CASEFOLD), 0);
    assert_eq!(v.lookup(&r, ROOT, b"ALPHA.TXT").unwrap().ino, b.ino);
    assert_eq!(kind(v.lookup(&r, ROOT, b"alpha.txt")), ErrorKind::NotFound);
    v.close().unwrap();
}

#[test]
fn wp24b_g2_regressions() {
    use nerofs_core::id::{DatasetId, Lsn};
    use nerofs_metadata::schema::{FormatRecord, UNICODE_CASEFOLD_VERSION, format_key};

    let r = root();

    // Non-canonical src_name case-only rename + hard-link same-inode rename in mixed (I-1, M-6).
    let s = Stack::new();
    let v = s.open(profile_opts(SemanticProfile::Mixed, None)).unwrap();
    let f = v.create(&r, ROOT, b"FooBar.txt", 0o644).unwrap();
    v.rename(&r, ROOT, b"foobar.txt", ROOT, b"FOOBAR.TXT")
        .unwrap();
    assert_eq!(v.lookup(&r, ROOT, b"FooBar.txt").unwrap().ino, f.ino);
    let page = v.readdir(&r, ROOT, 0, 0, 100).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].name, b"FOOBAR.TXT");

    // In POSIX hard-link semantics, renaming Foo -> BAR when Foo and bar share an inode is a no-op.
    let s2 = Stack::new();
    let vp = s2.open(manual_options()).unwrap();
    let h = vp.create(&r, ROOT, b"Foo", 0o644).unwrap();
    vp.link(&r, h.ino, ROOT, b"bar").unwrap();
    vp.switch_profile(SemanticProfile::Mixed).unwrap();
    vp.rename(&r, ROOT, b"Foo", ROOT, b"BAR").unwrap();
    let page2 = vp.readdir(&r, ROOT, 0, 0, 100).unwrap();
    let names2: Vec<&[u8]> = page2.entries.iter().map(|e| e.name.as_slice()).collect();
    assert!(names2.contains(&b"Foo".as_slice()));
    assert!(names2.contains(&b"bar".as_slice()));
    assert!(!names2.contains(&b"BAR".as_slice()));
    vp.close().unwrap();
    v.close().unwrap();

    // Reserved device names: trailing space before ext, CONIN$/CONOUT$, superscript digits (M-2).
    for dev in [
        "CON .txt",
        "conin$",
        "CONOUT$",
        "COM\u{00B2}",
        "LPT\u{00B9}",
        "com\u{00B3}.log",
    ] {
        assert_eq!(
            is_smb_representable(dev.as_bytes()),
            SmbNameCheck::Unrepresentable(SmbNameReason::ReservedDeviceName),
            "expected reserved device name for {dev:?}"
        );
    }

    // Non-UTF-8 lookup_smb_compat returns NotFound instead of InvalidArgument (M-1).
    let s3 = Stack::new();
    let vp2 = s3.open(manual_options()).unwrap();
    assert_eq!(
        kind(vp2.lookup_smb_compat(&r, ROOT, &[0xFF, 0xFE])),
        ErrorKind::NotFound
    );
    vp2.close().unwrap();

    // Tampered SetProfile FormatRecord is rejected by check_preconditions (I-3).
    let raw_fmt = s3
        .engine
        .inner
        .read()
        .unwrap()
        .get(&format_key())
        .unwrap()
        .unwrap();
    let orig = FormatRecord::decode(&raw_fmt).unwrap();
    let mut bad_dataset = orig.with_casefold(true);
    bad_dataset.dataset = DatasetId::from_bytes([0xEE; 16]);
    let mut bad_domain = orig.with_casefold(true);
    bad_domain.default_domain = DomainId::from_bytes([0xDD; 16]);
    let mut bad_incompat = orig.with_casefold(true);
    bad_incompat.stamp.incompat |= 1 << 60;
    let mut bad_ro = orig.with_casefold(true);
    bad_ro.stamp.ro_compat |= 1 << 1;
    for tampered in [bad_dataset, bad_domain, bad_incompat, bad_ro] {
        let rec = crate::record::Record::SetProfile {
            profile: SemanticProfile::Mixed,
            unicode_version: UNICODE_CASEFOLD_VERSION,
            format: tampered,
        };
        let snap = s3.engine.inner.read().unwrap();
        assert_eq!(
            kind(crate::vfs::apply::check_preconditions(
                &snap,
                &rec,
                Lsn::new(10),
                None,
            )),
            ErrorKind::Corrupt
        );
    }

    // Encrypted dataset with key G opened without keys returns InvalidConfig, not Corrupt (I-5).
    let s4 = Stack::new();
    let crypto = make_crypto(505);
    let ve = s4
        .open(profile_opts(SemanticProfile::Mixed, Some(crypto)))
        .unwrap();
    ve.close().unwrap();
    let err = s4.open(profile_opts(SemanticProfile::Mixed, None));
    assert_eq!(kind(err), ErrorKind::InvalidConfig);
}
