// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Every spike engine must pass the NeroFS metadata conformance suite (WP-1.3 criterion 3/4).

use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::conformance;

#[allow(unused_macros)]
macro_rules! engine_test {
    ($name:ident, $feature:literal, $open:path) => {
        #[cfg(feature = $feature)]
        #[test]
        fn $name() {
            let dirs = std::cell::RefCell::new(Vec::new());
            conformance::run(&mut || {
                let d = tempfile::tempdir().unwrap();
                let e = BatchEngine::new($open(d.path()).unwrap());
                dirs.borrow_mut().push(d);
                e
            })
            .unwrap();
            let d = tempfile::tempdir().unwrap();
            conformance::run_reopen(&mut || BatchEngine::new($open(d.path()).unwrap())).unwrap();
        }
    };
}

engine_test!(
    redb_conforms,
    "redb",
    nerofs_metadata_spike::redb_backend::RedbBackend::open
);
engine_test!(
    sqlite_conforms,
    "sqlite",
    nerofs_metadata_spike::sqlite_backend::SqliteBackend::open
);
engine_test!(
    rocksdb_conforms,
    "rocksdb",
    nerofs_metadata_spike::rocks_backend::RocksBackend::open
);
engine_test!(
    fjall_conforms,
    "fjall",
    nerofs_metadata_spike::fjall_backend::FjallBackend::open
);
