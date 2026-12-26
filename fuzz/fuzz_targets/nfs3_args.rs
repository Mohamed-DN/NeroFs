// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Fuzz target for the NFSv3 argument decoders and result encoders (WP-MB2, TM-MP-01, TM-MP-03).
//!
//! The first byte picks the procedure; a valid file handle is put in front of the rest, so the
//! bytes reach the argument decoder of every procedure and, where they decode, the procedure
//! itself. The dataset answers every operation with an error (and a fixed attribute record), so
//! the result encoders of the failure paths run too. No input may panic or hang, and every reply
//! is a whole XDR item: a status word that is a known `nfsstat3`.

#![no_main]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, Generation, InodeId};
use nerofs_core::principal::{AccessFlags, AccessMask, Principal};
use nerofs_core::time::Timestamp;
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_nfs::NfsProgram;
use nerofs_nfs::export::{
    BlockingGate, ConnContext, Dataset, Export, ExportTable, NodeRef, Resolved, SharedExports,
};
use nerofs_nfs::handle::{HandleKeys, HandleRegistry};
use nerofs_nfs::program::{CallCtx, ProcOutcome, Program};
use nerofs_nfs::rpc::{Credential, SquashPolicy};
use nerofs_nfs::xdr::XdrWriter;
use nerofs_vfs::{
    Attr, DirPage, FileType, Gone, Limits, Moved, PathConf, SetAttr, StatFs, WriteReply,
};

/// Every operation fails; the root directory and one file exist.
struct Failing;

fn no<T>() -> Result<T> {
    Err(Error::new(ErrorKind::Unsupported, "fuzz dataset"))
}

fn ino(n: u64) -> InodeId {
    InodeId::new(n).unwrap_or(InodeId::ROOT)
}

impl Dataset for Failing {
    fn id(&self) -> DatasetId {
        DatasetId::from_bytes([7; 16])
    }
    fn resolve(&self, _: &[String]) -> Result<Resolved> {
        Ok(Resolved {
            node: NodeRef {
                ino: InodeId::ROOT,
                generation: Generation::new(0),
            },
            is_dir: true,
        })
    }
    fn epoch(&self) -> u64 {
        1
    }
    fn getattr(&self, i: InodeId) -> Result<Attr> {
        let t = Timestamp::UNIX_EPOCH;
        Ok(Attr {
            ino: i,
            file_type: FileType::Directory,
            mode: 0o755,
            uid: 1,
            gid: 1,
            size: 0,
            nlink: 2,
            generation: Generation::new(0),
            change: 1,
            parent: Some(ino(1)),
            atime: t,
            mtime: t,
            ctime: t,
            btime: t,
            rdev: None,
        })
    }
    fn lookup(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Attr> {
        no()
    }
    fn access(&self, _: &Principal, _: InodeId, r: AccessMask) -> Result<AccessMask> {
        Ok(r)
    }
    fn create(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> Result<Attr> {
        no()
    }
    fn create_exclusive(
        &self,
        _: &Principal,
        _: InodeId,
        _: &[u8],
        _: u32,
        _: [u8; 8],
    ) -> Result<(Attr, bool)> {
        no()
    }
    fn mkdir(&self, _: &Principal, _: InodeId, _: &[u8], _: u32) -> Result<Attr> {
        no()
    }
    fn symlink(&self, _: &Principal, _: InodeId, _: &[u8], _: &[u8]) -> Result<Attr> {
        no()
    }
    fn readlink(&self, _: InodeId) -> Result<Vec<u8>> {
        Ok(b"target".to_vec())
    }
    fn link(&self, _: &Principal, _: InodeId, _: InodeId, _: &[u8]) -> Result<Attr> {
        no()
    }
    fn read(&self, _: &Principal, _: InodeId, _: u64, _: u32, _: AccessFlags) -> Result<Vec<u8>> {
        Ok(vec![1, 2, 3])
    }
    fn write(
        &self,
        _: &Principal,
        _: InodeId,
        _: u64,
        d: &[u8],
        c: Durability,
        _: AccessFlags,
    ) -> Result<WriteReply> {
        Ok(WriteReply {
            written: u32::try_from(d.len()).unwrap_or(0),
            durability: c,
        })
    }
    fn setattr(&self, _: &Principal, i: InodeId, _: SetAttr, _: AccessFlags) -> Result<Attr> {
        self.getattr(i)
    }
    fn unlink(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Gone> {
        no()
    }
    fn rmdir(&self, _: &Principal, _: InodeId, _: &[u8]) -> Result<Gone> {
        no()
    }
    fn rename(
        &self,
        _: &Principal,
        _: InodeId,
        _: &[u8],
        _: InodeId,
        _: &[u8],
    ) -> Result<Option<Moved>> {
        no()
    }
    fn readdir(&self, _: &Principal, _: InodeId, _: u64, _: u64, _: u32) -> Result<DirPage> {
        Ok(DirPage {
            entries: Vec::new(),
            eof: true,
            verifier: 5,
        })
    }
    fn statfs(&self) -> Result<StatFs> {
        no()
    }
    fn pathconf(&self) -> PathConf {
        PathConf {
            link_max: 1,
            name_max: 255,
            no_trunc: true,
            chown_restricted: true,
            case_insensitive: false,
            case_preserving: true,
            symlink_max: 4096,
        }
    }
    fn limits(&self) -> Limits {
        Limits {
            max_io: 8 << 20,
            max_readdir: 1024,
            max_file_size: 1 << 40,
        }
    }
    fn sync(&self) -> Result<()> {
        no()
    }
}

struct Harness {
    rt: tokio::runtime::Runtime,
    program: NfsProgram,
    conn: Arc<ConnContext>,
    handle: Vec<u8>,
}

fn harness() -> Option<&'static Harness> {
    static H: OnceLock<Option<Harness>> = OnceLock::new();
    H.get_or_init(|| {
        let dataset: Arc<dyn Dataset> = Arc::new(Failing);
        let mut reg = HandleRegistry::new();
        reg.insert(
            dataset.id(),
            Arc::new(HandleKeys::from_single(1, &[9u8; 32])),
        );
        let export = Export::new(
            "e".to_owned(),
            Arc::clone(&dataset),
            Vec::new(),
            vec!["z".to_owned()],
            SquashPolicy {
                all_squash: false,
                root_squash: true,
                anon_uid: 65534,
                anon_gid: 65534,
            },
        );
        let table = ExportTable::new(vec![export], Arc::new(reg)).ok()?;
        let node = NodeRef {
            ino: InodeId::ROOT,
            generation: Generation::new(0),
        };
        let handle = table
            .encode_handle(table.visible("z").next()?, node)
            .ok()?
            .to_vec();
        let rt = tokio::runtime::Builder::new_current_thread().build().ok()?;
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let conn = Arc::new(ConnContext::new(addr, addr, "z".into(), "l".into(), || {}));
        let exports = Arc::new(SharedExports::new(table));
        let program = NfsProgram::new(exports, BlockingGate::default(), 1);
        Some(Harness {
            rt,
            program,
            conn,
            handle,
        })
    })
    .as_ref()
}

fuzz_target!(|data: &[u8]| {
    let Some(h) = harness() else { return };
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let procedure = u32::from(*first % 24);
    let mut w = XdrWriter::new();
    w.opaque(&h.handle);
    let Ok(mut args) = w.finish() else { return };
    args.extend_from_slice(rest);
    let ctx = CallCtx {
        conn: Arc::clone(&h.conn),
        credential: Credential::Anonymous,
        version: 3,
        xid: u32::from(rest.first().copied().unwrap_or(0)),
    };
    // Raw bytes too: the handle itself is fuzzed on every other input.
    let raw = (first & 0x80 != 0).then_some(rest);
    let bytes = raw.unwrap_or(&args);
    let out = h.rt.block_on(h.program.call(&ctx, procedure, bytes));
    match out {
        ProcOutcome::Results(r) if procedure != 0 && procedure <= 21 => {
            assert!(r.len() >= 4 && r.len() % 4 == 0);
            let status = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
            assert!(
                matches!(
                    status,
                    0 | 1
                        | 2
                        | 5
                        | 13
                        | 17
                        | 18
                        | 20
                        | 21
                        | 22
                        | 27
                        | 28
                        | 30
                        | 31
                        | 63
                        | 66
                        | 70
                        | 10001..=10007
                ),
                "status {status}"
            );
        }
        ProcOutcome::ProcUnavail => assert!(procedure > 21),
        _ => {}
    }
});
