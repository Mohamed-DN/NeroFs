// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Key-roll benchmark (WP-2.6, threshold T-B7): times one `FlatKeyStore` roll that erases one
//! domain and rewraps the others. Not shipped; run through `tools/bench/phase2.py`.
//!
//! ```text
//! key_roll_bench <local|openbao> <domains> <runs> <dir>
//! ```
//!
//! `local` seals the keys in a file; `openbao` needs a lab server with the Transit engine and
//! `NEROFS_LAB_BAO_ADDR`, `NEROFS_LAB_BAO_TOKEN` (optional `NEROFS_LAB_BAO_MOUNT`). `<dir>` must
//! not exist; it is created with mode 0700. Before each roll the store holds `<domains>` domains.
//! Prints `holder,domains,run,seconds,rewrapped_keys,destroy_confirmed`, one row per roll.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use nerofs_core::crypto::SecretKey;
use nerofs_core::id::{DatasetId, DomainId, Lsn};
use nerofs_core::rand::OsRng;
use nerofs_security::keyholder::openbao::{
    LabHttpTransport, OpenBaoConfig, OpenBaoToken, OpenBaoTransitKeyHolder,
};
use nerofs_security::keyholder::{KeyHolder, local_file::LocalSealedKeyHolder};
use nerofs_security::keystore::FlatKeyStore;

type Res<T> = Result<T, Box<dyn Error>>;

#[cfg_attr(not(unix), allow(unused_mut, reason = "only Unix sets a mode"))]
fn private_dir(path: &Path) -> Res<()> {
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        b.mode(0o700);
    }
    Ok(b.create(path)?)
}

fn holder(kind: &str, dir: &Path) -> Res<Box<dyn KeyHolder>> {
    match kind {
        "local" => {
            let holder_dir = dir.join("holder");
            private_dir(&holder_dir)?;
            let kek = SecretKey::random(&mut OsRng)?;
            Ok(Box::new(LocalSealedKeyHolder::open(holder_dir, kek)?))
        }
        "openbao" => {
            let base_url = std::env::var("NEROFS_LAB_BAO_ADDR")?;
            let transport = Arc::new(LabHttpTransport::new(&base_url, true)?);
            let config = OpenBaoConfig {
                base_url,
                mount: std::env::var("NEROFS_LAB_BAO_MOUNT").unwrap_or_else(|_| "transit".into()),
                token: OpenBaoToken::new(std::env::var("NEROFS_LAB_BAO_TOKEN")?),
                allow_insecure_http_lab: true,
            };
            Ok(Box::new(OpenBaoTransitKeyHolder::with_transport(
                config, transport,
            )?))
        }
        other => Err(format!("unknown key holder {other}").into()),
    }
}

fn domain(n: u64) -> DomainId {
    // Never zero: DomainId::ZERO is reserved.
    let mut id = [0x26u8; 16];
    for (d, s) in id.iter_mut().zip(n.to_be_bytes()) {
        *d = s;
    }
    DomainId::from_bytes(id)
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [kind, domains, runs, dir] = args.as_slice() else {
        return Err("usage: key_roll_bench <local|openbao> <domains> <runs> <dir>".into());
    };
    let (domains, runs): (u64, u64) = (domains.parse()?, runs.parse()?);
    let dir = PathBuf::from(dir);
    private_dir(&dir)?;
    let store_dir = dir.join("store");
    private_dir(&store_dir)?;
    let holder = holder(kind, &dir)?;
    // A random dataset id, so an OpenBao server left with keys of an earlier run is no obstacle.
    let dataset = DatasetId::random(&mut OsRng)?;
    let mut store = FlatKeyStore::init(dataset, &*holder, store_dir, &mut OsRng)?;
    for n in 0..domains {
        store.create_domain(domain(n), &*holder, &mut OsRng)?;
    }
    println!("holder,domains,run,seconds,rewrapped_keys,destroy_confirmed");
    for run in 1..=runs {
        let start = Instant::now();
        let out = store.roll_wek_and_erase_domains(
            &[domain(run - 1)],
            Lsn::new(run),
            run,
            &*holder,
            &mut OsRng,
        )?;
        let seconds = start.elapsed().as_secs_f64();
        // A roll commits even if a destruction failed; such a roll must not count as measured.
        out.destruction?;
        println!(
            "{kind},{domains},{run},{seconds:.6},{},{}",
            out.rewrapped_keys, out.all_destroyed
        );
        store.create_domain(domain(domains + run - 1), &*holder, &mut OsRng)?;
    }
    // Leave no wrapping key behind on a shared lab server.
    holder.destroy_wek(dataset, store.current_epoch())?;
    Ok(())
}
