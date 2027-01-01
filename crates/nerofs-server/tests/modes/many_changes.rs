// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Many old files are deleted or rewritten at once (docs/OPERATIONS.md, section 5.19).
//!
//! A file must be an hour old to count. So the tests make the files with a clock of their own, while
//! the server is stopped.

use nerofs_core::durability::Durability;
use nerofs_core::id::{DatasetId, InodeId};
use nerofs_core::principal::Principal;
use nerofs_core::time::{Clock, ManualClock};
use nerofs_journal::dir::FsDir;
use nerofs_metadata::batch::BatchEngine;
use nerofs_metadata::redb_engine::{self, RedbBackend};
use nerofs_storage::object::tier::DEFAULT_TARGET_PACK_BYTES;
use nerofs_storage::object::{ChunkPolicy, FsPackBackend, LocalTier};
use nerofs_storage::{BlockingPool, BlockingPoolConfig, IoBackend};
use nerofs_vfs::data::DataStore;
use nerofs_vfs::data_native::NativeData;
use nerofs_vfs::data_object::{DEFAULT_OBJECT_MAX_FILE_SIZE, ObjectData};
use nerofs_vfs::vfs::{Expiry, SnapshotSchedule, SnapshotState};
use nerofs_vfs::{Vfs, VfsOptions};

use super::*;

const HOUR: Duration = Duration::from_secs(3600);
const DAY: Duration = Duration::from_secs(86_400);
const WATCHED: &str = "[dataset.many_changes]\n";
const SCHEDULE: &str = "[dataset.snapshots]\nhourly = 24\ndaily = 30\nweekly = 0\nmonthly = 0\n[dataset.many_changes]\n";

type Opened<D> = Vfs<BatchEngine<RedbBackend>, FsDir, D>;

/// Opens the stopped dataset as the server does, at the time of `clock`.
fn open<D: DataStore + 'static>(
    lab: &Lab,
    clock: &Arc<ManualClock>,
    data: impl FnOnce(DatasetId) -> D,
) -> Opened<D> {
    let id = std::fs::read_to_string(lab.path("m/dataset-id")).unwrap();
    let id: DatasetId = id.trim().parse().unwrap();
    Vfs::open(
        Arc::new(redb_engine::open(&lab.path("m")).unwrap()),
        FsDir::create(lab.path("j")).unwrap(),
        Arc::new(data(id)),
        id,
        Arc::clone(clock) as Arc<dyn Clock>,
        VfsOptions::default(),
    )
    .unwrap()
}

fn open_object(lab: &Lab, clock: &Arc<ManualClock>) -> Opened<ObjectData<FsPackBackend>> {
    open(lab, clock, |id| {
        let packs = FsPackBackend::open(lab.path("d")).unwrap();
        let tier = LocalTier::open(packs, id, 1 << 30, DEFAULT_TARGET_PACK_BYTES).unwrap();
        let policy = ChunkPolicy::SmallFileFastCdc;
        ObjectData::new(tier, id, None, policy, DEFAULT_OBJECT_MAX_FILE_SIZE)
    })
}

/// Now, or that long ago (`back`), or later (`ahead`).
fn clock(back: Duration, ahead: Duration) -> Arc<ManualClock> {
    let now = std::time::SystemTime::now() + ahead - back;
    let nanos = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    Arc::new(ManualClock::new(i64::try_from(nanos.as_nanos()).unwrap()))
}

fn fill<D: DataStore + 'static>(v: &Opened<D>, names: impl Iterator<Item = String>) {
    let owner = Principal::new(1000, 1000, &[]).unwrap();
    for name in names {
        let f = v
            .create(&owner, InodeId::ROOT, name.as_bytes(), 0o644)
            .unwrap();
        v.write(&owner, f.ino, 0, b"what it was", Durability::Volatile)
            .unwrap();
    }
}

fn start<'a>(lab: &'a Lab, config: &Path) -> Serving<'a> {
    let mut s = lab.spawn_with(config, |c| {
        c.env("STATE_DIRECTORY", lab.path("own"));
    });
    s.wait_for("nerofs-server ready");
    s
}

fn run(lab: &Lab, line: &str, code: i32, needle: &str) -> String {
    let (got, text) = lab.nerofs(line);
    assert!(
        got == Some(code) && text.contains(needle),
        "{line}: {got:?}, not `{needle}`: {text}"
    );
    text
}

/// What `nerofs status` says once it has all of `needles`.
fn told(lab: &Lab, needles: &[&str]) -> String {
    let mut text = String::new();
    wait_until(&format!("{needles:?} in the status"), || {
        text = lab.nerofs("status").1;
        // It breaks long lines.
        text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        needles.iter().all(|n| text.contains(n))
    });
    text
}

fn quiet(lab: &Lab) {
    wait_until("the end of the alert", || {
        !lab.nerofs("status").1.contains("older files")
    });
}

/// The snapshots that are kept from the schedule.
fn kept(lab: &Lab) -> Vec<String> {
    let text = run(lab, "snapshot list tank", 0, "at most 256");
    let kept = text.lines().filter(|l| l.contains("is kept"));
    kept.map(|l| {
        let name = l.split_whitespace().find(|w| w.starts_with("auto-"));
        name.unwrap_or(l).to_owned()
    })
    .collect()
}

#[test]
fn the_snapshot_from_before_is_kept_until_somebody_says_it_was_meant() {
    let lab = Lab::new();
    let plain = [OBJECT, PLAIN].concat();
    lab.start(&lab.config("", &plain, ADMIN)).term();

    // Files of the day before yesterday, and two snapshots of the schedule.
    let time = clock(2 * DAY, Duration::ZERO);
    let v = open_object(&lab, &time);
    fill(&v, (0..200).map(|n| format!("gone{n}")));
    fill(&v, (0..200).map(|n| format!("changed{n}")));
    let hourly = SnapshotSchedule {
        hourly: 1,
        daily: 0,
        weekly: 0,
        monthly: 0,
    };
    v.run_snapshot_schedule(&hourly, Expiry::Paused).unwrap();
    time.advance(DAY);
    fill(&v, ["new".to_owned()].into_iter());
    v.run_snapshot_schedule(&hourly, Expiry::Paused).unwrap();
    let names: Vec<_> = v.list_snapshots().unwrap();
    let names: Vec<_> = names.into_iter().map(|s| s.name).collect();
    assert_eq!(names.len(), 2);
    v.close().unwrap();

    let config = lab.config("", &[&plain, SCHEDULE].concat(), ADMIN);
    let s = start(&lab, &config);
    let mut c = s.client();
    run(&lab, "changes ok tank", 0, "Nothing to end");
    for n in 0..200 {
        c.remove(&format!("gone{n}"));
    }
    let kept_text = format!("Snapshot {} is kept. It was taken before", names[1]);
    told(
        &lab,
        &[
            "200 older files were deleted",
            "user number 1000",
            &kept_text,
        ],
    );
    assert_eq!(kept(&lab), [names[1].as_str()]);
    // It grows, and nothing else is kept for it.
    for n in 0..200 {
        let f = c.find(&format!("changed{n}")).unwrap();
        c.write(&f, 0, b"encrypted!!", false);
    }
    let both = ["200 older files were deleted, 200 overwritten", &kept_text];
    told(&lab, &both);
    assert_eq!(kept(&lab), [names[1].as_str()]);
    s.term();

    // It is still there after a restart, and it ends by a person only.
    let s = start(&lab, &config);
    told(&lab, &both);
    let (status, text) = ask_admin(&lab, "POST", "/v1/datasets/tank/changes-ok", "{}");
    assert_eq!(status, 400, "{text}");
    run(&lab, "changes ok tank", 0, "belongs to the schedule again");
    assert!(kept(&lab).is_empty());
    quiet(&lab);
    run(&lab, "changes ok tank", 0, "Nothing to end");
    run(&lab, "changes ok nosuch", 1, "no dataset with that name");

    // Another one, by rewriting; then the snapshot stays.
    let mut c = s.client();
    for n in 0..200 {
        c.truncate(&format!("changed{n}"), 3);
    }
    told(
        &lab,
        &[
            "0 older files were deleted, 200 overwritten",
            "It was taken before",
        ],
    );
    let second = kept(&lab);
    assert_eq!(second.len(), 1);
    run(&lab, "changes ok tank --keep", 0, "stays kept");
    assert_eq!(kept(&lab), second);
    s.kill();
    let s = start(&lab, &config);
    run(&lab, "changes ok tank", 0, "Nothing to end");
    assert_eq!(kept(&lab), second);
    s.term();

    // The schedule removes what it does not need any more, but not this one.
    let time = clock(Duration::ZERO, 9 * DAY);
    let v = open_object(&lab, &time);
    for _ in 0..4 {
        time.advance(HOUR + Duration::from_secs(1));
        v.run_snapshot_schedule(&hourly, Expiry::Allowed).unwrap();
    }
    let left = v.list_snapshots().unwrap();
    let left: Vec<_> = left
        .into_iter()
        .filter(|s| s.state == SnapshotState::Live)
        .map(|s| s.name)
        .collect();
    assert!(left.contains(&second[0]), "{left:?}");
    assert!(
        !left.contains(&names[0]) && !left.contains(&names[1]),
        "{left:?}"
    );
    v.close().unwrap();
}

#[test]
fn a_dataset_of_plain_files_only_tells() {
    let lab = Lab::new();
    let unwatched = lab.config("", "", ADMIN);
    let s = lab.start(&unwatched);
    run(
        &lab,
        "changes ok tank --keep",
        1,
        "nothing counts changed files on dataset tank",
    );
    let (_, text) = ask_admin(&lab, "GET", "/v1/status", "");
    assert!(text.contains("\"changes_watched\":false"), "{text}");
    s.term();

    let v = open(&lab, &clock(2 * HOUR, Duration::ZERO), |id| {
        let pool: Arc<dyn IoBackend> =
            Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
        NativeData::open(&lab.path("d"), id, pool).unwrap()
    });
    fill(&v, (0..20).map(|n| format!("f{n}")));
    v.close().unwrap();

    let config = lab.config("", &[WATCHED, "files = 10\n"].concat(), ADMIN);
    let s = start(&lab, &config);
    let (_, text) = ask_admin(&lab, "GET", "/v1/status", "");
    assert!(text.contains("\"changes_watched\":true"), "{text}");
    let mut c = s.client();
    for n in 0..5 {
        c.remove(&format!("f{n}"));
        // As an editor does it, which a program that encrypts can do too.
        let new = c.create("new");
        c.write(&new, 0, b"other", false);
        c.rename("new", &format!("f{}", n + 10));
    }
    told(
        &lab,
        &[
            "5 older files were deleted, 0 overwritten and 5 replaced",
            "has no snapshots",
        ],
    );
    run(&lab, "changes ok tank", 0, "is over");
    quiet(&lab);
    s.term();
}

/// Not a test: prints what the counting costs, in the same open dataset with and without it. Run it alone, with
/// `cargo test --release -p nerofs-server --test modes -- --ignored --nocapture what_counting_costs`.
#[test]
#[ignore = "a measurement"]
fn what_counting_costs() {
    const FILES: usize = 20_000;
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN].concat(), ADMIN);
    lab.start(&config).term();
    let v = open_object(&lab, &clock(DAY, Duration::ZERO));
    fill(&v, (0..FILES).map(|n| format!("old{n}")));
    v.close().unwrap();

    let config = Config::from_toml_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    let services = nerofs_server::StorageServices::open(&config).unwrap();
    let pool: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let mut d =
        nerofs_server::OpenDataset::open(&config.datasets[0], &pool, &services, 64).unwrap();
    let without = d.dataset();
    let mut limits = nerofs_core::config::ManyChangesConfig::default();
    (limits.files, limits.files_a_day) = (1_000_000, 1_000_000);
    d.watch_changes(&limits, Some(&lab.path("own"))).unwrap();
    let views = [without, d.dataset()];

    let p = Principal::new(1000, 1000, &[]).unwrap();
    let name = |kind: &str, n: usize| format!("{kind}{n}").into_bytes();
    let find = |kind: &str| -> Vec<InodeId> {
        let ino = |n| {
            views[0]
                .lookup(&p, InodeId::ROOT, &name(kind, n))
                .unwrap()
                .ino
        };
        (0..FILES).map(ino).collect()
    };
    let old = find("old");
    // Every other file through the other view, so that both see the same disk at the same time.
    let measure = |what: &str, call: &dyn Fn(usize, usize)| {
        let mut took = [Vec::new(), Vec::new()];
        for n in 0..FILES {
            let start = Instant::now();
            call(n % 2, n);
            took[n % 2].push(start.elapsed().as_nanos());
        }
        let [a, b] = took.map(|mut t| {
            t.sort_unstable();
            let middle = &t[t.len() / 10..t.len() * 9 / 10];
            let mean = middle.iter().sum::<u128>() / middle.len() as u128;
            (t[t.len() / 2], mean)
        });
        println!("{what}: median and mean of the middle 80 %, ns: without {a:?}, with {b:?}");
    };
    let data = [7u8; 4096];
    let write = |view: usize, ino| {
        let flags = nerofs_core::principal::AccessFlags::default();
        views[view]
            .write(&p, ino, 0, &data, Durability::Volatile, flags)
            .unwrap();
    };
    measure("create", &|view, n| {
        views[view]
            .create(&p, InodeId::ROOT, &name("new", n), 0o644)
            .unwrap();
    });
    let new = find("new");
    measure("write 4 KiB, new file", &|view, n| write(view, new[n]));
    measure("write 4 KiB, old file, first time", &|view, n| {
        write(view, old[n]);
    });
    // The table holds 8192 files, so these are few enough to be in it.
    measure("write 4 KiB, old file, again", &|view, n| {
        write(view, old[FILES - 2000 + n % 2000]);
    });
    let unlink = |kind: &'static str| {
        let (views, p, name) = (&views, &p, &name);
        move |view: usize, n| {
            views[view]
                .unlink(p, InodeId::ROOT, &name(kind, n))
                .unwrap();
        }
    };
    measure("delete, new file", &unlink("new"));
    measure("delete, old file", &unlink("old"));
    drop(views);
    d.close().unwrap();
}

/// Not a test: how long the slowest deletion takes while a snapshot is kept, and while one is taken as by the schedule.
/// Run it like the one above, with `how_long_a_kept_snapshot_holds_up_writers`.
#[test]
#[ignore = "a measurement"]
fn how_long_a_kept_snapshot_holds_up_writers() {
    const FILES: usize = 20_000;
    const LIMIT: usize = 6_000;
    let lab = Lab::new();
    let config = lab.config("", &[OBJECT, PLAIN].concat(), ADMIN);
    lab.start(&config).term();
    let config = Config::from_toml_str(&std::fs::read_to_string(config).unwrap()).unwrap();
    let services = nerofs_server::StorageServices::open(&config).unwrap();
    let pool: Arc<dyn IoBackend> =
        Arc::new(BlockingPool::new(BlockingPoolConfig::default()).unwrap());
    let p = Principal::new(1000, 1000, &[]).unwrap();
    let hourly = SnapshotSchedule {
        hourly: 1,
        daily: 0,
        weekly: 0,
        monthly: 0,
    };
    for round in 0..5 {
        let time = clock(DAY - HOUR * (2 * round), Duration::ZERO);
        let v = open_object(&lab, &time);
        fill(&v, (0..FILES).map(|n| format!("f{n}")));
        v.run_snapshot_schedule(&hourly, Expiry::Paused).unwrap();
        v.close().unwrap();
        let mut d =
            nerofs_server::OpenDataset::open(&config.datasets[0], &pool, &services, 64).unwrap();
        let mut limits = nerofs_core::config::ManyChangesConfig::default();
        (limits.files, limits.files_a_day) = (u32::try_from(LIMIT).unwrap(), 1_000_000);
        d.watch_changes(&limits, None).unwrap();
        let view = d.dataset();
        let slowest = |from: usize, to: usize| {
            let took = (from..to).map(|n| {
                let start = Instant::now();
                let name = format!("f{n}");
                view.unlink(&p, InodeId::ROOT, name.as_bytes()).unwrap();
                start.elapsed()
            });
            took.max().unwrap()
        };
        let before = slowest(0, LIMIT - 1);
        let kept = slowest(LIMIT - 1, 12_000);
        let incident = || d.health().sample()?.many_changes?.incident;
        wait_until("the alert", || incident().is_some());
        assert_eq!(incident().unwrap().snapshots.len(), 1);
        let taken = std::thread::scope(|s| {
            let vfs = d.object_vfs().unwrap();
            let take = s.spawn(move || vfs.create_snapshot(&format!("by-hand-{round}")).unwrap());
            let taken = slowest(12_000, FILES);
            take.join().unwrap();
            taken
        });
        println!(
            "slowest deletion: before {before:?}, while kept {kept:?}, while another is taken {taken:?}"
        );
        drop(view);
        d.close().unwrap();
    }
}
