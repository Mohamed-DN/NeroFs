// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the pages say when something is wrong or not known: never that all is well.
#![allow(clippy::unwrap_used, reason = "a failure is a failed test")]

use jiff::tz::TimeZone;
use nerofs_api::DatasetState;
use nerofs_console::forms::{self, Typed};
use nerofs_console::model::*;
use nerofs_console::pages::{self, Me};
use nerofs_console::past::Past;
use nerofs_console::text::{Lang, Theme, Words};

const DAY: i64 = 86_400;
const NOW: Time = 20_000 * DAY + 40_000;
const GB: u64 = 1_000_000_000;

fn words() -> Words {
    Words {
        lang: Lang::En,
        zone: TimeZone::UTC,
        theme: Theme::Dark,
        login: "NeroID".into(),
    }
}

fn me(role: Role) -> Me {
    Me {
        name: "Ada".into(),
        role,
    }
}

fn alert(code: &str, severity: Severity) -> Alert {
    Alert {
        code: code.into(),
        severity,
        since: NOW - 60,
        message: String::new(),
        next_step: String::new(),
    }
}

/// A dataset with which nothing is wrong.
fn good(name: &str) -> Dataset {
    Dataset {
        name: name.into(),
        state: DatasetState::Writable,
        alerts: vec![],
        snapshots: 0,
        collects: true,
        journal: None,
        metadata: None,
        data: Some(Room {
            total: 1000 * GB,
            free: 100 * GB,
        }),
        backup: Backup {
            proven: Some(NOW - 3600),
            max_age: Some(2 * DAY),
            nights: vec![],
        },
        problems: vec![],
        counted: true,
        people: Some(vec![]),
        history: vec![],
        days: vec![],
    }
}

fn view(datasets: Vec<Dataset>) -> View {
    View {
        server: "nero".into(),
        now: NOW,
        alerts_checked_at: Some(NOW - 5),
        started_at: Some(NOW - 3600),
        spaces: vec![],
        datasets,
        shares: vec![],
    }
}

fn today(datasets: Vec<Dataset>) -> String {
    pages::today(&words(), &me(Role::Owner), &view(datasets)).into_string()
}

#[test]
fn nothing_to_do_is_said_only_if_it_is_so() {
    assert!(today(vec![good("a")]).contains("Nothing to do"));
    // As the server sends it to everybody who never made a backup.
    let mut d = good("a");
    d.backup.proven = None;
    d.alerts = vec![alert("backup-unknown", Severity::Notice)];
    let page = today(vec![d.clone()]);
    assert!(page.contains("One thing to do"), "{page}");
    d.alerts.clear();
    assert!(today(vec![d]).contains("One thing to do"));
    // Nobody looks for alerts, and a dataset does not work.
    for state in [
        DatasetState::NotOpen,
        DatasetState::Closed,
        DatasetState::ReadOnly,
        DatasetState::Unknown,
    ] {
        let mut d = good("a");
        d.state = state;
        d.problems = vec![Problem {
            code: "new".into(),
            message: "the <reason>".into(),
            next_step: "Make a copy first.".into(),
        }];
        let page = today(vec![good("b"), d]);
        assert!(
            page.contains("One thing to do in “a”")
                && page.contains("the &lt;reason&gt;. Make a copy first."),
            "{page}"
        );
    }
    let mut v = view(vec![good("a")]);
    v.alerts_checked_at = Some(NOW - 500);
    let page = pages::today(&words(), &me(Role::Owner), &v).into_string();
    assert!(page.contains("I cannot tell"), "{page}");
}

#[test]
fn nobody_is_sent_to_a_restart_before_saving_what_is_new() {
    let (mut a, mut b) = (good("a"), good("b"));
    a.alerts = vec![alert("backup-late", Severity::Warning)];
    let page = today(vec![a.clone(), b.clone()]);
    assert!(!page.contains("First save"));
    // A restart is one for all datasets.
    b.alerts = vec![alert("new-files-refused", Severity::Urgent)];
    let page = today(vec![a, b]);
    assert_eq!(
        page.matches("First save what is new in b:").count(),
        1,
        "{page}"
    );
}

#[test]
fn how_long_the_disk_lasts_is_said_only_if_it_is_known() {
    let space = |history: Vec<(Time, u64)>| {
        let mut d = good("a");
        d.history = history;
        pages::space(&words(), &me(Role::Owner), &view(vec![d])).into_string()
    };
    let days = |n: i64, daily: u64| -> Vec<_> {
        let at = |b: i64| (NOW - b * DAY, 900 * GB - u64::try_from(b).unwrap() * daily);
        (0..n).rev().map(at).collect()
    };
    let few = space(days(4, 100 * GB));
    assert!(
        few.contains("known in some days")
            && !few.contains("two years")
            && !few.contains("a month")
            && !few.contains("class=\"ahead\""),
        "{few}"
    );
    assert!(space(days(20, GB)).contains("Full around"));
    assert!(space(days(20, 0)).contains("over two years"));
}

#[test]
fn not_counted_not_read_and_empty_are_three_things() {
    let page = |f: &dyn Fn(&mut Dataset)| {
        let mut d = good("a");
        f(&mut d);
        let v = view(vec![d]);
        let space = pages::space(&words(), &me(Role::Owner), &v).into_string();
        let own = pages::own(
            &words(),
            &me(Role::Person),
            &v,
            Some(7),
            &pages::Files::default(),
        )
        .into_string();
        (space, own)
    };
    let (space, own) = page(&|_| {});
    assert!(
        space.contains("Nobody has files here yet") && own.contains("You have no files here yet")
    );
    let (space, own) = page(&|d| d.people = None);
    assert!(
        space.contains("did not say who uses") && own.contains("I cannot tell how much you use")
    );
    let (space, own) = page(&|d| (d.people, d.counted) = (None, false));
    assert!(space.contains("nerofs quota on a") && own.contains("I cannot tell how much you use"));
    let (space, _) =
        page(&|d| (d.people, d.counted, d.state) = (None, false, DatasetState::NotOpen));
    assert!(space.contains("did not open") && !space.contains("quota on"));
}

#[test]
fn the_room_of_one_disk_is_not_counted_twice() {
    let page = pages::space(
        &words(),
        &me(Role::Owner),
        &view(vec![good("a"), good("b")]),
    )
    .into_string();
    assert!(!page.contains("200\u{a0}GB"), "{page}");
}

#[test]
fn a_share_can_be_mounted_as_the_page_says() {
    let zone = |port| Zone {
        name: "lan".into(),
        addresses: vec!["192.168.1.0/24".into()],
        people: None,
        port,
    };
    let mut v = view(vec![good("a")]);
    let share = |from| Share {
        name: "photos".into(),
        dataset: "a".into(),
        path: "/".into(),
        from,
        root_squash: true,
        all_squash: false,
    };
    v.shares = vec![share(vec![zone(None), zone(Some(2050))])];
    let page = pages::shares(&words(), &me(Role::Viewer), &v).into_string();
    assert!(
        page.contains("vers=3,proto=tcp,nolock,port=2050,mountport=2050 nero:/photos"),
        "{page}"
    );
    v.shares = vec![share(vec![zone(None)])];
    let page = pages::shares(&words(), &me(Role::Viewer), &v).into_string();
    assert!(!page.contains("mount -t"), "nobody can reach it");
}

#[test]
fn the_disk_that_is_nearly_full_is_named() {
    let mut d = good("a");
    d.alerts = vec![alert("disk-low", Severity::Warning)];
    d.metadata = Some(Room {
        total: 100 * GB,
        free: 2 * GB,
    });
    let page = today(vec![d.clone()]);
    assert!(
        page.contains("Left for the catalogue of names: 2\u{a0}GB")
            && !page.contains("Left for files")
            && !page.contains("Remove files"),
        "{page}"
    );
    d.metadata = None;
    d.data = Some(Room {
        total: 1000 * GB,
        free: 3 * GB,
    });
    let page = today(vec![d.clone()]);
    assert!(page.contains("Left for files: 3\u{a0}GB") && page.contains("Remove files"));
    assert!(!page.contains("snapshot"));
    d.snapshots = 54;
    for code in ["disk-low", "disk-full"] {
        d.alerts = vec![alert(code, Severity::Warning)];
        let page = today(vec![d.clone()]);
        assert!(
            page.contains("Snapshots now: 54.") && page.contains("nerofs snapshot list a"),
            "{page}"
        );
    }
    d.collects = false;
    let page = today(vec![d]);
    assert!(
        page.contains("gc_interval_secs = 0") && !page.contains("Deleting the oldest"),
        "{page}"
    );
}

#[test]
fn the_bin_is_promised_only_if_somebody_said_that_it_is_there() {
    let v = view(vec![good("a")]);
    let own = |deleted_days| {
        let files = pages::Files {
            address: Some("smb://nero.local/family"),
            deleted_days,
            past: false,
            home: true,
        };
        pages::own(&words(), &me(Role::Person), &v, Some(7), &files).into_string()
    };
    let (with, without) = (own(Some(7)), own(None));
    let tell = "Tell whoever runs the server at once";
    assert!(with.contains("href=\"/past\"") && !with.contains(tell));
    assert!(!without.contains("/past") && without.contains(tell));
    let find = |deleted_days| {
        let files = pages::Files {
            address: Some("smb://nero.local/family"),
            deleted_days,
            ..pages::Files::default()
        };
        let past = Past {
            w: &words(),
            me: &me(Role::Person),
            server: "nero",
            now: NOW,
            files,
        };
        past.days(&[]).into_string()
    };
    let with = find(Some(7));
    assert!(
        with.contains("7 days, with your name") && with.contains("smb://nero.local/NAME-deleted")
    );
    assert!(!find(None).contains("-deleted"));
}

#[test]
fn a_late_backup_is_called_late_and_missed_nights_are_counted_in_sight() {
    let mut late = good("a");
    late.backup.max_age = Some(DAY);
    late.backup.proven = Some(NOW - 3 * DAY);
    late.backup.nights = vec![
        (NOW - 3 * DAY, true),
        (NOW - 2 * DAY, false),
        (NOW - DAY, false),
    ];
    let mut fine = late.clone();
    fine.backup.proven = Some(NOW - 3600);
    fine.backup.nights = vec![(NOW - DAY, true)];
    late.people = Some(vec![PersonUse {
        uid: 7,
        name: "Anna".into(),
        space: GB,
        limit: None,
        files: 1,
    }]);
    let copies = |d: &Dataset| {
        in_sight(&pages::copies(&words(), &me(Role::Owner), &view(vec![d.clone()])).into_string())
    };
    let seen = copies(&late);
    assert!(
        seen.contains(">late<") && seen.contains("2 nights missed"),
        "{seen}"
    );
    // Nights that nobody knows about may be missing, so nothing is promised.
    let seen = copies(&fine);
    assert!(
        !seen.contains(">late<") && !seen.contains("missed"),
        "{seen}"
    );
    let files = pages::Files::default();
    let own = pages::own(
        &words(),
        &me(Role::Person),
        &view(vec![late]),
        Some(7),
        &files,
    );
    let own = own.into_string();
    assert!(
        own.contains(">late<") && !own.contains("sign good"),
        "{own}"
    );
}

/// A page without what stands behind an "i".
fn in_sight(page: &str) -> String {
    let mut parts = page.split("<span class=\"bubble\"");
    let first = parts.next().unwrap_or_default().to_owned();
    parts.fold(first, |seen, p| {
        seen + p.split_once("</span>").map_or("", |(_, rest)| rest)
    })
}

#[test]
fn what_a_choice_gives_or_takes_is_in_sight() {
    let page = forms::invite(&words(), &me(Role::Owner), "nero", &Typed::default(), None);
    let page = page.into_string();
    assert!(page.contains("class=\"bubble\""));
    let seen = in_sight(&page);
    for text in [
        "sees everything and decides who comes in",
        "sees everything, does not decide who comes in",
        "brings back their own earlier files",
        "will also see the names of old and deleted files",
    ] {
        assert!(seen.contains(text), "{text}");
    }
    assert!(!seen.contains("must not decide who comes in"));
}
