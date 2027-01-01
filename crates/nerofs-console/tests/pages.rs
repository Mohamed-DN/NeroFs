// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! What the pages say when something is wrong or not known: never that all is well.
#![allow(clippy::unwrap_used, reason = "a failure is a failed test")]

use std::collections::BTreeMap;

use jiff::tz::TimeZone;
use nerofs_api::DatasetState;
use nerofs_api::audit::Audited;
use nerofs_console::aside::Aside;
use nerofs_console::audit::Question;
use nerofs_console::auth::People;
use nerofs_console::backups;
use nerofs_console::forms::{self, Typed};
use nerofs_console::goal::Goal;
use nerofs_console::model::*;
use nerofs_console::pages::{self, Me};
use nerofs_console::past::Past;
use nerofs_console::secret::AppSecret;
use nerofs_console::store::Invitation;
use nerofs_console::text::{Lang, Theme, Words};
use nerofs_console::trail::Trail;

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
        weak: false,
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
        keys: None,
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
        backups: None,
        spaces: vec![],
        datasets,
        shares: vec![],
    }
}

fn today(datasets: Vec<Dataset>) -> String {
    pages::today(&words(), &me(Role::Owner), &view(datasets), &[], true, None).into_string()
}

#[test]
fn nothing_to_do_is_said_only_if_it_is_so() {
    assert!(today(vec![good("a")]).contains("No issues"));
    // As the server sends it to everybody who never made a backup.
    let mut d = good("a");
    d.backup.proven = None;
    d.alerts = vec![alert("backup-unknown", Severity::Notice)];
    let page = today(vec![d.clone()]);
    assert!(page.contains("1 issue"), "{page}");
    d.alerts.clear();
    assert!(today(vec![d]).contains("1 issue"));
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
            page.contains("1 issue in “a”")
                && page.contains("the &lt;reason&gt;. Make a copy first."),
            "{page}"
        );
    }
    let mut v = view(vec![good("a")]);
    v.alerts_checked_at = Some(NOW - 500);
    let page = pages::today(&words(), &me(Role::Owner), &v, &[], true, None).into_string();
    assert!(page.contains("Unknown status"), "{page}");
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
        page.matches("First save the new data in b:").count(),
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
        few.contains("Forecast available in a few days")
            && !few.contains("two years")
            && !few.contains("a month")
            && !few.contains("class=\"ahead\""),
        "{few}"
    );
    assert!(space(days(20, GB)).contains("Expected to be full:"));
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
    assert!(space.contains("No files") && own.contains("No files"));
    let (space, own) = page(&|d| d.people = None);
    assert!(space.contains("Usage per user isn't available") && own.contains("Unknown space"));
    let (space, own) = page(&|d| (d.people, d.counted) = (None, false));
    assert!(space.contains("nerofs quota on a") && own.contains("Unknown space"));
    let (space, _) =
        page(&|d| (d.people, d.counted, d.state) = (None, false, DatasetState::NotOpen));
    assert!(space.contains("unavailable") && !space.contains("quota on"));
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
        typed(&page).contains("vers=3,proto=tcp,nolock,port=2050,mountport=2050 nero:/photos"),
        "{page}"
    );
    v.shares = vec![share(vec![zone(None)])];
    let page = pages::shares(&words(), &me(Role::Viewer), &v).into_string();
    assert!(!typed(&page).contains("mount -t"), "nobody can reach it");
    // The SMB bridge may let them in, which this page does not know.
    assert!(page.contains("Other devices") && page.contains("<strong>NFS</strong>"));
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
        page.contains("Left for the metadata: 2\u{a0}GB")
            && !page.contains("Left for files")
            && !page.contains("Delete files"),
        "{page}"
    );
    d.metadata = None;
    d.data = Some(Room {
        total: 1000 * GB,
        free: 3 * GB,
    });
    let page = today(vec![d.clone()]);
    assert!(page.contains("Left for files: 3\u{a0}GB") && page.contains("Delete files"));
    assert!(!page.contains("snapshot"));
    d.snapshots = 54;
    for code in ["disk-low", "disk-full"] {
        d.alerts = vec![alert(code, Severity::Warning)];
        let page = today(vec![d.clone()]);
        assert!(
            page.contains("Current snapshots: 54.") && page.contains("nerofs snapshot list a"),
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
    let tell = "Contact an owner right away";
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
        with.contains("stay in the recycle bin for 7 days. Replace NAME")
            && typed(&with).contains("smb://nero.local/NAME-deleted")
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
        in_sight(&backups::page(&words(), &me(Role::Owner), &view(vec![d.clone()])).into_string())
    };
    let seen = copies(&late);
    assert!(
        seen.contains(">overdue<") && seen.contains("2 nights without a verified backup"),
        "{seen}"
    );
    // Nights that nobody knows about may be missing, so nothing is promised.
    let seen = copies(&fine);
    assert!(
        !seen.contains(">overdue<") && !seen.contains("without a verified"),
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
        own.contains(">overdue<") && !own.contains("sign good"),
        "{own}"
    );
}

fn made(at: Time) -> Made {
    Made {
        at,
        proven: true,
        live: false,
        size: 100 * GB,
        datasets: vec!["a".into()],
        damaged: 0,
        damaged_before: 0,
    }
}

/// The page of the backups with what the last check found, in sight.
fn found(d: Dataset, b: Backups) -> String {
    let mut v = view(vec![d]);
    v.backups = Some(b);
    in_sight(&backups::page(&words(), &me(Role::Owner), &v).into_string())
}

#[test]
fn a_backup_is_good_only_if_it_was_restored_and_nothing_in_it_is_damaged() {
    let all = Backups {
        checked: NOW - 60,
        disk: Some(Room {
            total: 1000 * GB,
            free: 250 * GB,
        }),
        nightly: Some(true),
        next: Some(NOW + DAY),
        made: vec![made(NOW - 60)],
        ..Backups::default()
    };
    let seen = found(good("a"), all.clone());
    for text in [
        "Verified",
        "Next backup: tomorrow",
        "Space for 2 more backups",
    ] {
        assert!(seen.contains(text), "{text}: {seen}");
    }
    for (bad, text) in [
        (
            Made {
                proven: false,
                ..made(NOW)
            },
            "Not verified",
        ),
        (
            Made {
                damaged: 1,
                ..made(NOW)
            },
            "Damaged",
        ),
        (
            Made {
                damaged_before: 1,
                ..made(NOW)
            },
            "Damaged originals",
        ),
    ] {
        let seen = found(
            good("a"),
            Backups {
                made: vec![bad],
                ..all.clone()
            },
        );
        assert!(seen.contains(text) && !seen.contains("Verified"), "{seen}");
        assert!(!seen.contains("sign good"), "{seen}");
    }
    // No room, a disk that is away, a time that is over, and a timer that is off.
    let short = Backups {
        disk: Some(Room {
            total: 1000 * GB,
            free: 99 * GB,
        }),
        ..all.clone()
    };
    assert!(found(good("a"), short).contains("Not enough space for the next backup"));
    let away = Backups {
        disk: None,
        made: vec![],
        ..all.clone()
    };
    assert!({
        let seen = found(good("a"), away);
        seen.contains("Backup disk not found") && !seen.contains("on schedule")
    });
    let over = Backups {
        next: Some(NOW - 1),
        ..all.clone()
    };
    let seen = found(good("a"), over);
    assert!(
        seen.contains("Automatic backup on") && !seen.contains("Next backup"),
        "{seen}"
    );
    let off = Backups {
        nightly: Some(false),
        next: None,
        ..all.clone()
    };
    let seen = found(good("a"), off);
    assert!(
        seen.contains("<h1>Automatic backup off") && !seen.contains("on schedule"),
        "{seen}"
    );
    // What to do about a late one depends on what is known of the disk.
    let mut late = good("a");
    late.backup.max_age = Some(DAY);
    late.backup.proven = Some(NOW - 3 * DAY);
    let why = |b: &Backups| found(late.clone(), b.clone());
    let seen = why(&all);
    assert!(
        typed(&seen).contains("journalctl") && !seen.contains("is connected"),
        "{seen}"
    );
    let full = Some(Room {
        total: 9 * GB,
        free: GB,
    });
    let seen = why(&Backups {
        disk: full,
        ..all.clone()
    });
    assert!(
        seen.contains("Free up space")
            && seen.contains("keep the last verified one of each content"),
        "{seen}"
    );
    assert!(
        why(&Backups {
            disk: None,
            ..all.clone()
        })
        .contains("is connected")
    );
    // The overview says the same.
    late.alerts = vec![alert("backup-late", Severity::Warning)];
    for (disk, text) in [
        (None, "is connected"),
        (full, "Free up space"),
        (all.disk, "in the backup log"),
    ] {
        let mut v = view(vec![late.clone()]);
        v.backups = Some(Backups {
            disk,
            ..all.clone()
        });
        let page = pages::today(&words(), &me(Role::Owner), &v, &[], true, None).into_string();
        assert!(page.contains(text), "{text}: {page}");
    }
    // How much room a live one takes nobody can tell before.
    let live = Backups {
        made: vec![Made {
            live: true,
            ..made(NOW)
        }],
        ..all
    };
    let seen = found(good("a"), live);
    assert!(
        seen.contains("live") && !seen.contains("more backup"),
        "{seen}"
    );
}

#[test]
fn whoever_has_no_backup_sees_the_way_to_the_first_one() {
    let mut d = good("a");
    d.backup.proven = None;
    let page = |d: &Dataset| {
        let v = view(vec![d.clone()]);
        typed(&backups::page(&words(), &me(Role::Owner), &v).into_string())
    };
    let seen = page(&d);
    assert!(
        seen.contains("sudo nerofs-backup setup --to DISK/nerofs"),
        "{seen}"
    );
    assert!(!seen.contains("key copy"), "{seen}");
    // Encrypted data: a copy that nobody has tried with a root key from elsewhere is not enough.
    for (copied, root_shown, asks) in [
        (Some(false), false, true),
        (None, true, true),
        (Some(true), false, true),
        (Some(true), true, false),
    ] {
        d.keys = Some(Keys { copied, root_shown });
        assert_eq!(
            page(&d).contains("key copy"),
            asks,
            "{copied:?} {root_shown}"
        );
    }
    assert!(!page(&good("a")).contains("backup setup"));
}

/// A page with its commands in one piece, without the marks that say where a line may break.
fn typed(page: &str) -> String {
    page.replace("<wbr>", "")
        .replace("<span class=\"w\">", "")
        .replace("</span>", "")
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
    let seen = in_sight(&page);
    for text in [
        "Manages users and views the server's status",
        "Views the server's status, can't change anything",
        "Views only their own space and previous versions of their files",
        "will also see the names of previous versions and deleted files",
    ] {
        assert!(seen.contains(text), "{text}");
    }
    assert!(!seen.contains("must not decide who comes in"));
}

#[test]
fn a_copy_is_offered_for_commands_and_invitations_and_not_for_secrets() {
    let v = view(vec![good("a")]);
    let page = backups::page(&words(), &me(Role::Owner), &v).into_string();
    assert!(
        typed(&page).contains("<code data-copy>sudo nerofs-backup status --in DISK/nerofs</code>")
    );
    let (owner, code) = (me(Role::Owner), "ABCDE-FGHJK");
    let page =
        forms::invited(&words(), &owner, "nero", "nero.local", "Sara", code, None).into_string();
    assert!(page.contains("<p data-copy><code class=\"big\">ABCDE-FGHJK</code></p>"));
    assert!(typed(&page).contains("<code data-copy>https://nero.local/welcome</code>"));
    // The code is behind the #, which no browser sends.
    assert!(typed(&page).contains("<code data-copy>https://nero.local/welcome#ABCDE-FGHJK</code>"));
    assert!(page.contains("<svg class=\"qr\""));
    // What console.js writes on the button comes with the page.
    assert!(page.contains("data-copy-word=\"Copy\" data-copied-word=\"Copied\""));
    let invitation = Invitation {
        name: "Sara".into(),
        role: Role::Person,
        uid: None,
        code: String::new(),
        until: NOW,
        again: false,
        by: None,
    };
    let app = AppSecret::new().unwrap();
    let page = forms::join(
        &words(),
        "nero",
        code,
        &invitation,
        &app,
        &Goal::default(),
        None,
    )
    .into_string();
    assert!(page.contains(&app.text()) && !page.contains("data-copy>"));
    assert!(!page.contains("<p data-copy"));
}

#[test]
fn the_warning_of_a_silent_console_comes_before_the_page() {
    let page = today(vec![good("a")]);
    assert!(page.find("id=\"stale\"").unwrap() < page.find("<header").unwrap());
}

/// The log with these deeds of Marco.
fn log(folders: &[&str]) -> String {
    let events: Vec<String> = folders
        .iter()
        .enumerate()
        .map(|(i, f)| {
            format!(
                r#"{{"number":"{i}","kind":"deleted","at":{NOW},"uid":1001,"address":"192.168.1.21","path":{{"known":"/{f}/{i}.jpg"}}}}"#
            )
        })
        .collect();
    let found = serde_json::from_str(&format!(
        r#"{{"events":[{}],"next":null}}"#,
        events.join(",")
    ))
    .unwrap();
    let dataset = Audited {
        name: "a".into(),
        opened: false,
        strict: false,
        keep_days: 90,
    };
    let known = BTreeMap::from([(1001, "Marco".to_owned())]);
    let trail = Trail {
        w: &words(),
        me: &me(Role::Owner),
        server: "nero",
        now: NOW,
        known: &known,
        past: false,
    };
    trail
        .events(
            &Question::default(),
            &dataset,
            std::slice::from_ref(&dataset),
            &found,
            false,
        )
        .into_string()
}

/// The inside of the opened line of the log for these deeds.
fn opened(folders: [&str; 4]) -> String {
    let page = log(&folders);
    let (_, inside) = page.split_once("</summary>").unwrap();
    inside.split_once("</details>").unwrap().0.to_owned()
}

#[test]
fn an_opened_line_of_the_log_says_only_what_differs() {
    let (link, lines) = {
        let inside = opened(["Old"; 4]);
        let (link, lines) = inside.split_once("<ol>").unwrap();
        (link.to_owned(), lines.to_owned())
    };
    // Who, once, as the way to their deeds alone.
    assert!(link.contains("uid=1001") && link.contains("Marco (1001)"));
    assert!(lines.contains("0.jpg") && lines.contains("class=\"when\""));
    for said in ["Marco", "deleted", "192.168.1.21", "Old"] {
        assert!(!lines.contains(said), "{said}: {lines}");
    }
    let lines = opened(["Old", "Old", "Old", "New"]);
    assert!(lines.contains(">Old<") && lines.contains(">New<"));
    assert!(!lines.contains("192.168.1.21"));
}

#[test]
fn a_day_is_named_once_and_each_line_has_its_folder_and_address() {
    let page = log(&["Old", "New"]);
    assert_eq!(page.matches("<h2>").count(), 1, "{page}");
    assert_eq!(page.matches("class=\"line\"").count(), 2);
    for folder in ["Old", "New"] {
        let cell = format!("<span class=\"folder\"><bdi>{folder}</bdi></span>");
        assert_eq!(page.matches(&cell).count(), 1, "{page}");
    }
    assert_eq!(page.matches("<bdi>192.168.1.21</bdi>").count(), 2);
    // A group says both once, on the line that opens it.
    let page = log(&["Old"; 4]);
    let (line, _) = page.split_once("</summary>").unwrap();
    assert!(line.contains("<bdi>Old</bdi>") && line.contains("<bdi>192.168.1.21</bdi>"));
}

#[test]
fn links_that_read_the_same_are_named_apart() {
    let account = Account {
        name: "Anna".into(),
        role: Role::Person,
        uid: None,
        ways: vec![Way::PasswordAndCode],
        last_seen: None,
        sessions: 0,
        closed: false,
        no_code: false,
    };
    let people = People {
        accounts: vec![account],
        open: vec![],
        log: vec![],
    };
    let shared = Some(("NeroID", "On"));
    let page = pages::people(&words(), &me(Role::Owner), "nero", NOW, &people, shared);
    let page = page.into_string();
    assert!(page.contains("aria-label=\"Manage: Anna\""));
    assert!(page.contains("aria-label=\"Manage: NeroID\""));
}

#[test]
fn the_rule_of_a_password_and_what_off_means_are_tied_to_what_they_are_about() {
    let invitation = Invitation {
        name: "Sara".into(),
        role: Role::Person,
        uid: None,
        code: String::new(),
        until: NOW,
        again: false,
        by: None,
    };
    let app = AppSecret::new().unwrap();
    let page = forms::join(
        &words(),
        "nero",
        "x",
        &invitation,
        &app,
        &Goal::default(),
        None,
    )
    .into_string();
    assert!(page.contains("aria-describedby=\"rule\""));
    assert!(page.contains("id=\"rule\">At least 12 characters<"));
    let trail = Trail {
        w: &words(),
        me: &me(Role::Owner),
        server: "nero",
        now: NOW,
        known: &BTreeMap::new(),
        past: false,
    };
    let off = trail.off().into_string();
    let seen = in_sight(&off);
    assert!(seen.contains("<p>Audit log is off</p>") && !seen.contains("When on"));
    assert!(off.contains("When on, it records"));
}

#[test]
fn an_alert_that_waits_comes_back_when_it_is_worse_or_its_time_is_over() {
    let room = |free| {
        Some(Room {
            total: 1000 << 30,
            free,
        })
    };
    let mut d = good("a");
    d.data = room(16 << 30);
    d.alerts = vec![alert("disk-low", Severity::Warning)];
    let aside = Aside::new(&d, &d.alerts[0], "Ada", NOW).unwrap();
    let page = |d: &Dataset, home| {
        pages::today(
            &words(),
            &me(Role::Owner),
            &view(vec![d.clone()]),
            std::slice::from_ref(&aside),
            home,
            None,
        )
        .into_string()
    };
    let waits = page(&d, true);
    assert!(
        waits.contains("Nothing new") && !waits.contains("No issues"),
        "{waits}"
    );
    assert!(waits.contains("/alert/back") && !waits.contains("/alert/aside"));
    assert!(
        !page(&d, false).contains("/alert/"),
        "from the internet nothing is changed"
    );
    d.data = room(11 << 30);
    assert!(page(&d, true).contains("1 issue"));
    d.data = room(16 << 30);
    d.alerts[0].severity = Severity::Urgent;
    assert!(page(&d, true).contains("1 issue"));
    d.alerts[0].severity = Severity::Warning;
    let holds = |now| aside.holds(&d, &d.alerts[0], now);
    assert!(holds(NOW) && holds(NOW - 60) && holds(NOW + 30 * 86_400 - 1));
    assert!(
        !holds(NOW + 30 * 86_400) && !holds(NOW - 86_400),
        "also with a clock that went back"
    );
    // A backup that is late gets later with each day.
    let late = alert("backup-late", Severity::Warning);
    let aside = Aside::new(&d, &late, "Ada", NOW).unwrap();
    assert!(
        aside.holds(&d, &late, NOW + 7 * 86_400 - 1) && !aside.holds(&d, &late, NOW + 7 * 86_400)
    );
    for code in [
        "disk-worn",
        "disk-errors",
        "disk-full",
        "audit-damaged",
        "dataset-closed",
        "from-the-future",
    ] {
        assert_eq!(
            Aside::new(&d, &alert(code, Severity::Warning), "Ada", NOW),
            None,
            "{code}"
        );
    }
}

#[test]
fn a_share_leads_to_its_story_and_permissions_for_owners() {
    let mut v = view(vec![good("a")]);
    v.shares = vec![Share {
        name: "foto".into(),
        dataset: "a".into(),
        path: "/Foto 1".into(),
        from: vec![],
        root_squash: true,
        all_squash: false,
    }];
    let page = |role| pages::shares(&words(), &me(role), &v).into_string();
    for link in ["/story", "/permissions"] {
        let link = format!("href=\"{link}?at=%2FFoto%25201&amp;dataset=a\"");
        assert!(page(Role::Owner).contains(&link), "{}", page(Role::Owner));
        assert!(!page(Role::Viewer).contains(&link));
    }
}
