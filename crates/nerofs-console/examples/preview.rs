// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Writes every page with made-up data to a directory, to look at. It is not part of the product.
//! Usage: `cargo run -p nerofs-console --example preview -- DIR`

use std::collections::BTreeMap;

use nerofs_api::ApiError;
use nerofs_api::audit::{AuditPage, Audited};
use nerofs_api::my::{MyDay, MyJob, MyVersion};
use nerofs_api::permissions::{
    Known, May, Permissions, SharePermissions, Step, Thing, UserPermissions,
};
use nerofs_api::{Bytes, DatasetState, FileKind, JobState, RecoveredPath};
use nerofs_console::audit::Question;
use nerofs_console::auth::People;
use nerofs_console::forms;
use nerofs_console::model::*;
use nerofs_console::pages::{self, Me};
use nerofs_console::past::{Kept, Past, Search};
use nerofs_console::permissions::{self, Place as Spot};
use nerofs_console::text::{Lang, Theme, Words};
use nerofs_console::trail::Trail;
use nerofs_console::versions::{Folder, Hit, Hits, Item, Way as Place};

const NOW: Time = 1_798_044_120; // 2026-12-23 17:42 in Rome
const DAY: i64 = 86_400;
const GB: u64 = 1_000_000_000;

fn history(end: u64, daily: u64, wobble: u64) -> Vec<(Time, u64)> {
    (0..=90u64)
        .map(|i| {
            let back = 90 - i;
            let bump = [0, 3, 1, 5, 2, 7, 4][(i % 7) as usize] * wobble;
            (
                NOW - back as i64 * DAY,
                end - back * daily - if back == 0 { 0 } else { bump },
            )
        })
        .collect()
}

/// `(uid, GB now, MB more each day)`.
fn days(people: &[(u32, u64, u64)]) -> Vec<Day> {
    (0..30)
        .map(|back| Day {
            at: NOW - back * DAY,
            people: people
                .iter()
                .map(|p| (p.0, p.1 * GB - p.2 * 1_000_000 * back as u64))
                .collect(),
        })
        .rev()
        .collect()
}

fn nights(missed: &[i64]) -> Vec<(Time, bool)> {
    (0..30)
        .map(|i| (NOW - (29 - i) * DAY - 63_720, !missed.contains(&(29 - i))))
        .collect()
}

fn person(name: &str, uid: u32, gb: u64, limit: Option<u64>, files: u64) -> PersonUse {
    PersonUse {
        name: name.into(),
        uid,
        space: gb * GB + 300_000_000,
        limit: limit.map(|l| l * GB),
        files,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).ok_or("give a directory")?);
    let home = Zone {
        name: "casa".into(),
        addresses: vec!["192.168.1.0/24".into()],
        people: None,
        port: Some(2049),
    };
    let mesh = Zone {
        name: "neronet".into(),
        addresses: vec!["100.64.0.0/10".into()],
        people: Some(vec!["Anna".into(), "Marco".into()]),
        port: Some(2049),
    };
    let room = |total: u64, free: u64| {
        Some(Room {
            total: total * GB,
            free: free * GB,
        })
    };
    let v = View {
        server: "nero-casa".into(),
        now: NOW,
        alerts_checked_at: Some(NOW - 9),
        started_at: Some(NOW - 50_520),
        spaces: vec![],
        datasets: vec![
            Dataset {
                name: "famiglia".into(),
                state: DatasetState::Writable,
                alerts: vec![],
                snapshots: 0,
                collects: true,
                journal: room(64, 51),
                metadata: room(64, 47),
                data: room(4000, 1384),
                backup: Backup {
                    proven: Some(NOW - 55_680),
                    max_age: Some(2 * DAY),
                    nights: nights(&[17]),
                },
                problems: vec![],
                counted: true,
                people: Some(vec![
                    person("Anna", 1001, 1212, Some(2000), 184_220),
                    person("Marco", 1002, 871, Some(1000), 96_412),
                    person("Sara", 1003, 368, Some(400), 41_087),
                    person("Nonna", 1004, 42, None, 3_911),
                ]),
                history: history(2616 * GB, 5 * GB, 2 * GB),
                days: days(&[
                    (1001, 1212, 3600),
                    (1002, 871, 1300),
                    (1003, 368, 1600),
                    (1004, 42, 30),
                ]),
            },
            Dataset {
                name: "lavoro".into(),
                state: DatasetState::Writable,
                alerts: vec![
                    Alert {
                        code: "disk-low".into(),
                        severity: Severity::Warning,
                        since: NOW - 2 * DAY - 9000,
                        message: String::new(),
                        next_step: String::new(),
                    },
                    Alert {
                        code: "backup-late".into(),
                        severity: Severity::Warning,
                        since: NOW - 30_000,
                        message: String::new(),
                        next_step: String::new(),
                    },
                ],
                snapshots: 0,
                collects: true,
                journal: room(64, 51),
                metadata: room(64, 47),
                data: room(500, 19),
                backup: Backup {
                    proven: Some(NOW - 3 * DAY - 55_680),
                    max_age: Some(2 * DAY),
                    nights: nights(&[0, 1, 2]),
                },
                problems: vec![],
                counted: true,
                people: Some(vec![
                    person("Marco", 1002, 402, None, 61_300),
                    person("Anna", 1001, 71, Some(100), 8_204),
                ]),
                history: history(481 * GB, 700_000_000, 300_000_000),
                days: days(&[(1002, 402, 2300), (1001, 71, 700)]),
            },
        ],
        shares: vec![
            Share {
                name: "foto".into(),
                dataset: "famiglia".into(),
                path: "/foto".into(),
                from: vec![home.clone(), mesh.clone()],
                root_squash: true,
                all_squash: false,
            },
            Share {
                name: "documenti".into(),
                dataset: "famiglia".into(),
                path: "/documenti".into(),
                from: vec![mesh.clone()],
                root_squash: true,
                all_squash: false,
            },
            Share {
                name: "studio".into(),
                dataset: "lavoro".into(),
                path: "/".into(),
                from: vec![home],
                root_squash: true,
                all_squash: false,
            },
        ],
    };
    let mut calm = v.clone();
    calm.datasets.truncate(1);
    calm.shares.truncate(2);
    let accounts = vec![
        Account {
            name: "Mohamed".into(),
            role: Role::Owner,
            uid: None,
            ways: vec![Way::PasswordAndCode],
            last_seen: Some(NOW - 120),
            sessions: 2,
            closed: false,
        },
        Account {
            name: "Marco".into(),
            role: Role::Viewer,
            uid: None,
            ways: vec![Way::PasswordAndCode],
            last_seen: Some(NOW - DAY - 20_000),
            sessions: 1,
            closed: false,
        },
        Account {
            name: "Anna".into(),
            role: Role::Person,
            uid: None,
            ways: vec![Way::PasswordAndCode],
            last_seen: Some(NOW - 5 * DAY),
            sessions: 0,
            closed: false,
        },
    ];
    let open = vec![Invitation {
        name: "Sara".into(),
        role: Role::Person,
        until: NOW + DAY - 6000,
        again: false,
    }];
    let log = vec![
        Entry {
            at: NOW - 120,
            who: "Mohamed".into(),
            what: Event::SignedIn(Way::PasswordAndCode),
            from: "192.168.1.24".into(),
        },
        Entry {
            at: NOW - 6000,
            who: "Mohamed".into(),
            what: Event::Invited("Sara".into(), Role::Person),
            from: "192.168.1.24".into(),
        },
        Entry {
            at: NOW - 31_000,
            who: "Marco".into(),
            what: Event::Failed(4),
            from: "192.168.1.77".into(),
        },
        Entry {
            at: NOW - DAY - 20_000,
            who: "Marco".into(),
            what: Event::SignedIn(Way::PasswordAndCode),
            from: "100.64.0.9".into(),
        },
        Entry {
            at: NOW - 3 * DAY,
            who: "Mohamed".into(),
            what: Event::RoleChanged("Marco".into(), Role::Viewer),
            from: "192.168.1.24".into(),
        },
    ];
    let people = People {
        accounts,
        open,
        log,
    };
    let me = Me {
        name: "Mohamed".into(),
        role: Role::Owner,
    };
    let anna = Me {
        name: "Anna".into(),
        role: Role::Person,
    };
    for (lang, code) in [(Lang::It, "it"), (Lang::En, "en")] {
        let w = Words {
            lang,
            zone: jiff::tz::TimeZone::get("Europe/Rome")?,
            theme: Theme::Device,
            login: "NeroID".into(),
        };
        let family = &v.datasets[0];
        let known = family
            .people
            .iter()
            .flatten()
            .map(|p| (p.uid, p.name.clone()))
            .collect();
        let known: std::collections::BTreeMap<_, _> = known;
        let typed = |a: Option<&Account>| forms::Typed {
            role: a.map_or(Role::Person, |a| a.role),
            uid: a.and_then(|a| a.uid),
            known: known.clone(),
            chosen: std::collections::BTreeMap::from([(1002, "Marco".to_owned())]),
            ..forms::Typed::default()
        };
        let account = people.accounts.last().ok_or("no accounts")?;
        let mine = forms::Mine {
            shared: Some("NeroID"),
            keys: Some("https://iam.example.org"),
            linked: true,
            password: true,
            local: true,
            home: true,
            changing: false,
        };
        let goal = nerofs_console::goal::Goal::default();
        let entry = forms::Entry {
            server: &v.server,
            new: false,
            shared: Some("NeroID"),
            over: true,
            goal: &goal,
        };
        let own = &family.people.as_ref().ok_or("no people")?[0];
        let files = pages::Files {
            address: Some("smb://nerofs.example.org/family"),
            deleted_days: Some(30),
            past: true,
            home: true,
        };
        let past = Past {
            files,
            w: &w,
            me: &anna,
            server: &v.server,
            now: v.now,
        };
        let day = |back: i64| MyDay {
            id: back.to_string(),
            taken_at: NOW - back,
        };
        let hit = |at: &str, kind, size, deleted, back: Option<i64>| Hit {
            id: at.into(),
            at: Place::read(at).unwrap_or_default(),
            kind,
            size: Some(size),
            files: None,
            deleted,
            gone_at: back.map(|b| NOW - b),
        };
        let hours = (0..24).map(|h| day(h * 3600 + 2520));
        let moments = hours.chain((2..30).map(|d| day(d * DAY + 63_720)));
        let kept = Kept {
            share: "space-1".into(),
            days: Some(moments.collect()),
            gone: Some(Hits {
                all: vec![
                    hit(
                        "/Foto/Mare 2026/IMG_2041.HEIC",
                        FileKind::File,
                        3_100_000,
                        true,
                        Some(4000),
                    ),
                    Hit {
                        files: Some(212),
                        ..hit(
                            "/Foto/Compleanno",
                            FileKind::Folder,
                            1_900_000_000,
                            true,
                            Some(2 * DAY),
                        )
                    },
                    hit("/Bozza.docx", FileKind::File, 48_000, false, Some(3 * DAY)),
                ],
                next: Some("10".into()),
                partial: false,
                nameless: 2,
            }),
        };
        let found = Hits {
            all: vec![
                hit(
                    "/Documenti/Ricette della nonna.docx",
                    FileKind::File,
                    184_000,
                    false,
                    None,
                ),
                hit(
                    "/Ricette vecchie.pdf",
                    FileKind::File,
                    920_000,
                    true,
                    Some(DAY),
                ),
                Hit {
                    size: None,
                    ..hit(
                        "/Archivio/Ricette",
                        FileKind::Folder,
                        0,
                        false,
                        Some(6 * DAY),
                    )
                },
            ],
            ..Hits::default()
        };
        let item = |name: &str, kind, size, back| Item {
            name: name.into(),
            kind,
            size,
            changed_at: NOW - back,
        };
        let held = Folder {
            items: vec![
                item("Bollette", FileKind::Folder, 14, 9 * DAY),
                item("Scuola", FileKind::Folder, 31, DAY),
                item("Contratto casa.pdf", FileKind::File, 2_410_000, 80 * DAY),
                item("Ricette della nonna.docx", FileKind::File, 184_000, 5000),
                item(
                    "Un nome molto lungo che qualcuno ha scritto tutto di seguito senza pensarci.txt",
                    FileKind::File,
                    900,
                    400 * DAY,
                ),
            ],
            next: None,
        };
        let documents = Place::read("/Documenti").ok_or("no path")?;
        let recipe = documents.with(b"Ricette della nonna.docx".to_vec());
        let version = |back: i64, size, current| MyVersion {
            kind: FileKind::File,
            size: Bytes(size),
            changed_at: NOW - back - 4000,
            newest: day(back),
            oldest: day(back + DAY),
            current,
        };
        let versions = [
            version(2520, 184_000, true),
            version(2 * DAY, 181_000, false),
            version(9 * DAY, 96_000, false),
        ];
        let job = |state, result| MyJob {
            id: "a".into(),
            state,
            result,
            error: None,
        };
        let back = RecoveredPath {
            path: "/Documenti/Ricette della nonna (2026-12-21 17.42).docx".into(),
            files: 1,
            folders: 0,
            bytes: Bytes(181_000),
            left_out: 0,
            owner_only: 0,
        };
        let known = BTreeMap::from([(1000, "Anna".to_owned()), (1001, "Marco".to_owned())]);
        let trail = Trail {
            w: &w,
            me: &me,
            server: "nero",
            now: NOW,
            known: &known,
            past: true,
        };
        let asked = Question::default();
        let recorded = Audited {
            name: "main".into(),
            opened: true,
            strict: false,
            keep_days: 90,
        };
        let all = [recorded.clone()];
        let events = deeds();
        let hidden = gaps();
        let sought = Question {
            name: "busta paga".into(),
            ..Question::default()
        };
        let datasets = ["casa".to_owned()];
        let may = permissions::View {
            w: &w,
            me: &me,
            server: "nero",
            known: &known,
            datasets: &datasets,
        };
        let spot = Spot {
            dataset: "casa".into(),
            at: Place::read("/Foto/Vacanze%202026").unwrap_or_default(),
        };
        let [rights, at_top, closed] = rights();
        let shut = Spot::read(&std::collections::HashMap::from([(
            "path".to_owned(),
            "/Privato/Lettere".to_owned(),
        )]));
        let nothing = ApiError {
            code: "no_such_path".into(),
            message: "there is nothing at that path".into(),
            next_step: String::new(),
            request_id: "r".into(),
        };
        for (name, page) in [
            ("past", past.days(&[kept])),
            (
                "past-find",
                past.found(&Search {
                    share: "space-1",
                    name: "ricette",
                    hits: Some(&found),
                    day: Some("2520"),
                }),
            ),
            (
                "past-folder",
                past.folder("space-1", &day(2 * DAY), &documents, &held, false),
            ),
            (
                "past-file",
                past.file("space-1", &day(2 * DAY), &recipe, &versions),
            ),
            (
                "past-back",
                past.job("space-1", &job(JobState::Done, Some(back))),
            ),
            (
                "record",
                trail.events(&asked, &recorded, &all, &events, false),
            ),
            (
                "record-gaps",
                trail.events(&sought, &recorded, &all, &hidden, true),
            ),
            ("record-locked", trail.locked(&asked, None)),
            ("record-off", trail.off()),
            ("permissions", may.answer(&spot, &rights)),
            ("permissions-top", may.answer(&Spot::default(), &at_top)),
            ("permissions-closed", may.answer(&shut, &closed)),
            ("permissions-locked", may.locked(&spot, None)),
            ("permissions-off", may.off()),
            ("permissions-nothing", may.refused(&spot, &nothing)),
            ("today", pages::today(&w, &me, &v)),
            ("calm", pages::today(&w, &me, &calm)),
            ("space", pages::space(&w, &me, &v)),
            ("shares", pages::shares(&w, &me, &v)),
            ("copies", pages::copies(&w, &me, &v)),
            (
                "people",
                pages::people(
                    &w,
                    &me,
                    &v.server,
                    v.now,
                    &people,
                    Some(("NeroID", w.t("Acceso", "On"))),
                ),
            ),
            ("own", pages::own(&w, &anna, &v, Some(own.uid), &files)),
            (
                "invite",
                forms::invite(&w, &me, &v.server, &typed(None), None),
            ),
            (
                "invited",
                forms::invited(
                    &w,
                    &me,
                    &v.server,
                    "nerofs.example.org",
                    "Sara",
                    "ABCDE-FGHJK-LMNPQ-RSTUV",
                    None,
                ),
            ),
            (
                "person",
                forms::person(
                    &w,
                    &me,
                    &v.server,
                    account,
                    &typed(Some(account)),
                    v.now,
                    None,
                ),
            ),
            (
                "not-found",
                forms::message(
                    &w,
                    w.t("Pagina non trovata", "Page not found"),
                    "",
                    Some(("/", w.t("Torna all'inizio", "Back to the start"))),
                ),
            ),
            ("me", forms::account(&w, &me, &v.server, &mine, None)),
            ("sign-in", forms::sign_in(&w, &entry, None)),
        ] {
            std::fs::write(dir.join(format!("{name}-{code}.html")), page.into_string())?;
        }
    }
    Ok(())
}

/// What Anna and Marco deleted, the newest first.
/// Nothing that was looked for, but places where it can be hidden.
fn gaps() -> AuditPage {
    let text = format!(
        r#"{{"events":[
{{"number":"14","kind":"started","at":{},"since":{}}},
{{"number":"13","kind":"deleted","at":{},"since":{},"count":15000,"uid":1000,"address":"192.168.1.20","path":{{"known":"/Foto/1.jpg"}},"to_path":{{"known":"/Foto/9.jpg"}}}},
{{"number":"12","kind":"lost","at":{},"since":{},"count":12,"what":"deleted"}}],"next":null}}"#,
        NOW - 900,
        NOW - 5400,
        NOW - DAY,
        NOW - DAY - 7200,
        NOW - 3 * DAY,
        NOW - 3 * DAY - 60,
    );
    serde_json::from_str(&text).unwrap_or(AuditPage {
        events: Vec::new(),
        next: None,
    })
}

fn deeds() -> AuditPage {
    let deed = |at: i64, uid: u32, more: &str| {
        let text = format!(
            "{{\"number\":\"{at}\",\"at\":{at},\"uid\":{uid},\"address\":\"192.168.1.{}\",{more}}}",
            uid % 200 + 20
        );
        serde_json::from_str(&text)
    };
    let gone = |path: &str| format!("\"kind\":\"deleted\",\"path\":{{\"known\":\"{path}\"}}");
    let mut all = vec![
        deed(
            NOW - 900,
            1000,
            r#""kind":"renamed","path":{"known":"/Foto/2026/vacanze.jpg"},"to_path":{"known":"/.bin/1"},"into_bin":true"#,
        ),
        deed(
            NOW - 5400,
            1001,
            r#""kind":"renamed","path":{"known":"/Documenti/.conti.tmp"},"to_path":{"known":"/Documenti/conti di casa.ods"},"replaced":true"#,
        ),
    ];
    for i in 0..23 {
        let path = format!("/Foto/vecchie/DSC_{:04}.jpg", 4100 - i);
        all.push(deed(NOW - DAY - i * 7, 1001, &gone(&path)));
    }
    all.push(deed(
        NOW - DAY - 9000,
        1000,
        r#""kind":"folder_deleted","path":{"known":"/Documenti/Bozze"}"#,
    ));
    all.push(deed(
        NOW - 3 * DAY,
        4242,
        r#""kind":"deleted","path":"erased""#,
    ));
    AuditPage {
        events: all.into_iter().filter_map(Result::ok).collect(),
        next: Some("12".into()),
    }
}

/// A folder that two shares lead to, and the top of the dataset.
fn rights() -> [Permissions; 3] {
    use May::{InGroup, No, Yes};
    let step = |name: &str, uid, gid, mode| Step {
        name: name.into(),
        uid,
        gid,
        mode,
    };
    let user = |uid, known, [reach, read, change, enter]: [May; 4], stopped_at| UserPermissions {
        uid,
        known,
        reach,
        read,
        change,
        enter,
        stopped_at,
        remove: if uid == 1001 && reach == Yes { Yes } else { No },
        groups: if reach == InGroup {
            vec![50]
        } else {
            Vec::new()
        },
    };
    let share = |name: &str, from, zones: &[&str], root, users| SharePermissions {
        name: name.into(),
        from,
        zones: zones.iter().map(|z| (*z).to_owned()).collect(),
        root,
        users,
        more_users: 0,
    };
    let steps = vec![
        step("", 0, 0, 0o755),
        step("Foto", 1000, 50, 0o750),
        step("Vacanze%202026", 1000, 50, 0o770),
    ];
    let all = [Yes; 4];
    let deep = Permissions {
        thing: Thing::Folder,
        shares: vec![
            share(
                "casa",
                0,
                &["lan", "neronet"],
                false,
                vec![
                    user(1000, Known::NeroNet, all, None),
                    user(1001, Known::Claimed, [InGroup; 4], None),
                    user(1000, Known::Claimed, all, None),
                    user(u32::MAX, Known::Others, [InGroup; 4], None),
                ],
            ),
            share(
                "telefono",
                1,
                &["ponte"],
                false,
                vec![user(1000, Known::Everybody, all, None)],
            ),
            share(
                "lavoro",
                0,
                &["ufficio"],
                true,
                vec![user(1001, Known::Claimed, [InGroup; 4], None)],
            ),
            share("vecchia", 0, &[], false, Vec::new()),
        ],
        folders: ["Sardegna", "Alpi", "%3Cb%3E"].map(str::to_owned).to_vec(),
        more_folders: false,
        steps: steps.clone(),
    };
    let top = Permissions {
        thing: Thing::Folder,
        steps: steps.into_iter().take(1).collect(),
        shares: vec![share(
            "casa",
            0,
            &["lan"],
            false,
            vec![
                user(1000, Known::Claimed, [Yes, Yes, No, Yes], None),
                user(1001, Known::Claimed, [Yes, Yes, No, Yes], None),
                user(u32::MAX, Known::Others, [Yes, Yes, No, Yes], None),
            ],
        )],
        folders: ["Foto", "Documenti", "Musica"].map(str::to_owned).to_vec(),
        more_folders: true,
    };
    let mut closed = top.clone();
    closed.steps.push(step("Privato", 1000, 1000, 0o700));
    closed.steps.push(step("Lettere", 1000, 1000, 0o755));
    closed.folders.clear();
    closed.more_folders = false;
    if let Some(s) = closed.shares.first_mut() {
        s.users = vec![
            user(1000, Known::Claimed, all, None),
            user(1001, Known::Claimed, [No, Yes, No, Yes], Some(1)),
            user(u32::MAX, Known::Others, [No, Yes, No, Yes], Some(1)),
        ];
    }
    [deep, top, closed]
}
