// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages. No style and no script stands in the HTML, because the content policy of the page
//! forbids both; positions on a scale are attributes of SVG.

use maud::{DOCTYPE, Html, html};
use nerofs_api::DatasetState;

use crate::model::{
    Account, Alert, Dataset, Entry, Event, Invitation, PersonUse, Role, Room, Severity, Share,
    Time, View, Way,
};
use crate::text::Words;

const DAY: i64 = 86_400;
/// The roles that can be given. The one between owner and viewer comes with the first button that changes
/// something in the storage; until then it would be a second name for viewer.
pub const OFFERED: [Role; 3] = [Role::Owner, Role::Viewer, Role::Person];

/// A page of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// What needs the owner now.
    Today,
    /// Who uses how much.
    Space,
    /// What is on the network, and for whom.
    Shares,
    /// Backups.
    Copies,
    /// Who may open this page.
    People,
    /// One's own account; not in the menu.
    Me,
}

/// Who is looking.
#[derive(Debug, Clone)]
pub struct Me {
    /// Their name.
    pub name: String,
    /// Their role.
    pub role: Role,
}

const MARK: Html = Html::from_already_escaped_const(
    r##"<svg class="mark" viewBox="0 0 48 48" aria-hidden="true"><path d="M12 39V13l24 24V9" fill="none" stroke="currentColor" stroke-width="6.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="36" cy="9" r="5" fill="#FFCC00" stroke="currentColor" stroke-width="2.6"/></svg>"##,
);

pub(crate) fn document(w: &Words, title: &str, class: &str, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang=(w.code()) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                title { (title) " · NeroFS" }
                link rel="icon" href="/assets/icon.svg" type="image/svg+xml";
                link rel="preload" href="/assets/overpass.woff2" as="font" type="font/woff2" crossorigin;
                link rel="stylesheet" href="/assets/console.css";
                script src="/assets/console.js" defer {}
            }
            body class=(class) { (body) }
        }
    }
}

pub(crate) fn shell(
    w: &Words,
    me: &Me,
    server: &str,
    active: Page,
    head: Html,
    title: &str,
    body: Html,
) -> Html {
    let pages = [
        (Page::Today, "/", w.t("Oggi", "Today")),
        (Page::Space, "/space", w.t("Spazio", "Space")),
        (Page::Shares, "/shares", w.t("Cartelle", "Shares")),
        (Page::Copies, "/copies", w.t("Copie", "Backups")),
        (Page::People, "/people", w.t("Persone", "People")),
    ];
    document(
        w,
        title,
        "",
        html! {
            a.skip href="#main" { (w.t("Vai al contenuto", "Skip to content")) }
            header.enamel {
                div.wide {
                    a.word href="/" { (MARK) "NeroFS" }
                    nav aria-label=(w.t("Pagine", "Pages")) {
                        @for (page, href, name) in pages {
                            a href=(href) aria-current=[(page == active).then_some("page")] { (name) }
                        }
                    }
                    a.me href="/me" {
                        span.server { (server) }
                        span.who { (me.name) }
                    }
                }
            }
            div.band { div.wide { (head) } }
            main #main.wide { (body) }
        },
    )
}

/// The sign for a state: a shape for each, so that nobody has to tell colours apart.
fn sign(kind: &str) -> Html {
    let inside = match kind {
        "good" => {
            r#"<circle cx="12" cy="12" r="8.5"/><circle class="in" cx="12" cy="12" r="3.5"/>"#
        }
        "warning" => {
            r#"<path d="M12 3.2 21.5 20h-19z"/><path class="line" d="M12 10v4.6M12 17v.6"/>"#
        }
        "urgent" => {
            r#"<path class="full" d="M8 2.5h8L21.5 8v8L16 21.5H8L2.5 16V8z"/><path class="line" d="M12 7v6M12 16.2v.6"/>"#
        }
        _ => r#"<circle class="dash" cx="12" cy="12" r="8.5"/>"#,
    };
    html! { svg class={ "sign " (kind) } viewBox="0 0 24 24" aria-hidden="true" { (Html::from_already_escaped_const(inside)) } }
}

const fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Urgent => "urgent",
        Severity::Warning => "warning",
        Severity::Notice => "notice",
    }
}

/// What an alert means and what to do: title, meaning, next step.
fn explain(w: &Words, a: &Alert, d: &Dataset) -> (String, String, String) {
    let texts = |t: (&str, &str), m: (&str, &str), n: (&str, &str)| {
        (
            w.t(t.0, t.1).to_owned(),
            w.t(m.0, m.1).to_owned(),
            w.t(n.0, n.1).to_owned(),
        )
    };
    match a.code.as_str() {
        "disk-low" => {
            let (title, _, next) = texts(
                ("Il disco si sta riempiendo", "The disk is filling up"),
                ("", ""),
                (
                    "Togli file che non servono, oppure aggiungi spazio. In Spazio vedi chi ne usa di più.",
                    "Remove files nobody needs, or add room. Space shows who uses most.",
                ),
            );
            let left = d.data.map_or_else(String::new, |r| {
                format!("{} {}. ", w.t("Restano", "Left:"), w.size(r.free))
            });
            let when = full_day(d).map_or_else(String::new, |at| {
                format!(
                    "{} {}. ",
                    w.t(
                        "Al ritmo dell'ultimo mese finiscono verso il",
                        "At last month's pace it runs out around"
                    ),
                    w.day(at, a.since)
                )
            });
            let then = w.t(
                "Quando il disco è pieno NeroFS rifiuta i file nuovi e tiene quelli che ci sono.",
                "On a full disk NeroFS refuses new files and keeps those it has.",
            );
            (title, format!("{left}{when}{then}"), next)
        }
        "disk-full" => texts(
            ("Il disco è pieno", "The disk is full"),
            (
                "I file nuovi vengono rifiutati, o lo saranno tra poco.",
                "New files are refused, or will be soon.",
            ),
            ("Libera spazio adesso.", "Free some room now."),
        ),
        "backup-late" => {
            let (title, _, next) = texts(
                ("La copia è in ritardo", "The backup is late"),
                ("", ""),
                (
                    "Controlla che il disco delle copie sia collegato. Il motivo è nel registro: journalctl -u nerofs-backup",
                    "Check that the backup disk is connected. The log has the reason: journalctl -u nerofs-backup",
                ),
            );
            let last = d.backup.proven.map_or_else(
                || {
                    w.t(
                        "Non c'è nessuna copia controllata. ",
                        "There is no proven backup. ",
                    )
                    .to_owned()
                },
                |at| {
                    format!(
                        "{} {}. ",
                        w.t(
                            "L'ultima copia controllata è del",
                            "The last proven backup is of"
                        ),
                        w.day(at, a.since)
                    )
                },
            );
            let then = w.t(
                "Se il disco si rompe oggi, perdi quello che è arrivato dopo.",
                "If the disk breaks today, what came later is lost.",
            );
            (title, format!("{last}{then}"), next)
        }
        "backup-incomplete" => texts(
            (
                "L'ultima copia lo ha lasciato fuori",
                "The last backup left it out",
            ),
            (
                "Gli altri dati sono stati copiati, questi no.",
                "The other data was saved, this was not.",
            ),
            (
                "Risolvi prima gli altri avvisi di questi dati, poi rifai la copia.",
                "First solve the other alerts of this data, then back up again.",
            ),
        ),
        "backup-unknown" => texts(
            ("Nessuno controlla le copie", "Nobody checks the backups"),
            (
                "Il controllo delle copie non è mai stato acceso.",
                "The check of the backups was never turned on.",
            ),
            (
                "Accendi la copia di ogni notte: è nella guida, capitolo 6.",
                "Turn on the nightly backup: guide, section 6.",
            ),
        ),
        "dataset-closed" => texts(
            ("Questi dati non si sono aperti", "This data did not open"),
            (
                "I dispositivi aspettano e tengono quello che non hanno ancora scritto.",
                "Clients wait and keep what they have not written yet.",
            ),
            (
                "Non riavviare più volte. Leggi il motivo qui sotto.",
                "Do not restart again and again. Read the reason below.",
            ),
        ),
        "dataset-read-only" => texts(
            (
                "Si legge ma non si scrive",
                "Reading works, writing does not",
            ),
            (
                "Un disco ha dato un errore e NeroFS si è fermato prima di fare danni.",
                "A disk failed and NeroFS stopped before doing harm.",
            ),
            (
                "Fai una copia di ciò che è cambiato, poi controlla il disco.",
                "Save what is new, then check the disk.",
            ),
        ),
        "disk-hangs" => texts(
            ("Un disco non risponde", "A disk does not answer"),
            (
                "Le scritture sono ferme da almeno due minuti.",
                "Writes have been stuck for at least two minutes.",
            ),
            (
                "Controlla il cavo e l'alimentazione del disco.",
                "Check the cable and the power of the disk.",
            ),
        ),
        "disk-errors" => texts(
            ("Un disco dà errori di lettura", "A disk has read errors"),
            (
                "Alcuni file potrebbero non aprirsi.",
                "Some files may not open.",
            ),
            (
                "Fai subito una copia e prepara un disco nuovo.",
                "Back up now and get a new disk ready.",
            ),
        ),
        _ => (a.message.clone(), String::new(), a.next_step.clone()),
    }
}

/// Bytes that the used space grows by each day, from the last 30 days, by least squares.
fn pace(history: &[(Time, u64)]) -> Option<f64> {
    let from = history.last()?.0 - 30 * DAY;
    let recent: Vec<_> = history.iter().filter(|p| p.0 >= from).collect();
    if recent.len() < 14 {
        return None;
    }
    #[allow(clippy::cast_precision_loss, reason = "an estimate for a chart")]
    let points: Vec<(f64, f64)> = recent
        .iter()
        .map(|p| ((p.0 - from) as f64 / DAY as f64, p.1 as f64))
        .collect();
    #[allow(clippy::cast_precision_loss, reason = "a few dozen points")]
    let n = points.len() as f64;
    let (mx, my) = (
        points.iter().map(|p| p.0).sum::<f64>() / n,
        points.iter().map(|p| p.1).sum::<f64>() / n,
    );
    let var: f64 = points.iter().map(|p| (p.0 - mx).powi(2)).sum();
    (var > 0.0).then(|| points.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum::<f64>() / var)
}

/// When the disk of the files is full at this pace; `None` if it does not grow or takes over two years.
fn full_day(d: &Dataset) -> Option<Time> {
    let (room, daily, last) = (d.data?, pace(&d.history)?, d.history.last()?.0);
    #[allow(clippy::cast_precision_loss, reason = "an estimate in days")]
    let days = room.free as f64 / daily;
    #[allow(clippy::cast_possible_truncation, reason = "checked to be small")]
    (daily > 0.0 && days < 730.0).then(|| last + (days as i64) * DAY)
}

fn worst(v: &View) -> Vec<(&Dataset, &Alert)> {
    let mut all: Vec<_> = v
        .datasets
        .iter()
        .flat_map(|d| d.alerts.iter().map(move |a| (d, a)))
        .collect();
    all.sort_by_key(|(_, a)| (a.severity, a.since));
    all
}

fn looked(w: &Words, v: &View) -> Html {
    match v.alerts_checked_at {
        Some(at) if v.now - at < 120 => html! {
            (w.t("Controllato alle", "Checked at")) " " time datetime=(Words::iso(at)) { (w.clock(at)) }
        },
        _ => html! {
            strong { (w.t("Il server non sta controllando: qui può mancare un avviso.", "The server is not checking: an alert may be missing here.")) }
        },
    }
}

/// The first page: what to do, then the way of a change through each dataset.
#[must_use]
pub fn today(w: &Words, me: &Me, v: &View) -> Html {
    let alerts = worst(v);
    let title = match alerts
        .iter()
        .filter(|(_, a)| a.severity != Severity::Notice)
        .count()
    {
        0 => w.t("Niente da fare", "Nothing to do").to_owned(),
        1 => w.t("Una cosa da fare", "One thing to do").to_owned(),
        n => format!("{n} {}", w.t("cose da fare", "things to do")),
    };
    let head = html! { h1 { (title) } p { (looked(w, v)) } };
    let body = html! {
        @if !alerts.is_empty() {
            section.todo aria-label=(w.t("Da fare", "To do")) {
                @for (d, a) in &alerts {
                    @let (title, meaning, next) = explain(w, a, d);
                    article class={ "alert " (severity(a.severity)) } {
                        (sign(severity(a.severity)))
                        div {
                            h2 { (title) }
                            p.meta { (d.name) ", " (w.since(a.since, v.now)) }
                            @if !meaning.is_empty() { p { (meaning) } }
                        }
                        p.next { strong { (w.t("Cosa fare", "What to do")) } (next) }
                    }
                }
            }
        }
        @for d in &v.datasets { (way(w, v, d)) }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Today,
        head,
        w.t("Oggi", "Today"),
        body,
    )
}

/// One stop on the way of a change.
struct Stop {
    name: &'static str,
    what: &'static str,
    state: &'static str,
    fact: String,
}

fn room_stop(w: &Words, r: Option<Room>, broken: bool) -> (&'static str, String) {
    let Some(r) = r else {
        return (
            "unknown",
            w.t("il disco non ha risposto", "the disk did not answer")
                .to_owned(),
        );
    };
    let fact = format!("{} {}", w.size(r.free), w.t("liberi", "free"));
    match () {
        () if broken => (
            "urgent",
            w.t("fermo per un errore", "stopped by an error").to_owned(),
        ),
        () if r.free < r.low_at() => ("warning", fact),
        () => ("good", fact),
    }
}

/// The way of a change: from the network to the backup, stop by stop.
fn way(w: &Words, v: &View, d: &Dataset) -> Html {
    let closed = matches!(d.state, DatasetState::NotOpen | DatasetState::Closed);
    let stuck = d.state == DatasetState::ReadOnly;
    let shares: Vec<_> = v
        .shares
        .iter()
        .filter(|s| s.dataset == d.name)
        .map(|s| s.name.as_str())
        .collect();
    let (journal, metadata, data) = (
        room_stop(w, d.journal, stuck),
        room_stop(w, d.metadata, stuck),
        room_stop(w, d.data, stuck),
    );
    let late = d.alerts.iter().any(|a| a.code.starts_with("backup-"));
    let copy = match d.backup.proven {
        Some(at) => (if late { "warning" } else { "good" }, w.moment(at, v.now)),
        None => (
            "unknown",
            w.t("nessuna copia controllata", "no proven backup")
                .to_owned(),
        ),
    };
    let stops = [
        Stop {
            name: w.t("Rete", "Network"),
            what: w.t("da dove arrivano i file", "where files come from"),
            state: if closed {
                "urgent"
            } else if shares.is_empty() {
                "unknown"
            } else {
                "good"
            },
            fact: if shares.is_empty() {
                w.t("non condiviso", "not shared").to_owned()
            } else {
                shares.join(", ")
            },
        },
        Stop {
            name: w.t("Diario", "Journal"),
            what: w.t(
                "ogni modifica, per prima cosa",
                "every change, first of all",
            ),
            state: journal.0,
            fact: journal.1,
        },
        Stop {
            name: w.t("Catalogo", "Catalogue"),
            what: w.t("nomi, date e permessi", "names, dates and permissions"),
            state: metadata.0,
            fact: metadata.1,
        },
        Stop {
            name: w.t("File", "Files"),
            what: w.t("il contenuto", "what is in them"),
            state: data.0,
            fact: data.1,
        },
        Stop {
            name: w.t("Copia", "Backup"),
            what: w.t("su un altro disco", "on another disk"),
            state: copy.0,
            fact: copy.1,
        },
    ];
    html! {
        section.plate {
            div.top {
                h2 { (d.name) }
                @if let Some(r) = d.data {
                    p { (w.size(r.used())) " " (w.t("usati su", "used of")) " " (w.size(r.total)) }
                }
            }
            ol.way {
                @for s in stops {
                    li class=(s.state) {
                        (sign(s.state))
                        div {
                            strong { (s.name) }
                            span.fact { (s.fact) }
                            span.what { (s.what) }
                        }
                    }
                }
            }
        }
    }
}

fn percent(part: u64, whole: u64) -> f64 {
    #[allow(clippy::cast_precision_loss, reason = "a position on a scale")]
    let p = if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    };
    p.clamp(0.0, 100.0)
}

fn at(p: f64) -> String {
    format!("{p:.2}%")
}

/// Who uses how much, for each dataset.
#[must_use]
pub fn space(w: &Words, me: &Me, v: &View) -> Html {
    let rooms = || v.datasets.iter().filter_map(|d| d.data);
    let (free, total) = (
        rooms().map(|r| r.free).sum(),
        rooms().map(|r| r.total).sum(),
    );
    let head = html! {
        h1 { (w.size(free)) " " (w.t("liberi", "free")) }
        p { (w.t("su", "of")) " " (w.size(total)) ", " (w.t("in", "in")) " " (v.datasets.len()) " " (w.t("archivi", "datasets")) }
    };
    let body = html! { @for d in &v.datasets { (dataset_space(w, v, d)) } };
    shell(
        w,
        me,
        &v.server,
        Page::Space,
        head,
        w.t("Spazio", "Space"),
        body,
    )
}

fn dataset_space(w: &Words, v: &View, d: &Dataset) -> Html {
    let mut people: Vec<&PersonUse> = d.people.iter().flatten().collect();
    people.sort_by_key(|p| std::cmp::Reverse(p.space));
    html! {
        section.plate {
            div.top {
                h2 { (d.name) }
                @if let Some(r) = d.data { p { (w.size(r.free)) " " (w.t("liberi", "free")) } }
            }
            @if let Some(r) = d.data { (platform(w, r, &people)) }
            @if d.history.len() > 1 && let Some(r) = d.data { (growth(w, v.now, d, r)) }
            @if people.is_empty() {
                p.empty { (w.t("Lo spazio per persona non viene contato. Si accende con", "Usage for each person is not counted. Turn it on with")) " " code { "nerofs quota on " (d.name) } "." }
            } @else {
                table {
                    thead { tr {
                        th { (w.t("Persona", "Person")) }
                        th.n { (w.t("Usa", "Uses")) }
                        th.meter { (w.t("Del suo limite", "Of their limit")) }
                        th.n { (w.t("File e cartelle", "Files and folders")) }
                    } }
                    tbody {
                        @for (i, p) in people.iter().enumerate() {
                            tr {
                                th scope="row" { span class={ "key k" (i.min(5)) } {} (p.name) }
                                td.n { (w.size(p.space)) }
                                td.meter {
                                    @if let Some(limit) = p.limit {
                                        @let share = percent(p.space, limit);
                                        svg.gauge class=[(share >= 90.0).then_some("near")] aria-hidden="true" {
                                            rect.rail width="100%" height="100%" {}
                                            rect.used width=(at(share)) height="100%" {}
                                        }
                                        span { (format!("{share:.0}%")) " " (w.t("di", "of")) " " (w.size(limit)) }
                                    } @else { span.quiet { (w.t("senza limite", "no limit")) } }
                                }
                                td.n.files { (w.count(p.files)) span.unit { " " (w.t("file", "files")) } }
                            }
                        }
                    }
                }
                p.note { (w.t(
                    "Per persona si conta la grandezza dei file. Sul disco possono occupare un po' di più o di meno.",
                    "For each person the size of the files counts. On the disk they may take a little more or less.",
                )) }
            }
        }
    }
}

/// The disk as one long platform: who stands where, and where the server warns.
fn platform(w: &Words, r: Room, people: &[&PersonUse]) -> Html {
    let counted: u64 = people.iter().map(|p| p.space).sum();
    let mut parts: Vec<(usize, u64)> = people.iter().take(5).map(|p| p.space).enumerate().collect();
    parts.push((
        5,
        r.used().max(counted) - parts.iter().map(|p| p.1).sum::<u64>(),
    ));
    let mut from = 0;
    let warn = percent(r.total - r.low_at(), r.total);
    html! {
        figure.platform {
            svg role="img" aria-label=(format!("{} {} {}", w.size(r.used()), w.t("usati su", "used of"), w.size(r.total))) {
                rect.rail y="0" width="100%" height="44" {}
                @for (i, bytes) in parts {
                    @if bytes > 0 {
                        rect class={ "k" (i) } x=(at(percent(from, r.total))) y="0" width=(at(percent(bytes, r.total))) height="44" {}
                    }
                    @let () = from += bytes;
                }
                line.limit x1=(at(warn)) x2=(at(warn)) y1="0" y2="54" {}
            }
            figcaption {
                span { "0" }
                span { (w.t("avviso a", "warning at")) " " (w.size(r.low_at())) " " (w.t("liberi", "free")) }
            }
        }
    }
}

/// Ninety days of used space, and where the last thirty lead.
fn growth(w: &Words, now: Time, d: &Dataset, r: Room) -> Html {
    const AHEAD: i64 = 90 * DAY;
    let first = d.history.first().map_or(now, |p| p.0);
    let (last, used) = d.history.last().copied().unwrap_or((now, 0));
    let span = (last + AHEAD - first).max(1);
    #[allow(clippy::cast_precision_loss, reason = "positions in a drawing")]
    let x = |t: Time| (t - first) as f64 * 1000.0 / span as f64;
    let y = |bytes: u64| 100.0 - percent(bytes, r.total);
    let line: String = d
        .history
        .iter()
        .map(|p| format!("{:.1},{:.2} ", x(p.0), y(p.1)))
        .collect();
    let full = full_day(d);
    let daily = pace(&d.history).unwrap_or(0.0).max(0.0);
    let end = full.unwrap_or(i64::MAX).min(last + AHEAD);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an estimate, not negative"
    )]
    let then = used + (daily * ((end - last) / DAY) as f64) as u64;
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "not negative, far below the limit"
    )]
    let monthly = (daily * 30.0) as u64;
    let sentence = match full {
        Some(at) => format!(
            "{} {}",
            w.t(
                "A questo ritmo è pieno verso il",
                "At this pace it is full around"
            ),
            w.day(at, now)
        ),
        None => w
            .t(
                "A questo ritmo basta per più di due anni",
                "At this pace it lasts for over two years",
            )
            .to_owned(),
    };
    html! {
        figure.growth {
            figcaption {
                strong { (sentence) }
                span { "+" (w.size(monthly)) " " (w.t("negli ultimi 30 giorni", "in the last 30 days")) }
            }
            svg.chart role="img" aria-label=(sentence) {
                svg viewBox="0 0 1000 100" preserveAspectRatio="none" width="100%" height="140" {
                    line.cap x1="0" x2="1000" y1="0" y2="0" {}
                    line.base x1="0" x2="1000" y1="100" y2="100" {}
                    polygon.area points=(format!("0,100 {line}{:.1},100", x(last))) {}
                    polyline.past points=(line) {}
                    line.ahead x1=(format!("{:.1}", x(last))) y1=(format!("{:.2}", y(used))) x2=(format!("{:.1}", x(end))) y2=(format!("{:.2}", y(then))) {}
                }
                circle.now cx=(at(x(last) / 10.0)) cy=(format!("{:.1}", y(used) * 1.4)) r="6" {}
                @if full.is_some_and(|f| f <= last + AHEAD) {
                    circle.end cx=(at(x(end) / 10.0)) cy="0" r="6" {}
                }
            }
            div.axis aria-hidden="true" {
                span { (w.day(first, now)) }
                span { (w.t("oggi", "today")) }
                span { (w.day(last + AHEAD, now)) }
            }
        }
    }
}

/// What is on the network and from where.
#[must_use]
pub fn shares(w: &Words, me: &Me, v: &View) -> Html {
    let head = html! {
        h1 { @if v.shares.len() == 1 { (w.t("Una cartella condivisa", "One shared folder")) } @else { (v.shares.len()) " " (w.t("cartelle condivise", "shared folders")) } }
        p { (w.t("Da un indirizzo che non è in questo elenco non entra nessuno.", "Nobody comes in from an address that is not listed here.")) }
    };
    let body = html! {
    @for s in &v.shares { (share(w, v, s)) }
    section.plate { ul.arrivals { li.stop {
                       div.from { strong { (w.t("Tutto il resto", "Everything else")) } span { (w.t("Internet compreso", "the internet too")) } }
                       (rail(false))
                       div.to { strong { (w.t("Non entra", "Kept out")) } span { (w.t("chiuso prima di leggere un solo byte", "closed before a single byte is read")) } }
                   }
                } }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Shares,
        head,
        w.t("Cartelle", "Shares"),
        body,
    )
}

fn share(w: &Words, v: &View, s: &Share) -> Html {
    html! {
        section.plate {
            div.top {
                h2 { (s.name) }
                p { (s.dataset) (s.path) }
            }
            ul.arrivals {
                @for z in &s.from {
                    li class=(if z.served { "good" } else { "stop" }) {
                        div.from {
                            strong { (z.name) }
                            span { (z.addresses.join(", ")) }
                        }
                        (rail(z.served))
                        div.to {
                            @if !z.served {
                                strong { (w.t("Non risponde", "Not served")) }
                                span { (w.t("il server non ascolta su questa rete", "the server does not listen on this network")) }
                            } @else if let Some(people) = &z.people {
                                strong { @if people.is_empty() { (w.t("Nessuno", "Nobody")) } @else { (people.join(", ")) } }
                                span { (w.t("riconosciuti da NeroNet, dispositivo per dispositivo", "recognised by NeroNet, device by device")) }
                            } @else {
                                strong { (w.t("Chi è su questa rete", "Whoever is on this network")) }
                                span { (w.t("il dispositivo dice chi è, e NeroFS si fida", "the device says who it is, and NeroFS trusts it")) }
                            }
                        }
                    }
                }
                }
            p.connect {
                span { (w.t("Da Linux", "From Linux")) }
                code { "sudo mount -t nfs -o vers=3 " (v.server) ":/" (s.name) " /mnt" }
            }
            @if s.all_squash {
                p.note { (w.t("Tutti contano come un solo account: qui i permessi tra persone non valgono.", "Everybody counts as one account: permissions between people do not apply here.")) }
            } @else if !s.root_squash {
                p.note.bad { (w.t("L'amministratore di ogni dispositivo può leggere e cambiare i file di tutti.", "The administrator of every device can read and change everybody's files.")) }
            }
        }
    }
}

fn rail(arrives: bool) -> Html {
    html! {
        svg.rail-line aria-hidden="true" {
            line x1="6" x2="100%" y1="12" y2="12" {}
            circle cx="7" cy="12" r="5" {}
            @if arrives { svg x="100%" overflow="visible" { path d="M-10 5 0 12l-10 7" {} } }
            @else { line x1="100%" x2="100%" y1="3" y2="21" {} }
        }
    }
}

/// Whether there is no backup, or an older one than allowed.
fn is_behind(d: &Dataset, now: Time) -> bool {
    let alert = d
        .alerts
        .iter()
        .any(|a| matches!(a.code.as_str(), "backup-late" | "backup-incomplete"));
    let old = |at: Time| d.backup.max_age.is_some_and(|max| now - at > max);
    alert || d.backup.proven.is_none_or(old)
}

/// Backups: how old the newest is, and night by night.
#[must_use]
pub fn copies(w: &Words, me: &Me, v: &View) -> Html {
    let behind = v.datasets.iter().filter(|d| is_behind(d, v.now)).count();
    let head = html! {
        h1 {
            @match (behind, v.datasets.len()) {
                (_, 0) => { (w.t("Niente da copiare", "Nothing to back up")) }
                (0, _) => { (w.t("Le copie sono in orario", "The backups are on time")) }
                (1, 1) => { (w.t("La copia è in ritardo", "The backup is late")) }
                (1, _) => { (w.t("Una copia è in ritardo", "One backup is late")) }
                (n, _) => { (n) " " (w.t("copie sono in ritardo", "backups are late")) }
            }
        }
        p { (w.t("Conta solo una copia che è stata riaperta e controllata.", "Only a backup that was opened again and checked counts.")) }
    };
    let body = html! {
        @for d in &v.datasets {
            section.plate {
                div.top {
                    h2 { (d.name) }
                    p { @if let Some(at) = d.backup.proven { (w.moment(at, v.now)) } @else { (w.t("mai", "never")) } }
                }
                @if !d.backup.nights.is_empty() {
                    @let missed = d.backup.nights.iter().filter(|n| !n.1).count();
                    ol.nights {
                        @for (night, made) in &d.backup.nights {
                            li class=(if *made { "made" } else { "missed" }) title=(format!("{}: {}", w.day(*night, v.now), if *made { w.t("copiato e controllato", "saved and checked") } else { w.t("nessuna copia", "no backup") })) {
                                span.hidden { (w.day(*night, v.now)) " " (if *made { w.t("fatta", "made") } else { w.t("mancata", "missed") }) }
                            }
                        }
                    }
                    div.axis aria-hidden="true" {
                        span { (w.day(d.backup.nights.first().map_or(v.now, |n| n.0), v.now)) }
                        span { (w.t("stanotte", "last night")) }
                    }
                    p { (match missed {
                        0 => w.t("Nessuna notte saltata.", "No night missed.").to_owned(),
                        1 => w.t("Una notte saltata.", "One night missed.").to_owned(),
                        n => format!("{n} {}", w.t("notti saltate.", "nights missed.")),
                    }) }
                }
            }
        }
        section.plate {
            h2 { (w.t("Tornare a una copia", "Going back to a backup")) }
            p.lead { (w.t(
                "Si torna indietro con tutto l'archivio, non con un file solo: quello che è arrivato dopo la copia si perde. Si fa dal server.",
                "A whole dataset goes back, not a single file: what came after the backup is lost. It is done on the server.",
            )) }
            ol.steps {
                li { (w.t("Guarda quali copie ci sono:", "See which backups there are:")) " " code { "sudo nerofs-backup status --in " (w.t("DISCO", "DISK")) } }
                li { (w.t("Metti da parte quello che hai adesso, senza cancellarlo.", "Move what you have now aside, without deleting it.")) }
                li { (w.t("Riporta la copia. I comandi esatti sono nella guida, capitolo 7.", "Restore the backup. The exact commands are in the guide, section 7.")) }
            }
        }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Copies,
        head,
        w.t("Copie", "Backups"),
        body,
    )
}

pub(crate) fn role(w: &Words, r: Role) -> &str {
    match r {
        Role::Owner => w.t("Proprietario", "Owner"),
        Role::Operator => w.t("Gestore", "Operator"),
        Role::Viewer => w.t("Osservatore", "Viewer"),
        Role::Person => w.t("Solo il suo spazio", "Own space only"),
    }
}

fn way_in(w: &Words, way: Way) -> &str {
    match way {
        Way::Passkey => "passkey",
        Way::NeroNet => "NeroNet",
        Way::PasswordAndCode => w.t("password e codice", "password and code"),
    }
}

/// Who may open this page, and what happened on it.
#[must_use]
pub fn people(
    w: &Words,
    me: &Me,
    server: &str,
    now: Time,
    accounts: &[Account],
    open: &[Invitation],
    log: &[Entry],
) -> Html {
    let head = html! {
        h1 { (accounts.len()) " " (w.t("persone possono entrare", "people can sign in")) }
        p { (w.t("Qui decidi chi apre questa pagina. Chi apre i file lo decidono le cartelle.", "Here you decide who opens this page. Who opens files is decided by the shares.")) }
    };
    let rights: [(&str, [bool; 3]); 4] = [
        (
            w.t(
                "Vede il suo spazio e l'ultima copia",
                "Sees their own space and the last backup",
            ),
            [true, true, true],
        ),
        (
            w.t(
                "Vede avvisi, dischi, cartelle e lo spazio di tutti",
                "Sees alerts, disks, shares and everybody's space",
            ),
            [true, true, false],
        ),
        (
            w.t(
                "Invita, cambia ruoli, chiude le sessioni",
                "Invites, changes roles, ends sessions",
            ),
            [true, false, false],
        ),
        (
            w.t("Legge i file degli altri", "Reads other people's files"),
            [false, false, false],
        ),
    ];
    let body = html! {
        section.plate {
            div.top {
                h2 { (w.t("Chi entra", "Who comes in")) }
                @if me.role == Role::Owner { a.button href="/people/invite" { (w.t("Invita una persona", "Invite somebody")) } }
            }
            ul.accounts {
                @for a in accounts {
                    li {
                        div { strong { (a.name) } span { (role(w, a.role)) } }
                        div.ways { span { (a.ways.iter().map(|x| way_in(w, *x)).collect::<Vec<_>>().join(w.t(" o ", " or "))) } span {
                            @if let Some(at) = a.last_seen { (w.t("entrato", "last in")) " " (w.moment(at, now)) } @else { (w.t("mai entrato", "never signed in")) }
                        } }
                        div.act {
                            @if a.sessions > 0 { a href={ "/person?name=" (encoded(&a.name)) } {
                                (a.sessions) " " (if a.sessions == 1 { w.t("sessione aperta", "open session") } else { w.t("sessioni aperte", "open sessions") })
                            } } @else { a href={ "/person?name=" (encoded(&a.name)) } { (w.t("Gestisci", "Manage")) } }
                        }
                    }
                }
                @for i in open {
                    li.waiting {
                        div { strong { (i.name) } span { (role(w, i.role)) } }
                        div.ways { span { (w.t("invito non ancora usato", "invitation not used yet")) } span { (w.t("vale fino a", "valid until")) " " (w.moment(i.until, now)) } }
                        div.act { form method="post" action="/people/cancel" { input type="hidden" name="name" value=(i.name); button type="submit" { (w.t("Annulla l'invito", "Cancel it")) } } }
                    }
                }
            }
        }
        section.plate {
            h2 { (w.t("Cosa può fare ogni ruolo", "What each role may do")) }
             table.rights {
                thead { tr { td {} @for r in OFFERED { th scope="col" { (role(w, r)) } } } }
                tbody { @for (what, who) in rights { tr data-none=(w.t("nessuno", "nobody")) {
                    th scope="row" { (what) }
                    @for (r, yes) in OFFERED.into_iter().zip(who) { td {
                        @if yes { (sign("good")) span.hidden { (w.t("sì", "yes")) } span.as aria-hidden="true" { (role(w, r)) } }
                        @else { span.no { (w.t("no", "no")) } }
                    } }
                } } }
            }
        }
        section.plate {
            h2 { (w.t("Cosa è successo", "What happened")) }
            ol.log {
                @for e in log {
                    li class=[matches!(e.what, Event::Failed(_)).then_some("bad")] {
                        time datetime=(Words::iso(e.at)) { (w.moment(e.at, now)) }
                        span { strong { @if e.who.is_empty() { (w.t("Uno sconosciuto", "Somebody unknown")) } @else { (e.who) } } " " (event(w, &e.what)) }
                        span.addr { (e.from) }
                    }
                }
            }
        }
    };
    shell(
        w,
        me,
        server,
        Page::People,
        head,
        w.t("Persone", "People"),
        body,
    )
}

fn event(w: &Words, e: &Event) -> String {
    match e {
        Event::SignedIn(way) => format!(
            "{} {}",
            w.t("è entrato con", "signed in with"),
            way_in(w, *way)
        ),
        Event::Failed(n) => format!(
            "{}: {n} {}",
            w.t("accesso rifiutato", "sign-in refused"),
            w.t("tentativi", "attempts")
        ),
        Event::Invited(who, r) => {
            format!("{} {who}: {}", w.t("ha invitato", "invited"), role(w, *r))
        }
        Event::RoleChanged(who, r) => format!(
            "{} {who}: {}",
            w.t("ha cambiato il ruolo di", "changed the role of"),
            role(w, *r)
        ),
        Event::SessionsEnded(who) => format!(
            "{} {who}",
            w.t("ha chiuso le sessioni di", "ended the sessions of")
        ),
        Event::Joined(r) => format!(
            "{}: {}",
            w.t("ha usato l'invito", "used the invitation"),
            role(w, *r)
        ),
        Event::InvitationCancelled(who) => format!(
            "{} {who}",
            w.t("ha annullato l'invito di", "cancelled the invitation of")
        ),
        Event::Removed(who) => format!("{} {who}", w.t("ha tolto", "removed")),
        Event::SignedOut => w.t("è uscito", "signed out").to_owned(),
    }
}

/// What somebody without a role in the storage sees: their own space, in every dataset that has some.
#[must_use]
pub fn own(w: &Words, me: &Me, v: &View, uid: Option<u32>) -> Html {
    let theirs = |d: &Dataset| {
        let people = d.people.as_ref()?;
        people.iter().find(|p| Some(p.uid) == uid).cloned()
    };
    let mine: Vec<(&Dataset, PersonUse)> = v
        .datasets
        .iter()
        .filter_map(|d| Some((d, theirs(d)?)))
        .collect();
    let used = mine.iter().map(|(_, p)| p.space).sum();
    let body = html! {
        header.enamel { div.wide { a.word href="/" { (MARK) "NeroFS" } a.me href="/me" { span.who { (me.name) } } } }
        div.band { div.wide {
            h1 { @if mine.is_empty() { (w.t("Non hai ancora file qui", "You have no files here yet")) } @else { (w.size(used)) " " (w.t("usati", "used")) } }
            p { (w.t("il tuo spazio su", "your space on")) " " (v.server) }
        } }
        main #main.wide {
            @for (d, p) in &mine {
                section.plate {
                    h2 { (d.name) }
                    @if let Some(l) = p.limit {
                        @let s = percent(p.space, l);
                        svg.gauge.big class=[(s >= 90.0).then_some("near")] aria-hidden="true" { rect.rail width="100%" height="100%" {} rect.used width=(at(s)) height="100%" {} }
                        p { (w.size(p.space)) " " (w.t("usati su", "used of")) " " (w.size(l)) }
                    } @else { p { (w.size(p.space)) ", " (w.t("senza limite", "no limit")) } }
                    p { (w.count(p.files)) " " (w.t("file e cartelle", "files and folders")) }
                    p.state { @if let Some(at) = d.backup.proven { (sign("good")) span { (w.t("Copia fatta e controllata", "Backup made and checked")) " " (w.moment(at, v.now)) } } @else { (sign("unknown")) span { (w.t("Non c'è ancora una copia controllata", "There is no proven backup yet")) } } }
                }
            }
            p.note { (w.t("La copia salva tutto l'archivio, se il disco si rompe. Per un file cancellato per sbaglio chiedi subito al proprietario.", "The backup saves the whole dataset if the disk breaks. For a file deleted by mistake ask the owner at once.")) }
        }
    };
    document(w, w.t("Il tuo spazio", "Your space"), "own", body)
}

/// The server does not answer. Nothing old is shown in its place.
#[must_use]
pub fn silent(w: &Words, me: &Me, server: &str) -> Html {
    let title = w.t("Il server non risponde", "The server does not answer");
    let body = html! {
        p { (w.t("NeroFS è spento, si sta avviando o è bloccato. Questa pagina riprova da sola.", "NeroFS is off, starting or stuck. This page tries again by itself.")) }
        p { (w.t("Se dura più di qualche minuto, guarda sul server:", "If this lasts more than a few minutes, look on the server:")) " " code { "systemctl status nerofs" } }
    };
    if me.role == Role::Person {
        return crate::forms::message(
            w,
            title,
            w.t("Riprova tra qualche minuto.", "Try again in a few minutes."),
            None,
        );
    }
    shell(
        w,
        me,
        server,
        Page::Today,
        html! { h1 { (title) } },
        title,
        body,
    )
}

/// A text as a value in an address.
fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
