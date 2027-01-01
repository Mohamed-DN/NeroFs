// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The story of one folder: a calendar in which each day is a piece of cloth, as high as much changed on it, and
//! what differs between the moment that somebody picks and today. The same drawing serves a person for their own
//! files and an owner for a dataset.
//!
//! A day leads to its first moment and shows what changed after that. So a day on which many files went leads to
//! the moment that still has them.

use std::collections::{BTreeMap, HashMap};

use maud::{Html, html};
use nerofs_api::story::{Change, Differences, Moment, Story};
use nerofs_api::{ApiError, FileKind};

use crate::audit::{Question, What};
use crate::model::Time;
use crate::pages::{Me, Page, again, beside, document, encoded, info, menu, top};
use crate::past::shown;
use crate::permissions::Place;
use crate::text::Words;
use crate::trail;
use crate::versions::{Compared, Line, Spot, Way};

/// Weeks in the calendar. What is older stands below as a list.
const WEEKS: usize = 6;
/// With so many files gone in a day the calendar says "look here".
const MANY: u64 = 10;
/// The kinds in the order in which they are shown: what can be brought back first.
const KINDS: [Change; 4] = [Change::Gone, Change::Changed, Change::Moved, Change::New];

/// Whose files the story is about.
#[derive(Debug, Clone, Copy)]
pub enum Of<'a> {
    /// The files of the person who looks, in a share of theirs. They can bring things back.
    Share(&'a str),
    /// A dataset, for an owner. The record says who did it.
    Dataset(&'a str),
}

/// What somebody picked in the story of a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    /// The moment; `None` for the calendar alone.
    pub day: Option<String>,
    /// Which differences; `None` for the first ones that there are.
    pub change: Option<Change>,
    /// From which one on.
    pub after: Option<String>,
}

fn code(change: Change) -> &'static str {
    match change {
        Change::Changed => "changed",
        Change::Moved => "moved",
        Change::New => "new",
        Change::Gone | Change::Unknown => "gone",
    }
}

const fn many(all: &Differences, change: Change) -> u64 {
    match change {
        Change::Gone => all.gone,
        Change::Changed => all.changed,
        Change::Moved => all.moved,
        Change::New => all.new,
        Change::Unknown => 0,
    }
}

fn whole(all: &Differences) -> u64 {
    KINDS
        .iter()
        .fold(0, |sum, k| sum.saturating_add(many(all, *k)))
}

/// How high the cloth of a day is: a thread more for about three times as much.
const fn threads(changes: u64) -> u8 {
    match changes {
        0 => 0,
        1..=2 => 1,
        3..=9 => 2,
        10..=29 => 3,
        30..=99 => 4,
        100..=299 => 5,
        _ => 6,
    }
}

impl Pick {
    /// Reads the fields of an address. What makes no sense counts as not picked.
    #[must_use]
    pub fn read(asked: &HashMap<String, String>) -> Self {
        let number = |name: &str| {
            let text = asked.get(name)?;
            let good = (1..=20).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
            good.then(|| text.clone())
        };
        let change = asked
            .get("change")
            .and_then(|c| KINDS.into_iter().find(|k| code(*k) == c.as_str()));
        Self {
            day: number("day"),
            change,
            after: number("after").filter(|_| change.is_some()),
        }
    }

    /// The fields that are picked, for an address or a form.
    #[must_use]
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let change = self.change.map(|c| code(c).to_owned());
        let all = [
            ("day", self.day.clone()),
            ("change", change),
            ("after", self.after.clone()),
        ];
        all.into_iter()
            .filter_map(|(n, value)| Some((n, value?)))
            .collect()
    }

    fn at(day: &str) -> Self {
        Self {
            day: Some(day.to_owned()),
            ..Self::default()
        }
    }
}

/// The address of the page for an owner.
#[must_use]
pub fn link(to: &Place, pick: &Pick) -> String {
    let mut link = to.address("/story");
    for (name, value) in pick.fields() {
        let sign = if link.contains('?') { '&' } else { '?' };
        link = format!("{link}{sign}{name}={value}");
    }
    link
}

/// What came of a pick.
#[derive(Debug)]
pub enum Found<'a> {
    /// Nothing was picked.
    Nothing,
    /// The moment is not kept any more.
    Lost,
    /// The server did not compare it; why, in words.
    Untold(&'a Moment, Html),
    /// The differences.
    There(&'a Moment, &'a Compared),
}

/// What the drawing needs.
#[derive(Debug, Clone, Copy)]
pub struct Telling<'a> {
    /// The words.
    pub w: &'a Words,
    /// The clock.
    pub now: Time,
    /// Whose files.
    pub of: Of<'a>,
    /// The folder.
    pub at: &'a Way,
}

/// What changed on one day, after its first moment.
struct Day<'a> {
    moments: Vec<&'a Moment>,
    /// `None` if the server did not look at all of it.
    after: Option<Differences>,
}

fn add(a: Differences, b: Differences) -> Differences {
    Differences {
        new: a.new.saturating_add(b.new),
        changed: a.changed.saturating_add(b.changed),
        moved: a.moved.saturating_add(b.moved),
        gone: a.gone.saturating_add(b.gone),
    }
}

/// What came after each moment: the difference that the next one has, or today.
fn after(story: &Story) -> Vec<(&Moment, Option<Differences>)> {
    let next = story.moments.iter().skip(1).map(|m| m.since);
    let next = next.chain([story.today]);
    story.moments.iter().zip(next).collect()
}

impl Telling<'_> {
    /// The address of this story with something picked.
    #[must_use]
    pub fn link(&self, pick: &Pick) -> String {
        match self.of {
            Of::Share(share) => {
                let mut link = format!(
                    "/past/story?share={}&path={}",
                    encoded(share),
                    encoded(&self.at.text())
                );
                for (name, value) in pick.fields() {
                    link = format!("{link}&{name}={value}");
                }
                link
            }
            Of::Dataset(dataset) => link(
                &Place {
                    dataset: dataset.to_owned(),
                    at: self.at.clone(),
                },
                pick,
            ),
        }
    }

    const fn name(&self, change: Change) -> &'static str {
        match change {
            Change::Gone | Change::Unknown => self.w.t("Eliminati", "Deleted"),
            Change::Changed => self.w.t("Modificati", "Changed"),
            Change::Moved => self.w.t("Spostati", "Moved"),
            Change::New => self.w.t("Nuovi", "New"),
        }
    }

    /// `3 cancellati, 12 nuovi`, for whoever cannot see the drawing.
    fn counts(&self, all: Option<&Differences>) -> String {
        let Some(all) = all else {
            return self.w.t("non contato", "not counted").to_owned();
        };
        let some: Vec<String> = KINDS
            .into_iter()
            .filter(|k| many(all, *k) > 0)
            .map(|k| {
                let count = many(all, k);
                let name = if count == 1 {
                    match k {
                        Change::Gone | Change::Unknown => self.w.t("eliminato", "deleted"),
                        Change::Changed => self.w.t("modificato", "changed"),
                        Change::Moved => self.w.t("spostato", "moved"),
                        Change::New => self.w.t("nuovo", "new"),
                    }
                    .to_owned()
                } else {
                    self.name(k).to_lowercase()
                };
                format!("{} {name}", self.w.count(count))
            })
            .collect();
        if some.is_empty() {
            self.w.t("nessuna modifica", "no changes").to_owned()
        } else {
            some.join(", ")
        }
    }

    /// The calendar, and below it the moments of the day that is picked.
    #[must_use]
    pub fn calendar(&self, story: &Story, picked: Option<&str>) -> Html {
        let w = self.w;
        let all = after(story);
        let row = usize::from(w.weekday(self.now)) + 1;
        let days = w.days_back(self.now, (WEEKS - 1) * 7 + row);
        let first = story.moments.first().map_or(self.now, |m| m.taken_at);
        // Whole weeks from the one with the first moment on.
        let begins = |i: usize| days.get(i + 1).copied().unwrap_or(Time::MAX);
        let skip = (0..WEEKS - 1)
            .take_while(|week| begins(week * 7 + 6) <= first)
            .count();
        let shown_from = days.get(skip * 7).copied().unwrap_or(self.now);
        let mut found: BTreeMap<usize, Day<'_>> = BTreeMap::new();
        for (m, d) in all.iter().filter(|(m, _)| m.taken_at >= shown_from) {
            let i = days.partition_point(|begin| *begin <= m.taken_at);
            let day = found.entry(i.saturating_sub(1)).or_insert(Day {
                moments: Vec::new(),
                after: Some(Differences::default()),
            });
            day.moments.push(m);
            day.after = day.after.zip(*d).map(|(a, b)| add(a, b));
        }
        let older: Vec<&Moment> = story
            .moments
            .iter()
            .filter(|m| m.taken_at < shown_from)
            .collect();
        let has = |day: &Day<'_>| day.moments.iter().any(|m| Some(m.id.as_str()) == picked);
        html! {
            div.weeks {
                ol.weekdays aria-hidden="true" { @for name in w.weekdays() { li { (name) } } }
                ol.month {
                    @for (i, begin) in days.iter().enumerate().skip(skip * 7) {
                        @let number = w.day_of_month(*begin, i == skip * 7);
                        li { @match found.get(&i) {
                            None => span.none { span.num { (number) } },
                            Some(day) => (self.day(day, &number, *begin, has(day))),
                        } }
                    }
                }
            }
            @if let Some(day) = found.values().find(|d| has(d)).filter(|d| d.moments.len() > 1) { (self.hours(day, &all, picked)) }
            @if !older.is_empty() { details open[older.iter().any(|m| Some(m.id.as_str()) == picked)] {
                summary { (w.t("Meno recenti", "Older")) }
                ul.hours { @for m in older.iter().rev() { (self.moment(m, &w.moment(m.taken_at, self.now), &all, picked)) } }
            } }
        }
    }

    fn day(&self, day: &Day<'_>, number: &str, begin: Time, picked: bool) -> Html {
        let w = self.w;
        let changes = day.after.as_ref();
        let many = changes.is_some_and(|a| a.gone >= MANY);
        let first = day.moments.first().map_or("", |m| m.id.as_str());
        // With the number that one sees, for whoever says what to press.
        let (date, named) = (w.day(begin, self.now), w.date(begin, self.now));
        let date = if date == named {
            date
        } else {
            format!("{date}, {named}")
        };
        let says = format!("{date}, {}", self.counts(changes));
        let cloth = changes.map_or_else(
            || "patch unknown".to_owned(),
            |a| format!("patch t{}", threads(whole(a))),
        );
        html! {
            a href=(self.link(&Pick::at(first))) aria-label=(says) title=(says) aria-current=[picked.then_some("true")] {
                span.num { (number) }
                @if many { span.look {} }
                span class=(cloth) {}
            }
        }
    }

    /// A link to one moment, called `name`, with a thread if something changed after it.
    fn moment(
        &self,
        m: &Moment,
        name: &str,
        all: &[(&Moment, Option<Differences>)],
        picked: Option<&str>,
    ) -> Html {
        let changes = all.iter().find(|(other, _)| other.id == m.id);
        let changes = changes.and_then(|(_, d)| d.as_ref());
        let look = changes.is_some_and(|a| a.gone >= MANY);
        html! { li { a href=(self.link(&Pick::at(&m.id))) aria-label={ (name) ", " (self.counts(changes)) } aria-current=[(Some(m.id.as_str()) == picked).then_some("true")] {
            (name)
            @if changes.is_some_and(|a| whole(a) > 0) { span.stitch.look[look] {} }
        } } }
    }

    fn hours(
        &self,
        day: &Day<'_>,
        all: &[(&Moment, Option<Differences>)],
        picked: Option<&str>,
    ) -> Html {
        let w = self.w;
        html! { ul.hours aria-label=(w.t("Ore", "Hours")) { @for m in &day.moments { (self.moment(m, &w.clock(m.taken_at), all, picked)) } } }
    }

    /// What the drawing means, for its "i".
    #[must_use]
    pub const fn about(&self) -> &'static str {
        self.w.t(
            "Altezza: numero di modifiche.\nPunto arancione: almeno dieci file eliminati.\nTratteggio: giorno senza dati.\nOgni giorno arriva fino allo snapshot successivo.", "Height: number of changes.\nOrange dot: at least ten files deleted.\nDashed: day with no data.\nEach day runs up to the next snapshot.",
        )
    }

    /// What came of the pick, below the calendar.
    #[must_use]
    pub fn below(&self, pick: &Pick, found: Found<'_>) -> Html {
        let w = self.w;
        match found {
            Found::Nothing => html! {},
            Found::Lost => {
                html! { section { p.lead role="status" { (w.t("Questo snapshot non è più disponibile.", "This snapshot is no longer available.")) } } }
            }
            Found::Untold(day, why) => html! { section.since {
                div.top { h2 { (w.t("Modifiche", "Changes")) } p { (w.from(day.taken_at, self.now)) } }
                (why)
                (self.back(day))
            } },
            Found::There(day, found) => self.compared(day, pick, found),
        }
    }

    /// What differs between the moment that is picked and today.
    fn compared(&self, day: &Moment, pick: &Pick, found: &Compared) -> Html {
        let w = self.w;
        let first = KINDS.into_iter().find(|k| many(&found.total, *k) > 0);
        let kind = pick.change.or(first);
        let since = w.from(day.taken_at, self.now);
        let title = w.t("Modifiche", "Changes");
        let about = w.t(
            "Un file spostato o rinominato compare in «Spostati», non in «Eliminati». Se è stato anche modificato, compare in «Modificati». Il ripristino crea una copia della versione precedente accanto a quella attuale, senza sostituire nulla.", "A moved or renamed file appears under “Moved”, not “Deleted”. If its content also changed, it appears under “Changed”. Restoring creates a copy of the previous version beside the current one, without replacing anything.",
        );
        html! { section.since {
            div.top { (beside(html! { h2 { (title) } }, info(w, "since", title, about))) p { (since) } }
            @if let Some(kind) = kind {
                nav.kinds aria-label=(w.t("Tipo", "Type")) {
                    @for k in KINDS {
                        @let count = many(&found.total, k);
                        @let name = html! { (self.name(k)) " " span.count { (w.count(count)) } };
                        @if count == 0 && k != kind { span { (name) } }
                        @else { a href=(self.link(&Pick { change: Some(k), ..Pick::at(&day.id) })) aria-current=[(k == kind).then_some("page")] { (name) } }
                    }
                }
                @let lines: Vec<&Line> = found.lines.iter().filter(|l| l.change == kind).collect();
                @if lines.is_empty() { p.lead { (w.t("Nessun file", "No files")) } }
                @else { ol.kept { @for l in &lines { (self.line(day, l)) } } }
                @if let Some(next) = Self::next(pick, found, kind) { p.lead { a.button.quiet href=(self.link(&Pick { change: Some(kind), after: Some(next), ..Pick::at(&day.id) })) { (w.t("Mostra altri", "Show more")) } } }
            } @else if !found.partial { p.lead { (w.t("Nessuna modifica", "No changes")) } }
            @if found.partial { p.note { (w.t("Troppi file da analizzare: i numeri reali possono essere più alti.", "Too many files to analyze: actual numbers may be higher.")) } }
            (self.back(day))
        } }
    }

    /// Where the rest of a kind begins. Without a choice the first kind stands at the beginning of all, so if it
    /// fills the part, the next one goes on with it.
    fn next(pick: &Pick, found: &Compared, kind: Change) -> Option<String> {
        let more = found.next.clone()?;
        let goes_on = found.lines.last().is_some_and(|l| l.change == kind);
        (pick.change.is_some() || goes_on).then_some(more)
    }

    fn line(&self, day: &Moment, l: &Line) -> Html {
        let w = self.w;
        let Some(here) = l.then.as_ref().or(l.now.as_ref()) else {
            return html! {};
        };
        let name = shown(here.at.name().unwrap_or_default());
        let folder = |at: &Way| {
            let names: Vec<String> = at
                .folder()
                .steps()
                .iter()
                .filter_map(|s| s.name().map(shown))
                .collect();
            if names.is_empty() {
                "/".to_owned()
            } else {
                names.join(" / ")
            }
        };
        let place = |s: &Spot| {
            let last = shown(s.at.name().unwrap_or_default());
            let folder = folder(&s.at);
            if last == name {
                folder
            } else if folder == "/" {
                last
            } else {
                format!("{folder} / {last}")
            }
        };
        html! { li {
            div {
                strong { bdi { (name) } }
                @if l.change == Change::Moved || l.then.as_ref().zip(l.now.as_ref()).is_some_and(|(a, b)| a.at != b.at) {
                    @if let Some(then) = &l.then { span { (w.t("Prima:", "Before:")) " " bdi { (folder(&then.at)) } } }
                    @if let Some(now) = &l.now { span { (w.t("Oggi:", "Today:")) " " bdi { (place(now)) } } }
                } @else { span { bdi { (folder(&here.at)) } } }
                span { (self.facts(l, here)) }
            }
            @match self.of {
                Of::Share(share) if matches!(l.change, Change::Gone | Change::Changed) && l.kind != FileKind::Other => @if let Some(then) = &l.then {
                    form.bring method="post" action="/past/recover" {
                        input type="hidden" name="share" value=(share);
                        input type="hidden" name="day" value=(day.id);
                        input type="hidden" name="path" value=(then.at.text());
                        button.go[l.change == Change::Gone] type="submit" aria-label={ (w.t("Ripristina", "Restore")) " " (name) } { (w.t("Ripristina", "Restore")) }
                    }
                },
                Of::Share(_) => {},
                // By the name it had then or has now, whichever the record would know last.
                Of::Dataset(dataset) => a href=(self.record(dataset, l, here)) aria-label={ (w.t("Registro attività", "Audit log")) ": " (name) } { (w.t("Registro attività", "Audit log")) },
            }
        } }
    }

    fn record(&self, dataset: &str, l: &Line, here: &Spot) -> String {
        let at = l.now.as_ref().unwrap_or(here);
        let name = String::from_utf8_lossy(at.at.name().unwrap_or_default()).into_owned();
        let q = Question {
            dataset: dataset.to_owned(),
            name,
            what: What::All,
            days: 0,
            ..Question::default()
        };
        q.link()
    }

    fn facts(&self, l: &Line, here: &Spot) -> String {
        let w = self.w;
        let size = |s: &Spot| w.size(s.size);
        match (l.kind, &l.then, &l.now) {
            (FileKind::Folder, ..) => {
                let what = w.t("cartella", "folder");
                l.files.map_or_else(
                    || what.to_owned(),
                    |n| format!("{what}, {} {}", w.count(n), w.t("file", "files")),
                )
            }
            (FileKind::Link, ..) => w.t("collegamento", "link").to_owned(),
            (FileKind::Other, ..) => w.t("non ripristinabile", "can't be restored").to_owned(),
            (FileKind::File, Some(then), Some(now)) if l.change == Change::Changed => {
                let when = w.moment(now.changed_at, self.now);
                if then.size == now.size {
                    format!("{}, {when}", size(now))
                } else {
                    let to = w.t("prima", "before");
                    format!("{} ({to} {}), {when}", size(now), size(then))
                }
            }
            _ => size(here),
        }
    }

    /// The folder as it was, and all of it back.
    fn back(&self, day: &Moment) -> Html {
        let w = self.w;
        let Of::Share(share) = self.of else {
            return html! {};
        };
        let as_it_was = format!(
            "/past/folder?share={}&day={}&path={}",
            encoded(share),
            encoded(&day.id),
            encoded(&self.at.text())
        );
        html! { p.lead { a href=(as_it_was) { (w.t("Cartella", "Folder")) " " (w.on(day.taken_at, self.now)) } } }
    }
}

/// The words of the server, which are in English and may hold anything.
fn said(e: &ApiError) -> Html {
    let text = format!("{} {}", e.message, e.next_step);
    html! { p.note lang="en" { (shown(text.trim().as_bytes())) } }
}

/// What the page of an owner needs.
#[derive(Debug, Clone, Copy)]
pub struct View<'a> {
    /// The words.
    pub w: &'a Words,
    /// Who is looking.
    pub me: &'a Me,
    /// The name of the machine.
    pub server: &'a str,
    /// The clock.
    pub now: Time,
    /// Every dataset.
    pub datasets: &'a [String],
    /// The shares, from which one can start.
    pub starts: &'a [(String, Place)],
}

impl View<'_> {
    const fn title(&self) -> &'static str {
        self.w.t("Cronologia", "History")
    }

    fn page(&self, head: Html, body: Html) -> Html {
        let w = self.w;
        let body = html! {
            (top(w, self.me, self.server, Some(Page::Shares), &menu(w)))
            main #main { div.head { (head) } div.body { (body) } }
        };
        document(w, self.title(), "story", body)
    }

    fn plain(&self, body: Html) -> Html {
        self.page(html! { h1 { (self.title()) } }, body)
    }

    /// The door of the server is not open: how to open it.
    #[must_use]
    pub fn off(&self) -> Html {
        let w = self.w;
        self.plain(html! { section {
            (trail::off_state(w, w.t("Si attiva con il registro attività, che registra chi elimina, crea, modifica o rinomina i file.", "It turns on with the audit log, which records who deletes, creates, changes or renames files.")))
            p.lead { strong { (w.t("Prima di attivarlo, informa gli utenti che le operazioni sui file vengono registrate.", "Before turning it on, tell users that file activity will be recorded.")) } }
            (trail::begin(w))
        } })
    }

    /// Password and code before anything is shown.
    #[must_use]
    pub fn locked(&self, to: &Place, pick: &Pick, trouble: Option<&str>) -> Html {
        let about = self.w.t(
            "Mostra i nomi dei file di tutti gli utenti, inclusi quelli eliminati. Resta aperto 15 minuti e la consultazione viene registrata.", "Shows the names of all users' files, including deleted ones. It stays open for 15 minutes and the access is logged.",
        );
        let mut fields = to.fields();
        fields.extend(pick.fields());
        self.plain(trail::locked(
            self.w,
            "/story/open",
            &fields,
            about,
            trouble,
        ))
    }

    /// The story of the folder at `to`.
    #[must_use]
    pub fn story(&self, to: &Place, story: &Story, pick: &Pick, found: Found<'_>) -> Html {
        let telling = Telling {
            w: self.w,
            now: self.now,
            of: Of::Dataset(&to.dataset),
            at: &to.at,
        };
        let head = beside(
            html! { h1 { (self.title()) } },
            info(self.w, "story", self.title(), telling.about()),
        );
        let body = html! {
            section { (self.asks(to, None)) (self.way(to)) p.also { a href=(to.link()) { (self.w.t("Autorizzazioni", "Permissions")) } } }
            section {
                @if !story.there_today { p.lead { (self.w.t("Non più presente", "No longer present")) } }
                @if story.moments.is_empty() { p.lead { (self.w.t("Nessuna versione precedente", "No previous versions")) } }
                @else { (telling.calendar(story, pick.day.as_deref())) }
            }
            (telling.below(pick, found))
        };
        self.page(head, body)
    }

    /// Why there is no answer for `to`.
    #[must_use]
    pub fn refused(&self, to: &Place, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            "no_such_path" => Some(w.t(
                "Nessuna cartella in questo percorso, né ora né nelle versioni precedenti.",
                "No folder at this path, now or in previous versions.",
            )),
            nerofs_api::my::NO_VERSIONS => {
                Some(w.t("Nessuna versione precedente", "No previous versions"))
            }
            "too_many" => Some(w.t("Limite orario raggiunto.", "Hourly limit reached.")),
            "busy" | "starting" => Some(w.t(
                "Il server è occupato. Riprova tra poco.",
                "The server is busy. Try again shortly.",
            )),
            _ => None,
        };
        let other = w.t(
            "Il server ha rifiutato l'operazione.",
            "The server rejected the operation.",
        );
        self.plain(html! {
            section { (self.asks(to, Some(ours.unwrap_or(other)))) @if ours.is_none() { (said(e)) } @else if let Some(when) = again(w, e) { p { (when) } } }
        })
    }

    /// Why there are no differences, in words.
    #[must_use]
    pub fn untold(&self, e: Option<&ApiError>) -> Html {
        html! {
            p.lead { (self.w.t("Conteggio non disponibile.", "Count not available.")) }
            @if let Some(e) = e { (said(e)) }
        }
    }

    fn asks(&self, to: &Place, trouble: Option<&str>) -> Html {
        let starts = if trouble.is_some() || to.at.is_top() {
            self.starts
        } else {
            &[]
        };
        crate::permissions::asks(self.w, "/story", self.datasets, starts, to, trouble)
    }

    fn way(&self, to: &Place) -> Html {
        crate::permissions::way(self.w, to, &|to| link(to, &Pick::default()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use jiff::tz::TimeZone;

    use super::*;
    use crate::text::{Lang, Theme};

    const HOUR: i64 = 3600;
    const DAY: i64 = 24 * HOUR;
    /// Wednesday 23 December 2026, 17:00 UTC.
    const NOW: Time = 1_798_045_200;
    const MIDNIGHT: Time = NOW - 17 * HOUR;

    fn words() -> Words {
        Words {
            lang: Lang::En,
            zone: TimeZone::UTC,
            theme: Theme::Device,
            login: crate::names::LOGIN.into(),
        }
    }

    fn gone(gone: u64) -> Option<Differences> {
        Some(Differences {
            gone,
            ..Differences::default()
        })
    }

    fn moment(id: &str, taken_at: Time, since: Option<Differences>) -> Moment {
        Moment {
            id: id.into(),
            taken_at,
            since,
        }
    }

    fn draw(story: &Story, picked: Option<&str>) -> String {
        let (w, top) = (words(), Way::default());
        let telling = Telling {
            w: &w,
            now: NOW,
            of: Of::Share("anna"),
            at: &top,
        };
        telling.calendar(story, picked).into_string()
    }

    /// The link of the day whose words begin like this.
    fn day<'a>(html: &'a str, says: &str) -> &'a str {
        let at = html.find(&format!("aria-label=\"{says}")).unwrap();
        let begin = html[..at].rfind("<a ").unwrap();
        &html[begin..begin + html[begin..].find("</a>").unwrap()]
    }

    #[test]
    fn a_day_shows_what_changed_after_its_first_moment_and_leads_there() {
        let story = Story {
            moments: vec![
                moment("1", MIDNIGHT - 2 * DAY, None),
                moment("2", MIDNIGHT - DAY, gone(3)),
                moment("3", MIDNIGHT, gone(12)),
                moment("4", MIDNIGHT + HOUR, gone(0)),
                moment("5", MIDNIGHT + 2 * HOUR, gone(1)),
            ],
            today: gone(1),
            there_today: true,
        };
        let html = draw(&story, Some("5"));
        // What the 22nd lost stands at the 22nd, and its link still has it.
        let lost = day(&html, "22 December, yesterday, 12 deleted");
        assert!(lost.contains("day=2") && lost.contains("class=\"look\"") && lost.contains("t3"));
        let few = day(&html, "21 December, 3 deleted");
        assert!(few.contains("day=1") && !few.contains("look") && few.contains("t2"));
        // Several moments of a day add up, and each can be picked.
        let today = day(&html, "23 December, today, 2 deleted");
        assert!(today.contains("day=3") && today.contains("aria-current"));
        assert!(html.contains("aria-label=\"01:00, 1 deleted\""));
        assert!(html.contains("aria-label=\"02:00, 1 deleted\" aria-current=\"true\""));
        // One week, from Monday to today.
        assert_eq!(html.matches("class=\"num\"").count(), 3);
        assert!(!draw(&story, None).contains("class=\"hours\""));
    }

    #[test]
    fn what_was_not_counted_does_not_look_like_nothing() {
        let story = Story {
            moments: vec![
                moment("1", MIDNIGHT - DAY, None),
                moment("2", MIDNIGHT, None),
                moment("3", MIDNIGHT + HOUR, gone(5)),
            ],
            today: gone(0),
            there_today: true,
        };
        let html = draw(&story, None);
        assert!(day(&html, "22 December, yesterday, not counted").contains("patch unknown"));
        assert!(day(&html, "23 December, today, 5 deleted").contains("t2"));
        let unknown = Story {
            today: None,
            ..story
        };
        // One part that nobody counted makes the whole day unknown.
        assert!(draw(&unknown, None).contains("today, not counted"));
    }

    #[test]
    fn the_calendar_has_whole_weeks_and_the_rest_below() {
        let old = moment("1", NOW - 100 * DAY, None);
        let new = moment("2", NOW - DAY, gone(1));
        let story = Story {
            moments: vec![old, new],
            today: gone(0),
            there_today: true,
        };
        let html = draw(&story, None);
        assert_eq!(html.matches("class=\"num\"").count(), 38);
        assert!(html.contains("16 Nov") && html.contains("1 Dec"));
        assert!(html.contains("<details><summary>Older") && html.contains("day=1\""));
        assert!(draw(&story, Some("1")).contains("<details open>"));
        let empty = draw(&Story::default(), None);
        assert_eq!(empty.matches("class=\"num\"").count(), 3);
    }

    #[test]
    fn the_small_word_before_a_moment_fits_the_day() {
        let mut w = words();
        let at = |day: i64| MIDNIGHT - (23 - day) * DAY;
        assert_eq!(w.from(at(18), NOW), "since 18 Dec, 00:00");
        assert_eq!(w.on(at(18), NOW), "on 18 Dec, 00:00");
        assert_eq!(w.on(at(22), NOW), "yesterday 00:00");
        w.lang = Lang::It;
        assert_eq!(w.from(at(18), NOW), "dal 18 dic, 00:00");
        assert_eq!(w.from(at(11), NOW), "dall'11 dic, 00:00");
        assert_eq!(w.on(at(8), NOW), "all'8 dic, 00:00");
        assert_eq!(w.from(at(22), NOW), "da ieri 00:00");
        assert_eq!(w.on(at(23), NOW), "di oggi 00:00");
    }

    #[test]
    fn a_pick_is_a_number_and_a_known_kind() {
        let read = |all: &[(&str, &str)]| {
            let all = all.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
            Pick::read(&all.collect())
        };
        let all = [("day", "7"), ("change", "moved"), ("after", "100")];
        assert_eq!(
            read(&all).fields(),
            all.map(|(n, v)| (n, v.to_owned())).to_vec()
        );
        for bad in ["", "-1", "7&x=1", "../7", "123456789012345678901"] {
            assert_eq!(read(&[("day", bad), ("change", bad)]), Pick::default());
        }
        // A place in no list means nothing.
        assert_eq!(read(&[("after", "5")]).after, None);
    }

    #[test]
    fn a_line_shows_both_places_and_no_tricks() {
        let (w, at) = (words(), Way::read("/a").unwrap());
        let spot = |path: &str, size| {
            Some(Spot {
                at: Way::read(path).unwrap(),
                size,
                changed_at: NOW - HOUR,
            })
        };
        let line = |change, then, now| Line {
            change,
            kind: FileKind::File,
            then,
            now,
            files: None,
        };
        let lines = vec![
            line(Change::Gone, spot("/a/%3Cb%3E%E2%80%AE.txt", 5), None),
            line(Change::Moved, spot("/a/x", 5), spot("/b/y", 5)),
            line(Change::New, None, spot("/a/z", 7)),
        ];
        let found = Compared {
            total: Differences {
                gone: 3,
                moved: 1,
                new: 1,
                changed: 0,
            },
            lines,
            next: Some("50".into()),
            partial: true,
        };
        let m = moment("9", NOW - DAY, None);
        let show = |of, change, found: &Compared| {
            let pick = Pick {
                change,
                ..Pick::at("9")
            };
            let telling = Telling {
                w: &w,
                now: NOW,
                of,
                at: &at,
            };
            telling.below(&pick, Found::There(&m, found)).into_string()
        };
        let gone = show(Of::Share("anna"), None, &found);
        assert!(gone.contains("&lt;b&gt;\u{fffd}.txt") && !gone.contains('\u{202e}'));
        assert!(
            gone.contains("name=\"path\" value=\"/a/%3Cb%3E%E2%80%AE%2Etxt\"")
                || gone.contains("name=\"path\" value=\"/a/%3Cb%3E%E2%80%AE.txt\"")
        );
        // A folder is one line and many files, so the total says nothing about more lines: here others follow.
        assert!(!gone.contains("after=") && gone.contains("may be higher"));
        let filled = Compared {
            lines: found.lines.get(..1).unwrap().to_vec(),
            ..found.clone()
        };
        let gone = show(Of::Share("anna"), None, &filled);
        assert!(gone.contains("change=gone&amp;after=50\""));
        let moved = show(Of::Share("anna"), Some(Change::Moved), &found);
        assert!(
            moved.contains("Before: <bdi>a</bdi>") && moved.contains("Today: <bdi>b / y</bdi>")
        );
        assert!(!moved.contains("<form") && moved.contains("change=moved&amp;after=50\""));
        // An owner reads who did it, and brings nothing back from here.
        let owner = show(Of::Dataset("main"), None, &found);
        assert!(!owner.contains("<form") && !owner.contains("/past/"));
        assert!(owner.contains("href=\"/record?") && owner.contains("dataset=main"));
    }

    #[test]
    fn one_is_said_as_one() {
        let (w, top) = (
            Words {
                lang: Lang::It,
                ..words()
            },
            Way::default(),
        );
        let telling = Telling {
            w: &w,
            now: NOW,
            of: Of::Share("anna"),
            at: &top,
        };
        let all = Differences {
            gone: 1,
            new: 2,
            ..Differences::default()
        };
        assert_eq!(telling.counts(Some(&all)), "1 eliminato, 2 nuovi");
    }
}
