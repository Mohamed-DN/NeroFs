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
use crate::pages::{Me, Page, beside, document, encoded, info, menu, top};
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
            Change::Gone | Change::Unknown => self.w.t("Cancellati", "Deleted"),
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
                let count = self.w.count(many(all, k));
                format!("{count} {}", self.name(k).to_lowercase())
            })
            .collect();
        if some.is_empty() {
            self.w.t("nessuna differenza", "no changes").to_owned()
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
                            None => span.none { (number) },
                            Some(day) => (self.day(day, &number, *begin, has(day))),
                        } }
                    }
                }
            }
            @if let Some(day) = found.values().find(|d| has(d)).filter(|d| d.moments.len() > 1) { (self.hours(day, &all, picked)) }
            @if !older.is_empty() { details open[older.iter().any(|m| Some(m.id.as_str()) == picked)] {
                summary { (w.t("Più vecchi", "Older ones")) }
                ul.hours { @for m in older.iter().rev() { li { a href=(self.link(&Pick::at(&m.id))) aria-current=[(Some(m.id.as_str()) == picked).then_some("true")] { (w.moment(m.taken_at, self.now)) } } } }
            } }
        }
    }

    fn day(&self, day: &Day<'_>, number: &str, begin: Time, picked: bool) -> Html {
        let w = self.w;
        let changes = day.after.as_ref();
        let many = changes.is_some_and(|a| a.gone >= MANY);
        let first = day.moments.first().map_or("", |m| m.id.as_str());
        let says = format!("{}: {}", w.date(begin, self.now), self.counts(changes));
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

    fn hours(
        &self,
        day: &Day<'_>,
        all: &[(&Moment, Option<Differences>)],
        picked: Option<&str>,
    ) -> Html {
        let w = self.w;
        html! { ul.hours aria-label=(w.t("Ore", "Hours")) { @for m in &day.moments {
            @let changes = all.iter().find(|(other, _)| other.id == m.id).and_then(|(_, d)| d.as_ref());
            @let clock = w.clock(m.taken_at);
            li { a href=(self.link(&Pick::at(&m.id))) aria-label={ (clock) ", " (self.counts(changes)) } aria-current=[(Some(m.id.as_str()) == picked).then_some("true")] {
                (clock)
                @if changes.is_some_and(|a| whole(a) > 0) { span.stitch.look[changes.is_some_and(|a| a.gone >= MANY)] {} }
            } }
        } } }
    }

    /// What the drawing means, for its "i".
    #[must_use]
    pub const fn about(&self) -> &'static str {
        self.w.t(
            "Più la stoffa di un giorno è alta, più cose sono cambiate quel giorno. Il punto arancione: almeno dieci file cancellati. Tratteggiato: non contato. Scegli un giorno per vedere com'era all'inizio e cosa è diverso oggi.",
            "The higher the cloth of a day, the more changed on it. The orange dot: at least ten files deleted. Dashed: not counted. Pick a day to see how it was at its beginning and what is different today.",
        )
    }

    /// What differs between the moment that is picked and today.
    #[must_use]
    pub fn compared(&self, day: &Moment, pick: &Pick, found: &Compared) -> Html {
        let w = self.w;
        let first = KINDS.into_iter().find(|k| many(&found.total, *k) > 0);
        let kind = pick.change.or(first);
        let since = w.moment(day.taken_at, self.now);
        let title = format!(
            "{} {since} {}",
            w.t("Da", "From"),
            w.t("a oggi", "to today")
        );
        let about = w.t(
            "Un file spostato o con un altro nome resta lo stesso file: qui è spostato, non cancellato. Quello che riporti indietro è una copia di allora, accanto a quello che c'è oggi. Niente viene sostituito.",
            "A file that was moved or renamed is still the same file: here it is moved, not deleted. What you bring back is a copy from then, beside what is there today. Nothing is replaced.",
        );
        html! { section.since {
            (beside(html! { h2 { (title) } }, info(w, "since", &title, about)))
            @if let Some(kind) = kind {
                nav.kinds aria-label=(w.t("Differenze", "Changes")) {
                    @for k in KINDS {
                        @let count = many(&found.total, k);
                        @let name = html! { (self.name(k)) " " span.count { (w.count(count)) } };
                        @if count == 0 && k != kind { span.quiet { (name) } }
                        @else { a href=(self.link(&Pick { change: Some(k), ..Pick::at(&day.id) })) aria-current=[(k == kind).then_some("page")] { (name) } }
                    }
                }
                @let lines: Vec<&Line> = found.lines.iter().filter(|l| l.change == kind).collect();
                @if lines.is_empty() { p.lead { (w.t("Nessun file", "No files")) } }
                @else { ol.kept { @for l in &lines { (self.line(day, l)) } } }
                @if let Some(next) = self.next(pick, found, kind, lines.len()) { p.lead { a.button.quiet href=(self.link(&Pick { change: Some(kind), after: Some(next), ..Pick::at(&day.id) })) { (w.t("Mostra gli altri", "Show the others")) } } }
            } @else if !found.partial { p.lead { (w.t("Nessuna differenza", "No changes")) } }
            @if found.partial { p.note { (w.t("Troppi file per guardarli tutti: i numeri veri possono essere più alti.", "Too many files to look at all of them: the true numbers may be higher.")) } }
            (self.back(day))
        } }
    }

    /// Where the rest of a kind begins. Without a choice the answer holds the first kind from its beginning.
    fn next(&self, pick: &Pick, found: &Compared, kind: Change, here: usize) -> Option<String> {
        if pick.change.is_some() {
            return found.next.clone();
        }
        let here = u64::try_from(here).unwrap_or(u64::MAX);
        (here > 0 && here < many(&found.total, kind)).then(|| here.to_string())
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
                        button.go[l.change == Change::Gone] type="submit" aria-label={ (w.t("Riporta indietro", "Bring back")) " " (name) } { (w.t("Riporta indietro", "Bring back")) }
                    }
                },
                Of::Share(_) => {},
                // By the name it had then or has now, whichever the record would know last.
                Of::Dataset(dataset) => a href=(self.record(dataset, l, here)) aria-label={ (w.t("Registro", "Log")) ": " (name) } { (w.t("Registro", "Log")) },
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
            (FileKind::Other, ..) => w
                .t("non si può riportare indietro", "cannot be brought back")
                .to_owned(),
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
        html! { p.lead { a href=(as_it_was) { (w.t("Tutta la cartella com'era", "The whole folder as it was")) } } }
    }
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
}

impl View<'_> {
    const fn title(&self) -> &'static str {
        self.w.t("Storia", "History")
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
            (trail::off_state(w, w.t("Si accende insieme al registro, che scrive chi cancella, crea, cambia o rinomina i file.", "It is turned on together with the log, which writes who deletes, makes, changes or renames files.")))
            p.lead { strong { (w.t("Prima dillo a chi usa i file.", "Tell the people who use the files first.")) } }
            (trail::begin(w))
        } })
    }

    /// Password and code before anything is shown.
    #[must_use]
    pub fn locked(&self, to: &Place, pick: &Pick, trouble: Option<&str>) -> Html {
        let about = self.w.t(
            "Mostra i nomi dei file di tutti, anche cancellati. Resta aperto 15 minuti, e il server scrive che hai guardato.",
            "It shows the names of everybody's files, deleted ones too. It stays open for 15 minutes, and the server notes that you looked.",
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
    pub fn story(
        &self,
        to: &Place,
        story: &Story,
        pick: &Pick,
        found: Option<(&Moment, &Compared)>,
    ) -> Html {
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
            section { (self.asks(to, None)) (self.way(to)) }
            section {
                @if !story.there_today { p.lead { (self.w.t("Oggi non c'è più", "Not there today")) } }
                @if story.moments.is_empty() { p.lead { (self.w.t("Nessuna versione di prima", "No earlier versions")) } }
                @else { (telling.calendar(story, pick.day.as_deref())) }
            }
            @if let Some((day, found)) = found { (telling.compared(day, pick, found)) }
        };
        self.page(head, body)
    }

    /// Why there is no answer for `to`.
    #[must_use]
    pub fn refused(&self, to: &Place, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            "no_such_path" => Some(w.t("Qui non c'è niente.", "There is nothing here.")),
            nerofs_api::my::NO_VERSIONS => {
                Some(w.t("Nessuna versione di prima", "No earlier versions"))
            }
            _ => None,
        };
        let said = format!("{} {}", e.message, e.next_step);
        self.plain(html! {
            section { (self.asks(to, Some(ours.unwrap_or(said.trim())))) }
        })
    }

    fn asks(&self, to: &Place, trouble: Option<&str>) -> Html {
        crate::permissions::asks(self.w, "/story", self.datasets, to, trouble)
    }

    fn way(&self, to: &Place) -> Html {
        crate::permissions::way(self.w, to, &|to| link(to, &Pick::default()))
    }
}
