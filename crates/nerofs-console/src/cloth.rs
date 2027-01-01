// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The cloth: a dataset over the last thirty nights. The height is its disk, a coloured thread is a piece of
//! somebody's space, and the nightly backup weaves the threads together. Where it did not run they hang
//! loose. Free space is what has no colour yet. What was before the first look stays empty.

use std::fmt::Write as _;

use maud::{Html, html};

use nerofs_api::DatasetState;

use crate::model::{Dataset, PersonUse, Time, View};
use crate::text::Words;

/// Nights on a cloth.
const NIGHTS: usize = 30;
/// The colour of whoever has none of their own, and of what belongs to nobody.
const REST: usize = 5;

/// How large a cloth is drawn. A phone gets a drawing of its own, so that its words stay readable.
#[derive(Clone, Copy)]
struct Look {
    class: &'static str,
    /// From one thread to the next.
    pitch: f64,
    /// How often the backup of a night passes.
    picks: f64,
    night: f64,
    /// How far the threads hang out.
    tail: f64,
    /// Room for the names.
    side: f64,
    /// Letters of a name that fit there.
    letters: usize,
    dot: f64,
}

const LOOKS: [Look; 2] = [
    Look {
        class: "cloth wide-only",
        pitch: 7.4,
        picks: 3.0,
        night: 24.4,
        tail: 16.0,
        side: 168.0,
        letters: 18,
        dot: 14.0,
    },
    Look {
        class: "cloth phone-only",
        pitch: 5.0,
        picks: 2.0,
        night: 9.0,
        tail: 6.0,
        side: 66.0,
        letters: 8,
        dot: 10.0,
    },
];

/// Where a number of the list of things to do stands on the cloth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spot {
    /// Where the backup stopped.
    Backup,
    /// Where the disk ends.
    Room,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Night {
    Woven,
    Loose,
    /// This page looked, and it is not known whether there was a backup, or the day is not over.
    Unsaid,
    /// Before the first look.
    Unknown,
}

/// The five who use most, each with a colour that is theirs on every cloth.
#[must_use]
pub fn colours(v: &View) -> Vec<u32> {
    let mut all: Vec<(u32, u64)> = Vec::new();
    for p in v.datasets.iter().flat_map(|d| d.people.iter().flatten()) {
        match all.iter_mut().find(|a| a.0 == p.uid) {
            Some(a) => a.1 = a.1.saturating_add(p.space),
            None => all.push((p.uid, p.space)),
        }
    }
    all.sort_by_key(|a| (std::cmp::Reverse(a.1), a.0));
    all.truncate(REST);
    // By number and not by size: whoever grows past another keeps the colour.
    let mut uids: Vec<u32> = all.into_iter().map(|a| a.0).collect();
    uids.sort_unstable();
    uids
}

/// The colour of a person.
#[must_use]
pub fn colour(colours: &[u32], uid: u32) -> usize {
    colours.iter().position(|u| *u == uid).unwrap_or(REST)
}

/// The threads of one person, or of all who have no colour of their own.
struct Band {
    name: String,
    size: u64,
    colour: usize,
    /// How many threads each night.
    threads: Vec<usize>,
}

impl Band {
    fn most(&self) -> usize {
        self.threads.iter().copied().max().unwrap_or(0)
    }
    fn now(&self) -> usize {
        self.threads.last().copied().unwrap_or(0)
    }
}

struct Cloth {
    /// Threads of the whole disk.
    total: usize,
    bands: Vec<Band>,
    nights: Vec<Night>,
    /// When each night began.
    days: Vec<Time>,
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a number of threads: rounded, never negative, at most `total`"
)]
fn threads(space: u64, disk: u64, total: usize) -> usize {
    let n = (space as f64 / disk.max(1) as f64 * total as f64).round() as usize;
    // Somebody with files has at least one thread.
    n.clamp(usize::from(space > 0), total)
}

impl Cloth {
    fn new(w: &Words, v: &View, d: &Dataset, colours: &[u32], total: usize) -> Option<Self> {
        let room = d.data?;
        let days = w.days_back(v.now, NIGHTS);
        let first = d.history.first().map_or(v.now, |h| h.0);
        // The look that counts for a day is the last one before the next day begins.
        let ends = |i: usize| days.get(i + 1).copied().unwrap_or(Time::MAX);
        let nights = days
            .iter()
            .enumerate()
            .map(
                |(i, day)| match d.backup.nights.iter().find(|n| n.0 == *day) {
                    Some((_, true)) => Night::Woven,
                    Some((_, false)) => Night::Loose,
                    None if first < ends(i) => Night::Unsaid,
                    None => Night::Unknown,
                },
            )
            .collect();
        let used = |i: usize| {
            d.history
                .iter()
                .rev()
                .find(|h| h.0 < ends(i))
                .map_or(0, |h| h.1)
        };
        let people: Vec<&PersonUse> = d.people.iter().flatten().collect();
        // Sizes of files may add up to more than the disk holds. The end of the disk must stay true.
        let counted = people.iter().fold(0_u64, |a, p| a.saturating_add(p.space));
        let disk = |space: u64| {
            let whole = u128::from(space) * u128::from(room.used().min(counted));
            u64::try_from(whole / u128::from(counted.max(1))).unwrap_or(u64::MAX)
        };
        let past = |uid: u32, i: usize| {
            let day = d.days.iter().rev().find(|x| x.at < ends(i))?;
            day.people.iter().find(|p| p.0 == uid).map(|p| p.1)
        };
        let mut bands: Vec<Band> = Vec::new();
        for (c, uid) in colours.iter().enumerate() {
            let Some(p) = people.iter().find(|p| p.uid == *uid && p.space > 0) else {
                continue;
            };
            let row = (0..NIGHTS).map(|i| {
                let space = if i + 1 == NIGHTS {
                    Some(p.space)
                } else {
                    past(p.uid, i)
                };
                threads(disk(space.unwrap_or(0)), room.total, total)
            });
            bands.push(Band {
                name: p.name.clone(),
                size: p.space,
                colour: c,
                threads: row.collect(),
            });
        }
        let mine: u64 = bands.iter().map(|b| disk(b.size)).sum();
        // In bytes and not in threads, or rounding would weave threads of nobody.
        let rest = |i: usize| {
            let named: u64 = people
                .iter()
                .filter(|p| colours.contains(&p.uid))
                .filter_map(|p| {
                    if i + 1 == NIGHTS {
                        Some(p.space)
                    } else {
                        past(p.uid, i)
                    }
                })
                .map(disk)
                .sum();
            let left = used(i).saturating_sub(named);
            threads(left, room.total, total).min(if left < room.total / 100 { 0 } else { total })
        };
        let rest: Vec<usize> = (0..NIGHTS).map(rest).collect();
        if rest.iter().any(|n| *n > 0) {
            let name = if bands.is_empty() {
                w.t("Usato", "Used")
            } else {
                w.t("Altro", "Other")
            };
            bands.push(Band {
                name: name.to_owned(),
                size: room.used().saturating_sub(mine),
                colour: REST,
                threads: rest,
            });
        }
        // More in the past than now may not fit any more: then only what is there now counts.
        if bands.iter().map(Band::most).sum::<usize>() > total {
            for b in &mut bands {
                let now = b.now();
                b.threads.iter_mut().for_each(|n| *n = (*n).min(now));
            }
        }
        // Everybody has at least one thread, so many people on a full disk may need more than it has.
        let total = total.max(bands.iter().map(Band::most).sum());
        Some(Self {
            total,
            bands,
            nights,
            days,
        })
    }

    /// The first night after the last backup.
    fn stopped(&self) -> usize {
        self.nights
            .iter()
            .rposition(|n| *n == Night::Woven)
            .map_or(0, |i| i + 1)
    }
}

#[allow(clippy::cast_precision_loss, reason = "positions in a drawing")]
const fn f(n: usize) -> f64 {
    n as f64
}

fn n(x: f64) -> String {
    let s = format!("{x:.1}");
    s.strip_suffix(".0").map_or(s.clone(), str::to_owned)
}

fn short(name: &str, letters: usize) -> String {
    if name.chars().count() <= letters {
        return name.to_owned();
    }
    name.chars()
        .take(letters.saturating_sub(1))
        .chain(['…'])
        .collect()
}

/// The cloth of a dataset, once for a wide screen and once for a phone; nothing if its disk did not answer.
#[must_use]
pub fn cloth(
    w: &Words,
    v: &View,
    d: &Dataset,
    id: usize,
    colours: &[u32],
    marks: &[(usize, Spot)],
) -> Html {
    let total = match v.datasets.len() {
        1 => 60,
        2 => 40,
        _ => 26,
    };
    let Some(c) = Cloth::new(w, v, d, colours, total) else {
        let why = match d.state {
            DatasetState::NotOpen | DatasetState::Closed => {
                w.t("Dati non disponibili.", "Data unavailable.")
            }
            _ => w.t("Il disco non ha risposto.", "The disk isn't responding."),
        };
        return html! { p.empty { (why) } };
    };
    let missed = d.backup.nights.iter().filter(|n| !n.1).count();
    let label = format!(
        "{}: {}; {} {}",
        d.name,
        c.bands
            .iter()
            .map(|b| format!("{} {}", b.name, w.size(b.size)))
            .collect::<Vec<_>>()
            .join(", "),
        w.t(
            "notti senza backup verificato:",
            "nights without a verified backup:"
        ),
        missed
    );
    html! { @for (i, look) in LOOKS.iter().enumerate() { (draw(w, v, d, &c, *look, &format!("w{id}-{i}-"), &label, marks)) } }
}

#[allow(clippy::too_many_arguments, reason = "one drawing")]
fn draw(
    w: &Words,
    v: &View,
    d: &Dataset,
    c: &Cloth,
    l: Look,
    id: &str,
    label: &str,
    marks: &[(usize, Spot)],
) -> Html {
    let height = f(c.total) * l.pitch;
    let width = f(NIGHTS + 1) * l.night;
    let end = width + l.tail;
    let y = |thread: usize| height - (f(thread) + 0.5) * l.pitch;
    let (mut raw, mut below) = (String::new(), 0);
    let mut woven = Vec::new();
    let mut loose = Vec::new();
    let mut names: Vec<(f64, &Band)> = Vec::new();
    for b in &c.bands {
        let mut path = String::new();
        for t in 0..b.most() {
            let here = |i: usize| b.threads.get(i).is_some_and(|n| t < *n);
            let line = y(below + t);
            let mut i = 0;
            while i < NIGHTS {
                let from = i;
                let state = |i: usize| {
                    let open = matches!(c.nights.get(i), Some(Night::Loose | Night::Unsaid));
                    (here(i), open)
                };
                while i < NIGHTS && state(i) == state(from) {
                    i += 1;
                }
                match state(from) {
                    (false, _) => {
                        let _ = write!(
                            raw,
                            "M{} {}H{}",
                            n(f(from) * l.night),
                            n(line),
                            n(f(i) * l.night)
                        );
                    }
                    (true, true) if i < NIGHTS => {
                        let _ = write!(
                            path,
                            "M{} {}H{}",
                            n(f(from) * l.night),
                            n(line),
                            n(f(i) * l.night)
                        );
                    }
                    (true, true) => hang(&mut path, f(from) * l.night, end, line, below + t, l),
                    (true, false) => {}
                }
            }
            if !here(NIGHTS - 1) {
                let _ = write!(raw, "M{} {}H{}", n(f(NIGHTS) * l.night), n(line), n(end));
            } else if c.nights.last() == Some(&Night::Woven) {
                hang(&mut path, f(NIGHTS) * l.night, end, line, below + t, l);
            }
        }
        let mut i = 0;
        while i < NIGHTS {
            let from = i;
            let state = |i: usize| {
                (
                    b.threads.get(i).copied().unwrap_or(0),
                    c.nights.get(i) == Some(&Night::Woven),
                )
            };
            while i < NIGHTS && state(i) == state(from) {
                i += 1;
            }
            if let (threads @ 1.., true) = state(from) {
                // A small gap only where the weaving ends, not where a thread comes in.
                let ends = |i: Option<usize>| {
                    let next = i.and_then(|i| c.nights.get(i));
                    if next == Some(&Night::Woven) {
                        0.0
                    } else {
                        0.8
                    }
                };
                let (left, right) = (ends(from.checked_sub(1)), ends(Some(i)));
                woven.push((
                    b.colour,
                    f(from) * l.night + left,
                    height - f(below + threads) * l.pitch,
                    f(i - from) * l.night - left - right,
                    f(threads) * l.pitch,
                ));
            }
        }
        loose.push((b.colour, path));
        if b.now() > 0 {
            names.push((height - (f(below) + f(b.now()) / 2.0) * l.pitch, b));
        }
        below += b.most();
    }
    for t in below..c.total {
        let _ = write!(raw, "M0 {}H{}", n(y(t)), n(end));
    }
    let wide = l.side > 100.0;
    let text = end + 8.0;
    let mut labels: Vec<(f64, bool, &Band)> = Vec::new();
    let mut last = f64::MAX;
    for (at, b) in names {
        // Two lines where there is room, one where there is not, none on top of another.
        let two = wide && f(b.now()) * l.pitch >= 40.0;
        let (up, down) = if two { (18.0, 16.0) } else { (9.0, 9.0) };
        let at = at.min(last - down);
        last = at - up;
        labels.push((at, two, b));
    }
    let foot = height + if wide { 24.0 } else { 19.0 };
    let stop = c.stopped();
    let first = c
        .nights
        .iter()
        .position(|n| *n != Night::Unknown)
        .unwrap_or(NIGHTS - 1);
    let date = |i: usize| c.days.get(i).map_or_else(String::new, |t| w.day(*t, v.now));
    let gaps: Vec<usize> = (first..stop)
        .filter(|i| c.nights.get(*i) == Some(&Night::Loose))
        .collect();
    let apart = |i: usize| f(i - first) * l.night > 62.0 && f(NIGHTS - i) * l.night > 62.0;
    let named = |i: usize| gaps.len() == 1 && apart(i);
    let right = f(stop) * l.night;
    // A cloth that ends just before today has no room for a second date.
    let ended = stop > 0
        && f(NIGHTS - stop) * l.night >= if wide { 48.0 } else { 26.0 }
        && (gaps.len() != 1 || gaps.iter().all(|i| f(stop - i) * l.night > 110.0));
    let mark = |s: Spot| match s {
        Spot::Backup => (right.max(l.dot), height - f(below) * l.pitch * 0.5),
        Spot::Room => (width - l.night * 0.4, 2.0),
    };
    let tile = (l.night / l.picks * 4.0, l.pitch * 4.0);
    html! {
        svg class=(l.class) viewBox={ "0 " (n(-l.dot - 3.0)) " " (n(end + l.side)) " " (n(foot + l.dot + 11.0)) } role="img" aria-label=(label) {
            defs { @for b in &c.bands { (weave(&format!("{id}{}", b.colour), b.colour, l, tile, height)) } }
            path.raw d=(raw) {}
            line.disk x1="0" x2=(n(end)) y1="0" y2="0" {}
            @for (k, path) in &loose { path class={ "loose k" (k) } d=(path) {} }
            @for (k, x, top, across, tall) in &woven {
                rect fill={ "url(#" (id) (k) ")" } x=(n(*x)) y=(n(*top)) width=(n(*across)) height=(n(*tall)) {}
            }
            @for (at, two, b) in &labels {
                @if *two {
                    text.name x=(n(text)) y=(n(at - 3.0)) { (short(&b.name, l.letters)) }
                    text x=(n(text)) y=(n(at + 15.0)) { (w.size(b.size)) }
                } @else {
                    text x=(n(text)) y=(n(at + 5.0)) { tspan.name { (short(&b.name, l.letters - if wide { 8 } else { 0 })) } @if wide { " " (w.size(b.size)) } }
                }
            }
            @if wide && let Some(r) = d.data && labels.last().is_none_or(|t| t.0 > 40.0) {
                text x=(n(text)) y="4" { (w.t("tutto il disco", "the whole disk")) }
                text x=(n(text)) y="22" { (w.size(r.total)) }
            }
            text x=(n(f(first.min(NIGHTS - 4)) * l.night)) y=(n(foot)) { (date(first)) }
            text x=(n(width)) y=(n(foot)) text-anchor="end" { (w.t("oggi", "today")) }
            @if ended && right > 120.0 { text x=(n(right)) y=(n(foot)) text-anchor="end" { (date(stop - 1)) } }
            @for i in &gaps {
                @let x = (f(*i) + 0.5) * l.night;
                circle.dot cx=(n(x)) cy=(n(height + 9.0)) r=(if wide { "4" } else { "3.2" }) {}
                @if named(*i) { text x=(n(x)) y=(n(foot + 7.0)) text-anchor="middle" { (date(*i)) } }
            }
            @for (number, spot) in marks {
                @let (x, y) = mark(*spot);
                circle.halo cx=(n(x)) cy=(n(y)) r=(n(l.dot + 3.0)) {}
                circle.dot cx=(n(x)) cy=(n(y)) r=(n(l.dot)) {}
                text.number x=(n(x)) y=(n(y + 5.4)) text-anchor="middle" { (number) }
            }
        }
    }
}

/// A thread that nothing holds: it waves a little, each its own way.
fn hang(path: &mut String, from: f64, to: f64, y: f64, thread: usize, l: Look) {
    let waves = ((to - from) / (l.night * 2.6)).round().max(1.0) + f(thread % 2);
    let step = (to - from) / waves;
    let swing = [0.6, -0.4, 0.35, -0.6, 0.2, -0.5, 0.45]
        .get(thread % 7)
        .copied()
        .unwrap_or(0.4)
        * l.pitch;
    let _ = write!(
        path,
        "M{} {}q{} {} {} 0",
        n(from),
        n(y),
        n(step / 2.0),
        n(swing),
        n(step)
    );
    let mut done = 1.0;
    while done < waves {
        let _ = write!(path, "t{} 0", n(step));
        done += 1.0;
    }
}

/// Four threads and four passes of a twill, which repeat.
fn weave(id: &str, colour: usize, l: Look, tile: (f64, f64), height: f64) -> Html {
    let pick = tile.0 / 4.0;
    let mut over = String::new();
    // One more on each side: what reaches over the edge of the tile belongs to the next one.
    for t in 0..6_usize {
        let x = (f((9 - t) % 4) + 0.5) * pick;
        let y = tile.1 - (f(t) - 0.5) * l.pitch;
        let _ = write!(
            over,
            "M{} {:.2}v{:.2}",
            n(x),
            y - l.pitch * 0.36,
            l.pitch * 0.72
        );
    }
    let mut along = String::new();
    for t in 0..4_usize {
        let _ = write!(along, "M0 {:.2}h{}", (f(t) + 0.5) * l.pitch, n(tile.0));
    }
    html! {
        pattern id=(id) class={ "weave k" (colour) } patternUnits="userSpaceOnUse" width=(n(tile.0)) height=(format!("{:.2}", tile.1)) y=(format!("{:.2}", height % tile.1)) {
            rect.bed width="100%" height="100%" {}
            path.along d=(along) stroke-width=(format!("{:.2}", l.pitch * 0.79)) {}
            path.over d=(over) stroke-width=(format!("{:.2}", pick * 0.6)) {}
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;
    use nerofs_api::DatasetState;

    use super::*;
    use crate::model::{Backup, Day, Room};
    use crate::text::{Lang, Theme};

    const DAY: i64 = 86_400;
    const NOW: Time = 100 * DAY + 50_000;

    fn words() -> Words {
        Words {
            lang: Lang::En,
            zone: TimeZone::UTC,
            theme: Theme::Device,
            login: "NeroID".into(),
        }
    }

    fn view(d: Dataset) -> View {
        View {
            spaces: vec![],
            server: String::new(),
            now: NOW,
            alerts_checked_at: None,
            started_at: None,
            backups: None,
            datasets: vec![d],
            shares: vec![],
        }
    }

    fn person(uid: u32, space: u64) -> PersonUse {
        PersonUse {
            name: format!("u{uid}"),
            uid,
            space,
            limit: None,
            files: 1,
        }
    }

    /// A disk of 1000 with `free`, first seen `known` days ago.
    fn dataset(free: u64, known: i64, people: Vec<PersonUse>) -> Dataset {
        let day = |back: i64| NOW - back * DAY;
        Dataset {
            name: "d".into(),
            state: DatasetState::Writable,
            alerts: vec![],
            snapshots: 0,
            collects: true,
            journal: None,
            metadata: None,
            data: Some(Room { total: 1000, free }),
            backup: Backup::default(),
            history: (0..=known).rev().map(|b| (day(b), 1000 - free)).collect(),
            days: (0..=known)
                .rev()
                .map(|b| Day {
                    at: day(b),
                    people: people.iter().map(|p| (p.uid, p.space)).collect(),
                })
                .collect(),
            problems: vec![],
            keys: None,
            counted: true,
            people: Some(people),
        }
    }

    fn made(d: Dataset) -> Cloth {
        let v = view(d);
        let of = v.datasets.first().unwrap();
        Cloth::new(&words(), &v, of, &colours(&v), 100).unwrap()
    }

    #[test]
    fn nothing_is_shown_from_before_the_first_look() {
        let mut d = dataset(500, 3, vec![person(1, 500)]);
        d.backup.nights = vec![(98 * DAY, true), (99 * DAY, false)];
        let c = made(d);
        assert_eq!(c.nights[..26], [Night::Unknown; 26]);
        assert_eq!(
            c.nights[26..],
            [Night::Unsaid, Night::Woven, Night::Loose, Night::Unsaid]
        );
        assert_eq!(c.bands[0].threads[..26], [0; 26]);
        assert_eq!(c.bands[0].threads[26..], [50; 4]);
        assert_eq!(c.stopped(), 28);
    }

    #[test]
    fn free_space_is_true_even_if_the_files_add_up_to_more() {
        // Compressed: 1600 in files on 800 of the disk.
        let c = made(dataset(200, 40, vec![person(1, 1200), person(2, 400)]));
        let now: Vec<_> = c.bands.iter().map(Band::now).collect();
        assert_eq!((now, c.total), (vec![60, 20], 100));
        assert_eq!(c.bands[0].size, 1200, "the number is the size of the files");
    }

    #[test]
    fn what_belongs_to_nobody_is_shown_and_people_keep_their_colour() {
        let people: Vec<_> = (1..=7).map(|u| person(u, u64::from(u) * 20)).collect();
        let c = made(dataset(400, 40, people));
        // Seven people with 560 in all: five have a colour, the others and 40 more are the rest.
        let last = c.bands.last().unwrap();
        assert_eq!(
            (c.bands.len(), last.colour, last.now(), last.size),
            (6, REST, 10, 100)
        );
        let v = view(dataset(0, 0, vec![person(9, 1), person(4, 50)]));
        assert_eq!(colours(&v), [4, 9]);
        let v = view(dataset(0, 0, vec![person(9, 80), person(4, 50)]));
        assert_eq!(
            colours(&v),
            [4, 9],
            "growing past another changes no colour"
        );
    }

    #[test]
    fn files_that_were_deleted_do_not_push_the_end_of_the_disk() {
        let mut d = dataset(100, 40, vec![person(1, 100), person(2, 800)]);
        for day in d.days.iter_mut().take(30) {
            day.people = vec![(1, 800), (2, 100)];
        }
        let c = made(d);
        assert_eq!(c.total, 100);
        assert_eq!(c.bands.iter().map(Band::now).collect::<Vec<_>>(), [10, 80]);
    }

    #[test]
    fn a_drawing_never_fails() {
        let crowd = (0..500).map(|u| person(u, 2)).collect();
        for mut d in [
            dataset(0, 0, vec![]),
            dataset(1000, 0, vec![person(1, 0)]),
            dataset(0, 400, crowd),
            dataset(500, 40, vec![person(1, u64::MAX), person(2, u64::MAX)]),
        ] {
            d.name = "<b>".into();
            for nights in [vec![], (71..=100).map(|x| (x * DAY, x % 3 == 0)).collect()] {
                d.backup.nights = nights;
                let v = view(d.clone());
                let marks = [(1, Spot::Backup), (2, Spot::Room)];
                let html =
                    cloth(&words(), &v, &v.datasets[0], 0, &colours(&v), &marks).into_string();
                assert!(!html.contains("NaN") && !html.contains("inf") && !html.contains("<b>"));
                assert!(html.len() < 200_000, "{}", html.len());
            }
        }
        let mut d = dataset(0, 0, vec![]);
        d.data = None;
        let v = view(d);
        let html = cloth(&words(), &v, &v.datasets[0], 0, &[], &[]).into_string();
        assert!(html.contains("responding"));
    }
}
