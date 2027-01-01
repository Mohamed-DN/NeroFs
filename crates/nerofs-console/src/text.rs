// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Words, dates and sizes in the languages of the page. Both texts stand side by side in the code, so
//! that one is never changed without the other.

use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};

use crate::model::Time;

/// The language of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// Italian.
    It,
    /// English.
    En,
}

impl Lang {
    /// All of them, in the order in which they are offered.
    pub const ALL: [Self; 2] = [Self::It, Self::En];

    /// How HTML, a form and the cookie name it.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::It => "it",
            Self::En => "en",
        }
    }

    /// What it calls itself.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::It => "Italiano",
            Self::En => "English",
        }
    }

    /// The language with this code; `None` for any other text.
    #[must_use]
    pub fn named(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.code() == code)
    }
}

const MONTHS_IT: [&str; 12] = [
    "gennaio",
    "febbraio",
    "marzo",
    "aprile",
    "maggio",
    "giugno",
    "luglio",
    "agosto",
    "settembre",
    "ottobre",
    "novembre",
    "dicembre",
];
const MONTHS_EN: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// The colours of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    /// As the device is set.
    Device,
    /// Always dark.
    Dark,
    /// Always light.
    Light,
}

impl Theme {
    /// Its name in a form, in the cookie and in the page.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    /// The theme with this name; the one of the device for any other text.
    #[must_use]
    pub fn named(name: &str) -> Self {
        [Self::Dark, Self::Light]
            .into_iter()
            .find(|t| t.name() == name)
            .unwrap_or(Self::Device)
    }
}

/// How a page speaks and looks: its language, the time zone of the server and the colours.
#[derive(Debug, Clone)]
pub struct Words {
    /// The language.
    pub lang: Lang,
    /// Where the clock on the page is.
    pub zone: TimeZone,
    /// The colours.
    pub theme: Theme,
    /// How the shared sign-in is called.
    pub login: String,
}

const fn rounded(n: u128, by: u128) -> u128 {
    (n + by / 2) / by
}

/// When each of the last `n` days began in `zone`, the oldest first, today included.
#[must_use]
pub fn days_back(now: Time, zone: &TimeZone, n: usize) -> Vec<Time> {
    let today = Timestamp::from_second(now)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(zone.clone())
        .date();
    let begins = |back: usize| {
        let day = today.checked_sub(i64::try_from(back).ok()?.days()).ok()?;
        Some(
            day.to_zoned_datetime(zone.clone())
                .ok()?
                .timestamp()
                .as_second(),
        )
    };
    (0..n).rev().filter_map(begins).collect()
}

impl Words {
    /// The text in the language of the page.
    #[must_use]
    pub const fn t<'a>(&self, it: &'a str, en: &'a str) -> &'a str {
        match self.lang {
            Lang::It => it,
            Lang::En => en,
        }
    }

    /// The language as HTML names it.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.lang.code()
    }

    /// A size as people say it, in powers of ten like the label of a disk. The number and its unit stay on one line.
    #[must_use]
    pub fn size(&self, bytes: u64) -> String {
        const UNITS: [&str; 6] = ["byte", "kB", "MB", "GB", "TB", "PB"];
        let mut unit = 0;
        // In tenths of the unit, rounded once from the exact number.
        let mut tenths = u128::from(bytes) * 10;
        let mut scale: u128 = 1;
        while unit + 1 < UNITS.len() && rounded(tenths, scale) >= 10_000 {
            scale *= 1000;
            unit += 1;
        }
        tenths = rounded(tenths, scale);
        let name = match UNITS.get(unit).copied().unwrap_or_default() {
            "byte" if bytes != 1 => self.t("byte", "bytes"),
            name => name,
        };
        if tenths >= 1000 || tenths.is_multiple_of(10) {
            return format!("{}\u{a0}{name}", rounded(tenths, 10));
        }
        format!(
            "{}{}{}\u{a0}{name}",
            tenths / 10,
            self.t(",", "."),
            tenths % 10
        )
    }

    /// A count with its thousands apart.
    #[must_use]
    pub fn count(&self, n: u64) -> String {
        let digits = n.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push_str(self.t(".", ","));
            }
            out.push(c);
        }
        out
    }

    fn zoned(&self, at: Time) -> jiff::ZonedDateTime {
        Timestamp::from_second(at)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .to_zoned_datetime(self.zone.clone())
    }

    fn month(&self, number: i8) -> &'static str {
        let names = match self.lang {
            Lang::It => &MONTHS_IT,
            Lang::En => &MONTHS_EN,
        };
        usize::try_from(number - 1)
            .ok()
            .and_then(|i| names.get(i))
            .copied()
            .unwrap_or_default()
    }

    /// `9 marzo`, with the year if it is another one than `now`'s.
    #[must_use]
    pub fn day(&self, at: Time, now: Time) -> String {
        let (d, n) = (self.zoned(at), self.zoned(now));
        let day = format!("{} {}", d.day(), self.month(d.month()));
        if d.year() == n.year() {
            day
        } else {
            format!("{day} {}", d.year())
        }
    }

    /// When each of the last `n` days began, the oldest first, today included.
    #[must_use]
    pub fn days_back(&self, now: Time, n: usize) -> Vec<Time> {
        days_back(now, &self.zone, n)
    }

    /// The days of a week, short, the first one Monday.
    #[must_use]
    pub const fn weekdays(&self) -> [&'static str; 7] {
        match self.lang {
            Lang::It => ["lun", "mar", "mer", "gio", "ven", "sab", "dom"],
            Lang::En => ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
        }
    }

    /// Days since Monday.
    #[must_use]
    pub fn weekday(&self, at: Time) -> u8 {
        u8::try_from(self.zoned(at).weekday().to_monday_zero_offset()).unwrap_or(0)
    }

    /// `1 dic` on the first day of a month, or if `always`; otherwise `18`.
    #[must_use]
    pub fn day_of_month(&self, at: Time, always: bool) -> String {
        let d = self.zoned(at);
        if !always && d.day() != 1 {
            return d.day().to_string();
        }
        let month: String = self.month(d.month()).chars().take(3).collect();
        format!("{} {month}", d.day())
    }

    /// `17:42`.
    #[must_use]
    pub fn clock(&self, at: Time) -> String {
        let d = self.zoned(at);
        format!("{:02}:{:02}", d.hour(), d.minute())
    }

    /// `oggi`, `ieri`, `18 dicembre`.
    #[must_use]
    pub fn date(&self, at: Time, now: Time) -> String {
        let (d, n) = (self.zoned(at), self.zoned(now));
        if d.date() == n.date() {
            self.t("oggi", "today").to_owned()
        } else if n.date().yesterday().is_ok_and(|y| y == d.date()) {
            self.t("ieri", "yesterday").to_owned()
        } else {
            self.day(at, now)
        }
    }

    /// `oggi 02:14`, `ieri 23:10`, `18 dic, 09:00`, with the year if it is another one than `now`'s.
    #[must_use]
    pub fn moment(&self, at: Time, now: Time) -> String {
        let (d, n) = (self.zoned(at), self.zoned(now));
        let clock = self.clock(at);
        if d.date() == n.date() || n.date().yesterday().is_ok_and(|y| y == d.date()) {
            return format!("{} {clock}", self.date(at, now));
        }
        let month: String = self.month(d.month()).chars().take(3).collect();
        if d.year() == n.year() {
            format!("{} {month}, {clock}", d.day())
        } else {
            format!("{} {month} {}, {clock}", d.day(), d.year())
        }
    }

    /// As [`Words::moment`], for what is still to come: `oggi 23:00`, `domani 02:00`, `18 gen, 02:00`.
    #[must_use]
    pub fn ahead(&self, at: Time, now: Time) -> String {
        let (d, n) = (self.zoned(at), self.zoned(now));
        if n.date().tomorrow().is_ok_and(|t| t == d.date()) {
            return format!("{} {}", self.t("domani", "tomorrow"), self.clock(at));
        }
        self.moment(at, now)
    }

    /// `dal 18 dic, 09:00`, `dall'8 dic, 09:00`, `da ieri 23:10`; `since 18 Dec, 09:00`.
    #[must_use]
    pub fn from(&self, at: Time, now: Time) -> String {
        self.leaning(at, now, ["da ", "dal ", "dall'"], "since ")
    }

    /// `al 18 dic, 09:00`, `all'8 dic, 09:00`, `di ieri 23:10`; `on 18 Dec, 09:00`, `yesterday 23:10`.
    #[must_use]
    pub fn on(&self, at: Time, now: Time) -> String {
        let named = self.date(at, now) != self.day(at, now);
        self.leaning(
            at,
            now,
            ["di ", "al ", "all'"],
            if named { "" } else { "on " },
        )
    }

    /// The moment after a small word, which in Italian changes with the day: before a name, a number, a vowel.
    fn leaning(&self, at: Time, now: Time, it: [&str; 3], en: &str) -> String {
        let [name, number, vowel] = it;
        let word = match self.lang {
            Lang::En => en,
            Lang::It if self.date(at, now) != self.day(at, now) => name,
            Lang::It if matches!(self.zoned(at).day(), 8 | 11) => vowel,
            Lang::It => number,
        };
        format!("{word}{}", self.moment(at, now))
    }

    /// `fino al 26 gennaio`, `fino all'8 gennaio`; `until 26 January`.
    #[must_use]
    pub fn until(&self, at: Time, now: Time) -> String {
        let word = match self.lang {
            Lang::En => "until ",
            Lang::It if matches!(self.zoned(at).day(), 8 | 11) => "fino all'",
            Lang::It => "fino al ",
        };
        format!("{word}{}", self.day(at, now))
    }

    /// `il 3 dicembre, 09:00`, `il 3 dicembre, 09:00–14:00`, `dal 3 all'11 dicembre`, `dal 28 novembre a ieri`: the time from `a` to `b`.
    #[must_use]
    pub fn between(&self, a: Time, b: Time, now: Time) -> String {
        let (from, to) = (self.zoned(a), self.zoned(b));
        let (first, last) = (self.date(a, now), self.date(b, now));
        let named = |at: Time| self.date(at, now) != self.day(at, now);
        // What stands before a day: `del 3`, `dell'8`, `di ieri`.
        let lean = |at: Time, name: &str, number: &str, vowel: &str| {
            let word = if named(at) {
                name
            } else if self.lang == Lang::It && matches!(self.zoned(at).day(), 8 | 11) {
                vowel
            } else {
                number
            };
            word.to_owned()
        };
        if from.date() == to.date() {
            let (begin, end) = (self.clock(a), self.clock(b));
            let clock = if begin == end {
                begin
            } else {
                format!("{begin}–{end}")
            };
            let word = match self.lang {
                Lang::It => lean(a, "di ", "del ", "dell'"),
                Lang::En => lean(a, "", "on ", "on "),
            };
            return format!("{word}{first}, {clock}");
        }
        let one_month = (from.year(), from.month()) == (to.year(), to.month());
        let first = if one_month && !named(a) && !named(b) {
            from.day().to_string()
        } else {
            first
        };
        let (begin, end) = match self.lang {
            Lang::It => (
                lean(a, "da ", "dal ", "dall'"),
                lean(b, "a ", "al ", "all'"),
            ),
            Lang::En => ("from ".to_owned(), "to ".to_owned()),
        };
        format!("{begin}{first} {end}{last}")
    }

    /// `valido fino al 24 dic, 16:02`, `valido fino a oggi 16:02`; `valid until 24 Dec, 16:02`.
    #[must_use]
    pub fn valid(&self, at: Time, now: Time) -> String {
        let it = ["valido fino a ", "valido fino al ", "valido fino all'"];
        self.leaning(at, now, it, "valid until ")
    }

    /// `da 3 giorni`: how long something has lasted, in its largest unit.
    #[must_use]
    pub fn since(&self, at: Time, now: Time) -> String {
        let s = (now - at).max(0);
        let (n, it, en) = match s {
            0..=119 => return self.t("da poco", "just now").to_owned(),
            120..=7199 => (s / 60, ("minuto", "minuti"), ("minute", "minutes")),
            7200..=172_799 => (s / 3600, ("ora", "ore"), ("hour", "hours")),
            _ => (s / 86_400, ("giorno", "giorni"), ("day", "days")),
        };
        let one = n == 1;
        let unit = self.t(if one { it.0 } else { it.1 }, if one { en.0 } else { en.1 });
        format!("{} {n} {unit}", self.t("da", "for"))
    }

    /// The machine form of a moment.
    #[must_use]
    pub fn iso(at: Time) -> String {
        Timestamp::from_second(at)
            .unwrap_or(Timestamp::UNIX_EPOCH)
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_between_two_moments_is_said_as_people_say_it() {
        // Sunday 27 December 2026, 12:00 UTC.
        const NOW: Time = 1_798_372_800;
        const DAY: i64 = 86_400;
        let words = |lang| Words {
            lang,
            zone: TimeZone::UTC,
            theme: Theme::Device,
            login: String::new(),
        };
        let (it, en) = (words(Lang::It), words(Lang::En));
        let ago = |days: i64| NOW - days * DAY;
        for (a, b, italian, english) in [
            (24, 16, "dal 3 all'11 dicembre", "from 3 to 11 December"),
            (
                30,
                24,
                "dal 27 novembre al 3 dicembre",
                "from 27 November to 3 December",
            ),
            (
                16,
                1,
                "dall'11 dicembre a ieri",
                "from 11 December to yesterday",
            ),
            (1, 0, "da ieri a oggi", "from yesterday to today"),
            (24, 24, "del 3 dicembre, 12:00", "on 3 December, 12:00"),
            (19, 19, "dell'8 dicembre, 12:00", "on 8 December, 12:00"),
            (0, 0, "di oggi, 12:00", "today, 12:00"),
        ] {
            assert_eq!(it.between(ago(a), ago(b), NOW), italian);
            assert_eq!(en.between(ago(a), ago(b), NOW), english);
        }
        assert_eq!(
            it.between(ago(24), ago(24) + 7200, NOW),
            "del 3 dicembre, 12:00–14:00"
        );
        assert_eq!(it.until(NOW + 12 * DAY, NOW), "fino all'8 gennaio 2027");
        assert_eq!(it.valid(NOW, NOW), "valido fino a oggi 12:00");
        assert_eq!(it.valid(ago(24), NOW), "valido fino al 3 dic, 12:00");
        assert_eq!(it.valid(ago(19), NOW), "valido fino all'8 dic, 12:00");
        assert_eq!(en.valid(ago(24), NOW), "valid until 3 Dec, 12:00");
        assert_eq!(
            (it.size(900), en.size(900)),
            ("900\u{a0}byte".into(), "900\u{a0}bytes".into())
        );
        assert_eq!(en.size(1), "1\u{a0}byte");
    }
}
