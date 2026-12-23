// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Words, dates and sizes in the languages of the page. Both texts stand side by side in the code, so
//! that one is never changed without the other.

use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::model::Time;

/// The language of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// Italian.
    It,
    /// English.
    En,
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

/// A language and the time zone of the server.
#[derive(Debug, Clone)]
pub struct Words {
    /// The language.
    pub lang: Lang,
    /// Where the clock on the page is.
    pub zone: TimeZone,
}

const fn rounded(n: u128, by: u128) -> u128 {
    (n + by / 2) / by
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
        match self.lang {
            Lang::It => "it",
            Lang::En => "en",
        }
    }

    /// A size as people say it, in powers of ten like the label of a disk.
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
        let name = UNITS.get(unit).copied().unwrap_or_default();
        if tenths >= 1000 || tenths.is_multiple_of(10) {
            return format!("{} {name}", rounded(tenths, 10));
        }
        format!("{}{}{} {name}", tenths / 10, self.t(",", "."), tenths % 10)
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

    /// `17:42`.
    #[must_use]
    pub fn clock(&self, at: Time) -> String {
        let d = self.zoned(at);
        format!("{:02}:{:02}", d.hour(), d.minute())
    }

    /// `oggi alle 02:14`, `ieri alle 23:10`, `18 dicembre alle 09:00`.
    #[must_use]
    pub fn moment(&self, at: Time, now: Time) -> String {
        let (d, n) = (self.zoned(at), self.zoned(now));
        let day = if d.date() == n.date() {
            self.t("oggi", "today").to_owned()
        } else if n.date().yesterday().is_ok_and(|y| y == d.date()) {
            self.t("ieri", "yesterday").to_owned()
        } else {
            self.day(at, now)
        };
        format!("{day} {} {}", self.t("alle", "at"), self.clock(at))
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
