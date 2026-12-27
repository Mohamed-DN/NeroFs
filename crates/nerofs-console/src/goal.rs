// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The page that somebody asked for before they had to sign in. It comes back from the browser, so it may be from
//! anybody: a page counts only if it stands in a list of ours, and its query is read and written again here. So
//! nothing leads away from the console. It may name files, which is why it has no `Debug` and goes into no log.

use crate::audit::Question;
use crate::pages::encoded;
use crate::permissions::Place;
use crate::story::{self, Pick};
use crate::web::fields;

/// The pages that can be asked for, each with the fields of its address. None of them changes anything.
const PAGES: [(&str, &[&str]); 18] = [
    ("/", &[]),
    ("/space", &[]),
    ("/shares", &[]),
    ("/copies", &[]),
    ("/me", &[]),
    ("/people", &[]),
    ("/people/invite", &[]),
    ("/people/shared", &[]),
    ("/person", &["name"]),
    ("/record", &[]),
    ("/permissions", &[]),
    ("/story", &[]),
    ("/past", &[]),
    ("/past/story", &["share", "path", "day", "change", "after"]),
    ("/past/find", &["share", "name", "after"]),
    ("/past/folder", &["share", "day", "path", "after"]),
    ("/past/file", &["share", "day", "path"]),
    ("/past/job", &["share", "job"]),
];
/// Longest address. In a form it grows to three times this, and the form has to stay below its own limit.
const LONGEST: usize = 1024;

/// An address of the console, written by the console. The first page if nothing else was asked for.
#[derive(Clone, PartialEq, Eq)]
pub struct Goal(String);

impl Default for Goal {
    fn default() -> Self {
        Self("/".to_owned())
    }
}

impl Goal {
    /// Reads an address as a browser sends it back. The first page for anything that is not one of ours.
    #[must_use]
    pub fn read(text: &str) -> Self {
        let (path, query) = text.split_once('?').unwrap_or((text, ""));
        Self::of(path, query).unwrap_or_default()
    }

    /// The page at `path` with this query; `None` if nobody can ask for it.
    #[must_use]
    pub fn of(path: &str, query: &str) -> Option<Self> {
        let (path, names) = PAGES.iter().find(|(p, _)| *p == path)?;
        // The script loads a page again with this (console.js).
        let query = if query == "look" { "" } else { query };
        if query.is_empty() {
            return Some(Self((*path).to_owned()));
        }
        let asked = fields(query)?;
        if asked.values().any(|v| v.contains(char::is_control)) {
            return None;
        }
        let link = match *path {
            "/record" => Question::read(&asked).link(),
            "/permissions" => Place::read(&asked).link(),
            "/story" => story::link(&Place::read(&asked), &Pick::read(&asked)),
            _ => {
                let given = names.iter().filter_map(|n| Some((n, asked.get(*n)?)));
                let given: Vec<_> = given
                    .map(|(n, value)| format!("{n}={}", encoded(value)))
                    .collect();
                let sign = if given.is_empty() { "" } else { "?" };
                format!("{path}{sign}{}", given.join("&"))
            }
        };
        (link.len() <= LONGEST).then_some(Self(link))
    }

    /// The address.
    #[must_use]
    pub fn link(&self) -> &str {
        &self.0
    }

    /// The address of `door`, which then leads here.
    #[must_use]
    pub fn through(&self, door: &str) -> String {
        if self.0 == "/" {
            door.to_owned()
        } else {
            format!("{door}?to={}", encoded(&self.0))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use super::*;

    #[test]
    fn an_address_of_ours_comes_back_as_it_was() {
        for link in [
            "/",
            "/people/shared",
            "/person?name=Vera%20%26%20Co",
            "/past/folder?share=anna&day=7&path=%2FFoto%2520%2Fa%250Ab&after=9",
            "/past/job?share=anna&job=12",
            "/record?what=changed&days=30&dataset=family&uid=1000&name=a%2Fb&before=77",
            "/permissions?at=%2Fa%2520b&dataset=family",
        ] {
            let goal = Goal::read(link);
            assert_eq!(goal.link(), link);
            let sent = goal.through("/sign-in");
            let to = sent.split_once("?to=").map_or("%2F", |(_, to)| to);
            let form = fields(&format!("to={to}")).unwrap();
            assert_eq!(Goal::read(&form["to"]).link(), link);
        }
    }

    #[test]
    fn whatever_is_sent_an_address_of_ours_comes_out() {
        let tails = [
            "//evil.example",
            "/\\evil",
            "\\",
            "%5c%5cevil",
            "https://evil",
            "javascript:x",
            "?name=//evil",
            "?to=//evil",
            "?name=%0d%0aLocation:%20//evil",
            "?name=\u{202e}\"'<b>;,#",
            "?what=//evil&days=x&uid=-1&dataset=//evil",
            "?at=//evil&path=../..//evil&dataset=%22%3E",
            "?share=//evil&day=%23&path=\\",
            "#//evil",
            "?a=1&a=2",
            "@evil",
            ":443",
        ];
        let starts = PAGES
            .iter()
            .map(|(p, _)| *p)
            .chain(["", "/x", "https:", " /"]);
        for start in starts {
            for tail in tails {
                let goal = Goal::read(&format!("{start}{tail}"));
                let (path, query) = goal.link().split_once('?').unwrap_or((goal.link(), ""));
                assert!(PAGES.iter().any(|(p, _)| *p == path), "{start}{tail}");
                let plain = |b: u8| b.is_ascii_alphanumeric() || b"=&%-._~".contains(&b);
                assert!(query.bytes().all(plain), "{start}{tail}: {query}");
            }
        }
    }

    #[test]
    fn a_long_address_does_not_make_the_form_too_long() {
        let whole = Goal::read(&format!("/person?name={}", "a".repeat(LONGEST - 13)));
        assert!(whole.link().len() == LONGEST && whole.link() != "/");
        let more = format!("/person?name={}", "a".repeat(LONGEST - 12));
        assert_eq!(Goal::read(&more).link(), "/");
        // Three times an address, three times a long password in signs of four bytes, and a name.
        const { assert!(3 * LONGEST + 3 * 4 * 256 + 3 * 4 * 64 + 100 < crate::web::MAX_FORM) };
    }
}
