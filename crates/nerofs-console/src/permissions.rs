// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The page "Permissions", for owners: who may open a folder or file, through which share, and what stops the others. The
//! server decides each line as it does for a client. What it cannot know, because only the client says in which groups
//! somebody is, stands here as that.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use maud::{Html, html};
use nerofs_api::ApiError;
use nerofs_api::path;
use nerofs_api::permissions::{
    Known, MAX_USERS, May, Permissions, SharePermissions, Step, Thing, UserPermissions,
};

use crate::names::network;
use crate::pages::{Me, Page, again, beside, document, info, menu, top};
use crate::past::shown;
use crate::text::Words;
use crate::trail;
use crate::versions::Way;

/// What somebody wants to see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    /// The dataset; empty for the first one.
    pub dataset: String,
    /// The folder or file in it.
    pub at: Way,
}

impl Place {
    /// Reads the fields of an address or a form: `at` as a link of ours has it, or `path` as somebody typed it. What makes
    /// no sense is the top.
    #[must_use]
    pub fn read(asked: &HashMap<String, String>) -> Self {
        let field = |name: &str| asked.get(name).map(String::as_str);
        let dataset = field("dataset").unwrap_or_default();
        if let Some(path) = field("path") {
            return Self::typed(dataset, path);
        }
        Self {
            dataset: dataset.to_owned(),
            at: field("at").and_then(Way::read).unwrap_or_default(),
        }
    }

    /// The place that somebody wrote as a path.
    #[must_use]
    pub fn typed(dataset: &str, path: &str) -> Self {
        let names = path.trim().split('/');
        let names = names.filter(|n| !matches!(*n, "" | "." | ".."));
        let at = names.fold(Way::default(), |at, n| at.with(n.as_bytes().to_vec()));
        Self {
            dataset: dataset.to_owned(),
            // As a link has it, so that a path that the server would refuse is none here.
            at: Way::read(&at.text()).unwrap_or_default(),
        }
    }

    /// The fields that say it again.
    #[must_use]
    pub fn fields(&self) -> Vec<(&'static str, String)> {
        let mut all = vec![("at", self.at.text())];
        if !self.dataset.is_empty() {
            all.push(("dataset", self.dataset.clone()));
        }
        all
    }

    /// Its address.
    #[must_use]
    pub fn link(&self) -> String {
        self.address("/permissions")
    }

    /// The address of another page for the same place.
    #[must_use]
    pub fn address(&self, page: &str) -> String {
        let mut link = page.to_owned();
        for (i, (name, value)) in self.fields().into_iter().enumerate() {
            let sign = if i == 0 { '?' } else { '&' };
            // Writing to a String cannot fail.
            let _ = write!(link, "{sign}{name}={}", path::encode_name(value.as_bytes()));
        }
        link
    }

    fn to(&self, at: Way) -> Self {
        Self {
            dataset: self.dataset.clone(),
            at,
        }
    }
}

/// What somebody can do there, from nothing to everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Nothing,
    /// The names in a folder, and nothing behind them.
    Names,
    /// Through a folder to something whose name one knows.
    Through,
    /// Put into a folder, without seeing what is in it; write a file without reading it.
    Write,
    Read,
    Both,
}

/// What `u` can do, if `depends` says what the groups decide.
fn level(thing: Thing, u: &UserPermissions, depends: impl Fn(May) -> bool) -> Level {
    let is = |m: May| m == May::Yes || (m != May::No && depends(m));
    let folder = thing == Thing::Folder;
    match (is(u.read), is(u.change), !folder || is(u.enter)) {
        _ if !is(u.reach) => Level::Nothing,
        (true, true, true) => Level::Both,
        (true, false, true) => Level::Read,
        (_, true, true) => Level::Write,
        (false, false, true) if folder => Level::Through,
        (true, _, false) => Level::Names,
        _ => Level::Nothing,
    }
}

/// What somebody can do for sure, or what decides it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Sure(Level),
    /// In the one group that decides, and outside it.
    Group {
        inside: Level,
        outside: Level,
    },
    /// Several groups decide, and this is the most that they can give.
    Groups(Level),
    /// The server said something that this version does not know.
    Unknown,
}

impl Verdict {
    fn of(thing: Thing, u: &UserPermissions) -> Self {
        if strange(u) {
            return Self::Unknown;
        }
        let most = level(thing, u, |_| true);
        if most == level(thing, u, |_| false) {
            return Self::Sure(most);
        }
        if u.groups.len() != 1 || u.reach == May::ByGroups {
            return Self::Groups(most);
        }
        let inside = level(thing, u, |m| m == May::InGroup);
        let outside = level(thing, u, |m| m == May::OutOfGroup);
        if inside == outside {
            Self::Sure(inside)
        } else {
            Self::Group { inside, outside }
        }
    }

    fn most(self) -> Level {
        match self {
            Self::Sure(level) | Self::Groups(level) => level,
            Self::Group { inside, outside } => inside.max(outside),
            Self::Unknown => Level::Nothing,
        }
    }
}

/// Whether the server said something that this version does not know.
fn strange(u: &UserPermissions) -> bool {
    [u.reach, u.read, u.change, u.enter, u.remove].contains(&May::Unknown)
        || u.known == Known::Unknown
}

fn list(groups: &[u32]) -> String {
    let groups: Vec<String> = groups.iter().map(u32::to_string).collect();
    groups.join(", ")
}

/// The field for a path, for the page `page`, with the shares from which one can start.
pub(crate) fn asks(
    w: &Words,
    page: &str,
    datasets: &[String],
    starts: &[(String, Place)],
    to: &Place,
    trouble: Option<&str>,
) -> Html {
    let names = to.at.steps();
    let names: Vec<String> = names.iter().filter_map(|s| s.name().map(shown)).collect();
    html! {
    form.find method="get" action=(page) role="search" {
        @if let Some(t) = trouble { p.trouble role="alert" { (t) } }
        label for="path" { (w.t("Cartella o file", "Folder or file")) }
        div.ask {
            input #path type="search" name="path" value={ "/" (names.join("/")) } maxlength="4000" autocomplete="off" autocapitalize="none" spellcheck="false";
            button.go type="submit" { (w.t("Mostra", "Show")) }
        }
        @if datasets.len() > 1 { div.choices {
            label { (w.t("Posizione", "Location")) select name="dataset" { @for d in datasets { option value=(d) selected[*d == to.dataset] { (d) } } } }
        } }
    }
    @if !starts.is_empty() { ul.inside aria-label=(w.t("Cartelle condivise", "Shared folders")) { @for (name, place) in starts { li { a href=(place.address(page)) { bdi { (shown(name.as_bytes())) } } } } } }
    }
}

/// A name between the quotes of the language, apart from the words around it.
pub(crate) fn quoted(w: &Words, name: &str) -> Html {
    html! { (w.t("«", "“")) bdi { (name) } (w.t("»", "”")) }
}

/// What belongs to somebody: `UID di Anna`, `UID of Anna`.
fn whose(w: &Words, what: &str, name: &str) -> Html {
    html! { (what) " " (w.t("di", "of")) " " bdi { (name) } }
}

/// Every folder on the way to `to`, each with the address that `link` gives it.
pub(crate) fn way(w: &Words, to: &Place, link: &dyn Fn(&Place) -> String) -> Html {
    let steps = to.at.steps();
    let top = if to.dataset.is_empty() {
        "/"
    } else {
        &to.dataset
    };
    html! { nav.way aria-label=(w.t("Percorso", "Path")) { ol {
        li { @if steps.is_empty() { span aria-current="page" { bdi { (top) } } } @else { a href=(link(&to.to(Way::default()))) { bdi { (top) } } } }
        @for (i, step) in steps.iter().enumerate() {
            @let name = shown(step.name().unwrap_or_default());
            li { @if i + 1 < steps.len() { a href=(link(&to.to(step.clone()))) { bdi { (name) } } } @else { span aria-current="page" { bdi { (name) } } } }
        }
    } } }
}

/// What the page needs.
#[derive(Debug, Clone, Copy)]
pub struct View<'a> {
    /// The words.
    pub w: &'a Words,
    /// Who is looking.
    pub me: &'a Me,
    /// The name of the machine.
    pub server: &'a str,
    /// The people whom this page can name.
    pub known: &'a BTreeMap<u32, String>,
    /// Every dataset.
    pub datasets: &'a [String],
    /// The shares, from which one can start.
    pub starts: &'a [(String, Place)],
}

impl View<'_> {
    const fn title(&self) -> &'static str {
        self.w.t("Autorizzazioni", "Permissions")
    }

    fn page(&self, head: Html, body: Html) -> Html {
        let w = self.w;
        let body = html! {
            (top(w, self.me, self.server, Some(Page::Shares), &menu(w)))
            main #main { div.head { (head) } div.body { (body) } }
        };
        document(w, self.title(), "permissions", body)
    }

    fn plain(&self, body: Html) -> Html {
        self.page(html! { h1 { (self.title()) } }, body)
    }

    /// The door of the server is not open: how to open it.
    #[must_use]
    pub fn off(&self) -> Html {
        let w = self.w;
        self.plain(html! { section {
            (trail::off_state(w, w.t("Si attiva insieme al registro attività, che registra chi elimina, crea, modifica o rinomina i file.", "It is turned on together with the audit log, which records who deletes, creates, changes or renames files.")))
            p.lead { strong { (w.t("Prima di attivarlo, informa gli utenti che le operazioni sui file vengono registrate.", "Before turning it on, tell users that file activity will be recorded.")) } }
            (trail::begin(w))
        } })
    }

    /// Password and code before anything is shown. `to`: what they came for.
    #[must_use]
    pub fn locked(&self, to: &Place, trouble: Option<&str>) -> Html {
        let about = self.w.t(
            "Mostra i nomi delle cartelle di tutti gli utenti. Resta aperto 15 minuti e la consultazione viene registrata.", "Shows the names of all users' folders. It stays open for 15 minutes and the access is logged.",
        );
        self.plain(trail::locked(
            self.w,
            "/permissions/open",
            &to.fields(),
            about,
            trouble,
        ))
    }

    /// Who may do what at `to`.
    #[must_use]
    pub fn answer(&self, to: &Place, found: &Permissions) -> Html {
        let w = self.w;
        let about = w.t(
            concat!("Per i dispositivi connessi con NFS. Con NFS ogni dispositivo dichiara la propria identità, tranne quelli riconosciuti da ", network!(), ". iPhone e Windows usano il bridge SMB: l'accesso richiede la password e tutti vengono trattati come l'utente della condivisione.\nI file in una cartella hanno autorizzazioni proprie, che il proprietario può modificare."), concat!("For devices connected over NFS. With NFS each device declares its own identity, except those recognized by ", network!(), ". iPhone and Windows use the SMB bridge: access requires the password and everyone is treated as the user of the share.\nFiles in a folder have their own permissions, which the owner can change."),
        );
        let head = beside(
            html! { h1 { (self.title()) } },
            info(w, "permissions", self.title(), about),
        );
        let decides = matches!(found.thing, Thing::Folder | Thing::File);
        let left_out = self.known.len().saturating_sub(MAX_USERS);
        let body = html! {
            section {
                (asks(w, "/permissions", self.datasets, &[], to, None))
                (way(w, to, &Place::link))
                @if let Some(end) = found.steps.last().filter(|_| decides) { (self.facts(found, end)) }
                p.also { a href=(to.address("/story")) { (w.t("Cronologia", "History")) } }
            }
            @if !decides {
                section { p { @if found.thing == Thing::Link { (w.t("Link: si applicano le autorizzazioni della destinazione.", "Link: the permissions of its target apply.")) } @else { (w.t("Né file né cartella", "Neither file nor folder")) } } }
            } @else if found.shares.is_empty() {
                section { p { (w.t("Nessuna condivisione", "Not shared")) } }
            } @else {
                @for s in &found.shares { (self.share(found, s)) }
                @if left_out > 0 { section { p.note { (w.t("Utenti non mostrati:", "Users not shown:")) " " (left_out) } } }
            }
            @if !found.folders.is_empty() || found.more_folders { (self.folders(to, found)) }
        };
        self.page(head, body)
    }

    fn person(&self, uid: u32) -> String {
        if uid == 0 {
            return self.w.t("sistema", "system").to_owned();
        }
        self.known.get(&uid).map_or_else(
            || format!("{} {uid}", self.w.t("utente", "user")),
            |name| {
                // Two people can have the same name; then only the number tells them apart.
                let twice = self.known.values().filter(|n| *n == name).count() > 1;
                let name = shown(name.as_bytes());
                if twice {
                    format!("{name} ({uid})")
                } else {
                    name
                }
            },
        )
    }

    /// The owner, and behind a line that opens the numbers for whoever works with them.
    fn facts(&self, found: &Permissions, end: &Step) -> Html {
        let w = self.w;
        let users = found.shares.iter().flat_map(|s| &s.users);
        let mut all: Vec<u32> = users
            .filter(|u| u.known != Known::Others)
            .map(|u| u.uid)
            .collect();
        all.push(end.uid);
        all.sort_unstable();
        all.dedup();
        html! {
            dl.facts { div { dt { (w.t("Proprietario", "Owner")) } dd { bdi { (self.person(end.uid)) } } } }
            details { summary { (w.t("Dettagli", "Details")) } dl.facts {
                div { dt { (w.t("Gruppo", "Group")) } dd { (end.gid) } }
                div { dt { (w.t("Autorizzazioni", "Permissions")) } dd { (format!("{:04o}", end.mode)) } }
                @for uid in all { @if let Some(name) = self.known.get(&uid) { div { dt { (whose(w, "UID", &shown(name.as_bytes()))) } dd { (uid) } } } }
            } }
        }
    }

    fn share(&self, found: &Permissions, s: &SharePermissions) -> Html {
        let w = self.w;
        // Who can do most stands first, and everybody else at the end.
        let mut users: Vec<&UserPermissions> = s.users.iter().collect();
        users.sort_by_key(|u| {
            let most = Verdict::of(found.thing, u).most();
            (u.known == Known::Others, std::cmp::Reverse(most), u.uid)
        });
        html! { section {
            div.top {
                h2 { (w.t("Cartella condivisa", "Shared folder")) " " (quoted(w, &shown(s.name.as_bytes()))) }
                @if !s.zones.is_empty() { p { (w.t("Reti:", "Networks:")) " " bdi { (shown(s.zones.join(", ").as_bytes())) } } }
            }
            @if s.zones.is_empty() {
                p { (w.t("Non raggiungibile", "Not reachable")) }
            } @else {
                ul.may {
                    @if s.root { li.bad {
                        div { strong { (w.t("Amministratore locale di ogni dispositivo", "Local administrator of any device")) } }
                        div { strong { (self.word(found.thing, Level::Both)) } }
                    } }
                    @if users.is_empty() { li.no { div { strong { (w.t("Nessuno", "Nobody")) } } } }
                    @for u in &users {
                        // Somebody whom NeroNet knows can come from another network too, where nobody vouches for them.
                        @let twice = u.known == Known::Claimed && users.iter().any(|x| x.uid == u.uid && x.known == Known::NeroNet);
                        (self.user(found, u, twice))
                    }
                }
                @if s.more_users > 0 { p.note { (w.t(concat!("Utenti di ", network!(), " non mostrati:"), concat!(network!(), " users not shown:"))) " " (s.more_users) } }
            }
        } }
    }

    fn user(&self, found: &Permissions, u: &UserPermissions, elsewhere: bool) -> Html {
        let w = self.w;
        let verdict = Verdict::of(found.thing, u);
        let small = |level: Level| self.word(found.thing, level).to_lowercase();
        html! { li.no[verdict == Verdict::Sure(Level::Nothing)] {
            div {
                strong { @match u.known {
                    Known::Others => (w.t("Tutti gli altri", "Everyone else")),
                    Known::Everybody => (w.t("Tutti", "Everyone")),
                    _ => { bdi { (self.person(u.uid)) } },
                } }
                @if u.known == Known::Everybody { span { (whose(w, w.t("con le autorizzazioni", "with the permissions"), &self.person(u.uid))) } }
                @if u.known == Known::NeroNet { span { (w.t(concat!("da ", network!()), concat!("from ", network!()))) } }
                @if elsewhere { span { (w.t("da altre reti", "from other networks")) } }
            }
            div {
                @match verdict {
                    Verdict::Unknown => { strong { (w.t("Sconosciuto", "Unknown")) } },
                    Verdict::Sure(level) => {
                        strong { (self.word(found.thing, level)) }
                        @if let Some(step) = u.stopped_at.and_then(|i| found.steps.get(i)) { span { (self.stop(step)) } }
                    },
                    Verdict::Group { inside, outside } => {
                        strong { (w.t("Dipende dal gruppo", "Depends on group")) " " (list(&u.groups)) }
                        span { (w.t("Nel gruppo:", "In the group:")) " " (small(inside)) ". " (w.t("Fuori:", "Outside:")) " " (small(outside)) "." }
                    },
                    Verdict::Groups(most) => {
                        strong { (w.t("Dipende dai gruppi", "Depends on groups")) " " (list(&u.groups)) }
                        span { (w.t("Al massimo:", "At most:")) " " (small(most)) }
                    },
                }
                @if verdict != Verdict::Sure(Level::Both) { (self.removes(found, u)) }
            }
        } }
    }

    /// Whoever may write in a folder can throw out what is in it, also what they may not change.
    fn removes(&self, found: &Permissions, u: &UserPermissions) -> Html {
        let w = self.w;
        let parent = found.steps.len().checked_sub(2);
        let group = parent.and_then(|i| found.steps.get(i)).map(|s| s.gid);
        let who = match (u.remove, group) {
            (May::Yes, _) => String::new(),
            (May::InGroup, Some(g)) => format!(", {} {g}", w.t("nel gruppo", "in group")),
            (May::OutOfGroup, Some(g)) => {
                format!(", {} {g}", w.t("fuori dal gruppo", "outside group"))
            }
            _ => return html! {},
        };
        // What is in a folder that they may not change keeps it from being deleted.
        let what = if found.thing == Thing::Folder {
            w.t(
                "Può comunque rinominare la cartella, o eliminarla se è vuota",
                "Can still rename the folder, or delete it if it is empty",
            )
        } else {
            w.t(
                "Può comunque eliminare il file",
                "Can still delete the file",
            )
        };
        html! { span { (what) (who) } }
    }

    /// Which folder is in the way.
    fn stop(&self, step: &Step) -> Html {
        let w = self.w;
        let name = path::decode_name(&step.name).unwrap_or_default();
        html! {
            (w.t("Bloccato dalla cartella", "Blocked by the folder")) " "
            (quoted(w, &if name.is_empty() { "/".to_owned() } else { shown(&name) })) " "
            (w.t("di", "of")) " " bdi { (self.person(step.uid)) }
        }
    }

    const fn word(&self, thing: Thing, level: Level) -> &'static str {
        let w = self.w;
        match level {
            Level::Both => w.t("Lettura e scrittura", "Read and write"),
            Level::Read => w.t("Sola lettura", "Read-only"),
            Level::Write if matches!(thing, Thing::Folder) => w.t("Solo aggiunta", "Append only"),
            Level::Write => w.t("Sola scrittura", "Write-only"),
            Level::Through => w.t("Solo attraversamento", "Traverse only"),
            Level::Names => w.t("Solo elenco dei nomi", "List names only"),
            Level::Nothing => w.t("Nessun accesso", "No access"),
        }
    }

    fn folders(&self, to: &Place, found: &Permissions) -> Html {
        let w = self.w;
        let mut names: Vec<Vec<u8>> = found
            .folders
            .iter()
            .filter_map(|n| path::decode_name(n).ok())
            .collect();
        names.sort_by_cached_key(|n| (shown(n).to_lowercase(), n.clone()));
        html! { section {
            h2 { (w.t("Cartelle", "Folders")) }
            ul.inside { @for n in names { li { a href=(to.to(to.at.with(n.clone())).link()) { bdi { (shown(&n)) } } } } }
            @if found.more_folders { p.note { (w.t("Elenco incompleto. Per aprire le altre cartelle inserisci il percorso.", "The list is incomplete. To open other folders, enter the path.")) } }
        } }
    }

    /// The server said no.
    #[must_use]
    pub fn refused(&self, to: &Place, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            "no_such_path" => Some(w.t(
                "Percorso non trovato. Controlla maiuscole e minuscole.",
                "Path not found. Check capital and small letters.",
            )),
            "too_many" => Some(w.t("Limite orario raggiunto.", "Hourly limit reached.")),
            "busy" | "starting" => Some(w.t(
                "Il server è occupato. Riprova tra poco.",
                "The server is busy. Try again shortly.",
            )),
            _ => None,
        };
        let other = w.t(
            "Il server ha rifiutato l'operazione:",
            "The server rejected the operation:",
        );
        let when = again(w, e).filter(|_| e.code == "too_many");
        let body = html! { section {
            (asks(w, "/permissions", self.datasets, self.starts, to, Some(ours.unwrap_or(other))))
            @if let Some(when) = when { p { (when) } }
            @if ours.is_none() { p.note lang="en" { bdi { (shown(e.message.as_bytes())) " " (shown(e.next_step.as_bytes())) } } }
        } };
        self.plain(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(name: &str, value: &str) -> Place {
        Place::read(&HashMap::from([(name.to_owned(), value.to_owned())]))
    }

    #[test]
    fn a_path_is_read_as_it_was_typed_and_as_a_link_has_it() {
        let typed = asked("path", " /Foto/../città 1/100%25/./ ");
        assert_eq!(typed.at.text(), "/Foto/citt%C3%A0%201/100%2525");
        let link = typed.link();
        assert!(link.is_ascii() && !link.contains(' '), "{link}");
        assert_eq!(asked("at", &typed.at.text()), typed);
        // A name that is no text comes back whole.
        let odd = asked("at", "/%FF%2F");
        assert_eq!(odd, Place::default(), "a slash is in no name");
        assert_eq!(asked("at", "/%FF").at.text(), "/%FF");
        for bad in ["/a/..", "%", "/%00"] {
            assert_eq!(asked("at", bad), Place::default(), "{bad}");
        }
        assert_eq!(asked("path", &"a/".repeat(5000)), Place::default());
        assert_eq!(asked("path", "a\0b"), Place::default());
    }

    #[test]
    fn nothing_uncertain_is_said_for_sure() {
        let all = [May::Yes, May::No, May::InGroup, May::OutOfGroup];
        let known = |m: May| matches!(m, May::Yes | May::No);
        for case in 0..256_usize {
            let [reach, read, change, enter] = [0, 2, 4, 6].map(|n| all[case >> n & 3]);
            let mut u = UserPermissions {
                uid: 1,
                known: Known::Claimed,
                reach,
                read,
                change,
                enter,
                stopped_at: None,
                groups: vec![50],
                remove: May::No,
            };
            for thing in [Thing::Folder, Thing::File] {
                match Verdict::of(thing, &u) {
                    Verdict::Sure(Level::Both) => {
                        assert_eq!((reach, read, change), (May::Yes, May::Yes, May::Yes));
                    }
                    Verdict::Sure(_) => {}
                    Verdict::Group { inside, outside } => {
                        assert_ne!(inside, outside);
                        assert!(![reach, read, change, enter].into_iter().all(known));
                    }
                    other => assert_eq!(other, Verdict::Unknown, "one group decides"),
                }
                if reach == May::No {
                    assert_eq!(Verdict::of(thing, &u), Verdict::Sure(Level::Nothing));
                }
            }
            // Of two groups nobody can say from here which one somebody is in.
            u.groups.push(60);
            let two = Verdict::of(Thing::File, &u);
            assert!(!matches!(two, Verdict::Group { .. }));
            u.read = May::Unknown;
            assert_eq!(Verdict::of(Thing::File, &u), Verdict::Unknown);
        }
        let mut u = UserPermissions {
            uid: 1,
            known: Known::Claimed,
            reach: May::Yes,
            read: May::OutOfGroup,
            change: May::InGroup,
            enter: May::No,
            stopped_at: None,
            groups: vec![50],
            remove: May::No,
        };
        let (inside, outside) = (Level::Write, Level::Read);
        let split = Verdict::Group { inside, outside };
        assert_eq!(Verdict::of(Thing::File, &u), split);
        u.reach = May::ByGroups;
        assert_eq!(
            Verdict::of(Thing::File, &u),
            Verdict::Groups(Level::Both),
            "at most"
        );
    }
}
