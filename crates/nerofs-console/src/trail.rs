// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The page "Log", for owners: the record of who changed what, as sentences. Names of files, devices and
//! people come from other people's programs. They are only ever text, set apart in their direction, and what cannot
//! be seen in them is shown as a sign.

use std::collections::BTreeMap;

use maud::{Html, html};
use nerofs_api::ApiError;
use nerofs_api::audit::{AuditEntry, AuditKind, AuditName, AuditPage, Audited};

use crate::audit::{DAYS, Question, What, alike, counted, hides};
use crate::forms;
use crate::model::Time;
use crate::pages::{Me, Page, again, beside, command, document, info, menu, top};
use crate::past::shown;
use crate::permissions::quoted;
use crate::text::Words;
use crate::versions::Way;

/// So many of the same deed in a row stand behind one line.
const MANY: usize = 4;

/// What the page needs.
#[derive(Debug, Clone, Copy)]
pub struct Trail<'a> {
    /// The words.
    pub w: &'a Words,
    /// Who is looking.
    pub me: &'a Me,
    /// The name of the machine.
    pub server: &'a str,
    /// The clock.
    pub now: Time,
    /// The people whom this page can name.
    pub known: &'a BTreeMap<u32, String>,
    /// Whether people can find their files again by themselves.
    pub past: bool,
}

/// A door that is not open: the state alone, what turning it on does behind the "i".
pub(crate) fn off_state(w: &Words, what: &str) -> Html {
    let off = w.t("Registro attività non attivo", "Audit log is off");
    beside(html! { p { (off) } }, info(w, "off", off, what))
}

/// How the server and this page open the door for the record.
pub(crate) fn begin(w: &Words) -> Html {
    html! {
            ol.steps {
                li { (w.t("Aggiungi a /etc/nerofs/nerofs.toml, con il nome indicato sotto [[dataset]] al posto di NOME:", "Add to /etc/nerofs/nerofs.toml, with the name shown under [[dataset]] in place of NAME:")) pre { (command(&format!("[audit]\ndatasets = [\"{}\"]\nsocket = \"/run/nerofs-audit/audit.sock\"", w.t("NOME", "NAME")))) } }
                li { (w.t("Aggiungi a /etc/nerofs/console.toml, prima della prima riga tra parentesi quadre:", "Add to /etc/nerofs/console.toml, before the first line in square brackets:")) pre { (command("audit = \"/run/nerofs-audit/audit.sock\"")) } }
                li { (w.t("Riavvia i servizi:", "Restart the services:")) pre { (command("sudo systemctl restart nerofs nerofs-console")) } }
            }
    }
}

/// Password and code before anything is shown, for the pages behind that door. `to`: where the form goes, with `fields`.
pub(crate) fn locked(
    w: &Words,
    to: &str,
    fields: &[(&'static str, String)],
    about: &str,
    trouble: Option<&str>,
) -> Html {
    let title = w.t("Verifica la tua identità", "Verify your identity");
    html! { form method="post" action=(to) {
        @if let Some(t) = trouble { p.trouble role="alert" { (t) } }
        @for (name, value) in fields { input type="hidden" name=(name) value=(value); }
        (beside(html! { h2 { (title) } }, info(w, "open", title, about)))
        (forms::proof(w))
        button.go type="submit" { (w.t("Apri", "Open")) }
    } }
}

/// The parts of a known name: the last one, and the folders if they are known.
struct Place {
    name: String,
    folder: Option<String>,
}

fn place(name: &AuditName) -> Option<Place> {
    let AuditName::Known(text) = name else {
        return None;
    };
    let way = Way::read(text)?;
    let steps = way.folder().steps();
    let steps: Vec<String> = steps.iter().filter_map(|s| s.name().map(shown)).collect();
    Some(Place {
        name: shown(way.name().unwrap_or(b"/")),
        folder: text.starts_with('/').then(|| {
            if steps.is_empty() {
                "/".to_owned()
            } else {
                steps.join(" / ")
            }
        }),
    })
}

fn bytes(n: nerofs_api::Bytes) -> u64 {
    u64::try_from(n.0).unwrap_or(u64::MAX)
}

impl Trail<'_> {
    fn page(&self, head: Html, body: Html) -> Html {
        let w = self.w;
        let body = html! {
            (top(w, self.me, self.server, Some(Page::Shares), &menu(w)))
            main #main { div.head { (head) } div.body { (body) } }
        };
        document(w, self.title(), "record", body)
    }

    const fn title(&self) -> &'static str {
        self.w.t("Registro attività", "Audit log")
    }

    /// The server keeps no record: how to begin.
    #[must_use]
    pub fn off(&self) -> Html {
        let w = self.w;
        let body = html! { section {
            (off_state(w, w.t("Quando è attivo, registra chi elimina, crea, modifica o rinomina i file.", "When on, it records who deletes, creates, changes or renames files.")))
            p.lead { strong { (w.t("Prima di attivarlo, informa gli utenti che le operazioni sui file vengono registrate.", "Before turning it on, tell users that file activity will be recorded.")) } }
            (begin(w))
        } };
        self.page(html! { h1 { (self.title()) } }, body)
    }
    /// Password and code before anything is shown. `q`: what they came for.
    #[must_use]
    pub fn locked(&self, q: &Question, trouble: Option<&str>) -> Html {
        let w = self.w;
        let about = w.t("Mostra i nomi dei file di tutti gli utenti. Resta aperto 15 minuti e la consultazione viene registrata.", "Shows the names of all users' files. It stays open for 15 minutes and the access is logged.");
        let body = locked(w, "/record/open", &q.fields(), about, trouble);
        self.page(html! { h1 { (self.title()) } }, body)
    }

    /// What the record answers to `q`. `all`: every dataset that is recorded. `damaged`: the server
    /// says that a part of this record cannot be read; it passes over such a part without a line.
    #[must_use]
    pub fn events(
        &self,
        q: &Question,
        dataset: &Audited,
        all: &[Audited],
        found: &AuditPage,
        damaged: bool,
    ) -> Html {
        let w = self.w;
        let days = w.count(u64::from(dataset.keep_days));
        let found_none = q.what != What::Record && found.events.iter().all(|e| hides(q, e));
        let about = format!(
            "{} {days} {}",
            w.t("L'utente è quello dichiarato dal dispositivo. Controlla anche l'indirizzo.\nI nomi sono quelli attuali. In passato lo stesso UID poteva appartenere a un altro utente.\nChi condivide una cartella nell'app File compare come un unico utente.\nIl registro conserva fino a", "The user is the one reported by the device. Check the address too.\nNames are current. In the past, the same UID may have belonged to another user.\nUsers who share a folder in the Files app appear as one user.\nThe log keeps up to"
            ),
            w.t("giorni, meno se è pieno. La consultazione viene registrata.", "days, fewer if it is full. The access is logged."
            )
        );
        let head = beside(
            html! { h1 { (self.title()) } },
            info(w, "record", self.title(), &about),
        );
        let body = html! {
            section { (self.asks(q, all)) }
            section {
                nav.kinds aria-label=(w.t("Azione", "Action")) {
                    @for what in What::ALL.into_iter().filter(|x| *x != What::Read || dataset.opened) {
                        a href=(Question { what, before: None, ..q.clone() }.link()) aria-current=[(what == q.what).then_some("page")] { (self.kind(what)) }
                    }
                }
                @if let Some(uid) = q.uid { p.lead { (w.t("Solo", "Only")) " " strong { bdi { (self.person(uid)) } } ". " a href=(Question { uid: None, before: None, ..q.clone() }.link()) { (w.t("Mostra tutti gli utenti", "Show all users")) } } }
                @if damaged { p.lead role="alert" { strong { (w.t("Registro attività danneggiato in parte: alcuni eventi potrebbero mancare.", "Audit log partly damaged: some events may be missing.")) } } }
                @if found_none {
                    p.lead role="status" { @if found.next.is_some() { (w.t("Nessun risultato finora", "No results so far")) } @else if q.name.is_empty() || found.events.is_empty() { (w.t("Nessun risultato", "No results")) } @else { (w.t("Nessun risultato per", "No results for")) " " (quoted(w, &q.name)) ". " (w.t("Questi eventi potrebbero contenerlo:", "These events may contain it:")) } }
                }
                @if !found.events.is_empty() { (self.list(q, found)) }
                @if let Some(next) = &found.next { p.lead { a.button.quiet href=(Question { before: Some(next.clone()), ..q.clone() }.link()) { @if found_none { (w.t("Continua", "Continue")) } @else { (w.t("Meno recenti", "Older")) } } } }
            }
        };
        self.page(head, body)
    }

    const fn kind(&self, what: What) -> &'static str {
        match what {
            What::Deleted => self.w.t("Eliminati", "Deleted"),
            What::Made => self.w.t("Creati", "Created"),
            What::Changed => self.w.t("Modificati", "Changed"),
            What::Renamed => self.w.t("Rinominati", "Renamed"),
            What::Refused => self.w.t("Accesso negato", "Access denied"),
            What::Read => self.w.t("Letti", "Read"),
            What::All => self.w.t("Tutto", "All"),
            What::Record => self.w.t("Sistema", "System"),
        }
    }

    fn asks(&self, q: &Question, all: &[Audited]) -> Html {
        let w = self.w;
        let span = |days: u16| match days {
            0 => w.t("tutto il periodo", "all time").to_owned(),
            1 => w.t("da ieri", "since yesterday").to_owned(),
            n => format!("{n} {}", w.t("giorni", "days")),
        };
        html! { form.find method="get" action="/record" role="search" {
            input type="hidden" name="what" value=(q.what.word());
            @if let Some(uid) = q.uid { input type="hidden" name="uid" value=(uid); }
            label for="name" { (w.t("Nome", "Name")) }
            input #name type="search" name="name" value=(q.name) maxlength="200" autocomplete="off";
            div.choices {
                label { (w.t("Quando", "When")) select name="days" { @for d in DAYS { option value=(d) selected[d == q.days] { (span(d)) } } } }
                @if all.len() > 1 { label { (w.t("Posizione", "Location")) select name="dataset" { @for d in all { option value=(d.name) selected[d.name == q.dataset] { (d.name) } } } } }
            }
            button.go type="submit" { (w.t("Cerca", "Search")) }
        } }
    }

    fn list(&self, q: &Question, found: &AuditPage) -> Html {
        let mut runs: Vec<(String, Vec<&AuditEntry>)> = Vec::new();
        for e in &found.events {
            let day = e.at.map_or_else(
                || self.w.t("Ora sconosciuta", "Unknown time").to_owned(),
                |at| self.w.date(at, self.now),
            );
            match runs.last_mut() {
                Some((d, run)) if *d == day && run.last().is_some_and(|l| alike(l, e)) => {
                    run.push(e);
                }
                _ => runs.push((day, vec![e])),
            }
        }
        // The page may end in the middle of its last run.
        let cut = |run: &Vec<&AuditEntry>| {
            found.next.is_some() && runs.last().is_some_and(|(_, last)| std::ptr::eq(last, run))
        };
        html! { ol.trail {
            @for of_day in runs.chunk_by(|a, b| a.0 == b.0) { li {
                @if let Some((day, _)) = of_day.first() { h2 { (day) } }
                ol { @for (_, run) in of_day {
                    @match run.as_slice() {
                        [first, .., oldest] if run.len() >= MANY && names(first.kind) => li {
                            (self.many(q, first, oldest, run, cut(run)))
                        },
                        _ => @for e in run { li { (self.one(q, e, None)) } },
                    }
                } }
            } }
        } }
    }

    /// One line: when, what, in which folder, from which address. What is not known leaves no gap.
    fn line(
        &self,
        when: &Html,
        what: &Html,
        folder: Option<&Html>,
        e: Option<&AuditEntry>,
    ) -> Html {
        html! { div.line {
            (when) " "
            div.what { (what) }
            @if let Some(f) = folder { " " span.folder { (f) } }
            @if let Some(a) = e.and_then(|e| e.address.as_ref()) { " " span.address { span.hidden { (self.w.t("da", "from")) " " } bdi { (shown(a.as_bytes())) } } }
        } }
    }

    fn many(
        &self,
        q: &Question,
        newest: &AuditEntry,
        oldest: &AuditEntry,
        run: &[&AuditEntry],
        open: bool,
    ) -> Html {
        let w = self.w;
        let n = w.count(u64::try_from(run.len()).unwrap_or(u64::MAX));
        let folder = one_folder(run);
        html! { details {
            summary { (self.line(
                &self.time(newest, Some(oldest)),
                &html! {
                    strong { (self.who(q, newest, false)) " " (self.verb(newest)) " " (n) @if open { " " (w.t("o più", "or more")) } " " (self.things(newest.kind)) }
                    (self.also(newest))
                },
                folder.as_ref().map(|f| html! { bdi { (f) } }).as_ref(),
                Some(newest),
            )) }
            // The summary cannot hold a link, and the lines do not name anybody again.
            @if let Some(uid) = newest.uid.filter(|u| q.uid != Some(*u)) { p.only { a href=(Question { uid: Some(uid), before: None, ..q.clone() }.link()) { (w.t("Solo", "Only")) " " bdi { (self.person(uid)) } } } }
            ol { @for e in run { li { (self.one(q, e, Some(folder.as_deref()))) } } }
        } }
    }

    const fn things(&self, kind: AuditKind) -> &'static str {
        match kind {
            AuditKind::FolderCreated | AuditKind::FolderDeleted => self.w.t("cartelle", "folders"),
            AuditKind::SpecialCreated => self.w.t("collegamenti", "links"),
            AuditKind::Refused => self.w.t("volte", "times"),
            _ => self.w.t("file", "files"),
        }
    }

    fn time(&self, e: &AuditEntry, oldest: Option<&AuditEntry>) -> Html {
        let w = self.w;
        let clock = |e: &AuditEntry| e.at.map(|at| w.clock(at));
        let (to, from) = (clock(e), oldest.and_then(clock));
        html! { span.when {
            @if let Some(from) = from.filter(|f| Some(f) != to.as_ref()) { (from) "\u{2013}" }
            @if let Some(to) = to { (to) }
        } }
    }

    fn person(&self, uid: u32) -> String {
        self.known.get(&uid).map_or_else(
            || format!("{} {uid}", self.w.t("utente", "user")),
            // The number is what was recorded. Whose it is can have changed since.
            |name| format!("{} ({uid})", shown(name.as_bytes())),
        )
    }

    /// Who it was, in front of what they did.
    fn who(&self, q: &Question, e: &AuditEntry, link: bool) -> Html {
        let w = self.w;
        html! { bdi { @match (e.uid, &e.caller) {
            (Some(uid), _) if link && q.uid != Some(uid) => a href=(Question { uid: Some(uid), before: None, ..q.clone() }.link()) { (self.person(uid)) },
            (Some(uid), _) => (self.person(uid)),
            (None, Some(caller)) => (shown(caller.as_bytes())),
            (None, None) => (w.t("Utente sconosciuto", "Unknown user")),
        } } }
    }

    /// From where, and what else is known of who it was.
    fn also(&self, e: &AuditEntry) -> Html {
        let w = self.w;
        html! {
            @if let Some(c) = e.caller.as_ref().filter(|_| e.uid.is_some()) { span { bdi { (shown(c.as_bytes())) } } }
            @if let Some(c) = e.claimed_uid { span { (w.t("Identità dichiarata dal dispositivo:", "Identity reported by the device:")) " " bdi { (self.person(c)) } } }
        }
    }

    fn verb(&self, e: &AuditEntry) -> &'static str {
        let w = self.w;
        let more = e.count.is_some();
        match e.kind {
            AuditKind::Renamed if e.into_bin => w.t("ha eliminato", "deleted"),
            AuditKind::Renamed if e.replaced => w.t("ha sostituito", "replaced"),
            AuditKind::Renamed if moved(e) => w.t("ha spostato", "moved"),
            AuditKind::Renamed => w.t("ha rinominato", "renamed"),
            AuditKind::Created | AuditKind::FolderCreated => w.t("ha creato", "created"),
            AuditKind::SpecialCreated => w.t("ha creato il collegamento", "created the link"),
            AuditKind::Linked => w.t("ha creato un hard link per", "created a hard link for"),
            AuditKind::Deleted | AuditKind::FolderDeleted => w.t("ha eliminato", "deleted"),
            AuditKind::Changed => w.t("ha modificato", "changed"),
            AuditKind::Written if more => w.t("ha continuato a scrivere", "continued writing"),
            AuditKind::Written => w.t("ha scritto", "wrote"),
            AuditKind::Read if more => w.t("ha continuato a leggere", "continued reading"),
            AuditKind::Read => w.t("ha letto", "read"),
            AuditKind::Refused => match e.what {
                Some(AuditKind::Read) => w.t("non ha potuto leggere", "was not allowed to read"),
                Some(AuditKind::Written) => {
                    w.t("non ha potuto scrivere", "was not allowed to write")
                }
                Some(AuditKind::Changed) => {
                    w.t("non ha potuto modificare", "was not allowed to change")
                }
                Some(AuditKind::Deleted | AuditKind::FolderDeleted) => {
                    w.t("non ha potuto eliminare", "was not allowed to delete")
                }
                Some(AuditKind::Renamed) => {
                    w.t("non ha potuto rinominare", "was not allowed to rename")
                }
                Some(
                    AuditKind::Created
                    | AuditKind::FolderCreated
                    | AuditKind::SpecialCreated
                    | AuditKind::Linked,
                ) => w.t("non ha potuto creare", "was not allowed to create"),
                _ => w.t("non ha potuto usare", "was not allowed to use"),
            },
            _ => "",
        }
    }

    fn name(&self, name: &AuditName) -> Html {
        let w = self.w;
        match place(name) {
            Some(p) => html! { bdi { (p.name) } },
            None => html! { span.quiet { (match name {
                AuditName::None => w.t("un elemento", "an item"),
                AuditName::Erased => w.t(
                    "un file (nome non più disponibile)", "a file (name no longer stored)",
                ),
                _ => w.t("un file con nome illeggibile", "a file with an unreadable name"),
            }) } },
        }
    }

    /// One deed. `group`: it stands in an opened line, which says who did it, what and from where, and the folder
    /// if all of them are in one. Then only what differs is said again.
    fn one(&self, q: &Question, e: &AuditEntry, group: Option<Option<&str>>) -> Html {
        if !names(e.kind) {
            return self.other(e);
        }
        if counted(e) {
            return self.bundle(q, e);
        }
        let w = self.w;
        // What is gone comes first: for a rename onto another file that is the other one.
        let lost = e.kind == AuditKind::Renamed && e.replaced && !e.into_bin;
        let (it, with) = if lost {
            (&e.to_path, Some(&e.path))
        } else {
            (&e.path, None)
        };
        let folder = matches!(e.kind, AuditKind::FolderCreated | AuditKind::FolderDeleted);
        let shows =
            matches!(e.kind, AuditKind::Renamed | AuditKind::Linked) && !lost && !e.into_bin;
        let to = shows.then_some(&e.to_path);
        let wide = matches!(e.kind, AuditKind::Renamed) && moved(e);
        let details: Vec<String> = [
            e.mode
                .map(|m| format!("{} {m:04o}", w.t("autorizzazioni", "permissions"))),
            e.owner
                .map(|o| format!("{} {}", w.t("proprietario", "owner"), self.person(o))),
            e.group.map(|g| format!("{} {g}", w.t("gruppo", "group"))),
            e.size
                .map(|s| format!("{} {}", w.t("dimensione", "size"), w.size(bytes(s)))),
            e.count
                .map(|n| format!("{} {}", w.count(n), w.t("volte", "times"))),
            e.count
                .and(e.since)
                .map(|at| format!("{} {}", w.t("da", "since"), w.moment(at, self.now))),
            e.bytes.map(|b| w.size(bytes(b))),
        ]
        .into_iter()
        .flatten()
        .collect();
        let what = html! {
            (self.name(it))
            @if let Some(to) = to { @if e.kind == AuditKind::Linked { ": " } @else { " " (w.t("in", "to")) " " } @if wide { @match place(to) { Some(p) => bdi { @if let Some(f) = p.folder.filter(|f| f != "/") { (f) " / " } (p.name) }, None => (self.name(to)) } } @else { (self.name(to)) } }
            @if let Some(with) = with { " " (w.t("con", "with")) " " (self.name(with)) }
        };
        // Below a group only what differs from it is said again.
        let folder_of = place(it)
            .filter(|p| group.is_none_or(|shared| shared.is_none() || p.folder.as_deref() != shared))
            .map(|p| html! { @match p.folder { Some(f) => bdi { (f) }, None => (w.t("cartella sconosciuta", "unknown folder")) } });
        let text = html! {
            strong { @if group.is_none() { (self.who(q, e, true)) " " (self.verb(e)) " " @if folder { (w.t("la cartella", "the folder")) " " } } (what) }
            @if group.is_none() { (self.also(e)) }
            @if !details.is_empty() { span { bdi { (details.join(", ")) } } }
        };
        self.line(
            &self.time(e, None),
            &text,
            folder_of.as_ref(),
            group.is_none().then_some(e),
        )
    }

    /// Deeds with different things that the server only counted.
    fn bundle(&self, q: &Question, e: &AuditEntry) -> Html {
        let w = self.w;
        let n = w.count(e.count.unwrap_or(0));
        let calls = matches!(
            e.kind,
            AuditKind::Read | AuditKind::Written | AuditKind::Refused
        );
        let verb = match e.kind {
            AuditKind::Read => w.t("ha letto", "read"),
            AuditKind::Written => w.t("ha scritto", "wrote"),
            AuditKind::SpecialCreated => w.t("ha creato", "created"),
            _ => self.verb(e),
        };
        let more = if e.uid.is_some() {
            w.t(
                "Molti eventi: viene mostrato solo il numero.",
                "Many events: only the number is shown.",
            )
        } else {
            w.t(
                "Molti eventi, forse di più utenti: viene mostrato solo il numero.",
                "Many events, perhaps by several users: only the number is shown.",
            )
        };
        let text = html! {
                strong { (self.who(q, e, true)) " " (verb) " " @if calls { (w.t("più file", "several files")) ", " (n) " " (w.t("volte", "times")) } @else { (n) " " (self.things(e.kind)) } }
                (self.also(e))
                span { (more) }
                @if place(&e.path).is_some() || place(&e.to_path).is_some() { span { (w.t("Primo:", "First:")) " " (self.name(&e.path)) ". " (w.t("Ultimo:", "Last:")) " " (self.name(&e.to_path)) "." } }
                @if let Some(at) = e.since { span { (w.t("Inizio:", "Start:")) " " (w.moment(at, self.now)) } }
        };
        self.line(&self.time(e, None), &text, None, Some(e))
    }

    /// Events that are not about a file.
    fn other(&self, e: &AuditEntry) -> Html {
        let w = self.w;
        let count = w.count(e.count.unwrap_or(0));
        let text = e.text.as_deref().map(|t| shown(t.as_bytes()));
        let what = match e.kind {
            AuditKind::AdminStarted => w
                .t("Comando sul server: inizio", "Command on the server: start")
                .to_owned(),
            AuditKind::AdminEnded => w
                .t("Comando sul server: fine", "Command on the server: end")
                .to_owned(),
            AuditKind::Started if e.since.is_some() => w
                .t(
                    "Registro attività riavviato dopo un arresto imprevisto: gli ultimi secondi potrebbero mancare", "Audit log restarted after an unexpected stop: the last seconds may be missing",
                )
                .to_owned(),
            AuditKind::Started if e.text.is_some() => w
                .t(
                    "Registro attività riavviato: una parte precedente è danneggiata", "Audit log restarted: an earlier part is damaged",
                )
                .to_owned(),
            AuditKind::Started => w.t("Registro attività avviato", "Audit log started").to_owned(),
            AuditKind::Ended => w.t("Registro attività arrestato", "Audit log stopped").to_owned(),
            // A part that the server cannot read. How much was in it, nobody knows.
            AuditKind::Lost if e.count.is_none() && e.since.is_some() => w
                .t(
                    "Sezione illeggibile: alcuni eventi potrebbero mancare", "Unreadable section: some events may be missing",
                )
                .to_owned(),
            AuditKind::Lost if e.count.is_none() => w
                .t(
                    "Sezione illeggibile: gli eventi precedenti potrebbero mancare", "Unreadable section: earlier events may be missing",
                )
                .to_owned(),
            AuditKind::Lost => format!(
                "{} {count} {}",
                w.t("Eventi mancanti:", "Missing events:"),
                match e.what {
                    Some(AuditKind::Deleted | AuditKind::FolderDeleted) =>
                        w.t("eliminazioni", "deletions"),
                    Some(AuditKind::Read) => w.t("letture", "reads"),
                    Some(AuditKind::Written) => w.t("scritture", "writes"),
                    Some(AuditKind::Refused) => w.t("accessi negati", "access denials"),
                    _ => w.t("eventi", "events"),
                }
            ),
            AuditKind::Retired => w
                .t(
                    "Eventi meno recenti rimossi, per data o per spazio", "Oldest events removed, by age or size",
                )
                .to_owned(),
            AuditKind::RecordRead
                if e.text
                    .as_deref()
                    .is_some_and(|t| t.starts_with("permissions")) =>
            {
                w.t("Autorizzazioni consultate", "Permissions viewed").to_owned()
            }
            AuditKind::RecordRead => w.t("Registro attività consultato", "Audit log viewed").to_owned(),
            _ => w
                .t(
                    "Evento illeggibile: danneggiato, o creato da una versione più recente", "Unreadable event: damaged, or created by a newer version",
                )
                .to_owned(),
        };
        // Such a name is what this console said, and no user of the file server.
        let caller = e.caller.as_deref().map(|c| shown(c.as_bytes()));
        let text = html! {
                strong { (what) }
                @if e.kind == AuditKind::RecordRead && e.uid.is_none() { @if let Some(c) = &caller { span { (w.t("da questa console, per", "from this console, for")) " " bdi { (c) } } } }
                @else { @if let Some(uid) = e.uid { span { bdi { (self.person(uid)) } } } @else if let Some(c) = &caller { span { bdi { (c) } } } (self.also(e)) }
                @if let Some(at) = e.since { span { @if e.kind == AuditKind::Started { (w.t("Ultimo evento precedente:", "Last event before:")) } @else { (w.t("Inizio:", "Start:")) } " " (w.moment(at, self.now)) } }
                @if let Some(t) = text.filter(|_| e.kind != AuditKind::Started) { span lang="en" { bdi { (t) } } }
        };
        self.line(&self.time(e, None), &text, None, Some(e))
    }

    /// The server said no.
    #[must_use]
    pub fn refused(&self, q: &Question, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            "too_many" => w.t(
                "Limite orario di pagine raggiunto.",
                "Hourly page limit reached.",
            ),
            "busy" => w.t(
                "Il server è occupato. Riprova tra poco.",
                "The server is busy. Try again shortly.",
            ),
            _ => w.t(
                "Il server ha rifiutato l'operazione. Messaggio:",
                "The server rejected the operation. Message:",
            ),
        };
        let body = html! {
            p role="alert" { (ours) @if let Some(when) = again(w, e).filter(|_| e.code == "too_many") { " " (when) } }
            @if !matches!(e.code.as_str(), "too_many" | "busy") { p.note lang="en" { bdi { (shown(e.message.as_bytes())) " " (shown(e.next_step.as_bytes())) } } }
            p { a href=(q.link()) { (w.t("Riprova", "Try again")) } }
        };
        self.page(html! { h1 { (self.title()) } }, body)
    }
}

/// Whether it happened to a file or folder.
const fn names(kind: AuditKind) -> bool {
    matches!(
        kind,
        AuditKind::Created
            | AuditKind::FolderCreated
            | AuditKind::SpecialCreated
            | AuditKind::Linked
            | AuditKind::Deleted
            | AuditKind::FolderDeleted
            | AuditKind::Renamed
            | AuditKind::Changed
            | AuditKind::Written
            | AuditKind::Read
            | AuditKind::Refused
    )
}

/// The folder of all of them, if it is one.
fn one_folder(run: &[&AuditEntry]) -> Option<String> {
    let mut all = run.iter().map(|e| place(&e.path)?.folder);
    let first = all.next()??;
    all.all(|f| f.as_ref() == Some(&first)).then_some(first)
}

/// Whether a rename led into another folder.
fn moved(e: &AuditEntry) -> bool {
    let folder = |n: &AuditName| place(n).and_then(|p| p.folder);
    match (folder(&e.path), folder(&e.to_path)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}
