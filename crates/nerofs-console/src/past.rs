// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages on which a person brings back an old version of their own files: choose a day, find the file, bring
//! it back, see where it is.

use maud::{Html, html};
use nerofs_api::my::{MyDay, MyJob, MyVersion};
use nerofs_api::{ApiError, FileKind, JobState};

use crate::model::Time;
use crate::pages::{Files, Me, document, encoded, leading, sign, top};
use crate::text::Words;
use crate::versions::{Folder, Way};

/// The code of a recovery that found no folder to put the copy into.
const REFUSED: &str = "refused";
/// Seconds between two looks at a recovery that is running.
const AGAIN: u8 = 3;

/// What every one of these pages needs.
#[derive(Debug, Clone, Copy)]
pub struct Past<'a> {
    /// The words.
    pub w: &'a Words,
    /// Who is looking.
    pub me: &'a Me,
    /// The name of the machine.
    pub server: &'a str,
    /// The clock.
    pub now: Time,
    /// Where else a file may be.
    pub files: Files<'a>,
}

/// A share on the first page.
#[derive(Debug, Clone)]
pub struct Kept {
    /// Its name in the server.
    pub share: String,
    /// When it was kept, the newest first; `None` if it cannot keep anything.
    pub days: Option<Vec<MyDay>>,
}

/// A name as it can be shown. A name can hold bytes that are no text, or signs that turn the words around it.
#[must_use]
pub fn shown(name: &[u8]) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    String::from_utf8_lossy(name)
        .chars()
        .map(|c| if hidden(c) { '\u{fffd}' } else { c })
        .collect()
}

fn folder_link(share: &str, day: &str, at: &Way) -> String {
    let (share, at) = (encoded(share), encoded(&at.text()));
    format!("/past/folder?share={share}&day={}&path={at}", encoded(day))
}

fn file_link(share: &str, day: &str, at: &Way) -> String {
    let (share, at) = (encoded(share), encoded(&at.text()));
    format!("/past/file?share={share}&day={}&path={at}", encoded(day))
}

/// Where the browser waits for a recovery.
#[must_use]
pub fn job_link(share: &str, job: &str) -> String {
    format!("/past/job?share={}&job={}", encoded(share), encoded(job))
}

impl Past<'_> {
    fn page(&self, title: &str, head: Html, body: Html) -> Html {
        self.waiting(title, None, head, body)
    }

    fn waiting(&self, title: &str, to: Option<(u8, &str)>, head: Html, body: Html) -> Html {
        let body = html! {
            (top(self.w, self.me, self.server, None, &[]))
            main #main { div.head { (head) } div.body { (body) } }
        };
        match to {
            None => document(self.w, title, "past", body),
            Some(_) => leading(self.w, title, "past", to, body),
        }
    }

    /// Where one is, with a way back to each step. The last one is only a link if `below` it is something else.
    fn steps(&self, share: &str, day: &MyDay, at: &Way, below: bool) -> Html {
        let steps = at.steps();
        let last = steps.len();
        html! { nav.way aria-label=(self.w.t("Dove sei", "Where you are")) { ol {
            li { a href="/past" { (self.w.t("Tutti i giorni", "All days")) } }
            li { @if last > 0 || below { a href=(folder_link(share, &day.id, &Way::default())) { (self.w.moment(day.taken_at, self.now)) } } @else { span aria-current="page" { (self.w.moment(day.taken_at, self.now)) } } }
            @for (i, step) in steps.iter().enumerate() {
                @let name = shown(step.name().unwrap_or_default());
                li { @if i + 1 < last { a href=(folder_link(share, &day.id, step)) { bdi { (name) } } } @else { span aria-current="page" { bdi { (name) } } } }
            }
        } } }
    }

    /// The first page: the days on which the files were kept.
    #[must_use]
    pub fn days(&self, all: &[Kept]) -> Html {
        let w = self.w;
        let title = w.t("Versioni di prima", "Earlier versions");
        let some = all
            .iter()
            .any(|k| k.days.as_ref().is_some_and(|d| !d.is_empty()));
        let head = html! {
            h1 { (title) }
            @if some { p { (w.t("Scegli un momento in cui il file c'era ancora ed era come lo vuoi. Lo apri com'era allora e lo riporti indietro accanto a quello di oggi.", "Choose a moment when the file was still there and was as you want it. You open it as it was then and bring it back beside the one of today.")) } }
        };
        let body = html! {
            @if all.is_empty() { p { (w.t("Per i tuoi file le versioni di prima non sono accese. Le accende chi gestisce il server.", "Earlier versions are not turned on for your files. Whoever runs the server can do that.")) } }
            @for kept in all {
                section {
                    @if all.len() > 1 { h2 { bdi { (shown(kept.share.as_bytes())) } } }
                    @match &kept.days {
                        None => {
                            p { (w.t("Questi file sono in un archivio che non tiene le versioni di prima.", "These files are in a storage that keeps no earlier versions.")) }
                            @if let Some(bin) = self.files.bin(w) { (bin) } @else { p { (w.t("Se ne hai cancellato uno per sbaglio, dillo subito a chi gestisce il server.", "If you deleted one by mistake, tell whoever runs the server at once.")) } }
                        },
                        Some(days) if days.is_empty() => p { (w.t("Non c'è ancora nessuna versione di prima: si comincia dal prossimo momento che NeroFS conserva.", "There is no earlier version yet: they begin with the next moment that NeroFS keeps.")) },
                        Some(days) => (self.calendar(&kept.share, days)),
                    }
                }
            }
            @if some { p.note { (w.t("NeroFS conserva i momenti più vecchi solo per un po', poi li toglie. Stanno sullo stesso disco dei file: non sono una copia di sicurezza.", "NeroFS keeps older moments only for a while, then removes them. They are on the same disk as the files: they are not a backup.")) } }
            p { a href="/" { (w.t("Torna al tuo spazio", "Back to your space")) } }
        };
        self.page(title, head, body)
    }

    fn calendar(&self, share: &str, days: &[MyDay]) -> Html {
        let mut dates: Vec<(String, Vec<&MyDay>)> = Vec::new();
        for day in days {
            let date = self.w.date(day.taken_at, self.now);
            match dates.last_mut() {
                Some((last, moments)) if *last == date => moments.push(day),
                _ => dates.push((date, vec![day])),
            }
        }
        html! { ul.moments { @for (date, moments) in &dates { li {
            strong { (date) }
            span { @for day in moments { a href=(folder_link(share, &day.id, &Way::default())) aria-label=(self.w.moment(day.taken_at, self.now)) { (self.w.clock(day.taken_at)) } " " } }
        } } } }
    }

    /// A folder as it was.
    #[must_use]
    pub fn folder(&self, share: &str, day: &MyDay, at: &Way, held: &Folder, part: bool) -> Html {
        let w = self.w;
        let title = at
            .name()
            .map_or_else(|| w.t("I tuoi file", "Your files").to_owned(), shown);
        let head = html! {
            (self.steps(share, day, at, false))
            h1 { bdi { (title) } }
            p { (w.t("Com'era:", "As it was:")) " " (w.moment(day.taken_at, self.now)) "." }
        };
        let kind = |k| match k {
            FileKind::Folder => w.t("cartella", "folder"),
            FileKind::Link => w.t("collegamento", "link"),
            FileKind::File | FileKind::Other => "",
        };
        let body = html! {
            @if held.items.is_empty() { p { (w.t("Qui non c'era niente di tuo.", "Nothing of yours was here.")) } } @else { section {
                table.names {
                    caption.hidden { (title) }
                    thead { tr { th scope="col" { (w.t("Nome", "Name")) } th.n scope="col" { (w.t("Grandezza", "Size")) } th.n scope="col" { (w.t("Cambiato", "Changed")) } } }
                    tbody { @for i in &held.items {
                        @let here = at.with(i.name.clone());
                        tr {
                            th scope="row" { @match i.kind {
                                FileKind::Folder => a href=(folder_link(share, &day.id, &here)) { bdi { (shown(&i.name)) } "/" },
                                FileKind::File | FileKind::Link => a href=(file_link(share, &day.id, &here)) { bdi { (shown(&i.name)) } },
                                FileKind::Other => bdi { (shown(&i.name)) },
                            } }
                            td.n { @if i.kind == FileKind::File { (w.size(i.size)) } @else { (kind(i.kind)) } }
                            td.n.when { (w.date(i.changed_at, self.now)) }
                        }
                    } }
                }
            } }
            @if part || held.next.is_some() { p.note {
                (w.t("Questa cartella è grande: qui ce n'è una parte.", "This folder is large: this is a part of it.")) " "
                @if let Some(next) = &held.next { a href={ (folder_link(share, &day.id, at)) "&after=" (encoded(next)) } { (w.t("Vai alla parte dopo", "Go to the next part")) } }
            } }
            @if !at.is_top() { section {
                h2 { (w.t("Serve tutta la cartella?", "Need the whole folder?")) }
                p.lead { (w.t("Arriva una copia della cartella com'era allora, accanto a quella di oggi. Occupa spazio come ogni altro file.", "A copy of the folder as it was then arrives beside the one of today. It takes room like any other file.")) }
                (self.bring(share, &day.id, at, w.t("Riporta indietro la cartella", "Bring the folder back"), true))
            } }
        };
        self.page(&title, head, body)
    }

    fn bring(&self, share: &str, day: &str, at: &Way, label: &str, quiet: bool) -> Html {
        html! { form.bring method="post" action="/past/recover" {
            input type="hidden" name="share" value=(share);
            input type="hidden" name="day" value=(day);
            input type="hidden" name="path" value=(at.text());
            button.go[!quiet] type="submit" { (label) }
        } }
    }

    /// What a file was over time. `day`: from where the person comes.
    #[must_use]
    pub fn file(&self, share: &str, day: &MyDay, at: &Way, all: &[MyVersion]) -> Html {
        let w = self.w;
        let title = shown(at.name().unwrap_or_default());
        let gone = !all.iter().any(|v| v.current);
        let head = html! {
            (self.steps(share, day, at, true))
            h1 { bdi { (title) } }
            @if !all.is_empty() { p { @if gone { (w.t("Oggi in quel posto non c'è, o è diverso da tutte queste.", "Today it is not in that place, or is different from all of these.")) } @else { (w.t("Una di queste è uguale a quella di oggi.", "One of these is the same as today's.")) } } }
        };
        let body = html! {
            @if all.is_empty() { p { (w.t("Di questo file non c'è più nessuna versione che puoi vedere.", "There is no version of this file left that you can see.")) } } @else { section {
                ol.kept { @for v in all { li {
                    div {
                        strong { (w.t("Cambiato:", "Changed:")) " " (w.moment(v.changed_at, self.now)) }
                        span { @match v.kind {
                            FileKind::File => (w.size(u64::try_from(v.size.0).unwrap_or(u64::MAX))),
                            FileKind::Folder => (w.t("cartella", "folder")),
                            FileKind::Link => (w.t("collegamento", "link")),
                            FileKind::Other => (w.t("non si può riportare indietro", "cannot be brought back")),
                        } ". " (w.t("Vista l'ultima volta:", "Last seen:")) " " (w.moment(v.newest.taken_at, self.now)) "." }
                    }
                    @if v.current { span.quiet { (w.t("Uguale a quella di oggi", "The same as today")) } }
                    @else if v.kind != FileKind::Other { (self.bring(share, &v.newest.id, at, w.t("Riporta indietro questa", "Bring this one back"), false)) }
                } } }
            }
            p.note { (w.t("Se oggi c'è un file con lo stesso nome, la copia gli arriva accanto con la data nel nome. Niente viene sostituito.", "If there is a file with the same name today, the copy arrives beside it with the date in its name. Nothing is replaced.")) } }
        };
        self.page(&title, head, body)
    }

    /// How far a recovery is, and where the copy is.
    #[must_use]
    pub fn job(&self, share: &str, job: &MyJob) -> Html {
        let w = self.w;
        let link = job_link(share, &job.id);
        let mut to = None;
        let (title, body) = match (job.state, &job.result) {
            (JobState::Running, _) => {
                to = Some((AGAIN, link.as_str()));
                (
                    w.t("Lo sto riportando indietro", "Bringing it back"),
                    html! { p role="status" { (w.t("Per una cartella grande ci vuole un po'. Puoi chiudere questa pagina: il lavoro continua sul server.", "A large folder takes a while. You can close this page: the work goes on in the server.")) } },
                )
            }
            (JobState::Done, Some(r)) => {
                let at = Way::read(&r.path).unwrap_or_default();
                let folder = at.folder();
                let names: Vec<String> = folder
                    .steps()
                    .iter()
                    .filter_map(|s| s.name().map(shown))
                    .collect();
                (
                    w.t("È tornato", "It is back"),
                    html! { section {
                        p.state { (sign("good")) span { (w.t("Si chiama", "It is called")) " " strong { bdi { (shown(at.name().unwrap_or_default())) } } } }
                        p.lead { @if names.is_empty() { (w.t("È nella prima cartella dei tuoi file.", "It is in the first folder of your files.")) } @else { (w.t("È nella cartella", "It is in the folder")) " " strong { bdi { (names.join(" / ")) } } "." } " " (w.t("Lo apri come gli altri tuoi file.", "You open it like your other files.")) }
                        @if r.files + r.folders > 1 { p.lead { (w.count(r.files)) " " (w.t("file,", "files,")) " " (w.size(u64::try_from(r.bytes.0).unwrap_or(u64::MAX))) } }
                        @if r.left_out > 0 { p.note { (w.count(r.left_out)) " " (w.t("cose non sono tornate: non erano tue, o non sono file.", "things did not come back: they were not yours, or are not files.")) } }
                    } },
                )
            }
            (JobState::Failed, _) => {
                let html = job.error.as_ref().map_or_else(
                    || html! { p { (w.t("Riprova. Se succede ancora, dillo a chi gestisce il server.", "Try again. If it happens again, tell whoever runs the server.")) } },
                    |e| self.said(e),
                );
                (w.t("Non è tornato", "It did not come back"), html)
            }
            _ => (
                w.t("Non so com'è finita", "I cannot tell how it ended"),
                html! { p { (w.t("Guarda nella cartella dove stava il file: la copia ha lo stesso nome, o la data nel nome. Se non c'è, riprova.", "Look in the folder where the file was: the copy has the same name, or the date in its name. If it is not there, try again.")) } },
            ),
        };
        let body = html! { (body) p { a href="/past" { (w.t("Riporta indietro altro", "Bring something else back")) } } };
        self.waiting(title, to, html! { h1 { (title) } }, body)
    }

    /// What the server said, in words for everybody where there are some.
    fn said(&self, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            nerofs_api::my::NOT_THERE => w.t(
                "Non c'è, non c'è più, o non è tuo.",
                "It is not there, not there any more, or not yours.",
            ),
            nerofs_api::my::NO_VERSIONS => w.t(
                "Questi file sono in un archivio che non tiene le versioni di prima.",
                "These files are in a storage that keeps no earlier versions.",
            ),
            nerofs_api::my::TOO_MANY => w.t(
                "Per ora basta: ogni ora si possono riportare indietro poche cose, e nella prima ora dopo un riavvio del server nessuna. Niente è andato perso, riprova più tardi.",
                "That is enough for now: only a few things can be brought back in an hour, and none in the first hour after a restart of the server. Nothing is lost, try again later.",
            ),
            nerofs_api::my::BUSY => w.t(
                "Il server ha già molto da fare con le versioni di prima. Riprova tra poco.",
                "The server is busy with earlier versions already. Try again soon.",
            ),
            REFUSED => w.t(
                "La cartella dove stava il file non c'è più, o non puoi più aggiungerci niente. Riporta indietro la cartella intera: aprila com'era allora, il pulsante è in fondo.",
                "The folder of the file is gone, or you may no longer add anything to it. Bring the whole folder back: open it as it was then, the button is at the bottom.",
            ),
            _ => w.t(
                "Il server dice di no. Se non è chiaro perché, mostra queste parole a chi lo gestisce:",
                "The server says no. If it is not clear why, show these words to whoever runs it:",
            ),
        };
        let known = [nerofs_api::my::NOT_THERE, nerofs_api::my::NO_VERSIONS];
        html! {
            p { (ours) }
            // In English, and with the time to wait.
            @if !known.contains(&e.code.as_str()) { p.note lang="en" { (e.message) " " (e.next_step) } }
        }
    }

    /// Why a page cannot be shown.
    #[must_use]
    pub fn refused(&self, e: &ApiError) -> Html {
        let title = self.w.t("Adesso non si può", "Not possible now");
        let body = html! { (self.said(e)) p { a href="/past" { (self.w.t("Torna a tutti i giorni", "Back to all days")) } } };
        self.page(title, html! { h1 { (title) } }, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_play_tricks() {
        assert_eq!(shown("città 1.jpg".as_bytes()), "città 1.jpg");
        assert_eq!(shown(b"a\xff\n"), "a\u{fffd}\u{fffd}");
        // It would be read as `foto-exe.jpg`.
        assert_eq!(
            shown("foto-\u{202e}gpj.exe".as_bytes()),
            "foto-\u{fffd}gpj.exe"
        );
    }
}
