// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages on which a person brings back an old version of their own files: choose a day, find the file, bring
//! it back, see where it is.

use maud::{Html, html};
use nerofs_api::my::{MyDay, MyJob, MyVersion};
use nerofs_api::story::Story;
use nerofs_api::{ApiError, FileKind, JobState};

use crate::model::Time;
use crate::pages::{Files, Me, again, beside, document, encoded, info, leading, sign, top, words};
use crate::story::{Found, Of, Pick, Telling};
use crate::text::Words;
use crate::versions::{Folder, Hit, Hits, Trouble, Way};

/// The code of a recovery that found no folder to put the copy into.
const REFUSED: &str = "refused";
/// Seconds until the first look at a recovery that is running, because most are over in a moment, and between the later
/// ones.
const FIRST: u8 = 1;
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
    /// When it was kept, and how much changed; `None` if it cannot keep anything.
    pub story: Option<Story>,
    /// What was deleted lately; `None` if the server did not say.
    pub gone: Option<Hits>,
}

/// A search and its answer.
#[derive(Debug, Clone, Copy)]
pub struct Search<'a> {
    /// The share.
    pub share: &'a str,
    /// Part of a name; empty for everything that was deleted.
    pub name: &'a str,
    /// What was found; `None` if the name is too short to look for.
    pub hits: Option<&'a Hits>,
    /// The newest day, through which one comes to what is still there.
    pub day: Option<&'a str>,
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

fn more_link(share: &str, name: &str, after: &str) -> String {
    let (share, name) = (encoded(share), encoded(name));
    format!(
        "/past/find?share={share}&name={name}&after={}",
        encoded(after)
    )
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
        html! { nav.way aria-label=(self.w.t("Percorso", "Path")) { ol {
            li { a href="/past" { (self.w.t("Ripristina file", "Restore files")) } }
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
        let title = w.t("Ripristina file", "Restore files");
        let earlier = w.t("Versioni precedenti", "Previous versions");
        let bin = self.files.bin(w, !all.is_empty());
        let how = w.t("Ripristina un file com'era in un dato giorno, senza sostituire quello attuale. In caso di guasto del disco queste versioni vanno perse.", "Restores a file as it was on a given day, without replacing the current one. If the disk fails, these versions are lost.",
        );
        let gone = w.t("Eliminati di recente", "Recently deleted");
        let top = Way::default();
        let body = html! {
            @for (id, kept) in all.iter().enumerate() {
                section {
                    @if all.len() > 1 { h2 { bdi { (shown(kept.share.as_bytes())) } } }
                    (self.asks(&kept.share, "", id))
                }
                section {
                    h2 { (gone) }
                    @match &kept.gone {
                        Some(hits) => { (self.hits(&Search { share: &kept.share, name: "", hits: Some(hits), day: None }, hits)) },
                        None => p.lead { (w.t("Dati non disponibili al momento. Riprova tra un minuto.", "Data not available right now. Try again in a minute.")) },
                    }
                }
            }
            @if let Some(bin) = &bin { (bin) }
            @if all.is_empty() && bin.is_none() { p { (w.t("Le versioni precedenti non sono attive per i tuoi file. Può attivarle un proprietario.", "Previous versions are off for your files. An owner can turn them on.")) } }
            @for (id, kept) in all.iter().enumerate() {
                section {
                    @let heading = html! { h2 { (earlier) @if all.len() > 1 { ": " bdi { (shown(kept.share.as_bytes())) } } } };
                    @match &kept.story {
                        None => {
                            (heading)
                            p.lead { (w.t("Per questi file non vengono conservate versioni precedenti.", "Previous versions of these files are not kept.")) @if bin.is_none() { " " (w.t("Se hai eliminato un file per errore, contatta subito un proprietario.", "If you deleted a file by mistake, contact an owner right away.")) } }
                        },
                        Some(story) if story.moments.is_empty() => { (heading) p.lead { (w.t("Nessuna versione precedente", "No previous versions")) } },
                        Some(story) => {
                            @let telling = self.telling(&kept.share, &top);
                            (beside(heading, info(w, &format!("days-{id}"), earlier, &format!("{how}\n{}", telling.about()))))
                            p.lead { (w.t("Non è un backup.", "This is not a backup.")) }
                            (telling.calendar(story, None))
                        },
                    }
                }
            }
            p { a href="/" { (w.t("Torna allo spazio personale", "Back to personal space")) } }
        };
        self.page(title, html! { h1 { (title) } }, body)
    }

    /// The field for a name.
    fn asks(&self, share: &str, name: &str, id: usize) -> Html {
        let w = self.w;
        let what = w.t("Nome", "Name");
        html! { form.find method="get" action="/past/find" role="search" {
            input type="hidden" name="share" value=(share);
            (beside(html! { label for=(format!("name-{id}")) { (what) } }, info(w, &format!("find-{id}"), what, w.t("Cerca tra i file attuali, quelli eliminati e le versioni precedenti. I file ripristinati tornano nella posizione originale. Se il nome è già in uso viene aggiunta la data, e nessun file viene sostituito.", "Searches current files, deleted files and previous versions. Restored files return to their original location. If the name is already in use the date is added, and no file is replaced."))))
            div.ask {
                input #(format!("name-{id}")) type="search" name="name" value=(name) minlength=(nerofs_api::my::FIND_LEAST) maxlength="200" autocomplete="off";
                button.go type="submit" { (w.t("Cerca", "Search")) }
            }
        } }
    }

    fn hits(&self, s: &Search<'_>, hits: &Hits) -> Html {
        let w = self.w;
        html! {
            @if hits.all.is_empty() {
                p.lead { @if s.name.is_empty() { (w.t("Nessun file", "No files")) } @else if hits.partial { (w.t("Nessun risultato finora", "No results so far")) } @else { (w.t("Nessun risultato", "No results")) } }
            } @else { ol.kept { @for h in &hits.all { (self.hit(s, h)) } } }
            @if hits.partial { p.note { (w.t("Ricerca incompleta. Inserisci un nome più preciso.", "Search incomplete. Enter a more specific name.")) } }
            @if hits.nameless > 0 { p.note { (w.count(hits.nameless)) " " (if hits.nameless == 1 { w.t("file eliminato da poco: visibile qui entro un'ora", "recently deleted file: shown here within an hour") } else { w.t("file eliminati da poco: visibili qui entro un'ora", "recently deleted files: shown here within an hour") }) } }
            @if let Some(next) = &hits.next { p.lead { a href=(more_link(s.share, s.name, next)) { (w.t("Mostra altri", "Show more")) } } }
        }
    }

    fn hit(&self, s: &Search<'_>, h: &Hit) -> Html {
        let w = self.w;
        let name = shown(h.at.name().unwrap_or_default());
        let steps: Vec<String> =
            h.at.folder()
                .steps()
                .iter()
                .filter_map(|s| s.name().map(shown))
                .collect();
        let is_folder = h.kind == FileKind::Folder;
        let facts = [
            is_folder.then(|| w.t("cartella", "folder").to_owned()),
            h.files
                .map(|n| format!("{} {}", w.count(n), w.t("file", "files"))),
            h.size.map(|n| w.size(n)),
        ];
        let facts = facts.into_iter().flatten().collect::<Vec<_>>().join(", ");
        // A day only shows that it was still there: it went at some time after that.
        let when = h.gone_at.map(|at| {
            let how = if h.deleted && is_folder {
                w.t("eliminata", "deleted")
            } else if h.deleted {
                w.t("eliminato", "deleted")
            } else {
                w.t("ultima presenza", "last present")
            };
            format!("{how} {}", w.moment(at, self.now))
        });
        let link = s.day.filter(|_| h.gone_at.is_none()).map(|day| {
            if is_folder {
                folder_link(s.share, day, &h.at)
            } else {
                file_link(s.share, day, &h.at)
            }
        });
        html! { li {
            div {
                strong { bdi { (name) } }
                @if !steps.is_empty() { span { bdi { (steps.join(" / ")) } } }
                span { (facts) @if let Some(when) = &when { @if !facts.is_empty() { ", " } (when) } }
            }
            @if h.gone_at.is_some() {
                form.bring method="post" action="/past/find/recover" {
                    input type="hidden" name="share" value=(s.share);
                    input type="hidden" name="id" value=(h.id);
                    button.go type="submit" aria-label={ (w.t("Ripristina", "Restore")) " " (name) } { (w.t("Ripristina", "Restore")) }
                }
            } @else if let Some(link) = link {
                a href=(link) aria-label={ (w.t("Versioni precedenti", "Previous versions")) ": " (name) } { (w.t("Versioni precedenti", "Previous versions")) }
            } @else { span.quiet { (w.t("Ancora presente", "Still present")) } }
        } }
    }

    /// What a search found.
    #[must_use]
    pub fn found(&self, s: &Search<'_>) -> Html {
        let w = self.w;
        let title = if s.name.is_empty() {
            w.t("Eliminati di recente", "Recently deleted")
        } else {
            w.t("Ripristina file", "Restore files")
        };
        let body = html! {
            section { (self.asks(s.share, s.name, 0)) }
            section { @match s.hits {
                Some(hits) => (self.hits(s, hits)),
                None => p.lead role="status" { (w.t("Inserisci almeno due lettere.", "Enter at least two letters.")) },
            } }
            p { a href="/past" { (w.t("Torna indietro", "Go back")) } }
        };
        self.page(title, html! { h1 { (title) } }, body)
    }

    const fn telling<'t>(&'t self, share: &'t str, at: &'t Way) -> Telling<'t> {
        Telling {
            w: self.w,
            now: self.now,
            of: Of::Share(share),
            at,
        }
    }

    /// The story of a folder: how much changed on each day, and what differs from the moment that is picked.
    #[must_use]
    pub fn story(
        &self,
        share: &str,
        at: &Way,
        story: &Story,
        pick: &Pick,
        found: Found<'_>,
    ) -> Html {
        let w = self.w;
        let telling = self.telling(share, at);
        let title = w.t("Cronologia", "History");
        let names: Vec<Way> = at.steps();
        let last = names.len();
        let step = |at: &Way| self.telling(share, at).link(&Pick::default());
        let head = html! {
            nav.way aria-label=(w.t("Percorso", "Path")) { ol {
                li { a href="/past" { (w.t("Ripristina file", "Restore files")) } }
                li { @if last > 0 { a href=(step(&Way::default())) { (w.t("File", "Files")) } } @else { span aria-current="page" { (w.t("File", "Files")) } } }
                @for (i, way) in names.iter().enumerate() {
                    @let name = shown(way.name().unwrap_or_default());
                    li { @if i + 1 < last { a href=(step(way)) { bdi { (name) } } } @else { span aria-current="page" { bdi { (name) } } } }
                }
            } }
            (beside(html! { h1 { (title) } }, info(w, "story", title, telling.about())))
        };
        let body = html! {
            section {
                @if !story.there_today { p.lead { (w.t("La cartella non esiste più", "The folder no longer exists")) } }
                @if story.moments.is_empty() { p.lead { (w.t("Nessuna versione precedente", "No previous versions")) } }
                @else { (telling.calendar(story, pick.day.as_deref())) }
            }
            (telling.below(pick, found))
        };
        self.page(title, head, body)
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
            p { (w.t("Versione", "Version")) " " (w.between(day.taken_at, day.taken_at, self.now)) ". " a href=(self.telling(share, at).link(&Pick::default())) { (w.t("Cronologia", "History")) } }
        };
        let kind = |k| match k {
            FileKind::Folder => w.t("cartella", "folder"),
            FileKind::Link => w.t("collegamento", "link"),
            FileKind::File | FileKind::Other => "",
        };
        let body = html! {
            @if held.items.is_empty() { p { (w.t("Nessun file di tua proprietà", "No files you own")) } } @else { section {
                table.names {
                    caption.hidden { (title) }
                    thead { tr { th scope="col" { (w.t("Nome", "Name")) } th.n scope="col" { (w.t("Dimensione", "Size")) } th.n scope="col" { (w.t("Modificato", "Modified")) } } }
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
                (w.t("Cartella con molti elementi: ne viene mostrata una parte.", "This folder has many items: only some are shown.")) " "
                @if let Some(next) = &held.next { a href={ (folder_link(share, &day.id, at)) "&after=" (encoded(next)) } { (w.t("Pagina successiva", "Next page")) } }
            } }
            @if !at.is_top() {
                @let label = w.t("Ripristina tutta la cartella", "Restore whole folder");
                (beside(self.bring(share, &day.id, at, label, true), info(w, "folder", label, w.t("Crea una copia della cartella com'era allora, accanto a quella attuale. Occupa spazio come gli altri file.", "Creates a copy of the folder as it was then, beside the current one. It takes up space like any other file."))))
            }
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
        let gone = !all.is_empty() && !all.iter().any(|v| v.current);
        let head = html! {
            (self.steps(share, day, at, true))
            (beside(html! { h1 { bdi { (title) } } }, info(w, "file", w.t("Ripristino", "Restore"), w.t("Le date indicano le versioni conservate. Se esiste già un file con lo stesso nome, la copia ripristinata ha la data nel nome. Nessun file viene sostituito.", "The dates show the versions that are kept. If a file with the same name exists, the restored copy has the date in its name. No file is replaced."))))
            @if gone { p { (w.t("Il file attuale non esiste più, o è diverso da tutte queste versioni.", "The current file no longer exists, or differs from all these versions.")) } }
        };
        let body = html! {
            @if all.is_empty() { p { (w.t("Nessuna versione disponibile di questo file.", "No version of this file is available.")) } } @else { section {
                ol.kept { @for v in all { li {
                    div {
                        strong { (w.t("Versione", "Version")) " " (w.between(v.oldest.taken_at, v.newest.taken_at, self.now)) }
                        span { @match v.kind {
                            FileKind::File => (w.size(u64::try_from(v.size.0).unwrap_or(u64::MAX))),
                            FileKind::Folder => (w.t("cartella", "folder")),
                            FileKind::Link => (w.t("collegamento", "link")),
                            FileKind::Other => (w.t("non ripristinabile", "can't be restored")),
                        } ", " (w.t("modificato", "modified")) " " (w.moment(v.changed_at, self.now)) }
                    }
                    @if v.current { span.quiet { (w.t("Versione attuale", "Current version")) } }
                    @else if v.kind != FileKind::Other { (self.bring(share, &v.newest.id, at, w.t("Ripristina", "Restore"), false)) }
                } } }
            }
            }
        };
        self.page(&title, head, body)
    }

    /// How far a recovery is, and where the copy is. `looked`: whether this page has asked before.
    #[must_use]
    pub fn job(&self, share: &str, job: &MyJob, looked: bool) -> Html {
        let w = self.w;
        let link = format!("{}&again=1", job_link(share, &job.id));
        let mut to = None;
        let (title, body) = match (job.state, &job.result) {
            (JobState::Running, _) => {
                to = Some((if looked { AGAIN } else { FIRST }, link.as_str()));
                (
                    w.t("In corso", "In progress"),
                    html! { p role="status" { (w.t("Una cartella grande può richiedere tempo. L'operazione continua anche se chiudi la pagina.", "A large folder may take a while. The operation continues even if you close the page.")) } },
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
                    w.t("File ripristinato", "File restored"),
                    html! { section {
                        p.state { (sign("good")) span { (w.t("Nome:", "Name:")) " " strong { bdi { (words(&shown(at.name().unwrap_or_default()))) } } } }
                        p.lead { @if names.is_empty() { (w.t("Si trova nella cartella principale dei tuoi file.", "It's in the main folder of your files.")) } @else { (w.t("Si trova nella cartella", "It's in the folder")) " " strong { bdi { (names.join(" / ")) } } "." } }
                        @if r.files + r.folders > 1 { p.lead { (w.count(r.files)) " " (w.t("file,", "files,")) " " (w.size(u64::try_from(r.bytes.0).unwrap_or(u64::MAX))) } }
                        @if r.left_out > 0 { p.note { (w.count(r.left_out)) " " (w.t("elementi non ripristinati: non sono di tua proprietà o non sono file.", "items not restored: you don't own them, or they aren't files.")) } }
                    } },
                )
            }
            (JobState::Failed, _) => {
                let html = job.error.as_ref().map_or_else(
                    || html! { p { (w.t("Riprova. Se il problema persiste, contatta un proprietario.", "Try again. If the problem continues, contact an owner.")) } },
                    |e| self.said(e),
                );
                (w.t("File non ripristinato", "File not restored"), html)
            }
            _ => (
                w.t("Esito sconosciuto", "Unknown result"),
                html! { p { (w.t("Controlla la cartella originale del file: la copia ha lo stesso nome, o la data nel nome. Se non c'è, riprova.", "Check the file's original folder: the copy has the same name, or the date in its name. If it isn't there, try again.")) } },
            ),
        };
        let body = html! { (body) p { a href="/past" { (w.t("Ripristina un altro file", "Restore another file")) } } };
        self.waiting(title, to, html! { h1 { (title) } }, body)
    }

    /// Why there are no differences, in words.
    pub(crate) fn untold(&self, t: &Trouble) -> Html {
        t.said().map_or_else(
            || html! { p.lead { (self.w.t("Conteggio non disponibile.", "Count not available.")) } },
            |e| self.said(e),
        )
    }

    /// What the server said, in words for everybody where there are some.
    fn said(&self, e: &ApiError) -> Html {
        let w = self.w;
        let ours = match e.code.as_str() {
            nerofs_api::my::NOT_THERE => w.t(
                "Elemento inesistente o non di tua proprietà.", "This item doesn't exist or you don't own it.",
            ),
            nerofs_api::my::NO_VERSIONS => w.t(
                "Per questi file non vengono conservate versioni precedenti.", "Previous versions of these files are not kept.",
            ),
            nerofs_api::my::TOO_MANY => w.t(
                "Limite orario di ripristini raggiunto. Nessun dato è andato perso. Riprova più tardi.", "Hourly restore limit reached. No data was lost. Try again later.",
            ),
            nerofs_api::my::TOO_OFTEN => w.t(
                "Troppe ricerche consecutive.", "Too many searches in a row.",
            ),
            nerofs_api::my::BUSY => w.t(
                "Il server è occupato con altre versioni precedenti. Riprova tra poco.", "The server is busy with other previous versions. Try again shortly.",
            ),
            REFUSED => w.t(
                "La cartella originale non esiste più, o non hai l'autorizzazione per aggiungervi file. Ripristina l'intera cartella: aprila nella versione precedente e usa il pulsante in fondo.", "The original folder no longer exists, or you don't have permission to add files to it. Restore the whole folder: open its previous version and use the button at the bottom.",
            ),
            _ => {
                let ours = w.t(
                "Il server ha rifiutato l'operazione. Se il motivo non è chiaro, comunica questo messaggio a un proprietario:", "The server rejected the operation. If the reason isn't clear, give this message to an owner:",
                );
                return html! { p { (ours) } p.note lang="en" { (e.message) " " (e.next_step) } };
            }
        };
        let limits = [nerofs_api::my::TOO_MANY, nerofs_api::my::TOO_OFTEN];
        let when = again(w, e).filter(|_| limits.contains(&e.code.as_str()));
        html! { p { (ours) @if let Some(when) = when { " " (when) } } }
    }

    /// Why a page cannot be shown.
    #[must_use]
    pub fn refused(&self, e: &ApiError) -> Html {
        let title = self
            .w
            .t("Non disponibile al momento", "Not available right now");
        let body = html! { (self.said(e)) p { a href="/past" { (self.w.t("Torna indietro", "Go back")) } } };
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
