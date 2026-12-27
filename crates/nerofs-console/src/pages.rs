// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages. No style and no script stands in the HTML, because the content policy of the page
//! forbids both; positions on a scale are attributes of SVG.

use maud::{DOCTYPE, Html, html};
use nerofs_api::{ApiError, DatasetState};

use crate::aside::Aside;
use crate::auth::People;
use crate::cloth::{self, Spot};
use crate::model::{
    Alert, Dataset, Event, PersonUse, Reason, Role, Room, Severity, Share, Time, View, Way,
};
use crate::names::{self, files, login, network};
use crate::permissions::Place;
use crate::text::{Lang, Words};

const DAY: i64 = 86_400;
/// For a state that only a newer server knows.
const UNKNOWN: &str = "dataset-unknown";
/// The alert after which nobody may restart the server.
const REFUSED: &str = "new-files-refused";
/// The roles that can be given. The one between owner and viewer comes with the first button that changes
/// something in the storage; until then it would be a second name for viewer.
pub const OFFERED: [Role; 3] = [Role::Owner, Role::Viewer, Role::Person];

/// A page of the menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// What needs the owner now.
    Today,
    /// Who uses how much.
    Space,
    /// What is on the network, and for whom.
    Shares,
    /// Backups.
    Copies,
    /// Who may open this page.
    People,
    /// One's own account; not in the menu.
    Me,
}

/// Who is looking.
#[derive(Debug, Clone)]
pub struct Me {
    /// Their name.
    pub name: String,
    /// Their role.
    pub role: Role,
}

/// Where a person finds their files, and those that are gone.
#[derive(Debug, Clone, Copy, Default)]
pub struct Files<'a> {
    /// `smb://host/share`.
    pub address: Option<&'a str>,
    /// For how many days that server keeps what they delete there.
    pub deleted_days: Option<u16>,
    /// Whether they may look at earlier versions.
    pub past: bool,
    /// Whether they come from home or through NeroNet. Files are found only there.
    pub home: bool,
}

impl Files<'_> {
    /// The bin of the SMB server, `NAME-deleted` (`docs/SMB_BRIDGE.md`), where that is known to exist. The name is
    /// the one for the files, which this page does not know. `folded`: behind a line that opens, beside better ways to the same files.
    pub(crate) fn bin(&self, w: &Words, folded: bool) -> Option<Html> {
        let (host, _) = self.address?.strip_prefix("smb://")?.split_once('/')?;
        let days = self.deleted_days?;
        let title = w.t("Cestino", "Bin");
        let how = w.t(
            "Quello che cancelli dall'app File, dal Mac o da Windows resta qui per questi giorni, o meno se il disco si riempie. Ti colleghi come ai tuoi file, con la stessa password, e copi il file dove ti serve.",
            "What you delete in the app Files, on a Mac or on Windows stays here for these days, or less long if the disk fills up. Connect as you do to your files, with the same password, and copy the file to where you need it.",
        );
        let more = info(w, "bin", title, how);
        let kept = html! { p.lead { (days) " " @if days == 1 { (w.t("giorno", "day")) } @else { (w.t("giorni", "days")) } (w.t(", con il tuo nome al posto di NOME:", ", with your name in place of NAME:")) } };
        let address = html! { p { code { (words(&format!("smb://{host}/{}-deleted", w.t("NOME", "NAME")))) } } };
        Some(if folded {
            html! { details { summary { (title) } section { (beside(kept, more)) (address) } } }
        } else {
            html! { section { (beside(html! { h2 { (title) } }, more)) (kept) (address) } }
        })
    }
}

pub(crate) const MARK: Html = Html::from_already_escaped_const(
    r##"<svg class="mark" viewBox="0 0 48 48" aria-hidden="true"><mask id="cut"><rect width="48" height="48" fill="#fff"/><circle cx="24" cy="24" r="9.4"/></mask><path mask="url(#cut)" fill="currentColor" d="M4 45V3h9.4L35 32.6V3h9v42h-9.4L13 15.4V45z"/><circle class="dot" cx="24" cy="24" r="6.6"/></svg>"##,
);

pub(crate) fn document(w: &Words, title: &str, class: &str, body: Html) -> Html {
    leading(w, title, class, None, body)
}

/// The same, for a page that goes on by itself: after so many seconds, to an address.
pub(crate) fn leading(
    w: &Words,
    title: &str,
    class: &str,
    to: Option<(u8, &str)>,
    body: Html,
) -> Html {
    html! {
        (DOCTYPE)
        html lang=(w.code()) data-theme=(w.theme.name()) {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                meta name="color-scheme" content="light dark";
                @if let Some((after, to)) = to { meta http-equiv="refresh" content={ (after) ";url=" (to) }; }
                title { (title) " · " (names::FILES) }
                link rel="icon" href="/assets/icon.svg" type="image/svg+xml";
                link rel="preload" href="/assets/familjen.woff2" as="font" type="font/woff2" crossorigin;
                link rel="stylesheet" href="/assets/console.css";
                script src="/assets/console.js" defer {}
            }
            body class=(class) data-live[matches!(class, "today" | "space" | "shares" | "copies" | "own" | "silent")]
                data-copy-word=(w.t("Copia", "Copy")) data-copied-word=(w.t("Copiato", "Copied")) {
                // First, so that it pushes the page down instead of covering its top.
                p #stale role="status" hidden { (w.t("La console non risponde: quello che vedi può essere vecchio.", "The console does not answer: what you see may be old.")) }
                (body)
            }
        }
    }
}

/// The pages for owners and viewers.
pub(crate) const fn menu<'a>(w: &Words) -> [(Page, &'a str, &'a str); 5] {
    [
        (Page::Today, "/", w.t("Oggi", "Today")),
        (Page::Space, "/space", w.t("Dischi", "Disks")),
        (Page::Shares, "/shares", w.t("Cartelle", "Shares")),
        (Page::Copies, "/copies", w.t("Copie", "Backups")),
        (Page::People, "/people", w.t("Persone", "People")),
    ]
}

pub(crate) fn shell(
    w: &Words,
    me: &Me,
    server: &str,
    active: Page,
    head: Html,
    title: &str,
    body: Html,
) -> Html {
    let class = match active {
        Page::Today => "today",
        Page::Space => "space",
        Page::Shares => "shares",
        Page::Copies => "copies",
        Page::People | Page::Me => "people",
    };
    let body = html! {
        (top(w, me, server, Some(active), &menu(w)))
        main #main { div.head { (head) } div.body { (body) } }
    };
    document(w, title, class, body)
}

pub(crate) fn top(
    w: &Words,
    me: &Me,
    server: &str,
    active: Option<Page>,
    pages: &[(Page, &str, &str)],
) -> Html {
    html! {
        a.skip href="#main" { (w.t("Vai al contenuto", "Skip to content")) }
        header {
            a.word href="/" { (MARK) (names::FILES) }
            @if !pages.is_empty() { nav aria-label=(w.t("Pagine", "Pages")) {
                // Who comes in is for owners; the door behind it checks that again.
                @for (page, href, name) in pages.iter().filter(|p| p.0 != Page::People || me.role == Role::Owner) {
                    a href=(href) aria-current=[(Some(*page) == active).then_some("page")] { (name) }
                }
            } }
            a.me href="/me" title=(server) aria-current=[(active == Some(Page::Me)).then_some("page")] { (me.name) }
        }
    }
}

/// A small "i" that opens a bubble. `about` names it for whoever cannot see it, `id` is its own on the page.
/// The browser opens and closes it without a script; console.js adds the mouse and the keyboard focus.
pub(crate) fn info(w: &Words, id: &str, about: &str, text: &str) -> Html {
    let id = format!("i-{id}");
    html! {
        button.i type="button" popovertarget=(id) aria-describedby=(id) aria-label={ (w.t("Spiegazione:", "Explanation:")) " " (about) } { "i" }
        span.bubble #(id) popover { (text) }
    }
}

/// A value alone. What it is stands in the "i" beside it, and here for whoever cannot see that.
pub(crate) fn value(what: &str, shown: &str) -> Html {
    html! { span.hidden { (what) ": " } (shown) }
}

/// A heading or a line with its "i" beside it.
pub(crate) fn beside(what: Html, i: Html) -> Html {
    html! { div.beside { (what) (i) } }
}

/// The sign for a state: a shape for each, so that nobody has to tell colours apart.
pub(crate) fn sign(kind: &str) -> Html {
    let inside = match kind {
        "good" => {
            r#"<circle cx="12" cy="12" r="8.5"/><circle class="in" cx="12" cy="12" r="3.5"/>"#
        }
        "warning" => {
            r#"<path d="M12 3.2 21.5 20h-19z"/><path class="line" d="M12 10v4.6M12 17v.6"/>"#
        }
        "urgent" => {
            r#"<path class="full" d="M8 2.5h8L21.5 8v8L16 21.5H8L2.5 16V8z"/><path class="line" d="M12 7v6M12 16.2v.6"/>"#
        }
        _ => r#"<circle class="dash" cx="12" cy="12" r="8.5"/>"#,
    };
    html! { svg class={ "sign " (kind) } viewBox="0 0 24 24" aria-hidden="true" { (Html::from_already_escaped_const(inside)) } }
}

/// What to type on the server, and what for. It stands apart, so that the sentences before it are for everybody.
fn typed<'w>(w: &'w Words, a: &Alert) -> Vec<(&'w str, &'static str)> {
    let why = |command| (w.t("Il motivo:", "The reason:"), command);
    match a.code.as_str() {
        "disk-low" | "disk-full" => vec![(
            w.t(
                "Quale disco è, e quanto è pieno:",
                "Which disk it is, and how full:",
            ),
            "df -h",
        )],
        "backup-late" | "backup-incomplete" => vec![why("journalctl -u nerofs-backup")],
        "damage-found" | "repair-stopped" => vec![
            (
                w.t("Che cosa è rovinato:", "What is damaged:"),
                "sudo nerofs scrub status",
            ),
            (
                w.t("Gli errori del disco:", "The errors of the disk:"),
                "sudo dmesg",
            ),
        ],
        "check-late" => vec![(
            w.t("A che punto è:", "How far it is:"),
            "sudo nerofs scrub status",
        )],
        "store-unreachable" => vec![why("journalctl -u nerofs")],
        "audit-damaged" => vec![(
            w.t("Che cosa manca:", "What is missing:"),
            "sudo nerofs audit verify",
        )],
        "audit-crowded" => vec![(w.t("Chi lo fa:", "Who does it:"), "sudo nerofs audit list")],
        "snapshots-stopped" | "audit-broken" | "audit-stops-changes" | UNKNOWN => vec![(
            w.t("Il motivo e cosa fare:", "The reason and what to do:"),
            "sudo nerofs status",
        )],
        "dataset-read-only" => vec![
            why("journalctl -u nerofs"),
            (
                w.t("Dopo aver tolto la causa:", "Once the cause is gone:"),
                "sudo systemctl restart nerofs",
            ),
        ],
        "disk-hangs" => vec![(
            w.t("Gli errori del disco:", "The errors of the disk:"),
            "sudo dmesg",
        )],
        "disk-errors" => vec![
            (
                w.t("Gli errori del disco:", "The errors of the disk:"),
                "sudo dmesg",
            ),
            (
                w.t("La salute del disco:", "The health of the disk:"),
                "sudo smartctl -a /dev/DISK",
            ),
        ],
        _ => Vec::new(),
    }
}

/// What an alert means and what to do: title, meaning, next step.
fn explain(w: &Words, a: &Alert, d: &Dataset) -> (String, String, String) {
    let texts = |t: (&str, &str), m: (&str, &str), n: (&str, &str)| {
        (
            w.t(t.0, t.1).to_owned(),
            w.t(m.0, m.1).to_owned(),
            w.t(n.0, n.1).to_owned(),
        )
    };
    match a.code.as_str() {
        "disk-low" => {
            let low = low(w, d);
            let left: String = low
                .iter()
                .map(|(_, name, r)| {
                    let size = w.size(r.free);
                    match w.lang {
                        Lang::It => format!("Per {name} restano {size}. "),
                        Lang::En => format!("Left for {name}: {size}. "),
                    }
                })
                .collect();
            let files = low.iter().any(|(files, ..)| *files);
            let when = full_day(d)
                .filter(|_| files)
                .map_or_else(String::new, |at| {
                    format!(
                        "{} {}. ",
                        w.t(
                            "Di questo passo è pieno verso il",
                            "At this pace it is full around"
                        ),
                        w.day(at, a.since)
                    )
                });
            let next = if files {
                w.t(
                    "Cancella dalle cartelle quello che non serve, o metti un disco più grande.",
                    "Remove files nobody needs, or put in a larger disk.",
                )
            } else {
                w.t(
                    concat!("Ingrandisci quel disco, o togli altro che ci sta sopra. Mai a mano dentro le cartelle di ", files!(), "."),
                    concat!("Enlarge that disk, or remove other things on it. Never by hand inside the directories of ", files!(), "."),
                )
            };
            (
                w.t("Un disco si sta riempiendo", "A disk is filling up")
                    .to_owned(),
                format!("{left}{when}").trim_end().to_owned(),
                format!("{next}{}", held(w, d).0),
            )
        }
        "disk-full" => {
            let (title, message, next) = texts(
                ("Un disco è pieno", "A disk is full"),
                (
                    "I file nuovi vengono rifiutati, o lo saranno tra poco.",
                    "New files are refused, or will be soon.",
                ),
                (
                    concat!(
                        "Togli dalle cartelle condivise quello che non serve, oppure ingrandisci il disco. Mai a mano dentro le cartelle di ",
                        files!(),
                        "."
                    ),
                    concat!(
                        "Delete what nobody needs through the shares, or enlarge the disk. Never by hand inside the directories of ",
                        files!(),
                        "."
                    ),
                ),
            );
            (title, message, format!("{next}{}", held(w, d).0))
        }
        "backup-late" => {
            let (title, _, next) = texts(
                ("La copia di sicurezza è in ritardo", "The backup is late"),
                ("", ""),
                (
                    "Controlla che il disco delle copie sia collegato e acceso. Non cancellare le copie che hai.",
                    "Check that the backup disk is connected and switched on. Do not delete the backups you have.",
                ),
            );
            let last = d.backup.proven.map_or_else(
                || {
                    w.t(
                        "Non c'è nessuna copia controllata. ",
                        "There is no proven backup. ",
                    )
                    .to_owned()
                },
                |at| {
                    format!(
                        "{} {}. ",
                        w.t("Ultima copia controllata:", "Last proven backup:"),
                        w.day(at, a.since)
                    )
                },
            );
            let then = w.t(
                "Se il disco si rompe oggi, perdi quello che è arrivato dopo.",
                "If the disk breaks today, what came later is lost.",
            );
            (title, format!("{last}{then}"), next)
        }
        "backup-incomplete" => texts(
            (
                "L'ultima copia non comprende questi dati",
                "The last backup does not hold this data",
            ),
            (
                "Gli altri dati sono stati copiati.",
                "The other data was saved.",
            ),
            (
                "Non cancellare le copie più vecchie: possono essere le uniche con questi dati.",
                "Do not delete the older backups: they may be the only ones that hold it.",
            ),
        ),
        "backup-unknown" => texts(
            (
                "Non risulta nessuna copia di sicurezza",
                "No backup is known",
            ),
            (
                "Se non ne hai fatta una tu altrove, un disco rotto porta via tutto.",
                "Unless you made one elsewhere, a broken disk takes everything with it.",
            ),
            (
                "Accendi la copia di ogni notte: è nella guida, capitolo 6.",
                "Turn on the nightly backup: guide, section 6.",
            ),
        ),
        "snapshots-stopped" => texts(
            (
                "Le versioni di prima dei file si sono fermate",
                "Earlier versions of files have stopped",
            ),
            (
                concat!(
                    files!(),
                    " non ne salva più di nuove, o non toglie più le vecchie."
                ),
                concat!(
                    files!(),
                    " no longer keeps new ones, or no longer removes the old ones."
                ),
            ),
            (
                "Fino ad allora un file cambiato o cancellato per sbaglio può non avere una versione di prima.",
                "Until then a file that is changed or deleted by mistake may have no earlier version.",
            ),
        ),
        "key-copy-failed" => texts(
            ("Le chiavi non hanno una copia", "The keys have no copy"),
            (
                "Questi dati sono cifrati. Senza la copia delle chiavi non si fanno nuove copie di sicurezza.",
                "This data is encrypted. Without a copy of its keys no new backup is made.",
            ),
            (
                "Collega il disco delle chiavi e riavvia il server. Il motivo: sudo nerofs status",
                "Connect the disk for the keys and restart the server. The reason: sudo nerofs status",
            ),
        ),
        "disk-worn" => texts(
            ("Un disco potrebbe rompersi presto", "A disk may fail soon"),
            (
                "Funziona ancora tutto, ma il disco stesso conta errori o dice che sta cedendo.",
                "Everything still works, but the disk itself counts errors or says that it is failing.",
            ),
            (
                "Controlla di avere una copia provata e prepara un disco nuovo. Quale disco: sudo nerofs-disks",
                "Check that you have a proven backup and plan a new disk. Which disk it is: sudo nerofs-disks",
            ),
        ),
        "damage-found" => texts(
            (
                "Una parte dei dati si è rovinata",
                "A part of the data is damaged",
            ),
            (
                "Il controllo ha trovato dati che sul disco non sono più come erano stati scritti.",
                "The check found data that is no longer on the disk as it was written.",
            ),
            (
                "Non cancellare copie di sicurezza vecchie: possono avere l'ultima versione buona. Poi controlla il disco: guida, capitolo 5.10.",
                "Do not delete older backups: they may hold the last good version. Then look at the disk: guide, section 5.10.",
            ),
        ),
        "repair-stopped" => texts(
            (
                "Troppi dati rovinati insieme",
                "Too much is damaged at once",
            ),
            (
                concat!(
                    files!(),
                    " ha smesso di riparare da solo. Di solito è il disco, il cavo o la memoria, non i singoli file."
                ),
                concat!(
                    files!(),
                    " has stopped repairing by itself. This is usually the disk, its cable or the memory, not single files."
                ),
            ),
            (
                "Controlla di avere una copia provata, tieni anche le più vecchie, e cerca prima la causa.",
                "Check that you have a proven backup, keep the older ones too, and find the cause first.",
            ),
        ),
        "check-late" => texts(
            (
                "I dati non vengono controllati da troppo",
                "The data has not been checked for too long",
            ),
            (
                "Un dato che si rovina sul disco passerebbe inosservato.",
                "Data that goes bad on the disk would not be noticed.",
            ),
            (
                "Il controllo va avanti da solo mentre il server è acceso. Se lo spegni spesso, lascialo acceso qualche giorno.",
                "The check goes on by itself while the server runs. If you often switch it off, let it run for some days.",
            ),
        ),
        "damage-repaired" => texts(
            (
                "Un dato rovinato è stato riparato",
                "Damaged data was repaired",
            ),
            ("Non si è perso niente.", "Nothing is lost."),
            (
                "Se succede ancora, controlla il disco. Questo avviso sparisce dopo 30 giorni.",
                "If it happens again, look at the disk. This notice goes away after 30 days.",
            ),
        ),
        "store-unreachable" => texts(
            ("La copia su S3 è ferma", "The copy on S3 stands still"),
            (
                "Da un'ora il servizio S3 non risponde, o rifiuta. Quello che è nuovo resta solo su questo server.",
                "The S3 store has not answered for an hour, or refuses. What is new is only on this server.",
            ),
            (
                concat!(
                    "Controlla la connessione a internet e le chiavi di accesso. ",
                    files!(),
                    " riprova da solo."
                ),
                concat!(
                    "Check the internet connection and the access keys. ",
                    files!(),
                    " tries again by itself."
                ),
            ),
        ),
        "audit-broken" => texts(
            (
                "Non si può scrivere il registro",
                "The record cannot be written",
            ),
            (
                "I file funzionano come sempre. Chi li cambia adesso potrebbe non comparire nel registro.",
                "Files work as usual. Who changes them now may be missing in the record.",
            ),
            (
                concat!(
                    "Controlla lo spazio sul disco di sistema del server. ",
                    files!(),
                    " riprova da solo."
                ),
                concat!(
                    "Check the free space on the system disk of the server. ",
                    files!(),
                    " tries again by itself."
                ),
            ),
        ),
        "audit-stops-changes" => texts(
            (
                "Si legge ma non si scrive: manca il registro",
                "Reading works, writing waits for the record",
            ),
            (
                "Hai chiesto che niente cambi senza finire nel registro, e il registro non si può scrivere.",
                "You asked that nothing changes without being recorded, and the record cannot be written.",
            ),
            (
                concat!(
                    "Controlla lo spazio sul disco di sistema del server. ",
                    files!(),
                    " riprova da solo."
                ),
                concat!(
                    "Check the free space on the system disk of the server. ",
                    files!(),
                    " tries again by itself."
                ),
            ),
        ),
        "audit-damaged" => texts(
            (
                "Una parte del registro è rovinata",
                "A part of the record is damaged",
            ),
            (
                concat!(
                    "I file non c'entrano, e ",
                    files!(),
                    " continua a registrare."
                ),
                concat!(
                    "Your files are not affected, and ",
                    files!(),
                    " goes on recording."
                ),
            ),
            (
                "Può essere un disco che si guasta, o qualcuno che ha toccato il registro.",
                "It can be a disk that is failing, or somebody who changed the record.",
            ),
        ),
        "audit-crowded" => texts(
            (
                "Oggi è stato cancellato o sostituito moltissimo",
                "Very much was deleted or replaced today",
            ),
            (
                "Sono tanti file che il registro ne conta una parte senza elencarla.",
                "So many files that the record counts a part of them without listing it.",
            ),
            (
                "Se non lo sta facendo nessuno di voi, ferma quel dispositivo. Quello che c'era prima è nelle versioni vecchie, se le hai attivate.",
                "If none of you is doing this, stop that device. What was there before is in the earlier versions, if you keep them.",
            ),
        ),
        "audit-short" => texts(
            (
                "Il registro tiene meno giorni di quelli chiesti",
                "The record keeps fewer days than asked for",
            ),
            (
                "È pieno: le parti più vecchie se ne vanno prima.",
                "It is full: the oldest parts go sooner.",
            ),
            (
                "Dagli più spazio, o chiedi meno giorni: è nella configurazione del server, tabella [audit].",
                "Give it more room, or ask for fewer days: server configuration, table [audit].",
            ),
        ),
        "dataset-closed" => texts(
            ("Questi dati non si sono aperti", "This data did not open"),
            (
                "I dispositivi aspettano e tengono quello che non hanno ancora scritto.",
                "Clients wait and keep what they have not written yet.",
            ),
            (
                "Per ora non cambiare niente nelle sue cartelle. Cosa fare è nella guida, capitolo 5.6.",
                "Change nothing in its directories yet. What to do is in the guide, section 5.6.",
            ),
        ),
        UNKNOWN => texts(
            (
                "Questa pagina non conosce lo stato di questi dati",
                "This page does not know the state of this data",
            ),
            (
                "Il server è più nuovo della pagina.",
                "The server is newer than the page.",
            ),
            ("Aggiorna anche la console.", "Update the console too."),
        ),
        "dataset-newer-format" => texts(
            (
                concat!("L'ha scritto un ", files!(), " più nuovo"),
                concat!("A newer ", files!(), " wrote this data"),
            ),
            (
                "Questa versione sa solo leggerlo: non si salva niente di nuovo.",
                "This version can only read it: nothing new is saved.",
            ),
            (
                "Installa di nuovo la versione più nuova e riavvia il server.",
                "Install the newer version again and restart the server.",
            ),
        ),
        "new-files-refused" => texts(
            ("I file nuovi vengono rifiutati", "New files are refused"),
            (
                concat!(
                    "Nella cartella dei dati ci sono file che ",
                    files!(),
                    " non conosce."
                ),
                concat!(
                    "The data directory holds files that ",
                    files!(),
                    " does not know."
                ),
            ),
            (
                "Copia su un altro computer, dalla cartella condivisa, quello che c'è di nuovo. Fino ad allora non riavviare il server e ferma la copia di ogni notte: sudo systemctl disable --now nerofs-backup.timer. Poi segui la guida, capitolo 5.6.",
                "Copy what is new to another computer, through the share. Until then do not restart the server, and stop the nightly backup: sudo systemctl disable --now nerofs-backup.timer. Then follow the guide, section 5.6.",
            ),
        ),
        "dataset-read-only" => texts(
            (
                "Si legge ma non si scrive",
                "Reading works, writing does not",
            ),
            (
                concat!(
                    "Un disco o un controllo è fallito, e ",
                    files!(),
                    " si è fermato prima di fare danni."
                ),
                concat!(
                    "A disk or a check failed, and ",
                    files!(),
                    " stopped before doing harm."
                ),
            ),
            (
                concat!(
                    "I file si possono ancora aprire e copiare altrove. Riavvia ",
                    files!(),
                    " solo dopo aver trovato e tolto la causa."
                ),
                concat!(
                    "Files can still be opened and copied elsewhere. Restart ",
                    files!(),
                    " only once the cause is found and gone."
                ),
            ),
        ),
        "disk-hangs" => texts(
            ("Un disco non risponde", "A disk does not answer"),
            (
                "Le scritture sono ferme da almeno due minuti.",
                "Writes have been stuck for at least two minutes.",
            ),
            (
                "Controlla il disco e i suoi cavi, e che ci sia una copia recente.",
                "Look at the disk and its cables, and check that there is a recent backup.",
            ),
        ),
        "disk-errors" => texts(
            ("Un disco dà errori di lettura", "A disk has read errors"),
            (
                "Alcuni file potrebbero non aprirsi.",
                "Some files may not open.",
            ),
            (
                "Controlla che ci sia una copia recente, poi guarda il disco e i suoi cavi.",
                "Check that there is a recent backup, then look at the disk and its cables.",
            ),
        ),
        _ => (a.message.clone(), String::new(), a.next_step.clone()),
    }
}

fn journal(w: &Words) -> &str {
    w.t("il diario delle modifiche", "the journal of changes")
}

/// Why room does not come back when files are deleted, if snapshots hold them: a sentence for everybody, and what
/// to do about it for whoever uses the terminal.
fn held(w: &Words, d: &Dataset) -> (String, String) {
    // They hold files and names, nothing of the journal.
    let low = low(w, d);
    if d.snapshots == 0 || (!low.is_empty() && low.iter().all(|l| l.1 == journal(w))) {
        return (String::new(), String::new());
    }
    if !d.collects {
        let text = format!(
            " {}",
            w.t(
                "Finché nella configurazione del server c'è gc_interval_secs = 0, cancellare file o istantanee non libera spazio per i file. Se l'hai messo dopo aver ripristinato un backup, controlla prima che i tuoi file ci siano tutti.",
                "As long as gc_interval_secs = 0 in the server's configuration, deleting files or snapshots frees no room for files. If you set that after restoring a backup, first check that your files are all there."
            )
        );
        return (text, String::new());
    }
    let short = format!(
        " {} {}.",
        w.t(
            "Quello che togli libera spazio solo quando nessuna istantanea lo tiene più. Istantanee presenti:",
            "What you delete frees its room only when no snapshot holds it any more. Snapshots now:"
        ),
        d.snapshots,
    );
    let long = format!(
        "{} sudo nerofs snapshot list {}",
        w.t(
            "Cancellando i più vecchi lo spazio torna, di solito in un'ora o due, ma le versioni di prima che solo loro tengono sono perse per sempre. Per vederli:",
            "Deleting the oldest makes room, usually in an hour or two, but the earlier versions that only they hold are lost for good. To see them:"
        ),
        d.name
    );
    (short, long)
}

/// The disks of a dataset that are nearly full: whether it is that of the files, what is on it, its room.
fn low<'w>(w: &'w Words, d: &Dataset) -> Vec<(bool, &'w str, Room)> {
    [
        (true, w.t("i file", "files"), d.data),
        (false, journal(w), d.journal),
        (
            false,
            w.t("il catalogo dei nomi", "the catalogue of names"),
            d.metadata,
        ),
    ]
    .into_iter()
    .filter_map(|(files, name, room)| Some((files, name, room?)))
    .filter(|(.., r)| r.free < r.low_at())
    .collect()
}

/// Bytes that the used space grows by each day, from the last 30 days, by least squares.
fn pace(history: &[(Time, u64)]) -> Option<f64> {
    let from = history.last()?.0 - 30 * DAY;
    let recent: Vec<_> = history.iter().filter(|p| p.0 >= from).collect();
    if recent.len() < 14 {
        return None;
    }
    #[allow(clippy::cast_precision_loss, reason = "an estimate for a chart")]
    let points: Vec<(f64, f64)> = recent
        .iter()
        .map(|p| ((p.0 - from) as f64 / DAY as f64, p.1 as f64))
        .collect();
    #[allow(clippy::cast_precision_loss, reason = "a few dozen points")]
    let n = points.len() as f64;
    let (mx, my) = (
        points.iter().map(|p| p.0).sum::<f64>() / n,
        points.iter().map(|p| p.1).sum::<f64>() / n,
    );
    let var: f64 = points.iter().map(|p| (p.0 - mx).powi(2)).sum();
    (var > 0.0).then(|| points.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum::<f64>() / var)
}

/// When the disk of the files is full at this pace; `None` if it does not grow or takes over two years.
fn full_day(d: &Dataset) -> Option<Time> {
    let (room, daily, last) = (d.data?, pace(&d.history)?, d.history.last()?.0);
    #[allow(clippy::cast_precision_loss, reason = "an estimate in days")]
    let days = room.free as f64 / daily;
    #[allow(clippy::cast_possible_truncation, reason = "checked to be small")]
    (daily > 0.0 && days < 730.0).then(|| last + (days as i64) * DAY)
}

/// What a dataset that does not work is called if no alert says it: nobody may be looking for alerts.
fn broken(d: &Dataset) -> Option<&'static str> {
    let newer = d.problems.iter().any(|p| p.code == "read_only_format");
    let codes: &[&'static str] = match d.state {
        DatasetState::ReadOnly if newer => &["dataset-newer-format", "dataset-read-only"],
        DatasetState::NotOpen | DatasetState::Closed => &["dataset-closed"],
        DatasetState::ReadOnly => &["dataset-read-only", "dataset-newer-format"],
        DatasetState::Unknown => &[UNKNOWN],
        DatasetState::Writable => &[],
    };
    let told = d.alerts.iter().any(|a| codes.contains(&a.code.as_str()));
    codes.first().copied().filter(|_| !told)
}

fn worst(v: &View) -> Vec<(&Dataset, &Alert)> {
    let mut all: Vec<_> = v
        .datasets
        .iter()
        .flat_map(|d| d.alerts.iter().map(move |a| (d, a)))
        .collect();
    all.sort_by_key(|(_, a)| (a.severity, a.since));
    all
}

fn looked(w: &Words, v: &View) -> Html {
    let started = v.started_at.map(|at| {
        let text = w.t(
            concat!(files!(), " è partito l'ultima volta:"),
            concat!(files!(), " last started:"),
        );
        format!("{text} {}.", w.moment(at, v.now))
    });
    match v.alerts_checked_at {
        Some(at) if v.now - at < 120 => {
            let what = w.t("Ultimo controllo del server", "Last check by the server");
            let more = started.map_or_else(String::new, |s| format!("\n{s}"));
            beside(
                html! { p { (w.t("Controllato", "Checked")) " " time datetime=(Words::iso(at)) { (w.clock(at)) } } },
                info(w, "looked", what, &format!("{what}.{more}")),
            )
        }
        _ => html! {
            p { strong { (w.t("Il server non sta controllando: qui può mancare un avviso.", "The server is not checking: an alert may be missing here.")) } }
            @if let Some(started) = started { p { (started) } }
        },
    }
}

/// What the first page asks for: the alerts of the server, and what it does not say by itself. A dataset
/// without a proven backup or one that does not work is never passed over in silence.
pub(crate) fn to_do(v: &View) -> Vec<(&Dataset, Alert)> {
    let mut all: Vec<(&Dataset, Alert)> =
        worst(v).into_iter().map(|(d, a)| (d, a.clone())).collect();
    // For the server a notice; for a page that says "nothing to do" it is something to do.
    for (_, a) in all.iter_mut().filter(|(_, a)| a.code == "backup-unknown") {
        a.severity = Severity::Warning;
    }
    let ours = |code: &str, severity| Alert {
        code: code.to_owned(),
        severity,
        since: v.now,
        message: String::new(),
        next_step: String::new(),
    };
    for d in &v.datasets {
        if let Some(code) = broken(d) {
            all.push((d, ours(code, Severity::Urgent)));
        }
        if d.backup.proven.is_none() && !d.alerts.iter().any(|a| a.code.starts_with("backup-")) {
            all.push((d, ours("backup-unknown", Severity::Warning)));
        }
    }
    all.sort_by_key(|(_, a)| a.severity);
    all
}

/// A button that puts an alert aside or takes it back.
fn alert_button(w: &Words, to: &str, d: &Dataset, a: &Alert, about: &str) -> Html {
    let label = if to == "/alert/back" {
        w.t("Riprendi", "Take back")
    } else {
        w.t("Metti da parte", "Put aside")
    };
    let of = w.t("Avviso", "Alert");
    html! { form.aside method="post" action=(to) {
        input type="hidden" name="dataset" value=(d.name);
        input type="hidden" name="code" value=(a.code);
        button type="submit" aria-label={ (label) ". " (of) ": " (about) } { (label) }
    } }
}

/// The datasets that open no more after a restart. The restart is one for all, so every advice begins with
/// saving what is new in them, as the server says it too (`keep_from_restart`).
fn save_first(w: &Words, v: &View) -> Option<String> {
    let refuses = |d: &&Dataset| d.alerts.iter().any(|a| a.code == REFUSED);
    let names: Vec<_> = v
        .datasets
        .iter()
        .filter(refuses)
        .map(|d| &*d.name)
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "{} {}: {}",
            w.t(
                "Prima salva quello che c'è di nuovo in",
                "First save what is new in"
            ),
            names.join(", "),
            w.t(
                "dopo un riavvio resta chiuso, anche dopo quello della copia di ogni notte.",
                "it stays closed after a restart, also after the one by the nightly backup.",
            )
        )
    })
}

/// The first page: what to do, and the cloth of each dataset. The numbers stand on both.
#[must_use]
pub fn today(w: &Words, me: &Me, v: &View, aside: &[Aside], home: bool) -> Html {
    let waits = |d: &Dataset, a: &Alert| aside.iter().find(|x| x.holds(d, a, v.now));
    let (waiting, list): (Vec<_>, Vec<_>) = to_do(v)
        .into_iter()
        .partition(|(d, a)| waits(d, a).is_some());
    let may = home && me.role == Role::Owner;
    let count = list
        .iter()
        .filter(|(_, a)| a.severity != Severity::Notice)
        .count();
    let first = save_first(w, v);
    let looks = v.alerts_checked_at.is_some_and(|at| v.now - at < 120);
    let one = match list.first() {
        Some((d, _)) if v.datasets.len() > 1 && list.iter().all(|x| x.0.name == d.name) => {
            match w.lang {
                Lang::It => format!(" in «{}»", d.name),
                Lang::En => format!(" in “{}”", d.name),
            }
        }
        _ => String::new(),
    };
    let title = match count {
        // Nothing heard is not the same as nothing wrong.
        0 if !looks => w.t("Stato sconosciuto", "State unknown").to_owned(),
        // What waits is still there.
        0 if !waiting.is_empty() => w.t("Niente di nuovo", "Nothing new").to_owned(),
        0 => w.t("Niente da sistemare", "Nothing to do").to_owned(),
        1 => format!("{}{one}", w.t("Una cosa da sistemare", "One thing to do")),
        2 => format!("{}{one}", w.t("Due cose da sistemare", "Two things to do")),
        n => format!("{n} {}{one}", w.t("cose da sistemare", "things to do")),
    };
    let head = html! {
        h1 { (title) }
        @if !list.is_empty() {
            ol.todo {
                @for (i, (d, a)) in list.iter().enumerate() {
                    @let (title, meaning, next) = explain(w, a, d);
                    li {
                        span.number { (i + 1) }
                        div {
                            @let heading = html! { h2 { @if a.severity == Severity::Urgent { strong { (w.t("Subito:", "At once:")) } " " } (title) } };
                            @if a.code == "disk-low" { (beside(heading, info(w, &format!("low-{i}"), &title, w.t(concat!("Quando il disco è pieno ", files!(), " rifiuta i file nuovi e tiene quelli che ci sono. La pagina Dischi dice chi ne usa di più."), concat!("On a full disk ", files!(), " refuses new files and keeps those it has. The page Disks says who uses most."))))) } @else { (heading) }
                            @if one.is_empty() && v.datasets.len() > 1 { p.where { (d.name) } }
                            @if a.code != REFUSED && let Some(first) = &first { p { strong { (first) } } }
                            p { (meaning) @if !meaning.is_empty() { " " } (next) }
                            (terminal(w, &typed(w, a), if a.code.starts_with("disk-") { held(w, d).1 } else { String::new() }))
                            @if a.code.starts_with("dataset-") { @for p in &d.problems { p.where { (w.t("Il server dice:", "The server says:")) " " span lang="en" { (p.message) ". " (p.next_step) } } } }
                            @if may && crate::aside::can_wait(a) { (beside(alert_button(w, "/alert/aside", d, a, &title), info(w, &format!("wait-{i}"), &title, &format!("{} {} {}", w.t("Per", "For"), crate::aside::days(&a.code), w.t("giorni al massimo. Torna prima se peggiora.", "days at most. It comes back sooner if it gets worse."))))) }
                        }
                    }
                }
            }
        }
        @if !waiting.is_empty() { section.apart {
            @let title = w.t("Da parte", "Put aside");
            (beside(html! { h2 { (title) } }, info(w, "aside", title, w.t("Un avviso messo da parte torna da solo alla data scritta, o prima se peggiora. Quelli sui dischi rotti e sui dati rovinati non si possono mettere da parte.", "An alert that is put aside comes back by itself on the day that is written, or before if it gets worse. Those about broken disks and damaged data cannot be put aside."))))
            ul.kept { @for (d, a) in &waiting { @if let Some(x) = waits(d, a) {
                @let name = explain(w, a, d).0;
                li {
                    div {
                        strong { (name) }
                        @if v.datasets.len() > 1 { span { (d.name) } }
                        span { (w.until(x.until, v.now)) ", " (w.t("da", "by")) " " (x.by) }
                    }
                    @if may { (alert_button(w, "/alert/back", d, a, &name)) }
                }
            } } }
        } }
        div.looked { (looked(w, v)) }
    };
    let colours = cloth::colours(v);
    let body = html! {
        @for (id, d) in v.datasets.iter().enumerate() {
            @let marks: Vec<_> = list.iter().enumerate().filter(|(_, (of, _))| of.name == d.name).filter_map(|(i, (_, a))| Some((i + 1, spot(w, d, a)?))).collect();
            section.dataset {
                div.top { h2 { (d.name) } p { (state(w, v, d)) } }
                (cloth::cloth(w, v, d, id, &colours, &marks))
            }
        }
        @if !v.datasets.is_empty() {
            @let how = w.t("Spazio degli ultimi 30 giorni", "Space of the last 30 days");
            (beside(html! { p.key { (how) } }, info(w, "cloth", how, w.t("Ogni colore è lo spazio di una persona negli ultimi 30 giorni. Dove i fili sono sciolti, quella notte non risulta una copia.", "Each colour is the space of one person over the last 30 days. Where the threads hang loose, no backup is known of that night."))))
        }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Today,
        head,
        w.t("Oggi", "Today"),
        body,
    )
}

/// What is typed, broken between words and not inside them: a word with a hyphen or a slash in it moves to the
/// next line whole, and only one that is longer than the line is broken, a path or a list after its `/` or `,`.
pub(crate) fn words(text: &str) -> Html {
    const AFTER: [char; 3] = ['/', '\\', ','];
    html! { @for chunk in text.split_inclusive([' ', '\n']) {
        @let word = chunk.trim_end_matches([' ', '\n']);
        @if word.contains('-') || word.contains(AFTER) {
            span.w { @for (i, part) in word.split_inclusive(AFTER).enumerate() { @if i > 0 { wbr; } (part) } }
        } @else { (word) }
        (chunk.get(word.len()..).unwrap_or_default())
    } }
}

/// A command to type, which console.js offers to copy. Never for a password or another secret.
pub(crate) fn command(text: &str) -> Html {
    html! { code data-copy { (words(text)) } }
}

/// Commands, folded away: whoever does not use a terminal loses nothing.
fn terminal(w: &Words, commands: &[(&str, &str)], more: String) -> Html {
    html! { @if !commands.is_empty() {
        details { summary { (w.t("Dal terminale del server", "From the terminal of the server")) }
            @for (what, typed) in commands { p { (what) " " (command(typed)) } }
            @if !more.is_empty() { p { (more) } }
        }
    } }
}

/// Where the number of an alert stands on the cloth, if it is about something that is drawn there.
fn spot(w: &Words, d: &Dataset, a: &Alert) -> Option<Spot> {
    match a.code.as_str() {
        "disk-low" | "disk-full" => low(w, d)
            .iter()
            .any(|(files, ..)| *files)
            .then_some(Spot::Room),
        "backup-late" | "backup-incomplete" | "backup-unknown" => Some(Spot::Backup),
        _ => None,
    }
}

/// One line about a dataset.
fn state(w: &Words, v: &View, d: &Dataset) -> String {
    let room = d
        .data
        .map(|r| format!("{} {}", w.size(r.free), w.t("liberi", "free")));
    let works = match d.state {
        DatasetState::NotOpen | DatasetState::Closed => {
            Some(w.t("non si è aperto", "did not open").to_owned())
        }
        DatasetState::ReadOnly => Some(w.t("si legge soltanto", "read only").to_owned()),
        DatasetState::Unknown => Some(w.t("stato sconosciuto", "state not known").to_owned()),
        _ => None,
    };
    let copy = d
        .backup
        .proven
        .map(|at| format!("{} {}", w.t("copia", "backup"), w.moment(at, v.now)));
    [works, room, copy]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
}

fn percent(part: u64, whole: u64) -> f64 {
    #[allow(clippy::cast_precision_loss, reason = "a position on a scale")]
    let p = if whole == 0 {
        0.0
    } else {
        part as f64 * 100.0 / whole as f64
    };
    p.clamp(0.0, 100.0)
}

fn at(p: f64) -> String {
    format!("{p:.2}%")
}

/// Who uses how much, for each dataset.
#[must_use]
pub fn space(w: &Words, me: &Me, v: &View) -> Html {
    // No sum over the datasets: two of them can be on the same disk, and share its room.
    let head = html! {
        @if let [d] = v.datasets.as_slice() {
            @match d.data {
                Some(r) => {
                    h1 { (w.size(r.free)) " " (w.t("liberi", "free")) }
                    p { (w.t("di", "of")) " " (w.size(r.total)) }
                }
                None => h1 { (w.t("Spazio sconosciuto", "Space unknown")) },
            }
        } @else {
            @let title = w.t("Dischi", "Disks");
            (beside(html! { h1 { (title) } }, info(w, "space", title, w.t("Due parti sullo stesso disco si dividono lo spazio libero: non sommarlo.", "Two parts on one disk share its free space: do not add it up."))))
        }
    };
    let colours = cloth::colours(v);
    let body = html! { @for (id, d) in v.datasets.iter().enumerate() { (dataset_space(w, v, d, id, &colours)) } };
    shell(
        w,
        me,
        &v.server,
        Page::Space,
        head,
        w.t("Dischi", "Disks"),
        body,
    )
}

fn dataset_space(w: &Words, v: &View, d: &Dataset, id: usize, colours: &[u32]) -> Html {
    let mut people: Vec<&PersonUse> = d.people.iter().flatten().collect();
    people.sort_by_key(|p| std::cmp::Reverse(p.space));
    html! {
        section {
            div.top {
                h2 { (d.name) }
                @if let Some(r) = d.data { p { (w.size(r.free)) " " (w.t("liberi", "free")) } }
            }
            @if d.history.len() > 1 && let Some(r) = d.data { (growth(w, v.now, d, r)) }
            @if matches!(d.state, DatasetState::NotOpen | DatasetState::Closed) {
                p.empty { (w.t("Questi dati non si sono aperti.", "This data did not open.")) }
            } @else if d.counted && d.people.is_none() {
                p.empty { (w.t("Il server non ha detto chi usa quanto. Riprova tra poco.", "The server did not say who uses how much. Try again soon.")) }
            } @else if d.counted && people.is_empty() {
                p.empty { (w.t("Nessun file", "No files")) }
            } @else if people.is_empty() {
                p.empty { (w.t("Spazio per persona non contato. Si accende con", "Usage per person not counted. Turn it on with")) " " (command(&format!("nerofs quota on {}", d.name))) "." }
            } @else {
                table {
                    thead { tr {
                        th { (w.t("Persona", "Person")) }
                        th.n { (w.t("Usato", "Used")) }
                        th.meter { (w.t("Limite", "Limit")) }
                        th.n { (w.t("File", "Files")) }
                    } }
                    tbody {
                        @for p in &people {
                            tr {
                                th scope="row" { span class={ "key k" (cloth::colour(colours, p.uid)) } {} (p.name) }
                                td.n { (w.size(p.space)) }
                                td.meter {
                                    @if let Some(limit) = p.limit {
                                        @let share = percent(p.space, limit);
                                        svg.gauge class=[(share >= 90.0).then_some("near")] aria-hidden="true" {
                                            rect.rail width="100%" height="100%" {}
                                            rect.used width=(at(share)) height="100%" {}
                                        }
                                        span { (format!("{share:.0}%")) " " (w.t("di", "of")) " " (w.size(limit)) }
                                    } @else { span.quiet { (w.t("senza limite", "no limit")) } }
                                }
                                td.n.files { (w.count(p.files)) span.unit { " " (w.t("file", "files")) } }
                            }
                        }
                    }
                }
            }
            @let what = w.t("Parti interne", "Inner parts");
            (beside(html! { p.rooms {
                (w.t("Diario:", "Journal:")) " " (room(w, d.journal)) ", " (w.t("catalogo:", "catalogue:")) " " (room(w, d.metadata))
            } }, info(w, &format!("inner-{id}"), what, w.t(concat!("Diario e catalogo servono a ", files!(), " e non devono riempirsi. La data del disco pieno viene dal ritmo dell'ultimo mese."), concat!(files!(), " needs the journal and the catalogue; they must not fill up. The date of the full disk comes from the pace of the last month.")))))
        }
    }
}

fn room(w: &Words, r: Option<Room>) -> String {
    r.map_or_else(
        || w.t("non ha risposto", "did not answer").to_owned(),
        |r| format!("{} {}", w.size(r.free), w.t("liberi", "free")),
    )
}

/// Ninety days of used space, and where the last thirty lead.
fn growth(w: &Words, now: Time, d: &Dataset, r: Room) -> Html {
    const AHEAD: i64 = 90 * DAY;
    let first = d.history.first().map_or(now, |p| p.0);
    let (last, used) = d.history.last().copied().unwrap_or((now, 0));
    let span = (last + AHEAD - first).max(1);
    #[allow(clippy::cast_precision_loss, reason = "positions in a drawing")]
    let x = |t: Time| (t - first) as f64 * 1000.0 / span as f64;
    let y = |bytes: u64| 100.0 - percent(bytes, r.total);
    let line: String = d
        .history
        .iter()
        .map(|p| format!("{:.1},{:.2} ", x(p.0), y(p.1)))
        .collect();
    let full = full_day(d);
    let known = pace(&d.history);
    let daily = known.unwrap_or(0.0).max(0.0);
    let end = full.unwrap_or(i64::MAX).min(last + AHEAD);
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "an estimate, not negative"
    )]
    let then = used + (daily * ((end - last) / DAY) as f64) as u64;
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "not negative, far below the limit"
    )]
    let monthly = (daily * 30.0) as u64;
    let sentence = match full {
        Some(at) => format!(
            "{} {}",
            w.t("Pieno verso il", "Full around"),
            w.day(at, now)
        ),
        None if known.is_none() => w
            .t("Previsione tra qualche giorno", "Forecast in a few days")
            .to_owned(),
        None => w
            .t("Spazio per più di due anni", "Room for over two years")
            .to_owned(),
    };
    html! {
        figure.growth {
            figcaption {
                strong { (sentence) }
                @if known.is_some() { span { (w.t("circa", "about")) " " (w.size(monthly)) " " (w.t("in più al mese", "more a month")) } }
            }
            svg.chart role="img" aria-label=(sentence) {
                svg viewBox="0 0 1000 100" preserveAspectRatio="none" width="100%" height="140" {
                    line.cap x1="0" x2="1000" y1="0" y2="0" {}
                    line.base x1="0" x2="1000" y1="100" y2="100" {}
                    polygon.area points=(format!("0,100 {line}{:.1},100", x(last))) {}
                    polyline.past points=(line) {}
                    @if known.is_some() { line.ahead x1=(format!("{:.1}", x(last))) y1=(format!("{:.2}", y(used))) x2=(format!("{:.1}", x(end))) y2=(format!("{:.2}", y(then))) {} }
                }
                circle.now cx=(at(x(last) / 10.0)) cy=(format!("{:.1}", y(used) * 1.4)) r="6" {}
                @if full.is_some_and(|f| f <= last + AHEAD) {
                    circle.end cx=(at(x(end) / 10.0)) cy="0" r="6" {}
                }
            }
            div.axis aria-hidden="true" {
                span { (w.day(first, now)) }
                span { (w.t("oggi", "today")) }
                span { (w.day(last + AHEAD, now)) }
            }
        }
    }
}

/// What is on the network and from where.
#[must_use]
pub fn shares(w: &Words, me: &Me, v: &View) -> Html {
    let title = html! {
        h1 { (w.t("Cartelle", "Shares")) }
    };
    let head = beside(title, info(w, "shares", w.t("Cartelle", "Shares"), w.t(concat!("Solo Linux e Mac (NFS). Con NFS ogni dispositivo dice da solo chi è, tranne quelli riconosciuti da ", network!(), ". iPhone e Windows passano dal ponte SMB: qui non si vedono."), concat!("Linux and Mac (NFS) only. Over NFS each device says by itself who it is, except those that ", network!(), " recognizes. iPhone and Windows go through the SMB bridge: they do not show here."))));
    let body = html! {
    @if me.role == Role::Owner { p.doors { a.button.quiet href="/permissions" { (w.t("Permessi", "Permissions")) } " " a.button.quiet href="/story" { (w.t("Storia", "History")) } " " a.button.quiet href="/record" { (w.t("Registro", "Log")) } } }
    @for s in &v.shares { (share(w, me, v, s)) }
    section { ul.arrivals { li.stop {
                       div.from { strong { (w.t("Altri dispositivi, con NFS", "Other devices, over NFS")) } }
                       (rail(false))
                       div.to { strong { (w.t("Rifiutati", "Refused")) } }
                   }
                } }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Shares,
        head,
        w.t("Cartelle", "Shares"),
        body,
    )
}

fn share(w: &Words, me: &Me, v: &View, s: &Share) -> Html {
    html! {
        section {
            div.top {
                h2 { (s.name) }
                p { (value(w.t("Percorso", "Path"), &format!("{}, {}", s.dataset, s.path))) }
            }
            ul.arrivals {
                @for z in &s.from {
                    li class=(if z.port.is_some() { "good" } else { "stop" }) {
                        div.from {
                            strong { (z.name) }
                            span { (z.addresses.join(", ")) }
                        }
                        (rail(z.port.is_some()))
                        div.to {
                            @if z.port.is_none() {
                                strong { (w.t("Non risponde", "Not served")) }

                            } @else if let Some(people) = &z.people {
                                strong { @if people.is_empty() { (w.t("Nessuno", "Nobody")) } @else { (people.join(", ")) } }
                                span { (w.t(concat!("riconosciuti da ", network!()), concat!("recognized by ", network!()))) }
                            } @else {
                                strong { (w.t("Chiunque sia su questa rete", "Anybody on this network")) }
                                span { (w.t("senza password", "without a password")) }
                            }
                        }
                    }
                }
                }
            @if let Some(port) = s.from.iter().find_map(|z| z.port) {
                details.connect {
                    summary { (w.t("Da Linux", "From Linux")) }
                    p { (command(&format!("sudo mount -t nfs -o vers=3,proto=tcp,nolock,port={port},mountport={port} {}:/{} /mnt", v.server, s.name))) }
                }
            }
            @if me.role == Role::Owner { p.also {
                @let place = Place::typed(&s.dataset, &s.path);
                a href=(place.address("/story")) aria-label={ (w.t("Storia", "History")) ": " (s.name) } { (w.t("Storia", "History")) }
                a href=(place.link()) aria-label={ (w.t("Permessi", "Permissions")) ": " (s.name) } { (w.t("Permessi", "Permissions")) }
            } }
            @if s.all_squash {
                p.note { (w.t("Tutti contano come un solo account: qui i permessi tra persone non valgono.", "Everybody counts as one account: permissions between people do not apply here.")) }
            } @else if !s.root_squash {
                p.note.bad { (w.t("L'amministratore di ogni dispositivo può leggere e cambiare i file di tutti.", "The administrator of every device can read and change everybody's files.")) }
            }
        }
    }
}

fn rail(arrives: bool) -> Html {
    html! {
        svg.rail-line aria-hidden="true" {
            line x1="6" x2="100%" y1="12" y2="12" {}
            circle cx="7" cy="12" r="5" {}
            @if arrives { svg x="100%" overflow="visible" { path d="M-10 5 0 12l-10 7" {} } }
            @else { line x1="100%" x2="100%" y1="3" y2="21" {} }
        }
    }
}

/// Whether the newest proven backup is older than allowed.
fn is_behind(d: &Dataset, now: Time) -> bool {
    let alert = d
        .alerts
        .iter()
        .any(|a| matches!(a.code.as_str(), "backup-late" | "backup-incomplete"));
    let old = |at: Time| d.backup.max_age.is_some_and(|max| now - at > max);
    alert || d.backup.proven.is_some_and(old)
}

/// Backups: how old the newest is, and night by night.
#[must_use]
pub fn copies(w: &Words, me: &Me, v: &View) -> Html {
    let behind = v.datasets.iter().filter(|d| is_behind(d, v.now)).count();
    let unknown = v
        .datasets
        .iter()
        .filter(|d| d.backup.proven.is_none())
        .count();
    let title = html! {
        h1 {
            @match (behind, v.datasets.len()) {
                (_, 0) => { (w.t("Niente da copiare", "Nothing to back up")) }
                (0, n) if unknown == n => { (w.t("Nessuna copia di sicurezza controllata", "No checked backup")) }
                (0, _) if unknown > 0 => { (w.t("Manca una copia di sicurezza controllata", "A checked backup is missing")) }
                (0, _) => { (w.t("Copie di sicurezza in orario", "Backups on time")) }
                (1, 1) => { (w.t("Copia di sicurezza in ritardo", "Backup late")) }
                (1, _) => { (w.t("Una copia di sicurezza in ritardo", "One backup late")) }
                (n, _) => { (n) " " (w.t("copie di sicurezza in ritardo", "backups late")) }
            }
        }
    };
    let head = html! {
        (title)
        @if behind > 0 { p { (w.t("Controlla che il disco delle copie sia collegato e acceso. Non cancellare le copie che hai.", "Check that the backup disk is connected and switched on. Do not delete the backups you have.")) } }
    };
    let body = html! {
        @for (id, d) in v.datasets.iter().enumerate() {
            section {
                div.top {
                    h2 { (d.name) }
                    @let last = w.t("Ultima copia controllata", "Last checked backup");
                    @let about = w.t("Conta solo la copia che il server ha riaperto e controllato. Quadrato: una notte con la copia. Punto arancione: una notte senza. Le notti sconosciute mancano.", "Only a backup that the server opened again and checked counts. Square: a night with a backup. Orange dot: a night without. Unknown nights are left out.");
                    (beside(html! { p { @if let Some(at) = d.backup.proven { (value(last, &w.moment(at, v.now))) @if is_behind(d, v.now) { ", " strong { (w.t("in ritardo", "late")) } } } @else { strong { (w.t("nessuna copia controllata", "no checked backup")) } } } }, info(w, &format!("last-{id}"), last, about)))
                }
                @if !d.backup.nights.is_empty() {
                    @let missed = d.backup.nights.iter().filter(|n| !n.1).count();
                    ol.nights {
                        @for (night, made) in &d.backup.nights {
                            li class=(if *made { "made" } else { "missed" }) title=(format!("{}: {}", w.day(*night, v.now), if *made { w.t("copiato e controllato", "saved and checked") } else { w.t("nessuna copia", "no backup") })) {
                                span.hidden { (w.day(*night, v.now)) " " (if *made { w.t("fatta", "made") } else { w.t("mancata", "missed") }) }
                            }
                        }
                    }
                    div.axis aria-hidden="true" {
                        span { (w.day(d.backup.nights.first().map_or(v.now, |n| n.0), v.now)) }
                        span { (w.day(d.backup.nights.last().map_or(v.now, |n| n.0), v.now)) }
                    }
                    @if missed == 1 { p.missing { (w.t("Una notte saltata", "One night missed")) } }
                    @else if missed > 1 { p.missing { (missed) " " (w.t("notti saltate", "nights missed")) } }
                }
            }
        }
        section {
            details { summary { (w.t("Ripristino", "Restore")) }
            p.lead { (w.t(
                "Una copia di sicurezza riporta indietro tutto, non un file solo, e quello che è arrivato dopo la copia non c'è. Si fa dal terminale del server.",
                "A backup brings everything back, not a single file, and what came after the backup is not in it. It is done in the terminal of the server.",
            )) }
            ol.steps {
                li { (w.t("Guarda quali copie ci sono:", "See which backups there are:")) " " (command(&format!("sudo nerofs-backup status --in {}", w.t("DISCO", "DISK")))) }
                li { (w.t("Metti da parte quello che hai adesso, senza cancellarlo.", "Move what you have now aside, without deleting it.")) }
                li { (w.t("Riporta la copia. I comandi esatti sono nella guida, capitolo 7.", "Restore the backup. The exact commands are in the guide, section 7.")) }
            } }
        }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Copies,
        head,
        w.t("Copie", "Backups"),
        body,
    )
}

pub(crate) fn role(w: &Words, r: Role) -> &str {
    match r {
        Role::Owner => w.t("Proprietario", "Owner"),
        Role::Operator => w.t("Amministratore", "Administrator"),
        Role::Viewer => w.t("Osservatore", "Viewer"),
        Role::Person => w.t("Solo il suo spazio", "Own space only"),
    }
}

fn way_in(w: &Words, way: Way) -> &str {
    match way {
        Way::Passkey => "passkey",
        Way::NeroNet => names::NETWORK,
        Way::PasswordAndCode => w.t("password e codice", "password and code"),
        Way::Shared => &w.login,
    }
}

/// Who may open this page, and what happened on it.
#[must_use]
pub fn people(
    w: &Words,
    me: &Me,
    server: &str,
    now: Time,
    people: &People,
    shared: Option<(&str, &str)>,
) -> Html {
    let People {
        accounts,
        open,
        log,
    } = people;
    let title = html! {
        h1 { (w.t("Persone", "People")) }
    };
    let about = w.t(
        "Chi apre questa console. Chi apre i file si decide nelle cartelle.",
        "Who opens this console. Who opens files is decided by the shares.",
    );
    let head = beside(title, info(w, "people", w.t("Persone", "People"), about));
    let rights: [(&str, [bool; 3]); 5] = [
        (
            w.t(
                "Vede il suo spazio e l'ultima copia",
                "Sees their own space and the last backup",
            ),
            [true, true, true],
        ),
        (
            w.t(
                "Vede avvisi, dischi, cartelle e lo spazio di tutti",
                "Sees alerts, disks, shares and everybody's space",
            ),
            [true, true, false],
        ),
        (
            w.t(
                "Vede i nomi dei suoi file di prima e li riporta indietro",
                "Sees the names of their own earlier files and brings them back",
            ),
            [false, false, true],
        ),
        (
            w.t(
                "Invita, cambia ruoli, fa uscire le persone",
                "Invites, changes roles, signs people out",
            ),
            [true, false, false],
        ),
        (
            w.t("Legge i file degli altri", "Reads other people's files"),
            [false, false, false],
        ),
    ];
    let body = html! {
        section {
            div.top {
                h2 { (w.t("Account", "Accounts")) }
                @if me.role == Role::Owner { a.button href="/people/invite" { (w.t("Invita una persona", "Invite a person")) } }
            }
            ul.accounts {
                @for a in accounts {
                    li {
                        div { strong { (a.name) } span { (role(w, a.role)) } }
                        div.ways { span { @if a.closed { (w.t("fuori, nuovo accesso da usare", "out, new access to be used")) } @else { (a.ways.iter().map(|x| way_in(w, *x)).collect::<Vec<_>>().join(w.t(" o ", " or "))) } } span {
                            @if let Some(at) = a.last_seen { (value(w.t("Ultimo accesso", "Last sign-in"), &w.moment(at, now))) } @else { (w.t("mai entrato", "never signed in")) }
                        } }
                        div.act {
                            @if a.sessions > 0 { a href={ "/person?name=" (encoded(&a.name)) } aria-label={ (a.sessions) " browser: " (a.name) } {
                                (a.sessions) " " (if a.sessions == 1 { w.t("browser", "browser") } else { w.t("browser", "browsers") })
                            } } @else { a href={ "/person?name=" (encoded(&a.name)) } aria-label={ (w.t("Gestisci", "Manage")) ": " (a.name) } { (w.t("Gestisci", "Manage")) } }
                        }
                    }
                }
                @for i in open {
                    li.waiting {
                        div { strong { (i.name) } span { (role(w, i.role)) } }
                        div.ways { span { (if i.again { w.t("nuovo accesso non usato", "new access not used") } else { w.t("invito non usato", "invitation not used") }) } span { (w.t("fino a", "until")) " " (w.moment(i.until, now)) } }
                        div.act { form method="post" action="/people/cancel" { input type="hidden" name="name" value=(i.name); button type="submit" aria-label={ (w.t("Ritira", "Withdraw")) ": " (i.name) } { (w.t("Ritira", "Withdraw")) } } }
                    }
                }
            }
        }
        @if let Some((name, state)) = shared { section {
            div.top { h2 { (name) } a.button.quiet href="/people/shared" aria-label={ (w.t("Gestisci", "Manage")) ": " (name) } { (w.t("Gestisci", "Manage")) } }
            p { (state) }
        } }
        section {
            details { summary { (w.t("Ruoli", "Roles")) }
            table.rights {
                thead { tr { td {} @for r in OFFERED { th scope="col" { (role(w, r)) } } } }
                tbody { @for (what, who) in rights { tr data-none=(w.t("nessuno", "nobody")) {
                    th scope="row" { (what) }
                    @for (r, yes) in OFFERED.into_iter().zip(who) { td {
                        @if yes { span.yes { (w.t("sì", "yes")) } span.as aria-hidden="true" { (role(w, r)) } }
                        @else { span.no { (w.t("no", "no")) } }
                    } }
                } } }
            } }
        }
        section {
            h2 { (w.t("Accessi e account", "Sign-ins and accounts")) }
            ol.log {
                @for e in log {
                    li class=[matches!(e.what, Event::Failed(_) | Event::WrongCode(_) | Event::ClosedOutside | Event::ClosedShared | Event::NotWelcome(_)).then_some("bad")] {
                        time datetime=(Words::iso(e.at)) { (w.moment(e.at, now)) }
                        span { strong { @if e.who.is_empty() { (w.t("Uno sconosciuto", "Somebody unknown")) } @else { (e.who) } } " " (event(w, &e.what)) }
                        span.addr { (e.from) }
                    }
                }
            }
        }
    };
    shell(
        w,
        me,
        server,
        Page::People,
        head,
        w.t("Persone", "People"),
        body,
    )
}

/// The texts say `NeroID`, which is how the shared sign-in is called unless the configuration names another one.
pub(crate) fn called(w: &Words, text: &str) -> String {
    text.replace(names::LOGIN, &w.login)
}

fn event(w: &Words, e: &Event) -> String {
    let text = match e {
        Event::SignedIn(way) => format!(
            "{} {}",
            w.t("è entrato con", "signed in with"),
            way_in(w, *way)
        ),
        Event::Failed(n) => format!(
            "{}: {n} {}",
            w.t("accesso rifiutato", "sign-in refused"),
            w.t("tentativi", "attempts")
        ),
        Event::WrongCode(n) => format!(
            "{}: {n} {}",
            w.t(
                "password giusta, codice sbagliato",
                "right password, wrong code"
            ),
            w.t("tentativi", "attempts")
        ),
        Event::ClosedOutside => w
            .t(
                "non può più entrare da internet, finché non entra da casa: qualcuno conosce la password e prova i codici",
                "can no longer sign in from the internet, until they do at home: somebody knows the password and tries codes",
            )
            .to_owned(),
        Event::Proved => w
            .t(
                "ha confermato con password e codice",
                "confirmed with password and code",
            )
            .to_owned(),
        Event::OpenedRecord => w
            .t("ha aperto il registro e i permessi", "opened the log and the permissions")
            .to_owned(),
        Event::BroughtBack => w
            .t(
                "ha riportato indietro un suo file di prima",
                "brought back an earlier file of theirs",
            )
            .to_owned(),
        Event::NewPassword => w
            .t("ha cambiato la password", "changed their password")
            .to_owned(),
        Event::Arrived(r) => format!(
            "{}: {}",
            w.t(
                concat!("è entrato per la prima volta con ", login!()),
                concat!("came in through ", login!(), " for the first time")
            ),
            role(w, *r)
        ),
        Event::RoleGiven(r) => format!(
            "{}: {}",
            w.t(
                concat!("ha un altro ruolo da ", login!()),
                concat!("has another role from ", login!())
            ),
            role(w, *r)
        ),
        Event::NotWelcome(why) => format!(
            "{}: {}",
            w.t(
                concat!("non è entrato con ", login!()),
                concat!("did not come in through ", login!())
            ),
            match why {
                Reason::NoRole => w.t("lì non ha un ruolo per questa pagina", "no role for this page there"),
                Reason::NameTaken => w.t("il nome è già di un'altra persona qui", "the name belongs to somebody else here"),
                Reason::Closed => w.t("deve prima usare il nuovo accesso", "has to use the new access first"),
                Reason::NewKey => w.t("la firma ha una chiave che nessuno ha accettato", "signed with a key that nobody accepted"),
                Reason::BadToken => w.t("la risposta non era valida", "the answer was not valid"),
            }
        ),
        Event::SharedEnded => w
            .t(
                concat!("è uscito, perché ", login!(), " non lo conferma più"),
                concat!("was signed out, because ", login!(), " no longer confirms them"),
            )
            .to_owned(),
        Event::Connected(theirs) => format!(
            "{}: {theirs}",
            w.t(
                concat!("ha collegato ", login!(), ", dove si chiama"),
                concat!("connected ", login!(), ", where they are called")
            )
        ),
        Event::ClosedShared => w
            .t(
                concat!("non entra più con ", login!(), ", dopo troppi codici sbagliati, finché non usa la password di ", files!()),
                concat!("cannot use ", login!(), " after too many wrong codes, until they use their ", files!(), " password"),
            )
            .to_owned(),
        Event::Disconnected => w
            .t(
                concat!("ha scollegato ", login!()),
                concat!("disconnected ", login!()),
            )
            .to_owned(),
        Event::SharedOn => w
            .t(
                concat!("ha acceso ", login!(), " e ne ha accettato le chiavi"),
                concat!("turned ", login!(), " on and accepted its keys"),
            )
            .to_owned(),
        Event::SharedOff => w
            .t(concat!("ha spento ", login!()), concat!("turned ", login!(), " off"))
            .to_owned(),
        Event::Invited(who, r) => {
            format!("{} {who}: {}", w.t("ha invitato", "invited"), role(w, *r))
        }
        Event::NewAccess(who) => format!(
            "{} {who}",
            w.t(
                "ha chiuso il vecchio accesso e ne ha preparato uno nuovo per",
                "closed the old access and made a new one for"
            )
        ),
        Event::NewAccessUsed => w
            .t("ha usato il nuovo accesso", "used the new access")
            .to_owned(),
        Event::RoleChanged(who, r) => format!(
            "{} {who}: {}",
            w.t("ha cambiato il ruolo di", "changed the role of"),
            role(w, *r)
        ),
        Event::SessionsEnded(who) => format!(
            "{} {who}",
            w.t("ha fatto uscire ovunque", "signed out everywhere")
        ),
        Event::Joined(r) => format!(
            "{}: {}",
            w.t("ha usato l'invito", "used the invitation"),
            role(w, *r)
        ),
        Event::InvitationCancelled(who) => format!(
            "{} {who}",
            w.t("ha ritirato l'invito di", "withdrew the invitation of")
        ),
        Event::AlertAside(code, dataset) => format!(
            "{}: {code}, {dataset}",
            w.t("ha messo da parte un avviso", "put an alert aside")
        ),
        Event::AlertBack(code, dataset) => format!(
            "{}: {code}, {dataset}",
            w.t("ha ripreso un avviso", "took an alert back")
        ),
        Event::Removed(who) => format!("{} {who}", w.t("ha tolto", "removed")),
        Event::SignedOut => w.t("è uscito", "signed out").to_owned(),
    };
    called(w, &text)
}

/// What somebody without a role in the storage sees: their own space, in every dataset that has some.
#[must_use]
pub fn own(w: &Words, me: &Me, v: &View, uid: Option<u32>, files: &Files<'_>) -> Html {
    let finds = files.past || files.bin(w, false).is_some();
    let theirs = |d: &Dataset| {
        let people = d.people.as_ref()?;
        people.iter().find(|p| Some(p.uid) == uid).cloned()
    };
    let mine: Vec<(&Dataset, PersonUse)> = v
        .datasets
        .iter()
        .filter_map(|d| Some((d, theirs(d)?)))
        .collect();
    let used = mine.iter().map(|(_, p)| p.space).sum();
    let unsure = v.datasets.is_empty() || v.datasets.iter().any(|d| d.people.is_none());
    let title = w.t("Il mio spazio", "My space");
    let body = html! {
        (top(w, me, &v.server, None, &[]))
        main #main { div.head {
            h1 { (title) }
            p { @if uid.is_none() { (w.t("Spazio da scegliere", "Space not chosen")) } @else if mine.is_empty() && unsure { (w.t("Spazio sconosciuto", "Space unknown")) } @else if mine.is_empty() { (w.t("Nessun file", "No files")) } @else { (w.size(used)) " " (w.t("su", "on")) " " (v.server) } }
            @if uid.is_none() { p { (w.t("Chiedi a un proprietario di sceglierlo: tocca il tuo nome nella pagina Persone.", "Ask an owner to choose it: under your name on the page People.")) } }
        } div.body {
            @for (id, (d, p)) in mine.iter().enumerate() {
                section {
                    h2 { (d.name) }
                    @if let Some(l) = p.limit {
                        @let s = percent(p.space, l);
                        svg.gauge.big class=[(s >= 90.0).then_some("near")] aria-hidden="true" { rect.rail width="100%" height="100%" {} rect.used width=(at(s)) height="100%" {} }
                        @let used = html! { p { (w.size(p.space)) " " (w.t("di", "of")) " " (w.size(l)) ", " (w.count(p.files)) " " (w.t("file", "files")) } };
                        @if p.space >= l { (used) p { strong { (w.t("Il limite è raggiunto: i file nuovi vengono rifiutati, quelli che hai restano.", "The limit is reached: new files are refused, those you have stay.")) } } }
                        @else { (beside(used, info(w, &format!("limit-{id}"), w.t("Il limite", "The limit"), w.t("Se arrivi al limite, i file nuovi vengono rifiutati e quelli che hai restano.", "If you reach the limit, new files are refused and those you have stay.")))) }
                    } @else { p { (w.size(p.space)) ", " (w.count(p.files)) " " (w.t("file", "files")) } }
                    (beside(html! { p.state { @if let Some(at) = d.backup.proven { @let late = is_behind(d, v.now); (sign(if late { "warning" } else { "good" })) span { (w.t("Copia di sicurezza", "Backup")) " " (w.moment(at, v.now)) @if late { ", " strong { (w.t("in ritardo", "late")) } } } } @else { (sign("unknown")) span { (w.t("Nessuna copia di sicurezza controllata", "No checked backup")) } } } }, info(w, &format!("backup-{id}"), w.t("La copia di sicurezza", "The backup"), w.t("Serve se il disco si rompe: riporta tutto insieme, non un file solo.", "It is for a broken disk: it brings everything back together, not a single file."))))
                }
            }
            @if let Some(address) = files.address.filter(|_| uid.is_some()) { (open_files(w, address)) }
            @if unsure { p.note { (w.t("Una parte dei dischi non dice chi usa quanto: qui può mancare qualcosa.", "Part of the storage does not say who uses how much: something may be missing here.")) } }
            @if uid.is_some() { section {
                h2 { (w.t("File cancellato o rovinato", "Deleted or damaged file")) }
                @if finds && files.home { p.connect { a.button href="/past" { (w.t("Ritrova un file", "Find a file again")) } } }
                @else if finds { p.lead { (w.t(concat!("Si ritrova da casa o con ", network!(), ", non da internet."), concat!("You can find it again at home or through ", network!(), ", not from the internet."))) } }
                @else { p.lead { (w.t("Dillo subito a chi gestisce il server.", "Tell whoever runs the server at once.")) } }
            } }
        } }
    };
    document(w, title, "own", body)
}

/// How somebody opens their files. `address`: `smb://host/share`.
fn open_files(w: &Words, address: &str) -> Html {
    let windows = address
        .strip_prefix("smb:")
        .unwrap_or(address)
        .replace('/', "\\");
    html! { section {
        h2 { (w.t("Indirizzo", "Address")) }
        p { (command(address)) }
        details { summary { (w.t("Istruzioni", "Instructions")) }
        ul.how {
            li { strong { "iPhone, iPad" } " " (w.t("App File, Sfoglia, i tre puntini in alto, «Connessione al server». Metti l'indirizzo qui sopra.", "The app Files, Browse, the three dots at the top, “Connect to Server”. Put in the address above.")) }
            li { strong { "Mac" } " " (w.t("Finder, menu Vai, «Connessione al server». Metti lo stesso indirizzo.", "Finder, menu Go, “Connect to Server”. Put in the same address.")) }
            li { strong { "Windows" } " " (w.t("Esplora file: nella barra dell'indirizzo metti", "File Explorer: in the address bar put")) " " (command(&windows)) }
        }
        p { (w.t(concat!("Nome e password sono quelli dei file, non quelli di questa pagina: li dà chi gestisce il server. Fuori casa accendi prima ", network!(), "."), concat!("The name and password are those for the files, not those of this page: whoever runs the server gives them. Away from home turn ", network!(), " on first."))) }
    } } }
}

/// The server does not answer. Nothing old is shown in its place.
#[must_use]
pub fn silent(w: &Words, me: &Me, server: &str) -> Html {
    let title = w.t("Il server non risponde", "The server does not answer");
    let body = html! {
        p { (w.t(concat!(files!(), " è spento, si sta avviando o è bloccato. Questa pagina riprova da sola."), concat!(files!(), " is off, starting or stuck. This page tries again by itself."))) }
        p { (w.t("Se dura più di qualche minuto, guarda sul server:", "If this lasts more than a few minutes, look on the server:")) " " (command("systemctl status nerofs")) }
    };
    if me.role == Role::Person {
        return crate::forms::message(
            w,
            title,
            w.t("Riprova tra qualche minuto.", "Try again in a few minutes."),
            None,
        );
    }
    shell(
        w,
        me,
        server,
        Page::Today,
        html! { h1 { (title) } },
        title,
        body,
    )
}

/// `Riprova tra 22 minuti.`, from the words of the server, which are in English: the time is all that they add to
/// ours. `None` if they name none.
pub(crate) fn again(w: &Words, e: &ApiError) -> Option<String> {
    let mut words = e.next_step.split_whitespace();
    let n: u64 = words.find_map(|word| word.parse().ok())?;
    let unit = words.next()?.trim_end_matches('.').trim_end_matches('s');
    let unit = match (unit, n) {
        ("second", 1) => w.t("secondo", "second"),
        ("second", _) => w.t("secondi", "seconds"),
        ("minute", 1) => w.t("minuto", "minute"),
        ("minute", _) => w.t("minuti", "minutes"),
        _ => return None,
    };
    let begin = w.t("Riprova tra", "Try again in");
    Some(format!("{begin} {} {unit}.", w.count(n)))
}

/// A text as a value in an address.
pub(crate) fn encoded(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
