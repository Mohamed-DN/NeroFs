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
        let title = w.t("Cestino", "Recycle bin");
        let how = w.t(
            "I file eliminati dall'app File, da Mac o da Windows restano qui per questi giorni, o meno se lo spazio si esaurisce. Per recuperarli connettiti a questo indirizzo con la password dei file e copiali dove ti servono.", "Files deleted in the Files app, on a Mac or on Windows stay here for these days, or less if space runs out. To recover them, connect to this address with your file password and copy them where you need them.",
        );
        let more = info(w, "bin", title, how);
        let kept = html! { p.lead { (w.t("I file restano nel Cestino per", "Files stay in the recycle bin for")) " " (days) " " @if days == 1 { (w.t("giorno", "day")) } @else { (w.t("giorni", "days")) } ". " (w.t("Sostituisci NOME con il tuo nome utente:", "Replace NAME with your username:")) } };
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
                p #stale role="status" hidden { (w.t("La console non risponde: i dati mostrati potrebbero non essere aggiornati.", "The console isn't responding: the data shown may be out of date.")) }
                (body)
            }
        }
    }
}

/// The pages for owners and viewers.
pub(crate) const fn menu<'a>(w: &Words) -> [(Page, &'a str, &'a str); 5] {
    [
        (Page::Today, "/", w.t("Panoramica", "Overview")),
        (Page::Space, "/space", w.t("Archiviazione", "Storage")),
        (
            Page::Shares,
            "/shares",
            w.t("Cartelle condivise", "Shared folders"),
        ),
        (Page::Copies, "/copies", w.t("Backup", "Backups")),
        (Page::People, "/people", w.t("Utenti", "Users")),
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
                    // Its whole name would break the bar of a phone into two lines.
                    @let short = (*page == Page::Shares).then(|| w.t("Cartelle", "Folders"));
                    a href=(href) aria-label=[short.map(|_| *name)] aria-current=[(Some(*page) == active).then_some("page")] {
                        @if let Some(short) = short { span.wide-only { (name) } span.phone-only { (short) } } @else { (name) }
                    }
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
        button.i type="button" popovertarget=(id) aria-describedby=(id) aria-label={ (w.t("Informazioni:", "About:")) " " (about) } { "i" }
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
    let why = |command| (w.t("Motivo:", "Reason:"), command);
    match a.code.as_str() {
        "disk-low" | "disk-full" => vec![(
            w.t("Disco e spazio usato:", "Disk and space used:"),
            "df -h",
        )],
        "backup-late" | "backup-incomplete" => vec![why("journalctl -u nerofs-backup")],
        "damage-found" | "repair-stopped" => vec![
            (
                w.t("Dati danneggiati:", "Damaged data:"),
                "sudo nerofs scrub status",
            ),
            (w.t("Errori del disco:", "Disk errors:"), "sudo dmesg"),
        ],
        "check-late" => vec![(w.t("Avanzamento:", "Progress:"), "sudo nerofs scrub status")],
        "store-unreachable" => vec![why("journalctl -u nerofs")],
        "audit-damaged" => vec![(
            w.t("Elementi mancanti:", "Missing items:"),
            "sudo nerofs audit verify",
        )],
        "audit-crowded" => vec![(w.t("Utente:", "User:"), "sudo nerofs audit list")],
        "many-changes" => vec![(
            w.t(
                "Chi, quanti file e come tornare indietro:",
                "Who, how many files and how to go back:",
            ),
            "sudo nerofs status",
        )],
        "snapshots-stopped" | "audit-broken" | "audit-stops-changes" | UNKNOWN => vec![(
            w.t("Motivo e soluzione:", "Reason and solution:"),
            "sudo nerofs status",
        )],
        "dataset-read-only" => vec![
            why("journalctl -u nerofs"),
            (
                w.t("Dopo aver risolto la causa:", "After fixing the cause:"),
                "sudo systemctl restart nerofs",
            ),
        ],
        "disk-hangs" => vec![(w.t("Errori del disco:", "Disk errors:"), "sudo dmesg")],
        "disk-errors" => vec![
            (w.t("Errori del disco:", "Disk errors:"), "sudo dmesg"),
            (
                w.t("Stato di integrità del disco:", "Disk health:"),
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
                            "A questo ritmo lo spazio si esaurisce intorno al",
                            "At this rate space runs out around"
                        ),
                        w.day(at, a.since)
                    )
                });
            let next = if files {
                w.t(
                    "Elimina i file che non servono, o installa un disco più grande.",
                    "Delete files you don't need, or install a larger disk.",
                )
            } else {
                w.t(
                    concat!("Amplia il disco, o rimuovi altri dati presenti. Non modificare mai manualmente le cartelle interne di ", files!(), "."), concat!("Enlarge the disk, or remove other data on it. Never change the internal directories of ", files!(), " by hand."),
                )
            };
            (
                w.t("Spazio su disco in esaurimento", "Low disk space")
                    .to_owned(),
                format!("{left}{when}").trim_end().to_owned(),
                format!("{next}{}", held(w, d).0),
            )
        }
        "disk-full" => {
            let (title, message, next) = texts(
                ("Disco pieno", "Disk full"),
                (
                    "I nuovi file vengono rifiutati, o lo saranno a breve.",
                    "New files are rejected, or will be soon.",
                ),
                (
                    concat!(
                        "Elimina dalle cartelle condivise i file che non servono, o amplia il disco. Non modificare mai manualmente le cartelle interne di ",
                        files!(),
                        "."
                    ),
                    concat!(
                        "Delete files you don't need from the shared folders, or enlarge the disk. Never change the internal directories of ",
                        files!(),
                        " by hand."
                    ),
                ),
            );
            (title, message, format!("{next}{}", held(w, d).0))
        }
        "backup-late" => {
            let (title, _, next) = texts(
                ("Backup in ritardo", "Backup overdue"),
                ("", ""),
                (
                    "Controlla che il disco di backup sia connesso e acceso. Non eliminare i backup esistenti.",
                    "Check that the backup disk is connected and on. Don't delete existing backups.",
                ),
            );
            let last = d.backup.proven.map_or_else(
                || {
                    w.t("Nessun backup verificato. ", "No verified backup. ")
                        .to_owned()
                },
                |at| {
                    format!(
                        "{} {}. ",
                        w.t("Ultimo backup verificato:", "Last verified backup:"),
                        w.day(at, a.since)
                    )
                },
            );
            let then = w.t(
                "Se il disco si guasta, i dati più recenti andranno persi.",
                "If the disk fails, more recent data will be lost.",
            );
            (title, format!("{last}{then}"), next)
        }
        "backup-incomplete" => texts(
            ("Backup incompleto", "Backup incomplete"),
            (
                "L'ultimo backup non include questi dati. Gli altri dati sono stati salvati.",
                "The last backup doesn't include this data. The other data was saved.",
            ),
            (
                "Non eliminare i backup meno recenti: potrebbero essere gli unici a contenere questi dati.",
                "Don't delete older backups: they may be the only ones containing this data.",
            ),
        ),
        "backup-unknown" => texts(
            ("Nessun backup rilevato", "No backup detected"),
            (
                "Se non esistono backup altrove, un guasto del disco causa la perdita di tutti i dati.",
                "Unless a backup exists elsewhere, a disk failure means all data is lost.",
            ),
            (
                "Attiva il backup notturno: guida, capitolo 6.",
                "Turn on the nightly backup: guide, section 6.",
            ),
        ),
        "snapshots-stopped" => texts(
            ("Snapshot interrotti", "Snapshots stopped"),
            (
                concat!(
                    files!(),
                    " non crea nuovi snapshot, o non rimuove quelli meno recenti."
                ),
                concat!(
                    files!(),
                    " isn't creating new snapshots, or isn't removing old ones."
                ),
            ),
            (
                "Fino ad allora un file modificato o eliminato per errore potrebbe non avere una versione precedente.",
                "Until then a file changed or deleted by mistake may have no previous version.",
            ),
        ),
        "key-copy-failed" => texts(
            (
                "Chiavi di cifratura senza copia",
                "Encryption keys not copied",
            ),
            (
                "Questi dati sono cifrati. Senza una copia delle chiavi non vengono creati nuovi backup.",
                "This data is encrypted. Without a copy of its keys no new backups are made.",
            ),
            (
                "Connetti il disco delle chiavi e riavvia il server. Motivo: sudo nerofs status",
                "Connect the key disk and restart the server. Reason: sudo nerofs status",
            ),
        ),
        "disk-worn" => texts(
            ("Possibile guasto del disco", "Disk may fail"),
            (
                "Il disco funziona ancora, ma segnala errori o usura.",
                "The disk still works, but it reports errors or wear.",
            ),
            (
                "Verifica di avere un backup verificato e prepara un disco sostitutivo. Per identificare il disco: sudo nerofs-disks",
                "Make sure you have a verified backup and prepare a replacement disk. To identify the disk: sudo nerofs-disks",
            ),
        ),
        "damage-found" => texts(
            ("Dati danneggiati", "Damaged data"),
            (
                "La verifica di integrità ha rilevato dati diversi da quelli scritti in origine.",
                "The integrity check found data that differs from what was originally written.",
            ),
            (
                "Non eliminare i backup meno recenti: potrebbero contenere l'ultima versione valida. Poi controlla il disco: guida, capitolo 5.10.",
                "Don't delete older backups: they may contain the last good version. Then check the disk: guide, section 5.10.",
            ),
        ),
        "repair-stopped" => texts(
            (
                "Riparazione automatica interrotta",
                "Automatic repair stopped",
            ),
            (
                concat!(
                    "Troppi dati danneggiati: ",
                    files!(),
                    " ha interrotto la riparazione. Di solito la causa è il disco, il cavo o la memoria, non i singoli file."
                ),
                concat!(
                    "Too much damaged data: ",
                    files!(),
                    " has stopped repairing. The cause is usually the disk, its cable or the memory, not individual files."
                ),
            ),
            (
                "Verifica di avere un backup verificato, conserva anche quelli meno recenti e individua prima la causa.",
                "Make sure you have a verified backup, keep older ones too, and find the cause first.",
            ),
        ),
        "check-late" => texts(
            ("Verifica integrità in ritardo", "Integrity check overdue"),
            (
                "Eventuali danni ai dati sul disco passerebbero inosservati.",
                "Damage to data on the disk would go unnoticed.",
            ),
            (
                "La verifica prosegue automaticamente mentre il server è acceso. Se lo spegni spesso, lascialo acceso per qualche giorno.",
                "The check continues automatically while the server is on. If you often turn it off, leave it on for a few days.",
            ),
        ),
        "damage-repaired" => texts(
            ("Dati riparati", "Data repaired"),
            ("Nessun dato è andato perso.", "No data was lost."),
            (
                "Se si ripete, controlla il disco. L'avviso scompare dopo 30 giorni.",
                "If it happens again, check the disk. This alert disappears after 30 days.",
            ),
        ),
        "store-unreachable" => texts(
            ("Copia su S3 interrotta", "S3 copy stopped"),
            (
                "Il servizio S3 non risponde da un'ora, o rifiuta le richieste. I dati nuovi sono solo su questo server.",
                "The S3 service hasn't responded for an hour, or is rejecting requests. New data is only on this server.",
            ),
            (
                concat!(
                    "Controlla la connessione a Internet e le chiavi di accesso. ",
                    files!(),
                    " riprova automaticamente."
                ),
                concat!(
                    "Check the internet connection and the access keys. ",
                    files!(),
                    " retries automatically."
                ),
            ),
        ),
        "audit-broken" => texts(
            ("Registro attività non scrivibile", "Audit log not writable"),
            (
                "I file funzionano normalmente, ma le modifiche potrebbero non essere registrate.",
                "Files work normally, but changes may not be recorded.",
            ),
            (
                concat!(
                    "Controlla lo spazio sul disco di sistema del server. ",
                    files!(),
                    " riprova automaticamente."
                ),
                concat!(
                    "Check the space on the server's system disk. ",
                    files!(),
                    " retries automatically."
                ),
            ),
        ),
        "audit-stops-changes" => texts(
            ("Modifiche ai file bloccate", "File changes blocked"),
            (
                "La configurazione consente modifiche solo se registrate, e il registro attività non è scrivibile. I file si possono leggere.",
                "The configuration allows changes only if they are recorded, and the audit log isn't writable. Files can be read.",
            ),
            (
                concat!(
                    "Controlla lo spazio sul disco di sistema del server. ",
                    files!(),
                    " riprova automaticamente."
                ),
                concat!(
                    "Check the space on the server's system disk. ",
                    files!(),
                    " retries automatically."
                ),
            ),
        ),
        "audit-damaged" => texts(
            ("Registro attività danneggiato", "Audit log damaged"),
            (
                concat!(
                    "I file non sono interessati e ",
                    files!(),
                    " continua a registrare."
                ),
                concat!(
                    "Files are not affected, and ",
                    files!(),
                    " continues recording."
                ),
            ),
            (
                "Può dipendere da un disco difettoso o da una modifica non autorizzata del registro.",
                "The cause may be a failing disk or an unauthorized change to the log.",
            ),
        ),
        "audit-crowded" => texts(
            (
                "Molti file eliminati o sostituiti",
                "Many files deleted or replaced",
            ),
            (
                "Il numero di file è così alto che il registro attività ne elenca solo una parte.",
                "The number of files is so high that the audit log lists only some of them.",
            ),
            (
                "Se nessun utente sta eseguendo questa operazione, disconnetti subito il dispositivo. I dati originali sono nelle versioni precedenti, se attive.",
                "If no user is doing this, disconnect the device right away. The original data is in the previous versions, if they are on.",
            ),
        ),
        "many-changes" => texts(
            (
                "Molti file cancellati o riscritti in poco tempo",
                "Many files deleted or rewritten in a short time",
            ),
            (
                concat!(
                    "Può essere una pulizia, un errore o un programma che rovina i file. ",
                    files!(),
                    " non blocca nessuno."
                ),
                concat!(
                    "It can be a clean-up, a mistake or a program that ruins files. ",
                    files!(),
                    " blocks nobody."
                ),
            ),
            (
                concat!(
                    "Se non è stato nessuno di voi, ferma quel dispositivo. ",
                    files!(),
                    " tiene la versione di prima, se ne ha una. Se era voluto, chi gestisce il server lo conferma con: sudo nerofs changes ok NOME"
                ),
                concat!(
                    "If none of you did it, stop that device. ",
                    files!(),
                    " keeps the version from before, if it has one. If it was meant, whoever runs the server says so with: sudo nerofs changes ok NAME"
                ),
            ),
        ),
        "audit-short" => texts(
            (
                "Conservazione del registro ridotta",
                "Audit log retention reduced",
            ),
            (
                "Il registro attività è pieno: gli eventi meno recenti vengono rimossi prima del previsto.",
                "The audit log is full: the oldest events are removed earlier than planned.",
            ),
            (
                "Aumenta lo spazio o riduci i giorni nella configurazione del server, tabella [audit].",
                "Increase the space or reduce the days in the server configuration, table [audit].",
            ),
        ),
        "dataset-closed" => texts(
            ("Dati non disponibili", "Data unavailable"),
            (
                "I dispositivi restano in attesa e conservano i dati non ancora scritti.",
                "Devices are waiting and keep the data they haven't written yet.",
            ),
            (
                "Non modificare nulla nelle cartelle dei dati. Procedura: guida, capitolo 5.6.",
                "Don't change anything in the data directories. Procedure: guide, section 5.6.",
            ),
        ),
        UNKNOWN => texts(
            ("Stato sconosciuto", "Unknown status"),
            (
                "Il server ha una versione più recente della console.",
                "The server has a newer version than the console.",
            ),
            ("Aggiorna la console.", "Update the console."),
        ),
        "dataset-newer-format" => texts(
            (
                concat!("Aggiornamento di ", files!(), " richiesto"),
                concat!(files!(), " update required"),
            ),
            (
                "Dati creati da una versione più recente: questa può solo leggerli.",
                "This data was created by a newer version: this one can only read it.",
            ),
            (
                "Installa di nuovo la versione più recente e riavvia il server.",
                "Install the newer version again and restart the server.",
            ),
        ),
        "new-files-refused" => texts(
            ("Nuovi file rifiutati", "New files rejected"),
            (
                concat!(
                    "La cartella dei dati contiene file non riconosciuti da ",
                    files!(),
                    "."
                ),
                concat!(
                    "The data directory contains files that ",
                    files!(),
                    " doesn't recognize."
                ),
            ),
            (
                "Copia i dati nuovi su un altro computer, dalla cartella condivisa. Fino ad allora non riavviare il server e disattiva il backup notturno: sudo systemctl disable --now nerofs-backup.timer. Poi segui la guida, capitolo 5.6.",
                "Copy the new data to another computer, from the shared folder. Until then don't restart the server, and turn off the nightly backup: sudo systemctl disable --now nerofs-backup.timer. Then follow the guide, section 5.6.",
            ),
        ),
        "dataset-read-only" => texts(
            ("Dati in sola lettura", "Read-only data"),
            (
                concat!(
                    "Errore di un disco o di una verifica: ",
                    files!(),
                    " ha bloccato le scritture per evitare danni."
                ),
                concat!(
                    "A disk or a check failed: ",
                    files!(),
                    " has blocked writes to prevent damage."
                ),
            ),
            (
                concat!(
                    "I file si possono ancora aprire e copiare altrove. Riavvia ",
                    files!(),
                    " solo dopo aver individuato e risolto la causa."
                ),
                concat!(
                    "Files can still be opened and copied elsewhere. Restart ",
                    files!(),
                    " only after finding and fixing the cause."
                ),
            ),
        ),
        "disk-hangs" => texts(
            ("Disco che non risponde", "Disk not responding"),
            (
                "Le scritture sono bloccate da almeno due minuti.",
                "Writes have been blocked for at least two minutes.",
            ),
            (
                "Controlla il disco e i cavi, e verifica che esista un backup recente.",
                "Check the disk and cables, and make sure there is a recent backup.",
            ),
        ),
        "disk-errors" => texts(
            ("Errori di lettura del disco", "Disk read errors"),
            (
                "Alcuni file potrebbero non aprirsi.",
                "Some files may not open.",
            ),
            (
                "Verifica che esista un backup recente, poi controlla il disco e i cavi.",
                "Make sure there is a recent backup, then check the disk and cables.",
            ),
        ),
        _ => (a.message.clone(), String::new(), a.next_step.clone()),
    }
}

fn journal(w: &Words) -> &str {
    w.t("il journal", "the journal")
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
                "Finché nella configurazione del server è presente gc_interval_secs = 0, eliminare file o snapshot non libera spazio. Se l'hai impostato dopo il ripristino di un backup, verifica prima che i tuoi file siano tutti presenti.", "While the server's configuration contains gc_interval_secs = 0, deleting files or snapshots doesn't free space. If you set it after restoring a backup, first check that all your files are there."
            )
        );
        return (text, String::new());
    }
    let short = format!(
        " {} {}.",
        w.t(
            "Lo spazio dei file eliminati si libera solo quando nessuno snapshot li contiene più. Snapshot presenti:", "Space used by deleted files is freed only when no snapshot contains them anymore. Current snapshots:"
        ),
        d.snapshots,
    );
    let long = format!(
        "{} sudo nerofs snapshot list {}",
        w.t(
            "Eliminando gli snapshot più vecchi lo spazio si libera, di solito entro una o due ore, ma le versioni precedenti contenute solo lì andranno perse definitivamente. Per visualizzarli:", "Deleting the oldest snapshots frees space, usually within one or two hours, but previous versions stored only there are permanently lost. To view them:"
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
        (false, w.t("i metadati", "the metadata"), d.metadata),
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
            concat!("Ultimo avvio di ", files!(), ":"),
            concat!("Last start of ", files!(), ":"),
        );
        format!("{text} {}.", w.moment(at, v.now))
    });
    match v.alerts_checked_at {
        Some(at) if v.now - at < 120 => {
            let what = w.t("Ultima verifica del server", "Last server check");
            let more = started.map_or_else(String::new, |s| format!("\n{s}"));
            beside(
                html! { p { (w.t("Verificato", "Checked")) " " time datetime=(Words::iso(at)) { (w.clock(at)) } } },
                info(w, "looked", what, &format!("{what}.{more}")),
            )
        }
        _ => html! {
            p { strong { (w.t("Il server non esegue controlli: alcuni avvisi potrebbero mancare.", "The server isn't running checks: some alerts may be missing.")) } }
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
        w.t("Riattiva", "Unsnooze")
    } else {
        w.t("Posticipa", "Snooze")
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
                "Salva prima i dati nuovi in", "First save the new data in"
            ),
            names.join(", "),
            w.t(
                "dopo un riavvio non sarà più disponibile, nemmeno dopo quello del backup notturno.", "it won't be available after a restart, including the one by the nightly backup.",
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
        0 if !looks => w.t("Stato sconosciuto", "Unknown status").to_owned(),
        // What waits is still there.
        0 if !waiting.is_empty() => w.t("Nessuna novità", "Nothing new").to_owned(),
        0 => w.t("Nessun problema", "No issues").to_owned(),
        1 => format!("{}{one}", w.t("1 problema", "1 issue")),
        2 => format!("{}{one}", w.t("2 problemi", "2 issues")),
        n => format!("{n} {}{one}", w.t("problemi", "issues")),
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
                            @let heading = html! { h2 { @if a.severity == Severity::Urgent { strong { (w.t("Urgente:", "Urgent:")) } " " } (title) } };
                            @if a.code == "disk-low" { (beside(heading, info(w, &format!("low-{i}"), &title, w.t(concat!("Quando il disco è pieno ", files!(), " rifiuta i nuovi file e conserva quelli esistenti. La pagina Archiviazione mostra l'utilizzo per utente."), concat!("When the disk is full ", files!(), " rejects new files and keeps existing ones. The Storage page shows usage per user."))))) } @else { (heading) }
                            @if one.is_empty() && v.datasets.len() > 1 { p.where { (d.name) } }
                            @if a.code != REFUSED && let Some(first) = &first { p { strong { (first) } } }
                            p { (meaning) @if !meaning.is_empty() { " " } (next) }
                            (terminal(w, &typed(w, a), if a.code.starts_with("disk-") { held(w, d).1 } else { String::new() }))
                            @if a.code.starts_with("dataset-") { @for p in &d.problems { p.where { (w.t("Messaggio del server:", "Server message:")) " " span lang="en" { (p.message) ". " (p.next_step) } } } }
                            @if may && crate::aside::can_wait(a) { (beside(alert_button(w, "/alert/aside", d, a, &title), info(w, &format!("wait-{i}"), &title, &format!("{} {} {}", w.t("Per", "For"), crate::aside::days(&a.code), w.t("giorni al massimo. Riappare prima se la situazione peggiora.", "days at most. It comes back sooner if the situation gets worse."))))) }
                        }
                    }
                }
            }
        }
        @if !waiting.is_empty() { section.apart {
            @let title = w.t("Posticipati", "Snoozed");
            (beside(html! { h2 { (title) } }, info(w, "aside", title, w.t("Un avviso posticipato riappare alla data indicata, o prima se la situazione peggiora. Gli avvisi su dischi guasti e dati danneggiati non si possono posticipare.", "A snoozed alert comes back on the date shown, or sooner if the situation gets worse. Alerts about failed disks and damaged data can't be snoozed."))))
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
            @let how = w.t("Spazio usato, ultimi 30 giorni", "Space used, last 30 days");
            (beside(html! { p.key { (how) } }, info(w, "cloth", how, w.t("Ogni colore è lo spazio usato da un utente negli ultimi 30 giorni. I fili sciolti indicano una notte senza backup.", "Each color is the space used by one user over the last 30 days. Loose threads mark a night without a backup."))))
        }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Today,
        head,
        w.t("Panoramica", "Overview"),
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
        details { summary { (w.t("Dal terminale del server", "From the server's terminal")) }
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
            Some(w.t("non disponibile", "unavailable").to_owned())
        }
        DatasetState::ReadOnly => Some(w.t("sola lettura", "read only").to_owned()),
        DatasetState::Unknown => Some(w.t("stato sconosciuto", "unknown status").to_owned()),
        _ => None,
    };
    let copy = d
        .backup
        .proven
        .map(|at| format!("{} {}", w.t("backup", "backup"), w.moment(at, v.now)));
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
                None => h1 { (w.t("Spazio sconosciuto", "Unknown space")) },
            }
        } @else {
            @let title = w.t("Archiviazione", "Storage");
            (beside(html! { h1 { (title) } }, info(w, "space", title, w.t("I volumi sullo stesso disco condividono lo spazio libero: non sommarlo.", "Volumes on the same disk share its free space: don't add it up."))))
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
        w.t("Archiviazione", "Storage"),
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
                p.empty { (w.t("Dati non disponibili.", "Data unavailable.")) }
            } @else if d.counted && d.people.is_none() {
                p.empty { (w.t("Dati di utilizzo per utente non disponibili. Riprova tra poco.", "Usage per user isn't available. Try again shortly.")) }
            } @else if d.counted && people.is_empty() {
                p.empty { (w.t("Nessun file", "No files")) }
            } @else if people.is_empty() {
                p.empty { (w.t("Utilizzo per utente non attivo. Attivalo con", "Usage per user is off. Turn it on with")) " " (command(&format!("nerofs quota on {}", d.name))) }
            } @else {
                table {
                    thead { tr {
                        th { (w.t("Utente", "User")) }
                        th.n { (w.t("Usato", "Used")) }
                        th.meter { (w.t("Quota", "Quota")) }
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
                                    } @else { span.quiet { (w.t("senza quota", "no quota")) } }
                                }
                                td.n.files { (w.count(p.files)) span.unit { " " (w.t("file", "files")) } }
                            }
                        }
                    }
                }
            }
            @let what = w.t("Spazio di sistema", "System space");
            details { summary { (w.t("Dettagli", "Details")) } (beside(html! { p.rooms {
                (w.t("Journal:", "Journal:")) " " (room(w, d.journal)) ", " (w.t("metadati:", "metadata:")) " " (room(w, d.metadata))
            } }, info(w, &format!("inner-{id}"), what, w.t(concat!("Journal e metadati servono al funzionamento di ", files!(), " e non devono riempirsi. La previsione si basa sull'ultimo mese."), concat!(files!(), " needs the journal and metadata, which must not fill up. The forecast is based on the last month."))))) }
        }
    }
}

fn room(w: &Words, r: Option<Room>) -> String {
    r.map_or_else(
        || w.t("non risponde", "not responding").to_owned(),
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
            w.t("Esaurimento previsto:", "Expected to be full:"),
            w.day(at, now)
        ),
        None if known.is_none() => w
            .t(
                "Previsione disponibile tra qualche giorno",
                "Forecast available in a few days",
            )
            .to_owned(),
        None => w
            .t(
                "Spazio sufficiente per oltre due anni",
                "Enough space for over two years",
            )
            .to_owned(),
    };
    html! {
        figure.growth {
            figcaption {
                strong { (sentence) }
                @if known.is_some() { span { (w.t("circa", "about")) " " (w.size(monthly)) " " (w.t("in più al mese", "more per month")) } }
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
        h1 { (w.t("Cartelle condivise", "Shared folders")) }
    };
    let head = beside(title, info(w, "shares", w.t("Cartelle condivise", "Shared folders"), w.t(concat!("Solo Linux e Mac (NFS). Con NFS ogni dispositivo dichiara la propria identità, tranne quelli riconosciuti da ", network!(), ". iPhone e Windows usano il bridge SMB e non compaiono qui."), concat!("Linux and Mac (NFS) only. With NFS each device declares its own identity, except those recognized by ", network!(), ". iPhone and Windows use the SMB bridge and are not shown here."))));
    let body = html! {
    @if me.role == Role::Owner { p.doors { a.button.quiet href="/permissions" { (w.t("Autorizzazioni", "Permissions")) } " " a.button.quiet href="/story" { (w.t("Cronologia", "History")) } " " a.button.quiet href="/record" { (w.t("Registro attività", "Audit log")) } } }
    @for s in &v.shares { (share(w, me, v, s)) }
    section { ul.arrivals { li.stop {
                       div.from { strong { (w.t("Altri dispositivi (NFS)", "Other devices (NFS)")) } }
                       (rail(false))
                       div.to { strong { (w.t("Accesso negato", "Access denied")) } }
                   }
                } }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Shares,
        head,
        w.t("Cartelle condivise", "Shared folders"),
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
                                strong { (w.t("Non disponibile", "Unavailable")) }

                            } @else if let Some(people) = &z.people {
                                strong { @if people.is_empty() { (w.t("Nessuno", "Nobody")) } @else { (people.join(", ")) } }
                                span { (w.t(concat!("riconosciuti da ", network!()), concat!("recognized by ", network!()))) }
                            } @else {
                                strong { (w.t("Tutti i dispositivi di questa rete", "All devices on this network")) }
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
                a href=(place.address("/story")) aria-label={ (w.t("Cronologia", "History")) ": " (s.name) } { (w.t("Cronologia", "History")) }
                a href=(place.link()) aria-label={ (w.t("Autorizzazioni", "Permissions")) ": " (s.name) } { (w.t("Autorizzazioni", "Permissions")) }
            } }
            @if s.all_squash {
                p.note { (w.t("Tutti gli utenti sono trattati come un unico account: le autorizzazioni tra utenti non si applicano.", "All users are treated as a single account: permissions between users don't apply.")) }
            } @else if !s.root_squash {
                p.note.bad { (w.t("L'amministratore di ogni dispositivo può leggere e modificare i file di tutti gli utenti.", "The administrator of each device can read and change all users' files.")) }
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
                (_, 0) => { (w.t("Nessun dato di cui fare il backup", "No data to back up")) }
                (0, n) if unknown == n => { (w.t("Nessun backup verificato", "No verified backup")) }
                (0, _) if unknown > 0 => { (w.t("Manca un backup verificato", "A verified backup is missing")) }
                (0, _) => { (w.t("Backup regolari", "Backups on schedule")) }
                (1, 1) => { (w.t("Backup in ritardo", "Backup overdue")) }
                (1, _) => { (w.t("1 backup in ritardo", "1 backup overdue")) }
                (n, _) => { (n) " " (w.t("backup in ritardo", "backups overdue")) }
            }
        }
    };
    let head = html! {
        (title)
        @if behind > 0 { p { (w.t("Controlla che il disco di backup sia connesso e acceso. Non eliminare i backup esistenti.", "Check that the backup disk is connected and on. Don't delete existing backups.")) } }
    };
    let body = html! {
        @for (id, d) in v.datasets.iter().enumerate() {
            section {
                div.top {
                    h2 { (d.name) }
                    @let last = w.t("Ultimo backup verificato", "Last verified backup");
                    @let about = w.t("Sono inclusi solo i backup che il server ha riaperto e verificato. Quadrato: notte con backup. Punto arancione: notte senza backup. Le notti senza dati non compaiono.", "Only backups that the server reopened and verified are included. Square: night with a backup. Orange dot: night without one. Nights with no data are not shown.");
                    (beside(html! { p { @if let Some(at) = d.backup.proven { (value(last, &w.moment(at, v.now))) @if is_behind(d, v.now) { ", " strong { (w.t("in ritardo", "overdue")) } } } @else { strong { (w.t("nessun backup verificato", "no verified backup")) } } } }, info(w, &format!("last-{id}"), last, about)))
                }
                @if !d.backup.nights.is_empty() {
                    @let missed = d.backup.nights.iter().filter(|n| !n.1).count();
                    ol.nights {
                        @for (night, made) in &d.backup.nights {
                            li class=(if *made { "made" } else { "missed" }) title=(format!("{}: {}", w.day(*night, v.now), if *made { w.t("salvato e verificato", "saved and verified") } else { w.t("nessun backup", "no backup") })) {
                                span.hidden { (w.day(*night, v.now)) " " (if *made { w.t("completato", "completed") } else { w.t("non eseguito", "missed") }) }
                            }
                        }
                    }
                    div.axis aria-hidden="true" {
                        span { (w.day(d.backup.nights.first().map_or(v.now, |n| n.0), v.now)) }
                        span { (w.day(d.backup.nights.last().map_or(v.now, |n| n.0), v.now)) }
                    }
                    @if missed == 1 { p.missing { (w.t("1 backup non eseguito", "1 missed backup")) } }
                    @else if missed > 1 { p.missing { (missed) " " (w.t("backup non eseguiti", "missed backups")) } }
                }
            }
        }
        section {
            details { summary { (w.t("Ripristino", "Restore")) }
            p.lead { (w.t(
                "Il ripristino di un backup sostituisce tutti i dati, non un singolo file. I dati successivi al backup non sono inclusi. Si esegue dal terminale del server.", "Restoring a backup replaces all data, not a single file. Data added after the backup isn't included. It's done in the server's terminal.",
            )) }
            ol.steps {
                li { (w.t("Visualizza i backup disponibili:", "View the available backups:")) " " (command(&format!("sudo nerofs-backup status --in {}", w.t("DISCO", "DISK")))) }
                li { (w.t("Sposta i dati attuali in un'altra posizione, senza eliminarli.", "Move the current data to another location, without deleting it.")) }
                li { (w.t("Ripristina il backup. I comandi esatti sono nella guida, capitolo 7.", "Restore the backup. The exact commands are in the guide, section 7.")) }
            } }
        }
    };
    shell(
        w,
        me,
        &v.server,
        Page::Copies,
        head,
        w.t("Backup", "Backups"),
        body,
    )
}

pub(crate) fn role(w: &Words, r: Role) -> &str {
    match r {
        Role::Owner => w.t("Proprietario", "Owner"),
        Role::Operator => w.t("Amministratore", "Administrator"),
        Role::Viewer => w.t("Sola lettura", "Read-only"),
        Role::Person => w.t("Solo spazio personale", "Personal space only"),
    }
}

fn way_in(w: &Words, way: Way) -> &str {
    match way {
        Way::Passkey => "passkey",
        Way::NeroNet => names::NETWORK,
        Way::PasswordAndCode => w.t(
            "password e codice di verifica",
            "password and verification code",
        ),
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
        h1 { (w.t("Utenti", "Users")) }
    };
    let about = w.t(
        "Ruoli per questa console. L'accesso ai file si gestisce nelle cartelle condivise.",
        "Roles for this console. Access to files is managed in the shared folders.",
    );
    let head = beside(title, info(w, "people", w.t("Utenti", "Users"), about));
    let rights: [(&str, [bool; 3]); 5] = [
        (
            w.t(
                "Visualizza il proprio spazio e l'ultimo backup",
                "Views their own space and the last backup",
            ),
            [true, true, true],
        ),
        (
            w.t(
                "Visualizza avvisi, archiviazione, cartelle condivise e spazio di tutti gli utenti",
                "Views alerts, storage, shared folders and all users' space",
            ),
            [true, true, false],
        ),
        (
            w.t(
                "Visualizza e ripristina le versioni precedenti dei propri file",
                "Views and restores previous versions of their own files",
            ),
            [false, false, true],
        ),
        (
            w.t(
                "Invita utenti, modifica ruoli, disconnette sessioni",
                "Invites users, changes roles, signs users out",
            ),
            [true, false, false],
        ),
        (
            w.t(
                "Visualizza il contenuto dei file di altri utenti",
                "Views the content of other users' files",
            ),
            [false, false, false],
        ),
    ];
    let body = html! {
        section {
            div.top {
                h2 { (w.t("Account", "Accounts")) }
                @if me.role == Role::Owner { a.button href="/people/invite" { (w.t("Invita utente", "Invite user")) } }
            }
            ul.accounts {
                @for a in accounts {
                    li {
                        div { strong { (a.name) } span { (role(w, a.role)) } }
                        div.ways { span { @if a.closed { (w.t("accesso da reimpostare", "sign-in reset pending")) } @else { (a.ways.iter().map(|x| way_in(w, *x)).collect::<Vec<_>>().join(w.t(" o ", " or "))) } } span {
                            @if let Some(at) = a.last_seen { (value(w.t("Ultimo accesso", "Last sign-in"), &w.moment(at, now))) } @else { (w.t("nessun accesso", "never signed in")) }
                        } }
                        div.act {
                            @if a.sessions > 0 { a href={ "/person?name=" (encoded(&a.name)) } aria-label={ (a.sessions) " browser: " (a.name) } {
                                (a.sessions) " " (if a.sessions == 1 { w.t("sessione", "session") } else { w.t("sessioni", "sessions") })
                            } } @else { a href={ "/person?name=" (encoded(&a.name)) } aria-label={ (w.t("Gestisci", "Manage")) ": " (a.name) } { (w.t("Gestisci", "Manage")) } }
                        }
                    }
                }
                @for i in open {
                    li.waiting {
                        div { strong { (i.name) } span { (role(w, i.role)) } }
                        div.ways { span { (if i.again { w.t("codice di reimpostazione non utilizzato", "reset code not used") } else { w.t("invito non utilizzato", "invitation not used") }) } span { (w.valid(i.until, now)) } }
                        div.act { form method="post" action="/people/cancel" { input type="hidden" name="name" value=(i.name); @let revoke = if i.again { w.t("Revoca codice", "Revoke code") } else { w.t("Revoca invito", "Revoke invitation") }; button type="submit" aria-label={ (revoke) ": " (i.name) } { (revoke) } } }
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
                        @if yes { span.yes { (w.t("sì", "yes")) } span.as { (role(w, r)) } }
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
                        span { strong { @if e.who.is_empty() { (w.t("Utente sconosciuto", "Unknown user")) } @else { (e.who) } } " " (event(w, &e.what)) }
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
        w.t("Utenti", "Users"),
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
            w.t("ha effettuato l'accesso con", "signed in with"),
            way_in(w, *way)
        ),
        Event::Failed(n) => format!(
            "{}: {n} {}",
            w.t("accesso negato", "sign-in denied"),
            w.t("tentativi", "attempts")
        ),
        Event::WrongCode(n) => format!(
            "{}: {n} {}",
            w.t(
                "password corretta, codice di verifica errato", "correct password, incorrect verification code"
            ),
            w.t("tentativi", "attempts")
        ),
        Event::ClosedOutside => w
            .t(
                "non può accedere da Internet fino al prossimo accesso da casa: qualcuno conosce la password e sta provando i codici", "can't sign in from the internet until the next sign-in at home: someone knows the password and is trying codes",
            )
            .to_owned(),
        Event::Proved => w
            .t(
                "ha verificato la propria identità", "verified their identity",
            )
            .to_owned(),
        Event::OpenedRecord => w
            .t("ha aperto registro attività e autorizzazioni", "opened the audit log and permissions")
            .to_owned(),
        Event::BroughtBack => w
            .t(
                "ha ripristinato una versione precedente di un proprio file", "restored a previous version of one of their files",
            )
            .to_owned(),
        Event::NewPassword => w
            .t("ha cambiato la password", "changed their password")
            .to_owned(),
        Event::Arrived(r) => format!(
            "{}: {}",
            w.t(
                concat!("ha effettuato il primo accesso con ", login!()), concat!("signed in with ", login!(), " for the first time")
            ),
            role(w, *r)
        ),
        Event::RoleGiven(r) => format!(
            "{}: {}",
            w.t(
                concat!("ha ricevuto un nuovo ruolo da ", login!()), concat!("got a new role from ", login!())
            ),
            role(w, *r)
        ),
        Event::NotWelcome(why) => format!(
            "{}: {}",
            w.t(
                concat!("non ha potuto accedere con ", login!()), concat!("couldn't sign in with ", login!())
            ),
            match why {
                Reason::NoRole => w.t("nessun ruolo assegnato per questa console", "no role assigned for this console"),
                Reason::NameTaken => w.t("nome già usato da un altro utente", "name already used by another user"),
                Reason::Closed => w.t("reimpostazione dell'accesso in attesa", "sign-in reset pending"),
                Reason::NewKey => w.t("chiave di firma non accettata", "signing key not accepted"),
                Reason::BadToken => w.t("risposta non valida", "invalid response"),
            }
        ),
        Event::SharedEnded => w
            .t(
                concat!("è stato disconnesso: ", login!(), " non conferma più l'account"), concat!("was signed out: ", login!(), " no longer confirms the account"),
            )
            .to_owned(),
        Event::Connected(theirs) => format!(
            "{}: {theirs}",
            w.t(
                concat!("ha connesso ", login!(), ", con il nome utente"), concat!("connected ", login!(), ", with the username")
            )
        ),
        Event::ClosedShared => w
            .t(
                concat!("non può accedere con ", login!(), " per troppi codici errati, fino al prossimo accesso con la password di ", files!()), concat!("can't sign in with ", login!(), " after too many incorrect codes, until they use their ", files!(), " password"),
            )
            .to_owned(),
        Event::Disconnected => w
            .t(
                concat!("ha disconnesso ", login!()), concat!("disconnected ", login!()),
            )
            .to_owned(),
        Event::SharedOn => w
            .t(
                concat!("ha attivato ", login!(), " e accettato le chiavi di firma"), concat!("turned on ", login!(), " and accepted its signing keys"),
            )
            .to_owned(),
        Event::SharedOff => w
            .t(concat!("ha disattivato ", login!()), concat!("turned off ", login!()))
            .to_owned(),
        Event::Invited(who, r) => {
            format!("{} {who}: {}", w.t("ha invitato", "invited"), role(w, *r))
        }
        Event::NewAccess(who) => format!(
            "{} {who}",
            w.t(
                "ha reimpostato l'accesso di", "reset the sign-in of"
            )
        ),
        Event::NewAccessUsed => w
            .t("ha completato la reimpostazione dell'accesso", "completed the sign-in reset")
            .to_owned(),
        Event::RoleChanged(who, r) => format!(
            "{} {who}: {}",
            w.t("ha modificato il ruolo di", "changed the role of"),
            role(w, *r)
        ),
        Event::SessionsEnded(who) => format!(
            "{} {who}",
            w.t("ha disconnesso tutte le sessioni di", "signed out all sessions of")
        ),
        Event::Joined(r) => format!(
            "{}: {}",
            w.t("ha accettato l'invito", "accepted the invitation"),
            role(w, *r)
        ),
        Event::InvitationCancelled(who) => format!(
            "{} {who}",
            w.t("ha revocato l'invito di", "revoked the invitation for")
        ),
        Event::AlertAside(code, dataset) => format!(
            "{}: {code}, {dataset}",
            w.t("ha posticipato un avviso", "snoozed an alert")
        ),
        Event::AlertBack(code, dataset) => format!(
            "{}: {code}, {dataset}",
            w.t("ha riattivato un avviso", "unsnoozed an alert")
        ),
        Event::Removed(who) => format!("{} {who}", w.t("ha rimosso", "removed")),
        Event::SignedOut => w.t("si è disconnesso", "signed out").to_owned(),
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
    let title = w.t("Spazio personale", "Personal space");
    let body = html! {
        (top(w, me, &v.server, None, &[]))
        main #main { div.head {
            h1 { (title) }
            p { @if uid.is_none() { (w.t("Spazio non assegnato", "Space not assigned")) } @else if mine.is_empty() && unsure { (w.t("Spazio sconosciuto", "Unknown space")) } @else if mine.is_empty() { (w.t("Nessun file", "No files")) } @else { (w.size(used)) " " (w.t("su", "on")) " " (v.server) } }
            @if uid.is_none() { p { (w.t("Chiedi a un proprietario di assegnarlo dalla pagina Utenti.", "Ask an owner to assign it on the Users page.")) } }
        } div.body {
            @for (id, (d, p)) in mine.iter().enumerate() {
                section {
                    h2 { (d.name) }
                    @if let Some(l) = p.limit {
                        @let s = percent(p.space, l);
                        svg.gauge.big class=[(s >= 90.0).then_some("near")] aria-hidden="true" { rect.rail width="100%" height="100%" {} rect.used width=(at(s)) height="100%" {} }
                        @let used = html! { p { (w.size(p.space)) " " (w.t("di", "of")) " " (w.size(l)) ", " (w.count(p.files)) " " (w.t("file", "files")) } };
                        @if p.space >= l { (used) p { strong { (w.t("Quota raggiunta: i nuovi file vengono rifiutati, quelli esistenti restano.", "Quota reached: new files are rejected, existing ones stay.")) } } }
                        @else { (beside(used, info(w, &format!("limit-{id}"), w.t("Quota", "Quota"), w.t("Se raggiungi la quota, i nuovi file vengono rifiutati e quelli esistenti restano.", "If you reach the quota, new files are rejected and existing ones stay.")))) }
                    } @else { p { (w.size(p.space)) ", " (w.count(p.files)) " " (w.t("file", "files")) } }
                    (beside(html! { p.state { @if let Some(at) = d.backup.proven { @let late = is_behind(d, v.now); (sign(if late { "warning" } else { "good" })) span { (w.t("Backup", "Backup")) " " (w.moment(at, v.now)) @if late { ", " strong { (w.t("in ritardo", "overdue")) } } } } @else { (sign("unknown")) span { (w.t("Nessun backup verificato", "No verified backup")) } } } }, info(w, &format!("backup-{id}"), w.t("Backup", "Backup"), w.t("Serve in caso di guasto del disco: ripristina tutti i dati insieme, non un singolo file.", "For disk failures: it restores all data together, not a single file."))))
                }
            }
            @if let Some(address) = files.address.filter(|_| uid.is_some()) { (open_files(w, address)) }
            @if unsure { p.note { (w.t("Alcuni volumi non comunicano l'utilizzo per utente: i dati potrebbero essere incompleti.", "Some volumes don't report usage per user: the data may be incomplete.")) } }
            @if uid.is_some() { section {
                h2 { (w.t("File eliminato o danneggiato", "Deleted or damaged file")) }
                @if finds && files.home { p.connect { a.button href="/past" { (w.t("Ripristina file", "Restore files")) } } }
                @else if finds { p.lead { (w.t(concat!("Il ripristino è disponibile solo da casa o tramite ", network!(), ", non da Internet."), concat!("Restore is available only at home or through ", network!(), ", not from the internet."))) } }
                @else { p.lead { (w.t("Contatta subito un proprietario.", "Contact an owner right away.")) } }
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
            li { strong { "iPhone, iPad" } " " (w.t("App File, Sfoglia, i tre puntini in alto, «Connessione al server». Inserisci l'indirizzo qui sopra.", "Files app, Browse, the three dots at the top, “Connect to Server”. Enter the address above.")) }
            li { strong { "Mac" } " " (w.t("Finder, menu Vai, «Connessione al server». Inserisci lo stesso indirizzo.", "Finder, Go menu, “Connect to Server”. Enter the same address.")) }
            li { strong { "Windows" } " " (w.t("Esplora file: nella barra dell'indirizzo inserisci", "File Explorer: in the address bar enter")) " " (command(&windows)) }
        }
        p { (w.t(concat!("Usa il nome utente e la password dei file, diversi da quelli della console: li fornisce un proprietario. Fuori casa attiva prima ", network!(), "."), concat!("Use your file username and password, which are different from the console's: an owner provides them. Away from home, turn on ", network!(), " first."))) }
    } } }
}

/// The server does not answer. Nothing old is shown in its place.
#[must_use]
pub fn silent(w: &Words, me: &Me, server: &str) -> Html {
    let title = w.t("Il server non risponde", "The server isn't responding");
    let body = html! {
        p { (w.t(concat!(files!(), " è spento, in avvio o bloccato. La pagina riprova automaticamente."), concat!(files!(), " is off, starting or not responding. This page retries automatically."))) }
        p { (w.t("Se il problema dura più di qualche minuto, esegui sul server:", "If the problem lasts more than a few minutes, run on the server:")) " " (command("systemctl status nerofs")) }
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
