// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The page of the backups: what there is, when the next one comes, and the way to the first one.
//!
//! It starts nothing and changes nothing. What it does not know it says, and never calls good.

use crate::model::{Backups, Made, Time, View};
use crate::pages::{Me, Page, at, beside, command, info, is_behind, percent, shell, sign, value};
use crate::text::Words;
use maud::{Html, html};

/// So many backups are in sight; the older ones unfold.
const SHOWN: usize = 7;

/// Backups: how old the newest is, and night by night.
#[must_use]
pub fn page(w: &Words, me: &Me, v: &View) -> Html {
    let behind = v.datasets.iter().filter(|d| is_behind(d, v.now)).count();
    let unknown = v
        .datasets
        .iter()
        .filter(|d| d.backup.proven.is_none())
        .count();
    let known = v.backups.as_ref();
    let automatic = known.and_then(|b| b.nightly);
    let first = !v.datasets.is_empty() && unknown == v.datasets.len() && automatic != Some(true);
    // Good dates alone are not "on schedule" when no next backup can come.
    let lost = known.is_some_and(|b| b.disk.is_none());
    let off = automatic == Some(false);
    let calm = behind == 0 && unknown == 0 && !v.datasets.is_empty();
    let title = html! {
        h1 {
            @match (behind, v.datasets.len()) {
                (_, 0) => { (w.t("Nessun dato da salvare", "No data to back up")) }
                (0, n) if unknown == n => { (w.t("Nessun backup verificato", "No verified backup")) }
                (0, _) if unknown > 0 => { (w.t("Manca un backup verificato", "A verified backup is missing")) }
                (0, _) if lost => { (w.t("Disco di backup non trovato", "Backup disk not found")) }
                (0, _) if off => { (w.t("Backup automatico non attivo", "Automatic backup off")) }
                (0, _) => { (w.t("Backup regolari", "Backups on schedule")) }
                (1, 1) => { (w.t("Backup in ritardo", "Backup overdue")) }
                (1, _) => { (w.t("1 backup in ritardo", "1 backup overdue")) }
                (n, _) => { (n) " " (w.t("backup in ritardo", "backups overdue")) }
            }
        }
    };
    let head = html! {
        (title)
        @if behind > 0 || (calm && lost) { p { (advice(w, known)) } }
        @if let Some(b) = known { (next(w, v.now, b, first, calm && off && !lost)) }
    };
    let body = html! {
        @if first { (begin(w, v)) }
        @if let Some(b) = known { (disk(w, v.now, b, first)) }
        @for (id, d) in v.datasets.iter().enumerate() {
            section {
                div.top {
                    h2 { (d.name) }
                    @let last = w.t("Ultimo backup verificato", "Last verified backup");
                    @let about = w.t("Sono inclusi solo i backup ripristinati per prova con esito positivo. Quadrato: notte con backup verificato. Punto arancione: notte senza. Le notti senza informazioni non compaiono.", "Only backups that passed a test restore are included. Square: night with a verified backup. Orange dot: night without one. Nights with no information aren't shown.");
                    (beside(html! { p { @if let Some(at) = d.backup.proven { (value(last, &w.moment(at, v.now))) @if is_behind(d, v.now) { ", " strong { (w.t("in ritardo", "overdue")) } } } @else { strong { (w.t("nessun backup verificato", "no verified backup")) } } } }, info(w, &format!("last-{id}"), last, about)))
                }
                @if !d.backup.nights.is_empty() {
                    @let missed = d.backup.nights.iter().filter(|n| !n.1).count();
                    ol.nights {
                        @for (night, made) in &d.backup.nights {
                            li class=(if *made { "made" } else { "missed" }) title=(format!("{}: {}", w.day(*night, v.now), if *made { w.t("backup verificato", "verified backup") } else { w.t("nessun backup verificato", "no verified backup") })) {
                                span.hidden { (w.day(*night, v.now)) " " (if *made { w.t("backup verificato", "verified backup") } else { w.t("nessun backup verificato", "no verified backup") }) }
                            }
                        }
                    }
                    div.axis aria-hidden="true" {
                        span { (w.day(d.backup.nights.first().map_or(v.now, |n| n.0), v.now)) }
                        span { (w.day(d.backup.nights.last().map_or(v.now, |n| n.0), v.now)) }
                    }
                    @if missed == 1 { p.missing { (w.t("1 notte senza backup verificato", "1 night without a verified backup")) } }
                    @else if missed > 1 { p.missing { (missed) " " (w.t("notti senza backup verificato", "nights without a verified backup")) } }
                }
            }
        }
        @if let Some(b) = known.filter(|b| !b.made.is_empty()) { (list(w, v, b)) }
        section {
            details { summary { (w.t("Ripristino", "Restore")) }
            p.lead { (w.t(
                "Il ripristino riguarda tutti i dati, non un singolo file. Le modifiche successive al backup non sono incluse. Si esegue dal terminale del server.", "Restoring covers all data, not a single file. Changes made after the backup aren't included. Run it in the server's terminal.",
            )) }
            ol.steps {
                li { (w.t("Visualizza i backup disponibili:", "View the available backups:")) " " (command(&format!("sudo nerofs-backup status --in {}", place(w)))) " " (replace(w)) }
                li { (w.t("Disconnetti tutti i dispositivi, poi arresta il servizio:", "Disconnect all devices, then stop the service:")) " " (command("sudo systemctl stop nerofs")) }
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

/// Where `nerofs-backup setup` puts them, with a word for the disk that is to be replaced.
fn place(w: &Words) -> &str {
    w.t("DISCO/nerofs", "DISK/nerofs")
}

fn replace(w: &Words) -> &str {
    w.t(
        "Sostituisci DISCO con il percorso del disco.",
        "Replace DISK with the path of the disk.",
    )
}

/// For how many more there is room, if that is known.
fn room_for(b: &Backups) -> Option<u64> {
    // One with a stop takes as much room as the one before. What a live one takes nobody knows before.
    b.disk
        .zip(b.made.first().filter(|m| !m.live && m.size > 0))
        .map(|(room, last)| room.free / last.size)
        // For a year and more it says nothing that helps.
        .filter(|n| *n < 365)
}

/// What to do about a backup that is late, or cannot come; `None` if only the log can tell.
pub(crate) fn remedy<'w>(w: &'w Words, known: Option<&Backups>) -> Option<&'w str> {
    match known.filter(|b| b.disk.is_some()) {
        None => Some(w.t("Controlla che il disco di backup sia collegato e acceso. Non eliminare i backup esistenti.", "Check that the backup disk is connected and powered on. Don't delete existing backups.")),
        Some(b) if room_for(b) == Some(0) => Some(w.t("Libera spazio sul disco di backup: elimina i backup meno recenti, ma conserva l'ultimo verificato di ogni contenuto.", "Free up space on the backup disk: delete older backups, but keep the last verified one of each content.")),
        Some(_) => None,
    }
}

fn advice(w: &Words, known: Option<&Backups>) -> Html {
    html! {
        @if let Some(what) = remedy(w, known) { (what) }
        @else { (w.t("Per vedere il motivo:", "To see why:")) " " (command("sudo journalctl -u nerofs-backup -n 30")) }
    }
}

/// When the next one comes, under the title.
fn next(w: &Words, now: Time, b: &Backups, first: bool, titled: bool) -> Html {
    let coming = b.next.filter(|at| *at > now);
    html! {
        @match (b.nightly, coming) {
            (Some(true), Some(at)) => { p { (w.t("Prossimo backup:", "Next backup:")) " " (w.ahead(at, now)) } }
            (Some(true), None) => { p { (w.t("Backup automatico attivo", "Automatic backup on")) } }
            (Some(false), _) if !first => {
                @if !titled { p { strong { (w.t("Backup automatico non attivo", "Automatic backup off")) } } }
                p { (w.t("Per attivarlo:", "To turn it on:")) " " (command("sudo systemctl enable --now nerofs-backup.timer nerofs-backup-check.timer")) }
            }
            _ => {}
        }
    }
}

/// What is left to do until the first backup.
fn begin(w: &Words, v: &View) -> Html {
    let title = w.t("Attiva il backup", "Turn on backups");
    let about = w.t("Il comando controlla il disco e chiede conferma. Poi crea il primo backup e lo ripristina per prova in una cartella temporanea. Il backup notturno si attiva solo se la prova riesce.", "The command checks the disk and asks for confirmation. It then creates the first backup and restores it to a temporary folder as a test. The nightly backup turns on only if the test succeeds.");
    let seen = v.backups.as_ref().is_some_and(|b| b.disk.is_some());
    let keys: Vec<&str> = v
        .datasets
        .iter()
        .filter(|d| {
            d.keys
                .is_some_and(|k| k.copied != Some(true) || !k.root_shown)
        })
        .map(|d| d.name.as_str())
        .collect();
    html! {
        section {
            (beside(html! { h2 { (title) } }, info(w, "begin", title, about)))
            ol.steps {
                @if !seen { li { (w.t("Collega un disco diverso da quelli del sistema e dei dati, formattato in ext4 o XFS, con montaggio automatico all'avvio. La formattazione elimina i dati presenti sul disco. In una macchina virtuale, aggiungi un disco virtuale che si trovi su un altro disco fisico.", "Connect a disk other than those of the system and the data, formatted as ext4 or XFS and mounted automatically at startup. Formatting deletes the data on the disk. In a virtual machine, add a virtual disk that is stored on another physical disk.")) } }
                @if !keys.is_empty() { li { (w.t("Crea e verifica la copia delle chiavi: senza, i backup dei dati cifrati non si possono ripristinare. Guida, capitolo 6.2.", "Create and check the key copy. Without it, backups of encrypted data can't be restored. Guide, section 6.2.")) " " (keys.join(", ")) } }
                li { (w.t("Visualizza i dischi disponibili:", "View the available disks:")) " " (command("sudo nerofs-backup setup")) }
                li { (w.t("Crea il primo backup. Le cartelle condivise non sono disponibili durante la copia, ora e ogni notte dalle 02:00.", "Create the first backup. The shared folders are unavailable during the copy, now and every night from 02:00.")) " " (command(&format!("sudo nerofs-backup setup --to {}", place(w)))) " " (replace(w)) }
            }
        }
    }
}

/// The backup disk: whether it is there, and for how many more there is room.
fn disk(w: &Words, now: Time, b: &Backups, first: bool) -> Html {
    let title = w.t("Disco di backup", "Backup disk");
    let about = w.t("Stato all'ultimo controllo. I backup meno recenti non vengono eliminati automaticamente. Conserva sempre l'ultimo backup verificato di ogni contenuto.", "Status at the last check. Older backups aren't deleted automatically. Always keep the last verified backup of each content.");
    let more = room_for(b);
    let open = b
        .unfinished
        .filter(|begun| b.made.first().is_none_or(|m| *begun > m.at));
    html! {
        @if !first || b.disk.is_some() || !b.made.is_empty() { section {
            (beside(html! { h2 { (title) } }, info(w, "backup-disk", title, about)))
            @if let Some(room) = b.disk {
                @let share = percent(room.used(), room.total);
                svg.gauge.big class=[(more == Some(0) || share >= 90.0).then_some("near")] aria-hidden="true" { rect.rail width="100%" height="100%" {} rect.used width=(at(share)) height="100%" {} }
                p { (w.size(room.free)) " " (w.t("liberi su", "free of")) " " (w.size(room.total)) }
                @match more {
                    Some(0) => { p.missing { (w.t("Spazio insufficiente per il prossimo backup", "Not enough space for the next backup")) } }
                    Some(1) => { p { (w.t("Spazio per 1 altro backup", "Space for 1 more backup")) } }
                    Some(n) => { p { (w.t("Spazio per altri", "Space for")) " " (w.count(n)) " " (w.t("backup", "more backups")) } }
                    None => {}
                }
            } @else { p.missing { (w.t("Disco non trovato", "Disk not found")) } }
            @if let Some(begun) = open { p { (w.t("Backup non completato, avviato", "Backup not completed, started")) " " (w.moment(begun, now)) } }
            @if b.unreadable > 0 {
                @let what = w.t("Backup illeggibili", "Unreadable backups");
                (beside(html! { p.missing { (what) ": " (w.count(b.unreadable)) } }, info(w, "unreadable", what, w.t("Questi backup sono incompleti o danneggiati e non sono nell'elenco. Crea un nuovo backup e verifica il disco prima di eliminarli.", "These backups are incomplete or damaged and aren't in the list. Create a new backup and check the disk before you delete them."))))
            }
            p.note { (w.t("Ultimo controllo:", "Last check:")) " " (w.moment(b.checked, now)) }
        } }
    }
}

/// Every backup there is, the newest first.
fn list(w: &Words, v: &View, b: &Backups) -> Html {
    let title = w.t("Backup disponibili", "Available backups");
    let about = w.t("Verificato: ripristinato per prova con esito positivo. Non verificato: prova non eseguita o non riuscita. Danneggiato: file danneggiati sul disco di backup. Originali danneggiati: file già danneggiati sul server al momento del backup. A caldo: creato senza interrompere il servizio; questi backup condividono i dati invariati, quindi insieme occupano meno della somma.", "Verified: passed a test restore. Not verified: not tested, or the test failed. Damaged: files damaged on the backup disk. Damaged originals: files that were already damaged on the server at the time of the backup. Live: created without interrupting the service; these backups share unchanged data, so together they take less space than the sum.");
    let (near, far) = b.made.split_at(b.made.len().min(SHOWN));
    let several = v.datasets.len() > 1;
    let table = |rows: &[Made]| {
        html! { table.backups {
            thead { tr { th { (w.t("Data", "Date")) } @if several { th { (w.t("Contenuto", "Content")) } } th { (w.t("Stato", "Status")) } th.n { (w.t("Dimensione", "Size")) } } }
            tbody { @for m in rows { tr {
                th scope="row" { (w.moment(m.at, v.now)) @if m.live { " " span.live { (w.t("a caldo", "live")) } } }
                @if several { td { @if m.datasets.is_empty() { (w.t("altri dati", "other data")) } @else { (m.datasets.join(", ")) } } }
                td { (state(w, m)) }
                td.n { (w.size(m.size)) }
            } } }
        } }
    };
    html! {
        section {
            (beside(html! { h2 { (title) } }, info(w, "backup-list", title, about)))
            (table(near))
            @if !far.is_empty() { details { summary { (w.t("Meno recenti", "Older")) " (" (w.count(far.len() as u64)) ")" } (table(far)) } }
            @if b.older > 0 { p.note { (w.t("Altri backup non elencati:", "More backups, not listed:")) " " (w.count(b.older)) } }
        }
    }
}

fn state(w: &Words, m: &Made) -> Html {
    let (kind, text) = if m.damaged > 0 {
        ("warning", w.t("Danneggiato", "Damaged"))
    } else if m.damaged_before > 0 {
        ("warning", w.t("Originali danneggiati", "Damaged originals"))
    } else if m.proven {
        ("good", w.t("Verificato", "Verified"))
    } else {
        ("unknown", w.t("Non verificato", "Not verified"))
    };
    html! { span.state { (sign(kind)) span { (text) } } }
}
