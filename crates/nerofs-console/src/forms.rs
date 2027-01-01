// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages with a form: the door, invitations, one's own account and one person. Every form works
//! without the script.

use std::collections::{BTreeMap, BTreeSet};

use maud::{Html, html};
use qrcodegen::{QrCode, QrCodeEcc};

use crate::goal::Goal;
use crate::model::{Account, Role, Time, Way};
use crate::names::{self, files, login, network};
use crate::oidc::Connection;
use crate::pages::{
    MARK, Me, OFFERED, Page, beside, called, command, document, info, leading, role, shell,
};
use crate::secret::{AppSecret, MIN_PASSWORD};
use crate::store::{Invitation, Seen};
use crate::text::{Lang, Theme, Words};

/// What went wrong with the last form, in words for whoever filled it in.
pub type Trouble<'a> = Option<&'a str>;

fn trouble(t: Trouble<'_>) -> Html {
    html! { @if let Some(t) = t { p.trouble role="alert" { (t) } } }
}

fn door(w: &Words, server: &str, title: &str, body: Html) -> Html {
    document(
        w,
        title,
        "out",
        html! { main #main.door { p.word { (MARK) (names::FILES) } @if !server.is_empty() { p.name { (server) } } (body) } },
    )
}

/// The page to which a form leads in the end. The server checks it again when it comes back.
fn leads_to(goal: &Goal) -> Html {
    html! { input type="hidden" name="to" value=(goal.link()); }
}

/// Words in a row, of which one is chosen by pressing it; the present one is marked. A value, its name, whether it is
/// the present one, and its language if it is not that of the page.
fn choice<'a>(
    field: &str,
    all: impl Iterator<Item = (&'a str, &'a str, bool, Option<&'a str>)>,
) -> Html {
    html! { div.row { @for (value, name, now, lang) in all {
        button type="submit" name=(field) value=(value) lang=[lang] aria-pressed=(if now { "true" } else { "false" }) { (name) }
    } } }
}

fn languages(w: &Words) -> Html {
    let all = Lang::ALL.map(|l| (l.code(), l.name(), l == w.lang, Some(l.code())));
    choice("language", all.into_iter())
}

/// How the sign-in page stands.
pub struct Entry<'a> {
    /// The name of the machine, or nothing for the internet.
    pub server: &'a str,
    /// Whether nobody has ever come in.
    pub new: bool,
    /// The name of the shared sign-in, if it is on.
    pub shared: Option<&'a str>,
    /// Whether this browser had a session that is over.
    pub over: bool,
    /// The page that opens afterwards.
    pub goal: &'a Goal,
}

/// The sign-in.
#[must_use]
pub fn sign_in(w: &Words, entry: &Entry<'_>, t: Trouble<'_>) -> Html {
    let (new, goal) = (entry.new, entry.goal);
    let title = w.t("Accedi", "Sign in");
    let body = html! {
        form method="post" action="/sign-in" {
            h1 { (title) }
            (trouble(t))
            (leads_to(goal))
            @if entry.over && t.is_none() { p { (w.t("Sessione scaduta. Accedi di nuovo.", "Session expired. Sign in again.")) } }
            @if new { p { (w.t("Nessun utente. Nel terminale del server esegui questo comando, con il tuo nome al posto di NAME:", "No users yet. In the server's terminal, run this command with your name in place of NAME:")) } p { (command(FIRST)) } p { (w.t("Riceverai un codice. Inseriscilo in «Ho un invito», qui sotto.", "You'll get a code. Enter it in “I have an invitation” below.")) } }
            label { (w.t("Nome utente", "Username")) input name="name" autocomplete="username" autocapitalize="none" maxlength="64" required; }
            label { "Password" input name="password" type="password" autocomplete="current-password" required; }
            label { (w.t("Codice di verifica", "Verification code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            button.go type="submit" { (title) }
        }
        @if let Some(name) = entry.shared { p { a.button.quiet href=(goal.through("/oidc/start")) { (w.t("Accedi con", "Sign in with")) " " (name) } } }
        p { a href=(goal.through("/welcome")) { (w.t("Ho un invito", "I have an invitation")) } }
        @if !new { details { summary { (w.t("Non riesci ad accedere?", "Can't sign in?")) }
            p { (w.t("Chiedi a un proprietario di reimpostare il tuo accesso nella pagina «Utenti». Se sei l'unico proprietario, reimpostalo dal server come indicato nel capitolo 5.8 della guida.", "Ask an owner to reset your sign-in on the “Users” page. If you're the only owner, reset it on the server as shown in section 5.8 of the guide.")) }
        } }
        form method="post" action="/sign-in/language" {
            (leads_to(goal))
            fieldset { legend.hidden { (w.t("Lingua", "Language")) } (languages(w)) }
        }
    };
    door(w, entry.server, title, body)
}

/// A page that goes on by itself. A redirect would not do: after one from another site the browser keeps our
/// cookie back, and our own forms may not lead elsewhere.
#[must_use]
pub fn onward(w: &Words, to: &str, title: &str) -> Html {
    let body = html! {
        main #main.door { p.word { (MARK) (names::FILES) } h1 { (title) } p { a href=(to) { (w.t("Continua", "Continue")) } } }
    };
    leading(w, title, "out", Some((0, to)), body)
}

/// After an account was connected: with whom. It does not go on by itself, so that a mistake is seen.
#[must_use]
pub fn connected(w: &Words, shared: &str, theirs: &str) -> Html {
    let title = w.t("Connesso", "Connected");
    let body = html! {
        main #main.door { p.word { (MARK) (names::FILES) } h1 { (title) }
            p { (w.t("Il tuo account è connesso a", "Your account is connected to")) " " (shared) (w.t(", con il nome utente ", ", with the username ")) strong { (theirs) } "." }
            p { (w.t("Se non sei stato tu, disconnettilo subito in «Il mio account» o contatta un proprietario.", "If this wasn't you, disconnect it right away in “My account” or contact an owner.")) }
            p { a.button href="/me" { (w.t("Continua", "Continue")) } }
        }
    };
    document(w, title, "out", body)
}

/// The code of the app, for an owner whom the shared sign-in sent.
#[must_use]
pub fn owner_code(w: &Words, server: &str, shared: &str, goal: &Goal, t: Trouble<'_>) -> Html {
    let title = w.t("Codice di verifica richiesto", "Verification code required");
    let body = html! {
        form method="post" action="/oidc/code" {
            h1 { (title) }
            (trouble(t))
            p { (shared) " " (w.t("ha verificato la tua identità. Come proprietario, inserisci anche il codice dell'app di autenticazione.", "has verified your identity. As an owner, also enter the code from your authenticator app.")) }
            label { (w.t("Codice di verifica", "Verification code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus; }
            button.go type="submit" { (w.t("Accedi", "Sign in")) }
        }
        p { a href=(goal.through("/sign-in")) { (w.t("Accedi con la password", "Sign in with your password")) } }
    };
    door(w, server, title, body)
}

/// Password and code once more, before something that matters.
pub(crate) fn proof(w: &Words) -> Html {
    html! {
        label { (w.t("Password", "Password")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
        label { (w.t("Codice di verifica", "Verification code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
    }
}

/// The same with the reason, for what decides who comes in.
fn confirm(w: &Words, id: &str) -> Html {
    let title = w.t("Verifica la tua identità", "Verify your identity");
    html! { fieldset #(id) { legend { (title) } (proof(w)) } }
}

/// The shared sign-in as a heading, with the name of the service that does it.
fn single(w: &Words, name: &str) -> String {
    format!("{} ({name})", w.t("Single Sign-On", "Single sign-on"))
}

/// What an owner sees of the shared sign-in.
pub struct Shared<'a> {
    /// How it is called.
    pub name: &'a str,
    /// What counts now.
    pub on: Option<&'a Connection>,
    /// What it says now, if somebody looked.
    pub found: Option<&'a Connection>,
    /// What is wrong.
    pub trouble: Option<&'a str>,
    /// Whether what an owner accepted cannot be read.
    pub damaged: bool,
}

/// The settings of the shared sign-in, for an owner.
#[must_use]
pub fn shared(w: &Words, me: &Me, server: &str, now: Time, s: &Shared<'_>, t: Trouble<'_>) -> Html {
    let name = s.name;
    let keys = |c: &Connection| {
        html! { ul { @for k in &c.keys {
            li { code { (k.thumbprint()) } @if s.found.is_some() && s.on.is_some_and(|on| !on.keys.contains(k)) { " " strong { (w.t("nuova", "new")) } } }
        } } }
    };
    let about = called(
        w,
        w.t(
            concat!(
                "Un unico account per tutte le applicazioni. I ruoli si assegnano in ",
                login!(),
                ". Proprietari e spazi si gestiscono solo qui."
            ),
            concat!(
                "One account for all applications. Roles are assigned in ",
                login!(),
                ". Owners and spaces are managed only here."
            ),
        ),
    );
    let body = html! {
        (trouble(t))
        (trouble(s.trouble))
        section {
        p { (called(w, w.t(concat!("Un utente bloccato in ", login!(), " non può più accedere alla console, ma la sua password dei file resta valida. Rimuovila sul server con"), concat!("A user blocked in ", login!(), " can no longer sign in to the console, but their file password still works. Remove it on the server with")))) " " (command(&format!("sudo nerofs-smb-bridge remove-user {}", w.t("NOME", "NAME")))) (w.t(", o per uno spazio con ", ", or for a space with ")) (command(&format!("sudo nerofs space close {}", w.t("NOME", "NAME")))) }
        @if let Some(c) = s.on {
            p { (w.t("Attivato da", "Turned on by")) " " (c.by) ", " (w.moment(c.at, now)) ". " (if c.passwords {
                w.t(concat!("Gli utenti connessi possono accedere anche con la password di ", files!(), "."), concat!("Connected users can also sign in with their ", files!(), " password."))
            } else {
                w.t(concat!("Gli utenti connessi non possono accedere con la password di ", files!(), ". I proprietari possono sempre farlo."), concat!("Connected users can't sign in with their ", files!(), " password. Owners always can."))
            }) }
            h2 { (w.t("Chiavi di firma accettate", "Accepted signing keys")) }
            (keys(c))
        } @else if !s.damaged {
            p { (w.t(concat!("Non attivo. Per accedere alla console servono la password di ", files!(), " e il codice di verifica."), concat!("Off. To sign in to the console, use your ", files!(), " password and a verification code."))) }
        }
        }
        @if let Some(c) = s.found {
            form method="post" action="/people/shared/on" {
                h2 { (w.t("Verifica delle chiavi di firma", "Signing key verification")) }
                p { (w.t("Queste chiavi confermano l'identità del servizio a cui è connessa la console. Nel terminale del server di", "These keys confirm the identity of the service the console is connected to. In the terminal of the server running")) " " (name) (w.t(" esegui ", ", run ")) (command(&format!("sudo neroid-product show {}", c.client))) (w.t(". Le chiavi devono essere identiche. Se sono diverse, fermati: la connessione potrebbe essere intercettata.", ". The keys must be identical. If they differ, stop: the connection may be intercepted.")) }
                (keys(c))
                @if s.on.is_some_and(|on| !on.has_keys(&c.keys)) { p { (w.t("Le chiavi sono cambiate. Se le accetti, chi ha effettuato l'accesso in questo modo dovrà accedere di nuovo.", "The keys have changed. If you accept them, users who signed in this way will have to sign in again.")) } }
                input type="hidden" name="mark" value=(c.mark());
                label.choice { input type="checkbox" name="passwords" value="yes" checked[s.on.is_some_and(|c| c.passwords)]; span { (called(w, w.t(concat!("Consenti agli utenti connessi di accedere anche con la password di ", files!(), ". Chi è bloccato in ", login!(), " potrà continuare a usarla."), concat!("Let connected users also sign in with their ", files!(), " password. Anyone blocked in ", login!(), " will still be able to use it.")))) } }
                label.choice { input type="checkbox" name="same" value="yes" required; span { (w.t("Le chiavi corrispondono", "The keys match")) } }
                (proof(w))
                button type="submit" { (called(w, w.t("Attiva", "Turn on"))) }
            }
        } @else {
            form method="post" action="/people/shared/look" {
                @let read = if s.on.is_some() { w.t("Rileggi chiavi", "Read keys again") } else { w.t("Leggi chiavi", "Read keys") };
                (beside(html! { button type="submit" { (read) } }, info(w, "read", read, w.t("L'accesso non viene ancora attivato. Potrai farlo dopo aver confrontato le chiavi.", "This doesn't turn sign-in on yet. You can do that after comparing the keys."))))
            }
        }
        @if s.on.is_some() || s.damaged {
            form method="post" action="/people/shared/off" {
                @let off = w.t("Disattiva", "Turn off");
                h2 { (off) }
                p { strong { (w.t(concat!("Chi non ha una password di ", files!(), " non potrà più accedere."), concat!("Users without a ", files!(), " password will no longer be able to sign in."))) } }
                p { (w.t(concat!("Le sessioni aperte in questo modo terminano subito. Chi ha una password di ", files!(), " potrà usarla di nuovo, anche se è bloccato lì."), concat!("Sessions opened that way end at once. Users with a ", files!(), " password can use it again, even if they are blocked there."))) }
                (proof(w))
                button.danger type="submit" { (w.t("Disattiva", "Turn off")) }
            }
        }
    };
    shell(
        w,
        me,
        server,
        Page::People,
        beside(html! { h1 { (name) } }, info(w, "shared", name, &about)),
        name,
        body,
    )
}

/// The command that lets the first owner in.
const FIRST: &str = "sudo -u nerofs-console nerofs-console invite --role owner --name NAME";

/// Where the code of an invitation goes. `goal`: the page that opens at the end.
#[must_use]
pub fn welcome(w: &Words, server: &str, goal: &Goal, t: Trouble<'_>) -> Html {
    let title = w.t("Accetta invito", "Accept invitation");
    let body = html! {
        form method="post" action="/welcome" {
            h1 { (title) }
            (trouble(t))
            (leads_to(goal))
            label { (w.t("Codice di invito", "Invitation code")) input name="invitation" data-from-link autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="40" required; }
            button.go type="submit" { (w.t("Avanti", "Next")) }
        }
    };
    door(w, server, title, body)
}

fn qr(text: &str, label: &str) -> Html {
    let Ok(code) = QrCode::encode_text(text, QrCodeEcc::Medium) else {
        return html! {};
    };
    let size = code.size();
    let mut path = String::new();
    for y in 0..size {
        for x in (0..size).filter(|x| code.get_module(*x, y)) {
            path.push_str(&format!("M{x} {y}h1v1h-1z"));
        }
    }
    let side = size + 8;
    html! { svg.qr role="img" aria-label=(label) viewBox=(format!("-4 -4 {side} {side}")) {
        rect x="-4" y="-4" width=(side) height=(side) fill="#fff" {}
        path d=(path) fill="#000" {}
    } }
}

/// A password and an app for whoever holds `code`. `goal`: the page that opens at the end.
#[must_use]
pub fn join(
    w: &Words,
    server: &str,
    code: &str,
    invitation: &Invitation,
    app: &AppSecret,
    goal: &Goal,
    t: Trouble<'_>,
) -> Html {
    let title = format!("{} {}", w.t("Ciao", "Hello"), invitation.name);
    let body = html! {
        form method="post" action="/join" {
            (beside(html! { h1 { (title) } }, info(w, "why", w.t("Autenticazione a due fattori", "Two-factor authentication"), w.t("L'app genera sul telefono un codice che cambia ogni 30 secondi. Chi conosce solo la password non può accedere.", "The app generates a code on your phone that changes every 30 seconds. Someone who knows only the password can't sign in."))))
            (trouble(t))
            (leads_to(goal))
            input type="hidden" name="invitation" value=(code);
            // A password manager keeps the name with the password.
            input.hidden name="name" autocomplete="username" value=(invitation.name) readonly tabindex="-1" aria-hidden="true";
            p { (w.t("Scansiona il codice QR con un'app di autenticazione sul telefono. Puoi usare Password su iPhone o Google Authenticator su Android.", "Scan the QR code with an authenticator app on your phone. You can use Passwords on iPhone or Google Authenticator on Android.")) }
            (qr(&app.uri(server, &invitation.name), w.t("Codice QR per l'app", "QR code for the app")))
            p { a href=(app.uri(server, &invitation.name)) { (w.t("Apri l'app su questo telefono", "Open the app on this phone")) } }
            details { summary { (w.t("Inserimento manuale", "Manual entry")) } p { (w.t("Inserisci questa chiave nell'app:", "Enter this key in the app:")) " " code { (app.text()) } } }
            label { (w.t("Codice di verifica", "Verification code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            (new_password(w, "password"))
            button.go type="submit" { (w.t("Accedi", "Sign in")) }
        }
    };
    door(w, server, &title, body)
}

/// The field for a new password, with the rule under it.
fn new_password(w: &Words, name: &str) -> Html {
    let rule = format!(
        "{} {MIN_PASSWORD} {}",
        w.t("Almeno", "At least"),
        w.t("caratteri", "characters")
    );
    html! { div.field {
        (beside(html! { label { (w.t("Nuova password", "New password")) input name=(name) type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" aria-describedby="rule" required; } }, advice(w)))
        p.hint #rule { (rule) }
    } }
}

fn advice(w: &Words) -> Html {
    let text = w.t(
        "Usa quattro o cinque parole casuali. Evita il tuo nome, gli anni e le parole comuni.",
        "Use four or five random words. Avoid your name, years and common words.",
    );
    info(w, "advice", w.t("Password sicura", "Strong password"), text)
}

/// What somebody typed and did not save. console.js writes into it and turns the button off until something changed.
fn unsaved(w: &Words) -> Html {
    html! { p.unsaved role="status" data-says=(w.t("Modifiche non salvate:", "Unsaved changes:")) {} }
}

/// The question before a change is lost, which console.js asks.
fn leave(w: &Words) -> Html {
    html! { dialog.leave aria-labelledby="leave" {
        h2 #leave { (w.t("Abbandonare la pagina?", "Leave this page?")) }
        p { (w.t("Le modifiche non salvate andranno perse.", "Unsaved changes will be lost.")) }
        div.row-of-buttons {
            button type="button" value="stay" { (w.t("Annulla", "Cancel")) }
            button type="button" value="go" { (w.t("Abbandona", "Leave")) }
        }
    } }
}

/// `was`: what counts now, so that a value that is put back is no change.
fn roles(w: &Words, now: Role, was: Role) -> Html {
    let title = w.t("Ruolo", "Role");
    html! { fieldset data-what=(title) data-was=(role_value(was)) { legend { (title) } @for r in OFFERED { label.choice {
        input type="radio" name="role" value=(role_value(r)) checked[r == now] required;
        span { strong { (role(w, r)) } ": " (what(w, r)) }
    } } } }
}

/// The value of a role in a form.
#[must_use]
pub const fn role_value(r: Role) -> &'static str {
    match r {
        Role::Owner => "owner",
        Role::Operator => "operator",
        Role::Viewer => "viewer",
        Role::Person => "person",
    }
}

fn what(w: &Words, r: Role) -> &'static str {
    match r {
        Role::Owner => w.t(
            "Gestisce gli utenti e visualizza lo stato del server. La console mostra i nomi dei file nel registro attività, ma non il contenuto dei file degli altri utenti.",
            "Manages users and views the server's status. The console shows file names in the audit log, but not the content of other users' files.",
        ),
        Role::Operator => w.t("Gestisce l'archiviazione.", "Manages storage."),
        Role::Viewer => w.t(
            "Visualizza lo stato del server, ma non può modificare nulla.",
            "Views the server's status, can't change anything.",
        ),
        Role::Person => w.t(
            "Visualizza solo il proprio spazio e le versioni precedenti dei propri file.",
            "Views only their own space and previous versions of their files.",
        ),
    }
}

/// Whose files are theirs, by name.
fn space(w: &Words, typed: &Typed, was: Option<u32>) -> Html {
    let (known, now) = (&typed.known, typed.uid);
    let shared = now.and_then(|uid| typed.chosen.get(&uid));
    let other = now.filter(|uid| !known.contains_key(uid));
    let is_closed = |uid: &u32| typed.closed.contains(uid);
    // The open ones first.
    let open = known.iter().filter(|(uid, _)| !is_closed(uid));
    let all = open.chain(known.iter().filter(|(uid, _)| is_closed(uid)));
    let was = was.map(|uid| uid.to_string()).unwrap_or_default();
    html! { div.space data-what=(w.t("Spazio", "Space")) data-was=(was) {
        label { (w.t("Spazio", "Space")) select name="uid" {
            option value="" { (w.t("Nessuno", "None")) }
            @for (uid, name) in all { option value=(uid) selected[now == Some(*uid)] { (name) @if *name != uid.to_string() { " (" (uid) ")" } @if is_closed(uid) { ", " (w.t("chiuso", "closed")) } @if let Some(whose) = typed.chosen.get(uid) { ", " (w.t("già assegnato a", "already assigned to")) " " (whose) } } }
        } }
        @if let Some(whose) = shared { p { strong { (w.t("Spazio condiviso con", "Space shared with")) " " (whose) (w.t(". Entrambi vedono gli stessi file.", ". Both see the same files.")) } } }
        p { (w.t("L'utente vedrà anche i nomi delle versioni precedenti e dei file eliminati di questo spazio, e potrà ripristinarli.", "The user will also see the names of previous versions and deleted files in this space, and can restore them.")) }
        details open[other.is_some()] { summary { (w.t("Altro UID", "Other UID")) }
            label { (w.t("UID sul server", "UID on the server")) input name="other" inputmode="numeric" autocomplete="off" maxlength="10" value=[other]; }
            p.hint { (w.t("L'elenco mostra chi ha già file o un nome nella configurazione. Per trovare un altro UID, esegui sul server", "The list shows anyone who already has files or a name in the configuration. To find another UID, run on the server")) " " (command(&format!("id -u {}", w.t("NOME", "NAME")))) }
        }
    } }
}

/// What stands in a form about a person: what is so now, or what somebody typed before something went wrong.
#[derive(Debug, Clone)]
pub struct Typed {
    /// The name.
    pub name: String,
    /// The role.
    pub role: Role,
    /// Whose space is theirs.
    pub uid: Option<u32>,
    /// Those whose space can be chosen by name.
    pub known: BTreeMap<u32, String>,
    /// Those that were chosen for somebody else already, with whom.
    pub chosen: BTreeMap<u32, String>,
    /// Those that are closed. A new space may have the name of a closed one, whose files are somebody else's.
    pub closed: BTreeSet<u32>,
}

impl Default for Typed {
    fn default() -> Self {
        Self {
            name: String::new(),
            role: Role::Person,
            uid: None,
            known: BTreeMap::new(),
            chosen: BTreeMap::new(),
            closed: BTreeSet::new(),
        }
    }
}

/// Invites somebody.
#[must_use]
pub fn invite(w: &Words, me: &Me, server: &str, typed: &Typed, t: Trouble<'_>) -> Html {
    let title = w.t("Invita utente", "Invite user");
    let body = html! {
        form method="post" action="/people/invite" data-keep {
            (trouble(t))
            label data-what=(w.t("Nome", "Name")) data-was="" { (w.t("Nome utente", "Username")) input name="name" autocomplete="off" maxlength="64" value=(typed.name) required; }
            (roles(w, typed.role, Role::Person))
            (space(w, typed, None))
            (confirm(w, "sure"))
            button type="submit" { (w.t("Crea invito", "Create invitation")) }
        }
        (leave(w))
    };
    shell(
        w,
        me,
        server,
        Page::People,
        html! { h1 { (title) } },
        title,
        body,
    )
}

/// The code of a new invitation, or of a new access for somebody who is here already, with the hours for which
/// that one works. It is shown this once.
#[must_use]
pub fn invited(
    w: &Words,
    me: &Me,
    server: &str,
    host: &str,
    name: &str,
    code: &str,
    again: Option<i64>,
) -> Html {
    let what = if again.is_some() {
        w.t("Reimpostazione dell'accesso per", "Sign-in reset for")
    } else {
        w.t("Invito per", "Invitation for")
    };
    let title = format!("{what} {name}");
    let place = format!("https://{host}/welcome");
    // What stands after the # stays in the browser: it is in no request and in no log.
    let link = format!("{place}#{code}");
    let hour = again == Some(1);
    let lasts = if hour {
        w.t("1 ora", "1 hour")
    } else {
        w.t("24 ore", "24 hours")
    };
    let lost = w.t(
        "Se il codice va perso, creane un altro.",
        "If the code is lost, create another.",
    );
    let about = if hour {
        format!(
            "{} {lost}",
            w.t(
                "Per i proprietari il codice scade dopo un'ora.",
                "For owners the code expires after one hour."
            )
        )
    } else {
        lost.to_owned()
    };
    let body = html! { section {
        ol.steps {
            li { (w.t("Invia questo link solo a", "Send this link only to")) " " (name) ", " (w.t("in un messaggio privato, o fai scansionare il codice QR:", "in a private message, or have them scan the QR code:"))
                p { (command(&link)) }
                (qr(&link, w.t("Codice QR del link", "QR code for the link")))
                details { summary { (w.t("Inserimento manuale", "Manual entry")) }
                    p { (w.t("L'utente apre", "The user opens")) " " (command(&place)) }
                    p { (w.t("Poi inserisce il codice:", "Then enters the code:")) }
                    p data-copy { code.big { (code) } }
                }
            }
            li { (w.t(concat!("Il link funziona solo dalla rete di casa o tramite ", network!(), "."), concat!("The link works only on the home network or through ", network!(), "."))) }
            li { (w.t("L'utente sceglie una password e configura un'app di autenticazione.", "The user chooses a password and sets up an authenticator app.")) }
        }
        dl.facts {
            div { dt { (w.t("Validità", "Valid for")) } dd { (lasts) } }
            div { dt { (w.t("Utilizzo", "Usage")) } dd { (w.t("Una sola volta", "Once")) } }
            div { dt { (beside(html! { span { (w.t("Link", "Link")) } }, info(w, "invite", w.t("Link", "Link"), &about))) } dd { (w.t("Mostrato solo ora", "Shown only now")) } }
        }
        @if again.is_some() { p.lead { (called(w, w.t(concat!("La password, l'app di autenticazione e l'accesso con ", login!(), " precedenti non sono più validi. Se il codice scade o viene revocato, l'utente non può accedere finché non ne crei un altro."), concat!("The previous password, authenticator app and ", login!(), " sign-in are no longer valid. If the code expires or is revoked, the user can't sign in until you create another.")))) } }
        p.lead { a href="/people" { (w.t("Torna agli utenti", "Back to users")) } }
    } };
    shell(
        w,
        me,
        server,
        Page::People,
        html! { h1 { (title) } },
        &title,
        body,
    )
}

/// One person, for an owner.
#[must_use]
pub fn person(
    w: &Words,
    me: &Me,
    server: &str,
    a: &Account,
    typed: &Typed,
    now: Time,
    t: Trouble<'_>,
) -> Html {
    let name = || html! { input type="hidden" name="name" value=(a.name); };
    let body = html! {
        (trouble(t))
        p { @if let Some(at) = a.last_seen { (w.t("Ultimo accesso", "Last sign-in")) " " (w.moment(at, now)) } }
        form method="post" action="/people/role" data-keep {
            (name())
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Il ruolo si assegna in ", login!(), ". Una modifica fatta qui dura solo pochi minuti, mentre lo spazio resta come lo imposti."), concat!("The role is assigned in ", login!(), ". A change made here lasts only a few minutes, but the space stays as you set it.")))) } }
            (roles(w, typed.role, a.role))
            (space(w, typed, a.uid))
            (confirm(w, "sure"))
            (unsaved(w))
            button type="submit" { (w.t("Salva", "Save")) }
        }
        @if a.sessions > 0 { form method="post" action="/people/sessions" {
            (name())
            h2 { (w.t("Sessioni attive", "Active sessions")) ": " (a.sessions) }
            @if me.weak && a.role == Role::Owner && a.name != me.name { (confirm(w, "sure-sessions")) }
            button type="submit" { (w.t("Disconnetti tutte le sessioni", "Sign out of all sessions")) }
        } }
        @if a.no_code && a.name != me.name { form method="post" action="/people/no-code/off" {
            (name())
            h2 { (w.t("Accesso senza codice", "Sign-in without a code")) }
            button type="submit" { (w.t("Disattiva", "Turn off")) }
        } }
        @if a.name != me.name && (a.closed || a.ways.contains(&Way::PasswordAndCode)) { details open[a.closed] { summary { @if a.closed { (w.t("Accesso da reimpostare", "Sign-in reset pending")) } @else { (w.t("Reimposta accesso", "Reset sign-in")) } }
        form method="post" action="/people/again" {
            (name())
            @let how = w.t("Reimpostazione dell'accesso", "Sign-in reset");
            (beside(html! { p { (w.t(concat!("La password, l'app di autenticazione e l'accesso con ", login!(), " attuali vengono disattivati subito e definitivamente. Comunica il codice di reimpostazione solo a questo utente, di persona o in una chiamata in cui lo riconosci."), concat!("The current password, authenticator app and ", login!(), " sign-in are disabled at once and permanently. Give the reset code only to this user, in person or on a call where you recognize them."))) } }, info(w, "again", how, w.t("Con il codice l'utente sceglie una nuova password e configura di nuovo l'app di autenticazione. Ruolo e spazio restano invariati.", "With the code the user chooses a new password and sets up the authenticator app again. Role and space don't change."))))
            p { (w.t("La password dei file è separata e resta valida anche su un dispositivo smarrito. Cambiala sul server con", "The file password is separate and keeps working, even on a lost device. Change it on the server with")) " " (command(&format!("sudo nerofs-smb-bridge add-user {}", w.t("NOME", "NAME")))) }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Se il telefono aveva una sessione anche in ", login!(), ", chiudila anche lì."), concat!("If the phone was also signed in to ", login!(), ", end that session too.")))) } }
            (confirm(w, "sure-again"))
            button type="submit" { (w.t("Crea codice di reimpostazione", "Create reset code")) }
        } } }
        details { summary { (w.t("Rimuovi", "Remove")) " " (a.name) }
        form method="post" action="/people/remove" {
            (name())
            p { (w.t("L'utente perde l'accesso alla console. I suoi file restano.", "The user loses access to the console. Their files stay.")) }
            p { (w.t("L'eventuale password dei file resta valida. Rimuovila sul server con", "Any file password still works. Remove it on the server with")) " " (command(&format!("sudo nerofs-smb-bridge remove-user {}", w.t("NOME", "NAME")))) }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Rimuovi prima il ruolo dell'utente in ", login!(), ", altrimenti può accedere di nuovo come nuovo utente."), concat!("First remove the user's role in ", login!(), ", or they can sign in again as a new user.")))) } }
            label.choice { input type="checkbox" name="sure" value="yes" required; span { (w.t("Voglio rimuovere", "I want to remove")) " " (a.name) } }
            (confirm(w, "sure-remove"))
            button.danger type="submit" { (w.t("Rimuovi", "Remove")) }
        } }
        (leave(w))
    };
    shell(
        w,
        me,
        server,
        Page::People,
        html! { h1 { (a.name) } },
        &a.name,
        body,
    )
}

/// How one's own account and the shared sign-in stand.
pub struct Mine<'a> {
    /// The shared sign-in, if it is on.
    pub shared: Option<&'a str>,
    /// Where they see their keys there, if the account is connected.
    pub keys: Option<&'a str>,
    /// Whether the account is connected.
    pub linked: bool,
    /// Whether it has a password here.
    pub password: bool,
    /// Whether this session came with that password.
    pub local: bool,
    /// Whether they are at home, where a password can be changed.
    pub home: bool,
    /// Whether they are changing it and something went wrong.
    pub changing: bool,
    /// Whether the shared sign-in alone lets this owner in.
    pub no_code: bool,
    /// When and from where it last did, the newest first.
    pub came: &'a [Seen],
    /// Now.
    pub now: Time,
}

/// Coming in through the shared sign-in without the code of the app. What it costs stands in sight.
fn no_code(w: &Words, mine: &Mine<'_>) -> Html {
    let title = w.t("Accesso senza codice", "Sign-in without a code");
    let on = mine.no_code;
    let what = called(w, w.t(
        concat!("Accedi a ", files!(), " solo con ", login!(), ". Per dare accesso ad altri o vedere i nomi dei file servono sempre password e codice. Si disattiva da solo se cambi password, app di autenticazione o collegamento con ", login!(), "."),
        concat!("Sign in to ", files!(), " with ", login!(), " only. Giving others access or seeing file names always takes your password and code. It turns off by itself if you change your password, your authenticator app or the connection with ", login!(), "."),
    ));
    html! { section #no-code {
        (beside(html! { h2 { (title) } }, info(w, "no-code-info", title, &what)))
        @if on {
            p { (w.t("Attivo", "On")) }
            p { strong { (called(w, w.t(concat!("Chi controlla ", login!(), " può entrare qui come te."), concat!("Whoever controls ", login!(), " can sign in here as you.")))) } }
            @if !mine.came.is_empty() {
                p { (w.t("Ultimi accessi senza codice", "Recent sign-ins without a code")) ":" }
                ul.inside { @for p in mine.came { li { (w.moment(p.at, mine.now)) ", " (p.from) } } }
            }
            form method="post" action="/me/no-code/off" {
                @let off = w.t("Disattiva", "Turn off");
                (beside(html! { button type="submit" aria-label={ (off) ": " (title) } { (off) } }, info(w, "no-code-off", off, w.t("Chiude anche le sessioni iniziate senza codice. Al prossimo accesso il codice è di nuovo richiesto.", "Also ends the sessions that began without a code. The next sign-in asks for the code again."))))
            }
        } @else if mine.local && mine.home {
            p { (w.t("Non attivo", "Off")) }
            details { summary { (w.t("Attiva", "Turn on")) }
            form method="post" action="/me/no-code/on" {
                p { strong { (called(w, w.t(concat!("Chi controlla ", login!(), " potrà entrare qui come te."), concat!("Whoever controls ", login!(), " will be able to sign in here as you.")))) } }
                p { (called(w, w.t(concat!("Attivalo solo se ", login!(), " chiede una passkey o un secondo fattore."), concat!("Turn it on only if ", login!(), " asks for a passkey or a second factor.")))) }
                (proof(w))
                button type="submit" aria-label={ (w.t("Attiva", "Turn on")) ": " (title) } { (w.t("Attiva", "Turn on")) }
            }
            }
        } @else {
            p { (w.t("Non attivo", "Off")) }
            p { (w.t(concat!("Per attivarlo accedi prima con la password di ", files!(), "."), concat!("To turn it on, sign in with your ", files!(), " password first."))) }
        }
    } }
}

/// One's own account.
#[must_use]
pub fn account(w: &Words, me: &Me, server: &str, mine: &Mine<'_>, t: Trouble<'_>) -> Html {
    let title = w.t("Il mio account", "My account");
    let themes = [
        (Theme::Light, w.t("Chiaro", "Light")),
        (Theme::Dark, w.t("Scuro", "Dark")),
        (Theme::Device, w.t("Sistema", "System")),
    ];
    let themes = themes.map(|(t, name)| (t.name(), name, t == w.theme, None));
    let body = html! {
        (trouble(t))
        (beside(html! { dl.facts {
            div { dt { (w.t("Nome utente", "Username")) } dd { (me.name) } }
            div { dt { (w.t("Ruolo", "Role")) } dd { (role(w, me.role)) } }
        } }, info(w, "role", role(w, me.role), what(w, me.role))))
        @if let Some(name) = mine.shared {
            @if mine.linked && !mine.password {
                p { (w.t("Hai effettuato l'accesso con", "Signed in with")) " " (name) "." }
            } @else if mine.linked {
                form method="post" action="/me/disconnect" {
                    @let heading = html! { h2 { (single(w, name)) } };
                    @if me.role == Role::Owner {
                        (beside(heading, info(w, "block", &called(w, w.t(concat!("Blocco in ", login!()), concat!("Blocks in ", login!()))), &called(w, w.t(concat!("Puoi accedere anche con la password di ", files!(), ". Un blocco in ", login!(), " non impedisce questo accesso."), concat!("You can also sign in with your ", files!(), " password. A block in ", login!(), " doesn't prevent it."))))))
                    } @else { (heading) }
                    p { (w.t("Connesso", "Connected")) }
                    @if mine.local {
                        (proof(w))
                        button type="submit" { (called(w, w.t(concat!("Disconnetti ", login!()), concat!("Disconnect ", login!())))) }
                    } @else { p { (w.t(concat!("Per disconnetterlo accedi prima con la password di ", files!(), "."), concat!("To disconnect it, sign in with your ", files!(), " password first."))) } }
                }
            } @else if mine.local {
                form method="post" action="/me/connect" {
                    (beside(html! { h2 { (single(w, name)) } }, info(w, "link", name, w.t("Usa un unico account per tutte le applicazioni. Il ruolo di proprietario si assegna solo in questa console.", "Use one account for all applications. The owner role is assigned only in this console."))))
                    (proof(w))
                    button type="submit" { (called(w, w.t(concat!("Connetti ", login!()), concat!("Connect ", login!())))) }
                }
            }
        }
        @if me.role == Role::Owner && (mine.no_code || mine.shared.is_some() && mine.linked) {
            (no_code(w, mine))
        }
        @if let Some(keys) = mine.keys {
            @let title = called(w, w.t(concat!("Passkey di ", login!()), concat!(login!(), " passkeys")));
            (beside(html! { p { a href={ (keys) "/" } { (title) } } }, info(w, "keys", &title, &called(w, w.t(concat!("Si gestiscono in ", login!(), "."), concat!("Managed in ", login!(), "."))))))
        }
        @if mine.password { section {
            h2 { (w.t("Password", "Password")) }
            @if mine.home { details open[mine.changing] { summary { (w.t("Cambia password", "Change password")) }
                form method="post" action="/me/password" data-keep {
                    input.hidden name="name" autocomplete="username" value=(me.name) readonly tabindex="-1" aria-hidden="true";
                    label { (w.t("Password attuale", "Current password")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
                    div data-what="Password" data-was="" { (new_password(w, "new")) }
                    label { (w.t("Ripeti nuova password", "Repeat new password")) input name="again" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; }
                    label { (w.t("Codice di verifica", "Verification code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
                    @let change = w.t("Salva", "Save");
                    (beside(html! { button type="submit" aria-label={ (change) ": Password" } { (change) } }, info(w, "change", change, if mine.shared.is_some() && mine.linked { w.t(concat!("Vengono disconnesse tutte le altre sessioni. ", login!(), " resta connesso."), concat!("All other sessions are signed out. ", login!(), " stays connected.")) } else { w.t("Vengono disconnesse tutte le altre sessioni.", "All other sessions are signed out.") })))
                }
            } } @else { p { (w.t(concat!("Puoi cambiarla solo da casa o tramite ", network!(), ", non da Internet."), concat!("You can change it only at home or through ", network!(), ", not from the internet."))) } }
        } }
        (leave(w))
        div.look #look {
            form method="post" action="/me/colours" { fieldset { legend { (w.t("Tema", "Theme")) } (choice("theme", themes.into_iter())) } }
            form method="post" action="/me/language" { fieldset { legend { (w.t("Lingua", "Language")) } (languages(w)) } }
        }
        form method="post" action="/sign-out" { button type="submit" { (w.t("Esci", "Sign out")) } }
        form method="post" action="/me/sessions" {
            @let out = w.t("Disconnetti tutte le sessioni", "Sign out of all sessions");
            (beside(html! { button type="submit" { (out) } }, info(w, "out", out, w.t("Chiude le sessioni della console in tutti i browser. Usalo se hai smarrito un telefono o un computer.", "Ends console sessions in all browsers. Use it if you've lost a phone or a computer."))))
        }
    };
    shell(
        w,
        me,
        server,
        Page::Me,
        html! { h1 { (title) } },
        title,
        body,
    )
}

/// A page that says one thing: a title, a text if the title does not say it all, and the way on.
#[must_use]
pub fn message(w: &Words, title: &str, text: &str, back: Option<(&str, &str)>) -> Html {
    document(
        w,
        title,
        "out",
        html! { main #main.door { p.word { (MARK) (names::FILES) } h1 { (title) } @if !text.is_empty() { p { (text) } } @if let Some((href, name)) = back { p { a.button href=(href) { (name) } } } } },
    )
}
