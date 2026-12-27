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
use crate::store::Invitation;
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
    let title = w.t("Entra", "Sign in");
    let body = html! {
        form method="post" action="/sign-in" {
            h1 { (title) }
            (trouble(t))
            (leads_to(goal))
            @if entry.over && t.is_none() { p { (w.t("Sessione finita. Entra di nuovo.", "Session over. Sign in again.")) } }
            @if new { p { (w.t("Qui non è ancora entrato nessuno. Nel terminale del server scrivi questo, con il tuo nome al posto di NAME:", "Nobody has come in yet. In the terminal of the server type this, with your name in place of NAME:")) } p { (command(FIRST)) } p { (w.t("Ti dà un codice: usalo con «Ho un invito», qui sotto.", "It gives you a code: use it with “I have an invitation” below.")) } }
            label { (w.t("Nome utente", "Username")) input name="name" autocomplete="username" autocapitalize="none" maxlength="64" required; }
            label { "Password" input name="password" type="password" autocomplete="current-password" required; }
            label { (w.t("Codice dell'app", "App code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            button.go type="submit" { (title) }
        }
        @if let Some(name) = entry.shared { p { a.button.quiet href=(goal.through("/oidc/start")) { (w.t("Entra con", "Sign in with")) " " (name) } } }
        p { a href=(goal.through("/welcome")) { (w.t("Ho un invito", "I have an invitation")) } }
        @if !new { details { summary { (w.t("Telefono o password persi", "Lost phone or password")) }
            p { (w.t("Chiedi a un proprietario un nuovo accesso: lo prepara dal tuo nome, nella pagina Persone. Se l'unico proprietario sei tu, si fa sul server: guida, capitolo 5.8.", "Ask an owner for a new access: they make it under your name, on the page People. If you are the only owner, it is done on the server: guide, section 5.8.")) }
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
    let title = w.t("Collegato", "Connected");
    let body = html! {
        main #main.door { p.word { (MARK) (names::FILES) } h1 { (title) }
            p { (w.t("Da adesso ti riconosce", "From now on you are known by")) " " (shared) (w.t(", dove sei ", ", where you are ")) strong { (theirs) } "." }
            p { (w.t("Non sei tu? Scollegalo subito nella tua pagina, o chiedi a un proprietario di toglierti e invitarti di nuovo.", "Is that not you? Disconnect at once on your page, or ask an owner to remove and invite you again.")) }
            p { a.button href="/me" { (w.t("Continua", "Continue")) } }
        }
    };
    document(w, title, "out", body)
}

/// The code of the app, for an owner whom the shared sign-in sent.
#[must_use]
pub fn owner_code(w: &Words, server: &str, shared: &str, goal: &Goal, t: Trouble<'_>) -> Html {
    let title = w.t("Manca il codice", "The code is missing");
    let body = html! {
        form method="post" action="/oidc/code" {
            h1 { (title) }
            (trouble(t))
            p { (shared) " " (w.t("ti ha riconosciuto. Per entrare come proprietario servono anche le sei cifre della tua app dei codici.", "knows you. To come in as an owner you also need the six digits from your authenticator app.")) }
            label { (w.t("Codice dell'app", "App code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus; }
            button.go type="submit" { (w.t("Entra", "Sign in")) }
        }
        p { a href=(goal.through("/sign-in")) { (w.t("Entra con la password", "Sign in with your password")) } }
    };
    door(w, server, title, body)
}

/// Password and code once more, before something that matters.
pub(crate) fn proof(w: &Words) -> Html {
    html! {
        label { (w.t("Password", "Password")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
        label { (w.t("Codice dell'app", "App code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
    }
}

/// The same with the reason, for what decides who comes in.
fn confirm(w: &Words, id: &str) -> Html {
    let title = w.t("Conferma", "Confirm");
    html! { fieldset #(id) { legend { (title) } (proof(w)) } }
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
                "Un solo accesso per tutti i programmi della casa. Il ruolo si decide in ",
                login!(),
                "; proprietari e spazi, solo qui."
            ),
            concat!(
                "One sign-in for all programs of the home. The role is decided in ",
                login!(),
                "; owners and spaces, only here."
            ),
        ),
    );
    let body = html! {
        (trouble(t))
        (trouble(s.trouble))
        section {
        p { (called(w, w.t(concat!("Chi blocchi in ", login!(), " non entra più in questa pagina, ma la sua password per aprire i file vale ancora. Sul server la togli con"), concat!("Whoever you block in ", login!(), " no longer comes into this page, but their password for opening files still works. On the server, take it away with")))) " " (command(&format!("sudo nerofs-smb-bridge remove-user {}", w.t("NOME", "NAME")))) (w.t(", o per uno spazio con ", ", or for a space with ")) (command(&format!("sudo nerofs space close {}", w.t("NOME", "NAME")))) }
        @if let Some(c) = s.on {
            p { (w.t("Acceso da", "Turned on by")) " " (c.by) ", " (w.moment(c.at, now)) ". " (if c.passwords {
                w.t(concat!("Chi è collegato può entrare anche con la sua password di ", files!(), "."), concat!("Whoever is connected can also use their ", files!(), " password."))
            } else {
                w.t(concat!("Chi è collegato entra solo da lì. I proprietari possono sempre usare la password di ", files!(), "."), concat!("Whoever is connected comes in only from there. Owners can always use their ", files!(), " password."))
            }) }
            h2 { (w.t("Chiavi accettate", "Accepted keys")) }
            (keys(c))
        } @else if !s.damaged {
            p { (w.t(concat!("Spento. Nella console si entra solo con la password di ", files!(), " e il codice."), concat!("Off. The console opens only with the ", files!(), " password and the code."))) }
        }
        }
        @if let Some(c) = s.found {
            form method="post" action="/people/shared/on" {
                h2 { (w.t("Controllo delle chiavi", "Key check")) }
                p { (w.t("Queste chiavi dicono con chi sta parlando la console. Nel terminale del server di", "These keys tell with whom the console is talking. In the terminal of the server of")) " " (name) (w.t(" scrivi ", " type ")) (command(&format!("sudo neroid-product show {}", c.client))) (w.t(": deve mostrare le stesse. Se sono diverse, fermati: qualcuno si è messo in mezzo.", ": it must show the same ones. If they differ, stop: somebody is in between.")) }
                (keys(c))
                @if s.on.is_some_and(|on| !on.has_keys(&c.keys)) { p { (w.t("Sono cambiate: quando le accetti, chi è entrato da lì deve entrare di nuovo.", "They have changed: once you accept them, whoever came in from there has to sign in again.")) } }
                input type="hidden" name="mark" value=(c.mark());
                label.choice { input type="checkbox" name="passwords" value="yes" checked[s.on.is_some_and(|c| c.passwords)]; span { (called(w, w.t(concat!("Chi è collegato può entrare anche con la password di ", files!(), ". Allora per fermare qualcuno non basta bloccarlo in ", login!(), "."), concat!("Whoever is connected can also use their ", files!(), " password. Then blocking somebody in ", login!(), " is not enough to stop them.")))) } }
                label.choice { input type="checkbox" name="same" value="yes" required; span { (w.t("Sono le stesse", "They are the same")) } }
                (proof(w))
                button type="submit" { (called(w, w.t("Accendi", "Turn on"))) }
            }
        } @else {
            form method="post" action="/people/shared/look" {
                @let read = if s.on.is_some() { w.t("Rileggi la chiave", "Read the key again") } else { w.t("Leggi la chiave", "Read the key") };
                (beside(html! { button type="submit" { (read) } }, info(w, "read", read, w.t("Non accende ancora niente. Accendi dopo, quando hai confrontato la chiave.", "It turns nothing on yet. You do that afterwards, once you compared the key."))))
            }
        }
        @if s.on.is_some() || s.damaged {
            form method="post" action="/people/shared/off" {
                @let off = w.t("Spegni", "Turn off");
                h2 { (off) }
                p { (w.t(concat!("Chi è entrato da lì esce subito. Chi ha una password di ", files!(), " può usarla di nuovo, anche se lì è bloccato."), concat!("Whoever came in from there is signed out at once. Whoever has a ", files!(), " password can use it again, even if they are blocked there."))) }
                (proof(w))
                button.danger type="submit" { (w.t("Spegni", "Turn off")) }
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
    let title = w.t("Usa l'invito", "Use an invitation");
    let body = html! {
        form method="post" action="/welcome" {
            h1 { (title) }
            (trouble(t))
            (leads_to(goal))
            label { (w.t("Codice dell'invito", "Code of the invitation")) input name="invitation" data-from-link autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="40" required; }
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
            (beside(html! { h1 { (title) } }, info(w, "why", w.t("Perché un'app", "Why an app"), w.t("Le sei cifre cambiano di continuo, sul tuo telefono. Così la password da sola non basta a nessuno.", "The six digits keep changing, on your phone. So the password alone is of no use to anybody."))))
            (trouble(t))
            (leads_to(goal))
            input type="hidden" name="invitation" value=(code);
            // A password manager keeps the name with the password.
            input.hidden name="name" autocomplete="username" value=(invitation.name) readonly tabindex="-1" aria-hidden="true";
            p { (w.t("Apri sul telefono un'app dei codici, per esempio Password su iPhone o Google Authenticator su Android, e inquadra questo disegno.", "On your phone open an authenticator app, for example Passwords on an iPhone or Google Authenticator on Android, and scan this picture.")) }
            (qr(&app.uri(server, &invitation.name), w.t("Codice QR per l'app", "QR code for the app")))
            p { a href=(app.uri(server, &invitation.name)) { (w.t("Apri l'app su questo telefono", "Open the app on this phone")) } }
            details { summary { (w.t("Senza fotocamera", "Without a camera")) } p { (w.t("Scrivi nell'app questa chiave:", "Type this key into the app:")) " " code { (app.text()) } } }
            label { (w.t("Codice dell'app", "App code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            (new_password(w, "password"))
            button.go type="submit" { (w.t("Entra", "Sign in")) }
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
        (beside(html! { label { (w.t("Password nuova", "New password")) input name=(name) type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" aria-describedby="rule" required; } }, advice(w)))
        p.hint #rule { (rule) }
    } }
}

fn advice(w: &Words) -> Html {
    let text = w.t(
        "Quattro o cinque parole a caso vanno bene. Non il tuo nome, un anno o parole come password.",
        "Four or five random words are fine. Not your name, a year or words like password.",
    );
    info(
        w,
        "advice",
        w.t("Una buona password", "A good password"),
        text,
    )
}

/// What somebody typed and did not save. console.js writes into it and turns the button off until something changed.
fn unsaved(w: &Words) -> Html {
    html! { p.unsaved role="status" data-says=(w.t("Da salvare:", "To save:")) {} }
}

/// The question before a change is lost, which console.js asks.
fn leave(w: &Words) -> Html {
    html! { dialog.leave aria-labelledby="leave" {
        h2 #leave { (w.t("Lasciare la pagina?", "Leave this page?")) }
        p { (w.t("Le modifiche non sono salvate.", "Your changes are not saved.")) }
        div.row-of-buttons {
            button type="button" value="stay" { (w.t("Annulla", "Cancel")) }
            button type="button" value="go" { (w.t("Lascia la pagina", "Leave the page")) }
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
            "Vede tutto e decide chi entra",
            "Sees everything and decides who comes in",
        ),
        Role::Operator => w.t("Si occupa dei dischi", "Looks after the disks"),
        Role::Viewer => w.t(
            "Vede tutto, non cambia niente",
            "Sees everything, changes nothing",
        ),
        Role::Person => w.t(
            "Vede il suo spazio e i suoi file di prima",
            "Sees their own space and earlier files",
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
            @for (uid, name) in all { option value=(uid) selected[now == Some(*uid)] { (name) @if *name != uid.to_string() { " (" (uid) ")" } @if is_closed(uid) { ", " (w.t("chiuso", "closed")) } @if let Some(whose) = typed.chosen.get(uid) { ", " (w.t("già scelto per", "chosen already for")) " " (whose) } } }
        } }
        @if let Some(whose) = shared { p { strong { (w.t("Questo spazio è anche di", "This space also belongs to")) " " (whose) (w.t(": vedono gli stessi file.", ": they see the same files.")) } } }
        p { (w.t("Vedrà anche i nomi dei file vecchi e cancellati di questo spazio, e potrà riportarli indietro.", "They will also see the names of old and deleted files in this space, and can bring them back.")) }
        details open[other.is_some()] { summary { (w.t("Altro numero", "Other number")) }
            label { (w.t("Numero sul server (uid)", "Number on the server (uid)")) input name="other" inputmode="numeric" autocomplete="off" maxlength="10" value=[other]; }
            p.hint { (w.t("La lista mostra chi ha già dei file o un nome nella configurazione. Il numero lo dice il server con", "The list shows whoever has files or a name in the configuration. The server tells the number with")) " " (command(&format!("id -u {}", w.t("NOME", "NAME")))) }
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
    let title = w.t("Invita una persona", "Invite a person");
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
        w.t("Nuovo accesso per", "New access for")
    } else {
        w.t("Invito per", "Invitation for")
    };
    let title = format!("{what} {name}");
    let place = format!("https://{host}/welcome");
    // What stands after the # stays in the browser: it is in no request and in no log.
    let link = format!("{place}#{code}");
    let hour = again == Some(1);
    let lasts = if hour {
        w.t("Un'ora", "1 hour")
    } else {
        w.t("24 ore", "24 hours")
    };
    let lost = w.t(
        "Se si perde, fanne un altro.",
        "If it gets lost, make another.",
    );
    let about = if hour {
        format!(
            "{} {lost}",
            w.t(
                "Vale un'ora sola perché è per un proprietario.",
                "It lasts one hour only because it is for an owner."
            )
        )
    } else {
        lost.to_owned()
    };
    let body = html! { section {
        ol.steps {
            li { (w.t("Dai questo link solo a", "Give this link only to")) " " (name) ", " (w.t("in un messaggio privato, o fallo inquadrare:", "in a private message, or let them scan it:"))
                p { (command(&link)) }
                (qr(&link, w.t("Codice QR del link", "QR code of the link")))
                details { summary { (w.t("A voce", "By word of mouth")) }
                    p { (w.t("Apre", "They open")) " " (command(&place)) " " (w.t("e scrive il codice:", "and type the code:")) }
                    p data-copy { code.big { (code) } }
                }
            }
            li { (w.t(concat!("Lo apre da casa o con ", network!(), "."), concat!("They open it at home or through ", network!(), "."))) }
            li { (w.t("Sceglie una password e collega un'app dei codici sul telefono. La pagina spiega come.", "They choose a password and connect an authenticator app on their phone. The page explains how.")) }
        }
        (beside(html! { dl.facts {
            div { dt { (w.t("Durata", "Lasts")) } dd { (lasts) } }
            div { dt { (w.t("Uso", "Use")) } dd { (w.t("Una volta", "Once")) } }
            div { dt { (w.t("Link visibile", "Link shown")) } dd { (w.t("Solo adesso", "Only now")) } }
        } }, info(w, "invite", w.t("Link", "Link"), &about)))
        @if again.is_some() { p.lead { (called(w, w.t(concat!("Password, app e ", login!(), " di prima non aprono più questa pagina. Se il codice scade o lo ritiri, resta fuori finché non ne fai un altro."), concat!("The old password, app and ", login!(), " no longer open this page. If the code ends or you withdraw it, they stay out until you make another.")))) } }
        p.lead { a href="/people" { (w.t("Torna alle persone", "Back to the people")) } }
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
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Il ruolo arriva da ", login!(), ": se lo cambi qui, dura solo finché ", login!(), " lo conferma di nuovo, pochi minuti. Lo spazio resta."), concat!("The role comes from ", login!(), ": a change here lasts only until ", login!(), " confirms it again, a few minutes. Their space stays.")))) } }
            (roles(w, typed.role, a.role))
            (space(w, typed, a.uid))
            (confirm(w, "sure"))
            (unsaved(w))
            button type="submit" { (w.t("Salva", "Save")) }
        }
        @if a.sessions > 0 { form method="post" action="/people/sessions" {
            (name())
            h2 { (w.t("Browser aperti", "Open browsers")) ": " (a.sessions) }
            button type="submit" { (w.t("Fai uscire ovunque", "Sign out everywhere")) }
        } }
        @if a.name != me.name && (a.closed || a.ways.contains(&Way::PasswordAndCode)) { details open[a.closed] { summary { @if a.closed { (w.t("Fuori, nuovo accesso da usare", "Out, new access to be used")) } @else { (w.t("Nuovo accesso", "New access")) } }
        form method="post" action="/people/again" {
            (name())
            @let how = w.t("Un nuovo accesso", "A new access");
            (beside(html! { p { (w.t(concat!("Da subito password, app e ", login!(), " di prima non aprono più questa pagina, e non tornano a valere. Dai il codice solo a chi riconosci di persona o al telefono."), concat!("From now on the old password, app and ", login!(), " no longer open this page, and they do not work again. Give the code only to somebody whom you recognize in person or on the phone."))) } }, info(w, "again", how, w.t("Con il codice questa persona sceglie una password nuova e collega di nuovo l'app dei codici. Ruolo e spazio restano.", "With the code this person chooses a new password and connects the authenticator app again. Role and space stay."))))
            p { (w.t("La password per aprire i file è un'altra, e sul telefono perso vale ancora. Cambiala sul server con", "The password for opening files is another one, and on the lost phone it still works. Change it on the server with")) " " (command(&format!("sudo nerofs-smb-bridge add-user {}", w.t("NOME", "NAME")))) }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Se il telefono era entrato anche in ", login!(), ", chiudi il suo accesso anche lì."), concat!("If the phone was signed in to ", login!(), " too, close its access there as well.")))) } }
            (confirm(w, "sure-again"))
            button type="submit" { (w.t("Crea nuovo accesso", "Create new access")) }
        } } }
        details { summary { (w.t("Togli", "Remove")) " " (a.name) }
        form method="post" action="/people/remove" {
            (name())
            p { (w.t("Non aprirà più questa pagina. I suoi file restano dove sono.", "They can no longer open this page. Their files stay where they are.")) }
            p { (w.t("Se ha una password per aprire i file, quella vale ancora. Sul server la togli con", "If they have a password for opening files, that one still works. On the server, take it away with")) " " (command(&format!("sudo nerofs-smb-bridge remove-user {}", w.t("NOME", "NAME")))) }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t(concat!("Prima togli il ruolo a questa persona in ", login!(), ", altrimenti può entrare di nuovo come se fosse nuova."), concat!("First take this person's role away in ", login!(), ", or they can come in again as if they were new.")))) } }
            label.choice { input type="checkbox" name="sure" value="yes" required; span { (w.t("Sì, togli", "Yes, remove")) } }
            (confirm(w, "sure-remove"))
            button.danger type="submit" { (w.t("Togli", "Remove")) }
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
}

/// One's own account.
#[must_use]
pub fn account(w: &Words, me: &Me, server: &str, mine: &Mine<'_>, t: Trouble<'_>) -> Html {
    let title = w.t("Il mio accesso", "My access");
    let themes = [
        (Theme::Light, w.t("Chiaro", "Light")),
        (Theme::Dark, w.t("Scuro", "Dark")),
        (Theme::Device, w.t("Come il dispositivo", "Like the device")),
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
                p { (w.t("Entri con", "You sign in with")) " " (name) "." }
            } @else if mine.linked {
                form method="post" action="/me/disconnect" {
                    @let heading = html! { h2 { (w.t("Collegato con", "Connected with")) " " (name) } };
                    @if me.role == Role::Owner {
                        (beside(heading, info(w, "block", &called(w, w.t(concat!("Blocco in ", login!()), concat!("A block in ", login!()))), &called(w, w.t(concat!("Puoi entrare anche con la password di ", files!(), ". Un blocco in ", login!(), " non chiude questa strada."), concat!("You can also sign in with your ", files!(), " password. A block in ", login!(), " does not close this way."))))))
                    } @else { (heading) }
                    @if mine.local {
                        (proof(w))
                        button type="submit" { (called(w, w.t(concat!("Scollega ", login!()), concat!("Disconnect ", login!())))) }
                    } @else { p { (w.t(concat!("Per scollegarlo entra prima con la password di ", files!(), "."), concat!("To disconnect it, sign in with your ", files!(), " password first."))) } }
                }
            } @else if mine.local {
                form method="post" action="/me/connect" {
                    (beside(html! { h2 { (w.t("Entrare con", "Sign in with")) " " (name) } }, info(w, "link", name, w.t("Da allora entri con un solo accesso, quello che usi anche per gli altri programmi. Chi è proprietario si decide sempre qui.", "From then on you come in with one sign-in, the one you use for the other programs too. Who is an owner is still decided here."))))
                    (proof(w))
                    button type="submit" { (called(w, w.t(concat!("Collega ", login!()), concat!("Connect ", login!())))) }
                }
            }
        }
        @if let Some(keys) = mine.keys {
            @let title = called(w, w.t(concat!("Chiavi di ", login!()), concat!(login!(), " keys")));
            (beside(html! { p { a href={ (keys) "/" } { (title) } } }, info(w, "keys", &title, &called(w, w.t(concat!("Si vedono e si aggiungono in ", login!(), "."), concat!("They are shown and added in ", login!(), "."))))))
        }
        @if mine.password { section {
            h2 { (w.t("Password", "Password")) }
            @if mine.home { details open[mine.changing] { summary { (w.t("Cambia", "Change")) }
                form method="post" action="/me/password" data-keep {
                    input.hidden name="name" autocomplete="username" value=(me.name) readonly tabindex="-1" aria-hidden="true";
                    label { (w.t("Password attuale", "Current password")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
                    div data-what="Password" data-was="" { (new_password(w, "new")) }
                    label { (w.t("Password nuova, di nuovo", "New password, again")) input name="again" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; }
                    label { (w.t("Codice dell'app", "App code")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
                    @let change = w.t("Salva", "Save");
                    (beside(html! { button type="submit" aria-label={ (change) ": Password" } { (change) } }, info(w, "change", change, if mine.shared.is_some() && mine.linked { w.t(concat!("Dagli altri browser esci, qui resti dentro. ", login!(), " resta collegato."), concat!("You are signed out of your other browsers and stay in here. ", login!(), " stays connected.")) } else { w.t("Dagli altri browser esci, qui resti dentro.", "You are signed out of your other browsers and stay in here.") })))
                }
            } } @else { p { (w.t(concat!("Si cambia da casa o con ", network!(), ", non da internet."), concat!("This is done at home or through ", network!(), ", not from the internet."))) } }
        } }
        (leave(w))
        div.look #look {
            form method="post" action="/me/colours" { fieldset { legend { (w.t("Tema", "Theme")) } (choice("theme", themes.into_iter())) } }
            form method="post" action="/me/language" { fieldset { legend { (w.t("Lingua", "Language")) } (languages(w)) } }
        }
        form method="post" action="/sign-out" { button type="submit" { (w.t("Esci", "Sign out")) } }
        form method="post" action="/me/sessions" {
            @let out = w.t("Esci ovunque", "Sign out everywhere");
            (beside(html! { button type="submit" { (out) } }, info(w, "out", out, w.t("Da questa pagina, in tutti i browser. Per quando hai perso un telefono o un computer.", "From this page, in all browsers. For when you lost a phone or a computer."))))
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
