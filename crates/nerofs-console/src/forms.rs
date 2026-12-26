// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages with a form: the door, invitations, one's own account and one person. Every form works
//! without the script.

use std::collections::{BTreeMap, BTreeSet};

use maud::{Html, html};
use qrcodegen::{QrCode, QrCodeEcc};

use crate::model::{Account, Role, Time, Way};
use crate::oidc::Connection;
use crate::pages::{MARK, Me, OFFERED, Page, beside, called, document, info, leading, role, shell};
use crate::secret::{AppSecret, MIN_PASSWORD};
use crate::store::Invitation;
use crate::text::{Theme, Words};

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
        html! { main #main.door { p.word { (MARK) "NeroFS" } @if !server.is_empty() { p.name { (server) } } (body) } },
    )
}

/// The sign-in. `new` if nobody has ever come in, `shared` the name of the shared sign-in if it is on.
#[must_use]
pub fn sign_in(w: &Words, server: &str, new: bool, shared: Option<&str>, t: Trouble<'_>) -> Html {
    let title = w.t("Entra", "Sign in");
    let body = html! {
        form method="post" action="/sign-in" {
            h1 { (title) }
            (trouble(t))
            @if new { p { (w.t("Qui non è ancora entrato nessuno. Nel terminale del server scrivi questo, con il tuo nome al posto di NAME:", "Nobody has come in yet. In the terminal of the server type this, with your name in place of NAME:")) } p { code { (FIRST) } } p { (w.t("Ti dà un codice: usalo con «Ho un invito», qui sotto.", "It gives you a code: use it with “I have an invitation” below.")) } }
            label { (w.t("Nome", "Name")) input name="name" autocomplete="username" autocapitalize="none" maxlength="64" required; }
            label { "Password" input name="password" type="password" autocomplete="current-password" required; }
            label { (w.t("Le sei cifre dell'app per i codici", "The six digits from the app for codes")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            button.go type="submit" { (title) }
        }
        @if let Some(name) = shared { p { a.button.quiet href="/oidc/start" { (w.t("Entra con", "Sign in with")) " " (name) } } }
        p { a href="/welcome" { (w.t("Ho un invito", "I have an invitation")) } }
        @if !new { details { summary { (w.t("Hai perso il telefono o la password?", "Lost your phone or password?")) }
            p { (w.t("Chiedi a un proprietario un nuovo accesso: lo prepara dal tuo nome, nella pagina Persone. Se l'unico proprietario sei tu, si fa sul server: guida, capitolo 5.8.", "Ask an owner for a new access: they make it under your name, on the page People. If you are the only owner, it is done on the server: guide, section 5.8.")) }
        } }
    };
    door(w, server, title, body)
}

/// A page that goes on by itself. A redirect would not do: after one from another site the browser keeps our
/// cookie back, and our own forms may not lead elsewhere.
#[must_use]
pub fn onward(w: &Words, to: &str, title: &str) -> Html {
    let body = html! {
        main #main.door { p.word { (MARK) "NeroFS" } h1 { (title) } p { a href=(to) { (w.t("Continua", "Continue")) } } }
    };
    leading(w, title, "out", Some((0, to)), body)
}

/// After an account was connected: with whom. It does not go on by itself, so that a mistake is seen.
#[must_use]
pub fn connected(w: &Words, shared: &str, theirs: &str) -> Html {
    let title = w.t("Collegato", "Connected");
    let body = html! {
        main #main.door { p.word { (MARK) "NeroFS" } h1 { (title) }
            p { (w.t("Da adesso ti riconosce", "From now on you are known by")) " " (shared) (w.t(", dove sei ", ", where you are ")) strong { (theirs) } "." }
            p { (w.t("Non sei tu? Scollegalo subito nella tua pagina, o chiedi a un proprietario di toglierti e invitarti di nuovo.", "Is that not you? Disconnect at once on your page, or ask an owner to remove and invite you again.")) }
            p { a.button href="/me" { (w.t("Continua", "Continue")) } }
        }
    };
    document(w, title, "out", body)
}

/// The code of the app, for an owner whom the shared sign-in sent.
#[must_use]
pub fn owner_code(w: &Words, server: &str, shared: &str, t: Trouble<'_>) -> Html {
    let title = w.t("Manca il codice", "The code is missing");
    let body = html! {
        form method="post" action="/oidc/code" {
            h1 { (title) }
            (trouble(t))
            p { (shared) " " (w.t("ti ha riconosciuto. Per entrare come proprietario servono anche le sei cifre della tua app per i codici.", "knows you. To come in as an owner you also need the six digits from your app for codes.")) }
            label { (w.t("Le sei cifre dell'app per i codici", "The six digits from the app for codes")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus; }
            button.go type="submit" { (w.t("Entra", "Sign in")) }
        }
        p { a href="/sign-in" { (w.t("Entra con la password", "Sign in with your password")) } }
    };
    door(w, server, title, body)
}

/// Password and code once more, before something that matters.
fn proof(w: &Words) -> Html {
    html! {
        label { (w.t("La tua password", "Your password")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
        label { (w.t("Le sei cifre dell'app per i codici", "The six digits from the app for codes")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
    }
}

/// The same with the reason, for what decides who comes in.
fn confirm(w: &Words, id: &str) -> Html {
    let title = w.t("Conferma che sei tu", "Confirm that it is you");
    html! {
        (beside(html! { p { strong { (title) } } }, info(w, id, title, w.t("Chi trova il tuo browser aperto non deve poter decidere chi entra.", "Whoever finds your browser open must not decide who comes in."))))
        (proof(w))
    }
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
    let about = called(w, w.t("Con NeroID una persona usa lo stesso accesso per tutti i programmi della casa. Il suo ruolo in questa console si decide lì, e chi lì non ne ha uno non entra. Chi è proprietario, e di chi è ogni spazio, si decide solo qui.", "With NeroID a person uses one sign-in for all programs of the house. Their role in this console is decided there, and whoever has none there does not come in. Who is an owner, and whose each space is, is decided only here."));
    let body = html! {
        (trouble(t))
        (trouble(s.trouble))
        section {
        p { (called(w, w.t("Chi blocchi in NeroID non entra più in questa pagina, ma la sua password per aprire i file vale ancora. Sul server la togli con", "Whoever you block in NeroID no longer comes into this page, but their password for opening files still works. On the server, take it away with"))) " " code { "sudo nerofs-smb-bridge remove-user " (w.t("NOME", "NAME")) } (w.t(", o per uno spazio con ", ", or for a space with ")) code { "sudo nerofs space close " (w.t("NOME", "NAME")) } }
        @if let Some(c) = s.on {
            p { (w.t("È acceso. Lo ha acceso", "It is on. Turned on by")) " " (c.by) ", " (w.moment(c.at, now)) ". " (if c.passwords {
                w.t("Chi è collegato può entrare anche con la sua password di NeroFS.", "Whoever is connected can also use their NeroFS password.")
            } else {
                w.t("Chi è collegato entra solo da lì. I proprietari possono sempre usare la password di NeroFS.", "Whoever is connected comes in only from there. Owners can always use their NeroFS password.")
            }) }
            h2 { (w.t("Le chiavi che hai accettato", "The keys that you accepted")) }
            (keys(c))
        } @else {
            p { (w.t("È spento. Nella console si entra solo con la password di NeroFS e il codice.", "It is off. The console opens only with the NeroFS password and the code.")) }
        }
        }
        @if let Some(c) = s.found {
            form method="post" action="/people/shared/on" {
                h2 { (w.t("Controlla prima di accettare", "Check before you accept")) }
                p { (w.t("Queste chiavi dicono con chi sta parlando la console. Nel terminale del server di", "These keys tell with whom the console is talking. In the terminal of the server of")) " " (name) (w.t(" scrivi ", " type ")) code { "sudo neroid-product show " (c.client) } (w.t(": deve mostrare le stesse. Se sono diverse, fermati: qualcuno si è messo in mezzo.", ": it must show the same ones. If they differ, stop: somebody is in between.")) }
                (keys(c))
                input type="hidden" name="mark" value=(c.mark());
                label.choice { input type="checkbox" name="passwords" value="yes" checked[s.on.is_some_and(|c| c.passwords)]; span { (called(w, w.t("Chi è collegato può entrare anche con la password di NeroFS. Allora per fermare qualcuno non basta bloccarlo in NeroID.", "Whoever is connected can also use their NeroFS password. Then blocking somebody in NeroID is not enough to stop them."))) } }
                label.choice { input type="checkbox" name="same" value="yes" required; span { (w.t("Le ho confrontate, sono le stesse", "I compared them, they are the same")) } }
                (proof(w))
                button type="submit" { (called(w, w.t("Accendi l'accesso con NeroID", "Turn on sign-in with NeroID"))) }
            }
        } @else {
            form method="post" action="/people/shared/look" {
                @let read = if s.on.is_some() { w.t("Rileggi la chiave", "Read the key again") } else { w.t("Leggi la chiave", "Read the key") };
                (beside(html! { button type="submit" { (read) } }, info(w, "read", read, w.t("Non accende ancora niente. Accendi dopo, quando hai confrontato la chiave.", "It turns nothing on yet. You do that afterwards, once you compared the key."))))
            }
        }
        @if s.on.is_some() {
            form method="post" action="/people/shared/off" {
                @let off = w.t("Spegni", "Turn off");
                h2 { (off) }
                p { (w.t("Chi è entrato da lì esce subito. Chi ha una password di NeroFS può usarla di nuovo, anche se lì è bloccato.", "Whoever came in from there is signed out at once. Whoever has a NeroFS password can use it again, even if they are blocked there.")) }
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

/// Where the code of an invitation goes.
#[must_use]
pub fn welcome(w: &Words, server: &str, t: Trouble<'_>) -> Html {
    let title = w.t("Usa l'invito", "Use an invitation");
    let body = html! {
        form method="post" action="/welcome" {
            h1 { (title) }
            (trouble(t))
            label { (w.t("Codice dell'invito", "Code of the invitation")) input name="invitation" autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="40" required; }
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

/// A password and an app for whoever holds `code`.
#[must_use]
pub fn join(
    w: &Words,
    server: &str,
    code: &str,
    invitation: &Invitation,
    app: &AppSecret,
    t: Trouble<'_>,
) -> Html {
    let title = format!("{} {}", w.t("Ciao", "Hello"), invitation.name);
    let body = html! {
        form method="post" action="/join" {
            (beside(html! { h1 { (title) } }, info(w, "why", w.t("Perché un'app", "Why an app"), w.t("Le sei cifre cambiano di continuo, sul tuo telefono. Così la password da sola non basta a nessuno.", "The six digits keep changing, on your phone. So the password alone is of no use to anybody."))))
            (trouble(t))
            input type="hidden" name="invitation" value=(code);
            // A password manager keeps the name with the password.
            input.hidden name="name" autocomplete="username" value=(invitation.name) readonly tabindex="-1" aria-hidden="true";
            p { (w.t("Apri sul telefono un'app per i codici, per esempio Password su iPhone o Google Authenticator su Android, e inquadra questo disegno.", "On your phone open an app for codes, for example Passwords on an iPhone or Google Authenticator on Android, and scan this picture.")) }
            (qr(&app.uri(server, &invitation.name), w.t("Codice QR per l'app", "QR code for the app")))
            p { a href=(app.uri(server, &invitation.name)) { (w.t("Sei già sul telefono? Apri l'app da qui", "Already on the phone? Open the app from here")) } }
            details { summary { (w.t("Non riesci a inquadrarlo?", "Cannot scan it?")) } p { (w.t("Scrivi nell'app questa chiave:", "Type this key into the app:")) " " code { (app.text()) } } }
            label { (w.t("Le sei cifre che l'app mostra", "The six digits that the app shows")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            (beside(html! { label { (w.t("Una password nuova, almeno 12 caratteri", "A new password, at least 12 characters")) input name="password" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; } }, advice(w)))
            button.go type="submit" { (w.t("Entra", "Sign in")) }
        }
    };
    door(w, server, &title, body)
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

fn roles(w: &Words, now: Role) -> Html {
    let title = w.t("Che cosa può vedere", "What they may see");
    html! { fieldset { legend { (title) } @for r in OFFERED { label.choice {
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
            "vede tutto e decide chi entra",
            "sees everything and decides who comes in",
        ),
        Role::Operator => w.t("si occupa dei dischi", "looks after the disks"),
        Role::Viewer => w.t(
            "vede tutto, non decide chi entra",
            "sees everything, does not decide who comes in",
        ),
        Role::Person => w.t(
            "vede il suo spazio e riporta indietro i suoi file di prima",
            "sees their own space and brings back their own earlier files",
        ),
    }
}

/// Whose files are theirs, by name.
fn space(w: &Words, typed: &Typed) -> Html {
    let (known, now) = (&typed.known, typed.uid);
    let shared = now.and_then(|uid| typed.chosen.get(&uid));
    let other = now.filter(|uid| !known.contains_key(uid));
    let is_closed = |uid: &u32| typed.closed.contains(uid);
    // The open ones first.
    let open = known.iter().filter(|(uid, _)| !is_closed(uid));
    let all = open.chain(known.iter().filter(|(uid, _)| is_closed(uid)));
    html! {
        label { (w.t("Il suo spazio, per chi vede solo quello", "Their space, for whoever sees only that")) select name="uid" {
            option value="" { (w.t("Non ancora scelto", "Not chosen yet")) }
            @for (uid, name) in all { option value=(uid) selected[now == Some(*uid)] { (name) @if *name != uid.to_string() { " (" (uid) ")" } @if is_closed(uid) { ", " (w.t("chiuso", "closed")) } @if let Some(whose) = typed.chosen.get(uid) { ", " (w.t("già scelto per", "chosen already for")) " " (whose) } } }
        } }
        @if let Some(whose) = shared { p { strong { (w.t("Questo spazio è anche di", "This space also belongs to")) " " (whose) (w.t(": vedono gli stessi file.", ": they see the same files.")) } } }
        p { (w.t("Vedrà anche i nomi dei file vecchi e cancellati di questo spazio, e potrà riportarli indietro.", "They will also see the names of old and deleted files in this space, and can bring them back.")) }
        details open[other.is_some()] { summary { (w.t("Non è nella lista?", "Not in the list?")) }
            label { (w.t("Scrivi il suo numero sul server (uid)", "Type their number on the server (uid)")) input name="other" inputmode="numeric" autocomplete="off" maxlength="10" value=[other]; }
            p.hint { (w.t("La lista mostra chi ha già dei file o un nome nella configurazione. Il numero lo dice il server con", "The list shows whoever has files or a name in the configuration. The server tells the number with")) " " code { "id -u " (w.t("NOME", "NAME")) } }
        }
    }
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
    let title = w.t("Invita una persona", "Invite somebody");
    let body = html! {
        form method="post" action="/people/invite" {
            (trouble(t))
            label { (w.t("Nome", "Name")) input name="name" autocomplete="off" maxlength="64" value=(typed.name) required; }
            (roles(w, typed.role))
            (space(w, typed))
            (confirm(w, "sure"))
            button type="submit" { (w.t("Crea l'invito", "Make the invitation")) }
        }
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
    let body = html! {
        ol.steps {
            li { (w.t("Dai questo codice a", "Give this code to")) " " (name) ", " (w.t("a voce o con un messaggio privato:", "in person or in a private message:")) p { code.big { (code) } } }
            li { (w.t("Da casa o con NeroNet, apre", "At home or through NeroNet, they open")) " " code { "https://" (host) "/welcome" } " " (w.t("e scrive il codice.", "and type the code.")) }
            li { (w.t("Sceglie una password e collega un'app per i codici sul telefono. La pagina spiega come.", "They choose a password and connect an app for codes on their phone. The page explains how.")) }
        }
        @if again.is_some() { p { (called(w, w.t("Password, app e NeroID di prima non aprono più questa pagina. Se il codice scade o lo annulli, resta fuori finché non ne fai un altro.", "The old password, app and NeroID no longer open this page. If the code ends or you cancel it, they stay out until you make another."))) } }
        @if again == Some(1) { p { strong { (w.t("Vale un'ora sola, perché è per un proprietario.", "It works for one hour only, because it is for an owner.")) } } }
        @else { p { (w.t("Vale 24 ore.", "It works for 24 hours.")) } }
        p { (w.t("Vale una volta sola. Copialo adesso: poi non si vede più. Se si perde, fanne un altro.", "It works once. Copy it now: it is not shown again. If it gets lost, make another.")) }
        p { a href="/people" { (w.t("Torna alle persone", "Back to the people")) } }
    };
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
        form method="post" action="/people/role" {
            (name())
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t("Il ruolo arriva da NeroID: se lo cambi qui, dura solo finché NeroID lo conferma di nuovo, pochi minuti. Lo spazio resta.", "The role comes from NeroID: a change here lasts only until NeroID confirms it again, a few minutes. Their space stays."))) } }
            (roles(w, typed.role))
            (space(w, typed))
            (confirm(w, "sure"))
            button type="submit" { (w.t("Salva", "Save")) }
        }
        @if a.sessions > 0 { form method="post" action="/people/sessions" {
            (name())
            h2 { (w.t("Browser in cui è entrato", "Browsers where they are signed in")) ": " (a.sessions) }
            button type="submit" { (w.t("Fallo uscire ovunque", "Sign them out everywhere")) }
        } }
        @if a.name != me.name && (a.closed || a.ways.contains(&Way::PasswordAndCode)) { details open[a.closed] { summary { @if a.closed { (w.t("È fuori finché non usa un nuovo accesso", "They are out until they use a new access")) } @else { (w.t("Ha perso il telefono o la password?", "Did they lose their phone or password?")) } }
        form method="post" action="/people/again" {
            (name())
            @let how = w.t("Un nuovo accesso", "A new access");
            (beside(html! { p { (w.t("Da subito password, app e NeroID di prima non aprono più questa pagina, e non tornano a valere. Dai il codice solo a chi riconosci di persona o al telefono.", "From now on the old password, app and NeroID no longer open this page, and they do not work again. Give the code only to somebody whom you recognise in person or on the phone.")) } }, info(w, "again", how, w.t("Con il codice questa persona sceglie una password nuova e collega di nuovo l'app per i codici. Ruolo e spazio restano.", "With the code this person chooses a new password and connects the app for codes again. Role and space stay."))))
            p { (w.t("La password per aprire i file è un'altra, e sul telefono perso vale ancora. Cambiala sul server con", "The password for opening files is another one, and on the lost phone it still works. Change it on the server with")) " " code { "sudo nerofs-smb-bridge add-user " (w.t("NOME", "NAME")) } }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t("Se il telefono era entrato anche in NeroID, chiudi il suo accesso anche lì.", "If the phone was signed in to NeroID too, close its access there as well."))) } }
            (confirm(w, "sure-again"))
            button type="submit" { (w.t("Prepara un nuovo accesso", "Make a new access")) }
        } } }
        details { summary { (w.t("Togli", "Remove")) " " (a.name) }
        form method="post" action="/people/remove" {
            (name())
            p { (w.t("Non aprirà più questa pagina. I suoi file restano dove sono.", "They can no longer open this page. Their files stay where they are.")) }
            p { (w.t("Se ha una password per aprire i file, quella vale ancora. Sul server la togli con", "If they have a password for opening files, that one still works. On the server, take it away with")) " " code { "sudo nerofs-smb-bridge remove-user " (w.t("NOME", "NAME")) } }
            @if a.ways.contains(&Way::Shared) { p { (called(w, w.t("Prima togli il ruolo a questa persona in NeroID, altrimenti può entrare di nuovo come se fosse nuova.", "First take this person's role away in NeroID, or they can come in again as if they were new."))) } }
            label.choice { input type="checkbox" name="sure" value="yes" required; span { (w.t("Sì, toglilo", "Yes, remove them")) } }
            (confirm(w, "sure-remove"))
            button.danger type="submit" { (w.t("Togli", "Remove")) }
        } }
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
    let body = html! {
        (trouble(t))
        @if let Some(name) = mine.shared {
            @if mine.linked && !mine.password {
                p { (w.t("Entri con", "You sign in with")) " " (name) "." }
            } @else if mine.linked {
                form method="post" action="/me/disconnect" {
                    h2 { (w.t("Collegato con", "Connected with")) " " (name) }
                    @if me.role == Role::Owner { p { (w.t("Puoi entrare anche con la password di NeroFS. Un blocco lì non chiude questa strada.", "You can also sign in with your NeroFS password. A block there does not close this way.")) } }
                    @if mine.local {
                        (proof(w))
                        button type="submit" { (called(w, w.t("Scollega NeroID", "Disconnect NeroID"))) }
                    } @else { p { (w.t("Per scollegarlo entra prima con la password di NeroFS.", "To disconnect it, sign in with your NeroFS password first.")) } }
                }
            } @else if mine.local {
                form method="post" action="/me/connect" {
                    (beside(html! { h2 { (w.t("Entrare con", "Sign in with")) " " (name) } }, info(w, "link", name, w.t("Da allora entri con un solo accesso, quello che usi anche per gli altri programmi. Chi è proprietario si decide sempre qui.", "From then on you come in with one sign-in, the one you use for the other programs too. Who is an owner is still decided here."))))
                    (proof(w))
                    button type="submit" { (called(w, w.t("Collega NeroID", "Connect NeroID"))) }
                }
            }
        }
        @if let Some(keys) = mine.keys { p { a href={ (keys) "/" } { (w.t("Le tue chiavi", "Your keys")) } " " (called(w, w.t("si vedono e si aggiungono in NeroID.", "are shown and added in NeroID."))) } }
        @if mine.password { section {
            h2 { (w.t("Cambia la password", "Change your password")) }
            @if mine.home { details open[mine.changing] { summary { (w.t("Scegline una nuova", "Choose a new one")) }
                form method="post" action="/me/password" {
                    input.hidden name="name" autocomplete="username" value=(me.name) readonly tabindex="-1" aria-hidden="true";
                    label { (w.t("La password di adesso", "Your password of now")) input name="password" type="password" autocomplete="current-password" maxlength="256" required; }
                    (beside(html! { label { (w.t("Quella nuova, almeno 12 caratteri", "The new one, at least 12 characters")) input name="new" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; } }, advice(w)))
                    label { (w.t("Quella nuova, ancora una volta", "The new one once more")) input name="again" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; }
                    label { (w.t("Le sei cifre dell'app per i codici", "The six digits from the app for codes")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
                    @let change = w.t("Cambia la password", "Change the password");
                    (beside(html! { button type="submit" { (change) } }, info(w, "change", change, w.t("Dagli altri browser esci, qui resti dentro.", "You are signed out of your other browsers and stay in here."))))
                }
            } } @else { p { (w.t("Si cambia da casa o con NeroNet, non da internet.", "This is done at home or through NeroNet, not from the internet.")) } }
        } }
        form method="post" action="/me/colours" {
            fieldset { legend { (w.t("Colori", "Colours")) }
                @for (t, name) in [(Theme::Device, w.t("Come il dispositivo", "Like the device")), (Theme::Dark, w.t("Nero", "Black")), (Theme::Light, w.t("Bianco", "White"))] {
                    label.choice { input type="radio" name="theme" value=(t.name()) checked[t == w.theme] required; span { (name) } }
                }
            }
            button type="submit" { (w.t("Usa questi", "Use these")) }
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
        html! {
            h1 { (me.name) }
            (beside(html! { p { (role(w, me.role)) } }, info(w, "role", role(w, me.role), what(w, me.role))))
        },
        &me.name,
        body,
    )
}

/// A page that says one thing.
#[must_use]
pub fn message(w: &Words, title: &str, text: &str, back: Option<(&str, &str)>) -> Html {
    document(
        w,
        title,
        "out",
        html! { main #main.door { p.word { (MARK) "NeroFS" } h1 { (title) } p { (text) } @if let Some((href, name)) = back { p { a href=(href) { (name) } } } } },
    )
}
