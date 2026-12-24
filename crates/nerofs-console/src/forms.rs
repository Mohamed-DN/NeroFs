// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The pages with a form: the door, invitations, one's own account and one person. Every form works
//! without the script.

use maud::{Html, html};
use qrcodegen::{QrCode, QrCodeEcc};

use crate::model::{Account, Role, Time, Way};
use crate::oidc::Connection;
use crate::pages::{MARK, Me, OFFERED, Page, document, leading, role, shell};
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
            @if new { p { (w.t("Qui non è ancora entrato nessuno. Sul server scrivi:", "Nobody has come in yet. On the server, type:")) } p { code { (FIRST) } } }
            label { (w.t("Nome", "Name")) input name="name" autocomplete="username" autocapitalize="none" maxlength="64" required; }
            label { "Password" input name="password" type="password" autocomplete="current-password" required; }
            label { (w.t("Codice dell'app", "Code from the app")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            button.go type="submit" { (title) }
        }
        @if let Some(name) = shared { p { a.button.quiet href="/oidc/start" { (w.t("Entra con", "Sign in with")) " " (name) } } }
        p { a href="/welcome" { (w.t("Ho un invito", "I have an invitation")) } }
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
    leading(w, title, "out", Some(to), body)
}

/// After an account was connected: with whom. It does not go on by itself, so that a mistake is seen.
#[must_use]
pub fn connected(w: &Words, shared: &str, theirs: &str) -> Html {
    let title = w.t("Collegato", "Connected");
    let body = html! {
        main #main.door { p.word { (MARK) "NeroFS" } h1 { (title) }
            p { (w.t("Da adesso ti riconosce", "From now on you are known by")) " " (shared) (w.t(", dove sei ", ", where you are ")) strong { (theirs) } "." }
            p { (w.t("Non sei tu? Scollega subito nella tua pagina, o chiedi a un proprietario di toglierti e invitarti di nuovo.", "Is that not you? Disconnect at once on your page, or ask an owner to remove and invite you again.")) }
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
            p { (shared) " " (w.t("ti ha riconosciuto. Un proprietario conferma anche con la sua app per i codici.", "knows you. An owner confirms with the app for codes too.")) }
            label { (w.t("Codice dell'app", "Code from the app")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus; }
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
        label { (w.t("Codice dell'app", "Code from the app")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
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
    let body = html! {
        (trouble(t))
        (trouble(s.trouble))
        section {
        @if let Some(c) = s.on {
            p { (w.t("Acceso da", "Turned on by")) " " (c.by) ", " (w.moment(c.at, now)) ". " (if c.passwords {
                w.t("Chi è collegato può entrare anche con la sua password di qui.", "Whoever is connected can also use their password here.")
            } else {
                w.t("Chi è collegato entra solo da lì. I proprietari possono sempre usare la password di qui.", "Whoever is connected comes in only from there. Owners can always use their password here.")
            }) }
            h2 { (w.t("Le chiavi accettate", "The accepted keys")) }
            (keys(c))
        } @else {
            p { (w.t("È spento. Questa pagina funziona da sola, con password e codice.", "It is off. This page works by itself, with password and code.")) }
        }
        p { (w.t("Le persone nuove ricevono da lì il ruolo, e chi lì non ha un ruolo non entra. Nessuno diventa proprietario da lì, e i numeri degli utenti si danno solo qui.", "New people get their role from there, and whoever has none there does not come in. Nobody becomes an owner from there, and the numbers of the users are given only here.")) }
        }
        @if let Some(c) = s.found {
            form method="post" action="/people/shared/on" {
                h2 { (w.t("Controlla prima di accettare", "Check before you accept")) }
                p { (w.t("Sul server di", "On the server of")) " " (name) ", " code { "neroid-product show " (c.client) } " " (w.t("deve mostrare le stesse chiavi. Se sono diverse, fermati: qualcuno si è messo in mezzo.", "must show the same keys. If they differ, stop: somebody is in between.")) }
                (keys(c))
                input type="hidden" name="mark" value=(c.mark());
                label.choice { input type="checkbox" name="passwords" value="yes" checked[s.on.is_some_and(|c| c.passwords)]; span { (w.t("Chi è collegato può entrare anche con la password di qui. Un blocco lì allora non basta.", "Whoever is connected can also use their password here. A block there is then not enough.")) } }
                label.choice { input type="checkbox" name="same" value="yes" required; span { (w.t("Le ho confrontate, sono le stesse", "I compared them, they are the same")) } }
                (proof(w))
                button type="submit" { (w.t("Accetta e accendi", "Accept and turn on")) }
            }
        } @else {
            form method="post" action="/people/shared/look" {
                button type="submit" { (if s.on.is_some() { w.t("Leggi le chiavi di adesso", "Read the keys of now") } else { w.t("Prepara il collegamento", "Prepare the connection") }) }
            }
        }
        @if s.on.is_some() {
            form method="post" action="/people/shared/off" {
                h2 { (w.t("Spegni", "Turn off")) }
                p { (w.t("Chi è entrato da lì esce subito. Chi ha una password di qui può usarla di nuovo, anche se lì è bloccato.", "Whoever came in from there is signed out at once. Whoever has a password here can use it again, even if they are blocked there.")) }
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
        html! { h1 { (name) } },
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
            h1 { (title) }
            (trouble(t))
            input type="hidden" name="invitation" value=(code);
            // A password manager keeps the name with the password.
            input.hidden name="name" autocomplete="username" value=(invitation.name) readonly tabindex="-1" aria-hidden="true";
            p { (w.t("Inquadra questo disegno con un'app per i codici, per esempio quella delle password del telefono.", "Scan this with an app for codes, for example the password app of your phone.")) }
            (qr(&app.uri(server, &invitation.name), w.t("Codice QR per l'app", "QR code for the app")))
            details { summary { (w.t("Non riesci a inquadrarlo?", "Cannot scan it?")) } p { (w.t("Scrivi nell'app questa chiave:", "Type this key into the app:")) " " code { (app.text()) } } }
            label { (w.t("Le sei cifre che l'app mostra", "The six digits that the app shows")) input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required; }
            label { (w.t("Una password nuova, almeno 12 caratteri", "A new password, at least 12 characters")) input name="password" type="password" autocomplete="new-password" minlength=(MIN_PASSWORD) maxlength="256" required; }
            button.go type="submit" { (w.t("Entra", "Sign in")) }
        }
    };
    door(w, server, &title, body)
}

fn roles(w: &Words, now: Role) -> Html {
    html! { @for r in OFFERED { label.choice {
        input type="radio" name="role" value=(role_value(r)) checked[r == now] required;
        span { strong { (role(w, r)) } " " (what(w, r)) }
    } } }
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
            "vede solo quanto spazio usa",
            "sees only how much space they use",
        ),
    }
}

fn uid(w: &Words, now: Option<u32>) -> Html {
    html! { label { (w.t("Numero dell'utente (uid), per chi vede solo il suo spazio", "Number of the user (uid), for whoever sees only their own space"))
    input name="uid" inputmode="numeric" autocomplete="off" maxlength="10" value=[now]; } }
}

/// Invites somebody.
#[must_use]
pub fn invite(w: &Words, me: &Me, server: &str, t: Trouble<'_>) -> Html {
    let title = w.t("Invita una persona", "Invite somebody");
    let body = html! {
        form method="post" action="/people/invite" {
            (trouble(t))
            label { (w.t("Nome", "Name")) input name="name" autocomplete="off" maxlength="64" required; }
            fieldset { legend { (w.t("Che cosa può vedere", "What they may see")) } (roles(w, Role::Person)) }
            (uid(w, None))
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

/// The code of a new invitation. It is shown this once.
#[must_use]
pub fn invited(w: &Words, me: &Me, server: &str, host: &str, name: &str, code: &str) -> Html {
    let title = format!("{} {name}", w.t("Invito per", "Invitation for"));
    let body = html! {
        ol.steps {
            li { (w.t("Dai questo codice a", "Give this code to")) " " (name) ", " (w.t("a voce o con un messaggio privato:", "in person or in a private message:")) p { code.big { (code) } } }
            li { (w.t("Da casa o con NeroNet, apre", "At home or through NeroNet, they open")) " " code { "https://" (host) "/welcome" } }
        }
        p { (w.t("Vale 24 ore e una volta sola. Questa pagina non lo mostra più.", "It works once, for 24 hours. This page does not show it again.")) }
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
    user: Option<u32>,
    now: Time,
    t: Trouble<'_>,
) -> Html {
    let name = || html! { input type="hidden" name="name" value=(a.name); };
    let body = html! {
        (trouble(t))
        p { @if let Some(at) = a.last_seen { (w.t("Ultimo accesso", "Last sign-in")) ": " (w.moment(at, now)) } }
        form method="post" action="/people/role" {
            (name())
            @if a.ways.contains(&Way::Shared) { p { (w.t("Il ruolo arriva dall'accesso condiviso: quello che scegli qui dura fino alla prossima conferma. Il numero dell'utente resta.", "The role comes from the shared sign-in: what you choose here lasts until it confirms them again. The number of the user stays.")) } }
            fieldset { legend { (w.t("Che cosa può vedere", "What they may see")) } (roles(w, a.role)) }
            (uid(w, user))
            button type="submit" { (w.t("Salva", "Save")) }
        }
        form method="post" action="/people/sessions" {
            (name())
            h2 { (w.t("Browser aperti", "Open browsers")) ": " (a.sessions) }
            p { (w.t("Per tornare dovrà entrare di nuovo.", "To come back they have to sign in again.")) }
            button type="submit" { (w.t("Fallo uscire ovunque", "Sign them out everywhere")) }
        }
        form method="post" action="/people/remove" {
            (name())
            h2 { (w.t("Togli", "Remove")) " " (a.name) }
            p { (w.t("Non aprirà più questa pagina. I suoi file restano dove sono.", "They can no longer open this page. Their files stay where they are.")) }
            @if a.ways.contains(&Way::Shared) { p { (w.t("Prima togli il ruolo nell'accesso condiviso, altrimenti può entrare di nuovo come persona nuova.", "First take the role away in the shared sign-in, or they can come in again as somebody new.")) } }
            label.choice { input type="checkbox" name="sure" value="yes" required; span { (w.t("Sì, toglilo", "Yes, remove them")) } }
            button.danger type="submit" { (w.t("Togli", "Remove")) }
        }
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
    /// Whether the account is connected.
    pub linked: bool,
    /// Whether it has a password here.
    pub password: bool,
    /// Whether this session came with that password.
    pub local: bool,
}

/// One's own account.
#[must_use]
pub fn account(w: &Words, me: &Me, server: &str, mine: &Mine<'_>, t: Trouble<'_>) -> Html {
    let body = html! {
        (trouble(t))
        p { (role(w, me.role)) ": " (what(w, me.role)) }
        @if let Some(name) = mine.shared {
            @if mine.linked && !mine.password {
                p { (w.t("Entri con", "You sign in with")) " " (name) "." }
            } @else if mine.linked {
                form method="post" action="/me/disconnect" {
                    h2 { (w.t("Collegato con", "Connected with")) " " (name) }
                    @if me.role == Role::Owner { p { (w.t("Puoi entrare anche con la password di qui. Un blocco lì non chiude questa strada.", "You can also sign in with your password here. A block there does not close this way.")) } }
                    @if mine.local {
                        (proof(w))
                        button type="submit" { (w.t("Scollega", "Disconnect")) }
                    } @else { p { (w.t("Per scollegarlo entra prima con la password di qui.", "To disconnect it, sign in with your password here first.")) } }
                }
            } @else if mine.local {
                form method="post" action="/me/connect" {
                    h2 { (w.t("Entrare con", "Sign in with")) " " (name) }
                    p { (w.t("Collega questa persona al tuo accesso di là. Il ruolo di proprietario resta deciso qui.", "Connects this person with your account there. Who is an owner is still decided here.")) }
                    (proof(w))
                    button type="submit" { (w.t("Collega", "Connect")) }
                }
            }
        }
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
            p { (w.t("Hai perso un telefono o un computer?", "Lost a phone or a computer?")) }
            button type="submit" { (w.t("Esci da tutti i browser", "Sign out everywhere")) }
        }
        @if mine.password { p { (w.t("Per cambiare la password chiedi un nuovo invito a chi ha accesso al server.", "To change your password, ask whoever has access to the server for a new invitation.")) } }
    };
    shell(
        w,
        me,
        server,
        Page::Me,
        html! { h1 { (me.name) } },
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
