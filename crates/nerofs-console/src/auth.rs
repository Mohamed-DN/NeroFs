// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Who comes in: sign-in, sessions, invitations, and the brake for whoever guesses.
//!
//! Every answer about somebody is looked up again at each request, so a role that changes or an account
//! that goes counts at once. The functions block (hashing, the disk): call them where that is allowed.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::aside::Aside;
use crate::iam::NoKeys;
use crate::model::{self, Entry, Event, Reason, Role, Time, Way};
use crate::oidc::{Claims, Connection, Key};
use crate::secret::{self, AppSecret, MAX_PASSWORD, MIN_PASSWORD, fingerprint};
use crate::store::{Account, Invitation, Link, Refusal, Seen, Store};

/// A session without a request ends after this time.
const IDLE: Duration = Duration::from_secs(3600);
/// A session ends after this time in any case.
const LONGEST: Duration = Duration::from_secs(24 * 3600);
/// Browsers of one person; the oldest one is signed out.
const MAX_SESSIONS: usize = 10;
/// How long an invitation works, in seconds.
pub const INVITATION_LASTS: Time = 24 * 3600;
/// How long the code works with which another owner gets a new password and app, in seconds.
const OWNER_ACCESS_LASTS: i64 = 3600;
/// Mistakes from one address before it has to wait.
const FREE_TRIES: u32 = 5;
/// The first wait; each further mistake doubles it.
const FIRST_WAIT: Duration = Duration::from_secs(30);
/// The longest wait.
const LONGEST_WAIT: Duration = Duration::from_secs(15 * 60);
/// Mistakes are forgotten after so long without another one.
const FORGIVEN: Duration = Duration::from_secs(3600);
/// Addresses that are remembered.
const MAX_ADDRESSES: usize = 4096;
/// Sign-ins that may wait for their turn. A password costs 64 MiB, so they are checked one at a time.
const MAX_WAITING: usize = 8;
/// The same for the public door, apart, so that nobody on the internet keeps those at home from signing in.
const MAX_WAITING_OUTSIDE: usize = 2;
/// Wrong codes with the right password at the public door before the account is closed there. Addresses are
/// cheap on the internet, so there the brake alone does not stop somebody who knows a password.
const MAX_WRONG_CODES: u32 = 10;
/// So many of them, and the person hears of it when they come in.
const WORTH_TELLING: u32 = 5;
/// Failed sign-ins at the public door that the log takes in an hour; the others are only in the journal.
/// Otherwise a stranger could push everything else out of it.
const MAX_NOTED: u32 = 30;
/// Longest name.
const MAX_NAME: usize = 64;
/// How long the record of who changed what stays open after password and code.
const RECORD_OPEN: Duration = Duration::from_secs(15 * 60);

/// Why somebody did not get in, or did not get what they asked for.
#[derive(Debug)]
pub enum Denied {
    /// Name, password or code are wrong. It does not say which.
    Wrong,
    /// Too many mistakes from this address: come back after this time.
    Wait(Duration),
    /// Too many at the same time.
    Busy,
    /// Somebody who knows the password guessed too many codes: from the internet this account is closed.
    OnlyHome,
    /// Password and code are right, but this account is connected and comes in through the shared sign-in.
    OnlyShared,
    /// The same, but what an owner accepted cannot be read, so the shared sign-in is off.
    SharedLost,
    /// The shared sign-in sent somebody without a role here.
    NoRole,
    /// The name of somebody from the shared sign-in belongs to an account that is not connected.
    NameTaken,
    /// They come in only with the code of their new access.
    Closed,
    /// The shared sign-in signs with a key that no owner accepted.
    NewKey,
    /// Too many wrong codes after the shared sign-in: this account comes in with its password only.
    OnlyPassword,
    /// The shared sign-in did not ask them again who they are.
    NotFresh,
    /// This session came through the shared sign-in, and here one with a password is needed.
    OnlyLocal,
    /// What came back from the shared sign-in does not belong to this browser and this attempt.
    NotValid,
    /// The shared sign-in does not answer, or not to us.
    Away,
    /// An owner wanted to read its keys, and this went wrong.
    NoKeys(NoKeys),
    /// Their role does not allow it.
    NotAllowed,
    /// Somebody else has to do this for them.
    NotForOneself,
    /// The invitation does not exist, was used, or is too old.
    NoInvitation,
    /// Password or code are wrong for somebody who is signed in, or the code was used already.
    NotProved,
    /// The new password is too short or too long.
    Password,
    /// The new password is one that people try first.
    Easy,
    /// The new password was typed in two ways.
    Differ,
    /// The name cannot be used, or a person without a number of a user has no space of their own.
    Name,
    /// The change was refused.
    Refused(Refusal),
    /// It was done, but the log did not take it.
    NotNoted,
    /// The system failed.
    Failed,
}

impl From<Refusal> for Denied {
    fn from(r: Refusal) -> Self {
        Self::Refused(r)
    }
}

impl From<secret::Failed> for Denied {
    fn from(_: secret::Failed) -> Self {
        Self::Failed
    }
}

/// Somebody who is signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Who {
    /// Their name.
    pub name: String,
    /// What they may do now.
    pub role: Role,
    /// Whose space is theirs.
    pub uid: Option<u32>,
    /// Whether this session came through the shared sign-in.
    pub shared: bool,
    /// Whether the account is connected with it.
    pub linked: bool,
    /// Whether the account has a password here.
    pub password: bool,
    /// Whether the shared sign-in alone lets this owner in.
    pub no_code: bool,
    /// When and from where this session began, if it did so without the code of the app. It proves less.
    pub weak: Option<Seen>,
}

/// What keeps a session of the shared sign-in going. It has to ask there again and again.
pub struct Stay {
    /// Who it is there.
    pub link: Link,
    /// What was accepted when they came in.
    pub mark: String,
    /// It comes back in each answer.
    pub nonce: String,
    /// Whoever holds this is the only one who asks: a token that is used twice ends the session there.
    pub turn: Arc<tokio::sync::Mutex<Held>>,
}

/// The token for the next question.
pub struct Held {
    /// Works once. Only in memory, never in a log.
    pub refresh: String,
    /// The last answer that let them stay.
    pub good: Instant,
    /// The last question.
    pub tried: Instant,
}

/// What becomes of somebody whom the shared sign-in sent.
#[derive(Debug, PartialEq, Eq)]
pub enum Arrived {
    /// They are in, under this name.
    In(String),
    /// This account is an owner's. The shared sign-in alone does not open it: the code of the app has to follow.
    Code(String),
}

/// What somebody gave besides the word of the shared sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Besides {
    /// Nothing. Enough for everybody but owners.
    Nothing,
    /// The code of the app.
    Code,
    /// They proved there just now who they are. Enough for an owner who decided so.
    Fresh,
}

/// Somebody who just signed in.
#[derive(Debug)]
pub struct Came {
    /// The token for their cookie.
    pub token: String,
    /// Whether somebody seems to know their password: they had it right at the public door and guessed codes.
    pub known: bool,
}

/// Who can come in and what happened, for an owner.
#[derive(Debug, Clone)]
pub struct People {
    /// Everybody, in the order in which they came.
    pub accounts: Vec<model::Account>,
    /// Invitations that still work.
    pub open: Vec<model::Invitation>,
    /// The newest entries first.
    pub log: Vec<Entry>,
}

/// Where a request comes from and when.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    /// The address of the browser.
    pub from: IpAddr,
    /// Whether it comes through the public door.
    pub public: bool,
    /// The clock on the wall, for what people read and for codes.
    pub now: Time,
    /// The clock that nobody can set, for everything that ends.
    pub tick: Instant,
}

impl Moment {
    fn entry(&self, who: &str, what: Event) -> Entry {
        Entry {
            at: self.now,
            who: who.to_owned(),
            what,
            from: self.from.to_canonical().to_string(),
        }
    }
}

struct Session {
    name: String,
    /// It works only at the door where it began, so that what is stolen outside is worth nothing at home.
    public: bool,
    /// `None` after a password here.
    stay: Option<Arc<Stay>>,
    /// As in [`Who::weak`].
    weak: Option<Seen>,
    began: Instant,
    seen: Instant,
    /// When they last proved who they are to open the record of who changed what.
    record: Option<Instant>,
}

impl Session {
    fn lives(&self, tick: Instant) -> bool {
        tick.saturating_duration_since(self.seen) < IDLE
            && tick.saturating_duration_since(self.began) < LONGEST
    }
}

struct Sharing {
    issuer: String,
    /// What an owner accepted, all of it. `None` if that cannot be read: nobody comes in there, and whoever has to
    /// come in there stays out.
    mark: Option<String>,
    /// The keys in it.
    keys: Vec<Key>,
    /// Whether connected people may use their password too.
    passwords: bool,
}

struct Inside {
    store: Store,
    /// By the hash of the token, so that nobody can use what a memory dump of this map shows.
    sessions: HashMap<String, Session>,
    /// The secret for the app of whoever is using an invitation, by the hash of its code.
    joining: HashMap<String, AppSecret>,
    /// Wrong codes with the right password at the public door, by the name of the account.
    wrong_codes: HashMap<String, u32>,
    /// The same after the shared sign-in, for owners. Only a sign-in with the password begins it again.
    wrong_shared: HashMap<String, u32>,
    /// The shared sign-in that is on, or whose rules count although it cannot be used.
    shared: Option<Sharing>,
    /// Failed sign-ins at the public door that the log took, and since when they are counted.
    noted: Option<(Instant, u32)>,
}

#[derive(Clone, Copy)]
struct Tries {
    mistakes: u32,
    last: Instant,
}

/// The door of the page.
pub struct Door {
    inside: Mutex<Inside>,
    tries: Mutex<HashMap<IpAddr, Tries>>,
    hashing: Mutex<()>,
    waiting: AtomicUsize,
    waiting_outside: AtomicUsize,
    /// Whether nobody has ever come in.
    new: AtomicBool,
    /// Checked when there is no such account, so that a wrong name takes as long as a wrong password.
    nobody: String,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One device can take any address of its /64, so that counts as one address.
pub(crate) fn place(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() & (u128::MAX << 64)).into()),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn wait_after(mistakes: u32) -> Duration {
    match mistakes.checked_sub(FREE_TRIES) {
        None => Duration::ZERO,
        Some(n) => FIRST_WAIT.saturating_mul(1 << n.min(10)).min(LONGEST_WAIT),
    }
}

fn good_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= MAX_NAME
        && !name.chars().any(char::is_control)
}

/// A try that counts as a mistake until it turns out to be none. So many tries at the same moment do not
/// get around the brake.
struct Try<'a> {
    door: &'a Door,
    place: IpAddr,
    at: Instant,
    before: Instant,
}

impl Try<'_> {
    /// It was no mistake, or nobody looked.
    fn does_not_count(self) {
        let mut tries = lock(&self.door.tries);
        if let Some(t) = tries.get_mut(&self.place) {
            // Only this one: whoever has an account must not be able to clear their guesses at another.
            t.mistakes = t.mistakes.saturating_sub(1);
            // Nor must somebody who waited begin again.
            if t.last == self.at {
                t.last = self.before;
            }
        }
    }

    fn mistakes(&self) -> u32 {
        lock(&self.door.tries)
            .get(&self.place)
            .map_or(1, |t| t.mistakes)
    }
}

impl Door {
    /// Opens the store in `dir`.
    ///
    /// # Errors
    ///
    /// As [`Store::open`].
    pub fn open(dir: &std::path::Path) -> io::Result<Self> {
        let failed = |_| io::Error::other("the system gives no random numbers");
        let store = Store::open(dir)?;
        Ok(Self {
            new: AtomicBool::new(store.accounts().is_empty()),
            inside: Mutex::new(Inside {
                store,
                sessions: HashMap::new(),
                joining: HashMap::new(),
                wrong_codes: HashMap::new(),
                wrong_shared: HashMap::new(),
                shared: None,
                noted: None,
            }),
            tries: Mutex::new(HashMap::new()),
            hashing: Mutex::new(()),
            waiting: AtomicUsize::new(0),
            waiting_outside: AtomicUsize::new(0),
            nobody: secret::hash_password(&secret::token().map_err(failed)?).map_err(failed)?,
        })
    }

    fn try_from(&self, m: &Moment) -> Result<Try<'_>, Denied> {
        let place = place(m.from);
        let mut tries = lock(&self.tries);
        if tries.len() >= MAX_ADDRESSES {
            tries.retain(|_, t| m.tick.saturating_duration_since(t.last) < FORGIVEN);
        }
        if tries.len() >= MAX_ADDRESSES && !tries.contains_key(&place) {
            // Whoever fills this must not keep everybody else out. The one with the fewest mistakes goes.
            let least = tries.iter().min_by_key(|(_, t)| (t.mistakes, t.last));
            if let Some(least) = least.map(|(p, _)| *p) {
                tries.remove(&least);
            }
        }
        let t = tries.entry(place).or_insert(Tries {
            mistakes: 0,
            last: m.tick,
        });
        let since = m.tick.saturating_duration_since(t.last);
        if since >= FORGIVEN {
            t.mistakes = 0;
        }
        let wait = wait_after(t.mistakes);
        if since < wait {
            return Err(Denied::Wait(wait.saturating_sub(since)));
        }
        t.mistakes = t.mistakes.saturating_add(1);
        let before = std::mem::replace(&mut t.last, m.tick);
        Ok(Try {
            door: self,
            place,
            at: m.tick,
            before,
        })
    }

    /// Runs the slow part, one at a time, unless too many wait already.
    fn hashed<T>(&self, public: bool, f: impl FnOnce() -> T) -> Result<T, Denied> {
        let (waiting, most) = if public {
            (&self.waiting_outside, MAX_WAITING_OUTSIDE)
        } else {
            (&self.waiting, MAX_WAITING)
        };
        if waiting.fetch_add(1, Ordering::Relaxed) >= most {
            waiting.fetch_sub(1, Ordering::Relaxed);
            return Err(Denied::Busy);
        }
        let turn = lock(&self.hashing);
        let out = f();
        drop(turn);
        waiting.fetch_sub(1, Ordering::Relaxed);
        Ok(out)
    }

    /// Lets somebody in.
    ///
    /// # Errors
    ///
    /// `Wrong` for any mistake, `Wait`, `Busy`, `OnlyHome`, `OnlyShared`, `SharedLost`, `Failed`.
    pub fn sign_in(
        &self,
        name: &str,
        password: &str,
        code: &str,
        m: &Moment,
    ) -> Result<Came, Denied> {
        let attempt = self.try_from(m)?;
        let event = Event::SignedIn(Way::PasswordAndCode);
        let right = self.check(name, password, code, m, &attempt, event);
        if !matches!(right, Err(Denied::Wrong | Denied::OnlyHome)) {
            attempt.does_not_count();
        }
        let (name, mut inside) = right?;
        let token = secret::token()?;
        let wrong = inside.wrong_codes.remove(&name);
        inside.wrong_shared.remove(&name);
        inside.begin(&name, &token, None, m)?;
        Ok(Came {
            token,
            known: wrong.is_some_and(|n| n >= WORTH_TELLING),
        })
    }

    /// Asks somebody who is signed in for password and code once more.
    ///
    /// # Errors
    ///
    /// `NotProved` for any mistake, otherwise as [`Self::sign_in`].
    pub fn prove(&self, by: &Who, password: &str, code: &str, m: &Moment) -> Result<(), Denied> {
        let attempt = self.try_from(m)?;
        let right = self.check(&by.name, password, code, m, &attempt, Event::Proved);
        if !matches!(right, Err(Denied::Wrong | Denied::OnlyHome)) {
            attempt.does_not_count();
        }
        match right {
            Ok(_) => Ok(()),
            Err(Denied::Wrong) => Err(Denied::NotProved),
            Err(d) => Err(d),
        }
    }

    /// Opens the record of who changed what for the session `token` of an owner, after password and code. It shows
    /// the names of everybody's files, so an open browser is not enough.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, and as [`Self::prove`].
    pub fn open_record(
        &self,
        by: &Who,
        token: &str,
        [password, code]: [&str; 2],
        m: &Moment,
    ) -> Result<(), Denied> {
        lock(&self.inside).owner(by)?;
        self.prove(by, password, code, m)?;
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        let entry = m.entry(&by.name, Event::OpenedRecord);
        inside.store.note(entry).map_err(Refusal::Disk)?;
        let session = inside.sessions.get_mut(&fingerprint(token.as_bytes()));
        let session = session.filter(|s| s.name == by.name && s.lives(m.tick));
        session.ok_or(Denied::NotValid)?.record = Some(m.tick);
        Ok(())
    }

    /// Whether the session `token` may read the record now.
    #[must_use]
    pub fn reads_record(&self, by: &Who, token: &str, m: &Moment) -> bool {
        let inside = lock(&self.inside);
        let session = inside.sessions.get(&fingerprint(token.as_bytes()));
        let session = session.filter(|s| s.name == by.name && s.public == m.public);
        let proved = session.and_then(|s| s.record);
        let fresh = proved.is_some_and(|at| m.tick.saturating_duration_since(at) < RECORD_OPEN);
        fresh && !m.public && inside.owner(by).is_ok()
    }

    /// Gives somebody who is signed in a new password: only with the old one and a fresh code. Their other
    /// sessions end, `token` goes on. What kept the ended ones going at the shared sign-in, to give it back.
    ///
    /// # Errors
    ///
    /// `Password`, `Easy`, `Refused(NoPassword)` if they have none here, and as [`Self::prove`].
    pub fn change_password(
        &self,
        by: &Who,
        token: &str,
        [old, code, new]: [&str; 3],
        m: &Moment,
    ) -> Result<Vec<Arc<Stay>>, Denied> {
        good_password(new, &by.name)?;
        let stored = lock(&self.inside)
            .store
            .account(&by.name)
            .and_then(|a| a.password.clone())
            .ok_or(Refusal::NoPassword)?;
        self.prove(by, old, code, m)?;
        let hash = self.hashed(m.public, || secret::hash_password(new))??;
        let mut inside = lock(&self.inside);
        // If the account got another password meanwhile, the old one proves nothing any more.
        let entry = m.entry(&by.name, Event::NewPassword);
        inside.store.set_password(&by.name, &stored, hash, entry)?;
        let this = fingerprint(token.as_bytes());
        if let Some(s) = inside.sessions.get_mut(&this) {
            // Password and code were right just now.
            s.weak = None;
        }
        let ended = inside
            .sessions
            .extract_if(|key, s| s.name == by.name && *key != this)
            .filter_map(|(_, s)| s.stay)
            .collect();
        inside.wrong_codes.remove(&by.name);
        Ok(ended)
    }

    /// Writes down that somebody brings back an earlier version. The server knows only the share, not who sat here;
    /// which file it is stays out of the log, because owners read it.
    ///
    /// # Errors
    ///
    /// `Refused` if the disk does not take it.
    pub fn brings_back(&self, who: &str, m: &Moment) -> Result<(), Denied> {
        let entry = m.entry(who, Event::BroughtBack);
        lock(&self.inside)
            .store
            .note(entry)
            .map_err(Refusal::Disk)?;
        Ok(())
    }

    /// The name of the account whose password and code these are. Still locked, so that nothing about it changes
    /// before the session begins.
    fn check(
        &self,
        name: &str,
        password: &str,
        code: &str,
        m: &Moment,
        attempt: &Try<'_>,
        event: Event,
    ) -> Result<(String, MutexGuard<'_, Inside>), Denied> {
        let account = lock(&self.inside).store.account(name).cloned();
        let stored = account
            .as_ref()
            .and_then(|a| a.password.as_deref())
            .unwrap_or(&self.nobody);
        let fits = password.len() <= MAX_PASSWORD
            && self.hashed(m.public, || secret::password_fits(password, stored))?;
        let step = account
            .as_ref()
            .and_then(|a| a.app.as_ref()?.accepts(code, m.now, a.app_step));
        if let (Some(a), true) = (&account, fits) {
            lock(&self.inside).password_was_right(&a.name, step.is_some(), attempt, m)?;
        }
        let (Some(account), true, Some(step)) = (&account, fits, step) else {
            let known = account.as_ref().map_or("", |a| a.name.as_str());
            // Not what was typed: people type their password in the wrong field.
            let entry = m.entry(known, Event::Failed(attempt.mistakes()));
            let mut inside = lock(&self.inside);
            if !m.public || inside.takes_note(m.tick) {
                inside.store.note(entry).map_err(Refusal::Disk)?;
            } else {
                tracing::warn!("a sign-in failed: \"{known}\" from {}", entry.from);
            }
            return Err(Denied::Wrong);
        };
        let mut inside = lock(&self.inside);
        // The account may have changed while the password was checked.
        let now = inside.store.account(name);
        let now = now.filter(|now| now.password == account.password);
        let now = now.ok_or(Denied::Wrong)?;
        if event != Event::Proved && inside.has_to_share(now) {
            return Err(inside.only_shared());
        }
        let entry = m.entry(&account.name, event);
        match inside.store.signed_in(&account.name, step, entry) {
            Err(Refusal::Unknown) => return Err(Denied::Wrong),
            other => other?,
        }
        Ok((account.name.clone(), inside))
    }

    /// Says which shared sign-in is on, if any. Sessions that would no longer begin like this end, and with other
    /// keys all from there: what the earlier keys signed counts no longer. The keys change only when an owner accepts
    /// others, so nobody is signed out by itself. What the ended ones held is returned, to be given back.
    pub fn sharing(&self, connection: Option<&Connection>) -> Vec<Arc<Stay>> {
        let mut inside = lock(&self.inside);
        let before = inside.shared.as_ref();
        let same_keys = connection
            .zip(before)
            .is_some_and(|(c, b)| c.has_keys(&b.keys));
        inside.shared = connection.map(|c| Sharing {
            issuer: c.issuer.clone(),
            mark: Some(c.mark()),
            keys: c.keys.clone(),
            passwords: c.passwords,
        });
        let all = std::mem::take(&mut inside.sessions);
        let stays = |s: &Session| match (&s.stay, inside.store.account(&s.name)) {
            (_, None) => false,
            (Some(stay), Some(a)) => {
                same_keys
                    && connection.is_some_and(|c| c.issuer == stay.link.issuer)
                    && (s.weak.is_none() || inside.no_code(a))
            }
            (None, Some(a)) => !inside.has_to_share(a),
        };
        let (stay, end): (HashMap<_, _>, HashMap<_, _>) =
            all.into_iter().partition(|(_, s)| stays(s));
        inside.sessions = stay;
        end.into_values().filter_map(|s| s.stay).collect()
    }

    /// The shared sign-in `issuer` cannot be used, because what an owner accepted cannot be read. Whether connected
    /// people could use their password stood there too, so until an owner decides again they cannot. For the start,
    /// when nobody has a session.
    pub fn sharing_lost(&self, issuer: &str) {
        lock(&self.inside).shared = Some(Sharing {
            issuer: issuer.to_owned(),
            mark: None,
            keys: Vec::new(),
            passwords: false,
        });
    }

    /// Whether `by` may turn the shared sign-in on or off. Only somebody who came in with a password here may:
    /// otherwise the shared sign-in could decide about itself.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `OnlyLocal`.
    pub fn may_turn(&self, by: &Who) -> Result<(), Denied> {
        lock(&self.inside).local_owner(by)
    }

    /// Notes that an owner turned the shared sign-in on or off. Call it once that is done.
    ///
    /// # Errors
    ///
    /// `Refused` if the disk does not take it.
    pub fn turned(&self, by: &Who, on: bool, m: &Moment) -> Result<(), Denied> {
        let what = if on {
            Event::SharedOn
        } else {
            Event::SharedOff
        };
        Ok(lock(&self.inside)
            .store
            .note(m.entry(&by.name, what))
            .map_err(Refusal::Disk)?)
    }

    /// Decides about somebody whom the shared sign-in sent. `mark`: what was accepted when they were asked.
    ///
    /// # Errors
    ///
    /// `NoRole`, `Closed`, `NameTaken`, `Refused`.
    pub fn arrive(
        &self,
        claims: &Claims,
        issuer: &str,
        mark: &str,
        m: &Moment,
    ) -> Result<Arrived, Denied> {
        let link = Link {
            issuer: issuer.to_owned(),
            sub: claims.sub.clone(),
        };
        let mut inside = lock(&self.inside);
        inside.still(mark)?;
        let account = inside.store.linked(&link).cloned();
        let theirs = Some(claims.name.as_str()).filter(|n| good_name(n));
        let name = account.as_ref().map(|a| a.name.as_str()).or(theirs);
        let Some(role) = claims.role else {
            inside.not_welcome(name.unwrap_or_default(), Reason::NoRole, m)?;
            return Err(Denied::NoRole);
        };
        if let Some(a) = account.as_ref().filter(|a| a.closed) {
            inside.not_welcome(&a.name, Reason::Closed, m)?;
            return Err(Denied::Closed);
        }
        let Some(account) = account else {
            // Never connected by the name: whoever gives themselves this name there would get the account.
            let name = theirs.ok_or(Denied::NameTaken)?;
            let entry = m.entry(name, Event::Arrived(role));
            return match inside.store.arrive(name, role, link, entry) {
                Ok(()) => Ok(Arrived::In(name.to_owned())),
                Err(Refusal::Taken) => {
                    inside.not_welcome(name, Reason::NameTaken, m)?;
                    Err(Denied::NameTaken)
                }
                Err(e) => Err(e.into()),
            };
        };
        if account.role == Role::Owner {
            return Ok(Arrived::Code(account.name));
        }
        inside.given(&account.name, role, m)?;
        let entry = m.entry(&account.name, Event::SignedIn(Way::Shared));
        inside.store.seen(&account.name, entry)?;
        Ok(Arrived::In(account.name))
    }

    /// Notes that what the shared sign-in signed was refused.
    pub fn refused(&self, reason: Reason, m: &Moment) {
        if let Err(e) = lock(&self.inside).not_welcome("", reason, m) {
            tracing::error!("the log cannot be written: {e:?}");
        }
    }

    /// The code of the app for an owner whom the shared sign-in sent.
    ///
    /// # Errors
    ///
    /// `Wrong`, `Wait`, `OnlyPassword`, `NotValid`, `Refused`.
    pub fn owner_code(&self, link: &Link, code: &str, m: &Moment) -> Result<String, Denied> {
        let attempt = self.try_from(m)?;
        let mut inside = lock(&self.inside);
        let account = inside.store.linked(link).filter(|a| !a.closed).cloned();
        let account = account.ok_or(Denied::NotValid)?;
        let wrong = inside.wrong_shared.get(&account.name).copied();
        let wrong = wrong.unwrap_or(0);
        // Also for the right code: otherwise the answer would tell which one it is.
        if wrong >= MAX_WRONG_CODES {
            return Err(Denied::OnlyPassword);
        }
        let step = account.app.as_ref();
        let step = step.and_then(|a| a.accepts(code, m.now, account.app_step));
        let Some(step) = step else {
            let entry = m.entry(&account.name, Event::Failed(attempt.mistakes()));
            inside.wrong_shared.insert(account.name.clone(), wrong + 1);
            inside.store.note(entry).map_err(Refusal::Disk)?;
            if wrong + 1 == MAX_WRONG_CODES {
                let entry = m.entry(&account.name, Event::ClosedShared);
                inside.store.note(entry).map_err(Refusal::Disk)?;
            }
            return Err(Denied::Wrong);
        };
        let entry = m.entry(&account.name, Event::SignedIn(Way::Shared));
        inside.store.signed_in(&account.name, step, entry)?;
        drop(inside);
        attempt.does_not_count();
        Ok(account.name)
    }

    /// Whether this owner needs no code of the app. Never after too many wrong ones.
    #[must_use]
    pub fn needs_no_code(&self, link: &Link, mark: &str) -> bool {
        let inside = lock(&self.inside);
        let account = inside.store.linked(link);
        account.is_some_and(|a| inside.may_skip(a, mark))
    }

    /// Lets the owner `by` come in through the shared sign-in without the code of the app from now on. For
    /// themselves only, after [`Self::prove`].
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `OnlyLocal`, `NotValid` if the account is not connected with what is on now, `Refused`.
    pub fn allow_no_code(&self, by: &Who, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.local_owner(by)?;
        let account = inside.store.open_account(&by.name);
        let link = account.and_then(|a| a.link.as_ref());
        let on = inside.shared.as_ref();
        let on = on.filter(|on| link.is_some_and(|l| l.issuer == on.issuer));
        let mark = on.and_then(|on| on.mark.clone()).ok_or(Denied::NotValid)?;
        let entry = m.entry(&by.name, Event::NoCodeOn);
        Ok(inside.store.set_no_code(&by.name, Some(mark), entry)?)
    }

    /// Turns that off: everybody for themselves, an owner for anybody. It only takes away, so it asks nothing. The
    /// sessions that began like that end; what they held is returned, to be given back.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn ask_code(&self, by: &Who, name: &str, m: &Moment) -> Result<Vec<Arc<Stay>>, Denied> {
        let mut inside = lock(&self.inside);
        if by.name.to_lowercase() != name.to_lowercase() {
            inside.owner(by)?;
        }
        let entry = m.entry(&by.name, Event::NoCodeOff(name.to_owned()));
        inside.store.set_no_code(name, None, entry)?;
        let ended = inside
            .sessions
            .extract_if(|_, s| s.weak.is_some() && s.name.to_lowercase() == name.to_lowercase());
        Ok(ended.filter_map(|(_, s)| s.stay).collect())
    }

    /// The last times that somebody came in as `who` without the code, the newest first.
    #[must_use]
    pub fn came_without_code(&self, who: &Who) -> Vec<Seen> {
        let inside = lock(&self.inside);
        let account = inside.store.open_account(&who.name);
        let n = account.and_then(|a| a.no_code.as_ref());
        n.map_or_else(Vec::new, |n| n.came.iter().rev().cloned().collect())
    }

    /// The last time, other than with this session.
    #[must_use]
    pub fn last_without_code(&self, who: &Who) -> Option<Seen> {
        let mut came = self.came_without_code(who).into_iter();
        came.find(|p| who.weak.as_ref() != Some(p))
    }

    /// The owners whom the shared sign-in alone lets in now.
    #[must_use]
    pub fn without_code(&self) -> Vec<String> {
        let inside = lock(&self.inside);
        let all = inside.store.accounts().iter();
        let all = all.filter(|a| inside.no_code(a));
        all.map(|a| a.name.clone()).collect()
    }

    /// Whether `name` is an owner.
    #[must_use]
    pub fn is_owner(&self, name: &str) -> bool {
        lock(&self.inside).is_owner(name)
    }

    /// Begins a session that lasts as long as the shared sign-in agrees: the token for their cookie. No owner comes
    /// in with `Besides::Nothing`.
    ///
    /// # Errors
    ///
    /// `NotValid` if the account changed meanwhile, `Failed`.
    pub fn begin_shared(
        &self,
        name: &str,
        stay: Stay,
        besides: Besides,
        m: &Moment,
    ) -> Result<String, Denied> {
        let token = secret::token()?;
        let mut inside = lock(&self.inside);
        inside.still(&stay.mark)?;
        let account = inside.store.account(name);
        // Somebody may have become an owner since they were let in.
        let enough = |a: &Account| match besides {
            Besides::Nothing => a.role != Role::Owner,
            Besides::Code => true,
            Besides::Fresh => inside.may_skip(a, &stay.mark),
        };
        let fits = |a: &Account| a.link.as_ref() == Some(&stay.link) && enough(a);
        if !account.is_some_and(fits) {
            return Err(Denied::NotValid);
        }
        let weak = if besides == Besides::Fresh {
            let entry = m.entry(name, Event::SignedInNoCode);
            Some(inside.store.came_without_code(name, entry)?)
        } else {
            None
        };
        inside.begin(name, &token, Some(Arc::new(stay)), m)?;
        if let Some(s) = inside.sessions.get_mut(&fingerprint(token.as_bytes())) {
            s.weak = weak;
        }
        Ok(token)
    }

    /// What keeps this session going, if it came through the shared sign-in.
    #[must_use]
    pub fn stay(&self, token: &str, m: &Moment) -> Option<Arc<Stay>> {
        let inside = lock(&self.inside);
        let session = inside.sessions.get(&fingerprint(token.as_bytes()))?;
        let lives = session.public == m.public && session.lives(m.tick);
        session.stay.clone().filter(|_| lives)
    }

    /// The same for every session of somebody.
    #[must_use]
    pub fn shared_sessions(&self, name: &str) -> Vec<Arc<Stay>> {
        let inside = lock(&self.inside);
        let all = inside.sessions.values();
        let theirs = all.filter(|s| s.name.to_lowercase() == name.to_lowercase());
        theirs.filter_map(|s| s.stay.clone()).collect()
    }

    /// Applies what the shared sign-in says about somebody who stays.
    ///
    /// # Errors
    ///
    /// `Refused`.
    pub fn stays(&self, link: &Link, role: Role, mark: &str, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.still(mark)?;
        let account = inside.store.linked(link).filter(|a| !a.closed).cloned();
        let Some(account) = account else {
            return Ok(());
        };
        if account.role != Role::Owner {
            inside.given(&account.name, role, m)?;
        }
        Ok(())
    }

    /// Ends a session because the shared sign-in no longer agrees. The account stays as it is.
    pub fn shared_ended(&self, token: &str, m: &Moment) {
        let mut inside = lock(&self.inside);
        if let Some(s) = inside.sessions.remove(&fingerprint(token.as_bytes())) {
            let entry = m.entry(&s.name, Event::SharedEnded);
            if let Err(e) = inside.store.note(entry) {
                tracing::error!("the log cannot be written: {e}");
            }
        }
    }

    /// Connects the account of the session `token` with somebody at the shared sign-in. `true` if from now on
    /// they come in only there: then their sessions here ended.
    ///
    /// # Errors
    ///
    /// `NotValid` if the session is over or is not one with a password, `NoRole`, `Refused`.
    pub fn connect(
        &self,
        token: &str,
        claims: &Claims,
        issuer: &str,
        mark: &str,
        m: &Moment,
    ) -> Result<bool, Denied> {
        let mut inside = lock(&self.inside);
        inside.still(mark)?;
        let session = inside.sessions.get(&fingerprint(token.as_bytes()));
        let session = session.filter(|s| s.lives(m.tick) && s.stay.is_none() && !s.public);
        let name = session.ok_or(Denied::NotValid)?.name.clone();
        if claims.role.is_none() {
            inside.not_welcome(&name, Reason::NoRole, m)?;
            return Err(Denied::NoRole);
        }
        let link = Link {
            issuer: issuer.to_owned(),
            sub: claims.sub.clone(),
        };
        let theirs = Some(claims.name.clone()).filter(|n| good_name(n));
        let theirs = theirs.unwrap_or_default();
        inside
            .store
            .link(&name, Some(link), m.entry(&name, Event::Connected(theirs)))?;
        let ended = inside
            .store
            .account(&name)
            .is_some_and(|a| inside.has_to_share(a));
        if ended {
            inside.end(&name);
        }
        Ok(ended)
    }

    /// The name of the account that is connected with `link`.
    #[must_use]
    pub fn name_of(&self, link: &Link) -> Option<String> {
        let inside = lock(&self.inside);
        inside.store.linked(link).map(|a| a.name.clone())
    }

    /// Takes the connection back. Their sessions from there end; what they held is returned, to be given back.
    ///
    /// # Errors
    ///
    /// `Refused(NoPassword)` if there is no other way in.
    pub fn disconnect(&self, by: &Who, m: &Moment) -> Result<Vec<Arc<Stay>>, Denied> {
        let mut inside = lock(&self.inside);
        inside
            .store
            .link(&by.name, None, m.entry(&by.name, Event::Disconnected))?;
        let ended = inside
            .sessions
            .extract_if(|_, s| s.name == by.name && s.stay.is_some());
        Ok(ended.filter_map(|(_, s)| s.stay).collect())
    }

    /// Who has this token. `active` is false for a request that the page makes by itself: that does not
    /// keep somebody signed in.
    #[must_use]
    pub fn who(&self, token: &str, active: bool, m: &Moment) -> Option<Who> {
        let mut inside = lock(&self.inside);
        let session = inside
            .sessions
            .get_mut(&fingerprint(token.as_bytes()))
            .filter(|s| s.public == m.public && s.lives(m.tick))?;
        if active {
            session.seen = m.tick;
        }
        let (name, stay) = (session.name.clone(), session.stay.clone());
        let weak = session.weak.clone();
        let a = inside.store.open_account(&name)?;
        if stay
            .as_ref()
            .is_some_and(|s| a.link.as_ref() != Some(&s.link))
        {
            return None;
        }
        let no_code = inside.no_code(a);
        // It rests on that alone.
        if weak.is_some() && !no_code {
            return None;
        }
        Some(Who {
            name: a.name.clone(),
            role: a.role,
            uid: a.uid,
            shared: stay.is_some(),
            linked: a.link.is_some(),
            password: a.password.is_some(),
            no_code,
            weak,
        })
    }

    /// Ends one session.
    pub fn sign_out(&self, token: &str, m: &Moment) {
        let mut inside = lock(&self.inside);
        if let Some(s) = inside.sessions.remove(&fingerprint(token.as_bytes())) {
            // The session is over even if the disk does not take the note.
            if let Err(e) = inside.store.note(m.entry(&s.name, Event::SignedOut)) {
                tracing::error!("the log cannot be written: {e}");
            }
        }
    }

    /// Whether [`Self::invite`] would work now. Asked before password and code, so that a mistake in the name does
    /// not cost a code.
    ///
    /// # Errors
    ///
    /// As [`Self::invite`].
    pub fn may_invite(
        &self,
        by: &Who,
        name: &str,
        role: Role,
        uid: Option<u32>,
        m: &Moment,
    ) -> Result<(), Denied> {
        let inside = lock(&self.inside);
        inside.may_decide(by, role == Role::Owner)?;
        invitation(name, role, uid, m.now)?;
        let mut open = inside.store.open_invitations(m.now).into_iter();
        let same = |other: &str| other.to_lowercase() == name.to_lowercase();
        if inside.store.account(name).is_some() || open.any(|i| same(&i.name)) {
            return Err(Refusal::Taken.into());
        }
        Ok(())
    }

    /// The same for [`Self::set_role`], and without a `role` for [`Self::remove`].
    ///
    /// # Errors
    ///
    /// As these two.
    pub fn may_change(&self, by: &Who, name: &str, role: Option<Role>) -> Result<(), Denied> {
        let inside = lock(&self.inside);
        inside.owner(by)?;
        let was = inside.is_owner(name);
        inside.may_decide(by, was || role == Some(Role::Owner))?;
        if inside.store.account(name).is_none() {
            return Err(Refusal::Unknown.into());
        }
        let accounts = inside.store.accounts();
        let owners = accounts.iter().filter(|a| a.role == Role::Owner).count();
        if was && role != Some(Role::Owner) && owners == 1 {
            return Err(Refusal::LastOwner.into());
        }
        Ok(())
    }

    /// Makes an invitation: the code for whoever gets it. The page keeps only its hash.
    ///
    /// # Errors
    ///
    /// `NotAllowed` unless `by` is an owner now, `Name`, `Refused`, `Failed`.
    pub fn invite(
        &self,
        by: &Who,
        name: &str,
        role: Role,
        uid: Option<u32>,
        m: &Moment,
    ) -> Result<String, Denied> {
        let (code, mut invitation) = invitation(name, role, uid, m.now)?;
        invitation.by = Some(by.name.clone());
        let mut inside = lock(&self.inside);
        inside.may_decide(by, role == Role::Owner)?;
        let entry = m.entry(&by.name, Event::Invited(invitation.name.clone(), role));
        inside.store.invite(invitation, entry)?;
        Ok(code)
    }

    /// Whether [`Self::renew`] would work now.
    ///
    /// # Errors
    ///
    /// As [`Self::renew`].
    pub fn may_renew(&self, by: &Who, name: &str) -> Result<(), Denied> {
        lock(&self.inside).renewable(by, name).map(drop)
    }

    /// Makes the code with which somebody who is here gets a new password and a new app, because they lost one of
    /// them, and for how many seconds it works. Whoever has the lost phone is out at once: the sessions, the old
    /// password and app and the way through the shared sign-in end now, and do not come back if the code is never
    /// used. Role and space stay. Nobody makes one for themselves: whoever took over a browser would get a way in
    /// that lasts.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `OnlyLocal`, `NotForOneself`, `Refused(Unknown)`, `Refused(NoPassword)` for somebody who has to come in through
    /// the shared sign-in, `Failed`.
    pub fn renew(&self, by: &Who, name: &str, m: &Moment) -> Result<(String, i64), Denied> {
        let code = secret::invitation_code()?;
        let mut inside = lock(&self.inside);
        let account = inside.renewable(by, name)?;
        let lasts = if account.role == Role::Owner {
            OWNER_ACCESS_LASTS
        } else {
            INVITATION_LASTS
        };
        let invitation = Invitation {
            name: account.name.clone(),
            role: account.role,
            uid: account.uid,
            code: fingerprint(code.as_bytes()),
            until: m.now + lasts,
            again: true,
            by: Some(by.name.clone()),
        };
        let entry = m.entry(&by.name, Event::NewAccess(invitation.name.clone()));
        let whose = invitation.name.clone();
        inside.store.invite(invitation, entry)?;
        inside.end(&whose);
        Ok((code, lasts))
    }

    /// Takes an invitation back.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn cancel(&self, by: &Who, name: &str, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        Ok(inside.store.cancel(
            name,
            m.entry(&by.name, Event::InvitationCancelled(name.to_owned())),
        )?)
    }

    /// The alerts that are put aside.
    #[must_use]
    pub fn aside(&self) -> Vec<Aside> {
        lock(&self.inside).store.aside().to_vec()
    }

    /// Puts an alert aside.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn put_aside(&self, by: &Who, a: Aside, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        let (dataset, code) = (a.dataset.clone(), a.code.clone());
        let entry = m.entry(&by.name, Event::AlertAside(code.clone(), dataset.clone()));
        Ok(inside.store.set_aside((&dataset, &code), Some(a), entry)?)
    }

    /// Takes an alert back that was put aside.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn take_back(&self, by: &Who, of: (&str, &str), m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        let entry = m.entry(&by.name, Event::AlertBack(of.1.to_owned(), of.0.to_owned()));
        Ok(inside.store.set_aside(of, None, entry)?)
    }

    /// Gives somebody another role. Their sessions go on with the new one, except those of the shared sign-in when
    /// they become an owner.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `OnlyLocal`, `Name`, `Refused`.
    pub fn set_role(
        &self,
        by: &Who,
        name: &str,
        role: Role,
        uid: Option<u32>,
        m: &Moment,
    ) -> Result<Vec<Arc<Stay>>, Denied> {
        if role == Role::Person && uid.is_none() {
            return Err(Denied::Name);
        }
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        let was = inside.is_owner(name);
        if was || role == Role::Owner {
            inside.local_owner(by)?;
        }
        let entry = m.entry(&by.name, Event::RoleChanged(name.to_owned(), role));
        inside.store.set_role(name, role, uid, entry)?;
        // They came in through the shared sign-in without the code of the app, which an owner needs.
        let shared = role == Role::Owner && !was;
        // As if they came in now: the shared sign-in is never asked about a session with a password.
        let account = inside.store.account(name);
        let local = account.is_some_and(|a| inside.has_to_share(a));
        let ended = inside.sessions.extract_if(|_, s| {
            let ends = if s.stay.is_some() { shared } else { local };
            ends && s.name.to_lowercase() == name.to_lowercase()
        });
        Ok(ended.filter_map(|(_, s)| s.stay).collect())
    }

    /// Removes somebody and signs them out everywhere.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn remove(&self, by: &Who, name: &str, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        if inside.is_owner(name) {
            inside.local_owner(by)?;
        }
        inside
            .store
            .remove(name, m.entry(&by.name, Event::Removed(name.to_owned())))?;
        inside.end(name);
        Ok(())
    }

    /// Signs somebody out everywhere: an owner anybody, everybody else themselves.
    ///
    /// # Errors
    ///
    /// `NotAllowed`, `Refused`.
    pub fn end_sessions(&self, by: &Who, name: &str, m: &Moment) -> Result<(), Denied> {
        let mut inside = lock(&self.inside);
        if by.name.to_lowercase() != name.to_lowercase() {
            inside.owner(by)?;
        }
        inside.end(name);
        Ok(inside
            .store
            .note(m.entry(&by.name, Event::SessionsEnded(name.to_owned())))
            .map_err(Refusal::Disk)?)
    }

    /// The first half of using an invitation: for whom it is, and the secret for their app.
    ///
    /// # Errors
    ///
    /// `NoInvitation`, `Wait`, `Busy`, `Failed`.
    pub fn welcome(&self, code: &str, m: &Moment) -> Result<(Invitation, AppSecret), Denied> {
        let attempt = self.try_from(m)?;
        let mut inside = lock(&self.inside);
        let invitation = inside
            .store
            .invitation(&secret::tidy_code(code), m.now)
            .ok_or(Denied::NoInvitation)?;
        let app = match inside.joining.get(&invitation.code) {
            Some(app) => app.clone(),
            None => {
                let app = AppSecret::new()?;
                inside.joining.insert(invitation.code.clone(), app.clone());
                app
            }
        };
        drop(inside);
        attempt.does_not_count();
        Ok((invitation, app))
    }

    /// The second half: the password they chose, and a code that proves that the app has the secret. They
    /// are signed in: the token for their cookie.
    ///
    /// # Errors
    ///
    /// `Password`, `Wrong` for the code of the app, and as [`Self::welcome`].
    pub fn join(
        &self,
        code: &str,
        password: &str,
        app_code: &str,
        m: &Moment,
    ) -> Result<String, Denied> {
        let (invitation, app) = self.welcome(code, m)?;
        good_password(password, &invitation.name)?;
        let step = app.accepts(app_code, m.now, 0).ok_or(Denied::Wrong)?;
        let hash = self.hashed(m.public, || secret::hash_password(password))??;
        let token = secret::token()?;
        let account = Account {
            name: invitation.name.clone(),
            role: invitation.role,
            uid: invitation.uid,
            password: Some(hash),
            app: Some(app),
            app_step: step,
            last_seen: Some(m.now),
            link: None,
            closed: false,
            no_code: None,
        };
        let mut inside = lock(&self.inside);
        // An owner may have turned the shared sign-in on since: then a password is no way in any more.
        if invitation.again
            && inside
                .store
                .account(&invitation.name)
                .is_some_and(|a| inside.has_to_share(a))
        {
            return Err(inside.only_shared());
        }
        let event = if invitation.again {
            Event::NewAccessUsed
        } else {
            Event::Joined(invitation.role)
        };
        let entry = m.entry(&invitation.name, event);
        inside.store.join(&invitation, account, entry)?;
        self.new.store(false, Ordering::Relaxed);
        inside.joining.remove(&invitation.code);
        // Whoever was signed in under this name before is not the one who has the new password.
        inside.end(&invitation.name);
        inside.wrong_codes.remove(&invitation.name);
        inside.begin(&invitation.name, &token, None, m)?;
        Ok(token)
    }

    /// Everybody, the open invitations and the log, for an owner's page.
    ///
    /// # Errors
    ///
    /// `NotAllowed`.
    pub fn people(&self, by: &Who, m: &Moment) -> Result<People, Denied> {
        let mut inside = lock(&self.inside);
        inside.owner(by)?;
        inside.sessions.retain(|_, s| s.lives(m.tick));
        let sessions = |name: &str| inside.sessions.values().filter(|s| s.name == name).count();
        let accounts = inside.store.accounts().iter().map(|a| model::Account {
            name: a.name.clone(),
            role: a.role,
            uid: a.uid,
            ways: [
                a.password.is_some().then_some(Way::PasswordAndCode),
                (a.link.is_some() && !a.closed).then_some(Way::Shared),
            ]
            .into_iter()
            .flatten()
            .filter(|w| *w != Way::PasswordAndCode || !inside.has_to_share(a))
            .collect(),
            last_seen: a.last_seen,
            sessions: sessions(&a.name),
            closed: a.closed,
            no_code: inside.no_code(a),
        });
        let open = inside.store.open_invitations(m.now);
        let open = open.into_iter().map(|i| model::Invitation {
            name: i.name,
            role: i.role,
            until: i.until,
            again: i.again,
        });
        Ok(People {
            accounts: accounts.collect(),
            open: open.collect(),
            log: inside.store.recent().cloned().collect(),
        })
    }

    /// For whom each space was chosen, other than for `but`.
    #[must_use]
    pub fn chosen(&self, but: &str) -> BTreeMap<u32, String> {
        let inside = lock(&self.inside);
        let mut all: BTreeMap<u32, String> = BTreeMap::new();
        for a in inside.store.accounts().iter().filter(|a| a.name != but) {
            if let (Role::Person, Some(uid)) = (a.role, a.uid) {
                all.entry(uid)
                    .and_modify(|n| {
                        n.push_str(", ");
                        n.push_str(&a.name);
                    })
                    .or_insert_with(|| a.name.clone());
            }
        }
        all
    }

    /// Whether nobody has ever come in: then the page says how the first owner does.
    #[must_use]
    pub fn is_new(&self) -> bool {
        self.new.load(Ordering::Relaxed)
    }
}

fn good_password(new: &str, name: &str) -> Result<(), Denied> {
    if new.chars().count() < MIN_PASSWORD || new.len() > MAX_PASSWORD {
        return Err(Denied::Password);
    }
    if secret::too_easy(new, name) {
        return Err(Denied::Easy);
    }
    Ok(())
}

/// A new invitation and its code.
///
/// # Errors
///
/// `Name`, `Failed`.
pub fn invitation(
    name: &str,
    role: Role,
    uid: Option<u32>,
    now: Time,
) -> Result<(String, Invitation), Denied> {
    if !good_name(name) || (role == Role::Person && uid.is_none()) {
        return Err(Denied::Name);
    }
    let code = secret::invitation_code()?;
    let hash = fingerprint(code.as_bytes());
    Ok((
        code,
        Invitation {
            name: name.to_owned(),
            role,
            uid,
            code: hash,
            until: now + INVITATION_LASTS,
            again: false,
            by: None,
        },
    ))
}

impl Inside {
    /// Otherwise somebody who was blocked at the shared sign-in would still come in here.
    fn has_to_share(&self, a: &Account) -> bool {
        let (Some(link), Some(on)) = (&a.link, &self.shared) else {
            return false;
        };
        a.role != Role::Owner && !on.passwords && on.issuer == link.issuer
    }

    /// Whether the shared sign-in alone lets this owner in: they decided so, and what is accepted is still the same.
    fn no_code(&self, a: &Account) -> bool {
        let n = a.no_code.as_ref();
        n.is_some_and(|n| self.still(&n.mark).is_ok()) && a.role == Role::Owner && !a.closed
    }

    fn may_skip(&self, a: &Account, mark: &str) -> bool {
        let wrong = self.wrong_shared.get(&a.name).copied().unwrap_or(0);
        self.no_code(a) && self.still(mark).is_ok() && wrong < MAX_WRONG_CODES
    }

    /// What to tell somebody who has to come in there.
    fn only_shared(&self) -> Denied {
        let usable = self.shared.as_ref().is_some_and(|s| s.mark.is_some());
        if usable {
            Denied::OnlyShared
        } else {
            Denied::SharedLost
        }
    }

    /// An owner may have turned the shared sign-in off, or accepted other keys, while an answer was on its way.
    fn still(&self, mark: &str) -> Result<(), Denied> {
        let same = self
            .shared
            .as_ref()
            .is_some_and(|s| s.mark.as_deref() == Some(mark));
        if same { Ok(()) } else { Err(Denied::NotValid) }
    }

    /// For what makes or removes an owner. Otherwise the shared sign-in could make one with a password here, who
    /// then decides about the shared sign-in itself.
    fn local_owner(&self, by: &Who) -> Result<(), Denied> {
        self.owner(by)?;
        if by.shared {
            return Err(Denied::OnlyLocal);
        }
        Ok(())
    }

    /// The account of somebody who may get a new password and app from `by`.
    fn renewable(&self, by: &Who, name: &str) -> Result<&Account, Denied> {
        self.may_decide(by, self.is_owner(name))?;
        if by.name.to_lowercase() == name.to_lowercase() {
            return Err(Denied::NotForOneself);
        }
        let account = self.store.account(name).ok_or(Refusal::Unknown)?;
        if (account.password.is_none() && !account.closed) || self.has_to_share(account) {
            return Err(Refusal::NoPassword.into());
        }
        Ok(account)
    }

    /// `about_owner`: it makes or removes one.
    fn may_decide(&self, by: &Who, about_owner: bool) -> Result<(), Denied> {
        if about_owner {
            self.local_owner(by)
        } else {
            self.owner(by)
        }
    }

    fn is_owner(&self, name: &str) -> bool {
        let account = self.store.account(name);
        account.is_some_and(|a| a.role == Role::Owner)
    }

    /// The role now, not the one at the beginning of the request.
    fn owner(&self, by: &Who) -> Result<(), Denied> {
        let owner = self
            .store
            .open_account(&by.name)
            .is_some_and(|a| a.role == Role::Owner);
        if owner {
            Ok(())
        } else {
            Err(Denied::NotAllowed)
        }
    }

    /// What follows from a right password: a wrong code is always in the log, whatever strangers do, and too
    /// many of them close the account at the public door.
    fn password_was_right(
        &mut self,
        name: &str,
        code_too: bool,
        attempt: &Try<'_>,
        m: &Moment,
    ) -> Result<(), Denied> {
        let wrong = self.wrong_codes.get(name).copied().unwrap_or(0);
        // Also for the right code: otherwise the answer would tell which one it is.
        if m.public && wrong >= MAX_WRONG_CODES {
            tracing::warn!("\"{name}\" is closed to the internet: refused {}", m.from);
            return Err(Denied::OnlyHome);
        }
        if code_too {
            return Ok(());
        }
        if m.public {
            self.wrong_codes.insert(name.to_owned(), wrong + 1);
        }
        let mut note = |what| self.store.note(m.entry(name, what)).map_err(Refusal::Disk);
        note(Event::WrongCode(attempt.mistakes()))?;
        if m.public && wrong + 1 == MAX_WRONG_CODES {
            note(Event::ClosedOutside)?;
        }
        Err(Denied::Wrong)
    }

    /// Whether the log takes one more failed sign-in at the public door.
    fn takes_note(&mut self, tick: Instant) -> bool {
        let noted = self.noted.get_or_insert((tick, 0));
        if tick.saturating_duration_since(noted.0) >= FORGIVEN {
            *noted = (tick, 0);
        }
        noted.1 = noted.1.saturating_add(1);
        noted.1 <= MAX_NOTED
    }

    /// Notes somebody whom the shared sign-in sent and who did not come in.
    fn not_welcome(&mut self, name: &str, reason: Reason, m: &Moment) -> Result<(), Denied> {
        let entry = m.entry(name, Event::NotWelcome(reason));
        if self.takes_note(m.tick) {
            self.store.note(entry).map_err(Refusal::Disk)?;
        } else {
            tracing::warn!("not welcome: \"{name}\", {reason:?}, from {}", entry.from);
        }
        Ok(())
    }

    /// The role that the shared sign-in gives. The number of the user stays: that one is given only here.
    fn given(&mut self, name: &str, role: Role, m: &Moment) -> Result<(), Denied> {
        let Some(a) = self.store.account(name).filter(|a| a.role != role) else {
            return Ok(());
        };
        let uid = a.uid;
        let entry = m.entry(name, Event::RoleGiven(role));
        Ok(self.store.set_role(name, role, uid, entry)?)
    }

    /// Every way in ends here, so that no door can forget somebody whose account is closed.
    fn begin(
        &mut self,
        name: &str,
        token: &str,
        stay: Option<Arc<Stay>>,
        m: &Moment,
    ) -> Result<(), Denied> {
        self.store.open_account(name).ok_or(Denied::Closed)?;
        self.sessions.retain(|_, s| s.lives(m.tick));
        let mut theirs: Vec<_> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.name == name)
            .map(|(k, s)| (s.seen, k.clone()))
            .collect();
        theirs.sort_unstable();
        let extra = (theirs.len() + 1).saturating_sub(MAX_SESSIONS);
        for (_, key) in theirs.into_iter().take(extra) {
            self.sessions.remove(&key);
        }
        self.sessions.insert(
            fingerprint(token.as_bytes()),
            Session {
                name: name.to_owned(),
                public: m.public,
                stay,
                weak: None,
                began: m.tick,
                seen: m.tick,
                record: None,
            },
        );
        Ok(())
    }

    fn end(&mut self, name: &str) {
        self.sessions
            .retain(|_, s| s.name.to_lowercase() != name.to_lowercase());
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::oidc::tests::{connection, pair};
    use crate::store::leave_invitation;

    const PASSWORD: &str = "a long enough one";

    struct Home {
        door: Door,
        dir: tempfile::TempDir,
        start: Instant,
    }

    impl Home {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            Self {
                door: Door::open(dir.path()).unwrap(),
                dir,
                start: Instant::now(),
            }
        }

        fn at(&self, seconds: u64, from: &str) -> Moment {
            Moment {
                from: from.parse().unwrap(),
                public: false,
                now: 1_800_000_000 + i64::try_from(seconds).unwrap(),
                tick: self.start + Duration::from_secs(seconds),
            }
        }

        fn code(&self, name: &str, m: &Moment) -> String {
            let app = lock(&self.door.inside)
                .store
                .account(name)
                .unwrap()
                .app
                .clone()
                .unwrap();
            digits(&app, m.now)
        }

        /// Ada, the owner, comes in with the command on the server.
        fn ada(&self) -> Who {
            let m = self.at(0, "::1");
            let (code, i) = invitation("Ada", Role::Owner, None, m.now).unwrap();
            leave_invitation(self.dir.path(), &i).unwrap();
            self.come(&code, &m)
        }

        fn come(&self, code: &str, m: &Moment) -> Who {
            let (_, app) = self.door.welcome(code, m).unwrap();
            let token = self
                .door
                .join(code, PASSWORD, &digits(&app, m.now), m)
                .unwrap();
            self.door.who(&token, true, m).unwrap()
        }
    }

    fn digits(app: &AppSecret, now: Time) -> String {
        app.digits(now / 30)
    }

    #[test]
    fn a_session_ends_by_itself_and_the_page_alone_does_not_keep_it() {
        let h = Home::new();
        h.ada();
        let m = h.at(60, "::1");
        let token = h
            .door
            .sign_in("ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap()
            .token;
        let who = |s, active| h.door.who(&token, active, &h.at(s, "::1")).is_some();
        assert!(who(60 + 3500, true) && who(60 + 7000, false));
        assert!(!who(60 + 7200, true), "the page alone kept it");
        assert!(h.door.who("", true, &m).is_none());
        // Somebody who never stops has to sign in again after a day.
        let m = h.at(10_000, "::1");
        let token = h
            .door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap()
            .token;
        let mut last = 0;
        for s in (10_000..200_000).step_by(3000) {
            if h.door.who(&token, true, &h.at(s, "::1")).is_some() {
                last = s;
            }
        }
        assert!((90_000..=96_400).contains(&last), "{last}");
        h.door.sign_out(&token, &m);
        assert!(h.door.who(&token, true, &m).is_none());
    }

    #[test]
    fn every_part_of_a_sign_in_must_be_right_and_a_code_counts_once() {
        let h = Home::new();
        h.ada();
        let m = h.at(60, "192.168.1.5");
        let code = h.code("Ada", &m);
        for (i, (name, password, code)) in [
            ("Eve", PASSWORD, code.as_str()),
            ("Ada", "another long one", &code),
            ("Ada", PASSWORD, ""),
        ]
        .into_iter()
        .enumerate()
        {
            // Each from its own address, so that the brake has no part in it.
            let m = h.at(60, &format!("192.168.1.{}", 10 + i));
            assert!(
                matches!(h.door.sign_in(name, password, code, &m), Err(Denied::Wrong)),
                "{name}"
            );
        }
        h.door.sign_in("Ada", PASSWORD, &code, &m).unwrap();
        assert!(
            matches!(
                h.door.sign_in("Ada", PASSWORD, &code, &m),
                Err(Denied::Wrong)
            ),
            "used twice"
        );
        let log: Vec<_> = lock(&h.door.inside)
            .store
            .recent()
            .map(|e| (e.who.clone(), e.what.clone()))
            .collect();
        assert!(
            log.contains(&(String::new(), Event::Failed(1))),
            "an unknown name is not written down: {log:?}"
        );
    }

    #[test]
    fn whoever_guesses_has_to_wait_longer_each_time() {
        let h = Home::new();
        h.ada();
        let guess = |s, ip: &str| {
            h.door
                .sign_in("Ada", "wrong wrong wrong", "000000", &h.at(s, ip))
        };
        for _ in 0..5 {
            assert!(matches!(guess(100, "fd00::1"), Err(Denied::Wrong)));
        }
        assert!(
            matches!(guess(101, "fd00::2"), Err(Denied::Wait(d)) if d.as_secs() == 29),
            "same network"
        );
        // The right password does not help either, and another address is not held up.
        let m = h.at(102, "fd00::1");
        assert!(matches!(
            h.door.sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m),
            Err(Denied::Wait(_))
        ));
        let m = h.at(102, "192.168.1.9");
        h.door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap();
        assert!(matches!(guess(130, "fd00::1"), Err(Denied::Wrong)));
        assert!(matches!(guess(131, "fd00::1"), Err(Denied::Wait(d)) if d.as_secs() == 59));
        // Coming in with one's own account does not clear guesses at another.
        let m = h.at(200, "fd00::1");
        h.door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap();
        assert!(matches!(guess(201, "fd00::1"), Err(Denied::Wrong)));
        assert!(matches!(guess(202, "fd00::1"), Err(Denied::Wait(d)) if d.as_secs() == 119));
        assert_eq!(wait_after(4_000_000_000), LONGEST_WAIT);
        assert!(
            matches!(guess(200 + 3601, "fd00::1"), Err(Denied::Wrong)),
            "forgiven after an hour"
        );
    }

    #[test]
    fn only_an_owner_decides_who_comes_in_and_it_counts_at_once() {
        let h = Home::new();
        let ada = h.ada();
        let m = h.at(10, "::1");
        assert!(matches!(
            h.door.invite(&ada, "Bob", Role::Person, None, &m),
            Err(Denied::Name)
        ));
        for bad in ["", " Bob", "Bob\n", &"b".repeat(65)] {
            assert!(
                matches!(
                    h.door.invite(&ada, bad, Role::Viewer, None, &m),
                    Err(Denied::Name)
                ),
                "{bad:?}"
            );
        }
        let code = h
            .door
            .invite(&ada, "Bob", Role::Operator, None, &m)
            .unwrap();
        let bob = h.come(&code, &m);
        assert_eq!(bob.role, Role::Operator);
        assert!(
            matches!(h.door.welcome(&code, &m), Err(Denied::NoInvitation)),
            "used twice"
        );
        // Somebody who says they are an owner is asked again.
        let liar = Who {
            role: Role::Owner,
            ..bob.clone()
        };
        for by in [&bob, &liar] {
            assert!(matches!(
                h.door.invite(by, "Eve", Role::Owner, None, &m),
                Err(Denied::NotAllowed)
            ));
            assert!(matches!(
                h.door.cancel(by, "Eve", &m),
                Err(Denied::NotAllowed)
            ));
            assert!(matches!(
                h.door.set_role(by, "Bob", Role::Owner, None, &m),
                Err(Denied::NotAllowed)
            ));
            assert!(matches!(
                h.door.remove(by, "Ada", &m),
                Err(Denied::NotAllowed)
            ));
            assert!(matches!(
                h.door.end_sessions(by, "Ada", &m),
                Err(Denied::NotAllowed)
            ));
            assert!(h.door.people(by, &m).is_err());
        }
        let m = h.at(60, "::1");
        let token = h
            .door
            .sign_in("Bob", PASSWORD, &h.code("Bob", &m), &m)
            .unwrap()
            .token;
        h.door
            .set_role(&ada, "bob", Role::Person, Some(1001), &m)
            .unwrap();
        assert_eq!(
            h.door.who(&token, true, &m).unwrap(),
            Who {
                name: "Bob".into(),
                role: Role::Person,
                uid: Some(1001),
                shared: false,
                linked: false,
                password: true,
                no_code: false,
                weak: None,
            }
        );
        h.door.remove(&ada, "Bob", &m).unwrap();
        assert!(h.door.who(&token, true, &m).is_none());
        // Somebody new with the same name does not bring the old session back.
        let code = h.door.invite(&ada, "Bob", Role::Viewer, None, &m).unwrap();
        h.come(&code, &m);
        assert!(h.door.who(&token, true, &m).is_none());
    }

    #[test]
    fn a_new_password_needs_twelve_letters_and_the_app() {
        let h = Home::new();
        let ada = h.ada();
        let m = h.at(10, "::1");
        let code = h.door.invite(&ada, "Bob", Role::Viewer, None, &m).unwrap();
        let (_, app) = h.door.welcome(&code, &m).unwrap();
        let right = digits(&app, m.now);
        assert!(matches!(
            h.door.join(&code, "elevenchars", &right, &m),
            Err(Denied::Password)
        ));
        assert!(matches!(
            h.door.join(&code, &"x".repeat(257), &right, &m),
            Err(Denied::Password)
        ));
        assert!(matches!(
            h.door.join(&code, PASSWORD, "", &m),
            Err(Denied::Wrong)
        ));
        assert!(
            h.door
                .join(&code, PASSWORD, &right, &h.at(10 + 86_400, "::1"))
                .is_err(),
            "too late"
        );
        h.door
            .join(&code.to_uppercase(), PASSWORD, &right, &m)
            .unwrap();
    }

    #[test]
    fn the_command_on_the_server_signs_out_whoever_had_the_account() {
        let h = Home::new();
        h.ada();
        let m = h.at(60, "::1");
        let old = h
            .door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap();
        h.ada();
        assert!(h.door.who(&old.token, true, &m).is_none());
    }

    #[test]
    fn whoever_crowds_the_door_does_not_lock_others_out() {
        let h = Home::new();
        h.ada();
        let m = h.at(60, "192.168.1.5");
        // So many sign-ins wait that nobody looks at this one: no mistake of theirs.
        h.door.waiting.store(MAX_WAITING, Ordering::Relaxed);
        for _ in 0..20 {
            assert!(matches!(
                h.door.sign_in("Ada", PASSWORD, "000000", &m),
                Err(Denied::Busy)
            ));
        }
        h.door.waiting.store(0, Ordering::Relaxed);
        assert_eq!(lock(&h.door.tries)[&m.from].mistakes, 0);
        // Every address that is remembered made a mistake.
        for n in 0..u32::try_from(MAX_ADDRESSES).unwrap() {
            let from = IpAddr::V4((0x0a00_0000 + n).into());
            let _ = h.door.welcome("no such code", &Moment { from, ..m });
        }
        assert_eq!(lock(&h.door.tries).len(), MAX_ADDRESSES);
        h.door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap();
        assert_eq!(lock(&h.door.tries).len(), MAX_ADDRESSES);
    }

    #[test]
    fn whoever_crowds_the_public_door_keeps_nobody_out_at_home() {
        let h = Home::new();
        h.ada();
        let home = h.at(60, "192.168.1.5");
        let outside = |ip: &str| Moment {
            public: true,
            ..h.at(60, ip)
        };
        let most = MAX_WAITING_OUTSIDE;
        h.door.waiting_outside.store(most, Ordering::Relaxed);
        assert!(matches!(
            h.door
                .sign_in("Ada", PASSWORD, "000000", &outside("203.0.113.7")),
            Err(Denied::Busy)
        ));
        h.door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &home), &home)
            .unwrap();
        h.door.waiting_outside.store(0, Ordering::Relaxed);

        // Nor do their mistakes push out of the log what happened there.
        for n in 0..u8::try_from(MAX_NOTED).unwrap() + 20 {
            let m = outside(&format!("203.0.113.{n}"));
            let _ = h.door.sign_in("nobody", "wrong", "0", &m);
        }
        let failed = |h: &Home| {
            let inside = lock(&h.door.inside);
            let all = inside.store.recent();
            all.filter(|e| matches!(e.what, Event::Failed(_))).count()
        };
        assert_eq!(failed(&h), MAX_NOTED as usize);
        let later = Moment {
            public: true,
            ..h.at(60 + 3601, "203.0.113.99")
        };
        let _ = h.door.sign_in("nobody", "wrong", "0", &later);
        assert_eq!(failed(&h), MAX_NOTED as usize + 1);
    }

    #[test]
    fn whoever_knows_a_password_cannot_guess_the_code_from_the_internet() {
        let h = Home::new();
        h.ada();
        let outside = |s, n: u32| Moment {
            public: true,
            ..h.at(s, &format!("2001:db8:0:{n:x}::1"))
        };
        // Wrong passwords do not close it: otherwise every stranger could.
        for n in 0..20 {
            let got = h.door.sign_in("Ada", "wrong", "0", &outside(60, n));
            assert!(matches!(got, Err(Denied::Wrong)));
        }
        // Strangers used up what the log takes of them; this it takes all the same.
        lock(&h.door.inside).noted = Some((h.at(60, "::1").tick, MAX_NOTED));
        for n in 100..100 + MAX_WRONG_CODES {
            let got = h.door.sign_in("Ada", PASSWORD, "0", &outside(60, n));
            assert!(matches!(got, Err(Denied::Wrong)));
        }
        // Each guess from an address of its own, and now not even the right code opens.
        let m = outside(60, 200);
        for code in ["0", &h.code("Ada", &m)] {
            let got = h.door.sign_in("Ada", PASSWORD, code, &m);
            assert!(matches!(got, Err(Denied::OnlyHome)));
        }
        let logged = |what: fn(&Event) -> bool| {
            let inside = lock(&h.door.inside);
            let all = inside.store.recent();
            all.filter(|e| e.who == "Ada" && what(&e.what)).count()
        };
        let most = MAX_WRONG_CODES as usize;
        assert_eq!(logged(|e| matches!(e, Event::WrongCode(_))), most);
        assert_eq!(logged(|e| matches!(e, Event::ClosedOutside)), 1);
        // It opens at home, and there the person hears of it, once.
        let home = |s| {
            let m = h.at(s, "192.168.1.5");
            let came = h.door.sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m);
            came.unwrap().known
        };
        assert!(home(60) && !home(90));
        let m = outside(120, 201);
        let token = h
            .door
            .sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m)
            .unwrap()
            .token;
        // A session works at the door where it began.
        assert!(h.door.who(&token, true, &m).is_some());
        assert!(
            h.door
                .who(&token, true, &h.at(120, "192.168.1.5"))
                .is_none()
        );
    }

    #[test]
    fn an_invitation_of_the_command_is_shown_and_can_be_taken_back() {
        let h = Home::new();
        assert!(h.door.is_new());
        let ada = h.ada();
        assert!(!h.door.is_new());
        let m = h.at(10, "::1");
        let left = |name: &str, role| {
            let (code, i) = invitation(name, role, None, m.now).unwrap();
            leave_invitation(h.dir.path(), &i).unwrap();
            code
        };
        let code = left("Bob", Role::Viewer);
        let open = h.door.people(&ada, &m).unwrap().open;
        assert_eq!((open.len(), open[0].name.as_str()), (1, "Bob"));
        h.door.cancel(&ada, "Bob", &m).unwrap();
        assert!(h.door.people(&ada, &m).unwrap().open.is_empty());
        assert!(matches!(
            h.door.welcome(&code, &m),
            Err(Denied::NoInvitation)
        ));
        assert!(h.door.cancel(&ada, "Bob", &m).is_err());
        // The only owner cannot become less by mistake, and the code is not used up.
        let code = left("Ada", Role::Viewer);
        for _ in 0..2 {
            let (_, app) = h.door.welcome(&code, &m).unwrap();
            let six = digits(&app, m.now);
            assert!(matches!(
                h.door.join(&code, PASSWORD, &six, &m),
                Err(Denied::Refused(Refusal::LastOwner))
            ));
        }
    }

    /// Bea, an owner who is connected, as the shared sign-in names her.
    fn connected(h: &Home, c: &Connection) -> (Who, Claims, Link) {
        let ada = h.ada();
        let m = h.at(0, "192.168.1.5");
        let code = h.door.invite(&ada, "Bea", Role::Owner, None, &m).unwrap();
        h.come(&code, &m);
        h.door.sharing(Some(c));
        let claims = Claims {
            sub: "s-bea".into(),
            name: "bea".into(),
            role: Some(Role::Viewer),
            proved: None,
        };
        let m = h.at(60, "192.168.1.5");
        let came = h.door.sign_in("Bea", PASSWORD, &h.code("Bea", &m), &m);
        let token = came.unwrap().token;
        let ended = h.door.connect(&token, &claims, &c.issuer, &c.mark(), &m);
        assert!(!ended.unwrap());
        let link = Link {
            issuer: c.issuer.clone(),
            sub: claims.sub.clone(),
        };
        (ada, claims, link)
    }

    fn stay(link: &Link, c: &Connection) -> Stay {
        Stay {
            mark: c.mark(),
            link: link.clone(),
            nonce: String::new(),
            turn: Arc::new(tokio::sync::Mutex::new(Held {
                refresh: String::new(),
                good: Instant::now(),
                tried: Instant::now(),
            })),
        }
    }

    #[test]
    fn whoever_has_the_shared_sign_in_of_an_owner_cannot_guess_the_code_from_many_addresses() {
        let (h, c) = (Home::new(), connection(&pair()));
        let (_, claims, link) = connected(&h, &c);
        let at = |s, n: u32| h.at(s, &format!("192.168.1.{n}"));
        let m = at(120, 9);
        let came = h.door.arrive(&claims, &c.issuer, &c.mark(), &m);
        assert!(matches!(came, Ok(Arrived::Code(_))));
        for n in 0..MAX_WRONG_CODES {
            let got = h.door.owner_code(&link, "0", &at(120, 10 + n));
            assert!(matches!(got, Err(Denied::Wrong)));
        }
        // Now not even the right code opens.
        let m = at(120, 100);
        for code in ["0", &h.code("Bea", &m)] {
            let got = h.door.owner_code(&link, code, &m);
            assert!(matches!(got, Err(Denied::OnlyPassword)));
        }
        let closed = |h: &Home| {
            let inside = lock(&h.door.inside);
            let all = inside.store.recent();
            all.filter(|e| e.what == Event::ClosedShared).count()
        };
        assert_eq!(closed(&h), 1);
        // Her password still works, and opens it again.
        let m = at(120, 101);
        let came = h.door.sign_in("Bea", PASSWORD, &h.code("Bea", &m), &m);
        came.unwrap();
        let m = at(180, 102);
        assert_eq!(
            h.door.owner_code(&link, &h.code("Bea", &m), &m).unwrap(),
            "Bea"
        );
    }

    /// Whoever has the lost phone of Bea, with everything that ever let her in.
    #[test]
    fn a_new_access_closes_every_door_at_once() {
        let (h, c) = (Home::new(), connection(&pair()));
        let (ada, claims, link) = connected(&h, &c);
        let m = h.at(120, "192.168.1.5");
        let app = lock(&h.door.inside)
            .store
            .account("Bea")
            .unwrap()
            .app
            .clone();
        let app = app.unwrap();
        let came = h
            .door
            .sign_in("Bea", PASSWORD, &digits(&app, m.now), &m)
            .unwrap();
        let shared = h
            .door
            .begin_shared("Bea", stay(&link, &c), Besides::Code, &m)
            .unwrap();
        let bea = h.door.who(&came.token, true, &m).unwrap();
        assert!(h.door.who(&shared, true, &m).is_some());
        // She was asked there already, and has yet to type the code of the app.
        let half = h.door.arrive(&claims, &c.issuer, &c.mark(), &m);
        assert!(matches!(half, Ok(Arrived::Code(_))));

        let (older, _) = h.door.renew(&ada, "bea", &m).unwrap();
        let (newer, _) = h.door.renew(&ada, "Bea", &m).unwrap();
        let mut outside = h.at(180, "2001:db8::1");
        outside.public = true;
        for (i, m) in [h.at(180, "192.168.1.6"), outside].iter().enumerate() {
            for token in [&came.token, &shared] {
                assert!(h.door.who(token, true, m).is_none(), "a session, {i}");
            }
            let six = digits(&app, m.now);
            let got = h.door.sign_in("Bea", PASSWORD, &six, m);
            assert!(matches!(got, Err(Denied::Wrong)), "the password, {i}");
            let got = h.door.arrive(&claims, &c.issuer, &c.mark(), m);
            assert!(matches!(got, Err(Denied::Closed)), "a new answer, {i}");
            let got = h.door.owner_code(&link, &six, m);
            assert!(matches!(got, Err(Denied::NotValid)), "half way, {i}");
            let got = h
                .door
                .begin_shared("Bea", stay(&link, &c), Besides::Code, m);
            assert!(matches!(got, Err(Denied::Closed)), "nearly in, {i}");
            let got = h.door.welcome(&older, m);
            assert!(matches!(got, Err(Denied::NoInvitation)), "older, {i}");
        }
        // Also what a request of hers was about to do.
        let m = h.at(240, "192.168.1.6");
        let got = h.door.invite(&bea, "Eve", Role::Viewer, None, &m);
        assert!(matches!(got, Err(Denied::NotAllowed)));
        let new = "quite another long one";
        let six = digits(&app, m.now);
        let got = h
            .door
            .change_password(&bea, &came.token, [PASSWORD, &six, new], &m);
        assert!(got.is_err());

        let again = h.come(&newer, &m);
        assert!(again.role == Role::Owner && !again.linked);
        let inside = lock(&h.door.inside);
        let count = |what: &Event| inside.store.recent().filter(|e| e.what == *what).count();
        assert_eq!(count(&Event::NewAccess("Bea".into())), 2);
        assert_eq!(count(&Event::NewAccessUsed), 1);
    }

    #[test]
    fn the_record_stays_open_for_a_quarter_of_an_hour_in_one_browser_at_home() {
        let h = Home::new();
        let ada = h.ada();
        let m = h.at(60, "::1");
        let token = |m: &Moment| {
            let came = h.door.sign_in("Ada", PASSWORD, &h.code("Ada", m), m);
            came.unwrap().token
        };
        let (one, two) = (token(&m), token(&h.at(120, "::1")));
        let m = h.at(180, "::1");
        assert!(!h.door.reads_record(&ada, &one, &m));
        let code = h.code("Ada", &m);
        let open = |password| h.door.open_record(&ada, &one, [password, &code], &m);
        assert!(matches!(open("not this one"), Err(Denied::NotProved)));
        assert!(!h.door.reads_record(&ada, &one, &m));
        open(PASSWORD).unwrap();
        assert!(h.door.reads_record(&ada, &one, &m));
        assert!(!h.door.reads_record(&ada, &two, &m));
        let outside = Moment { public: true, ..m };
        assert!(!h.door.reads_record(&ada, &one, &outside));
        assert!(h.door.reads_record(&ada, &one, &h.at(180 + 899, "::1")));
        assert!(!h.door.reads_record(&ada, &one, &h.at(180 + 900, "::1")));
        // Whoever is no owner any more reads nothing.
        let code = h.door.invite(&ada, "Bob", Role::Owner, None, &m).unwrap();
        let bob = h.come(&code, &m);
        h.door
            .set_role(&bob, "Ada", Role::Viewer, None, &m)
            .unwrap();
        assert!(!h.door.reads_record(&ada, &one, &m));
    }

    #[test]
    fn a_new_access_that_the_disk_did_not_take_changes_nothing() {
        let h = Home::new();
        let ada = h.ada();
        let m = h.at(0, "::1");
        let code = h.door.invite(&ada, "Bob", Role::Viewer, None, &m).unwrap();
        h.come(&code, &m);
        let m = h.at(60, "::1");
        let came = h.door.sign_in("Bob", PASSWORD, &h.code("Bob", &m), &m);
        let token = came.unwrap().token;
        // Where the next state would be written.
        let new = h.dir.path().join("accounts.new");
        std::fs::create_dir(&new).unwrap();
        let got = h.door.renew(&ada, "Bob", &m);
        assert!(matches!(got, Err(Denied::Refused(Refusal::Disk(_)))));
        std::fs::remove_dir(&new).unwrap();
        assert!(h.door.who(&token, true, &m).is_some());
        let m = h.at(120, "::1");
        let six = h.code("Bob", &m);
        h.door.sign_in("Bob", PASSWORD, &six, &m).unwrap();
        assert!(h.door.people(&ada, &m).unwrap().open.is_empty());
    }

    #[test]
    fn two_owners_who_close_each_other_at_once_leave_one() {
        let h = Home::new();
        let ada = h.ada();
        let m = h.at(0, "::1");
        let code = h.door.invite(&ada, "Bob", Role::Owner, None, &m).unwrap();
        let bob = h.come(&code, &m);
        for _ in 0..8 {
            let start = std::sync::Barrier::new(2);
            let close = |by: &Who, name| {
                start.wait();
                h.door.renew(by, name, &m)
            };
            let (a, b) = std::thread::scope(|s| {
                let a = s.spawn(|| close(&ada, "Bob"));
                let b = close(&bob, "Ada");
                (a.join().unwrap(), b)
            });
            let (won, lost) = if a.is_ok() { (a, b) } else { (b, a) };
            assert!(matches!(lost, Err(Denied::NotAllowed)));
            let (code, _) = won.unwrap();
            h.come(&code, &m);
        }
    }

    #[test]
    fn an_owner_from_the_shared_sign_in_makes_and_removes_no_owner() {
        let (h, c) = (Home::new(), connection(&pair()));
        let (ada, _, link) = connected(&h, &c);
        let m = h.at(120, "192.168.1.5");
        let vera = h.door.invite(&ada, "Vera", Role::Viewer, None, &m).unwrap();
        h.come(&vera, &m);
        let token = h
            .door
            .begin_shared("Bea", stay(&link, &c), Besides::Code, &m)
            .unwrap();
        let bea = h.door.who(&token, true, &m).unwrap();
        assert!(bea.shared && bea.role == Role::Owner);
        let without = h
            .door
            .begin_shared("Bea", stay(&link, &c), Besides::Nothing, &m);
        assert!(matches!(without, Err(Denied::NotValid)));
        let refused = [
            h.door
                .invite(&bea, "Eva", Role::Owner, None, &m)
                .map(|_| ()),
            h.door
                .set_role(&bea, "vera", Role::Owner, None, &m)
                .map(drop),
            h.door
                .set_role(&bea, "ada", Role::Viewer, None, &m)
                .map(drop),
            h.door.remove(&bea, "ADA", &m),
        ];
        assert!(
            refused.iter().all(|r| matches!(r, Err(Denied::OnlyLocal))),
            "{refused:?}"
        );
        // Everybody else is hers to manage.
        h.door.invite(&bea, "Eva", Role::Viewer, None, &m).unwrap();
        h.door.remove(&bea, "Vera", &m).unwrap();
        h.door
            .set_role(&ada, "Bea", Role::Viewer, None, &m)
            .unwrap();
    }

    #[test]
    fn coming_in_without_the_code_ends_with_the_password_and_after_wrong_codes() {
        let (h, c) = (Home::new(), connection(&pair()));
        let (_, _, link) = connected(&h, &c);
        let m = h.at(120, "192.168.1.5");
        let local = h.door.sign_in("Bea", PASSWORD, &h.code("Bea", &m), &m);
        let local = local.unwrap().token;
        let who = h.door.who(&local, true, &m).unwrap();
        let fresh = |m: &Moment| {
            h.door
                .begin_shared("Bea", stay(&link, &c), Besides::Fresh, m)
        };
        assert!(matches!(fresh(&m), Err(Denied::NotValid)));
        h.door.allow_no_code(&who, &m).unwrap();
        assert_eq!(h.door.without_code(), ["Bea"]);
        let weak = fresh(&m).unwrap();
        let weak_who = h.door.who(&weak, true, &m).unwrap();
        assert!(weak_who.weak.is_some() && weak_who.no_code);
        // From there nobody allows it, also not for themselves.
        let again = h.door.allow_no_code(&weak_who, &m);
        assert!(matches!(again, Err(Denied::OnlyLocal)));

        for n in 0..MAX_WRONG_CODES {
            let m = h.at(120, &format!("192.168.1.{}", 10 + n));
            assert!(matches!(
                h.door.owner_code(&link, "0", &m),
                Err(Denied::Wrong)
            ));
        }
        assert!(!h.door.needs_no_code(&link, &c.mark()));
        assert!(matches!(fresh(&m), Err(Denied::NotValid)));

        // Another password: whoever had this one decided it.
        let m = h.at(180, "192.168.1.5");
        let new = [PASSWORD, &h.code("Bea", &m), "another long enough one"];
        h.door.change_password(&who, &local, new, &m).unwrap();
        assert!(h.door.without_code().is_empty());
        assert!(h.door.who(&weak, true, &m).is_none());
        assert!(h.door.who(&local, true, &m).is_some());
    }

    #[test]
    fn an_answer_on_its_way_counts_only_for_what_is_still_accepted() {
        let (h, c) = (Home::new(), connection(&pair()));
        let (_, claims, link) = connected(&h, &c);
        let m = h.at(120, "192.168.1.5");
        let other = connection(&pair());
        for now in [None, Some(&other)] {
            h.door.sharing(now);
            let came = h.door.arrive(&claims, &c.issuer, &c.mark(), &m);
            assert!(matches!(came, Err(Denied::NotValid)));
            let began = h
                .door
                .begin_shared("Bea", stay(&link, &c), Besides::Code, &m);
            assert!(matches!(began, Err(Denied::NotValid)));
            let stays = h.door.stays(&link, Role::Viewer, &c.mark(), &m);
            assert!(matches!(stays, Err(Denied::NotValid)));
            let came = h.door.sign_in("Ada", PASSWORD, &h.code("Ada", &m), &m);
            if let Ok(came) = came {
                let done = h
                    .door
                    .connect(&came.token, &claims, &c.issuer, &c.mark(), &m);
                assert!(matches!(done, Err(Denied::NotValid)));
            }
        }
        h.door.sharing(Some(&c));
        h.door
            .begin_shared("Bea", stay(&link, &c), Besides::Code, &m)
            .unwrap();
    }
}
