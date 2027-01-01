# ADR-0022: The web console

- Status: Proposed (2026-12-23)
- Deciders: owner (Mohamed-DN)
- Phase: 3 (roadmap review, item 8); before the dashboard of Phase 4 (`MANAGEMENT_PLANE.md` §7)

## Context
An owner who does not live in a terminal cannot see whether the storage works, and cannot let somebody else look. The owner asked for a page in the browser
with rules for several people, in Rust, fast, and with substance instead of decoration.

Web consoles are where storage products get broken into. In 2026 alone: a login page that ran commands of whoever reached it
([Cockpit, CVE-2026-4631](https://openwall.com/lists/oss-security/2026/04/10/5)), requests without a login that ran as root
([Unraid, ZDI-26-172](https://www.zerodayinitiative.com/advisories/ZDI-26-172/)), and
[Synology-SA-26:06](https://www.synology.com/security/advisory/Synology_SA_26_06). The common cause is one: the page has the rights of the storage.

## Options considered
1. **Pages inside `nerofs-server`.** No second process. An error in a login form is then an error in the process that holds the files and the keys.
2. **A process of its own that uses the admin socket** (ADR-0020). Separate memory, but the socket can do everything, so whoever takes the page has the storage.
3. **A process of its own that uses a socket which can only show.** Taking the page gives what the page shows.

For the page itself: a program in the browser (WebAssembly or JavaScript) against HTML made on the server. The first needs an API for the browser, a
second build and far more bytes before the first word is readable. The pages here change a few times a minute.

## Decision
Option 3, with HTML made on the server.

1. **A process of its own.** `nerofs-console` runs as the user `nerofs-console`. It links no crate of the storage stack, and systemd hides the directories of
   NeroFS from it and limits its memory and processor. The server opens `view_socket` for it: reading only, every other method refused before the path is looked at.
2. **This version changes nothing in the storage.** Buttons that do will get a door of their own, action by action, each with its own review.
3. **Never on the internet.** The configuration accepts only private prefixes and NeroNet's; a peer outside them is closed before TLS begins. TLS 1.3 only. Without a
   certificate the page makes its own, and prints the fingerprint on the server for comparison.
   *Exception, only if the administrator asks for it with `[public]`:* one public name behind a Cloudflare tunnel, see "A public name" below.
4. **Who comes in.** Password (Argon2id, 64 MiB, one at a time) and a one-time code (RFC 6238) that counts once. There is no first password and no open setup page: the first
   owner needs an invitation made on the server by whoever runs it. Others are invited from the page. An invitation is 100 random bits, works once, for 24 hours; its hash is stored. It ends when the owner who made it is no owner any more.
   It travels as one link, or as a QR code, with the code behind the `#`: a browser keeps that part to itself, so no server, proxy or log sees it. The page puts it into the form and
   takes it out of the address. Opening the link uses nothing up; pressing the button does. Without the script the code is typed. Failed
   sign-ins slow down their address, not the account. An address is a whole /64 in IPv6, because one device can take any address of it: so a hostile device on
   the same IPv6 network can make the others there wait, up to 15 minutes; they still get in over IPv4, or from another network.
5. **What the browser may do.** A list of names (against DNS rebinding), forms only from our own page, a `__Host-` cookie with `SameSite=Strict`, a content policy without any inline
   script or style, no resource of anybody else. Sessions live in memory: 256 random bits, one hour idle, one day at most. An open page asks every 30 seconds whether
   something changed, and loads again if so; neither keeps the session alive.
   Whoever has to sign in first comes afterwards to the page that they asked for: with the password, the shared sign-in or an invitation. What the browser brings back may be from anybody, so only pages of
   a fixed list count, none of which changes anything, and the query is read and written again; anything else leads to the first page. Such an address may name files, so it goes into no log, and the
   shared sign-in never hears of it: it waits here, in the attempt. The log and the permissions still ask for password and code. That a session is over is said only to a browser that still has its cookie.
   Every answer carries `X-Nero-Console: 1`, before any sign-in too. NeroNet can share one page of a service by a link, and refuses to do so for a console: it knows one by this header.
6. **Roles.** Owner, viewer (*Read-only* on the page), and *Personal space only*. The role is read again at each request, so a change counts at once. An operator role exists in the model and is offered when there is
   something it may do. The last owner cannot be removed. No role reads files.
   Inviting, changing a role, removing somebody and giving a new access need the password and a new code each time, because a session can be stolen or left open. So does a
   new password; it ends the other sessions of that person. A password that people try first (common words, years, the own name, rows of keys) is refused when it is chosen.
   A **new access** is an invitation for an account that exists: it replaces password and app, ends a connection with
   the shared sign-in, and leaves role and space. Making it closes the account at once: in the same write as the invitation the stored password and the secret of the app are erased,
   the sessions end, and the shared sign-in no longer lets that person in. A lost phone is worth nothing from then on, and a code that is withdrawn or never used opens nothing again; there
   is no softer choice, because whoever needs a new access cannot use the old one. The connection stays on record until the code is used, or the phone could arrive from there as somebody new.
   One check, where every session begins and at every request, refuses a closed account, whatever the door. The code is shown only once the change is on the disk.
   A closed owner does not count as an owner, so there is always one who can come in. While somebody is closed the file has version 3, which older versions refuse. Nobody makes one for themselves; for another owner it takes an owner with a password session
   and works for one hour. It ends when the role changes or the account is removed, so nobody can
   keep one for the day on which that person becomes an owner. Whoever has to come in through the shared sign-in gets none.
7. **The page never claims more than is known.** Unknown is shown as unknown (also a night of which no later check of the backups was seen), a dataset without a proven backup or one that does not work is something to do until an owner puts that alert aside (below), and a silent server is said to be silent instead of
   showing its last numbers. It does not say that all files are intact, and it does not promise a single file back, because `nerofs-backup restore` restores a dataset.
   The page of the backups shows what the last check of `nerofs-backup` wrote, with its time. A backup is called *Verified* only if its drill passed and nothing in it is known to be damaged. A disk that was not
   there, or a nightly backup that is off, takes the title, also when the dates are still good. The console starts no backup and deletes none: both take rights on the disk that it does not have, and a page that
   could delete the backups would give them to whoever takes an owner's session. Built for one machine, ready for several: the note says what its own server saved, and a second server has a note of its own.
   An owner can put four alerts about known states aside: no known backup, a late one, an incomplete one, and a disk that is getting full. The alert then stands below under *Snoozed*, with who did it and until
   when, and the page no longer counts it. It comes back after 30 days (a late backup after 7, because it gets later each day), when it gets more severe, when a quarter of the free space of that moment is gone, and when the clock was turned back. Everything else, damage above
   all, cannot be put aside. It changes only this page: the server, its log and its other ways to warn go on. At home only, and the activity names who did it.
8. **History belongs to the page**: used space of each day for 400 days, the largest twenty users of each of the last 30 days, and the backups it has seen. What was before its first look is empty.

### A public name
The owner wants the page on a name on the internet too. `[public]` opens a second door for exactly one name. It is off without the table.

- **A Unix socket, not a port.** The visitor's address comes in a header (`CF-Connecting-IP`), and the brake on guessing depends on it. On a loopback port every program of the machine
  could send that header. The socket is in a directory that only the group `nerofs-public` can enter, and the tunnel is its only member.
- **Each door has its names.** The port at home refuses the public name, and every request that carries the header of the tunnel, so a tunnel to the wrong door fails instead of
  making all visitors one address. The public door refuses a request without exactly one address.
  One mistake cannot be seen: a tunnel that leads raw connections (`tcp://`, or a private network) to the port at home carries no header and looks like a visitor there.
- **Cloudflare Access comes first.** `cloudflared` checks its token (`access.required`), and refuses if it is missing. The page does not check the signature again: it would need the internet and keys that change.
  It refuses a request without the token (`Cf-Access-Jwt-Assertion`). That proves nothing, but a gate that was forgotten then keeps out the owner too, instead of letting everybody in unseen.
  It keeps its own password and one-time code behind it.
- **Who may come in is not decided from outside.** Invitations, joining, roles and removing somebody are refused there. Looking, signing out, ending sessions and taking back an invitation work.
- **A session works only at the door where it began.** What is stolen on the way is worth nothing at home.
- **Guessing.** Addresses are cheap on the internet, so the brake per address does not stop somebody who knows a password from trying codes from many. After 10 wrong codes with the right
  password the account is closed at the public door, until its owner signs in at home. Wrong passwords do not count, or every stranger could close it. A right password with a wrong code is always in the log, and so is the closing; after 5 of them the person
  is told at their next sign-in and advised to change the password. The count is in memory: a restart begins it again.
- **Home comes first.** Connections, and the queue for checking passwords, are apart, so a crowd outside keeps nobody at home from signing in. The log takes 30 other failed sign-ins an hour from outside; the
  others are only in the journal, so that strangers do not push the rest out of it.
- **The list of networks is for the port at home.** The public door has none: Cloudflare Access takes its place.
- **Cloudflare reads along.** It ends the TLS of the browser, so it sees what the page shows, and the password while it is typed. Whoever does not want that leaves `[public]` out and uses NeroNet.

### The shared sign-in
The owner wants one place for the people of all products of the house, NeroID, and every product must also stand alone. `[login]` names such a server; without the table
nothing changes. It is OpenID Connect with a code and PKCE, and needs a client with a secret, `ES256`, and renewal tokens.

- **An owner turns it on, in the page.** The configuration only names the server. An owner who signed in with a password *here* sees the hash of its keys (RFC 7638), compares it with
  what the server itself prints, and confirms with password and code. The keys are kept and never fetched again by themselves: a new one lets nobody in until an owner accepted it. An answer that was on its way when an owner turned it off or accepted other keys does not count.
  Other keys also end every session that came in from there before; password sessions stay, among them that of the owner who does it. A change of the keys never happens by itself, and the page cannot
  tell a planned one from one after a theft, so it treats both alike. Another choice about passwords with the same keys ends none of them. The log says that it was turned on or off after that was done. The
  server's label for a key (`kid`) proves nothing and is not enough.
- **No group, no access.** Only `nero_nerofs_viewer` and `nero_nerofs_person` count, with the domain of the server. There is no default. The role is applied at each sign-in and each renewal.
- **Nobody becomes an owner from there.** Who owns the page is decided here, and an owner who comes in that way types the code of the app too. Owners can always use their password here, and
  the settings of the shared sign-in can only be changed by an owner who did. So a shared sign-in that is broken, or taken over, neither locks the owner out nor decides about itself.
  Nor does a missing file with the secret: the page starts, says so, and who had to come in there still has to.
  The same holds if `login.json`, which says what an owner accepted, cannot be read: the shared sign-in is off, connected people who are not owners stay out, also with a password here, and the file
  stays as it is until an owner accepts the keys again or turns it off.
  For the same reason only an owner with a password session makes or removes owners, and who becomes one signs in again. After 10 wrong codes this way is closed for that account until they sign in with the password.
- **An owner can decide that the shared sign-in alone is enough** (1 January 2027). The project owner does not want a second code after a passkey. The price is clear and stands beside the
  button: whoever controls the shared sign-in then comes in here as that owner. So it is off by default, each owner decides only for their own account, from a session with a password here, with password and a new code. The page
  cannot see how somebody proved who they are there, so it says to turn this on only where a passkey or a second factor is asked for.
  - *Just now.* What the other side signs (`auth_time`) is at most five minutes old when the sign-in begins. Otherwise it is asked once more with `prompt=login`, and if that brings nothing newer, the code is asked for.
  - *It ends by itself* with another password, app, role or connection, a new access, and whenever an owner accepts keys anew. The sessions that rest on it end at the next request. The store sees to this in one place.
  - *Such a session proves less.* Everything that gives access or shows file names asks for password and code each time, as for everybody. Two things ask only such a session: putting an alert aside, which could hide that something is
    wrong, and ending the sessions of another owner. `ACTIONS` in `web.rs` lists everything that the page does and what it asks; what is not in it does not exist, and a test goes through all of it. A button that erases, restores or handles keys or
    backups, if there is ever one, asks each time and only takes a session with a password here.
  - *It is seen.* The log has an entry of its own, and the overview of that owner shows when and from where somebody last came in like that. Before other people keep their files here, the notice has to leave the machine too.
  - *A copy that was put back* may have it on though it was turned off since. The page can't know, so `nerofs-console ask-code` turns it off for everybody, and the journal names at each start for whom it is on.
  - *One machine now, several later.* The decision stands in `accounts.json` with the account. Nothing new lives only in memory, except which session began like that, and that ends with the session.
- **Accounts meet only while signed in to both.** Somebody new gets an account of their own. If the name exists here, they are refused and told to sign in as before and connect the two on
  their own page, with password and code. There they prove again who they are (`prompt=login`, and an `auth_time` that is not older than the question), so that
  nobody connects a session that somebody else left open, and the page says with whom they were connected. Neither a name nor an e-mail address ever connects them. What is stored is the `sub`, which is never given to somebody else.
- **Whose space it is stays here.** The number of the user is not taken from outside; without one a person sees no space.
- **A block there works here** after 15 minutes at the latest. Each session keeps its own renewal token, in memory, and asks after 10 minutes, at the next request. A clear no ends the session and
  leaves the account alone. No answer is forgiven until 15 minutes have passed since the last good one. Requests of one session wait for each other, and the question goes on if the
  browser leaves, because a renewal token works once. Connected people who are not owners cannot use their password here meanwhile, unless the owner allowed it.
- **One server, nothing else.** The page connects to the host of the issuer only: TLS 1.3, the authorities of `ca_file`, no redirects, 5 seconds, 64 KiB. Every address in its discovery document has to be on the
  same host. The signature is checked with `aws-lc-rs`; reading the three parts of a token is our own code, about 60 lines without choices, instead of a library that offers twenty algorithms.
- **The way back.** The attempt is bound to the browser by a cookie of its own, `SameSite=Lax`, because the browser comes from another site; it works once, for 10 minutes. The cookie of the session stays
  `Strict`, so the page answers with a page that goes on by itself.
- **Not at the public door**, which has a sign-in of its own in front and no way to change who comes in.

### Earlier versions of one's own files
A person can bring back a file of theirs without anybody's help (`versions` in `console.toml`, off without it). It is the first thing that the page does in the storage.

- **A socket of its own.** The view socket still changes nothing. The new one names shares, not persons, and the server uses the identity that the share gives to everybody who opens it.
- **The page decides who may ask about which share:** a person with a space of their own, and a share whose number is theirs. It is checked at every request, also for a job.
- **Not for owners and viewers.** The names of somebody's files are not shown to them. An owner could still make an access for that space for themselves; that is in the log.
- **Not at the public door.** The names would pass through Cloudflare.
- **The log of the page says who brought something back,** not what: the server knows only the share, and owners read the log. The entry comes after the server's yes, so its limit is also one for the log.
- **Nothing is replaced and nothing is deleted,** so no second code is asked for. The server limits how often it can be done, and the copy counts against the person's limit.
- **One search.** Whoever lost a file does not know whether it is still among the deleted ones or only in an earlier version, so one field looks in both, and what was deleted lately stands
  there without a question. The number that comes with a row goes back to the server unread, in a form; the server decides about it anew. What a search could not look at is said: "nothing" is never claimed for it.
- **Names are shown, never trusted.** They can hold any byte. Signs that turn or hide text are replaced, and addresses carry them as the server writes them.

### The log: who did what
Owners can read the server's record of changes in the page (`audit` in `console.toml`, off without it). It holds the names of everybody's files, so it is the most private thing that the page shows.

- **A socket of its own**, which shows the record and, since the page "Permissions", who may open a folder. The view socket still knows no names of files.
- **Owners only, at home only.** Viewers and persons are refused before the server is asked anything. The public door says that it is only shown at home.
- **Password and a new code open it,** for a quarter of an hour, in that browser only. An open browser or a stolen session of an owner does not show what the family did. The page's own log keeps each opening.
- **The server records who read it.** The name is that of the signed-in owner; the browser cannot choose it. In the list it stands as "from this console, for NAME", because the server has only the word of the page for it.
- **The first view is the usual question:** what was deleted in the last 7 days. Other kinds, a name, a person and a time are links and one short form; the address holds the whole question.
- **One line for each deed, in words.** Four or more equal ones in a row are one line that opens. What may hide an answer (missing events, a hard stop, a damaged line, events that were only counted) stands in its place whatever was asked, and never counts as an answer: the page says that nothing was found and that something may be missing there.
- **A number keeps its number.** The record holds user numbers. The page puts the name of today in front and leaves the number beside it, "Anna (1000)", because a number may have been somebody else's when the deed was done.
- **A damaged record says so.** The server passes over a part that it cannot read without a line for it. While its alert `audit-damaged` is on, the page says above every answer from that dataset that something may be missing.
- **Little is asked.** The server gives 240 pages an hour to all together, so a view asks once, up to four times where the server found nothing yet in what it read. If a later one of them fails, the search goes on from the place that was reached. When the limit is reached the page says so and does not try again by itself.
- **Names are hostile text,** as above: signs that turn or hide text are replaced, and each name is kept apart from the words around it.

### Permissions: who may open a folder
Owners can ask who may open a folder or file, through which share, and what stops the others (`GET /v1/datasets/{name}/permissions`).

- **The server answers, with the check that a client meets.** The endpoint asks the file system for each folder on the way and for its end, as the users that a client could be, instead of keeping a copy of the
  rules. Only two rules of NFS are added: the owner of a file always reads it, and whoever may run a file reads it too, although the request ACCESS says no. A test reads, writes and deletes as each kind of
  user, in each combination of modes, and compares.
- **Nobody is left out silently.** A share names whoever was asked for, every person of NeroNet in the configuration (100, and the number of the rest), the owners on the way, and everybody else.
- **Deletion stands apart.** Whoever may write in a folder can delete and replace what is in it, also what they may not change. The page says so where it surprises. It looks at the last folder only: whoever may write in a folder further up can move the whole branch away and put another in its place.
- **What only the client knows is not guessed.** Over NFS a device says by itself in which groups its user is, so the answer is then "Depends on group 50", with what holds in that group and
  outside it: a group can also have less than everybody else. If several groups decide, the page says only what is the most.
  People whom NeroNet recognises have the groups of the configuration, so for them the answer is exact.
- **The same door as the log.** It shows names of folders, so it uses the socket of `[audit]`, the same quarter of an hour after password and code, home only, owners only, and the same 240 questions an hour. Each look is in the record,
  without the path. A dataset that is not recorded is refused there, and without `[audit]` there is no such page.
- **One look, not a promise.** The path and its permissions are read again at the end, and the question begins anew if they changed. The next change can come a moment later. A file can have a second name (hard link)
  in another folder, which the answer does not know, and a device that opened a file before a folder was closed can go on with it.
- **It changes nothing.** Permissions are changed by the owner of a file, from their own device.
- **Access control lists.** No protocol can set one today. The check of the server knows them, but the endpoint tries only the file's own group: whoever makes them settable must also try the groups that a
  list names.
- **One machine, ready for several.** Nothing is kept: every answer comes from the dataset and the shares of the server that is asked. With several servers, the one that has the dataset answers.

### Story: a folder over time (*History* on the page)
A folder shows its last six weeks as a calendar: how much was deleted, changed, moved and added on each day, and for a chosen day what is different today. It answers "when did this disappear?", which a
list of versions leaves to trial and error.

- **Only what is known is drawn.** The server compares the moments that are kept. What came and went between two of them is not seen, and a day runs from its first kept moment to the first one of the next
  day that has one. A day that was not counted is dashed, never empty.
- **A day leads to its first moment,** which still holds what went on that day.
- **For a person, the rules of the earlier versions:** their own share, home only, open in the snapshot and today. Everything else counts as absent, also in the numbers.
- **For an owner, the door of the log:** password and a new code, a quarter of an hour, home only, on the socket of `[audit]`. The server records who looked, without the path. It is a view: an owner brings nothing back there.
- **A slow or an older server takes nothing away.** The page waits 6 seconds for the counts and then shows the days without them. If the differences do not come, the way to the folder as it was stays.
- **Cloth, not alarm.** The patches grow with the number of files, in seven steps. The orange dot stands only on a day with ten or more deleted.

### Look
The first page shows each dataset as a cloth. Its height is the disk, a coloured thread is a piece of somebody's space, time runs to the right, and the nightly backup weaves the threads
together. A night without one leaves them loose. Orange dots mean "look here", with numbers that stand both in the text and on the cloth, and are used for nothing else. The colours are calm
on purpose; those of the threads, with the orange, were checked in pairs for colour-blind readers, and a name always stands beside them. Dark and light theme, Italian and English:
each is a word that is pressed and counts at once, kept in a cookie that holds one of our own values and nothing else. Until a language is chosen, that of the browser counts.

A page says little by itself. What explains something stands in a bubble behind a small "i", one for a group: a tap, the mouse or the keyboard opens it, Escape or a tap elsewhere closes it, and it
works without the script (the popover of HTML). A state is its value alone, such as a date, with an "i" that says what it is; whoever cannot see it hears
the whole words. What is wrong is named in a few words, such as "3 nights without a verified backup", and all well needs none. Errors, warnings that are true now, the next step, and what an action gives or takes away stay in sight.

The words are those of enterprise products, one term for one thing and the same in all Nero consoles, in Italian and in English: *Users*, *Permissions*, *Audit log*, *History*, *Previous versions*, *Restore*, *Revoke*, *Snooze*.
A title is a noun, a button a verb, a state one or two words. A term never says more than the page knows: a server that does not know of a backup says *No backup detected*, not that there is none.

A form that decides something says what is not saved yet, by name, and "Save" can be pressed only then. Whoever leaves such a page is asked first. There is no countdown, because haste makes mistakes about who may
come in. Without the script the forms work as before, without the question. A password is never kept in the browser for later.

## Consequences
- Two processes and two configuration files instead of one. A guided setup is a later step.
- A certificate made at home gives one warning in each browser. NeroNet names with a trusted certificate remove it; passkeys need such a name and come with it.
- Whoever takes over the page can lie to the owner about the state of the storage, but not change it.
- Accounts of the page are not accounts of the file shares.
- Whoever sees everything about the storage, so also a viewer, sees what the server and the configuration call a number: `[names]` and the names of file spaces, which are often those of
  people. That somebody has an account in the page is another thing, and only owners see it: a number that has a name only through such an account stays a number for a viewer.
- One page for each state directory. It holds the accounts in memory and writes them whole, so a second one would write back what it read at its start, also somebody who was removed since. The
  directory has a lock that ends with the process; a second page says so and does not start. If a second machine takes over one day, it needs this directory and the first one stopped.
- The page knows who may come in over NFS, not who comes in through the SMB bridge, and says so.
- The threads that read who uses how much are those that serve files. The server lets one reading of a dataset run at one time for each of its two sockets, so a disk that hangs cannot use them up.

## Acceptance criteria
- Every route is tried by an owner, a viewer, a person and a stranger (test).
- A foreign name, a foreign form, a second `Host` and a name full of HTML are refused or shown as text (tests).
- The server keeps its speed for files with the page open. Measured on 2026-12-23 in a container with 4 cores, release build, one NFS client,
  four runs of 1.5 s each, median per second without and with an open page: synced writes of 64 KiB 600 and 614, reads of 64 KiB 1535 and 1569,
  attributes 5336 and 5332. With about 185 questions a second at the view: 596, 1241, 5267.
- The shared sign-in is tried against a server that errs on purpose: wrong key, audience, issuer, nonce and time, used codes, no group, no answer (tests), and against a real one in a real browser.
- The page works with a real server in a real browser, and says so when that server stops.
