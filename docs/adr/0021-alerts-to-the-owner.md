# ADR-0021: Alerts that reach the owner

- Status: Proposed (2026-12-23)
- Deciders: owner (Mohamed-DN)
- Phase: 3 (roadmap review, item 6); the plan is `plan/phase-3/ALERTS.md`

## Context
NeroFS knows when a dataset is closed, read-only or cannot take new files, and a backup check can fail. Whoever does not read
`/readyz`, a metric or the log does not hear of it. The people NeroFS is for do not run a monitoring system, do not edit
configuration files, and do not want a stranger to learn what they store.

Requirements: switched on from a page with one button; no file names or other private content in a message; no outside service
needed for the function itself; one path together with NeroNet where both are installed.

## Options considered
1. **Each part sends a message when something happens.** Simple, but a lost message is lost for good, every new part must remember to
   send, and nobody says when the trouble is over.
2. **One list of what is wrong now**, worked out again and again from the state itself. Whoever delivers it compares the list with
   what was already told.
3. **Only metrics, and the owner brings a monitoring system.** That is today. It stays, but does not serve ordinary people.

For the way to the phone:

- a. **E-mail through the owner's mailbox.** Everybody has it, but the server must store the password of a mailbox, the provider reads every
  message, and mail providers keep restricting passwords for this use.
- b. **A messenger or alert service.** Needs an account there, and its operator reads the message.
- c. **Web Push.** A standard of the browsers. No account and no password. The message is encrypted to the browser (RFC 8291). The
  push service of the browser's maker sees the address of the server, a size and a time.
- d. **Through NeroNet**, which has c for its administrators.

## Decision
Option 2, with d where NeroNet is installed and c where it is not.

1. **The server keeps a list of open alerts.** Each has a stable code, a severity, the time it began, and the id of the dataset if it is about one.
   Nothing else leaves the server: no name, path, address, person or error text. The admin channel (ADR-0020) serves the list, and
   `nerofs status` and later the owner's page turn codes into words and names.
2. **An alert ends when its reason ends.** Nobody has to acknowledge it. It can be muted for a time; an urgent one for at most a week.
3. **NeroNet gets the whole list, not events**: at each change and once a minute, over a local Unix socket of its node. A lost message
   repairs itself, and silence tells NeroNet that the storage server itself is gone. Off until it is switched on. NeroFS sends and never
   takes orders on this socket.
4. **Without NeroNet the owner's page offers Web Push.** The message on the locked screen says "NeroFS needs your attention" and how
   urgent it is; the page behind it says what. All messages have one size. The server sends only to the known push services, without following redirects, so a
   false subscription cannot make it call other machines.
5. **Settings live in the server's state directory and are changed through the admin channel**, not in the configuration file: a page must be
   able to change them, and the server cannot write its configuration. Everything that sends something out is off at first.
6. **The function works without any delivery.** List, command, page, `/readyz` and metrics need nobody outside.

## Consequences
- A server that is off cannot say so. NeroNet can, if its controller runs on another machine. Otherwise the page says plainly that nothing watches the
  server itself.
- Web Push needs a page with a certificate the browser trusts, and on an iPhone the page on the Home Screen. NeroNet solves the first; for a
  server without it the work package of the owner's page has to.
- Codes are a contract: one is never given another meaning, and a receiver shows an unknown one as "something needs your attention".
- E-mail is left out. If people ask for it, it is one more way to deliver the same list.

## Acceptance criteria
- No output that leaves the server contains a name, a path, an address or an error text (test with telling names).
- A full disk that swings around the limit gives one alert (test).
- With every delivery failing, the shares and the list work as before (test).
