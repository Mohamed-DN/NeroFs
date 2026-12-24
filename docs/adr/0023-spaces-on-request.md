# ADR-0023: Spaces on request

- Status: Proposed (2026-12-24)
- Deciders: owner (Mohamed-DN)
- Phase: 3
- Plan: `plan/phase-3/WP-3-SPACES.md`

## Context
A person who is already in the owner's NeroNet should get a file space of their own without anybody touching a server: with a limit,
a password, and one name, `smb://fs.example.com/anna`. Administrators and people who hold the right get it at once, others after a yes.
Today a dataset or export exists only in the configuration and needs a restart, and the SMB bridge has one share in which all files belong
to one user, so neither limits nor rights per person work through it.

## Options considered
**What a space is**
1. *A dataset for each person.* Strong separation, own snapshots and backup. But 64 datasets at most, each with its own journal, cache and
   threads, and one more thing that has to open at every start.
2. *A directory with a uid of its own in one shared dataset.* Costs nothing until it is used. The limit is the quota of a user, which exists and is enforced on every
   write. Snapshots and backup are those of the whole dataset.

**Where the list of spaces is kept**
1. *A file beside the configuration.* Two truths after a crash or a restored backup.
2. *The dataset itself.* The directory is the space, its group the id, the quota row the limit. A backup carries all of it.

**Who decides that somebody may have one**
1. *NeroFS.* It knows no people, only numbers, and would need logins, invitations and a page for approval.
2. *NeroNet.* It has the people, the invitations, the administrators, and "ask for access" with approve and deny.
3. *The shared login.* Right in the end, but nobody uses it yet, and every product must also work alone.

## Decision
- A space is a **directory with a uid of its own in one dataset that holds nothing else** (option 2), and the dataset is the only list (option 2).
- **NeroNet holds the right to make spaces** and decides who gets one. **NeroFS holds the ceiling**: how many, how large, and how much in all. It
  checks every order against it, whoever sends it. When the shared login is in use, NeroNet reads the same right from a group there; nothing changes in NeroFS.
- **NeroFS fetches its orders.** A small program beside it asks NeroNet over HTTPS. No door is opened on the file server, and NeroNet holds
  no credential for it. One file server or many, NeroFS or another kind of service: each has a program like this with a token of its own.
- That program reaches NeroFS through **a socket that can only list, make and close spaces and set their limits**. It cannot name a path, read a file,
  open a closed space or delete anything. The name of a closed space stays taken, or it could make a second `anna` and show its password to the first.
- **Over the network a password is made once, for a new and empty space.** A new password for a space that had one, and opening a closed space, are done on
  the file server only.
- **A space can be mounted from the file server itself only.** Whoever mounts it is its person, without a password; the program that asks for the password is the SMB bridge there.
- **Who may ask is the administrator's choice**: a group, and nobody but administrators until one is chosen. NeroFS is used in ways we do not know, so nothing about families or firms is fixed.
- **Closing a space ends the access and keeps the files.** Only root deletes, by hand.

## Consequences
- Whoever takes over NeroNet can make spaces up to the ceiling and close them, which is a nuisance and loses nothing. It cannot get into a space that is
  in use. What it can see are the first passwords that pass through it while it is taken over. **They stay good until root replaces them**, so it could read,
  months later, what those people have put there since. Root gets one command that replaces every password made since a given time.
- A person who forgot the password needs the owner, until there is a way to prove who they are to the file server itself.
- Everybody's spaces share one journal, one state and one snapshot schedule. Bringing back a whole dataset would take everybody back; files
  have to be brought back one by one.
- A taken-over Samba can read all spaces, as it can read the whole share today.
- One uid is never given to a second person, so files left behind by one never belong to the next.

## Acceptance criteria
- No sequence of requests on the socket gives data, removes a file, or passes a ceiling (tests).
- With two spaces, neither user reaches or sees anything of the other over SMB or NFS (tests).
- A server killed at any step of making a space has either the whole space or none after the restart (test).
