# WP-3: spaces on request

> Status: **Steps 1, 2 and the NeroFS half of 3 written** (2026-12-24), the rest proposed. Decision record: `docs/adr/0023-spaces-on-request.md`. Written against `main` at `91669b1` with PR 69 on top.

## 1. Goal

Someone who is already in NeroNet asks for a space. If they are an administrator or hold the right, they have it within a minute; else an administrator
says yes or no. The person then opens a page with a name, a password and the steps for their device. Nobody types a command.

```text
person ── asks ──> NeroNet: who may, yes or no, the record
                      ^
                      │ HTTPS, asked from the file server
              nerofs-spaces (own user, no rights on files)
                │                                 │
     spaces socket of NeroFS             socket of the SMB bridge
   make, close, limit, list      account, first password, share
```

## 2. The space in NeroFS

`[spaces]` in the configuration names a dataset that is used for nothing else, the zones, and the ceiling (`max_spaces`, `max_space_gib`, `max_total_gib`). No `[[export]]` may
name that dataset, and the zones may hold addresses of this machine only: whoever can mount a space is its person, without a password. The server refuses to start otherwise. Inside it, made by the server:

| Path | Owner | Mode | Is |
|---|---|---|---|
| `/open` | 0:0 | 0711 | Where a space stands says what it is |
| `/closed` | 0:0 | 0700 | |
| `/new` | 0:highest ID | 0700 | Where a space is put together. Its group is the highest id ever given |
| `/open/anna` | 0:ID | 0750 | The space, exported as `space-ID`; every caller becomes ID:ID |
| `/open/anna/files` | ID:ID | 0700 | What the person sees |
| `/open/anna/streams` | ID:ID | 0700 | Tags of Apple devices, for the bridge |

- The person's uid cannot rename or replace `files`, because its parent belongs to 0. So no link can be put in its place.
- **Making:** the limit is set first, then the directories are made under `/new`, then one rename puts them into `/open`. The rename is one journal record: after a crash the
  space is there whole or not at all. What is left in `/new` is empty and is removed before the next one is made.
- **Closing** renames to `/closed/anna-ID` and drops the export: every handle is stale at once. **Opening** renames back, if the name is free. A closed name stays taken: only root can give it to a new space.
- **IDs** begin at `first_id` and only go up. The highest one is written down before it is used, so none comes back, also after root deleted a space. The export has the id in its name, not the name of the person: the handles of one `anna` never fit the next. An id whose export would share the number in the handles with another export is skipped.
- **Names:** 2 to 20 of `a-z`, `0-9` and `-`, beginning with a letter, not ending in `-` or `-deleted`, not one of a list of names that Linux, Samba or the bridge use. The same
  function checks them everywhere.
- **Limits count what is promised**, not what is used: the sum of the limits of the open and closed spaces stays below `max_total_gib`. Snapshots do not count, so this is no ceiling for the disk: start without a schedule on this dataset. The alerts for a full disk exist.
- **The number of files** is limited too, one for each 64 KiB and at least 100,000: empty files use no space but fill the disk of the metadata.
- **Counting is always on** in this dataset. The server turns it on at the start, and refuses `quota off` and limits set by hand there.
- Clients see the limit as the size of the disk (NFS `FSSTAT`), so a phone or a PC shows the room that is really left.

## 3. The doors

| Request | Admin socket (root) | Spaces socket |
|---|---|---|
| `GET /v1/spaces` | yes | yes |
| `POST /v1/spaces` `{"name","space_limit"}` | yes | yes, but not for the name of a closed space |
| `PATCH /v1/spaces/{name}` `{"id","space_limit"}` | yes | yes, the id is required; not below what is in use |
| `POST /v1/spaces/{name}/close` `{"id"}` | yes | yes, the id is required; 5 in an hour, lowered limits included |
| `POST /v1/spaces/{name}/open` | yes | refused |
| Everything else | as before | refused |

`nerofs space list|create|limit|close|open` is the same for root. Making the same space again answers with the one that is there, so an order that is sent twice does no harm. It says `changed: false` then. **The program may take that for success only when it sent this very order before**: otherwise two
people with the same wish would share a space, and its first password. NeroNet keeps the names of one server unique, closed ones included.
Every change writes the two audit lines of ADR-0020. `[spaces] socket` is off unless set, in a directory of its own for the group `nerofs-spaces`.

## 4. The SMB bridge

- One mount for each space (`space-ID`), one share `[anna]`, one account `anna` that is let into this share only. The shared folder `NeroFS` and its users stay as they are.
- Root's part is one program behind a socket, for the group `nerofs-spaces`. It takes three words: `sync`, `first-password NAME`, `status`. Which spaces exist it asks NeroFS, not the caller. It touches only
  accounts that it made itself for a space.
- At each `sync` it compares **name and id**. An account whose pair is not in the list is switched off, so an old account never opens the share of the next `anna`. It refuses a name that is a user or group of the machine already.
- `first-password` works once for each space, and only while its folder is empty. Later ones are made by root: `nerofs-smb-bridge add-user` for the shared folder, and the same kind of command for a space. That it was used is written down by name and id before the password leaves, with the time and the order. Root has one command that replaces every password made since a given time and ends those sessions: the way back after a takeover of NeroNet.
- A new space does not restart Samba, so nobody's copy is cut off. Closing ends the sessions of that one person, after NeroFS closed the space: files that the device had finished are on the disk by then, and for the others it gets an error.
- Deleted files stay for the time of the bridge, inside the space and its limit; when less than a tenth of the space is free, they go earlier.

## 5. NeroNet

- **Kinds of things.** A *provider* is a program with a token that offers a kind, `file-space` first, with its host name and what may be asked (name, size). Other servers and other kinds use the same requests.
- **The right** `spaces.create` belongs to administrators, or is given to a person or group **with a number of spaces and a total size**. Within it the order goes out at once; beyond it, or without the
  right, it waits for a yes. The person who asks cannot say yes unless they are an administrator.
- **Who may ask** is a group that the administrator chooses. Until one is chosen, only administrators can. At one home it is the family, elsewhere it may be everybody.
- **Only signed-in members of the organization** can be in it. There is no page for strangers and no link that creates one. Each has at most 3 open requests, 10 a day.
- **Orders** are fetched by the provider (`make`, `limit`, `close`, `first-password`), done once each by their id, and answered with done or a reason as a code. `limit`, `close` and `first-password` carry the id of the space. An order expires: after minutes for a password, after a day for the rest. The file server remembers finished ones, so a restored database of NeroNet cannot repeat an old `close`.
- **The token** is 256 random bits for one provider. NeroNet stores its hash only. The connection is HTTPS with normal certificates, without redirects, with limits on size and time. The host name shown to people is set by an administrator and never comes from an answer.
- **The first password** is made on the file server when the person presses *Show my password* after a fresh sign-in (an administrator cannot press it for them), passes through NeroNet's memory once, and is stored and logged nowhere. It is shown once. A lost one is replaced by the owner on the file server.
- When somebody leaves the organization, their spaces are closed. Every request, answer, order and result is in NeroNet's record.
- The page of the space: name, room used, `smb://HOST/anna` with a copy button, and the steps for iPhone, Windows and Mac.

## 6. Security, in one list

| Danger | Answer |
|---|---|
| A stranger asks | Only signed-in members can |
| NeroNet is taken over | Ceiling on the file server; no delete, no read, no path, no password for a space that is in use, no opening of a closed one. It sees first passwords that pass while it lasts, **and those stay good until root replaces them**: a password seen in that hour opens the space months later. One command replaces all made since then |
| The token is stolen | It fetches orders for one provider only. It cannot make one, approve one or list people. It can give false answers, so nothing in an answer is shown as an address, and a password must have a fixed form; it is revoked on the page |
| `nerofs-spaces` is taken over | No capability, no files. The same as above |
| A name leads somewhere else | One checked alphabet, no slash or dot; the server builds every path itself |
| A name takes over an account or a share | Reserved names; the bridge changes only accounts with its own mark |
| Somebody fills the disk | Limit for each space, a sum for all |
| Two orders at once pass the ceiling | Checked and done under one lock |
| The next `anna` sees the files of the last one | New id, new account, new password |

**Before other people's files go in, there must be a tested backup of this dataset.** There is none yet for the owner's installation. The page says so to the administrator who turns this on.

## 7. Steps

1. **NeroFS:** `[spaces]`, the five requests, the command, exports that change while the server runs, `FSSTAT` with the limit. After PR 69, which changes the same files.
2. **Bridge:** shares and accounts for spaces, root's small program. After PR 71.
3. **`nerofs-spaces`** and NeroNet's side: providers, right, requests, orders.
4. **NeroNet's page** for the person and for the administrator.
5. Joint test: ask, approve, connect with an SMB client, fill to the limit, close, ask again. Then the lab, then a real iPhone.

**Added on 2026-12-25: the alerts of NeroFS for a machine without a NeroNet node.** `nerofs-spaces` takes them on a socket that systemd makes for the server alone (0600), in the form that a node takes
them (`ALERTS.md`, section 5), and sends them with its token: `PUT /api/spaces/provider/storage`, `{"spaces": true, "storage": [...]}`. Root turns it on here; NeroNet cannot. Whoever has the token
could then also hide or invent alerts of this one server, in NeroNet only. It has threads of its own, because an order can take minutes, and it ends after `nerofs`, so that an orderly stop is told.

Not in it: a space shared by several people, deleting by command, NFS for people, a dataset or key for each person, moving existing files into a space.
