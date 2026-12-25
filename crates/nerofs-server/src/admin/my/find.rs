// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! One search over the deleted files and the days of a share, and the way back for what it found
//! (`plan/phase-3/WP-3-MY-VERSIONS.md`, section 4).

use nerofs_api::MAX_PAGE;
use nerofs_api::my::{FIND_LEAST, FIND_MOST, FoundFrom, MyFind, MyFinds, TOO_OFTEN};
use nerofs_core::id::InodeId;
use nerofs_vfs::vfs::{Found, FoundIn, InBin};

use super::super::READ_TURN;
use super::super::recover::label_of;
use super::*;

/// Longest search. The person waits for it.
const FIND_TIME: Duration = Duration::from_secs(3);

/// The parameters of a search.
#[derive(Debug, PartialEq, Eq)]
struct Sought {
    name: String,
    after: usize,
    limit: usize,
}

/// `name`, `after` and `limit`, each at most once.
fn sought(caller: &Caller, query: Option<&str>) -> Answer<Sought> {
    let (mut name, mut after, mut limit) = (None, None, None);
    let pairs = query.unwrap_or_default().split('&');
    for pair in pairs.filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some(("name", v)) if name.is_none() => name = Some(wanted_name(caller, v)?),
            Some(("after", v)) if after.is_none() => {
                let n = v.parse::<usize>();
                after = Some(n.map_err(|_| caller.bad_request("after is a number"))?);
            }
            Some(("limit", v)) if limit.is_none() => {
                let n = v.parse().ok().filter(|n| (1..=MAX_PAGE).contains(n));
                limit = Some(n.ok_or_else(|| {
                    caller.bad_request(format!("limit must be a number from 1 to {MAX_PAGE}"))
                })?);
            }
            _ => {
                return Err(
                    caller.bad_request("the parameters are name, after and limit, once each")
                );
            }
        }
    }
    Ok(Sought {
        name: name.unwrap_or_default(),
        after: after.unwrap_or(0),
        limit: limit.unwrap_or(200),
    })
}

fn wanted_name(caller: &Caller, text: &str) -> Answer<String> {
    let bad = || {
        caller.bad_request(format!(
            "name is part of one name: at least {FIND_LEAST} letters, at most {FIND_MOST} bytes, no /"
        ))
    };
    if text.is_empty() {
        return Ok(String::new());
    }
    let name = path::decode_name(text).map_err(|_| bad())?;
    let name = String::from_utf8(name).map_err(|_| bad())?;
    let is_good = name.trim().chars().count() >= FIND_LEAST && name.len() <= FIND_MOST;
    is_good.then_some(name).ok_or_else(bad)
}

/// What an id of [`MyFind`] stands for. It is no secret and no proof: whatever it says, the rules for the person
/// decide.
#[derive(Debug, PartialEq, Eq)]
enum Way {
    /// The snapshot and the path.
    Day(String, String),
    Bin(InBin),
}

fn write_id(found: &Found) -> String {
    let path = path::encode(&found.path);
    match &found.place {
        FoundIn::Bin(b) => format!("bin:{}:{}:{path}", b.ino.get(), b.change),
        FoundIn::Day(day) => format!("day:{}:{path}", day.snapshot_id),
    }
}

fn read_id(id: &str) -> Option<Way> {
    if let Some(rest) = id.strip_prefix("day:") {
        let (day, path) = rest.split_once(':')?;
        return Some(Way::Day(day.to_owned(), path.to_owned()));
    }
    let mut parts = id.strip_prefix("bin:")?.splitn(3, ':');
    Some(Way::Bin(InBin {
        ino: InodeId::new(parts.next()?.parse().ok()?)?,
        change: parts.next()?.parse().ok()?,
        path: path::decode(parts.next()?).ok()?,
    }))
}

fn to_api(found: &Found) -> MyFind {
    let from = match found.place {
        FoundIn::Bin(_) => FoundFrom::Bin,
        FoundIn::Day(_) => FoundFrom::Day,
    };
    let is_gone = from == FoundFrom::Bin || !found.there_today;
    MyFind {
        id: write_id(found),
        path: path::encode(&found.path),
        kind: kind(found.file_type),
        size: Bytes(u128::from(found.size)),
        files: found.files,
        from,
        gone_at: is_gone.then(|| found.at.secs()),
        there_today: found.there_today,
    }
}

impl State {
    pub(in crate::admin) async fn my_find(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        query: Option<&str>,
    ) -> Answer<MyFinds> {
        let Sought { name, after, limit } = sought(caller, query)?;
        let mine = self.mine(caller, share)?;
        let my = self.my(caller)?;
        let own = my.search_of(&mine.share).try_acquire_owned();
        let own = own.map_err(|_| busy(caller))?;
        let few = (FIND_TURNS, Duration::from_secs(60));
        spend(&my.find_turns, &mine.share, few, Instant::now()).map_err(|wait| {
            let seconds = wait.as_secs() + 1;
            caller.refuse(
                StatusCode::TOO_MANY_REQUESTS,
                TOO_OFTEN,
                "too many searches in a short time",
                format!("Try again in {seconds} seconds."),
            )
        })?;
        let turn = tokio::time::timeout(READ_TURN, Arc::clone(&my.searches).acquire_owned()).await;
        let Ok(Ok(turn)) = turn else {
            return Err(busy(caller));
        };
        let permit = self.work_permit(caller)?;
        let state = Arc::clone(self);
        let done = tokio::task::spawn_blocking(move || {
            let _held = (own, turn, permit);
            let end = Instant::now() + FIND_TIME;
            let stop = || Instant::now() >= end || state.stopping.load(Ordering::SeqCst);
            let dataset = mine.slot.dataset.as_ref();
            dataset.find_for(&mine.person, mine.bin.as_deref(), &name, &stop)
        });
        let list = super::super::flatten(done.await.ok()).map_err(|e| {
            tracing::warn!(request_id = %caller.request_id, error = %e, "search in old versions");
            explain(caller, &e)
        })?;
        let end = after.saturating_add(limit);
        Ok(MyFinds {
            next: (list.found.len() > end).then(|| end.to_string()),
            found: list
                .found
                .iter()
                .skip(after)
                .take(limit)
                .map(to_api)
                .collect(),
            partial: !list.complete,
            nameless: list.nameless,
        })
    }

    pub(in crate::admin) async fn my_find_recover(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        id: &str,
    ) -> Answer<MyJob> {
        let what = match read_id(id) {
            Some(Way::Day(day, path)) => {
                let wanted = MyRecover { path };
                return self.my_recover(caller, share, &day, wanted).await;
            }
            Some(Way::Bin(what)) => what,
            None => return Err(caller.bad_request("id is what a search answered")),
        };
        let mine = self.mine(caller, share)?;
        let bin = mine.bin.clone().ok_or_else(|| not_there(caller))?;
        let job_id = random_id().map_err(|e| explain(caller, &e))?;
        let permit = self.work_permit(caller)?;
        let my = self.my(caller)?;
        let some = (BIN_TURNS, TURN_TIME);
        spend(&my.bin_turns, &mine.share, some, Instant::now()).map_err(|wait| {
            let minutes = wait.as_secs().div_ceil(60).max(1);
            caller.refuse(
                StatusCode::TOO_MANY_REQUESTS,
                TOO_MANY,
                format!("{BIN_TURNS} deleted things an hour can be brought back"),
                format!("Try again in {minutes} minutes."),
            )
        })?;
        let change = Change {
            action: "my_recover",
            subject: mine.share.clone(),
            values: format!("from=bin path={}", path::encode(&what.path)),
        };
        let who = caller.clone();
        let theirs = (Arc::clone(&mine.slot), mine.person);
        let done = tokio::task::spawn_blocking(move || {
            let _held = permit;
            let (slot, person) = theirs;
            let dataset = slot.dataset.as_ref();
            let label = label_of(jiff::Timestamp::now());
            audited(&who, dataset.name(), &change, || {
                dataset.take_from_bin(&person, &bin, &what, &label)
            })
        });
        let done = super::super::flatten(done.await.ok()).map_err(|e| explain(caller, &e))?;
        let job = MyJob {
            id: job_id,
            state: JobState::Done,
            result: Some(RecoveredPath {
                path: path::encode(&done),
                files: 0,
                folders: 0,
                bytes: Bytes(0),
                left_out: 0,
                owner_only: 0,
            }),
            error: None,
        };
        my.set_job(&mine.share, job.clone());
        Ok(job)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use std::path::{Path, PathBuf};

    use nerofs_core::config::Config;
    use nerofs_nfs::Dataset;
    use serde_json::{Value, json};

    use super::super::super::{AdminChannel, Door};
    use super::super::tests::{OBJECT, SPACE, call, find, own, write};
    use super::*;
    use crate::NfsStack;

    const ANNA: u32 = 1_900_000_000;

    struct Served {
        _dir: tempfile::TempDir,
        socket: PathBuf,
        channel: AdminChannel,
        stack: NfsStack,
    }

    /// The spaces of anna and bruno, and the folder of carla in a dataset without old versions.
    fn serve(since: Duration) -> Served {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o700);
        let dir = tempfile::Builder::new()
            .permissions(mode)
            .tempdir()
            .unwrap();
        let r = dir.path().display();
        let dataset = |name: &str, more: &str| {
            format!(
                "[[dataset]]\nname = \"{name}\"\njournal_dir = \"{r}/{name}-j\"\nmetadata_dir = \"{r}/{name}-m\"\n\
                 data_dir = \"{r}/{name}-d\"\n{more}"
            )
        };
        let text = format!(
            "config_version = 2\n[admin]\nsocket = \"{r}/a/admin.sock\"\nversions_socket = \"{r}/v/my.sock\"\n\
             versions_shares = [\"spaces\", \"carla\"]\n\
             [[zone]]\nname = \"here\"\ntrusted = true\ncidrs = [\"127.0.0.1/32\"]\n{}{}\
             [spaces]\ndataset = \"people\"\nzones = [\"here\"]\nmax_spaces = 5\nmax_space_gib = 1\nmax_total_gib = 5\n\
             [[export]]\nname = \"carla\"\ndataset = \"old\"\nzones = [\"here\"]\nall_squash = true\nanon_uid = 1600\n",
            dataset("people", OBJECT),
            dataset("old", ""),
        );
        let config = Config::from_toml_str(&text).unwrap();
        let stack = NfsStack::open(&config).unwrap();
        let admin = config.admin.clone().unwrap();
        for door in ["a", "v"] {
            std::fs::create_dir(dir.path().join(door)).unwrap();
        }
        let mut channel =
            AdminChannel::start(&admin.socket, stack.admin_datasets(), stack.failed()).unwrap();
        channel.publish_spaces("people", stack.spaces());
        let spaces = stack.spaces().unwrap();
        for name in ["anna", "bruno"] {
            spaces.create(name, 1 << 30, false).unwrap();
        }
        let mut my = My::new(admin.versions_shares, stack.exports());
        my.since = Instant::now().checked_sub(since).unwrap();
        assert!(channel.state.my.set(my).is_ok());
        let socket = admin.versions_socket.unwrap();
        channel
            .open_versions(&socket, Vec::new(), Weak::new())
            .unwrap();
        Served {
            _dir: dir,
            socket,
            channel,
            stack,
        }
    }

    fn folder(ds: &dyn Dataset, dir: InodeId, name: &str, uid: u32) -> InodeId {
        let root = Principal::root();
        let new = ds.mkdir(&root, dir, name.as_bytes(), 0o700).unwrap().ino;
        own(ds, new, uid);
        new
    }

    async fn look(socket: &Path, share: &str, query: &str) -> Value {
        let url = format!("/v1/my/{share}/find{query}");
        let (status, list) = call(socket, "GET", &url, "").await;
        assert_eq!(status, 200, "{list}");
        list
    }

    async fn take(socket: &Path, share: &str, id: &Value) -> (u16, Value) {
        let url = format!("/v1/my/{share}/find/recover");
        call(socket, "POST", &url, &json!({ "id": id }).to_string()).await
    }

    fn paths(list: &Value) -> Vec<&str> {
        let found = list["found"].as_array().unwrap();
        found.iter().map(|f| f["path"].as_str().unwrap()).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_list_and_everything_comes_back_from_it() {
        // Nothing comes back from a day yet, and everything from the bin.
        let served = serve(Duration::ZERO);
        let socket = &served.socket;
        let people = served.stack.dataset("people").unwrap();
        let held = people.dataset();
        let ds = &*held;
        let files = find(ds, "open/anna/files");
        write(ds, files, "report ä.txt", ANNA, "then");
        people.admin().create_snapshot("one").unwrap();
        let root = Principal::root();
        ds.unlink(&root, files, "report ä.txt".as_bytes()).unwrap();
        let bin = folder(ds, files, ".nerosmb-deleted", ANNA);
        let hers = folder(ds, bin, "anna", ANNA);
        write(ds, hers, "photo.jpg", ANNA, "photo");
        let others = folder(ds, bin, "bruno", ANNA);
        write(ds, others, "secret.txt", ANNA, "secret");

        let list = look(socket, SPACE, "").await;
        assert_eq!(paths(&list), ["/photo.jpg", "/report%20%C3%A4.txt"]);
        assert_eq!(
            (&list["partial"], &list["next"]),
            (&json!(false), &json!(null))
        );
        let [photo, report] = [&list["found"][0], &list["found"][1]];
        assert_eq!(
            (&photo["from"], &report["from"]),
            (&json!("bin"), &json!("day"))
        );
        assert_eq!(
            (&photo["kind"], &photo["size"]),
            (&json!("file"), &json!("5"))
        );
        assert_eq!(photo["there_today"], false);
        let url = "?limit=1&after=1";
        assert_eq!(
            paths(&look(socket, SPACE, url).await),
            ["/report%20%C3%A4.txt"]
        );
        let first = look(socket, SPACE, "?limit=1").await;
        assert_eq!(
            (paths(&first), &first["next"]),
            (vec!["/photo.jpg"], &json!("1"))
        );
        assert_eq!(
            paths(&look(socket, SPACE, "?name=RT%20%C3%84").await),
            ["/report%20%C3%A4.txt"]
        );
        for nothing in ["?name=secret", "?name=nerosmb", "?name=%2A%2A"] {
            assert_eq!(look(socket, SPACE, nothing).await["found"], json!([]));
        }

        // Back once. The same request finds nothing, also when its old place holds something new.
        let (status, job) = take(socket, SPACE, &photo["id"]).await;
        assert_eq!((status, &job["state"]), (200, &json!("done")), "{job}");
        assert_eq!(job["result"]["path"], "/photo.jpg");
        find(ds, "open/anna/files/photo.jpg");
        write(ds, hers, "photo.jpg", ANNA, "another");
        let (status, job) = take(socket, SPACE, &photo["id"]).await;
        assert_eq!((status, &job["error"]["code"]), (404, &json!(NOT_THERE)));
        // From a day the rules are those of the days.
        let (status, job) = take(socket, SPACE, &report["id"]).await;
        assert_eq!((status, &job["error"]["code"]), (429, &json!(TOO_MANY)));

        // An id is no key: not for the bin of others, not in another share, not outside.
        let secret = find(ds, "open/anna/files/.nerosmb-deleted/bruno/secret.txt");
        let change = ds.getattr(secret).unwrap().change;
        for path in [
            "/../bruno/secret.txt",
            "/secret.txt",
            "/%2E%2E/bruno/secret.txt",
        ] {
            let id = json!(format!("bin:{}:{change}:{path}", secret.get()));
            for share in [SPACE, "space-1900000001", "carla"] {
                let status = take(socket, share, &id).await.0;
                assert!(matches!(status, 400 | 404), "{path} {share} {status}");
            }
        }
        for bad in ["", "bin:", "bin:0:1:/a", "bin:x:1:/a", "day:1", "x:1:/a"] {
            assert_eq!(take(socket, SPACE, &json!(bad)).await.0, 400, "{bad}");
        }
        // A folder that is not a space has days only, and this one not even those.
        assert_eq!(look(socket, "carla", "").await["found"], json!([]));

        let Served { channel, stack, .. } = served;
        drop(held);
        assert!(channel.stop(Duration::from_secs(10)).await);
        stack.close().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_row_of_a_day_comes_back_as_a_copy() {
        let served = serve(TURN_TIME);
        let socket = &served.socket;
        let people = served.stack.dataset("people").unwrap();
        let ds = people.dataset();
        let files = find(&*ds, "open/anna/files");
        write(&*ds, files, "a b.txt", ANNA, "then");
        people.admin().create_snapshot("one").unwrap();
        let list = look(socket, SPACE, "?name=a%20b").await;
        assert_eq!(list["found"][0]["there_today"], true);
        assert_eq!(list["found"][0]["gone_at"], json!(null));
        let (status, job) = take(socket, SPACE, &list["found"][0]["id"]).await;
        assert_eq!(status, 202, "{job}");
        let url = format!("/v1/my/{SPACE}/jobs/{}", job["id"].as_str().unwrap());
        let mut now = job;
        while now["state"] == "running" {
            tokio::time::sleep(Duration::from_millis(5)).await;
            now = call(socket, "GET", &url, "").await.1;
        }
        assert_eq!(now["state"], "done", "{now}");
        assert_eq!(now["result"]["files"], json!(1));

        // One search at a time for each share, and the others go on.
        let my = served.channel.state.my.get().unwrap();
        let held = my.search_of(SPACE).try_acquire_owned().unwrap();
        let url = format!("/v1/my/{SPACE}/find");
        let (status, full) = call(socket, "GET", &url, "").await;
        assert_eq!((status, &full["error"]["code"]), (409, &json!(BUSY)));
        look(socket, "space-1900000001", "").await;
        let days = format!("/v1/my/{SPACE}/days");
        assert_eq!(call(socket, "GET", &days, "").await.0, 200);
        drop(held);
        for _ in 1..FIND_TURNS {
            look(socket, SPACE, "").await;
        }
        let (status, full) = call(socket, "GET", &url, "").await;
        assert_eq!((status, &full["error"]["code"]), (429, &json!(TOO_OFTEN)));

        let Served { channel, stack, .. } = served;
        drop(ds);
        assert!(channel.stop(Duration::from_secs(10)).await);
        stack.close().unwrap();
    }

    #[test]
    fn what_a_search_takes() {
        let caller = Caller {
            uid: 0,
            pid: None,
            request_id: String::new(),
            door: Door::Versions,
        };
        let good = |query: &str| sought(&caller, Some(query)).unwrap();
        let all = Sought {
            name: String::new(),
            after: 0,
            limit: 200,
        };
        assert_eq!(sought(&caller, None).unwrap(), all);
        assert_eq!(good("name="), all);
        assert_eq!(good("name=%C3%A4b&after=7&limit=1000").name, "äb");
        let long = format!("name={}", "a".repeat(256));
        for bad in [
            "name=a",
            "name=%20a",
            "name=a%2Fb",
            "name=a/b",
            "name=%FF%FF",
            "name=%00a",
            "name=..",
            "name=ab&name=cd",
            "after=-1",
            "after=x",
            "limit=0",
            "limit=1001",
            "path=/",
            &long,
        ] {
            assert_eq!(sought(&caller, Some(bad)).unwrap_err().0, 400, "{bad}");
        }
    }
}
