// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The story of a folder for the person behind a share (`plan/phase-3/WP-3-STORY.md`), with the limits of a search.

use nerofs_api::story::{Compared, Story};

use super::super::story::{Asked, page_of, story_of};
use super::*;

impl State {
    pub(in crate::admin) async fn my_story(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        asked: Asked,
    ) -> Answer<Story> {
        let found = self.search_mine(
            caller,
            share,
            |my| &my.story_turns,
            move |mine, stop| {
                let dataset = mine.slot.dataset.as_ref();
                dataset.folder_story(Some(&mine.person), &asked.path, stop)
            },
        );
        Ok(story_of(&found.await?))
    }

    pub(in crate::admin) async fn my_changes(
        self: &Arc<Self>,
        caller: &Caller,
        share: &str,
        id: &str,
        asked: Asked,
    ) -> Answer<Compared> {
        let id = snapshot_id(caller, id)?;
        let page = asked.page;
        let found = self.search_mine(
            caller,
            share,
            |my| &my.story_turns,
            move |mine, stop| {
                let dataset = mine.slot.dataset.as_ref();
                dataset.folder_changes(Some(&mine.person), &asked.path, id, stop)
            },
        );
        Ok(page_of(&found.await?, page, false))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a failure is a failed test")]
mod tests {
    use nerofs_core::id::InodeId;
    use nerofs_nfs::Dataset;
    use serde_json::{Value, json};

    use super::super::find::tests::{Served, folder, serve};
    use super::super::tests::{SPACE, call, find, write};
    use super::*;

    const ANNA: u32 = 1_900_000_000;
    const BRUNO: u32 = ANNA + 1;

    fn unlink(ds: &dyn Dataset, dir: InodeId, name: &str) {
        ds.unlink(&Principal::root(), dir, name.as_bytes()).unwrap();
    }

    /// Each person gets the story of their own folder, and nothing says what else there is.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_person_gets_the_story_of_their_folder() {
        let served = serve(Duration::ZERO);
        let socket = &served.socket;
        let people = served.stack.dataset("people").unwrap();
        let held = people.dataset();
        let ds = &*held;
        let files = find(ds, "open/anna/files");
        let docs = folder(ds, files, "docs ä", ANNA);
        for name in ["a", "b", "c"] {
            write(ds, docs, name, ANNA, "then");
        }
        let trip = folder(ds, docs, "trip", ANNA);
        write(ds, trip, "photo", ANNA, "photo");
        let his = folder(ds, files, "his", BRUNO);
        write(ds, his, "secret", ANNA, "secret");
        let take = || people.admin().create_snapshot(&random_id().unwrap());
        let day = take().unwrap().snapshot_id.to_string();
        let root = Principal::root();
        unlink(ds, docs, "a");
        unlink(ds, trip, "photo");
        ds.rmdir(&root, docs, b"trip").unwrap();
        ds.rename(&root, docs, b"b", files, b"b2").unwrap();
        write(ds, docs, "new", ANNA, "new!!");
        unlink(ds, his, "secret");
        write(ds, his, "more", BRUNO, "secret");

        let ask = |share: &str, rest: &str| {
            let url = format!("/v1/my/{share}/{rest}");
            async move { call(socket, "GET", &url, "").await }
        };
        let (status, story) = ask(SPACE, "story?path=/docs%20%C3%A4").await;
        assert_eq!(status, 200, "{story}");
        let total = json!({"new": 1, "changed": 0, "moved": 1, "gone": 3});
        assert_eq!(story["today"], total);
        assert_eq!(story["there_today"], true);
        let moments = story["moments"].as_array().unwrap();
        assert_eq!(moments.len(), 1);
        assert_eq!(
            (&moments[0]["id"], &moments[0]["since"]),
            (&json!(day), &Value::Null)
        );

        let days = format!("days/{day}/changes?path=/docs%20%C3%A4");
        let (status, all) = ask(SPACE, &days).await;
        assert_eq!(status, 200, "{all}");
        let line = |d: &Value| {
            let path = |s: &str| d[s]["path"].as_str().unwrap_or("-").to_owned();
            let change = d["change"].as_str().unwrap();
            assert_eq!(d["inode"], Value::Null);
            format!("{change} {} {} {}", path("then"), path("now"), d["files"])
        };
        let lines = |all: &Value| -> Vec<String> {
            let list = all["differences"].as_array().unwrap();
            list.iter().map(line).collect()
        };
        let want = [
            "gone /docs%20%C3%A4/a - null",
            "gone /docs%20%C3%A4/trip - 1",
            "moved /docs%20%C3%A4/b /b2 null",
            "new - /docs%20%C3%A4/new null",
        ];
        assert_eq!(lines(&all), want);
        assert_eq!((&all["total"], &all["partial"]), (&total, &json!(false)));
        assert_eq!(all["next"], Value::Null);
        assert_eq!(all["differences"][3]["now"]["size"], json!("5"));
        // Page by page, and one kind only: the totals stay those of everything.
        let mut paged = Vec::new();
        let mut after = "0".to_owned();
        loop {
            let (_, page) = ask(SPACE, &format!("{days}&limit=1&after={after}")).await;
            paged.extend(lines(&page));
            assert_eq!(page["total"], total);
            match page["next"].as_str() {
                Some(next) => after = next.to_owned(),
                None => break,
            }
        }
        assert_eq!(paged, want);
        let (_, gone) = ask(SPACE, &format!("{days}&change=gone&limit=1&after=1")).await;
        assert_eq!(
            (lines(&gone), &gone["next"]),
            (vec![want[1].to_owned()], &Value::Null)
        );

        // One answer for what is not there, not hers, not today's and no snapshot.
        let (_, whole) = ask(SPACE, "story?path=/").await;
        assert_eq!(
            whole["today"]["gone"], 3,
            "nothing of what was behind his folder"
        );
        let other = "space-1900000001";
        let mut refused = Vec::new();
        for (share, rest) in [
            (SPACE, "story?path=/never".to_owned()),
            (SPACE, "story?path=/his".to_owned()),
            (SPACE, format!("days/{day}/changes?path=/his")),
            (SPACE, "days/999999/changes?path=/".to_owned()),
            (SPACE, "story?path=/.nerosmb-deleted".to_owned()),
            (other, "story?path=/docs%20%C3%A4".to_owned()),
            ("space-1", "story?path=/".to_owned()),
            ("everything", "story?path=/".to_owned()),
        ] {
            let (status, e) = ask(share, &rest).await;
            assert_eq!(status, 404, "{rest} {e}");
            refused.push((e["error"]["code"].clone(), e["error"]["message"].clone()));
        }
        refused.dedup();
        assert_eq!(refused.len(), 1, "{refused:?}");
        for bad in [
            "story",
            "story?path=/&path=/",
            "story?path=/&limit=1",
            "story?path=/&by=Ada",
            "story?path=/%2E%2E/bruno",
            "days/x/changes?path=/",
            "days/1/changes?path=/&limit=0",
            "days/1/changes?path=/&limit=501",
            "days/1/changes?path=/&change=all",
            "days/1/changes?path=/&after=-1",
        ] {
            assert_eq!(ask(SPACE, bad).await.0, 400, "{bad}");
        }
        // A folder without old versions.
        let (status, e) = ask("carla", "story?path=/").await;
        assert_eq!((status, &e["error"]["code"]), (409, &json!(NO_VERSIONS)));

        drop(held);
        let Served { channel, stack, .. } = served;
        assert!(channel.stop(Duration::from_secs(10)).await);
        stack.close().unwrap();
    }

    /// The limits are those of a search, and a search counts apart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_share_asks_one_thing_at_a_time_and_not_too_often() {
        let served = serve(Duration::ZERO);
        let socket = &served.socket;
        let url = |share: &str| format!("/v1/my/{share}/story?path=/");
        let my = served.channel.state.my.get().unwrap();
        let held = my.search_of(SPACE).try_acquire_owned().unwrap();
        let (status, e) = call(socket, "GET", &url(SPACE), "").await;
        assert_eq!((status, &e["error"]["code"]), (409, &json!(BUSY)));
        drop(held);
        for _ in 0..FIND_TURNS {
            let (status, e) = call(socket, "GET", &url(SPACE), "").await;
            assert_eq!(status, 200, "{e}");
        }
        let changes = format!("/v1/my/{SPACE}/days/1/changes?path=/");
        for url in [url(SPACE), changes] {
            let (status, e) = call(socket, "GET", &url, "").await;
            assert_eq!((status, &e["error"]["code"]), (429, &json!(TOO_OFTEN)));
        }
        let (status, _) = call(socket, "GET", &url("space-1900000001"), "").await;
        assert_eq!(status, 200);
        let find = format!("/v1/my/{SPACE}/find");
        assert_eq!(call(socket, "GET", &find, "").await.0, 200);

        let Served { channel, stack, .. } = served;
        assert!(channel.stop(Duration::from_secs(10)).await);
        stack.close().unwrap();
    }
}
