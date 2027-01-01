// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `[dataset.default_limits]`: what somebody without a limit of their own may use
//! (docs/CONFIGURATION.md). The client is user 1000.

use super::*;

/// `NFS3ERR_DQUOT`.
const DQUOT: u32 = 69;
const THREE: &str = "[dataset.default_limits]\nfiles = 3\n";

fn says(lab: &Lab, line: &str, code: i32, needles: &[&str]) {
    let (got, text) = lab.nerofs(line);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        got == Some(code) && needles.iter().all(|n| text.contains(n)),
        "{line}: {got:?}, not {needles:?}: {text}"
    );
}

/// What `nerofs status` says once it has all of `needles`.
fn told(lab: &Lab, needles: &[&str]) {
    wait_until(&format!("{needles:?} in the status"), || {
        let text = lab.nerofs("status").1;
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        needles.iter().all(|n| text.contains(n))
    });
}

#[test]
fn whoever_has_no_limit_gets_the_default() {
    let object = [OBJECT, PLAIN].concat();
    for mode in ["", &object] {
        let lab = Lab::new();
        // Four files from before there was a default, which also turns the counting on.
        let s = lab.start(&lab.config("", mode, ADMIN));
        let mut c = s.client();
        for n in 0..4 {
            c.create(&format!("old{n}"));
        }
        s.term();

        let limited = lab.config("", &[mode, THREE].concat(), ADMIN);
        let s = lab.start(&limited);
        let mut c = s.client();
        assert_eq!(c.make("new", false).0, DQUOT);
        says(
            &lab,
            "quota show tank --user 1000",
            0,
            &["4 3 *", "the default of this dataset"],
        );
        // Everything is there, and there is room again after a deletion.
        c.remove("old0");
        c.remove("old1");
        c.create("new");
        assert_eq!(c.make("more", false).0, DQUOT);

        // An own limit wins, and without it the default is back.
        says(
            &lab,
            "quota set tank --user 1000 --files 4",
            0,
            &["Done", "--files none"],
        );
        c.create("more");
        says(
            &lab,
            "quota set tank --user 1000 --files none",
            0,
            &[
                "4 3 *",
                "More than the limit is in use already",
                "--files 4",
            ],
        );
        assert_eq!(c.make("again", false).0, DQUOT);
        says(
            &lab,
            "quota off tank",
            1,
            &["Remove the table [dataset.default_limits]"],
        );
        s.kill();

        // The counting goes on after a crash, and the first look names who is at the limit.
        let s = lab.start(&limited);
        says(&lab, "quota check tank", 0, &["are correct"]);
        told(
            &lab,
            &["nearly at the limit: user 1000 (133 %)", "quota set tank"],
        );
        assert_eq!(s.client().make("again", false).0, DQUOT);
        s.term();

        // Without the table nobody has a limit.
        let s = lab.start(&lab.config("", mode, ADMIN));
        s.client().create("again");
        s.term();
    }
}

#[test]
fn a_user_that_everybody_is_does_not_get_one_persons_limit() {
    let lab = Lab::new();
    let config = lab.config("", THREE, ADMIN);
    let text = std::fs::read_to_string(&config).unwrap();
    let export = "require_reserved_port = false\n";
    assert!(text.contains(export));
    let squash = format!("{export}all_squash = true\nanon_uid = 1500\nanon_gid = 1500\n");
    std::fs::write(&config, text.replace(export, &squash)).unwrap();
    let s = lab.start(&config);
    let mut c = s.client();
    for n in 0..5 {
        c.create(&format!("f{n}"));
    }
    told(
        &lab,
        &[
            "leave out user 1500:",
            "sudo nerofs quota set tank --user 1500",
        ],
    );
    says(&lab, "quota set tank --user 1500 --files 5", 0, &["Done"]);
    assert_eq!(c.make("more", false).0, DQUOT);
    s.term();
    let s = lab.start(&config);
    told(&lab, &["nearly at the limit: user 1500 (100 %)"]);
    says(&lab, "quota show tank --user 1500", 0, &["5 5"]);
    assert!(!lab.nerofs("status").1.contains("leave out"));
    s.term();
}
