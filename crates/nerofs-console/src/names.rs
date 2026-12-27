// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! The names of the products as people read them. They stand only here: a new name is one change. What a machine reads
//! (services, folders, cookies, marks in files) has names of its own and does not follow these.

/// This product inside a longer text, for `concat!`.
macro_rules! files {
    () => {
        "NeroFS"
    };
}

/// The private network inside a longer text, for `concat!`.
macro_rules! network {
    () => {
        "NeroNet"
    };
}

/// The shared sign-in inside a longer text, for `concat!`. The configuration can give it another name, see
/// `pages::called`.
macro_rules! login {
    () => {
        "NeroID"
    };
}

pub(crate) use {files, login, network};

/// This product.
pub const FILES: &str = files!();
/// The private network.
pub const NETWORK: &str = network!();
/// The shared sign-in, unless the configuration names another one.
pub const LOGIN: &str = login!();

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// The texts between quotes in a source file, without comments and without its tests.
    fn texts(source: &str) -> Vec<String> {
        let source = source.split("#[cfg(test)]\nmod ").next().unwrap();
        let (mut all, mut chars) = (Vec::new(), source.chars().peekable());
        while let Some(c) = chars.next() {
            match c {
                '/' if chars.peek() == Some(&'/') => {
                    chars.by_ref().find(|c| *c == '\n');
                }
                // A quotation mark as a character: '"' or '\"'.
                '\'' => {
                    let mut ahead = chars.clone();
                    let first = ahead.next();
                    if first == Some('\\') {
                        ahead.next();
                    }
                    if ahead.next() == Some('\'') {
                        chars = ahead;
                    }
                }
                '"' => {
                    let mut text = String::new();
                    while let Some(c) = chars.next().filter(|c| *c != '"') {
                        text.push(c);
                        if c == '\\' {
                            text.extend(chars.next());
                        }
                    }
                    all.push(text);
                }
                _ => {}
            }
        }
        all
    }

    #[test]
    fn the_names_of_the_products_stand_in_one_place() {
        let names = [super::FILES, super::NETWORK, super::LOGIN];
        let mut read = 0;
        for file in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
            let path = file.unwrap().path();
            assert!(
                path.is_file(),
                "{}: this test does not look into directories",
                path.display()
            );
            if path.ends_with("names.rs") {
                continue;
            }
            for text in texts(&std::fs::read_to_string(&path).unwrap()) {
                read += 1;
                assert!(
                    !names.iter().any(|n| text.contains(n)),
                    "{}: take the name from names.rs in {text:?}",
                    path.display()
                );
            }
        }
        assert!(
            read > 1000,
            "{read} texts are too few: the test no longer reads the files"
        );
        assert_eq!(
            texts("a(\"x NeroFS\"); // \"no\"\n'\"' \"y\\\"z\""),
            ["x NeroFS", "y\\\"z"]
        );
    }
}
