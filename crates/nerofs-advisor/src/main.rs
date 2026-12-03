// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! `nerofs-advisor`: probes a Linux machine, samples it under load, names the bottleneck and
//! recommends what to change. See the library crate docs and `crates/nerofs-advisor/README.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    nerofs_advisor::cli::main_with(std::env::args().skip(1))
}
