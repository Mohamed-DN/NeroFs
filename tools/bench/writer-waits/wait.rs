// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Measuring build only, never merged: every stage that lasts long is kept with its thread and time.

use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

struct Long {
    from_us: u64,
    us: u64,
    thread: String,
    name: &'static str,
}

static START: OnceLock<Instant> = OnceLock::new();
static LEAST_US: AtomicU64 = AtomicU64::new(u64::MAX);
static LONG: Mutex<Vec<Long>> = Mutex::new(Vec::new());

/// One stage; it ends when dropped.
#[derive(Debug)]
pub struct Stage(&'static str, Instant);

/// Begins the stage `name`.
#[must_use]
pub fn stage(name: &'static str) -> Stage {
    Stage(name, Instant::now())
}

impl Drop for Stage {
    fn drop(&mut self) {
        let us = u64::try_from(self.1.elapsed().as_micros()).unwrap_or(u64::MAX);
        if us < LEAST_US.load(Ordering::Relaxed) {
            return;
        }
        let Some(start) = START.get() else { return };
        let from = self.1.saturating_duration_since(*start).as_micros();
        let thread = std::thread::current();
        let thread = format!("{}-{:?}", thread.name().unwrap_or("bench"), thread.id());
        if let Ok(mut long) = LONG.lock() {
            long.push(Long {
                from_us: u64::try_from(from).unwrap_or(u64::MAX),
                us,
                thread,
                name: self.0,
            });
        }
    }
}

/// Keeps the stages from now on that last at least `least_us`.
pub fn start(least_us: u64) {
    let _ = START.set(Instant::now());
    LEAST_US.store(least_us, Ordering::Relaxed);
}

/// What was kept, one line each: start, duration, thread, stage.
#[must_use]
pub fn lines() -> Vec<String> {
    LEAST_US.store(u64::MAX, Ordering::Relaxed);
    LONG.lock().map_or_else(
        |_| Vec::new(),
        |long| {
            long.iter()
                .map(|l| format!("WAIT,{},{},{},{}", l.from_us, l.us, l.thread, l.name))
                .collect()
        },
    )
}
