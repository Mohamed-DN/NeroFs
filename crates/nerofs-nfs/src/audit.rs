// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Audit and protocol-error events with a rate limit (R-MB2-15, R-MB2-19).
//!
//! Mounts, denials and protocol errors can be produced at line rate by any peer in a trusted zone,
//! so each kind passes a token bucket (burst 20, 10 per second); each
//! logged event carries the number of events suppressed since the previous one (R-MB1-24).

use std::sync::Mutex;
use std::time::Instant;

/// Events allowed in a burst.
pub const LOG_BURST: u32 = 20;
/// Events per second once the burst is used.
pub const LOG_PER_SECOND: u32 = 10;

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
    suppressed: u64,
}

/// A token bucket for events that a peer can provoke.
#[derive(Debug)]
pub struct LogLimiter {
    state: Mutex<Bucket>,
}

impl Default for LogLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LogLimiter {
    /// A full bucket.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(Bucket {
                tokens: f64::from(LOG_BURST),
                last: Instant::now(),
                suppressed: 0,
            }),
        }
    }

    /// `Some(n)` when the event may be logged, `n` being the events suppressed since the last
    /// logged one; `None` when it is suppressed (and counted).
    pub fn allow(&self) -> Option<u64> {
        let mut b = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.last = now;
        b.tokens = (b.tokens + elapsed * f64::from(LOG_PER_SECOND)).min(f64::from(LOG_BURST));
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            let n = b.suppressed;
            b.suppressed = 0;
            Some(n)
        } else {
            b.suppressed = b.suppressed.saturating_add(1);
            None
        }
    }
}

/// Text of client-supplied bytes that is safe to log: lossy UTF-8, escaped, at most 64 chars.
/// White space and `=` are escaped too, so a name cannot add fields to a text log line.
#[must_use]
pub fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .take(64)
        .flat_map(|c| {
            let (debug, unicode) = if c == '=' || c.is_whitespace() {
                (None, Some(c.escape_unicode()))
            } else {
                (Some(c.escape_debug()), None)
            };
            debug
                .into_iter()
                .flatten()
                .chain(unicode.into_iter().flatten())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{LOG_BURST, LogLimiter, printable};

    #[test]
    fn a_burst_passes_then_events_are_counted() {
        let l = LogLimiter::new();
        for i in 0..LOG_BURST {
            assert_eq!(l.allow(), Some(0), "event {i}");
        }
        // The bucket is empty; a tight loop gets (almost) nothing more.
        let mut suppressed = 0;
        for _ in 0..50 {
            if l.allow().is_none() {
                suppressed += 1;
            }
        }
        assert!(suppressed >= 49, "{suppressed}");
    }

    #[test]
    fn printable_escapes_and_truncates() {
        assert_eq!(printable(b"a\nb\x00\xff"), "a\\u{a}b\\0\u{fffd}");
        assert_eq!(
            printable(b"x decision=allow"),
            "x\\u{20}decision\\u{3d}allow"
        );
        assert_eq!(printable(&[b'x'; 200]).len(), 64);
    }
}
