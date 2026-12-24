// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Planning half of the carve pass (`Q2-30`): folds every staged edit of a file into one picture
//! of the new version, then decides which ranges are written anew. Pure: the bytes are read,
//! sealed and stored by [`crate::data_object`].
//!
//! Each new byte is written once per pass, together with the rest of its [`Grain::align`] block.
//! What an edit leaves alone stays a slice of the old chunk, unless less than half of that chunk
//! is still used by the file: then the remainder is written anew as well, so that the chunk can be
//! collected. A file therefore refers to local chunks of at most about twice its own size.
//!
//! Only the new bytes were admitted when the edits were acknowledged. Whatever else is written is
//! optional and has to fit. In a nearly full tier it is also held in proportion to the new bytes, so
//! that it does not take the room of the writes to come, and old chunks are given up earlier: that
//! is what lets a collection free space.

use std::collections::{BTreeMap, BTreeSet};

use nerofs_core::id::{ChunkAddress, DomainId};
use nerofs_core::{Error, ErrorKind, Result};
use nerofs_storage::object::manifest::{ExtentKind, Manifest};

use crate::data_object::PendingEdit;

/// Smallest block written for an edit inside existing data.
const MIN_ALIGN: u64 = 64 << 10;
/// New data is cut at multiples of this, so it bounds the memory of one step and what a random
/// read has to fetch.
pub(crate) const MIN_WINDOW: u64 = 1 << 20;
/// Largest value of both.
const MAX_GRAIN: u64 = 16 << 20;
/// Windows grow with the data in the file, to keep its manifest near this many extents. Blocks do so
/// only once it has more.
const TARGET_EXTENTS_LOG2: u32 = 18;
/// Above this many extents, twice the target, blocks are also completed from chunks that have to be
/// fetched. Holes are never filled: that would store far more than was written.
pub(crate) const CROWDED: usize = 1 << (TARGET_EXTENTS_LOG2 + 1);

/// What a separately written piece takes besides its bytes, rounded up: envelope and pack index.
const PIECE_COST: u64 = 256;
/// Optional bytes per new byte in a nearly full tier. Three keep up with overwrites when chunks are
/// given up at three quarters.
const OPTIONAL_PER_NEW: u64 = 4;

/// How finely a file is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grain {
    /// Edits are widened to blocks of this size where the data around them can be had cheaply.
    pub(crate) align: u64,
    /// New chunks never cross a multiple of this.
    pub(crate) window: u64,
    /// See [`CROWDED`].
    pub(crate) fetch: bool,
}

impl Grain {
    /// For a file with `data` bytes that are not in holes.
    fn new(data: u64, pieces: usize) -> Self {
        let share = (data >> TARGET_EXTENTS_LOG2)
            .clamp(1, MAX_GRAIN)
            .next_power_of_two();
        let window = share.max(MIN_WINDOW);
        let many = pieces > 1 << TARGET_EXTENTS_LOG2;
        Self {
            align: if many {
                share.max(MIN_ALIGN)
            } else {
                MIN_ALIGN
            },
            window,
            fetch: pieces > CROWDED,
        }
    }
}

/// Where the bytes of a [`Piece`] come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source<'a> {
    /// Zeros.
    Hole,
    /// The extent with this index in the base manifest; always backed by a chunk.
    Base(usize),
    /// Bytes of an edit, exactly those of the piece.
    New(&'a [u8]),
}

/// A range of the new version of a file with one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Piece<'a> {
    pub(crate) start: u64,
    pub(crate) end: u64,
    pub(crate) source: Source<'a>,
}

/// A part of a [`Piece`] that is either written anew or kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Part<'a> {
    pub(crate) piece: Piece<'a>,
    pub(crate) rewrite: bool,
}

/// What the carve pass knows about the chunks behind a file.
pub(crate) trait Chunks {
    /// Plaintext length of a chunk that is in the local tier, `None` if it is not.
    fn local_len(&self, address: ChunkAddress) -> Option<u64>;

    /// Bytes the local tier can take beyond all that was promised to others.
    fn free(&self) -> u64;

    /// With less than this free, the local tier counts as nearly full.
    fn reserve(&self) -> u64;

    /// The chunks to give up for a collection. If there are any, nothing else that is optional is done.
    fn unwanted(&self) -> Option<&BTreeSet<ChunkAddress>> {
        None
    }
}

/// What it takes to store `len` bytes of old chunks in `pieces` new ones.
pub(crate) const fn cost_anew(len: u64, pieces: u64) -> u64 {
    len.saturating_add(pieces.saturating_mul(PIECE_COST))
}

/// Whether the rest of a chunk of `len` may be written anew at this cost.
pub(crate) const fn may_go(cost: u64, len: u64) -> bool {
    cost < len.saturating_add(PIECE_COST)
}

/// The new version of a file: contiguous parts covering `[0, size)`.
#[derive(Debug)]
pub(crate) struct Plan<'a> {
    pub(crate) domain: DomainId,
    pub(crate) grain: Grain,
    pub(crate) parts: Vec<Part<'a>>,
    /// What it stores beyond the new bytes.
    pub(crate) optional: u64,
}

fn overflow() -> Error {
    Error::new(ErrorKind::Corrupt, "file range overflows while carving")
}

fn sub(bytes: &[u8], from: u64, to: u64) -> Result<&[u8]> {
    let range = usize::try_from(from).ok().zip(usize::try_from(to).ok());
    range
        .and_then(|(from, to)| bytes.get(from..to))
        .ok_or_else(overflow)
}

impl<'a> Piece<'a> {
    /// The part `[start, end)` of this piece.
    pub(crate) fn cut(&self, start: u64, end: u64) -> Result<Self> {
        let source = match self.source {
            Source::New(b) => {
                let from = start.checked_sub(self.start).ok_or_else(overflow)?;
                let to = end.checked_sub(self.start).ok_or_else(overflow)?;
                Source::New(sub(b, from, to)?)
            }
            other => other,
        };
        Ok(Self { start, end, source })
    }
}

/// Edited ranges of a file: disjoint, later edits replace earlier ones. `None` is a punched hole.
#[derive(Default)]
struct Overlay<'a>(BTreeMap<u64, (u64, Option<&'a [u8]>)>);

impl<'a> Overlay<'a> {
    fn put(&mut self, start: u64, end: u64, data: Option<&'a [u8]>) -> Result<()> {
        self.clear(start, end)?;
        if start < end {
            self.0.insert(start, (end, data));
        }
        Ok(())
    }

    fn clear(&mut self, start: u64, end: u64) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        if let Some((&s, &(e, _))) = self.0.range(..start).next_back()
            && e > start
        {
            self.split(s, start)?;
        }
        if let Some((&s, &(e, _))) = self.0.range(..end).next_back()
            && e > end
        {
            self.split(s, end)?;
        }
        while let Some((&s, _)) = self.0.range(start..end).next() {
            self.0.remove(&s);
        }
        Ok(())
    }

    /// Splits the entry that starts at `start` in two at `at`, which lies inside it.
    fn split(&mut self, start: u64, at: u64) -> Result<()> {
        let (end, data) = self.0.remove(&start).ok_or_else(overflow)?;
        let (left, right) = match data {
            Some(b) => (
                Some(sub(b, 0, at - start)?),
                Some(sub(b, at - start, end - start)?),
            ),
            None => (None, None),
        };
        self.0.insert(start, (at, left));
        self.0.insert(at, (end, right));
        Ok(())
    }
}

/// Applies `edits` in order. Returns the domain and the pieces of the new version.
fn fold<'a>(base: &Manifest, edits: &'a [PendingEdit]) -> Result<(DomainId, Vec<Piece<'a>>)> {
    let mut domain = base.domain_id;
    let mut size = base.file_size;
    // The base shows through up to here where nothing was edited. Beyond it there are zeros, also
    // if the file shrank and grew again.
    let mut base_end = base.file_size;
    let mut overlay = Overlay::default();
    for edit in edits {
        match edit {
            PendingEdit::CreateEmpty { domain: new } => {
                domain = new.unwrap_or(domain);
                (size, base_end) = (0, 0);
                overlay = Overlay::default();
            }
            PendingEdit::Truncate { size: new } => {
                overlay.clear(*new, u64::MAX)?;
                base_end = base_end.min(*new);
                size = *new;
            }
            PendingEdit::PunchHole { offset, len } => {
                overlay.put(*offset, offset.saturating_add(*len).min(size), None)?;
            }
            PendingEdit::Write { offset, bytes } => {
                let end = offset
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(overflow)?;
                overlay.put(*offset, end, Some(bytes))?;
                if !bytes.is_empty() {
                    size = size.max(end);
                }
            }
        }
    }

    let mut pieces = Vec::with_capacity(base.extents.len() + 2 * overlay.0.len() + 1);
    let mut next_ext = 0usize;
    let mut cursor = 0u64;
    let mut show_base = |pieces: &mut Vec<Piece<'a>>, mut from: u64, to: u64| -> Result<()> {
        while from < to {
            let Some(ext) = base.extents.get(next_ext).filter(|_| from < base_end) else {
                pieces.push(Piece {
                    start: from,
                    end: to,
                    source: Source::Hole,
                });
                return Ok(());
            };
            let ext_end = ext.end().ok_or_else(overflow)?;
            if ext_end <= from {
                next_ext += 1;
                continue;
            }
            let end = ext_end.min(to).min(base_end);
            let source = match ext.chunk_ref() {
                Some(_) => Source::Base(next_ext),
                None => Source::Hole,
            };
            pieces.push(Piece {
                start: from,
                end,
                source,
            });
            from = end;
        }
        Ok(())
    };
    for (&start, &(end, data)) in &overlay.0 {
        show_base(&mut pieces, cursor, start)?;
        pieces.push(Piece {
            start,
            end,
            source: data.map_or(Source::Hole, Source::New),
        });
        cursor = end;
    }
    show_base(&mut pieces, cursor, size)?;
    Ok((domain, pieces))
}

/// Sorts `ranges` and joins those that touch.
fn join(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        match out.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => out.push((s, e)),
        }
    }
    out
}

/// Splits `pieces` at the borders of the joined `rewrite` ranges.
fn split_parts<'a>(pieces: &[Piece<'a>], rewrite: &[(u64, u64)]) -> Result<Vec<Part<'a>>> {
    let mut out = Vec::with_capacity(pieces.len() + 2 * rewrite.len());
    let mut ranges = rewrite.iter().copied().peekable();
    for p in pieces {
        let mut pos = p.start;
        while pos < p.end {
            while ranges.next_if(|r| r.1 <= pos).is_some() {}
            let (end, inside) = match ranges.peek() {
                Some(&(s, e)) if s <= pos => (e.min(p.end), true),
                Some(&(s, _)) => (s.min(p.end), false),
                None => (p.end, false),
            };
            out.push(Part {
                piece: p.cut(pos, end)?,
                rewrite: inside,
            });
            pos = end;
        }
    }
    Ok(out)
}

/// The ranges that edits touch, widened to blocks.
fn touched(
    pieces: &[Piece<'_>],
    grain: Grain,
    fillable: impl Fn(&Source<'_>) -> bool,
) -> Vec<(u64, u64)> {
    let align = grain.align;
    let mut out = Vec::new();
    for (i, p) in pieces.iter().enumerate() {
        if !matches!(p.source, Source::New(_)) {
            continue;
        }
        // Up to the block border, the next edit, or data that is not completed. The next edit does
        // its own side.
        let low = p.start - p.start % align;
        let mut left = p.start;
        for q in pieces.get(..i).unwrap_or_default().iter().rev() {
            if left <= low || !fillable(&q.source) {
                break;
            }
            left = q.start.max(low);
        }
        let high = p.end.checked_next_multiple_of(align).unwrap_or(u64::MAX);
        let mut right = p.end;
        for q in pieces.get(i + 1..).unwrap_or_default() {
            if right >= high || !fillable(&q.source) {
                break;
            }
            right = q.end.min(high);
        }
        out.push((left, right));
    }
    join(out)
}

/// Plans the new version of the file described by `base` after `edits`. Without any it only gives up
/// what is [`Chunks::unwanted`].
///
/// # Errors
///
/// `Corrupt` if a range overflows.
pub(crate) fn plan<'a>(
    base: &Manifest,
    edits: &'a [PendingEdit],
    chunks: &impl Chunks,
) -> Result<Plan<'a>> {
    let (domain, pieces) = fold(base, edits)?;
    let data = pieces
        .iter()
        .filter(|p| p.source != Source::Hole)
        .map(|p| p.end - p.start)
        .sum();
    let grain = Grain::new(data, pieces.len());
    let chunk_of = |ext: usize| {
        base.extents
            .get(ext)
            .and_then(|e| e.chunk_ref())
            .map(|c| c.address)
    };
    let new = pieces.iter().filter(|p| matches!(p.source, Source::New(_)));
    let (new, new_cost) = new.fold((0, 0), |(n, cost), p| {
        (n + p.end - p.start, cost + PIECE_COST)
    });
    let reserve = chunks.reserve();
    // The overhead of the new pieces was not admitted. The margin is for that of other files in the
    // same checkpoint.
    let unwanted = chunks.unwanted();
    let margin = if unwanted.is_some() { 0 } else { reserve / 8 };
    let mut free = chunks.free().saturating_sub(new_cost + margin);
    let nearly_full = free < reserve;
    // One window at least, or a chunk could be too large for ever.
    let slow = MIN_WINDOW + OPTIONAL_PER_NEW * new;
    let allowed = |free: u64| match unwanted {
        Some(_) => free,
        None => free.saturating_sub(reserve).max(free.min(slow)),
    };
    let mut rewrite = touched(&pieces, grain, |s| {
        unwanted.is_none()
            && matches!(s, Source::Base(ext) if grain.fetch
            || chunk_of(*ext).is_some_and(|a| chunks.local_len(a).is_some()))
    });
    let mut parts = split_parts(&pieces, &rewrite)?;
    let completed: u64 = parts
        .iter()
        .filter(|p| p.rewrite && matches!(p.piece.source, Source::Base(_)))
        .map(|p| p.piece.end - p.piece.start)
        .sum();
    if completed > allowed(free) {
        rewrite = touched(&pieces, grain, |_| false);
        parts = split_parts(&pieces, &rewrite)?;
    } else {
        free -= completed;
    }

    // Bytes that each base extent keeps, then the chunks of which a part is missing, now or since an
    // earlier pass, then all that is left of those chunks in this file.
    let mut kept = vec![0u64; base.extents.len()];
    for p in parts.iter().filter(|p| !p.rewrite) {
        if let Source::Base(ext) = p.piece.source
            && let Some(k) = kept.get_mut(ext)
        {
            *k += p.piece.end - p.piece.start;
        }
    }
    let cut: BTreeSet<ChunkAddress> = base
        .extents
        .iter()
        .zip(&kept)
        .filter(|(e, k)| matches!(e.kind, ExtentKind::Slice { .. }) || **k < u64::from(e.plain_len))
        .filter_map(|(e, _)| e.chunk_ref().map(|c| c.address))
        .collect();
    // Bytes left and what it takes to write them anew.
    let mut left: BTreeMap<ChunkAddress, (u64, u64)> = BTreeMap::new();
    for p in parts.iter().filter(|p| !p.rewrite) {
        if let Source::Base(ext) = p.piece.source
            && let Some(a) = chunk_of(ext).filter(|a| cut.contains(a))
        {
            let len = p.piece.end - p.piece.start;
            let (used, cost) = left.entry(a).or_default();
            *used += len;
            *cost += len + PIECE_COST;
        }
    }
    // The chunks to give up, those that gain most first.
    let mut old: Vec<(u64, u64, ChunkAddress)> = left
        .into_iter()
        .filter_map(|(a, (used, cost))| {
            let len = chunks.local_len(a)?;
            let few = match unwanted {
                Some(set) => set.contains(&a),
                None if nearly_full => used.saturating_mul(4) < len.saturating_mul(3),
                None => used.saturating_mul(2) < len,
            };
            (few && may_go(cost, len)).then(|| (len - used, cost, a))
        })
        .collect();
    old.sort_unstable_by(|x, y| y.cmp(x));
    let mut room = allowed(free);
    let old: BTreeSet<ChunkAddress> = old
        .into_iter()
        .filter(|(_, cost, _)| {
            let fits = *cost <= room;
            if fits {
                room -= cost;
            }
            fits
        })
        .map(|(_, _, a)| a)
        .collect();
    if !old.is_empty() {
        for p in parts.iter().filter(|p| !p.rewrite) {
            if let Source::Base(ext) = p.piece.source
                && chunk_of(ext).is_some_and(|a| old.contains(&a))
            {
                rewrite.push((p.piece.start, p.piece.end));
            }
        }
        parts = split_parts(&pieces, &join(rewrite))?;
    }
    let optional = parts
        .iter()
        .filter(|p| p.rewrite && matches!(p.piece.source, Source::Base(_)))
        .map(|p| p.piece.end - p.piece.start + PIECE_COST)
        .sum();
    Ok(Plan {
        domain,
        grain,
        parts,
        optional,
    })
}

#[cfg(test)]
mod tests {
    use nerofs_core::id::{Generation, InodeId, KeyEpoch, KeyedTag};
    use nerofs_core::rand::{Rng, SeededRng};
    use nerofs_storage::object::manifest::Extent;

    use super::*;

    /// Chunk length and free room. Chunks are local unless their address starts with an odd byte.
    struct Fake(u64, u64);

    fn fake(len: u64) -> Fake {
        Fake(len, u64::MAX)
    }

    impl Chunks for Fake {
        fn local_len(&self, address: ChunkAddress) -> Option<u64> {
            address
                .as_bytes()
                .first()
                .is_some_and(|b| b % 2 == 0)
                .then_some(self.0)
        }

        fn free(&self) -> u64 {
            self.1
        }

        fn reserve(&self) -> u64 {
            1 << 20
        }
    }

    fn address(i: u64) -> ChunkAddress {
        let mut a = [0u8; 32];
        a[..8].copy_from_slice(&i.to_le_bytes());
        ChunkAddress::from_bytes(a)
    }

    /// Extents of `len` bytes each; every `hole_every`th is a hole, the others are chunks.
    fn base(count: u64, len: u32, hole_every: u64) -> Manifest {
        let extents = (0..count)
            .map(|i| Extent {
                file_offset: i * u64::from(len),
                plain_len: len,
                kind: if i % hole_every == 1 {
                    ExtentKind::Hole
                } else {
                    ExtentKind::Chunk {
                        address: address(i),
                        tag: KeyedTag::from_bytes([0; 32]),
                        key_epoch: KeyEpoch::INITIAL,
                    }
                },
            })
            .collect();
        let domain = DomainId::from_bytes([0; 16]);
        Manifest::from_extents(InodeId::ROOT, Generation::INITIAL, domain, 0, extents).unwrap()
    }

    fn write(offset: u64, bytes: &[u8]) -> PendingEdit {
        PendingEdit::Write {
            offset,
            bytes: bytes.into(),
        }
    }

    fn rewritten(p: &Plan<'_>) -> Vec<(u64, u64)> {
        let parts = p.parts.iter().filter(|p| p.rewrite);
        join(parts.map(|p| (p.piece.start, p.piece.end)).collect())
    }

    /// The parts, applied to bytes, give what the edits give when applied one by one.
    #[test]
    fn plans_match_a_byte_array() {
        for seed in 0..400 {
            let mut rng = SeededRng::new(seed);
            let mut below = |n: u64| {
                let mut b = [0u8; 8];
                rng.fill_bytes(&mut b).unwrap();
                u64::from_le_bytes(b) % n
            };
            let len = [100, 3_000, 65_536, 200_000][below(4) as usize];
            let base = base(below(12), len, 3);
            let old = |ext: usize, at: u64| (ext as u64 * 7 + at) as u8 | 1;
            let mut want: Vec<u8> = (0..base.file_size)
                .map(|x| {
                    let ext = (x / u64::from(len)) as usize;
                    let hole = base.extents[ext].chunk_ref().is_none();
                    if hole { 0 } else { old(ext, x) }
                })
                .collect();
            let span = u64::from(len) * 12;
            let edits: Vec<PendingEdit> = (0..below(12))
                .map(|i| {
                    let (offset, n) = (below(span), below(u64::from(len) * 2));
                    match below(9) {
                        0 => {
                            want.resize(offset as usize, 0);
                            PendingEdit::Truncate { size: offset }
                        }
                        1 | 2 => {
                            let end = want.len().min((offset + n) as usize);
                            if let Some(hole) = want.get_mut(offset as usize..end) {
                                hole.fill(0);
                            }
                            PendingEdit::PunchHole { offset, len: n }
                        }
                        3 if i == 0 => {
                            want.clear();
                            PendingEdit::CreateEmpty { domain: None }
                        }
                        _ => {
                            let bytes = vec![100 + i as u8; n as usize];
                            let end = (offset + n) as usize;
                            if n > 0 && want.len() < end {
                                want.resize(end, 0);
                            }
                            if n > 0 {
                                want[offset as usize..end].copy_from_slice(&bytes);
                            }
                            write(offset, &bytes)
                        }
                    }
                })
                .collect();

            let plan = plan(&base, &edits, &fake(u64::from(len))).unwrap();
            let mut got: Vec<u8> = Vec::new();
            for part in &plan.parts {
                let p = part.piece;
                assert_eq!(p.start, got.len() as u64, "seed {seed}");
                assert!(p.start < p.end, "seed {seed}");
                match p.source {
                    Source::New(b) => {
                        assert!(part.rewrite, "seed {seed}");
                        got.extend_from_slice(b);
                    }
                    Source::Hole => got.resize(p.end as usize, 0),
                    Source::Base(ext) => {
                        let e = &base.extents[ext];
                        assert!(e.file_offset <= p.start && p.end <= e.end().unwrap());
                        got.extend((p.start..p.end).map(|x| old(ext, x)));
                    }
                }
                assert_eq!(got.len() as u64, p.end, "seed {seed}");
            }
            assert!(got == want, "seed {seed}");
        }
    }

    #[test]
    fn an_edit_is_widened_to_its_block_but_not_over_holes_or_remote_chunks() {
        // Chunk 0 is local, 1 is a hole, 2 and 4 are local, 3 is remote.
        let base = base(5, 1 << 20, 5);
        let mib = 1u64 << 20;
        let plan_of = |edits: &[PendingEdit]| {
            let p = plan(&base, edits, &fake(mib)).unwrap();
            rewritten(&p)
        };
        let block = 64u64 << 10;
        assert_eq!(plan_of(&[write(5, &[1])]), [(0, block)]);
        assert_eq!(plan_of(&[write(mib + 5, &[1])]), [(mib + 5, mib + 6)]);
        assert_eq!(
            plan_of(&[write(3 * mib + 5, &[1])]),
            [(3 * mib + 5, 3 * mib + 6)]
        );
        // Across the border of a local and a remote chunk.
        assert_eq!(
            plan_of(&[write(3 * mib - 5, &[1; 10])]),
            [(3 * mib - block, 3 * mib + 5)]
        );
        // What is left of a local chunk is written anew once it is less than half.
        let half = vec![1u8; 1 << 19];
        assert_eq!(
            plan_of(&[write(2 * mib, &half)]),
            [(2 * mib, 2 * mib + mib / 2)]
        );
        let more = vec![1u8; (1 << 19) + (64 << 10)];
        assert_eq!(plan_of(&[write(2 * mib, &more)]), [(2 * mib, 3 * mib)]);
        // A remote one is left alone: nothing is fetched for it.
        assert_eq!(
            plan_of(&[write(3 * mib, &more)]),
            [(3 * mib, 3 * mib + mib / 2 + block)]
        );
        // Nothing to write for a small hole.
        assert!(plan_of(&[PendingEdit::PunchHole { offset: 9, len: 9 }]).is_empty());
    }

    /// A reserve of 1 MiB, of which an eighth is margin.
    #[test]
    fn what_is_optional_has_to_fit() {
        let mib = 1u64 << 20;
        let base = base(4, 1 << 20, 5);
        let plan_of = |off: u64, len: u64, free: u64| {
            let edits = [write(off, &vec![1; len as usize])];
            let free = free + mib / 8 + PIECE_COST;
            rewritten(&plan(&base, &edits, &Fake(mib, free)).unwrap())
        };
        let block = 64u64 << 10;
        assert_eq!(plan_of(5, 1, block - 1), [(0, block)]);
        assert_eq!(plan_of(5, 1, block - 2), [(5, 6)]);
        // A chunk is given up at a half, or at three quarters in a nearly full tier.
        let (at, len) = (2 * mib, 6 * block);
        assert_eq!(plan_of(at, len, mib), [(at, at + len)]);
        let rest = mib - len + PIECE_COST;
        assert_eq!(plan_of(at, len, rest), [(at, at + mib)]);
        assert_eq!(plan_of(at, len, rest - 1), [(at, at + len)]);
    }

    /// Of all chunks that could go, a small edit takes along what fits its allowance, the ones that
    /// give back most first.
    #[test]
    fn a_small_edit_gives_up_little_in_a_nearly_full_tier() {
        let mib = 1u64 << 20;
        let mut base = base(8, 1 << 20, u64::MAX);
        // What is left of each chunk; the odd ones are remote.
        for (i, e) in base.extents.iter_mut().enumerate() {
            let used = if i == 4 { 400 << 10 } else { 700 << 10 };
            // The second extent is a hole.
            *e = e.slice(e.file_offset, e.file_offset + used).unwrap_or(*e);
        }
        let mut extents = Vec::new();
        for (i, e) in base.extents.iter().enumerate() {
            extents.push(*e);
            Manifest::push_hole_span(&mut extents, e.end().unwrap(), (i as u64 + 1) * mib);
        }
        let (ino, domain) = (InodeId::ROOT, base.domain_id);
        let base = Manifest::from_extents(ino, Generation::INITIAL, domain, 0, extents).unwrap();
        let edits = [PendingEdit::PunchHole {
            offset: mib - 1,
            len: 1,
        }];
        let p = plan(&base, &edits, &Fake(mib, mib)).unwrap();
        assert_eq!(rewritten(&p), [(4 * mib, 4 * mib + (400 << 10))]);
        let p = plan(&base, &edits, &fake(mib)).unwrap();
        assert_eq!(rewritten(&p), [(4 * mib, 4 * mib + (400 << 10))]);
    }

    /// Nothing is gained by writing many crumbs of a chunk one by one.
    #[test]
    fn a_shattered_chunk_is_kept() {
        let base = base(1, 1 << 20, 5);
        let punches: Vec<_> = (0..20_000)
            .map(|i| PendingEdit::PunchHole {
                offset: i * 50,
                len: 30,
            })
            .collect();
        let p = plan(&base, &punches, &fake(1 << 20)).unwrap();
        assert!(rewritten(&p).is_empty());
    }

    #[test]
    fn blocks_grow_only_in_files_of_many_pieces() {
        let grain = |data: u64, pieces: usize| {
            let g = Grain::new(data, pieces);
            (g.align, g.window)
        };
        let (kib, mib, gib) = (1u64 << 10, 1u64 << 20, 1u64 << 30);
        let many = (1 << TARGET_EXTENTS_LOG2) + 1;
        assert_eq!(grain(0, 0), (64 * kib, mib));
        assert_eq!(grain(1 << 40, 1), (64 * kib, 4 * mib));
        assert_eq!(grain(16 * gib, many), (64 * kib, mib));
        assert_eq!(grain(32 * gib, many), (128 * kib, mib));
        assert_eq!(grain(1 << 40, many), (4 * mib, 4 * mib));
        assert_eq!(grain(u64::MAX, many), (MAX_GRAIN, MAX_GRAIN));
    }

    /// In a crowded manifest, blocks are completed from remote chunks too; holes stay.
    #[test]
    fn a_crowded_manifest_is_consolidated_by_edits() {
        // Chunks 1, 3, 5... are remote. No holes.
        let base = base(CROWDED as u64, 4096, u64::MAX);
        let at = 100u64 << 20;
        let edits = [write(at + 5, &[1])];
        let p = plan(&base, &edits, &fake(4096)).unwrap();
        assert!(p.grain.fetch);
        assert_eq!(rewritten(&p), [(at, at + p.grain.align)]);
        let p = plan(&base, &[], &fake(4096)).unwrap();
        assert!(!p.grain.fetch && rewritten(&p).is_empty());
    }
}
