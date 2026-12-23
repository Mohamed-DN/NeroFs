// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

//! Merkle root of a metadata snapshot (`plan/phase-2/WP-2.5c.md` §5.4, `root_alg` 1).
//!
//! The root covers the **stored bytes** of every protected row, so sealed rows need no domain key
//! to be verified. `H` is BLAKE3-256, `‖` is concatenation and all integers are big-endian:
//!
//! ```text
//! leaf(ino)   = H("nerofs snap inode v1" ‖ ino(8) ‖ row*)
//! row         = key_len(4) ‖ key ‖ value_len(4) ‖ value
//! subroot(d)  = H("nerofs snap domain v1" ‖ d(16) ‖ (ino(8) ‖ leaf(32))* ‖ inode_count(8))
//! root        = H("nerofs snap root v1" ‖ snapshot_id(8) ‖ alloc_next(8) ‖ profile(1)
//!                 ‖ inode_count(8) ‖ row_count(8) ‖ domain_count(4)
//!                 ‖ (d(16) ‖ subroot(32))*)
//! ```
//!
//! - The rows of an inode are its `I` row, then its rows under the other prefixes, in the order of
//!   [`PROTECTED_PREFIXES`] and in ascending key order inside a prefix. The inode id of a row is
//!   the eight bytes after the prefix byte.
//! - The inodes of a domain and the domains of the root are in ascending id order. The
//!   `inode_count` of a subroot counts that domain, the one of the root the whole dataset;
//!   `row_count` counts all rows, `I` rows included.
//! - A row whose inode has no `I` row is [`ErrorKind::Corrupt`].
//!
//! The root detects damage. It does **not** prove authenticity against someone who can rewrite the
//! metadata engine: that needs a signature or an external anchor.
//!
//! The computation is one merge-join pass over eight paged cursors. Memory is bounded by the page
//! sizes plus one hash state per erase domain.

use std::collections::BTreeMap;
use std::ops::Bound;

use nerofs_core::crypto::UnkeyedHasher;
use nerofs_core::error::{Error, ErrorKind, Result};
use nerofs_core::id::{DomainId, InodeId};

use crate::engine::{Entry, ReadTxn};
use crate::schema::{PREFIX_INODE, PREFIX_MANIFEST, SemanticProfile, corrupt, parse_inode_key};
use crate::snapshot::{PROTECTED_PREFIXES, SnapshotDomainRoot, SnapshotRoot};

const LEAF_LABEL: &[u8] = b"nerofs snap inode v1";
const DOMAIN_LABEL: &[u8] = b"nerofs snap domain v1";
const ROOT_LABEL: &[u8] = b"nerofs snap root v1";

/// Rows read at a time from one prefix.
const PAGE_ROWS: usize = 64;
/// Rows read at a time from `M`, whose values may reach [`crate::engine::MAX_VALUE`].
const MANIFEST_PAGE_ROWS: usize = 1;

// The merge join below is driven by the first protected prefix.
const _: () = assert!(PROTECTED_PREFIXES[0] == PREFIX_INODE);

/// The snapshot fields that the root commits to besides the rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRootInput {
    /// Id of the snapshot.
    pub snapshot_id: u64,
    /// First inode id that was not yet allocated when the snapshot was created.
    pub alloc_next: u64,
    /// Semantic profile of the dataset when the snapshot was created.
    pub profile: SemanticProfile,
}

/// Result of [`compute_snapshot_root`].
#[derive(Debug, Clone)]
pub struct ComputedRoot {
    /// The dataset root and its counters.
    pub root: SnapshotRoot,
    /// The subroot of every erase domain that has at least one inode.
    pub domains: BTreeMap<DomainId, SnapshotDomainRoot>,
}

/// One stored row with the inode id parsed from its key.
struct Row {
    ino: InodeId,
    key: Vec<u8>,
    value: Vec<u8>,
}

/// The inode id in a protected key: the eight bytes after the prefix.
fn row_inode(key: &[u8]) -> Result<InodeId> {
    let id = key
        .get(1..)
        .and_then(|rest| rest.first_chunk::<8>())
        .ok_or_else(|| corrupt("protected key is shorter than 9 bytes"))?;
    InodeId::from_be_bytes(*id).ok_or_else(|| corrupt("protected key holds inode id 0"))
}

/// Paged forward cursor over all rows of one prefix.
struct RowCursor {
    prefix: u8,
    page_rows: usize,
    page: std::vec::IntoIter<Entry>,
    /// Last key of the current page: the next page starts after it.
    last: Option<Vec<u8>>,
    head: Option<Row>,
    done: bool,
}

impl RowCursor {
    fn new(prefix: u8) -> Self {
        Self {
            prefix,
            page_rows: if prefix == PREFIX_MANIFEST {
                MANIFEST_PAGE_ROWS
            } else {
                PAGE_ROWS
            },
            page: Vec::new().into_iter(),
            last: None,
            head: None,
            done: false,
        }
    }

    /// Reads the next page. Only an empty page ends the prefix: [`ReadTxn::range`] promises *up
    /// to* `limit` entries, so a short page is not proof of the end.
    fn load_page<R: ReadTxn>(&mut self, view: &R) -> Result<()> {
        let first = [self.prefix];
        let end = [self.prefix + 1];
        let start = match &self.last {
            Some(key) => Bound::Excluded(key.as_slice()),
            None => Bound::Included(first.as_slice()),
        };
        let page = view.range(start, Bound::Excluded(end.as_slice()), self.page_rows)?;
        let mut prev = self.last.as_deref();
        for (key, _) in &page {
            if key.first() != Some(&self.prefix) || prev.is_some_and(|p| p >= key.as_slice()) {
                return Err(corrupt("snapshot view returned rows out of order"));
            }
            prev = Some(key.as_slice());
        }
        match page.last() {
            Some((key, _)) => self.last = Some(key.clone()),
            None => self.done = true,
        }
        self.page = page.into_iter();
        Ok(())
    }

    /// Makes `head` the next unread row, or leaves it empty at the end of the prefix.
    fn fill<R: ReadTxn>(&mut self, view: &R) -> Result<()> {
        while self.head.is_none() && !self.done {
            match self.page.next() {
                Some((key, value)) => {
                    let ino = row_inode(&key)?;
                    self.head = Some(Row { ino, key, value });
                }
                None => self.load_page(view)?,
            }
        }
        Ok(())
    }

    fn next<R: ReadTxn>(&mut self, view: &R) -> Result<Option<Row>> {
        self.fill(view)?;
        Ok(self.head.take())
    }

    /// The next row if it belongs to `ino`; a row of a smaller id was not claimed by any `I` row.
    fn next_of<R: ReadTxn>(&mut self, view: &R, ino: InodeId) -> Result<Option<Row>> {
        self.fill(view)?;
        match &self.head {
            Some(row) if row.ino < ino => Err(orphan(self.prefix, row.ino)),
            Some(row) if row.ino == ino => Ok(self.head.take()),
            _ => Ok(None),
        }
    }
}

fn orphan(prefix: u8, ino: InodeId) -> Error {
    Error::new(
        ErrorKind::Corrupt,
        format!(
            "snapshot holds a '{}' row of inode {ino}, which has no inode row",
            char::from(prefix)
        ),
    )
}

fn increment(counter: &mut u64) -> Result<()> {
    *counter = counter
        .checked_add(1)
        .ok_or_else(|| corrupt("snapshot root counter overflows"))?;
    Ok(())
}

fn hash_field(hasher: &mut UnkeyedHasher, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| corrupt("snapshot row does not fit a 32-bit length"))?;
    hasher.update(&len.to_be_bytes());
    hasher.update(bytes);
    Ok(())
}

fn hash_row(hasher: &mut UnkeyedHasher, row: &Row) -> Result<()> {
    hash_field(hasher, &row.key)?;
    hash_field(hasher, &row.value)
}

/// Running subroot of one erase domain.
struct DomainState {
    hasher: UnkeyedHasher,
    inode_count: u64,
}

impl DomainState {
    fn new(id: DomainId) -> Self {
        let mut hasher = UnkeyedHasher::new();
        hasher.update(DOMAIN_LABEL);
        hasher.update(&id.to_bytes());
        Self {
            hasher,
            inode_count: 0,
        }
    }

    fn add(&mut self, ino: InodeId, leaf: &[u8; 32]) -> Result<()> {
        self.hasher.update(&ino.to_be_bytes());
        self.hasher.update(leaf);
        increment(&mut self.inode_count)
    }

    fn finish(mut self) -> SnapshotDomainRoot {
        self.hasher.update(&self.inode_count.to_be_bytes());
        SnapshotDomainRoot {
            inode_count: self.inode_count,
            subroot: self.hasher.finalize(),
        }
    }
}

/// Computes the Merkle root of the snapshot that `view` presents (definition: module docs).
///
/// `domain_of` returns the erase domain of an inode from its id and its raw stored `I` value,
/// which may be sealed.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] for a protected key that is shorter than 9 bytes or holds inode id 0, an
/// `I` key that is not exactly 9 bytes, a row whose inode has no `I` row, or rows that `view`
/// returns out of order; errors of `view` and `domain_of`.
pub fn compute_snapshot_root<R, F>(
    view: &R,
    input: &SnapshotRootInput,
    mut domain_of: F,
) -> Result<ComputedRoot>
where
    R: ReadTxn,
    F: FnMut(InodeId, &[u8]) -> Result<DomainId>,
{
    let [inode_prefix, other_prefixes @ ..] = PROTECTED_PREFIXES;
    let mut inodes = RowCursor::new(inode_prefix);
    let mut others = other_prefixes.map(RowCursor::new);
    let mut states: BTreeMap<DomainId, DomainState> = BTreeMap::new();
    let mut row_count = 0u64;

    while let Some(inode) = inodes.next(view)? {
        // Stricter than the cursor: exactly 9 bytes, so an id has one `I` row.
        let ino = parse_inode_key(&inode.key)?;
        let domain = domain_of(ino, &inode.value)?;
        increment(&mut row_count)?;
        let mut leaf = UnkeyedHasher::new();
        leaf.update(LEAF_LABEL);
        leaf.update(&ino.to_be_bytes());
        hash_row(&mut leaf, &inode)?;
        for cursor in &mut others {
            while let Some(row) = cursor.next_of(view, ino)? {
                increment(&mut row_count)?;
                hash_row(&mut leaf, &row)?;
            }
        }
        states
            .entry(domain)
            .or_insert_with(|| DomainState::new(domain))
            .add(ino, &leaf.finalize())?;
    }
    for cursor in &mut others {
        if let Some(row) = cursor.next(view)? {
            return Err(orphan(cursor.prefix, row.ino));
        }
    }

    let domains: BTreeMap<DomainId, SnapshotDomainRoot> = states
        .into_iter()
        .map(|(id, state)| (id, state.finish()))
        .collect();
    Ok(ComputedRoot {
        root: root_of_domains(input, row_count, &domains)?,
        domains,
    })
}

/// The root of a snapshot from the roots of its domains and its number of rows, the only number that
/// they do not give.
///
/// # Errors
///
/// [`ErrorKind::Corrupt`] if a counter overflows.
pub fn root_of_domains(
    input: &SnapshotRootInput,
    row_count: u64,
    domains: &BTreeMap<DomainId, SnapshotDomainRoot>,
) -> Result<SnapshotRoot> {
    let inode_count = domains
        .values()
        .try_fold(0u64, |sum, domain| sum.checked_add(domain.inode_count))
        .ok_or_else(|| corrupt("snapshot root counter overflows"))?;
    let domain_count = u32::try_from(domains.len())
        .map_err(|_| corrupt("snapshot holds too many erase domains"))?;
    let mut hasher = UnkeyedHasher::new();
    hasher.update(ROOT_LABEL);
    hasher.update(&input.snapshot_id.to_be_bytes());
    hasher.update(&input.alloc_next.to_be_bytes());
    hasher.update(&[input.profile.as_u8()]);
    hasher.update(&inode_count.to_be_bytes());
    hasher.update(&row_count.to_be_bytes());
    hasher.update(&domain_count.to_be_bytes());
    for (id, domain) in domains {
        hasher.update(&id.to_bytes());
        hasher.update(&domain.subroot);
    }
    Ok(SnapshotRoot {
        root: hasher.finalize(),
        inode_count,
        row_count,
        domain_count,
    })
}

#[cfg(test)]
mod tests {
    use nerofs_core::crypto::unkeyed_tag;

    use super::*;
    use crate::engine::{Commit, MetadataEngine, WriteTxn};
    use crate::mem::MemEngine;

    type Rows = BTreeMap<Vec<u8>, Vec<u8>>;

    const INPUT: SnapshotRootInput = SnapshotRootInput {
        snapshot_id: 7,
        alloc_next: 1000,
        profile: SemanticProfile::Posix,
    };

    fn key(prefix: u8, ino: u64, tail: &[u8]) -> Vec<u8> {
        let mut k = vec![prefix];
        k.extend_from_slice(&ino.to_be_bytes());
        k.extend_from_slice(tail);
        k
    }

    fn dom(b: u8) -> DomainId {
        DomainId::from_bytes([b; 16])
    }

    /// Test inode values carry their domain in the first byte.
    fn compute_with(rows: &Rows, input: &SnapshotRootInput) -> Result<ComputedRoot> {
        let engine = MemEngine::new();
        let mut txn = engine.write().unwrap();
        for (k, v) in rows {
            txn.put(k, v).unwrap();
        }
        txn.commit(Commit::Lazy).unwrap();
        compute_snapshot_root(&engine.read().unwrap(), input, |_, value| Ok(dom(value[0])))
    }

    fn compute(rows: &Rows) -> Result<ComputedRoot> {
        compute_with(rows, &INPUT)
    }

    fn assert_corrupt(rows: &Rows) {
        assert_eq!(compute(rows).unwrap_err().kind(), ErrorKind::Corrupt);
    }

    /// Two domains (inodes 1, 2, 9 in A = 0xA0, inode 5 in B = 0xB0), all prefixes in use, and
    /// rows of prefixes outside the snapshot.
    fn small() -> Rows {
        let mut r = Rows::new();
        r.insert(key(b'I', 1, b""), b"\xA0root".to_vec());
        r.insert(key(b'I', 2, b""), b"\xA0file".to_vec());
        r.insert(key(b'I', 5, b""), b"\xB0dir".to_vec());
        r.insert(key(b'I', 9, b""), b"\xA0last".to_vec());
        r.insert(key(b'D', 1, b"a"), b"da".to_vec());
        r.insert(key(b'D', 1, b"b"), b"db".to_vec());
        r.insert(key(b'R', 1, &[1; 8]), b"ra".to_vec());
        r.insert(key(b'C', 1, b"A"), b"ca".to_vec());
        r.insert(key(b'X', 2, b"user.x"), b"xv".to_vec());
        r.insert(key(b'A', 5, b""), b"acl".to_vec());
        r.insert(key(b'M', 2, b""), b"manifest".to_vec());
        r.insert(key(b'Z', 9, b""), Vec::new());
        r.insert(b"N".to_vec(), b"limit".to_vec());
        r.insert(key(b'S', 7, b""), b"record".to_vec());
        r
    }

    /// Straightforward recomputation with one-shot hashes over whole buffers.
    fn reference(rows: &Rows, input: &SnapshotRootInput) -> ([u8; 32], u64, u64) {
        let mut inode_count = 0u64;
        let mut row_count = 0u64;
        let mut domains: BTreeMap<[u8; 16], Vec<(u64, [u8; 32])>> = BTreeMap::new();
        for (k, v) in rows.iter().filter(|(k, _)| k[0] == b'I') {
            let ino = u64::from_be_bytes(k[1..9].try_into().unwrap());
            inode_count += 1;
            let mut buf = b"nerofs snap inode v1".to_vec();
            buf.extend_from_slice(&ino.to_be_bytes());
            for p in *b"IDRCXAMZ" {
                let start = key(p, ino, b"");
                for (rk, rv) in rows.iter().filter(|(rk, _)| rk.starts_with(&start)) {
                    row_count += 1;
                    buf.extend_from_slice(&u32::try_from(rk.len()).unwrap().to_be_bytes());
                    buf.extend_from_slice(rk);
                    buf.extend_from_slice(&u32::try_from(rv.len()).unwrap().to_be_bytes());
                    buf.extend_from_slice(rv);
                }
            }
            let leaf = *unkeyed_tag(&buf).as_bytes();
            domains.entry([v[0]; 16]).or_default().push((ino, leaf));
        }
        let mut buf = b"nerofs snap root v1".to_vec();
        buf.extend_from_slice(&input.snapshot_id.to_be_bytes());
        buf.extend_from_slice(&input.alloc_next.to_be_bytes());
        buf.push(input.profile.as_u8());
        buf.extend_from_slice(&inode_count.to_be_bytes());
        buf.extend_from_slice(&row_count.to_be_bytes());
        buf.extend_from_slice(&u32::try_from(domains.len()).unwrap().to_be_bytes());
        for (id, leaves) in &domains {
            let mut sub = b"nerofs snap domain v1".to_vec();
            sub.extend_from_slice(id);
            for (ino, leaf) in leaves {
                sub.extend_from_slice(&ino.to_be_bytes());
                sub.extend_from_slice(leaf);
            }
            sub.extend_from_slice(&u64::try_from(leaves.len()).unwrap().to_be_bytes());
            buf.extend_from_slice(id);
            buf.extend_from_slice(unkeyed_tag(&sub).as_bytes());
        }
        (*unkeyed_tag(&buf).as_bytes(), inode_count, row_count)
    }

    fn assert_matches_reference(rows: &Rows) {
        let got = compute(rows).unwrap();
        let (root, inode_count, row_count) = reference(rows, &INPUT);
        assert_eq!(got.root.root, root);
        assert_eq!(got.root.inode_count, inode_count);
        assert_eq!(got.root.row_count, row_count);
        assert_eq!(
            usize::try_from(got.root.domain_count).unwrap(),
            got.domains.len()
        );
        let per_domain: u64 = got.domains.values().map(|d| d.inode_count).sum();
        assert_eq!(per_domain, inode_count);
    }

    #[test]
    fn equals_reference_across_page_boundaries() {
        assert_matches_reference(&small());
        // Around one page, exactly two pages, and several pages with a remainder.
        for n in [63u64, 64, 65, 128, 333] {
            let mut rows = Rows::new();
            for ino in 1..=n {
                let domain = 0xA0 + u8::try_from(ino % 3).unwrap();
                rows.insert(key(b'I', ino, b""), vec![domain, 1, 2]);
                rows.insert(key(b'M', ino, b""), ino.to_be_bytes().to_vec());
                // Directory 1 alone spans the pages of `D` and `R`; inode `n` has many xattrs.
                rows.insert(key(b'D', 1, format!("f{ino:04}").as_bytes()), vec![3]);
                rows.insert(key(b'R', 1, &ino.to_be_bytes()), vec![4]);
                rows.insert(key(b'X', n, format!("x{ino:04}").as_bytes()), vec![5]);
                if ino % 7 == 0 {
                    rows.insert(key(b'Z', ino, b""), Vec::new());
                }
            }
            assert_matches_reference(&rows);
        }
    }

    #[test]
    fn empty_view_has_a_root() {
        let rows = Rows::new();
        assert_matches_reference(&rows);
        let got = compute(&rows).unwrap();
        assert_eq!(got.root.inode_count, 0);
        assert_eq!(got.root.row_count, 0);
        assert_eq!(got.root.domain_count, 0);
        assert!(got.domains.is_empty());
    }

    #[test]
    fn every_changed_byte_is_detected() {
        let rows = small();
        let base = compute(&rows).unwrap().root.root;
        for (k, v) in rows.iter().filter(|(k, _)| b"IDRCXAMZ".contains(&k[0])) {
            for i in 0..v.len() {
                let mut changed = rows.clone();
                changed.get_mut(k).unwrap()[i] ^= 1;
                assert_ne!(compute(&changed).unwrap().root.root, base);
            }
            for i in 0..k.len() {
                let mut changed = rows.clone();
                let value = changed.remove(k).unwrap();
                let mut new_key = k.clone();
                new_key[i] ^= 1;
                changed.insert(new_key, value);
                // A changed prefix or inode id may instead break the structure.
                match compute(&changed) {
                    Ok(got) => assert_ne!(got.root.root, base),
                    Err(e) => assert_eq!(e.kind(), ErrorKind::Corrupt),
                }
            }
        }
    }

    #[test]
    fn missing_moved_and_reframed_rows_change_the_root() {
        let rows = small();
        let base = compute(&rows).unwrap().root.root;
        for k in rows.keys().filter(|k| b"DRCXAMZ".contains(&k[0])) {
            let mut missing = rows.clone();
            let value = missing.remove(k).unwrap();
            assert_ne!(compute(&missing).unwrap().root.root, base);

            let from = u64::from_be_bytes(k[1..9].try_into().unwrap());
            for to in [1u64, 2, 5, 9].into_iter().filter(|&to| to != from) {
                let mut moved = missing.clone();
                moved.insert(key(k[0], to, &k[9..]), value.clone());
                assert_ne!(compute(&moved).unwrap().root.root, base);
            }
        }
        // An inode without other rows can vanish without breaking the structure.
        let mut lone = rows.clone();
        lone.insert(key(b'I', 11, b""), b"\xA0".to_vec());
        assert_ne!(compute(&lone).unwrap().root.root, base);

        // One byte moves from the value to the key: the lengths keep the two apart.
        let mut reframed = rows;
        reframed.remove(&key(b'D', 1, b"a")).unwrap();
        reframed.insert(key(b'D', 1, b"ad"), b"a".to_vec());
        assert_ne!(compute(&reframed).unwrap().root.root, base);
    }

    #[test]
    fn rows_outside_the_snapshot_do_not_count() {
        let mut rows = small();
        let base = compute(&rows).unwrap().root.root;
        rows.insert(b"N".to_vec(), b"other".to_vec());
        rows.remove(&key(b'S', 7, b"")).unwrap();
        assert_eq!(compute(&rows).unwrap().root.root, base);
    }

    #[test]
    fn input_fields_change_the_root() {
        let rows = small();
        let base = compute(&rows).unwrap().root.root;
        for input in [
            SnapshotRootInput {
                snapshot_id: 8,
                ..INPUT
            },
            SnapshotRootInput {
                alloc_next: 1001,
                ..INPUT
            },
            SnapshotRootInput {
                profile: SemanticProfile::Mixed,
                ..INPUT
            },
        ] {
            assert_ne!(compute_with(&rows, &input).unwrap().root.root, base);
        }
    }

    #[test]
    fn domains_are_independent() {
        let mut rows = small();
        let before = compute(&rows).unwrap();
        rows.insert(key(b'M', 2, b""), b"other manifest".to_vec());
        let after = compute(&rows).unwrap();
        assert_eq!(before.domains[&dom(0xA0)].inode_count, 3);
        assert_eq!(before.domains[&dom(0xB0)].inode_count, 1);
        assert_ne!(
            before.domains[&dom(0xA0)].subroot,
            after.domains[&dom(0xA0)].subroot
        );
        assert_eq!(
            before.domains[&dom(0xB0)].subroot,
            after.domains[&dom(0xB0)].subroot
        );
        assert_ne!(before.root.root, after.root.root);
    }

    #[test]
    fn orphan_rows_are_corrupt() {
        for p in *b"DRCXAMZ" {
            // Before, between and after the inodes 2 and 5.
            for ino in [1u64, 3, 9] {
                let mut rows = Rows::new();
                rows.insert(key(b'I', 2, b""), vec![0xA0]);
                rows.insert(key(b'I', 5, b""), vec![0xA0]);
                assert_matches_reference(&rows);
                rows.insert(key(p, ino, b"t"), b"v".to_vec());
                assert_corrupt(&rows);
            }
            // No inode at all.
            assert_corrupt(&Rows::from([(key(p, 1, b"t"), b"v".to_vec())]));
        }
    }

    #[test]
    fn malformed_keys_are_corrupt() {
        for p in *b"IDRCXAMZ" {
            let zero = key(p, 0, b"");
            let short = key(p, 1, b"")[..8].to_vec();
            for bad in [vec![p], short, zero] {
                let mut rows = small();
                rows.insert(bad, vec![0xA0]);
                assert_corrupt(&rows);
            }
        }
        // An `I` key with a tail would give one id two rows.
        let mut rows = small();
        rows.insert(key(b'I', 1, b"x"), vec![0xA0]);
        assert_corrupt(&rows);
    }

    #[test]
    fn domain_errors_are_passed_on() {
        let engine = MemEngine::new();
        let mut txn = engine.write().unwrap();
        txn.put(&key(b'I', 1, b""), b"sealed").unwrap();
        txn.commit(Commit::Lazy).unwrap();
        let err = compute_snapshot_root(&engine.read().unwrap(), &INPUT, |ino, value| {
            assert_eq!((ino, value), (InodeId::ROOT, b"sealed".as_slice()));
            Err(Error::new(ErrorKind::Unavailable, "no domain"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unavailable);
    }
}
