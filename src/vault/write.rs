//! Writing a vault: new contents for some of its files, stored the way
//! Banking4 replaces a file (01 §7.5). The old chain is released, the new
//! contents go into free clusters (appended ones when there are too few), the
//! directory entry is switched to the new chain and the header's
//! `modified_at` is set (01 §3.4).
//!
//! The result is a new image; the vault it was made from is not touched.
//! [`Rewrite`] records every cluster and slot that changed, so that
//! [`Rewrite::check_against`] can prove, by comparing the two images byte
//! for byte, that nothing else did.

use std::collections::BTreeSet;
use std::ops::Range;

use super::crypto::ContentKey;
use super::dir::Entry;
use super::Vault;

/// Offset of `modified_at` in the header (01 §3.1).
const MODIFIED_AT: Range<usize> = 0xD4..0xD8;
/// Table entry of a free cluster (01 §6.1).
const FREE: [u8; 4] = [0, 0, 0, 0];
/// Table entry of the last cluster of a chain.
const END: [u8; 4] = [0xFF, 0, 0, 0];
/// Status byte of an entry that links to the next cluster.
const CHAINED: u8 = 0x01;
/// AES block size: encrypted contents are stored in whole blocks (01 §8.2).
const BLOCK: usize = 16;
/// Bytes of a directory slot the writer changes: `first_cluster` and `size`
/// (01 §7.1).
const SLOT_FIELDS: usize = 8;

/// New contents for one file of the vault.
pub struct Replacement<'a> {
    /// The file's entry, from a listing of this vault.
    pub entry: &'a Entry,
    /// The plaintext to store.
    pub contents: &'a [u8],
}

/// Why a rewrite was refused. Messages carry cluster numbers and counts
/// only.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum WriteError {
    /// The vault is locked: encrypted contents cannot be written.
    #[error("the vault is locked")]
    Locked,
    /// A directory was given where a file is replaced.
    #[error("only files can be replaced, not directories")]
    NotAFile,
    /// The same entry was given twice.
    #[error("the same file was given twice")]
    Twice,
    /// A chain to release is damaged. The reader checks every chain it
    /// reads, so this means the image changed under the writer.
    #[error("the chain starting at cluster {first} is damaged")]
    DamagedChain {
        /// The chain's first cluster.
        first: i32,
    },
    /// The contents do not fit the format's limits (01 §6.4).
    #[error("the vault would grow beyond the size the format allows")]
    TooLarge,
}

/// A rewritten image and what changed in it.
#[derive(Clone)]
pub struct Rewrite {
    /// The new container.
    pub image: Vec<u8>,
    /// Clusters whose chains were released.
    pub released: BTreeSet<u32>,
    /// Clusters that hold the new contents.
    pub allocated: BTreeSet<u32>,
    /// Allocation table pages that were added at the end.
    pub table_pages_added: BTreeSet<u32>,
    /// Offsets of the directory slots that were switched to a new chain.
    pub slots: BTreeSet<usize>,
    /// Number of clusters before the rewrite.
    pub old_cluster_count: u32,
    cluster_size: usize,
}

impl Vault {
    /// Replace the contents of the files in `replacements` and return the
    /// new image, with `now` (a stamp, 02 §5.1) as its `modified_at`.
    ///
    /// The entries must come from listings of this vault. Their encrypted
    /// flag is kept (01 §7.5): an encrypted file gets encrypted contents.
    pub fn rewrite(
        &self,
        replacements: &[Replacement<'_>],
        now: i32,
    ) -> Result<Rewrite, WriteError> {
        let mut seen = BTreeSet::new();
        for replacement in replacements {
            if replacement.entry.is_dir() {
                return Err(WriteError::NotAFile);
            }
            if !seen.insert(replacement.entry.slot_offset(self.clusters.cluster_size())) {
                return Err(WriteError::Twice);
            }
            if replacement.entry.is_encrypted() && self.key.is_none() {
                return Err(WriteError::Locked);
            }
        }
        let mut image = Image::new(self.clusters.bytes().to_vec(), self.clusters.cluster_size());
        let mut rewrite = Rewrite {
            image: Vec::new(),
            released: BTreeSet::new(),
            allocated: BTreeSet::new(),
            table_pages_added: BTreeSet::new(),
            slots: BTreeSet::new(),
            old_cluster_count: image.cluster_count(),
            cluster_size: image.cluster_size,
        };
        // Release first, so that the new contents can reuse the clusters.
        for replacement in replacements {
            let first = replacement.entry.first_cluster();
            rewrite.released.extend(image.release(first)?);
        }
        for replacement in replacements {
            let entry = replacement.entry;
            let key = if entry.is_encrypted() {
                self.key.as_ref()
            } else {
                None
            };
            let stored = stored_form(replacement.contents, key);
            let chain = image.store(&stored, &mut rewrite.table_pages_added)?;
            let size =
                i32::try_from(replacement.contents.len()).map_err(|_| WriteError::TooLarge)?;
            let first = i32::try_from(chain[0]).map_err(|_| WriteError::TooLarge)?;
            let slot = entry.slot_offset(image.cluster_size);
            image.bytes[slot..slot + 4].copy_from_slice(&first.to_le_bytes());
            image.bytes[slot + 4..slot + 8].copy_from_slice(&size.to_le_bytes());
            rewrite.slots.insert(slot);
            rewrite.allocated.extend(chain);
        }
        image.bytes[MODIFIED_AT].copy_from_slice(&now.to_le_bytes());
        rewrite.image = image.bytes;
        Ok(rewrite)
    }
}

/// Counts only: the image is vault content.
impl std::fmt::Debug for Rewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rewrite")
            .field("len", &self.image.len())
            .field("released", &self.released.len())
            .field("allocated", &self.allocated.len())
            .field("table_pages_added", &self.table_pages_added)
            .field("slots", &self.slots.len())
            .finish()
    }
}

/// The entry only: the contents are vault content.
impl std::fmt::Debug for Replacement<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replacement")
            .field("entry", &self.entry.name())
            .field("len", &self.contents.len())
            .finish()
    }
}

impl Rewrite {
    /// Prove that the new image differs from `old` only where this rewrite
    /// says it does: `modified_at`, the switched slot fields, the table
    /// entries of released, allocated and added clusters (and the link of
    /// the table page before an added one), and the contents of allocated
    /// and added clusters. Also that every allocated cluster was free or
    /// released before, and that the image only grew by whole clusters.
    ///
    /// Returns the first offset that breaks the rule.
    pub fn check_against(&self, old: &[u8]) -> Result<(), usize> {
        let cs = self.cluster_size;
        let epp = (cs / 4) as u32;
        let new = &self.image;
        if new.len() < old.len() || new.len() % cs != 0 {
            return Err(old.len().min(new.len()));
        }
        let old_image = Image::new(old.to_vec(), cs);
        for &cluster in &self.allocated {
            let was_free = cluster >= self.old_cluster_count
                || old_image.entry(cluster) == FREE
                || self.released.contains(&cluster);
            if !was_free || cluster % epp == 0 {
                return Err(old_image.cluster_offset(cluster.min(self.old_cluster_count)));
            }
        }
        let mut allowed: Vec<Range<usize>> = vec![MODIFIED_AT];
        for &slot in &self.slots {
            allowed.push(slot..slot + SLOT_FIELDS);
        }
        let changed_entries = self
            .released
            .iter()
            .chain(&self.allocated)
            .chain(&self.table_pages_added);
        for &cluster in changed_entries {
            let at = old_image.entry_offset(cluster);
            allowed.push(at..at + 4);
        }
        for &page in &self.table_pages_added {
            if page < self.old_cluster_count {
                return Err(old_image.cluster_offset(page));
            }
            let link = old_image.entry_offset(page - epp);
            allowed.push(link..link + 4);
        }
        for &cluster in self.allocated.iter().chain(&self.table_pages_added) {
            let at = old_image.cluster_offset(cluster);
            allowed.push(at..at + cs);
        }
        allowed.push(old.len()..new.len());
        if let Some(offset) = first_change_outside(old, new, allowed) {
            return Err(offset);
        }
        // Appended clusters that are neither allocated nor table pages must
        // be all zero: free clusters the writer did not need.
        for cluster in self.old_cluster_count..(new.len() / cs - 1) as u32 {
            if !self.allocated.contains(&cluster) && !self.table_pages_added.contains(&cluster) {
                let start = (cluster as usize + 1) * cs;
                if new[start..start + cs].iter().any(|&b| b != 0) {
                    return Err(start);
                }
            }
        }
        Ok(())
    }
}

/// The first offset below `old.len()` at which `old` and `new` differ and
/// that lies in none of the `allowed` ranges; `None` if there is none.
/// `new` must be at least as long as `old`.
pub(crate) fn first_change_outside(
    old: &[u8],
    new: &[u8],
    mut allowed: Vec<Range<usize>>,
) -> Option<usize> {
    allowed.sort_by_key(|range| range.start);
    let mut at = 0;
    for range in allowed
        .iter()
        .chain(std::iter::once(&(old.len()..old.len())))
    {
        if range.start > at {
            let end = range.start.min(old.len());
            if let Some(offset) = (at..end).find(|&i| old[i] != new[i]) {
                return Some(offset);
            }
        }
        at = at.max(range.end);
    }
    None
}

/// The bytes that are stored for `contents`: as they are, or zero-filled to
/// whole blocks and encrypted (01 §8.2).
fn stored_form(contents: &[u8], key: Option<&ContentKey>) -> Vec<u8> {
    let Some(key) = key else {
        return contents.to_vec();
    };
    let mut stored = contents.to_vec();
    stored.resize(contents.len().div_ceil(BLOCK) * BLOCK, 0);
    key.encrypt(&mut stored);
    stored
}

/// A container image being written: the cluster layout (01 §2) and the
/// allocation table (01 §6) over a byte buffer.
struct Image {
    bytes: Vec<u8>,
    cluster_size: usize,
}

impl Image {
    fn new(bytes: Vec<u8>, cluster_size: usize) -> Self {
        Self {
            bytes,
            cluster_size,
        }
    }

    fn entries_per_page(&self) -> u32 {
        (self.cluster_size / 4) as u32
    }

    fn cluster_count(&self) -> u32 {
        (self.bytes.len() / self.cluster_size).saturating_sub(1) as u32
    }

    fn cluster_offset(&self, n: u32) -> usize {
        (n as usize + 1) * self.cluster_size
    }

    fn is_table_page(&self, n: u32) -> bool {
        n % self.entries_per_page() == 0
    }

    /// Offset of the table entry of cluster `n` (01 §6.2).
    fn entry_offset(&self, n: u32) -> usize {
        let epp = self.entries_per_page();
        self.cluster_offset(n / epp * epp) + (n % epp) as usize * 4
    }

    fn entry(&self, n: u32) -> [u8; 4] {
        let at = self.entry_offset(n);
        self.bytes[at..at + 4].try_into().unwrap_or(FREE)
    }

    fn set_entry(&mut self, n: u32, value: [u8; 4]) {
        let at = self.entry_offset(n);
        self.bytes[at..at + 4].copy_from_slice(&value);
    }

    /// Mark the chain that starts at `first` free and return its clusters.
    /// A file without a chain (-1, 01 §7.5) releases nothing.
    fn release(&mut self, first: i32) -> Result<Vec<u32>, WriteError> {
        let damaged = WriteError::DamagedChain { first };
        if first < 0 {
            return Ok(Vec::new());
        }
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cluster = u32::try_from(first).map_err(|_| damaged.clone())?;
        loop {
            if cluster >= self.cluster_count()
                || self.is_table_page(cluster)
                || !seen.insert(cluster)
            {
                return Err(damaged);
            }
            chain.push(cluster);
            let entry = self.entry(cluster);
            match entry[0] {
                CHAINED => cluster = u32::from_le_bytes([entry[1], entry[2], entry[3], 0]),
                0xFF => break,
                _ => return Err(damaged),
            }
        }
        for &cluster in &chain {
            self.set_entry(cluster, FREE);
        }
        Ok(chain)
    }

    /// Store `stored` in a new chain of free clusters and return the chain.
    /// An empty file still gets one zero cluster, as Banking4 writes it
    /// (01 §7.5).
    fn store(
        &mut self,
        stored: &[u8],
        pages_added: &mut BTreeSet<u32>,
    ) -> Result<Vec<u32>, WriteError> {
        let needed = stored.len().div_ceil(self.cluster_size).max(1);
        let mut chain = self.free(needed);
        while chain.len() < needed {
            chain.push(self.append(pages_added)?);
        }
        for (i, &cluster) in chain.iter().enumerate() {
            let at = self.cluster_offset(cluster);
            let part = stored.get(i * self.cluster_size..).unwrap_or_default();
            let part = &part[..part.len().min(self.cluster_size)];
            self.bytes[at..at + self.cluster_size].fill(0);
            self.bytes[at..at + part.len()].copy_from_slice(part);
        }
        self.link(&chain);
        Ok(chain)
    }

    /// Up to `needed` free clusters, the lowest first: never cluster 0 and
    /// never an allocation table page.
    fn free(&self, needed: usize) -> Vec<u32> {
        (1..self.cluster_count())
            .filter(|&n| !self.is_table_page(n) && self.entry(n) == FREE)
            .take(needed)
            .collect()
    }

    /// Link `chain` in the allocation table: each cluster to the next one,
    /// the last one to the end mark (01 §6.1).
    fn link(&mut self, chain: &[u32]) {
        for (i, &cluster) in chain.iter().enumerate() {
            let entry = match chain.get(i + 1) {
                Some(&next) => {
                    let [a, b, c, _] = next.to_le_bytes();
                    [CHAINED, a, b, c]
                }
                None => END,
            };
            self.set_entry(cluster, entry);
        }
    }

    /// Add one free cluster at the end of the file and return its number.
    /// Where the next cluster is due to be an allocation table page, the
    /// page is added first and linked from the page before it (01 §6.2).
    fn append(&mut self, pages_added: &mut BTreeSet<u32>) -> Result<u32, WriteError> {
        let limit = super::MAX_VAULT_SIZE as usize;
        let mut n = self.cluster_count();
        if self.is_table_page(n) {
            self.grow(limit)?;
            let epp = self.entries_per_page();
            self.set_entry(n, END);
            let [a, b, c, _] = n.to_le_bytes();
            self.set_entry(n - epp, [CHAINED, a, b, c]);
            pages_added.insert(n);
            n += 1;
        }
        self.grow(limit)?;
        Ok(n)
    }

    fn grow(&mut self, limit: usize) -> Result<(), WriteError> {
        let len = self.bytes.len() + self.cluster_size;
        if len > limit || (len / self.cluster_size) as u64 > (1 << 24) {
            return Err(WriteError::TooLarge);
        }
        self.bytes.resize(len, 0);
        Ok(())
    }
}

/// Proofs, checked by `cargo kani`, for every value of the symbolic inputs.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The scan reports a change exactly when one lies outside every
    /// allowed range, and the first one: for any two 8-byte images and any
    /// two ranges.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn the_scan_finds_exactly_the_changes_outside() {
        let old: [u8; 8] = kani::any();
        let new: [u8; 8] = kani::any();
        let bound = |r: Range<usize>| r.start <= r.end && r.end <= 8;
        let a = kani::any_where(|&(s, e): &(usize, usize)| bound(s..e));
        let b = kani::any_where(|&(s, e): &(usize, usize)| bound(s..e));
        let allowed = vec![a.0..a.1, b.0..b.1];
        let found = first_change_outside(&old, &new, allowed.clone());
        let outside = |i: usize| old[i] != new[i] && !allowed.iter().any(|r| r.contains(&i));
        match found {
            Some(i) => {
                assert!(i < 8 && outside(i));
                let k: usize = kani::any_where(|&k| k < i);
                assert!(!outside(k));
            }
            None => {
                let k: usize = kani::any_where(|&k| k < 8);
                assert!(!outside(k));
            }
        }
    }

    /// A container of 16-byte clusters (4 table entries per page) with
    /// five clusters: table pages 0 and 4, clusters 1 to 3 in any state.
    /// The allocator is the same code for every cluster size.
    fn small_image() -> Image {
        const CS: usize = 16;
        let mut bytes = vec![0u8; 6 * CS];
        bytes[CS..CS + 4].copy_from_slice(&[CHAINED, 4, 0, 0]);
        bytes[5 * CS..5 * CS + 4].copy_from_slice(&END);
        let entries: [[u8; 4]; 3] = kani::any();
        for (i, entry) in entries.iter().enumerate() {
            bytes[CS + 4 * (i + 1)..CS + 4 * (i + 2)].copy_from_slice(entry);
        }
        Image::new(bytes, CS)
    }

    /// The clusters chosen for a new chain were free, are never cluster 0
    /// or a table page, come in increasing order, and are as many as asked
    /// for or all free ones there are: for any table entries.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn only_free_clusters_are_chosen() {
        let image = small_image();
        let needed: usize = kani::any_where(|&n| n <= 4);
        let chosen = image.free(needed);
        let free = (1..4).filter(|&n| image.entry(n) == FREE).count();
        assert!(chosen.len() == needed.min(free));
        for (i, &cluster) in chosen.iter().enumerate() {
            assert!(cluster != 0 && !image.is_table_page(cluster));
            assert!(image.entry(cluster) == FREE);
            if i > 0 {
                assert!(chosen[i - 1] < cluster);
            }
        }
    }

    /// Linking a chain of distinct clusters points each one at the next and
    /// the last at the end mark, and changes no other table entry.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn a_chain_is_linked_in_order() {
        let mut image = small_image();
        let before: Vec<[u8; 4]> = (0..5).map(|n| image.entry(n)).collect();
        let len: usize = kani::any_where(|&n| (1..=3).contains(&n));
        let picks: [u32; 3] = kani::any();
        let chain = &picks[..len];
        for (i, &c) in chain.iter().enumerate() {
            kani::assume((1..4).contains(&c));
            for &d in &chain[..i] {
                kani::assume(c != d);
            }
        }
        image.link(chain);
        for (i, &cluster) in chain.iter().enumerate() {
            let want = match chain.get(i + 1) {
                Some(&next) => [CHAINED, next as u8, 0, 0],
                None => END,
            };
            assert!(image.entry(cluster) == want);
        }
        let other: u32 = kani::any_where(|&n| n < 5);
        if !chain.contains(&other) {
            assert!(image.entry(other) == before[other as usize]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// For every pair of 6-byte images that differ in any set of places
    /// and every choice of up to two allowed ranges: a difference is
    /// reported exactly when one lies outside all ranges, and it is the
    /// first such one. Exhaustive: 64 patterns times 22 * 22 range pairs.
    #[test]
    fn the_scan_finds_exactly_the_changes_outside() {
        const N: usize = 6;
        let old = [0u8; N];
        // The empty range stands for "no second range".
        let mut ranges: Vec<Range<usize>> = Vec::new();
        ranges.push(0..0);
        for start in 0..N {
            for end in start..=N {
                ranges.push(start..end);
            }
        }
        for pattern in 0u32..(1 << N) {
            let new: Vec<u8> = (0..N).map(|i| u8::from(pattern >> i & 1 == 1)).collect();
            for a in &ranges {
                for b in &ranges {
                    let allowed = vec![a.clone(), b.clone()];
                    let want = (0..N)
                        .find(|&i| old[i] != new[i] && !allowed.iter().any(|r| r.contains(&i)));
                    assert_eq!(
                        first_change_outside(&old, &new, allowed),
                        want,
                        "{pattern:06b} {a:?} {b:?}"
                    );
                }
            }
        }
    }
}
