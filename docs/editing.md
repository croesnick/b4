# Changing a vault

`b4 apply` is the one command that changes a vault. This document describes
what it changes, how it changes it, and why the result can be trusted. The
format itself is in [format/](format/README.md); the rules there for writers
(01 §7.5, 02 §1.3, §2.5, 04 §5.9, §6.3, §6.4, 05 §3.3 "Writer") are the ones
followed here.

## What can change

| Change | Records touched |
|---|---|
| category and note of a booking | the booking |
| divide a booking into parts | the booking becomes a split master; one new record per part |
| create a category | one new category record |
| set the keyword rules of a category | the category |
| rename a category | the category and its subcategories, and every booking, payment, standing order, payee, payer and mandate that names one of them |
| rename onto an existing category | as above, merging the two: their rules are united and the renamed record is removed |
| delete a category | the category, only if nothing names it any more |

Nothing else can be expressed. In particular no booking can be created except
as a part of one that exists, and no amount can change except by dividing a
booking into parts that add up to it.

## The editing model

**Stored bytes, not a re-serialisation.** Each record is located field by
field with the same `Reader` that decodes it, following its record type's
layout up to the last field an edit needs (`edit::fields::locate`). An edit
replaces the bytes of one field and corrects the size of the chunk the field
is in (`fields::patch_one`). Every other byte of the record stays as Banking4
wrote it, including fields a newer program version appended and `b4` does not
know (real vaults carry such bytes: account records ten, booking records of the
Mac build two).

**New records are copies.** A part of a divided booking is its master's record
with the fields that make it a part replaced (id, update stamp, direction,
amount, category, note, split role, master id). A test reproduces the three
parts of the demo vault's split, which Banking4 wrote, byte for byte this way.
A new category is a copy of an ordinary category record with its name, rules,
description, budget, VAT rate, icon and colour replaced.

**Files are replaced as Banking4 replaces them** (01 §7.5): the old chain is
released, the new contents go into free clusters (appended ones when there are
too few, with a new allocation table page where one is due), the directory
entry is switched to the new chain, and `modified_at` is set
(`vault::Vault::rewrite`).

**Ids and stamps** follow 02 §5.1: a new record's id is the current stamp or
one above the highest id in the vault, whichever is larger; a changed record
gets the current time as its update stamp. Renaming a category does not touch
the stamps of the records that name it.

## The proof

`edit::verify` checks the rewritten image against the vault it came from, and
nothing is written unless every check holds. It does not trust the code that
made the image.

1. **Bytes** (`Rewrite::check_against`). The images differ only in
   `modified_at`, the switched slot fields, the table entries of released,
   allocated and added clusters, and the contents of allocated and added
   clusters. Every allocated cluster was free or released before. The image
   grew by whole clusters, and appended clusters nobody uses are zero. Nothing
   is decrypted for this check, so the entries `b4` never reads are proved
   unchanged without being read.
2. **Files.** The new image opens, unlocks and loads like any vault, with the
   same kinds of warnings as the old one, and each replaced file decrypts to
   exactly the planned contents.
3. **Meaning.** The loaded vault equals the old one with the planned changes
   applied: every booking, payment, standing order, payee, payer, mandate and
   category is compared field by field, the ones that should not change
   included; every other list must be unchanged as a whole. Parts must be
   grouped the way Banking4 groups splits (04 §6.4) and add up to their master.

Around the write (`--in-place`): Banking4 must not be running, the file must
still hold exactly the bytes that were read, the old file is copied to the
backup first, the new one is written to a temporary file in the same directory
and renamed over the vault, and the vault must read back as written.

## How it was verified

- **Unit and integration tests.** Field layouts agree with the record decoders
  on every record of the demo vault; patching any field changes that field and
  nothing else as the decoder sees it; change sets are applied and proved; the
  proof rejects a wrong expectation, a changed byte outside the rewrite and a
  changed header; the container grows across an allocation table page; the
  command refuses what it cannot do safely (`tests/apply.rs`).
- **Exhaustive tests within bounds.** Patching keeps the chunk structure intact
  for every record of two chunks with payloads up to 4 bytes, every span and
  every replacement up to 4 bytes; the byte scan finds exactly the changes
  outside the allowed ranges for every 6-byte difference pattern and every
  pair of ranges; every text length from 0 to 2000 bytes and the lengths
  around the switch to the long form read back.
- **Model checking** with [Kani](https://model-checking.github.io/kani/)
  (`cargo kani --lib`; the harnesses are under `#[cfg(kani)]` in
  `src/edit/proofs.rs` and `src/vault/write.rs`): every decimal reads back bit
  for bit; the byte scan is correct for all pairs of 8-byte images and any two
  ranges; and, within their stated bounds, length prefixes, `patch_one` (the
  chunk structure stays intact), the choice of clusters for a new chain (only
  free ones, never a table page) and its linking in the allocation table
  (in order, to an end mark, no other entry touched).
- **Real vault.** `--self-test` on a real vault (11,737 records, Mac build):
  every record located with no disagreement, and all three probe changes
  proved.
- **Banking4 itself.** A vault written with `b4 apply` (a split, a rename, a
  merge, a new category with a rule) opens in Banking4 for Mac 9.4.2, shows
  every change, and keeps them through Banking4's own save. (The demo vault
  does not open in Banking4: its bank access entries hold decoy text on
  purpose. Deleting those entries, the way Banking4 deletes a file, gives a
  vault Banking4 opens.)

## Limits

- Bookings in the legacy single-chunk layout (04 §5.2) are not divided, and a
  record that ends before a field to be edited is refused.
- Renaming a category is refused while invoices or signature folder items,
  which `b4` does not decode, are present.
- The proof is relative to `b4`'s reader. Where the reader and Banking4 could
  disagree, the editing model keeps every byte it does not need to change as
  Banking4 wrote it.
