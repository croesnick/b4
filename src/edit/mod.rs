//! Changing a vault: categories of bookings, notes, splits, the category
//! catalogue and its rules.
//!
//! The path from a [`ChangeSet`] to a new vault has three steps, each in its
//! own module:
//!
//! 1. [`plan`]: the new contents of every file the changes touch. Records are
//!    edited on their stored bytes, field by field ([`fields`]); a new record
//!    is a copy of one Banking4 wrote.
//! 2. [`Vault::rewrite`](crate::vault::Vault::rewrite): a new container image
//!    with those files replaced, the way Banking4 replaces a file.
//! 3. [`verify`]: the proof that the new image is the old one plus exactly
//!    the planned changes. Nothing is written anywhere unless it holds.
//!
//! The vault a change starts from is never modified; `b4 apply` writes the
//! checked image to a new file, or replaces the vault with it after keeping
//! a copy.

pub mod changes;
pub mod fields;
pub mod plan;
pub mod selftest;
pub mod verify;

pub use changes::ChangeSet;
pub use plan::{plan, Report};
pub use verify::verify;

#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod tests;
