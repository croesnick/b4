//! The proof that a rewritten vault is the old one plus exactly the planned
//! changes, and nothing else.
//!
//! The check does not trust the writer. It reads the new image with the
//! same reader that reads every vault, and compares at three levels:
//!
//! 1. **Bytes.** The images differ only in the places the rewrite names
//!    (`modified_at`, switched slots, table entries and contents of the
//!    clusters it released or used), and every cluster it used was free
//!    ([`Rewrite::check_against`]).
//! 2. **Files.** The new image opens, unlocks and loads like any vault,
//!    with the same kinds of warnings as the old one, and each replaced
//!    file decrypts to exactly the planned contents.
//! 3. **Meaning.** The loaded vault equals the old one with the
//!    [`Expectation`] applied: every booking, payment, standing order,
//!    payee, payer, mandate and category is compared field by field, the
//!    ones that should not change included; every other list must be
//!    unchanged as a whole.

use std::collections::BTreeSet;

use super::plan::{renamed, Expectation, Plan};
use crate::load::{self, InAccount, Snapshot};
use crate::model::masterdata::parse_category_rules;
use crate::model::payments::{Booking, SplitRole};
use crate::vault::{find_entry, Rewrite, Vault};

/// What did not match. Messages name ids, files and fields, never values.
#[derive(Debug, thiserror::Error)]
#[error("the rewritten vault failed the check: {0}")]
pub struct VerifyError(pub String);

fn fail<T>(message: impl Into<String>) -> Result<T, VerifyError> {
    Err(VerifyError(message.into()))
}

/// Check `rewrite`, made from `old_vault` for `plan`, and return the new
/// vault as loaded.
pub fn verify(
    old_vault: &Vault,
    old: &Snapshot,
    plan: &Plan,
    rewrite: &Rewrite,
) -> Result<Snapshot, VerifyError> {
    // 1. Bytes.
    if let Err(offset) = rewrite.check_against(old_vault.image()) {
        return fail(format!("byte {offset} changed outside the planned places"));
    }

    // 2. Files.
    let mut vault = Vault::from_bytes(rewrite.image.clone())
        .or_else(|e| fail(format!("it does not open: {e}")))?;
    vault
        .unlock_like(old_vault)
        .or_else(|e| fail(format!("it does not unlock: {e}")))?;
    let new = load::load(&vault).or_else(|e| fail(format!("it does not load: {e}")))?;
    if warning_kinds(&old.warnings) != warning_kinds(&new.warnings) {
        return fail("loading it gives other kinds of warnings than loading the old one");
    }
    for (key, entry, contents) in &plan.files {
        let listing = match key.account {
            None => vault.root().to_vec(),
            Some(oid) => {
                let dir = find_entry(vault.root(), &format!("Acct{oid}"))
                    .ok_or_else(|| VerifyError(format!("directory Acct{oid} is gone")))?;
                vault
                    .read_dir(dir)
                    .or_else(|e| fail(format!("Acct{oid}: {e}")))?
            }
        };
        let found = find_entry(&listing, key.name)
            .ok_or_else(|| VerifyError(format!("{} is gone", key.name)))?;
        if found.flags() != entry.flags() {
            return fail(format!("{} changed its flags", key.name));
        }
        if vault.read_file(found).ok().as_ref() != Some(contents) {
            return fail(format!("{} does not hold the planned contents", key.name));
        }
    }

    // 3. Meaning.
    let expect = &plan.expect;
    compare_bookings(old, &new, expect)?;
    let rename = |category: &Option<String>| renamed_all(category, expect);
    let mut want = old.payments.clone();
    want.iter_mut()
        .for_each(|p| p.record.base.category = rename(&p.record.base.category));
    same("payments", &want, &new.payments)?;
    let mut want = old.standing_orders.clone();
    want.iter_mut()
        .for_each(|o| o.record.base.category = rename(&o.record.base.category));
    same("standing orders", &want, &new.standing_orders)?;
    let mut want = old.payees.clone();
    want.iter_mut()
        .for_each(|p| p.category = rename(&p.category));
    same("payees", &want, &new.payees)?;
    let mut want = old.payers.clone();
    want.iter_mut()
        .for_each(|p| p.category = rename(&p.category));
    same("payers", &want, &new.payers)?;
    let mut want = old.mandates.clone();
    want.iter_mut()
        .for_each(|m| m.record.category = rename(&m.record.category));
    same("mandates", &want, &new.mandates)?;
    compare_categories(old, &new, expect)?;

    let rest = |s: &Snapshot| Snapshot {
        bookings: Vec::new(),
        payments: Vec::new(),
        standing_orders: Vec::new(),
        payees: Vec::new(),
        payers: Vec::new(),
        mandates: Vec::new(),
        categories: Vec::new(),
        warnings: Vec::new(),
        notes: Vec::new(),
        ..s.clone()
    };
    if rest(old) != rest(&new) {
        return fail(
            "a list the plan does not touch changed (accounts, rates, securities or the like)",
        );
    }
    Ok(new)
}

/// The warnings with their numbers taken out: a new part copies its
/// master's layout, so counts in warnings may grow, but no new kind of
/// warning may appear.
fn warning_kinds(warnings: &[String]) -> BTreeSet<String> {
    warnings
        .iter()
        .map(|w| w.chars().filter(|c| !c.is_ascii_digit()).collect())
        .collect()
}

fn same<T: PartialEq>(what: &str, want: &[T], got: &[T]) -> Result<(), VerifyError> {
    if want.len() != got.len() {
        return fail(format!(
            "{what}: {} expected, {} found",
            want.len(),
            got.len()
        ));
    }
    match want.iter().zip(got).position(|(w, g)| w != g) {
        Some(i) => fail(format!("{what}: entry {i} differs from what was planned")),
        None => Ok(()),
    }
}

fn renamed_all(category: &Option<String>, expect: &Expectation) -> Option<String> {
    let mut category = category.clone();
    for (from, to) in &expect.renames {
        if let Some(new) = category.as_deref().and_then(|c| renamed(c, from, to)) {
            category = Some(new);
        }
    }
    category
}

type Key = (i32, i32);

fn key(b: &InAccount<Booking>) -> Key {
    (b.account_id, b.record.base.record.oid)
}

fn compare_bookings(
    old: &Snapshot,
    new: &Snapshot,
    expect: &Expectation,
) -> Result<(), VerifyError> {
    let grouped: BTreeSet<Key> = expect
        .bookings
        .iter()
        .filter(|(_, e)| e.master)
        .map(|(k, _)| *k)
        .chain(expect.parts.iter().map(|p| (p.account, p.oid)))
        .collect();
    let mut want = Vec::with_capacity(old.bookings.len() + expect.parts.len());
    for booking in &old.bookings {
        let mut b = booking.clone();
        b.record.base.category = renamed_all(&b.record.base.category, expect);
        if let Some(e) = expect.bookings.get(&key(booking)) {
            b.record.base.record.update_stamp = expect.now;
            if let Some(category) = &e.category {
                b.record.base.category = category.clone();
            }
            if let Some(notes) = &e.notes {
                b.record.notes = notes.clone();
            }
            if e.master {
                b.record.split = SplitRole::SPLIT_MASTER;
                b.record.batch_oid = b.record.base.record.oid;
            }
        }
        want.push(b);
    }
    for part in &expect.parts {
        let master = want
            .iter()
            .find(|b| key(b) == (part.account, part.master))
            .ok_or_else(|| VerifyError(format!("the master of part {} is missing", part.oid)))?;
        let mut b = master.clone();
        b.record.base.record.oid = part.oid;
        b.record.base.amount = part.amount.abs();
        b.record.base.debit_flag = part.amount.is_sign_negative();
        b.record.base.category = part.category.clone();
        b.record.notes = part.notes.clone();
        b.record.split = SplitRole::SPLIT_SLAVE;
        b.record.batch_oid = part.master;
        want.push(b);
    }
    let mut got = new.bookings.clone();
    // Where a booking stands within its group is derived from the sort of
    // the whole account (04 §6.4): 0 for the master and for the first part.
    // It is checked on its own below.
    for b in want.iter_mut().chain(got.iter_mut()) {
        if grouped.contains(&key(b)) {
            b.record.batch_index = 0;
        }
    }
    want.sort_by_key(key);
    got.sort_by_key(key);
    same("bookings", &want, &got)?;

    for (k, e) in expect.bookings.iter().filter(|(_, e)| e.master) {
        let parts: Vec<_> = new
            .bookings
            .iter()
            .filter(|b| {
                b.account_id == k.0
                    && b.record.batch_oid == k.1
                    && b.record.split == SplitRole::SPLIT_SLAVE
            })
            .collect();
        let master = new
            .bookings
            .iter()
            .find(|b| key(b) == *k)
            .ok_or_else(|| VerifyError("a master is missing".into()))?;
        let planned = expect
            .parts
            .iter()
            .filter(|p| (p.account, p.master) == *k)
            .count();
        let indices: BTreeSet<u32> = parts.iter().map(|p| p.record.batch_index).collect();
        let sum: rust_decimal::Decimal = parts.iter().map(|p| p.record.signed_amount()).sum();
        if !e.master
            || master.record.ungrouped_by_banking4
            || parts.len() != planned
            || parts.iter().any(|p| p.record.ungrouped_by_banking4)
            || indices != (0..planned as u32).collect()
            || sum != master.record.signed_amount()
        {
            return fail(format!(
                "the split of booking {}/{} is not grouped as Banking4 groups splits",
                k.0, k.1
            ));
        }
    }
    Ok(())
}

fn compare_categories(
    old: &Snapshot,
    new: &Snapshot,
    expect: &Expectation,
) -> Result<(), VerifyError> {
    let mut want = Vec::new();
    for category in &old.categories {
        let oid = category.record.base.oid;
        match expect.categories.get(&oid) {
            None => want.push(category.clone()),
            Some(None) => {}
            Some(Some((name, rules))) => {
                let mut c = category.clone();
                c.record.full_name = Some(name.clone());
                c.record.stored_full_name = Some(name.clone());
                c.record.rules = rules.clone();
                c.record.parsed_rules =
                    parse_category_rules(rules.as_deref(), c.record.layout_version);
                c.record.base.update_stamp = expect.now;
                want.push(c);
            }
        }
    }
    let old_oids: BTreeSet<i32> = old.categories.iter().map(|c| c.record.base.oid).collect();
    let mut got = Vec::new();
    for category in &new.categories {
        let oid = category.record.base.oid;
        if old_oids.contains(&oid) {
            got.push(category.clone());
            continue;
        }
        // A new category: what it was given, and the defaults of a new one.
        let Some(Some((name, rules))) = expect.categories.get(&oid) else {
            return fail(format!("category {oid} appeared without being planned"));
        };
        let r = &category.record;
        let fresh = r.full_name.as_deref() == Some(name)
            && r.rules == *rules
            && r.base.update_stamp == expect.now
            && r.description.is_none()
            && r.budget_amount.is_zero()
            && r.vat_percent.is_zero()
            && r.color_name.is_none()
            && r.special_category.raw() == 0
            && !category.hidden_by_banking4;
        if !fresh {
            return fail(format!("new category {oid} is not as planned"));
        }
    }
    let created = expect
        .categories
        .iter()
        .filter(|(oid, v)| v.is_some() && !old_oids.contains(oid))
        .count();
    if new.categories.len() != got.len() + created {
        return fail("a planned new category is missing");
    }
    want.sort_by_key(|c| c.record.base.oid);
    got.sort_by_key(|c| c.record.base.oid);
    same("categories", &want, &got)
}
