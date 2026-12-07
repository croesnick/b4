//! `b4 apply --self-test`: run the whole write path on a vault in memory,
//! without writing anything, and report counts only.
//!
//! It answers before the first real change whether every record of this
//! vault can be edited and proved: the vault may have been written by
//! another program version than the one the format documents describe.
//!
//! 1. Every record of every file `b4 apply` edits is located field by field,
//!    and the located values must equal what the record decoders read.
//! 2. Three change sets are planned, rewritten and verified: every booking
//!    gets its own category and note again (so every booking record is
//!    patched), the first category that is not special is renamed with all
//!    its references, and one ordinary booking is divided into two parts.

use rust_decimal::Decimal;
use serde::Serialize;

use super::changes::{BookingChange, CategoryChange, ChangeSet, Part};
use super::fields::{self, Layout};
use super::{plan, verify};
use crate::load::Snapshot;
use crate::model::base::Record;
use crate::model::masterdata::{normalise_category, Category, Payee};
use crate::model::payments::{Booking, Payment, StandingOrder};
use crate::vault::{find_entry, Entry, Replacement, Vault};
use crate::wire::{records, Reader};

/// The result: counts and outcomes, never a value from the vault.
#[derive(Debug, Default, Serialize)]
pub struct SelfTest {
    pub records_located: usize,
    pub records_disagreeing: usize,
    pub records_not_locatable: usize,
    pub every_booking_patched: Outcome,
    pub category_renamed: Outcome,
    pub booking_split: Outcome,
}

/// How one planned change set fared.
#[derive(Debug, Default, Serialize)]
pub struct Outcome {
    pub planned: bool,
    pub proved: bool,
    pub files_rewritten: usize,
    /// Why it was not planned or not proved; names ids and files, no values.
    pub problem: Option<String>,
}

pub fn run(vault: &Vault, snapshot: &Snapshot, now: i32) -> SelfTest {
    let mut test = SelfTest::default();
    locate_everything(vault, &mut test);
    test.every_booking_patched = attempt(vault, snapshot, now, &every_booking(snapshot));
    test.category_renamed = attempt(vault, snapshot, now, &rename_one(snapshot));
    test.booking_split = attempt(vault, snapshot, now, &split_one(snapshot));
    test
}

fn attempt(vault: &Vault, snapshot: &Snapshot, now: i32, changes: &ChangeSet) -> Outcome {
    let plan = match plan::plan(vault, snapshot, changes, now) {
        Ok(plan) => plan,
        Err(e) => {
            return Outcome {
                problem: Some(e.to_string()),
                ..Outcome::default()
            }
        }
    };
    let replacements: Vec<_> = plan
        .files
        .iter()
        .map(|(_, entry, contents)| Replacement { entry, contents })
        .collect();
    let rewrite = match vault.rewrite(&replacements, now) {
        Ok(rewrite) => rewrite,
        Err(e) => {
            return Outcome {
                planned: true,
                problem: Some(e.to_string()),
                ..Outcome::default()
            }
        }
    };
    match verify::verify(vault, snapshot, &plan, &rewrite) {
        Ok(_) => Outcome {
            planned: true,
            proved: true,
            files_rewritten: plan.files.len(),
            problem: None,
        },
        Err(e) => Outcome {
            planned: true,
            problem: Some(e.to_string()),
            files_rewritten: plan.files.len(),
            ..Outcome::default()
        },
    }
}

/// Every booking that is not part of a split or batch gets its own note
/// again: patches every such record (its note and update stamp).
fn every_booking(snapshot: &Snapshot) -> ChangeSet {
    let bookings = snapshot
        .bookings
        .iter()
        .filter(|b| b.record.split.raw() == 0 && !b.record.base.legacy)
        .map(|b| BookingChange {
            account: b.account_id,
            id: b.record.base.record.oid,
            category: None,
            notes: Some(b.record.notes.clone()),
            split: None,
        })
        .collect();
    ChangeSet {
        categories: Vec::new(),
        bookings,
    }
}

fn rename_one(snapshot: &Snapshot) -> ChangeSet {
    let name = snapshot
        .categories
        .iter()
        .filter(|c| c.special.raw() == 0 && !c.hidden_by_banking4)
        .filter_map(|c| c.record.full_name.clone())
        .find(|n| !n.contains(':'));
    let categories = name
        .map(|from| {
            vec![CategoryChange::Rename {
                to: format!("{from} b4-Selbsttest"),
                from,
            }]
        })
        .unwrap_or_default();
    ChangeSet {
        categories,
        bookings: Vec::new(),
    }
}

fn split_one(snapshot: &Snapshot) -> ChangeSet {
    let booking = snapshot.bookings.iter().find(|b| {
        let r = &b.record;
        r.split.raw() == 0
            && r.batch_oid == 0
            && !r.base.legacy
            && r.vat_amount.is_zero()
            && r.base.amount >= Decimal::new(2, 2)
    });
    let bookings = booking
        .map(|b| {
            let total = b.record.signed_amount();
            let half = (total / Decimal::TWO).round_dp(2);
            let part = |amount| Part {
                amount,
                category: b.record.base.category.clone(),
                notes: None,
            };
            vec![BookingChange {
                account: b.account_id,
                id: b.record.base.record.oid,
                category: None,
                notes: None,
                split: Some(vec![part(half), part(total - half)]),
            }]
        })
        .unwrap_or_default();
    ChangeSet {
        categories: Vec::new(),
        bookings,
    }
}

/// Step 1 for every file `b4 apply` edits.
fn locate_everything(vault: &Vault, test: &mut SelfTest) {
    let mut check = |listing: &[Entry], name: &str, layout: Layout| {
        let Some(entry) = find_entry(listing, name) else {
            return;
        };
        let Ok(bytes) = vault.read_file(entry) else {
            test.records_not_locatable += 1;
            return;
        };
        for record in records(&bytes) {
            let Ok(record) = record else {
                test.records_not_locatable += 1;
                break;
            };
            match agrees(record.body, name, layout) {
                Some(true) => test.records_located += 1,
                Some(false) => test.records_disagreeing += 1,
                None => test.records_not_locatable += 1,
            }
        }
    };
    let root = vault.root().to_vec();
    check(&root, "Categories", fields::CATEGORY);
    check(&root, "Payees", fields::PAYEE);
    check(&root, "Payers", fields::PAYER);
    check(&root, "Mandates", fields::MANDATE);
    for dir in root
        .iter()
        .filter(|e| e.is_dir() && e.name().starts_with("Acct"))
    {
        let Ok(listing) = vault.read_dir(dir) else {
            continue;
        };
        check(&listing, "Stmt", fields::BOOKING);
        check(&listing, "StmtMasterEntries", fields::BOOKING);
        check(&listing, "Paymts", fields::PAYMENT);
        check(&listing, "Stos", fields::PAYMENT);
    }
}

/// Whether the located fields of one record hold what its decoder reads;
/// `None` if either cannot read it.
fn agrees(body: &[u8], name: &str, layout: Layout) -> Option<bool> {
    let spans = fields::locate(body, layout).ok()?;
    let text = |i: usize| {
        spans
            .get(i)
            .copied()
            .flatten()
            .and_then(|s| fields::string_at(body, s))
    };
    let category = |i: usize| normalise_category(text(i).as_deref());
    let decoded = |r: &mut Reader<'_>| -> Option<bool> {
        Some(match name {
            "Stmt" | "StmtMasterEntries" => {
                let b = Booking::decode(r).ok()?;
                let oid = spans
                    .first()
                    .copied()
                    .flatten()
                    .map(|s| fields::i32_at(body, s));
                // The note is only compared where the record has one: a
                // legacy record may end before it.
                let notes_ok = spans
                    .get(fields::payment::NOTES)
                    .copied()
                    .flatten()
                    .is_none()
                    || text(fields::payment::NOTES) == b.notes;
                oid == Some(b.base.record.oid)
                    && category(fields::payment::CATEGORY) == b.base.category
                    && notes_ok
            }
            "Paymts" => {
                category(fields::payment::CATEGORY) == Payment::decode(r).ok()?.base.category
            }
            "Stos" => {
                category(fields::payment::CATEGORY) == StandingOrder::decode(r).ok()?.base.category
            }
            "Categories" => {
                let c = Category::decode(r).ok()?;
                text(fields::category::FULL_NAME) == c.stored_full_name
                    && text(fields::category::RULES) == c.rules
            }
            "Payees" => category(fields::PAYEE_CATEGORY) == Payee::decode(r).ok()?.category,
            "Payers" => {
                category(fields::PAYER_CATEGORY)
                    == crate::model::masterdata::Payer::decode(r).ok()?.category
            }
            _ => {
                category(fields::MANDATE_CATEGORY)
                    == crate::model::masterdata::Mandate::decode(r).ok()?.category
            }
        })
    };
    decoded(&mut Reader::new(body).ok()?)
}
