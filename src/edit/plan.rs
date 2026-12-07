//! From a [`ChangeSet`] to new contents for the vault's files.
//!
//! Every change is made on the stored bytes of the records it concerns, by
//! [`fields::patch`]: the fields it names get new values and everything else
//! stays as Banking4 wrote it. A new record (a part of a divided booking, a
//! new category) is a copy of one Banking4 wrote, with the fields that make
//! it new patched. What each change is meant to do is recorded in an
//! [`Expectation`], which [`verify`](super::verify) checks the rewritten
//! vault against.

use std::collections::{BTreeMap, BTreeSet};

use rust_decimal::Decimal;
use serde::Serialize;

use super::changes::{BookingChange, CategoryChange, ChangeSet, Part};
use super::fields::{self, encode, Layout, Span};
use crate::load::Snapshot;
use crate::model::masterdata::{canonical_rules_text, normalise_category, parse_category_rules};
use crate::model::payments::SplitRole;
use crate::vault::{find_entry, Entry, Vault};
use crate::wire::records;

/// Why a change set cannot be applied. Messages name ids and category
/// names from the change set, never other contents of the vault.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("{0}")]
    Refused(String),
    #[error("cannot read {file}: {reason}")]
    Unreadable { file: String, reason: String },
}

fn refuse<T>(message: impl Into<String>) -> Result<T, PlanError> {
    Err(PlanError::Refused(message.into()))
}

/// The files a change set rewrites, with what it is meant to do.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Each changed file: its entry in the vault and its new plaintext.
    pub files: Vec<(FileKey, Entry, Vec<u8>)>,
    pub expect: Expectation,
    pub report: Report,
}

/// Where a file is: in the root directory, or in the directory `Acct<oid>`
/// of an account.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey {
    pub account: Option<i32>,
    pub name: &'static str,
}

/// Counts of what was changed, for the report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub bookings_changed: usize,
    pub bookings_split: usize,
    pub parts_created: usize,
    pub categories_created: usize,
    pub categories_renamed: usize,
    pub categories_merged: usize,
    pub categories_deleted: usize,
    pub rules_set: usize,
    pub references_renamed: usize,
}

/// What the rewritten vault must hold, as differences from the old one.
#[derive(Debug, Clone, Default)]
pub struct Expectation {
    /// The update stamp of every changed and new record.
    pub now: i32,
    /// Category renames, in order, as they apply to every record that names
    /// a category.
    pub renames: Vec<(String, String)>,
    /// Per category oid: its full name and rules text afterwards, or `None`
    /// for a category that is gone. Categories not listed are unchanged.
    pub categories: BTreeMap<i32, Option<(String, Option<String>)>>,
    /// Per booking (account, oid): what changed.
    pub bookings: BTreeMap<(i32, i32), BookingExpect>,
    /// The parts that were created.
    pub parts: Vec<NewPart>,
}

/// The changes to one booking.
#[derive(Debug, Clone, Default)]
pub struct BookingExpect {
    pub category: Option<Option<String>>,
    pub notes: Option<Option<String>>,
    /// The booking became the master of a split.
    pub master: bool,
}

/// A part of a divided booking.
#[derive(Debug, Clone)]
pub struct NewPart {
    pub account: i32,
    pub master: i32,
    pub oid: i32,
    pub amount: Decimal,
    pub category: Option<String>,
    pub notes: Option<String>,
}

/// A collection file being edited: its records' bodies in file order.
struct EditFile {
    entry: Entry,
    layout: Layout,
    bodies: Vec<Vec<u8>>,
    /// Stray bytes after the last record (02 §1.2), kept as they were.
    tail: Vec<u8>,
    changed: bool,
}

impl EditFile {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for body in &self.bodies {
            out.extend_from_slice(&(body.len() as i32).to_le_bytes());
            out.extend_from_slice(body);
        }
        out.extend_from_slice(&self.tail);
        out
    }

    fn spans(&self, index: usize) -> Result<Vec<Option<Span>>, PlanError> {
        fields::locate(&self.bodies[index], self.layout).map_err(|e| {
            PlanError::Refused(format!("record {index} of {}: {e}", self.entry.name()))
        })
    }

    /// The category the record names, as Banking4 reads it.
    fn category(&self, index: usize, field: usize) -> Result<Option<String>, PlanError> {
        let spans = self.spans(index)?;
        Ok(match spans.get(field).copied().flatten() {
            Some(span) => {
                normalise_category(fields::string_at(&self.bodies[index], span).as_deref())
            }
            None => None,
        })
    }

    fn patch(&mut self, index: usize, edits: Vec<(usize, Vec<u8>)>) -> Result<(), PlanError> {
        let spans = self.spans(index)?;
        let mut located = Vec::with_capacity(edits.len());
        for (field, value) in edits {
            let span = fields::span(&spans, field).map_err(|e| {
                PlanError::Refused(format!("record {index} of {}: {e}", self.entry.name()))
            })?;
            located.push((span, value));
        }
        fields::patch(&mut self.bodies[index], located)
            .map_err(|e| PlanError::Refused(e.to_string()))?;
        self.changed = true;
        Ok(())
    }
}

/// Files that name a category, with the layout and the field it is in.
const ROOT_REFERENCES: [(&str, Layout, usize); 3] = [
    ("Payees", fields::PAYEE, fields::PAYEE_CATEGORY),
    ("Payers", fields::PAYER, fields::PAYER_CATEGORY),
    ("Mandates", fields::MANDATE, fields::MANDATE_CATEGORY),
];
const ACCOUNT_REFERENCES: [(&str, Layout, usize); 4] = [
    ("Stmt", fields::BOOKING, fields::payment::CATEGORY),
    (
        "StmtMasterEntries",
        fields::BOOKING,
        fields::payment::CATEGORY,
    ),
    ("Paymts", fields::PAYMENT, fields::payment::CATEGORY),
    ("Stos", fields::PAYMENT, fields::payment::CATEGORY),
];
/// Files that name categories but that b4 does not decode (05 §3.13 to
/// §3.15). A rename leaves them as they are, so they must be empty.
const UNEDITABLE_REFERENCES: [&str; 2] = ["Invoices", "AcctPayChecks"];

struct Planner<'v> {
    vault: &'v Vault,
    snapshot: &'v Snapshot,
    files: BTreeMap<FileKey, EditFile>,
    next_oid: i32,
    expect: Expectation,
    report: Report,
}

/// Work out the new contents of every file `changes` touches. `now` is the
/// current time as a stamp (02 §5.1).
pub fn plan(
    vault: &Vault,
    snapshot: &Snapshot,
    changes: &ChangeSet,
    now: i32,
) -> Result<Plan, PlanError> {
    let mut planner = Planner {
        vault,
        snapshot,
        files: BTreeMap::new(),
        next_oid: now.max(highest_oid(snapshot).saturating_add(1)),
        expect: Expectation {
            now,
            ..Expectation::default()
        },
        report: Report::default(),
    };
    for change in &changes.categories {
        planner.category_change(change)?;
    }
    let mut seen = BTreeSet::new();
    for change in &changes.bookings {
        if !seen.insert((change.account, change.id)) {
            return refuse(format!(
                "booking {}/{} is changed twice",
                change.account, change.id
            ));
        }
        planner.booking_change(change)?;
    }
    let files = planner
        .files
        .into_iter()
        .filter(|(_, file)| file.changed)
        .map(|(key, file)| {
            let bytes = file.bytes();
            (key, file.entry, bytes)
        })
        .collect();
    Ok(Plan {
        files,
        expect: planner.expect,
        report: planner.report,
    })
}

/// The highest object id in the vault: new ids are handed out above it, as
/// Banking4 does (02 §5.1).
fn highest_oid(s: &Snapshot) -> i32 {
    let ids = s
        .accounts
        .iter()
        .map(|a| a.base.oid)
        .chain(s.bookings.iter().map(|b| b.record.base.record.oid))
        .chain(s.payments.iter().map(|p| p.record.base.record.oid))
        .chain(s.standing_orders.iter().map(|o| o.record.base.record.oid))
        .chain(s.payees.iter().map(|p| p.base.oid))
        .chain(s.payers.iter().map(|p| p.base.oid))
        .chain(s.categories.iter().map(|c| c.record.base.oid))
        .chain(s.mandates.iter().map(|m| m.record.base.oid));
    ids.max().unwrap_or(0)
}

/// Whether `name` is a category name as Banking4 keeps it: reading it back
/// gives the same text (04 §5.7), and it has no line breaks.
fn tidy(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_control)
        && normalise_category(Some(name)).as_deref() == Some(name)
}

/// The levels of a category name, for comparing without regard to case as
/// Banking4 does (05 §4.1): each character on its own replaced by its simple
/// upper-case form, so that `ß` stays `ß` and the length never changes.
fn levels(name: &str) -> Vec<String> {
    let upper = |c: char| {
        let mut forms = c.to_uppercase();
        match (forms.next(), forms.next()) {
            (Some(one), None) => one,
            _ => c,
        }
    };
    name.split(':')
        .map(|level| level.chars().map(upper).collect())
        .collect()
}

/// `name` after renaming `from` to `to`: the category itself and its
/// subcategories. `None` if the rename does not concern `name`.
pub fn renamed(name: &str, from: &str, to: &str) -> Option<String> {
    let own = levels(name);
    let old = levels(from);
    if own.len() < old.len() || own[..old.len()] != old[..] {
        return None;
    }
    let rest: Vec<&str> = name.split(':').skip(old.len()).collect();
    Some(
        std::iter::once(to)
            .chain(rest)
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// A rules text in the form Banking4 writes it (05 §4.5).
fn canonical(text: Option<&str>, layout_version: i32) -> Option<String> {
    canonical_rules_text(&parse_category_rules(text, layout_version))
}

impl Planner<'_> {
    /// The file `name` of the root or of an account directory, loaded once.
    /// `None` if the vault has no such file.
    fn file(
        &mut self,
        account: Option<i32>,
        name: &'static str,
        layout: Layout,
    ) -> Result<Option<&mut EditFile>, PlanError> {
        let key = FileKey { account, name };
        if !self.files.contains_key(&key) {
            let unreadable = |reason: String| PlanError::Unreadable {
                file: name.to_owned(),
                reason,
            };
            let listing = match account {
                None => self.vault.root().to_vec(),
                Some(oid) => match find_entry(self.vault.root(), &format!("Acct{oid}")) {
                    Some(dir) => self
                        .vault
                        .read_dir(dir)
                        .map_err(|e| unreadable(e.to_string()))?,
                    None => return Ok(None),
                },
            };
            let Some(entry) = find_entry(&listing, name).cloned() else {
                return Ok(None);
            };
            let bytes = self
                .vault
                .read_file(&entry)
                .map_err(|e| unreadable(e.to_string()))?;
            let mut iter = records(&bytes);
            let mut bodies = Vec::new();
            for record in iter.by_ref() {
                bodies.push(record.map_err(|e| unreadable(e.to_string()))?.body.to_vec());
            }
            let tail = bytes[bytes.len() - iter.stray_bytes()..].to_vec();
            self.files.insert(
                key.clone(),
                EditFile {
                    entry,
                    layout,
                    bodies,
                    tail,
                    changed: false,
                },
            );
        }
        Ok(self.files.get_mut(&key))
    }

    fn account_ids(&self) -> Vec<i32> {
        let ids: BTreeSet<i32> = self
            .snapshot
            .accounts
            .iter()
            .map(|a| a.base.oid)
            .chain(self.snapshot.bookings.iter().map(|b| b.account_id))
            .chain(self.snapshot.payments.iter().map(|p| p.account_id))
            .chain(self.snapshot.standing_orders.iter().map(|o| o.account_id))
            .collect();
        ids.into_iter().collect()
    }

    // ------------------------------------------------------------ categories

    fn category_change(&mut self, change: &CategoryChange) -> Result<(), PlanError> {
        match change {
            CategoryChange::Create { name, rules } => self.create(name, rules.as_deref()),
            CategoryChange::SetRules { name, rules } => self.set_rules(name, rules.as_deref()),
            CategoryChange::Rename { from, to } => self.rename(from, to),
            CategoryChange::Delete { name } => self.delete(name),
        }
    }

    fn categories(&mut self) -> Result<&mut EditFile, PlanError> {
        match self.file(None, "Categories", fields::CATEGORY)? {
            Some(file) => Ok(file),
            None => refuse("the vault has no category file"),
        }
    }

    /// Index of the category record named `name` (ignoring case), if any.
    fn find_category(&mut self, name: &str) -> Result<Option<usize>, PlanError> {
        let wanted = levels(name);
        let file = self.categories()?;
        for index in 0..file.bodies.len() {
            if let Some(own) = file.category(index, fields::category::FULL_NAME)? {
                if levels(&own) == wanted {
                    return Ok(Some(index));
                }
            }
        }
        Ok(None)
    }

    fn category_fields(
        &mut self,
        index: usize,
    ) -> Result<(i32, i32, u8, Option<String>), PlanError> {
        let file = self.categories()?;
        let spans = file.spans(index)?;
        let body = &file.bodies[index];
        let get =
            |field| fields::span(&spans, field).map_err(|e| PlanError::Refused(e.to_string()));
        Ok((
            fields::i32_at(body, get(fields::category::OID)?),
            fields::i32_at(body, get(fields::category::LAYOUT_VERSION)?),
            fields::u8_at(body, get(fields::category::SPECIAL)?),
            fields::string_at(body, get(fields::category::RULES)?),
        ))
    }

    fn create(&mut self, name: &str, rules: Option<&str>) -> Result<(), PlanError> {
        if !tidy(name) {
            return refuse(format!("{name:?} is not a valid category name"));
        }
        if self.find_category(name)?.is_some() {
            return refuse(format!("category {name:?} exists already"));
        }
        // A copy of an ordinary category whose rules use `&` and whose
        // budget period is stored (05 §3.3, §4.5): every field that the new
        // one does not set itself is then one Banking4 wrote.
        let count = self.categories()?.bodies.len();
        let mut template = None;
        for index in 0..count {
            let (_, version, special, _) = self.category_fields(index)?;
            if special == 0 && version >= 6 {
                template = Some((index, version));
                break;
            }
        }
        let Some((template, version)) = template else {
            return refuse("the vault has no ordinary category to model a new one on");
        };
        let oid = self.take_oid();
        let now = self.expect.now;
        let rules = canonical(rules, version);
        let file = self.categories()?;
        file.bodies.push(file.bodies[template].clone());
        let index = file.bodies.len() - 1;
        use fields::category as c;
        file.patch(
            index,
            vec![
                (c::OID, encode::i32(oid)),
                (c::UPDATE_STAMP, encode::i32(now)),
                (c::FULL_NAME, encode::string(Some(name))),
                (c::DESCRIPTION, encode::string(None)),
                (c::RULES, encode::string(rules.as_deref())),
                (c::BUDGET_AMOUNT, encode::decimal(Decimal::ZERO)),
                (c::VAT_PERCENT, encode::decimal(Decimal::ZERO)),
                (c::ICON_NAME, encode::string(None)),
                (c::COLOR_NAME, encode::string(None)),
            ],
        )?;
        self.expect
            .categories
            .insert(oid, Some((name.to_owned(), rules)));
        self.report.categories_created += 1;
        Ok(())
    }

    fn set_rules(&mut self, name: &str, rules: Option<&str>) -> Result<(), PlanError> {
        let Some(index) = self.find_category(name)? else {
            return refuse(format!("there is no category {name:?}"));
        };
        let (oid, version, _, _) = self.category_fields(index)?;
        if version < 4 {
            return refuse(format!(
                "category {name:?} is stored in a layout too old for rules with '&'"
            ));
        }
        let rules = canonical(rules, version);
        let now = self.expect.now;
        let file = self.categories()?;
        let stored = file
            .category(index, fields::category::FULL_NAME)?
            .unwrap_or_default();
        file.patch(
            index,
            vec![
                (fields::category::RULES, encode::string(rules.as_deref())),
                (fields::category::UPDATE_STAMP, encode::i32(now)),
            ],
        )?;
        self.expect.categories.insert(oid, Some((stored, rules)));
        self.report.rules_set += 1;
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), PlanError> {
        if !tidy(from) || !tidy(to) {
            return refuse(format!(
                "cannot rename {from:?} to {to:?}: not a valid category name"
            ));
        }
        if levels(from) == levels(to) {
            return refuse(format!("renaming {from:?} to {to:?} changes nothing"));
        }
        // The catalogue: every record of `from` and below gets its new name;
        // where that name exists already, the record is merged into it.
        let count = self.categories()?.bodies.len();
        let mut names = Vec::with_capacity(count);
        for index in 0..count {
            names.push(
                self.categories()?
                    .category(index, fields::category::FULL_NAME)?,
            );
        }
        let moving: Vec<(usize, String)> = names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| Some((i, renamed(name.as_deref()?, from, to)?)))
            .collect();
        if moving.is_empty() {
            return refuse(format!("there is no category {from:?}"));
        }
        let now = self.expect.now;
        let mut removed = Vec::new();
        for (index, new_name) in &moving {
            let (oid, version, special, rules) = self.category_fields(*index)?;
            if special != 0 {
                return refuse(format!(
                    "{:?} is a special category and keeps its name",
                    names[*index].as_deref().unwrap_or_default()
                ));
            }
            let target = names.iter().enumerate().position(|(i, name)| {
                !moving.iter().any(|(m, _)| *m == i)
                    && !removed.contains(&i)
                    && name
                        .as_deref()
                        .is_some_and(|n| levels(n) == levels(new_name))
            });
            match target {
                None => {
                    let file = self.categories()?;
                    file.patch(
                        *index,
                        vec![
                            (fields::category::FULL_NAME, encode::string(Some(new_name))),
                            (fields::category::UPDATE_STAMP, encode::i32(now)),
                        ],
                    )?;
                    self.expect.categories.insert(
                        oid,
                        Some((new_name.clone(), canonical(rules.as_deref(), version))),
                    );
                    self.report.categories_renamed += 1;
                }
                Some(target) => {
                    let (target_oid, target_version, target_special, target_rules) =
                        self.category_fields(target)?;
                    if target_special != 0 {
                        return refuse(format!(
                            "cannot merge into {new_name:?}: it is a special category"
                        ));
                    }
                    if target_version < 4 {
                        return refuse(format!("cannot merge into {new_name:?}: its layout is too old for rules with '&'"));
                    }
                    let mut merged = parse_category_rules(target_rules.as_deref(), target_version);
                    merged.extend(parse_category_rules(rules.as_deref(), version));
                    let merged = canonical_rules_text(&merged);
                    let target_name = names[target].clone().unwrap_or_default();
                    let file = self.categories()?;
                    file.patch(
                        target,
                        vec![
                            (fields::category::RULES, encode::string(merged.as_deref())),
                            (fields::category::UPDATE_STAMP, encode::i32(now)),
                        ],
                    )?;
                    self.expect
                        .categories
                        .insert(target_oid, Some((target_name, merged)));
                    self.expect.categories.insert(oid, None);
                    removed.push(*index);
                    self.report.categories_merged += 1;
                }
            }
        }
        removed.sort_unstable();
        let file = self.categories()?;
        for index in removed.into_iter().rev() {
            file.bodies.remove(index);
        }
        file.changed = true;

        // Every record that names one of them.
        self.ensure_uneditable_empty()?;
        let mut renamed_refs = 0;
        for (account, name, layout, field) in self.reference_files() {
            let Some(file) = self.file(account, name, layout)? else {
                continue;
            };
            for index in 0..file.bodies.len() {
                let Some(own) = file.category(index, field)? else {
                    continue;
                };
                if let Some(new_name) = renamed(&own, from, to) {
                    file.patch(index, vec![(field, encode::string(Some(&new_name)))])?;
                    renamed_refs += 1;
                }
            }
        }
        self.expect.renames.push((from.to_owned(), to.to_owned()));
        self.report.references_renamed += renamed_refs;
        Ok(())
    }

    fn delete(&mut self, name: &str) -> Result<(), PlanError> {
        let Some(index) = self.find_category(name)? else {
            return refuse(format!("there is no category {name:?}"));
        };
        let (oid, _, special, _) = self.category_fields(index)?;
        if special != 0 {
            return refuse(format!(
                "{name:?} is a special category and cannot be deleted"
            ));
        }
        let count = self.categories()?.bodies.len();
        for other in 0..count {
            let child = self
                .categories()?
                .category(other, fields::category::FULL_NAME)?;
            if other != index && child.is_some_and(|c| renamed(&c, name, name).is_some()) {
                return refuse(format!(
                    "{name:?} has subcategories; rename or delete them first"
                ));
            }
        }
        for (account, file_name, layout, field) in self.reference_files() {
            let Some(file) = self.file(account, file_name, layout)? else {
                continue;
            };
            for i in 0..file.bodies.len() {
                if file
                    .category(i, field)?
                    .is_some_and(|c| renamed(&c, name, name).is_some())
                {
                    return refuse(format!("{name:?} is still in use; merge it into another category with a rename instead"));
                }
            }
        }
        let file = self.categories()?;
        file.bodies.remove(index);
        file.changed = true;
        self.expect.categories.insert(oid, None);
        self.report.categories_deleted += 1;
        Ok(())
    }

    fn reference_files(&self) -> Vec<(Option<i32>, &'static str, Layout, usize)> {
        let mut out: Vec<_> = ROOT_REFERENCES
            .iter()
            .map(|&(n, l, f)| (None, n, l, f))
            .collect();
        for account in self.account_ids() {
            out.extend(
                ACCOUNT_REFERENCES
                    .iter()
                    .map(|&(n, l, f)| (Some(account), n, l, f)),
            );
        }
        out
    }

    /// A rename cannot reach the records b4 does not decode: refuse unless
    /// there are none.
    fn ensure_uneditable_empty(&self) -> Result<(), PlanError> {
        let mut listings = vec![self.vault.root().to_vec()];
        for account in self.account_ids() {
            if let Some(dir) = find_entry(self.vault.root(), &format!("Acct{account}")) {
                listings.push(
                    self.vault
                        .read_dir(dir)
                        .map_err(|e| PlanError::Unreadable {
                            file: dir.name().to_owned(),
                            reason: e.to_string(),
                        })?,
                );
            }
        }
        for listing in listings {
            for name in UNEDITABLE_REFERENCES {
                if find_entry(&listing, name).is_some_and(|entry| entry.size() > 0) {
                    return refuse(format!("the vault has records in {name}, which name categories and which b4 cannot rewrite"));
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------- bookings

    fn take_oid(&mut self) -> i32 {
        let oid = self.next_oid;
        self.next_oid += 1;
        oid
    }

    fn known_category(&mut self, name: &str) -> Result<(), PlanError> {
        if !tidy(name) {
            return refuse(format!("{name:?} is not a valid category name"));
        }
        match self.find_category(name)? {
            Some(_) => Ok(()),
            None => refuse(format!("there is no category {name:?}; create it first")),
        }
    }

    /// The file and record index of a booking.
    fn find_booking(&mut self, account: i32, oid: i32) -> Result<(&'static str, usize), PlanError> {
        let mut found = Vec::new();
        for name in ["Stmt", "StmtMasterEntries"] {
            let Some(file) = self.file(Some(account), name, fields::BOOKING)? else {
                continue;
            };
            for index in 0..file.bodies.len() {
                let spans = file.spans(index)?;
                let span = fields::span(&spans, fields::payment::OID)
                    .map_err(|e| PlanError::Refused(e.to_string()))?;
                if fields::i32_at(&file.bodies[index], span) == oid {
                    found.push((name, index));
                }
            }
        }
        match found.as_slice() {
            [one] => Ok(*one),
            [] => refuse(format!("there is no booking {account}/{oid}")),
            _ => refuse(format!("booking id {account}/{oid} occurs more than once")),
        }
    }

    fn booking_file(
        &mut self,
        account: i32,
        name: &'static str,
    ) -> Result<&mut EditFile, PlanError> {
        match self.file(Some(account), name, fields::BOOKING)? {
            Some(file) => Ok(file),
            None => refuse(format!("the booking file of account {account} is gone")),
        }
    }

    fn booking_change(&mut self, change: &BookingChange) -> Result<(), PlanError> {
        let (account, oid) = (change.account, change.id);
        let Some(booking) = self
            .snapshot
            .bookings
            .iter()
            .find(|b| b.account_id == account && b.record.base.record.oid == oid)
        else {
            return refuse(format!("there is no booking {account}/{oid}"));
        };
        let booking = booking.record.clone();
        if let Some(Some(name)) = &change.category {
            self.known_category(name)?;
        }
        if let Some(Some(notes)) = &change.notes {
            if notes.chars().any(|c| c.is_control() && c != '\n') {
                return refuse(format!(
                    "the note for booking {account}/{oid} has control characters"
                ));
            }
        }
        let now = self.expect.now;
        let (name, index) = self.find_booking(account, oid)?;
        let mut edits = vec![(fields::payment::UPDATE_STAMP, encode::i32(now))];
        if let Some(category) = &change.category {
            edits.push((
                fields::payment::CATEGORY,
                encode::string(category.as_deref()),
            ));
        }
        if let Some(notes) = &change.notes {
            edits.push((fields::payment::NOTES, encode::string(notes.as_deref())));
        }
        let mut expect = BookingExpect {
            category: change.category.clone(),
            notes: change.notes.clone(),
            master: false,
        };

        if let Some(parts) = &change.split {
            if change.category.is_some() {
                return refuse(format!("booking {account}/{oid}: a divided booking takes its categories from its parts"));
            }
            self.check_split(account, oid, &booking, parts)?;
            edits.push((fields::payment::CATEGORY, encode::string(None)));
            edits.push((
                fields::payment::SPLIT,
                encode::u8(SplitRole::SPLIT_MASTER.raw()),
            ));
            edits.push((fields::payment::BATCH_OID, encode::i32(oid)));
            expect.master = true;
            expect.category = Some(None);
        } else if (booking.split.raw() != 0 && booking.split != SplitRole::SPLIT_SLAVE)
            && change.category.as_ref().is_some_and(Option::is_some)
        {
            return refuse(format!(
                "booking {account}/{oid} is the master of a split or batch; categorise its parts"
            ));
        }
        self.booking_file(account, name)?.patch(index, edits)?;

        if let Some(parts) = &change.split {
            let mut at = index;
            for part in parts {
                let part_oid = self.take_oid();
                let file = self.booking_file(account, name)?;
                let body = file.bodies[index].clone();
                at += 1;
                file.bodies.insert(at, body);
                use fields::payment as p;
                let spans = file.spans(at)?;
                let class = fields::u8_at(
                    &file.bodies[at],
                    fields::span(&spans, p::CLASS_AND_DIRECTION)
                        .map_err(|e| PlanError::Refused(e.to_string()))?,
                );
                let debit = part.amount.is_sign_negative();
                file.patch(
                    at,
                    vec![
                        (p::OID, encode::i32(part_oid)),
                        (p::UPDATE_STAMP, encode::i32(now)),
                        (
                            p::CLASS_AND_DIRECTION,
                            encode::u8((class & !1) | u8::from(debit)),
                        ),
                        (p::AMOUNT, encode::decimal(part.amount.abs())),
                        (p::CATEGORY, encode::string(part.category.as_deref())),
                        (p::NOTES, encode::string(part.notes.as_deref())),
                        (p::SPLIT, encode::u8(SplitRole::SPLIT_SLAVE.raw())),
                        (p::BATCH_OID, encode::i32(oid)),
                    ],
                )?;
                self.expect.parts.push(NewPart {
                    account,
                    master: oid,
                    oid: part_oid,
                    amount: part.amount,
                    category: part.category.clone(),
                    notes: part.notes.clone().filter(|n| !n.is_empty()),
                });
                self.report.parts_created += 1;
            }
            self.report.bookings_split += 1;
        }
        expect.notes = expect.notes.map(|n| n.filter(|n| !n.is_empty()));
        self.expect.bookings.insert((account, oid), expect);
        self.report.bookings_changed += 1;
        Ok(())
    }

    fn check_split(
        &mut self,
        account: i32,
        oid: i32,
        booking: &crate::model::payments::Booking,
        parts: &[Part],
    ) -> Result<(), PlanError> {
        let id = format!("{account}/{oid}");
        if booking.split.raw() != 0 || booking.batch_oid != 0 {
            return refuse(format!("booking {id} is already part of a split or batch"));
        }
        if booking.base.legacy {
            return refuse(format!(
                "booking {id} is stored in the old single-chunk layout and cannot be divided"
            ));
        }
        if !booking.vat_amount.is_zero() {
            return refuse(format!(
                "booking {id} has a VAT amount; dividing it would count it once per part"
            ));
        }
        if parts.len() < 2 {
            return refuse(format!("booking {id}: a split needs at least two parts"));
        }
        let total: Decimal = parts.iter().map(|p| p.amount).sum();
        if total != booking.signed_amount() {
            return refuse(format!(
                "booking {id}: the parts add up to {total}, the booking is {}",
                booking.signed_amount()
            ));
        }
        for part in parts {
            if part.amount.is_zero() {
                return refuse(format!("booking {id}: a part has no amount"));
            }
            if let Some(name) = &part.category {
                self.known_category(name)?;
            }
        }
        Ok(())
    }
}
