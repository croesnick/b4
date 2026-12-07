//! Tests of the write path on the demo vault, which Banking4 produced.

use rust_decimal::Decimal;

use super::changes::{BookingChange, CategoryChange, ChangeSet, Part};
use super::fields::{self, encode, Layout};
use super::{plan, verify};
use crate::load::{self, Snapshot};
use crate::model::base::Record;
use crate::model::masterdata::{normalise_category, Category, Payee};
use crate::model::payments::{Booking, Payment, SplitRole, StandingOrder};
use crate::vault::{find_entry, Entry, Replacement, Vault};
use crate::wire::{records, Reader};

const PASSWORD: &str = "demo";
/// A stamp for 2026-12-07, after every id in the demo vault.
const NOW: i32 = 849_900_000;
const ACCOUNT: i32 = 757_073_100;

fn demo() -> (Vault, Snapshot) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault/demo.sub");
    let mut vault = Vault::from_bytes(std::fs::read(path).unwrap()).unwrap();
    vault.unlock(PASSWORD).unwrap();
    let snapshot = load::load(&vault).unwrap();
    (vault, snapshot)
}

/// Every collection file of the demo vault that b4 edits, with its layout
/// and decoded bodies.
fn files(vault: &Vault) -> Vec<(String, Layout, Vec<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut take = |listing: &[Entry], name: &str, layout: Layout, label: String| {
        if let Some(entry) = find_entry(listing, name) {
            let bytes = vault.read_file(entry).unwrap();
            let bodies = records(&bytes).map(|r| r.unwrap().body.to_vec()).collect();
            out.push((label, layout, bodies));
        }
    };
    let root = vault.root().to_vec();
    take(&root, "Categories", fields::CATEGORY, "Categories".into());
    take(&root, "Payees", fields::PAYEE, "Payees".into());
    for dir in root
        .iter()
        .filter(|e| e.is_dir() && e.name().starts_with("Acct"))
    {
        let listing = vault.read_dir(dir).unwrap();
        take(
            &listing,
            "Stmt",
            fields::BOOKING,
            format!("{}/Stmt", dir.name()),
        );
        take(
            &listing,
            "Paymts",
            fields::PAYMENT,
            format!("{}/Paymts", dir.name()),
        );
        take(
            &listing,
            "Stos",
            fields::PAYMENT,
            format!("{}/Stos", dir.name()),
        );
    }
    out
}

fn decode<T: Record>(body: &[u8]) -> T {
    T::decode(&mut Reader::new(body).unwrap()).unwrap()
}

// ------------------------------------------------------------ field spans

/// The spans [`fields::locate`] finds hold the values the record decoders
/// read, in every record of the demo vault: the layouts agree with the
/// decoders field for field.
#[test]
fn layouts_agree_with_the_decoders() {
    let (vault, _) = demo();
    let mut checked = 0;
    for (label, layout, bodies) in files(&vault) {
        for body in &bodies {
            let spans = fields::locate(body, layout).unwrap();
            let text = |i: usize| spans[i].and_then(|s| fields::string_at(body, s));
            let int = |i: usize| fields::i32_at(body, spans[i].unwrap());
            if layout == fields::BOOKING {
                let b: Booking = decode(body);
                assert_eq!(int(fields::payment::OID), b.base.record.oid, "{label}");
                assert_eq!(
                    normalise_category(text(fields::payment::CATEGORY).as_deref()),
                    b.base.category,
                    "{label}"
                );
                assert_eq!(text(fields::payment::NOTES), b.notes, "{label}");
                assert_eq!(
                    fields::u8_at(body, spans[fields::payment::SPLIT].unwrap()),
                    b.split.raw(),
                    "{label}"
                );
                assert_eq!(
                    fields::decode_decimal(body, spans[fields::payment::AMOUNT].unwrap()),
                    b.base.amount,
                    "{label}"
                );
            } else if layout == fields::PAYMENT && label.ends_with("Paymts") {
                let p: Payment = decode(body);
                assert_eq!(
                    normalise_category(text(fields::payment::CATEGORY).as_deref()),
                    p.base.category,
                    "{label}"
                );
            } else if layout == fields::PAYMENT {
                let o: StandingOrder = decode(body);
                assert_eq!(
                    normalise_category(text(fields::payment::CATEGORY).as_deref()),
                    o.base.category,
                    "{label}"
                );
            } else if layout == fields::CATEGORY {
                let c: Category = decode(body);
                assert_eq!(
                    text(fields::category::FULL_NAME),
                    c.stored_full_name,
                    "{label}"
                );
                assert_eq!(text(fields::category::RULES), c.rules, "{label}");
                assert_eq!(
                    int(fields::category::LAYOUT_VERSION),
                    c.layout_version,
                    "{label}"
                );
            } else {
                let p: Payee = decode(body);
                assert_eq!(
                    normalise_category(text(fields::PAYEE_CATEGORY).as_deref()),
                    p.category,
                    "{label}"
                );
            }
            checked += 1;
        }
    }
    // Categories, payees, and the bookings, payments and standing orders of
    // every account of the demo vault.
    assert_eq!(checked, 699);
}

/// Banking4 divided a booking of the demo vault into three parts. Each
/// part is the master's record with exactly the fields the planner patches
/// replaced: copying the master and patching those fields reproduces
/// Banking4's own records byte for byte.
#[test]
fn a_part_is_its_master_with_the_patched_fields() {
    let (vault, _) = demo();
    let (_, _, bodies) = files(&vault)
        .into_iter()
        .find(|(l, _, _)| l == &format!("Acct{ACCOUNT}/Stmt"))
        .unwrap();
    let oid = |body: &Vec<u8>| decode::<Booking>(body).base.record.oid;
    let master = bodies.iter().find(|b| oid(b) == 784_879_200).unwrap();
    let parts: Vec<_> = bodies
        .iter()
        .filter(|b| decode::<Booking>(b).batch_oid == 784_879_200 && oid(b) != 784_879_200)
        .collect();
    assert_eq!(parts.len(), 3);
    use fields::payment as p;
    let patched = [
        p::OID,
        p::UPDATE_STAMP,
        p::CLASS_AND_DIRECTION,
        p::AMOUNT,
        p::CATEGORY,
        p::NOTES,
        p::SPLIT,
        p::BATCH_OID,
    ];
    for part in parts {
        let from = fields::locate(part, fields::BOOKING).unwrap();
        let edits = patched
            .iter()
            .map(|&f| {
                (
                    f,
                    part[from[f].unwrap().start..from[f].unwrap().end].to_vec(),
                )
            })
            .collect();
        let mut copy = master.clone();
        let to = fields::locate(&copy, fields::BOOKING).unwrap();
        let located = edits_at(&to, edits);
        fields::patch(&mut copy, located).unwrap();
        assert_eq!(&copy, part, "part {}", oid(part));
    }
}

fn edits_at(
    spans: &[Option<fields::Span>],
    edits: Vec<(usize, Vec<u8>)>,
) -> Vec<(fields::Span, Vec<u8>)> {
    edits
        .into_iter()
        .map(|(f, v)| (spans[f].unwrap(), v))
        .collect()
}

/// Patching one field of a record changes that field and nothing else, as
/// the decoder sees it, in every booking of the demo vault; the chunk
/// structure stays valid however the length of the field changes.
#[test]
fn a_patch_changes_one_field() {
    let (vault, _) = demo();
    for (_, layout, bodies) in files(&vault)
        .into_iter()
        .filter(|(_, l, _)| *l == fields::BOOKING)
    {
        for body in bodies {
            let old: Booking = decode(&body);
            for (category, notes) in [
                ("A", ""),
                (
                    "Lebensmittel:Supermarkt",
                    "ein deutlich längerer Text mit Umlauten: äöüß €",
                ),
                ("", "x"),
            ] {
                let mut copy = body.clone();
                let spans = fields::locate(&copy, layout).unwrap();
                let mut edits = vec![(fields::payment::CATEGORY, encode::string(Some(category)))];
                if spans[fields::payment::NOTES].is_some() {
                    edits.push((fields::payment::NOTES, encode::string(Some(notes))));
                }
                let edits = edits_at(&spans, edits);
                fields::patch(&mut copy, edits).unwrap();
                let mut want = old.clone();
                // An empty text is stored like null (02 §4.8).
                want.base.category = if category.is_empty() {
                    None
                } else {
                    normalise_category(Some(category))
                };
                if spans[fields::payment::NOTES].is_some() {
                    want.notes = (!notes.is_empty()).then(|| notes.to_owned());
                }
                let mut reader = Reader::new(&copy).unwrap();
                let got = Booking::decode(&mut reader).unwrap();
                assert_eq!(got, want);
                let stats = reader.finish().unwrap();
                assert_eq!(stats.slack_bytes, 0);
            }
        }
    }
}

/// The encoders are the inverse of the reader, at the edges of the string
/// forms included.
#[test]
fn encodings_read_back() {
    for len in [0usize, 1, 2, 200, 65_534, 65_535, 70_000] {
        let text = "ä".repeat(len / 2) + &"a".repeat(len % 2);
        let bytes = encode::string(Some(&text));
        let mut chunk = ((bytes.len() + 4) as u32).to_le_bytes().to_vec();
        chunk.extend_from_slice(&bytes);
        let mut r = Reader::new(&chunk).unwrap();
        assert_eq!(r.string("t").unwrap().unwrap_or_default(), text);
        assert_eq!(r.remaining(), 0);
    }
    for text in [
        "0",
        "-0.05",
        "12.34",
        "1.10",
        "-79228162514264337593543950335",
        "0.0000000000000000000000000001",
    ] {
        let value: Decimal = text.parse().unwrap();
        let bytes = encode::decimal(value);
        let mut chunk = 20u32.to_le_bytes().to_vec();
        chunk.extend_from_slice(&bytes);
        let got = Reader::new(&chunk).unwrap().decimal("d").unwrap();
        assert_eq!(got, value);
        assert_eq!(got.scale(), value.scale());
    }
}

// --------------------------------------------------------------- the plan

fn change(id: i32) -> BookingChange {
    BookingChange {
        account: ACCOUNT,
        id,
        category: None,
        notes: None,
        split: None,
    }
}

fn sample() -> ChangeSet {
    ChangeSet {
        categories: vec![
            CategoryChange::Create {
                name: "Lebensmittel:Bio".into(),
                rules: Some("biomarkt".into()),
            },
            CategoryChange::SetRules {
                name: "Lebensmittel:Supermarkt".into(),
                rules: Some("Musterkauf discount".into()),
            },
            CategoryChange::Rename {
                from: "Lebensmittel:Bäckerei".into(),
                to: "Lebensmittel:Backwaren".into(),
            },
            CategoryChange::Rename {
                from: "Versicherungen:Haftpflicht".into(),
                to: "Versicherungen:Kfz".into(),
            },
        ],
        bookings: vec![
            BookingChange {
                category: Some(Some("Lebensmittel:Bio".into())),
                notes: Some(Some("Wocheneinkauf".into())),
                ..change(761_032_801)
            },
            BookingChange {
                category: Some(Some("Lebensmittel:Supermarkt".into())),
                ..change(759_996_000)
            },
            BookingChange {
                notes: Some(Some("Volltanken".into())),
                split: Some(vec![
                    Part {
                        amount: "-60.00".parse().unwrap(),
                        category: Some("Mobilität:Kraftstoff".into()),
                        notes: Some("Super E10".into()),
                    },
                    Part {
                        amount: "-16.57".parse().unwrap(),
                        category: Some("Lebensmittel".into()),
                        notes: None,
                    },
                ]),
                ..change(767_167_200)
            },
        ],
    }
}

fn apply(
    vault: &Vault,
    snapshot: &Snapshot,
    changes: &ChangeSet,
) -> Result<(plan::Plan, crate::vault::Rewrite), String> {
    let plan = plan::plan(vault, snapshot, changes, NOW).map_err(|e| e.to_string())?;
    let replacements: Vec<_> = plan
        .files
        .iter()
        .map(|(_, entry, contents)| Replacement { entry, contents })
        .collect();
    let rewrite = vault
        .rewrite(&replacements, NOW)
        .map_err(|e| e.to_string())?;
    Ok((plan, rewrite))
}

#[test]
fn a_change_set_is_applied_and_proved() {
    let (vault, snapshot) = demo();
    let (plan, rewrite) = apply(&vault, &snapshot, &sample()).unwrap();
    let new = verify::verify(&vault, &snapshot, &plan, &rewrite).unwrap();
    assert_eq!(plan.report.parts_created, 2);
    assert_eq!(plan.report.categories_merged, 1);
    let kfz = new
        .categories
        .iter()
        .find(|c| c.record.full_name.as_deref() == Some("Versicherungen:Kfz"))
        .unwrap();
    assert!(!new
        .categories
        .iter()
        .any(|c| c.record.full_name.as_deref() == Some("Versicherungen:Haftpflicht")));
    let insured = new
        .bookings
        .iter()
        .filter(|b| b.record.base.category.as_deref() == Some("Versicherungen:Kfz"))
        .count();
    assert_eq!(insured, 20, "{kfz:?}");
}

/// The proof does not take the writer's word: a wrong expectation, a
/// changed byte anywhere else, or contents that differ from the plan fail.
#[test]
fn the_proof_catches_what_was_not_planned() {
    let (vault, snapshot) = demo();
    let (plan, rewrite) = apply(&vault, &snapshot, &sample()).unwrap();

    let mut wrong = plan::Plan {
        files: plan.files.clone(),
        expect: plan.expect.clone(),
        report: plan.report.clone(),
    };
    wrong
        .expect
        .bookings
        .get_mut(&(ACCOUNT, 759_996_000))
        .unwrap()
        .category = Some(Some("Lebensmittel".into()));
    assert!(verify::verify(&vault, &snapshot, &wrong, &rewrite).is_err());

    let mut wrong = plan::Plan {
        files: plan.files.clone(),
        expect: plan.expect.clone(),
        report: plan.report.clone(),
    };
    wrong.expect.renames.pop();
    assert!(verify::verify(&vault, &snapshot, &wrong, &rewrite).is_err());

    // A byte of a file nobody changed: its cluster is outside the rewrite.
    // (Payees did change: the rename reaches a payee's default category.)
    let payees = find_entry(vault.root(), "AcctsNew").unwrap();
    let mut tampered = rewrite.clone();
    let at = (payees.first_cluster() as usize + 1) * 512 + 7;
    tampered.image[at] ^= 1;
    assert_eq!(tampered.check_against(vault.image()), Err(at));
    assert!(verify::verify(&vault, &snapshot, &plan, &tampered).is_err());

    // The header beyond `modified_at`.
    let mut tampered = rewrite.clone();
    tampered.image[0x90] ^= 1;
    assert!(tampered.check_against(vault.image()).is_err());
}

#[test]
fn the_planner_refuses_what_it_cannot_do_safely() {
    let (vault, snapshot) = demo();
    let refused = |changes: ChangeSet| {
        plan::plan(&vault, &snapshot, &changes, NOW)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    let one = |b: BookingChange| ChangeSet {
        categories: vec![],
        bookings: vec![b],
    };
    let part = |amount: &str| Part {
        amount: amount.parse().unwrap(),
        category: None,
        notes: None,
    };

    assert!(refused(one(BookingChange {
        split: Some(vec![part("-60"), part("-16")]),
        ..change(767_167_200)
    }))
    .contains("add up"));
    assert!(refused(one(BookingChange {
        category: Some(Some("Gibtsnicht".into())),
        ..change(767_167_200)
    }))
    .contains("no category"));
    assert!(refused(one(BookingChange {
        category: Some(Some(" Haushalt".into())),
        ..change(767_167_200)
    }))
    .contains("not a valid"));
    assert!(refused(one(BookingChange {
        split: Some(vec![part("-50"), part("-34.37")]),
        ..change(784_879_200)
    }))
    .contains("already part"));
    assert!(refused(one(change(1))).contains("no booking"));
    let twice = ChangeSet {
        categories: vec![],
        bookings: vec![change(767_167_200), change(767_167_200)],
    };
    assert!(refused(twice).contains("twice"));
    let special = ChangeSet {
        categories: vec![CategoryChange::Rename {
            from: "(Umbuchung)".into(),
            to: "Umbuchung".into(),
        }],
        bookings: vec![],
    };
    assert!(refused(special).contains("special"));
    let into_special = ChangeSet {
        categories: vec![CategoryChange::Rename {
            from: "Einkommen:Gehalt".into(),
            to: "(nicht auswerten)".into(),
        }],
        bookings: vec![],
    };
    assert!(refused(into_special).contains("special"));
    let in_use = ChangeSet {
        categories: vec![CategoryChange::Delete {
            name: "Haushalt".into(),
        }],
        bookings: vec![],
    };
    assert!(refused(in_use).contains("in use"));
    let exists = ChangeSet {
        categories: vec![CategoryChange::Create {
            name: "haushalt".into(),
            rules: None,
        }],
        bookings: vec![],
    };
    assert!(refused(exists).contains("exists"));
}

/// Merging every category into one and deleting what is left empty works
/// and is proved as well: the catalogue may be rebuilt from the ground up.
#[test]
fn categories_can_be_rebuilt() {
    let (vault, snapshot) = demo();
    let changes = ChangeSet {
        categories: vec![
            CategoryChange::Create {
                name: "Alltag".into(),
                rules: None,
            },
            CategoryChange::Rename {
                from: "Lebensmittel".into(),
                to: "Alltag:Essen".into(),
            },
            CategoryChange::Rename {
                from: "Haushalt".into(),
                to: "Alltag".into(),
            },
            CategoryChange::Rename {
                from: "Gesundheit".into(),
                to: "Alltag:Gesundheit".into(),
            },
        ],
        bookings: vec![],
    };
    let (plan, rewrite) = apply(&vault, &snapshot, &changes).unwrap();
    let new = verify::verify(&vault, &snapshot, &plan, &rewrite).unwrap();
    let names: Vec<_> = new
        .categories
        .iter()
        .filter_map(|c| c.record.full_name.clone())
        .collect();
    assert!(names.contains(&"Alltag:Essen:Supermarkt".to_owned()));
    assert!(!names
        .iter()
        .any(|n| n.starts_with("Lebensmittel") || n == "Haushalt"));
}

// --------------------------------------------------------------- container

/// Contents bigger than all free space make the container grow past the
/// end of an allocation table page: a new page is added and linked, and the
/// new image still opens and holds exactly what was written.
#[test]
fn the_container_grows_across_a_table_page() {
    let (vault, _) = demo();
    let payees = find_entry(vault.root(), "Payees").unwrap().clone();
    let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let rewrite = vault
        .rewrite(
            &[Replacement {
                entry: &payees,
                contents: &big,
            }],
            NOW,
        )
        .unwrap();
    assert!(!rewrite.table_pages_added.is_empty());
    rewrite.check_against(vault.image()).unwrap();
    let mut new = Vault::from_bytes(rewrite.image.clone()).unwrap();
    new.unlock_like(&vault).unwrap();
    let entry = find_entry(new.root(), "Payees").unwrap();
    assert_eq!(new.read_file(entry).unwrap(), big);
    // Back to the old contents: the clusters are released and reused.
    let old = vault.read_file(&payees).unwrap();
    let back = new
        .rewrite(
            &[Replacement {
                entry,
                contents: &old,
            }],
            NOW,
        )
        .unwrap();
    back.check_against(new.image()).unwrap();
}

#[test]
fn an_unchanged_rewrite_is_proved_equal() {
    let (vault, snapshot) = demo();
    let entry = find_entry(vault.root(), "Categories").unwrap().clone();
    let contents = vault.read_file(&entry).unwrap();
    let rewrite = vault
        .rewrite(
            &[Replacement {
                entry: &entry,
                contents: &contents,
            }],
            NOW,
        )
        .unwrap();
    rewrite.check_against(vault.image()).unwrap();
    let mut new = Vault::from_bytes(rewrite.image).unwrap();
    new.unlock_like(&vault).unwrap();
    let mut loaded = load::load(&new).unwrap();
    let mut old = snapshot;
    loaded.warnings.clear();
    old.warnings.clear();
    assert_eq!(loaded, old);
}

#[test]
fn parts_are_counted_like_banking4_counts_them() {
    let (vault, snapshot) = demo();
    let (plan, rewrite) = apply(&vault, &snapshot, &sample()).unwrap();
    let new = verify::verify(&vault, &snapshot, &plan, &rewrite).unwrap();
    let parts: Vec<_> = new
        .bookings
        .iter()
        .filter(|b| b.record.batch_oid == 767_167_200 && b.record.split == SplitRole::SPLIT_SLAVE)
        .collect();
    let sum: Decimal = parts.iter().map(|b| b.record.signed_amount()).sum();
    assert_eq!(sum, "-76.57".parse::<Decimal>().unwrap());
    assert_eq!(
        parts[0].record.base.record.oid,
        NOW.max(parts[0].record.base.record.oid)
    );
}

/// Patching keeps the chunk structure of a record intact, for every
/// record of two chunks with payloads of up to 4 bytes, every span inside
/// either payload, and every replacement of up to 4 bytes: the chunk
/// headers still cover the body exactly, keep their continuation bits, and
/// every byte outside the span and the size field is unchanged. Exhaustive
/// within those bounds.
#[test]
fn patching_keeps_the_chunks_intact_exhaustively() {
    const MAX: usize = 4;
    let mut cases = 0;
    for first in 0..=MAX {
        for second in 0..=MAX {
            let mut body = Vec::new();
            body.extend_from_slice(&(((first + 4) as u32) | 0x8000_0000).to_le_bytes());
            body.extend((0..first).map(|i| 0xA0 + i as u8));
            let second_at = body.len();
            body.extend_from_slice(&((second + 4) as u32).to_le_bytes());
            body.extend((0..second).map(|i| 0xB0 + i as u8));
            for (chunk, payload) in [
                (0usize, 4..4 + first),
                (second_at, second_at + 4..second_at + 4 + second),
            ] {
                for start in payload.clone() {
                    for end in start..=payload.end {
                        for len in 0..=MAX {
                            let value: Vec<u8> = (0..len).map(|i| 0xC0 + i as u8).collect();
                            let mut patched = body.clone();
                            fields::patch(
                                &mut patched,
                                vec![(fields::Span { start, end, chunk }, value.clone())],
                            )
                            .unwrap();
                            // The headers chain through the body exactly.
                            let mut at = 0;
                            let mut flags = Vec::new();
                            loop {
                                let header =
                                    u32::from_le_bytes(patched[at..at + 4].try_into().unwrap());
                                flags.push(header & 0x8000_0000 != 0);
                                at += (header & 0x3FFF_FFFF) as usize;
                                if header & 0x8000_0000 == 0 {
                                    break;
                                }
                            }
                            assert_eq!(at, patched.len());
                            assert_eq!(flags, vec![true, false]);
                            // Outside the span and the size field, nothing moved.
                            let delta = len as isize - (end - start) as isize;
                            for (i, &byte) in body.iter().enumerate() {
                                let in_span = (start..end).contains(&i);
                                let in_size = (chunk..chunk + 4).contains(&i);
                                if in_span || in_size {
                                    continue;
                                }
                                let j = if i >= end {
                                    (i as isize + delta) as usize
                                } else {
                                    i
                                };
                                assert_eq!(patched[j], byte);
                            }
                            assert_eq!(&patched[start..start + len], &value[..]);
                            cases += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(cases > 1000);
}

/// Every text length from 0 to 2000 bytes, and the lengths at the switch
/// to the long form, read back exactly, with the reader at the end.
#[test]
fn every_text_length_reads_back() {
    for len in (0..=2000).chain(65_530..=65_540) {
        let text: String = (0..len)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        let bytes = encode::string(Some(&text));
        let mut chunk = ((bytes.len() + 4) as u32).to_le_bytes().to_vec();
        chunk.extend_from_slice(&bytes);
        let mut r = Reader::new(&chunk).unwrap();
        assert_eq!(r.string("t").unwrap().unwrap_or_default(), text);
        assert_eq!(r.remaining(), 0);
    }
}
