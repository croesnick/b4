//! `b4 apply` from the outside, on the demo vault: what it writes, what it
//! refuses, and that it leaves the vault it reads alone unless told to
//! replace it.

// Everything in this file is test code; the allowance for `unwrap` in tests
// only reaches the test functions themselves, not their helpers.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

const DEMO_VAULT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vault/demo.sub");
const PASSWORD: &str = "demo";

/// Categorise two bookings, divide a third, add a category with a rule,
/// rename one and merge another.
const CHANGES: &str = r#"{
  "categories": [
    {"op": "create", "name": "Lebensmittel:Bio", "rules": "biomarkt"},
    {"op": "rename", "from": "Lebensmittel:Bäckerei", "to": "Lebensmittel:Backwaren"},
    {"op": "rename", "from": "Versicherungen:Haftpflicht", "to": "Versicherungen:Kfz"}
  ],
  "bookings": [
    {"account": 757073100, "id": 761032801, "category": "Lebensmittel:Bio", "notes": "Wocheneinkauf"},
    {"account": 757073100, "id": 759996000, "category": "Lebensmittel:Supermarkt"},
    {"account": 757073100, "id": 767167200, "notes": "Volltanken",
     "split": [{"amount": "-60.00", "category": "Mobilität:Kraftstoff", "notes": "Super E10"},
               {"amount": "-16.57", "category": "Lebensmittel"}]}
  ]
}"#;

/// A `b4` invocation that does not see the environment of the test run, with
/// the demo password.
fn b4(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_b4"));
    command
        .args(args)
        .env_remove("B4_DB")
        .env_remove("B4_VAULT")
        .env_remove("B4_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env("B4_PASSWORD", PASSWORD)
        .stdin(Stdio::null());
    command
}

fn run(args: &[&str]) -> Output {
    b4(args).output().expect("cannot run b4")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A copy of the demo vault and a change file in a fresh directory.
fn workspace(changes: &str) -> (TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("Haushalt.sub");
    fs::copy(DEMO_VAULT, &vault).unwrap();
    let file = dir.path().join("changes.json");
    fs::write(&file, changes).unwrap();
    (dir, vault, file)
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Rows of a query against `vault`, through `--vault`.
fn query(vault: &Path, sql: &str) -> Vec<Value> {
    let output = run(&["--vault", s(vault), "--output", "json", "sql", sql]);
    assert!(output.status.success(), "{}", stderr(&output));
    serde_json::from_str(&stdout(&output)).unwrap()
}

/// Whether Banking4 runs on this machine: `--in-place` refuses then.
fn banking4_runs() -> bool {
    let listing = Command::new("ps").args(["-axo", "comm"]).output();
    listing.is_ok_and(|out| {
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|line| line.trim().rsplit('/').next() == Some("Banking4"))
    })
}

#[test]
fn out_writes_a_proved_new_vault_and_leaves_the_old_one() {
    let (dir, vault, changes) = workspace(CHANGES);
    let new = dir.path().join("neu.sub");
    let output = run(&["apply", s(&vault), s(&changes), "--out", s(&new)]);
    assert!(output.status.success(), "{}", stderr(&output));

    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["checked"], true);
    assert_eq!(report["bookings_changed"], 3);
    assert_eq!(report["parts_created"], 2);
    assert_eq!(report["categories_merged"], 1);
    assert_eq!(fs::read(&vault).unwrap(), fs::read(DEMO_VAULT).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&new).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let parts = query(
        &new,
        "select amount, category, notes from bookings where master_id = 767167200 and split_role = 'split_slave' order by amount",
    );
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["category"], "Mobilität:Kraftstoff");
    assert_eq!(parts[0]["notes"], "Super E10");
    let merged = query(
        &new,
        "select count(*) as n from bookings where category = 'Versicherungen:Haftpflicht'",
    );
    assert_eq!(merged[0]["n"], 0);
    let rules = query(
        &new,
        "select rules from categories where full_name = 'Lebensmittel:Bio'",
    );
    assert_eq!(rules[0]["rules"], "biomarkt");
}

#[test]
fn changes_can_come_from_standard_input() {
    let (dir, vault, _) = workspace(CHANGES);
    let new = dir.path().join("neu.sub");
    let mut child = b4(&["apply", s(&vault), "-", "--out", s(&new)])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(CHANGES.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(new.exists());
}

#[test]
fn a_dry_run_writes_nothing() {
    let (dir, vault, changes) = workspace(CHANGES);
    let before: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let output = run(&["apply", s(&vault), s(&changes), "--dry-run"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["checked"], true);
    assert_eq!(report["written"], Value::Null);
    let after: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after);
    assert_eq!(fs::read(&vault).unwrap(), fs::read(DEMO_VAULT).unwrap());
}

#[test]
fn an_existing_file_is_never_overwritten_by_out() {
    let (dir, vault, changes) = workspace(CHANGES);
    let taken = dir.path().join("taken.sub");
    fs::write(&taken, b"mine").unwrap();
    let output = run(&["apply", s(&vault), s(&changes), "--out", s(&taken)]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(&taken).unwrap(), b"mine");
}

#[test]
fn a_change_that_cannot_be_applied_writes_nothing() {
    let wrong = CHANGES.replace("-16.57", "-16.00");
    let (dir, vault, changes) = workspace(&wrong);
    let new = dir.path().join("neu.sub");
    let output = run(&["apply", s(&vault), s(&changes), "--out", s(&new)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("add up"), "{}", stderr(&output));
    assert!(!new.exists());
}

#[test]
fn changes_that_are_not_valid_json_are_a_usage_error() {
    let (dir, vault, changes) = workspace(r#"{"bookings": [{"account": 1}]}"#);
    let output = run(&[
        "apply",
        s(&vault),
        s(&changes),
        "--out",
        s(&dir.path().join("x.sub")),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(stderr(&output).contains("not valid"));
}

#[test]
fn in_place_needs_a_backup() {
    let (_dir, vault, changes) = workspace(CHANGES);
    let output = run(&["apply", s(&vault), s(&changes), "--in-place"]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read(&vault).unwrap(), fs::read(DEMO_VAULT).unwrap());
}

#[test]
fn in_place_keeps_the_old_vault_as_backup_and_replaces_it() {
    let (dir, vault, changes) = workspace(CHANGES);
    let backup = dir.path().join("vorher.sub");
    let output = run(&[
        "apply",
        s(&vault),
        s(&changes),
        "--in-place",
        "--backup",
        s(&backup),
    ]);
    if banking4_runs() {
        // b4 refuses while Banking4 runs, and leaves everything as it was.
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("Banking4 is running"));
        assert!(!backup.exists());
        assert_eq!(fs::read(&vault).unwrap(), fs::read(DEMO_VAULT).unwrap());
        return;
    }
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fs::read(&backup).unwrap(), fs::read(DEMO_VAULT).unwrap());
    let renamed = query(
        &vault,
        "select count(*) as n from categories where full_name = 'Lebensmittel:Backwaren'",
    );
    assert_eq!(renamed[0]["n"], 1);
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn the_self_test_proves_every_probe_and_prints_counts_only() {
    let (_dir, vault, _) = workspace(CHANGES);
    let output = run(&["apply", s(&vault), "--self-test"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let test: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(test["records_disagreeing"], 0);
    assert_eq!(test["records_not_locatable"], 0);
    for probe in ["every_booking_patched", "category_renamed", "booking_split"] {
        assert_eq!(test[probe]["proved"], true, "{probe}: {}", test[probe]);
    }
    assert!(!stdout(&output).contains("Musterstadt"));
    assert_eq!(fs::read(&vault).unwrap(), fs::read(DEMO_VAULT).unwrap());
}
