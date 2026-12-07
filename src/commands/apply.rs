//! `b4 apply <VAULT> <CHANGES>`: change categories, notes and splits of
//! bookings and the category catalogue, and prove the result before it is
//! written.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::decrypt;
use crate::cli::{ApplyArgs, Globals};
use crate::edit::{self, ChangeSet, Report};
use crate::error::Context;
use crate::vault::Replacement;
use crate::{output, Error};

/// Seconds from 1970 to 2000-01-01T00:00:00Z: stamps count from there
/// (02 §5.1).
const STAMP_EPOCH: u64 = 946_684_800;

/// What `b4 apply` prints on standard output, as JSON.
#[derive(Serialize)]
struct Outcome<'a> {
    #[serde(flatten)]
    report: &'a Report,
    files_rewritten: usize,
    checked: bool,
    written: Option<String>,
    backup: Option<String>,
}

pub fn run(args: &ApplyArgs, globals: &Globals) -> Result<(), Error> {
    if args.self_test {
        let unlocked = decrypt::unlock(&args.vault, false)?;
        let test = edit::selftest::run(&unlocked.vault, &unlocked.snapshot, stamp_now());
        let json = serde_json::to_string_pretty(&test).map_err(|e| Error::new(e.to_string()))?;
        return output::print_json(&(json + "\n"));
    }
    let changes = read_changes(args.changes.as_deref().unwrap_or(Path::new("-")))?;
    if args.in_place {
        refuse_while_banking4_runs()?;
    }
    let unlocked = decrypt::unlock(&args.vault, false)?;
    let now = stamp_now();
    let plan = edit::plan(&unlocked.vault, &unlocked.snapshot, &changes, now)
        .map_err(|e| Error::new(e.to_string()))?;
    let replacements: Vec<Replacement<'_>> = plan
        .files
        .iter()
        .map(|(_, entry, contents)| Replacement { entry, contents })
        .collect();
    let rewrite = unlocked
        .vault
        .rewrite(&replacements, now)
        .map_err(|e| Error::new(format!("cannot rewrite the vault: {e}")))?;
    edit::verify(&unlocked.vault, &unlocked.snapshot, &plan, &rewrite)
        .map_err(|e| Error::new(e.to_string()))?;
    output::note(
        globals,
        &format!(
            "checked: {} file(s) rewritten, everything else unchanged",
            plan.files.len()
        ),
    );

    let (written, backup) = if args.dry_run || plan.files.is_empty() {
        (None, None)
    } else if let Some(out) = &args.out {
        write_new(out, &rewrite.image)?;
        (Some(out.clone()), None)
    } else {
        let backup = args
            .backup
            .as_ref()
            .ok_or_else(|| Error::usage("--in-place needs --backup"))?;
        replace(&args.vault, unlocked.vault.image(), &rewrite.image, backup)?;
        (Some(args.vault.clone()), Some(backup.clone()))
    };
    let outcome = Outcome {
        report: &plan.report,
        files_rewritten: plan.files.len(),
        checked: true,
        written: written.map(|p| p.display().to_string()),
        backup: backup.map(|p| p.display().to_string()),
    };
    let json = serde_json::to_string_pretty(&outcome).map_err(|e| Error::new(e.to_string()))?;
    output::print_json(&(json + "\n"))
}

fn read_changes(path: &Path) -> Result<ChangeSet, Error> {
    let mut text = String::new();
    if path == Path::new("-") {
        std::io::stdin()
            .read_to_string(&mut text)
            .context("cannot read the changes from standard input")?;
    } else {
        File::open(path)
            .and_then(|mut f| f.read_to_string(&mut text))
            .context(format!("cannot read the changes from {}", path.display()))?;
    }
    serde_json::from_str(&text).map_err(|e| Error::usage(format!("the changes are not valid: {e}")))
}

fn stamp_now() -> i32 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i32::try_from(unix.saturating_sub(STAMP_EPOCH)).unwrap_or(i32::MAX)
}

/// Write `image` to the new file `out`, mode 0600, refusing to overwrite.
fn write_new(out: &Path, image: &[u8]) -> Result<(), Error> {
    let context = format!("cannot write {}", out.display());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(out).context(&context)?;
    file.write_all(image).context(&context)?;
    file.sync_all().context(&context)
}

/// Replace the vault at `path` with `image`: only if the file still holds
/// exactly `old` (nothing changed it since it was read), after copying it to
/// `backup`, through a temporary file in the same directory that is renamed
/// over it, so that the vault is at every moment either the old or the new
/// one. Afterwards the file must read back as `image`.
fn replace(path: &Path, old: &[u8], image: &[u8], backup: &Path) -> Result<(), Error> {
    let current = decrypt::read_vault(path)?;
    if current != old {
        return Err(Error::new(format!(
            "{} changed while b4 was working; nothing was written",
            path.display()
        )));
    }
    write_new(backup, old)?;
    let temporary = temporary_beside(path);
    write_new(&temporary, image)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(Error::new(format!(
            "cannot replace {}: {error}",
            path.display()
        )));
    }
    if decrypt::read_vault(path)? != image {
        return Err(Error::new(format!(
            "{} does not read back as written; the old vault is in {}",
            path.display(),
            backup.display()
        )));
    }
    Ok(())
}

fn temporary_beside(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(".{name}.b4-{}.tmp", std::process::id()))
}

/// Banking4 keeps a vault in memory while it runs and saves it back: a
/// vault replaced under it would be overwritten, or would overwrite.
fn refuse_while_banking4_runs() -> Result<(), Error> {
    #[cfg(unix)]
    let listing = std::process::Command::new("ps")
        .args(["-axo", "comm"])
        .output();
    #[cfg(windows)]
    let listing = std::process::Command::new("tasklist").output();
    let names = listing.context("cannot list the running programs to check for Banking4")?;
    let running = String::from_utf8_lossy(&names.stdout).lines().any(|line| {
        line.trim().rsplit(['/', '\\']).next().is_some_and(|name| {
            name.eq_ignore_ascii_case("Banking4")
                || name.to_ascii_lowercase().starts_with("banking4.exe")
        })
    });
    if running {
        return Err(Error::new("Banking4 is running: quit it on this computer, and on every other device that opens this vault, then try again"));
    }
    Ok(())
}
