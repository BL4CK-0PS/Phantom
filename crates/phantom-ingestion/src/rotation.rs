//! Reading a log file across rename-based rotation without losing its last lines.
//!
//! REVIEW(Kishanth): added by Dharshan (integration audit F6). `read_new_lines`
//! is unchanged; this wraps it. When the stored cursor's file identity no longer
//! matches the file at `path`, the rotated copy with that identity (for example
//! `eve.json.1` from logrotate, or `eve.json-20261204` with `dateext`) is read to
//! its end first. Only then does reading move to the new file, and only once the
//! new file has a first line, so a writer that has not yet reopened its log
//! cannot strand lines in the old file.
//!
//! Limits, stated rather than hidden:
//! * A rotated copy is found only in the same directory, named `<file>.<suffix>`
//!   or `<file>-<suffix>`. Compressed copies (`.gz`, `.xz`, `.bz2`, `.zst`) are
//!   not read. If no uncompressed copy with the identity exists, behaviour falls
//!   back to `read_new_lines` and the batch reports `Replaced` or `Truncated`.
//! * Wazuh's own rotation moves `alerts.json` to
//!   `alerts/<year>/<Mon>/ossec-alerts-<DD>.json`. That copy is found too (the two
//!   newest year directories are searched), but only while it is uncompressed:
//!   set `monitord.compress=0` on the manager
//!   (sensors/wazuh/deploy/manager/local_internal_options.conf), otherwise lines
//!   written just before midnight can still be lost and the batch reports `Replaced`.

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::tailer::{Cursor, ReadBatch, ResetReason, TailLine, identity_of, read_new_lines};

const COMPRESSED: [&str; 4] = [".gz", ".xz", ".bz2", ".zst"];

/// A batch plus the file it was actually read from (the rotated copy or `path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub batch: ReadBatch,
    pub read_path: PathBuf,
}

/// Like [`read_new_lines`], but drains a rotated copy before moving on.
/// Returns `ErrorKind::NotFound` when neither `path` nor a rotated copy has anything to read.
pub fn read_following_rotation(
    path: &Path,
    cursor: &Cursor,
    max_bytes: usize,
) -> io::Result<Followed> {
    let current = match identity_of(path) {
        Ok(id) => Some(id),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let moved_on = !cursor.file_identity.is_empty()
        && current.as_deref() != Some(cursor.file_identity.as_str());

    if moved_on && let Some(rotated) = find_rotated(path, &cursor.file_identity)? {
        let len = fs::metadata(&rotated)?.len();
        let writer_switched = current.as_deref().is_some_and(|c| !c.is_empty());
        if cursor.byte_offset < len {
            let batch = read_new_lines(&rotated, cursor, max_bytes)?;
            if !batch.lines.is_empty() || batch.next != *cursor {
                return Ok(Followed {
                    batch,
                    read_path: rotated,
                });
            }
            // Only an unterminated fragment is left in the rotated file.
            if !writer_switched {
                return Ok(Followed {
                    batch: wait(cursor),
                    read_path: rotated,
                });
            }
            // The writer has moved on, so the fragment is final. Keep it as a line
            // (it will be quarantined with its text) rather than dropping it.
            let (text, oversized) = read_range(&rotated, cursor.byte_offset, len, max_bytes)?;
            let line = TailLine {
                offset: cursor.byte_offset,
                text,
                oversized,
            };
            let next = Cursor {
                file_identity: cursor.file_identity.clone(),
                byte_offset: len,
            };
            return Ok(Followed {
                batch: ReadBatch {
                    lines: vec![line],
                    next,
                    reset: None,
                },
                read_path: rotated,
            });
        }
        if !writer_switched {
            return Ok(Followed {
                batch: wait(cursor),
                read_path: path.to_path_buf(),
            });
        }
        let mut batch = read_new_lines(path, &Cursor::default(), max_bytes)?;
        batch.reset = Some(ResetReason::Rotated);
        return Ok(Followed {
            batch,
            read_path: path.to_path_buf(),
        });
    }

    if current.is_none() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!("{} not found", path.display()),
        ));
    }
    Ok(Followed {
        batch: read_new_lines(path, cursor, max_bytes)?,
        read_path: path.to_path_buf(),
    })
}

fn wait(cursor: &Cursor) -> ReadBatch {
    ReadBatch {
        lines: Vec::new(),
        next: cursor.clone(),
        reset: None,
    }
}

/// Returns true if `candidate` is an uncompressed sibling rotated copy of `name`
/// (`<name>.<x>`, `<name>-<x>`, `<stem>.<x>.<ext>`, or `<stem>-<x>.<ext>`).
fn is_rotated_sibling(name: &str, candidate: &str) -> bool {
    if COMPRESSED.iter().any(|c| candidate.ends_with(c)) {
        return false;
    }
    if let Some(rest) = candidate.strip_prefix(name) {
        return (rest.starts_with('.') || rest.starts_with('-')) && rest.len() > 1;
    }
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() || ext.is_empty() {
        return false;
    }
    let Some(body) = candidate
        .strip_suffix(ext)
        .and_then(|s| s.strip_suffix('.'))
    else {
        return false;
    };
    let Some(mid) = body.strip_prefix(stem) else {
        return false;
    };
    (mid.starts_with('.') || mid.starts_with('-')) && mid.len() > 1
}

/// An uncompressed rotated sibling whose first line matches `identity`.
fn find_rotated(path: &Path, identity: &str) -> io::Result<Option<PathBuf>> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(None);
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut candidates: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            is_rotated_sibling(name, &n).then(|| e.path())
        })
        .collect();
    candidates.sort();
    for c in candidates {
        if identity_of(&c)? == identity {
            return Ok(Some(c));
        }
    }
    find_wazuh_archived(dir, name, identity)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Wazuh's layout: `alerts.json` → `<dir>/<YYYY>/<Mon>/ossec-alerts-<DD>.json`
/// (also `.log`). Only uncompressed copies whose identity matches are returned.
fn find_wazuh_archived(dir: &Path, name: &str, identity: &str) -> io::Result<Option<PathBuf>> {
    let Some(ext) = name.strip_prefix("alerts.") else {
        return Ok(None);
    };
    if ext != "json" && ext != "log" {
        return Ok(None);
    }
    let list = |d: &Path| -> io::Result<Vec<(String, PathBuf)>> {
        match fs::read_dir(d) {
            Ok(entries) => Ok(entries
                .filter_map(Result::ok)
                .filter_map(|e| Some((e.file_name().into_string().ok()?, e.path())))
                .collect()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    };
    let mut years: Vec<(String, PathBuf)> = list(dir)?
        .into_iter()
        .filter(|(n, p)| n.len() == 4 && n.bytes().all(|b| b.is_ascii_digit()) && p.is_dir())
        .collect();
    years.sort_by(|a, b| b.0.cmp(&a.0)); // newest first; rotation is at most a day old
    for (_, year) in years.into_iter().take(2) {
        let mut months: Vec<(usize, PathBuf)> = list(&year)?
            .into_iter()
            .filter_map(|(n, p)| Some((MONTHS.iter().position(|m| *m == n)?, p)))
            .filter(|(_, p)| p.is_dir())
            .collect();
        months.sort_by_key(|m| std::cmp::Reverse(m.0));
        for (_, month) in months {
            let mut files: Vec<(String, PathBuf)> = list(&month)?
                .into_iter()
                .filter(|(n, p)| {
                    n.starts_with("ossec-alerts-") && n.ends_with(&format!(".{ext}")) && p.is_file()
                })
                .collect();
            files.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, f) in files {
                if identity_of(&f)? == identity {
                    return Ok(Some(f));
                }
            }
        }
    }
    Ok(None)
}

fn read_range(path: &Path, from: u64, to: u64, max_bytes: usize) -> io::Result<(String, bool)> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(from))?;
    let want = usize::try_from(to.saturating_sub(from)).unwrap_or(usize::MAX);
    let take = want.min(max_bytes.max(1));
    let mut buf = vec![0u8; take];
    f.read_exact(&mut buf)?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), take < want))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(p: &Path, s: &str) {
        File::create(p)
            .and_then(|mut f| f.write_all(s.as_bytes()))
            .expect("write");
    }
    fn append(p: &Path, s: &str) {
        fs::OpenOptions::new()
            .append(true)
            .open(p)
            .and_then(|mut f| f.write_all(s.as_bytes()))
            .expect("append");
    }
    /// Reads until nothing new, returning every line text in order.
    fn drain(p: &Path, cursor: &mut Cursor) -> Vec<String> {
        let mut out = Vec::new();
        for _ in 0..50 {
            let f = match read_following_rotation(p, cursor, 1 << 16) {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => panic!("{e}"),
            };
            if f.batch.lines.is_empty() && f.batch.next == *cursor {
                break;
            }
            out.extend(f.batch.lines.iter().map(|l| l.text.clone()));
            *cursor = f.batch.next;
        }
        out
    }

    #[test]
    fn append_and_partial_lines() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&p, "a\nb\nc");
        let mut c = Cursor::default();
        assert_eq!(drain(&p, &mut c), ["a", "b"]);
        append(&p, "\nd\n");
        assert_eq!(drain(&p, &mut c), ["c", "d"]);
    }

    #[test]
    fn rename_rotation_loses_nothing_written_just_before_it() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&p, "1\n2\n");
        let mut c = Cursor::default();
        assert_eq!(drain(&p, &mut c), ["1", "2"]);
        // Written after our last read, then rotated away.
        append(&p, "3\n4\n");
        fs::rename(&p, d.path().join("eve.json.1")).expect("rotate");
        // The writer has not reopened yet: nothing new, and we must not skip ahead.
        assert_eq!(drain(&p, &mut c), ["3", "4"]);
        // Writer keeps appending to the renamed file until it reopens (SIGHUP).
        append(&d.path().join("eve.json.1"), "5\n");
        assert_eq!(drain(&p, &mut c), ["5"]);
        write(&p, "6\n7\n");
        assert_eq!(drain(&p, &mut c), ["6", "7"]);
        // Steady state again: no re-reads after restart from the stored cursor.
        let mut restarted = c.clone();
        assert!(drain(&p, &mut restarted).is_empty());
    }

    #[test]
    fn new_empty_file_waits_instead_of_resetting() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&p, "1\n");
        let mut c = Cursor::default();
        drain(&p, &mut c);
        fs::rename(&p, d.path().join("eve.json.1")).expect("rotate");
        write(&p, "");
        let f = read_following_rotation(&p, &c, 1024).expect("read");
        assert!(f.batch.lines.is_empty());
        assert_eq!(
            f.batch.next, c,
            "cursor must stay on the old file until the new one has a line"
        );
    }

    #[test]
    fn unterminated_final_fragment_is_kept_not_dropped() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("alerts.json");
        write(&p, "1\n");
        let mut c = Cursor::default();
        drain(&p, &mut c);
        append(&p, "{\"half\":");
        fs::rename(&p, d.path().join("alerts.json-20261204")).expect("rotate dateext");
        write(&p, "next\n");
        assert_eq!(drain(&p, &mut c), ["{\"half\":", "next"]);
    }

    #[test]
    fn truncation_and_compressed_copies_fall_back_with_a_reset_reason() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&p, "1\n2\n");
        let mut c = Cursor::default();
        drain(&p, &mut c);
        fs::rename(&p, d.path().join("eve.json.1.gz")).expect("compressed copy");
        write(&p, "x\n");
        let f = read_following_rotation(&p, &c, 1024).expect("read");
        assert_eq!(
            f.batch.reset,
            Some(ResetReason::Replaced),
            "loss risk is reported, not hidden"
        );
        assert_eq!(f.batch.lines[0].text, "x");
    }

    #[test]
    fn copytruncate_drains_the_copy_then_reads_the_truncated_file() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&p, "1\n");
        let mut c = Cursor::default();
        drain(&p, &mut c);
        append(&p, "2\n");
        fs::copy(&p, d.path().join("eve.json.1")).expect("copy");
        write(&p, ""); // truncate
        append(&p, "3\n");
        assert_eq!(drain(&p, &mut c), ["2", "3"]);
    }

    #[test]
    fn wazuh_archive_rotation_is_drained_before_the_new_file() {
        let d = tempfile::tempdir().expect("tmp");
        let dir = d.path();
        let p = dir.join("alerts.json");
        write(&p, "{\"id\":\"1\"}\n");
        let mut cursor = Cursor::default();
        assert_eq!(drain(&p, &mut cursor), ["{\"id\":\"1\"}"]);
        // Lines written just before midnight, then Wazuh's rotation.
        append(&p, "{\"id\":\"2\"}\n");
        let archive = dir.join("2026").join("Dec");
        fs::create_dir_all(&archive).expect("mkdir");
        // An older, unrelated archive file must be ignored.
        write(&archive.join("ossec-alerts-03.json"), "{\"id\":\"old\"}\n");
        fs::rename(&p, archive.join("ossec-alerts-04.json")).expect("rotate");
        write(&p, "{\"id\":\"3\"}\n");
        assert_eq!(drain(&p, &mut cursor), ["{\"id\":\"2\"}", "{\"id\":\"3\"}"]);
    }

    #[test]
    fn missing_file_is_not_found_and_unrelated_siblings_are_ignored() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("eve.json");
        write(&d.path().join("eve.jsonl"), "other\n");
        assert_eq!(
            read_following_rotation(&p, &Cursor::default(), 1024)
                .expect_err("missing")
                .kind(),
            ErrorKind::NotFound
        );
    }

    #[test]
    fn stem_prefixed_zeek_rotation_drains_rotated_file_first() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("conn.log");
        write(&p, "1\n");
        let mut c = Cursor::default();
        assert_eq!(drain(&p, &mut c), ["1"]);
        append(&p, "2\n");
        fs::rename(&p, d.path().join("conn.2026-12-04-05-00-00.log")).expect("rotate");
        write(&p, "3\n");
        assert_eq!(drain(&p, &mut c), ["2", "3"]);
    }
}
