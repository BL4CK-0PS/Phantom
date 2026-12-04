//! Restart-safe reading of append-only JSONL files.
//!
//! The caller stores the returned [`Cursor`] in the same transaction as the events
//! read up to it, so a restart resumes exactly where the last commit ended.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use phantom_domain::fingerprint::sha256_hex;
use serde::{Deserialize, Serialize};

/// Bytes of the first line hashed to recognize when a file was replaced.
const IDENTITY_BYTES: usize = 4096;
/// Prefix kept from a line that exceeds the read limit, for the quarantine record.
const OVERSIZED_PREFIX: usize = 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    /// Hash of the file's first line; empty until the file has one.
    pub file_identity: String,
    pub byte_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailLine {
    /// Byte offset of the start of the line.
    pub offset: u64,
    pub text: String,
    /// The line was longer than the read limit; `text` holds only a prefix.
    pub oversized: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    /// The file is shorter than the stored offset.
    Truncated,
    /// The file's first line changed, so it is a different file.
    Replaced,
    /// The previous file was rotated away, its remainder was read to the end, and
    /// reading moved on to the new file (see `rotation`).
    Rotated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadBatch {
    pub lines: Vec<TailLine>,
    pub next: Cursor,
    pub reset: Option<ResetReason>,
}

/// Reads complete lines after `cursor`, up to about `max_bytes`. A trailing partial
/// line is left for the next call.
pub fn read_new_lines(path: &Path, cursor: &Cursor, max_bytes: usize) -> io::Result<ReadBatch> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let identity = file_identity(&mut file)?;

    let mut offset = cursor.byte_offset;
    let mut reset = None;
    if !cursor.file_identity.is_empty() && !identity.is_empty() && cursor.file_identity != identity {
        offset = 0;
        reset = Some(ResetReason::Replaced);
    } else if offset > len {
        offset = 0;
        reset = Some(ResetReason::Truncated);
    }

    let mut lines = Vec::new();
    let mut pos = offset;
    let max_bytes = max_bytes.max(1);
    file.seek(SeekFrom::Start(pos))?;
    let mut buf = vec![0u8; max_bytes];
    let n = read_up_to(&mut file, &mut buf)?;
    let chunk = &buf[..n];

    let mut start = 0usize;
    while let Some(rel) = chunk[start..].iter().position(|&b| b == b'\n') {
        let end = start + rel;
        let text = trim_cr(&chunk[start..end]);
        lines.push(TailLine {
            offset: pos + start as u64,
            text: String::from_utf8_lossy(text).into_owned(),
            oversized: false,
        });
        start = end + 1;
    }
    pos += start as u64;

    // A full buffer with no newline is a single over-long line: skip past it.
    if start == 0 && n == max_bytes {
        let prefix_len = n.min(OVERSIZED_PREFIX);
        let prefix = String::from_utf8_lossy(&chunk[..prefix_len]).into_owned();
        if let Some(skip_to) = find_next_newline(&mut file, pos + n as u64)? {
            lines.push(TailLine { offset: pos, text: prefix, oversized: true });
            pos = skip_to + 1;
        }
    }

    Ok(ReadBatch {
        lines,
        next: Cursor { file_identity: identity, byte_offset: pos },
        reset,
    })
}

/// Identity (SHA-256 of the first line) of the file at `path`; empty until it has one.
pub fn identity_of(path: &Path) -> io::Result<String> {
    file_identity(&mut File::open(path)?)
}

fn file_identity(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut head = vec![0u8; IDENTITY_BYTES];
    let n = read_up_to(file, &mut head)?;
    let head = &head[..n];
    match head.iter().position(|&b| b == b'\n') {
        Some(end) => Ok(sha256_hex(&head[..end])),
        None if n == IDENTITY_BYTES => Ok(sha256_hex(head)),
        None => Ok(String::new()),
    }
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..])? {
            0 => break,
            k => filled += k,
        }
    }
    Ok(filled)
}

/// Absolute offset of the next newline at or after `from`, if the file has one yet.
fn find_next_newline(file: &mut File, from: u64) -> io::Result<Option<u64>> {
    file.seek(SeekFrom::Start(from))?;
    let mut buf = [0u8; 8192];
    let mut pos = from;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        if let Some(i) = buf[..n].iter().position(|&b| b == b'\n') {
            return Ok(Some(pos + i as u64));
        }
        pos += n as u64;
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(path: &Path, content: &str) {
        let mut f = File::create(path).expect("create");
        f.write_all(content.as_bytes()).expect("write");
    }

    fn append(path: &Path, content: &str) {
        let mut f = std::fs::OpenOptions::new().append(true).open(path).expect("open");
        f.write_all(content.as_bytes()).expect("append");
    }

    #[test]
    fn reads_complete_lines_and_leaves_partial() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, "{\"a\":1}\n{\"b\":2}\n{\"c\":");
        let batch = read_new_lines(&p, &Cursor::default(), 1 << 16).expect("read");
        let texts: Vec<_> = batch.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, vec!["{\"a\":1}", "{\"b\":2}"]);
        assert_eq!(batch.lines[1].offset, 8);
        assert_eq!(batch.next.byte_offset, 16);

        append(&p, "3}\n");
        let batch2 = read_new_lines(&p, &batch.next, 1 << 16).expect("read");
        assert_eq!(batch2.lines.len(), 1);
        assert_eq!(batch2.lines[0].text, "{\"c\":3}");
        assert_eq!(batch2.reset, None);
    }

    #[test]
    fn nothing_new_returns_empty() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, "x\n");
        let first = read_new_lines(&p, &Cursor::default(), 1024).expect("read");
        let second = read_new_lines(&p, &first.next, 1024).expect("read");
        assert!(second.lines.is_empty());
        assert_eq!(second.next, first.next);
    }

    #[test]
    fn truncated_file_restarts_from_zero() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, "one\ntwo\nthree\n");
        let first = read_new_lines(&p, &Cursor::default(), 1024).expect("read");
        // Same first line, but shorter than the stored offset.
        write(&p, "one\n");
        let second = read_new_lines(&p, &first.next, 1024).expect("read");
        assert_eq!(second.reset, Some(ResetReason::Truncated));
        assert_eq!(second.lines.len(), 1);
    }

    #[test]
    fn replaced_file_is_detected_by_first_line() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, "old-1\nold-2\n");
        let first = read_new_lines(&p, &Cursor::default(), 1024).expect("read");
        write(&p, "new-1\nnew-2\nnew-3\n");
        let second = read_new_lines(&p, &first.next, 1024).expect("read");
        assert_eq!(second.reset, Some(ResetReason::Replaced));
        assert_eq!(second.lines.len(), 3);
    }

    #[test]
    fn oversized_line_is_skipped_and_flagged() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, &format!("{}\nok\n", "x".repeat(5000)));
        let batch = read_new_lines(&p, &Cursor::default(), 1000).expect("read");
        assert_eq!(batch.lines.len(), 1);
        assert!(batch.lines[0].oversized);
        assert_eq!(batch.next.byte_offset, 5001);
        let rest = read_new_lines(&p, &batch.next, 1000).expect("read");
        assert_eq!(rest.lines[0].text, "ok");
    }

    #[test]
    fn crlf_is_trimmed() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("a.jsonl");
        write(&p, "a\r\nb\r\n");
        let batch = read_new_lines(&p, &Cursor::default(), 1024).expect("read");
        assert_eq!(batch.lines[0].text, "a");
        assert_eq!(batch.lines[1].text, "b");
    }
}
