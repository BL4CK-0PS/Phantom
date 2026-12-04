//! Keyset pagination. Cursors are opaque to clients: `<RFC 3339 time>~<id>`.

use chrono::{DateTime, SecondsFormat, Utc};
use phantom_api_contracts::{Page, DEFAULT_LIMIT, MAX_LIMIT};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeCursor {
    pub at: DateTime<Utc>,
    pub id: String,
}

impl TimeCursor {
    pub fn encode(&self) -> String {
        format!("{}~{}", self.at.to_rfc3339_opts(SecondsFormat::Micros, true), self.id)
    }

    /// `None` for anything that is not a cursor this server produced.
    pub fn decode(s: &str) -> Option<Self> {
        let (at, id) = s.split_once('~')?;
        let at = DateTime::parse_from_rfc3339(at).ok()?.with_timezone(&Utc);
        let valid_id = !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        valid_id.then(|| TimeCursor { at, id: id.to_owned() })
    }
}

pub fn clamp_limit(limit: Option<i64>) -> i64 {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

/// `rows` were fetched with `LIMIT limit + 1`; the extra row only signals a next page.
pub fn into_page<T>(mut rows: Vec<T>, limit: i64, cursor_of: impl Fn(&T) -> String) -> Page<T> {
    let limit = usize::try_from(limit).unwrap_or(0);
    let next_cursor = if rows.len() > limit {
        rows.truncate(limit);
        rows.last().map(cursor_of)
    } else {
        None
    };
    Page { items: rows, next_cursor }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trips() {
        let c = TimeCursor { at: DateTime::from_timestamp(1_796_364_000, 123_456_000).unwrap_or_default(), id: "evt_01JF".into() };
        assert_eq!(TimeCursor::decode(&c.encode()), Some(c));
    }

    #[test]
    fn hostile_cursors_are_rejected() {
        assert_eq!(TimeCursor::decode("nonsense"), None);
        assert_eq!(TimeCursor::decode("2026-12-04T06:00:00Z~"), None);
        assert_eq!(TimeCursor::decode("2026-12-04T06:00:00Z~x' OR 1=1 --"), None);
        assert_eq!(TimeCursor::decode("yesterday~evt_1"), None);
    }

    #[test]
    fn limit_is_clamped() {
        assert_eq!(clamp_limit(None), DEFAULT_LIMIT);
        assert_eq!(clamp_limit(Some(0)), 1);
        assert_eq!(clamp_limit(Some(10_000)), MAX_LIMIT);
    }

    #[test]
    fn page_sets_cursor_only_when_more_rows_exist() {
        let p = into_page(vec![1, 2, 3], 2, |n| n.to_string());
        assert_eq!(p.items, vec![1, 2]);
        assert_eq!(p.next_cursor.as_deref(), Some("2"));
        let p = into_page(vec![1, 2], 2, |n| n.to_string());
        assert_eq!(p.next_cursor, None);
    }
}
