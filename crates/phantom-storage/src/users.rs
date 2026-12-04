//! Dashboard users. Only Argon2 PHC hashes are stored; hashing lives in `phantom-api`.

use std::fmt;

use chrono::{DateTime, Utc};
use phantom_api_contracts::Role;
use phantom_domain::ids::{new_id, USER};
use sqlx::PgPool;

use crate::error::{corrupt, is_unique_violation, Result, StorageError};

#[derive(Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub disabled: bool,
}

impl fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"<redacted>")
            .field("role", &self.role)
            .field("disabled", &self.disabled)
            .finish()
    }
}

type Row = (String, String, String, String, bool);

fn to_record((id, username, password_hash, role, disabled): Row) -> Result<UserRecord> {
    Ok(UserRecord { role: Role::parse(&role).ok_or_else(|| corrupt("role", &role))?, id, username, password_hash, disabled })
}

pub async fn create(pool: &PgPool, username: &str, password_hash: &str, role: Role, now: DateTime<Utc>) -> Result<String> {
    let id = new_id(USER);
    let r = sqlx::query("INSERT INTO users (id, username, password_hash, role, created_at) VALUES ($1, $2, $3, $4, $5)")
        .bind(&id)
        .bind(username)
        .bind(password_hash)
        .bind(role.as_str())
        .bind(now)
        .execute(pool)
        .await;
    match r {
        Ok(_) => Ok(id),
        Err(e) if is_unique_violation(&e) => Err(StorageError::Conflict(format!("user {username} exists"))),
        Err(e) => Err(e.into()),
    }
}

pub async fn by_username(pool: &PgPool, username: &str) -> Result<Option<UserRecord>> {
    let row: Option<Row> =
        sqlx::query_as("SELECT id, username, password_hash, role, disabled FROM users WHERE username = $1")
            .bind(username)
            .fetch_optional(pool)
            .await?;
    row.map(to_record).transpose()
}

pub async fn by_id(pool: &PgPool, id: &str) -> Result<Option<UserRecord>> {
    let row: Option<Row> = sqlx::query_as("SELECT id, username, password_hash, role, disabled FROM users WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(to_record).transpose()
}
