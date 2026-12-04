//! Authentication with axum-login (sessions in PostgreSQL via tower-sessions) and
//! Argon2id password hashes. Roles are checked on every request by [`require`].

use std::fmt;
use std::sync::OnceLock;

use argon2::{password_hash, Argon2, PasswordHasher, PasswordVerifier};
use axum_login::{AuthUser, AuthnBackend, UserId};
use phantom_api_contracts::{Me, Role};
use phantom_storage::users::{self, UserRecord};
use phantom_storage::{PgPool, StorageError};
use thiserror::Error;

use crate::error::ApiError;

pub const MIN_PASSWORD_LEN: usize = 12;

#[derive(Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub role: Role,
    password_hash: String,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User").field("id", &self.id).field("username", &self.username).field("role", &self.role).finish()
    }
}

impl From<UserRecord> for User {
    fn from(r: UserRecord) -> Self {
        User { id: r.id, username: r.username, role: r.role, password_hash: r.password_hash }
    }
}

impl User {
    pub fn me(&self) -> Me {
        Me { id: self.id.clone(), username: self.username.clone(), role: self.role }
    }
}

impl AuthUser for User {
    type Id = String;

    fn id(&self) -> String {
        self.id.clone()
    }

    /// Sessions are bound to the password hash: changing a password ends them.
    fn session_auth_hash(&self) -> &[u8] {
        self.password_hash.as_bytes()
    }
}

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("username", &self.username).field("password", &"<redacted>").finish()
    }
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("password hashing: {0}")]
    Hash(String),
    #[error(transparent)]
    Join(#[from] tokio::task::JoinError),
}

#[derive(Clone)]
pub struct Backend {
    pool: PgPool,
}

impl Backend {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AuthnBackend for Backend {
    type User = User;
    type Credentials = Credentials;
    type Error = AuthError;

    async fn authenticate(&self, creds: Credentials) -> Result<Option<User>, AuthError> {
        let record = users::by_username(&self.pool, &creds.username).await?;
        // Verify against a dummy hash when the user is unknown or disabled, so the
        // response time does not reveal which usernames exist.
        let (hash, candidate) = match record {
            Some(r) if !r.disabled => (r.password_hash.clone(), Some(r)),
            _ => (dummy_hash()?.to_owned(), None),
        };
        let password = creds.password;
        let valid = tokio::task::spawn_blocking(move || verify_password(&password, &hash)).await??;
        Ok(candidate.filter(|_| valid).map(User::from))
    }

    async fn get_user(&self, id: &UserId<Self>) -> Result<Option<User>, AuthError> {
        let record = users::by_id(&self.pool, id).await?;
        Ok(record.filter(|r| !r.disabled).map(User::from))
    }
}

pub type AuthSession = axum_login::AuthSession<Backend>;

/// The signed-in user, if their role allows `required`.
pub async fn require(session: &AuthSession, required: Role) -> Result<User, ApiError> {
    let user = session.user().await.ok_or_else(ApiError::unauthorized)?;
    if !user.role.allows(required) {
        return Err(ApiError::forbidden());
    }
    Ok(user)
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Hash(e.to_string()))
}

/// `Ok(false)` for a wrong password; `Err` only for a malformed stored hash.
pub fn verify_password(password: &str, phc: &str) -> Result<bool, AuthError> {
    match Argon2::default().verify_password(password.as_bytes(), phc) {
        Ok(()) => Ok(true),
        Err(password_hash::Error::PasswordInvalid) => Ok(false),
        Err(e) => Err(AuthError::Hash(e.to_string())),
    }
}

fn dummy_hash() -> Result<&'static str, AuthError> {
    static DUMMY: OnceLock<String> = OnceLock::new();
    if let Some(h) = DUMMY.get() {
        return Ok(h);
    }
    let h = hash_password("phantom-dummy-password-for-timing")?;
    Ok(DUMMY.get_or_init(|| h))
}

pub fn valid_username(u: &str) -> bool {
    !u.is_empty() && u.len() <= 64 && u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_then_verify() {
        let h = hash_password("correct horse battery").expect("hash");
        assert!(h.starts_with("$argon2id$"), "{h}");
        assert_eq!(verify_password("correct horse battery", &h).ok(), Some(true));
        assert_eq!(verify_password("wrong password!!", &h).ok(), Some(false));
    }

    #[test]
    fn malformed_hash_is_an_error_not_a_match() {
        assert!(verify_password("x", "not-a-phc-string").is_err());
    }

    #[test]
    fn usernames_are_restricted() {
        assert!(valid_username("amirtha.k"));
        assert!(!valid_username(""));
        assert!(!valid_username("a b"));
        assert!(!valid_username(&"a".repeat(65)));
    }

    #[test]
    fn debug_output_hides_secrets() {
        let c = Credentials { username: "u".into(), password: "hunter2hunter2".into() };
        assert!(!format!("{c:?}").contains("hunter2"));
        let u = User { id: "usr_1".into(), username: "u".into(), role: Role::Admin, password_hash: "$argon2id$x".into() };
        assert!(!format!("{u:?}").contains("argon2"));
    }
}
