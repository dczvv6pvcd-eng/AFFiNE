//! TOTP (RFC 6238) second factor with one-time recovery codes.
//!
//! A user with a confirmed TOTP enrolment does not get a session directly from
//! a password or magic-link sign-in. The first factor yields a short-lived
//! challenge in `runtime_states` instead, which `complete_login` exchanges for
//! a session once a valid code is supplied.

use aes_gcm::{
  Aes256Gcm, Nonce,
  aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand::{Rng, RngCore};
use serde::Serialize;
use sha2::Sha256;
use sqlx::{PgPool, Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::{
  RuntimeError, RuntimeResult, issuance,
  session::{LockedUser, decision_time, lock_user},
  types::{LoginResult, SessionIssueInput},
};

/// `runtime_states.purpose` of a pending second-factor sign-in.
pub(super) const LOGIN_PURPOSE: &str = "two_factor_login";
const LOGIN_CHALLENGE_TTL_SECONDS: i64 = 5 * 60;
/// Wrong codes allowed against one challenge before it is consumed.
const LOGIN_CHALLENGE_MAX_ATTEMPTS: i32 = 5;
/// Wrong codes in a row, across challenges, before the account's second factor
/// is locked.
const LOCK_THRESHOLD: i32 = 10;
const LOCK_SECONDS: i64 = 15 * 60;

const TOTP_STEP_SECONDS: i64 = 30;
const TOTP_DIGITS: u32 = 6;
/// Accepted clock skew, in steps, on either side of the current step.
const TOTP_SKEW_STEPS: i64 = 1;
const SECRET_BYTES: usize = 20;
const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_CODE_LEN: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

const SECRET_PREFIX: &str = "totp:v1:";
const KEY_INFO: &[u8] = b"AFFiNE/Auth/TwoFactor/v1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

type HmacSha1 = Hmac<sha1::Sha1>;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TwoFactorStatus {
  pub(super) enabled: bool,
  pub(super) enabled_at: Option<DateTime<Utc>>,
  pub(super) recovery_codes_remaining: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TwoFactorEnrollment {
  /// Base32 secret, for manual entry in an authenticator app.
  pub(super) secret: String,
  /// `otpauth://` URI, for a QR code.
  pub(super) uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TwoFactorRecoveryCodes {
  pub(super) recovery_codes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Sign-in

/// Issues a session, or a second-factor challenge when the user has a
/// confirmed TOTP enrolment. Used by the first-factor sign-in paths.
pub(super) async fn issue_or_challenge(
  tx: &mut Transaction<'_, Postgres>,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  user: &LockedUser,
  issue: SessionIssueInput,
  now: DateTime<Utc>,
  created: Option<bool>,
) -> RuntimeResult<LoginResult> {
  if !enabled(tx, user_id).await? {
    return issuance::issue(tx, config, user_id, user, issue, now, created).await;
  }
  let token = uuid::Uuid::new_v4().to_string();
  sqlx::query("INSERT INTO runtime_states(purpose,token_hash,lookup_key,payload,expires_at) VALUES($1,$2,$3,$4,$5)")
    .bind(LOGIN_PURPOSE)
    .bind(super::super::token_hash(&token))
    .bind(user_id)
    .bind(serde_json::json!({
      "userId": user_id,
      "authEpoch": user.auth_epoch,
      "client": issue_client(&issue),
      "created": created,
    }))
    .bind(now + Duration::seconds(LOGIN_CHALLENGE_TTL_SECONDS))
    .execute(&mut **tx)
    .await
    .map_err(|error| RuntimeError::database("create two factor login challenge", error))?;
  Ok(LoginResult {
    user: issuance::load_current_user(tx, user_id).await?,
    session_id: None,
    session_expires_at: None,
    exchange_code: None,
    created,
    two_factor_token: Some(token),
  })
}

/// Completes a second-factor challenge with a TOTP or recovery code.
pub(super) async fn complete_login(
  pool: &PgPool,
  config: &super::super::BackendRuntimeConfig,
  token: &str,
  code: &str,
  issue: SessionIssueInput,
) -> RuntimeResult<LoginResult> {
  let token_hash = super::super::token_hash(token);
  // Learn the user first, so the user row is locked before the challenge,
  // in the same order as the first-factor paths.
  let preview: Option<serde_json::Value> = sqlx::query_scalar(
    "SELECT payload FROM runtime_states WHERE purpose=$1 AND token_hash=$2 AND consumed_at IS NULL AND \
     expires_at>clock_timestamp()",
  )
  .bind(LOGIN_PURPOSE)
  .bind(&token_hash)
  .fetch_optional(pool)
  .await
  .map_err(|error| RuntimeError::database("load two factor login challenge", error))?;
  let user_id = preview
    .as_ref()
    .and_then(|value| value.get("userId"))
    .and_then(serde_json::Value::as_str)
    .ok_or_else(|| RuntimeError::invalid_state("invalid_two_factor_challenge"))?
    .to_string();

  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin two factor login", error))?;
  let user = lock_user(&mut tx, &user_id).await?;
  let now = decision_time(&mut tx).await?;
  let state = sqlx::query(
    "SELECT payload,attempts FROM runtime_states WHERE purpose=$1 AND token_hash=$2 AND consumed_at IS NULL AND \
     expires_at>$3 FOR UPDATE",
  )
  .bind(LOGIN_PURPOSE)
  .bind(&token_hash)
  .bind(now)
  .fetch_optional(&mut *tx)
  .await
  .map_err(|error| RuntimeError::database("lock two factor login challenge", error))?
  .ok_or_else(|| RuntimeError::invalid_state("invalid_two_factor_challenge"))?;
  let payload: serde_json::Value = state.get("payload");
  let attempts: i32 = state.get("attempts");
  let matches = payload.get("userId").and_then(serde_json::Value::as_str) == Some(user_id.as_str())
    && payload.get("authEpoch").and_then(serde_json::Value::as_i64) == Some(i64::from(user.auth_epoch))
    && payload.get("client").and_then(serde_json::Value::as_str) == Some(issue_client(&issue));
  if !matches || user.disabled || !enabled(&mut tx, &user_id).await? {
    consume_challenge(&mut tx, &token_hash, now).await?;
    tx.commit()
      .await
      .map_err(|error| RuntimeError::database("commit invalid two factor challenge", error))?;
    return Err(RuntimeError::invalid_state("invalid_two_factor_challenge"));
  }

  match check_code(&mut tx, config, &user_id, code, now, true).await? {
    CodeCheck::Accepted => {}
    rejected => {
      let next_attempts = attempts + 1;
      sqlx::query(
        "UPDATE runtime_states SET attempts=$3,consumed_at=CASE WHEN $4 THEN $5 ELSE NULL END,updated_at=$5 WHERE \
         purpose=$1 AND token_hash=$2",
      )
      .bind(LOGIN_PURPOSE)
      .bind(&token_hash)
      .bind(next_attempts)
      .bind(next_attempts >= LOGIN_CHALLENGE_MAX_ATTEMPTS)
      .bind(now)
      .execute(&mut *tx)
      .await
      .map_err(|error| RuntimeError::database("record two factor login failure", error))?;
      tx.commit()
        .await
        .map_err(|error| RuntimeError::database("commit two factor login failure", error))?;
      return Err(rejected.into_error());
    }
  }

  consume_challenge(&mut tx, &token_hash, now).await?;
  let created = payload.get("created").and_then(serde_json::Value::as_bool);
  let result = issuance::issue(&mut tx, config, &user_id, &user, issue, now, created).await?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit two factor login", error))?;
  Ok(result)
}

fn issue_client(issue: &SessionIssueInput) -> &'static str {
  match issue {
    SessionIssueInput::Cookie { .. } => "cookie",
    SessionIssueInput::Native { .. } => "native",
  }
}

async fn consume_challenge(
  tx: &mut Transaction<'_, Postgres>,
  token_hash: &str,
  now: DateTime<Utc>,
) -> RuntimeResult<()> {
  sqlx::query("UPDATE runtime_states SET consumed_at=$3,updated_at=$3 WHERE purpose=$1 AND token_hash=$2")
    .bind(LOGIN_PURPOSE)
    .bind(token_hash)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(|error| RuntimeError::database("consume two factor login challenge", error))?;
  Ok(())
}

// ---------------------------------------------------------------------------
// Enrolment and management

pub(super) async fn status(pool: &PgPool, user_id: &str) -> RuntimeResult<TwoFactorStatus> {
  let row = sqlx::query(
    r#"SELECT t.enabled_at,
              (SELECT count(*) FROM user_two_factor_recovery_codes r
                WHERE r.user_id=t.user_id AND r.used_at IS NULL) AS remaining
       FROM user_two_factors t WHERE t.user_id=$1"#,
  )
  .bind(user_id)
  .fetch_optional(pool)
  .await
  .map_err(|error| RuntimeError::database("load two factor status", error))?;
  let enabled_at: Option<DateTime<Utc>> = row.as_ref().and_then(|row| row.get("enabled_at"));
  Ok(TwoFactorStatus {
    enabled: enabled_at.is_some(),
    enabled_at,
    recovery_codes_remaining: match (&row, enabled_at) {
      (Some(row), Some(_)) => row.get("remaining"),
      _ => 0,
    },
  })
}

/// Starts (or restarts) an enrolment. The secret is not enforced until
/// `confirm_enrollment` has seen a valid code from it.
pub(super) async fn prepare_enrollment(
  pool: &PgPool,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  issuer: &str,
) -> RuntimeResult<TwoFactorEnrollment> {
  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin two factor enrollment", error))?;
  let user = lock_user(&mut tx, user_id).await?;
  if user.disabled {
    return Err(RuntimeError::invalid_state("invalid_auth_state"));
  }
  if enabled(&mut tx, user_id).await? {
    return Err(RuntimeError::invalid_state("two_factor_already_enabled"));
  }
  let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| RuntimeError::database("load two factor enrollment email", error))?;
  let mut secret = Zeroizing::new([0_u8; SECRET_BYTES]);
  rand::rng().fill_bytes(secret.as_mut());
  let envelope = SecretKey::derive(config.private_key.as_bytes())?.encrypt(secret.as_ref(), user_id)?;
  sqlx::query(
    r#"INSERT INTO user_two_factors(user_id,totp_secret,enabled_at,last_used_step,failed_attempts,locked_until)
       VALUES($1,$2,NULL,NULL,0,NULL)
       ON CONFLICT(user_id) DO UPDATE SET totp_secret=EXCLUDED.totp_secret,enabled_at=NULL,
         last_used_step=NULL,failed_attempts=0,locked_until=NULL,updated_at=CURRENT_TIMESTAMP"#,
  )
  .bind(user_id)
  .bind(envelope)
  .execute(&mut *tx)
  .await
  .map_err(|error| RuntimeError::database("store two factor enrollment", error))?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit two factor enrollment", error))?;
  let secret = base32(secret.as_ref());
  let uri = otpauth_uri(issuer, &email, &secret);
  Ok(TwoFactorEnrollment { secret, uri })
}

/// Turns a pending enrolment on, after a code from the new secret. Returns
/// the recovery codes, which are shown to the user once.
pub(super) async fn confirm_enrollment(
  pool: &PgPool,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  code: &str,
) -> RuntimeResult<TwoFactorRecoveryCodes> {
  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin two factor confirmation", error))?;
  lock_user(&mut tx, user_id).await?;
  let now = decision_time(&mut tx).await?;
  let row = sqlx::query("SELECT totp_secret,enabled_at FROM user_two_factors WHERE user_id=$1 FOR UPDATE")
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| RuntimeError::database("lock two factor enrollment", error))?
    .ok_or_else(|| RuntimeError::invalid_state("two_factor_not_enabled"))?;
  if row.get::<Option<DateTime<Utc>>, _>("enabled_at").is_some() {
    return Err(RuntimeError::invalid_state("two_factor_already_enabled"));
  }
  let secret =
    SecretKey::derive(config.private_key.as_bytes())?.decrypt(&row.get::<String, _>("totp_secret"), user_id)?;
  let Some(step) = parse_totp(code).and_then(|code| totp_match(&secret, code, now, None)) else {
    return Err(RuntimeError::invalid_state("wrong_two_factor_code"));
  };
  sqlx::query(
    "UPDATE user_two_factors SET enabled_at=$2,last_used_step=$3,failed_attempts=0,locked_until=NULL,updated_at=$2 \
     WHERE user_id=$1",
  )
  .bind(user_id)
  .bind(now)
  .bind(step)
  .execute(&mut *tx)
  .await
  .map_err(|error| RuntimeError::database("enable two factor", error))?;
  let codes = replace_recovery_codes(&mut tx, user_id).await?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit two factor confirmation", error))?;
  Ok(TwoFactorRecoveryCodes { recovery_codes: codes })
}

/// Turns the second factor off. Needs a current TOTP or recovery code.
pub(super) async fn disable(
  pool: &PgPool,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  code: &str,
) -> RuntimeResult<bool> {
  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin two factor disable", error))?;
  lock_user(&mut tx, user_id).await?;
  let now = decision_time(&mut tx).await?;
  if !enabled(&mut tx, user_id).await? {
    return Err(RuntimeError::invalid_state("two_factor_not_enabled"));
  }
  match check_code(&mut tx, config, user_id, code, now, true).await? {
    CodeCheck::Accepted => {}
    rejected => {
      tx.commit()
        .await
        .map_err(|error| RuntimeError::database("commit two factor disable failure", error))?;
      return Err(rejected.into_error());
    }
  }
  delete(&mut tx, user_id).await?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit two factor disable", error))?;
  Ok(true)
}

/// Replaces all recovery codes. Needs a current TOTP code.
pub(super) async fn regenerate_recovery_codes(
  pool: &PgPool,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  code: &str,
) -> RuntimeResult<TwoFactorRecoveryCodes> {
  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin recovery code regeneration", error))?;
  lock_user(&mut tx, user_id).await?;
  let now = decision_time(&mut tx).await?;
  if !enabled(&mut tx, user_id).await? {
    return Err(RuntimeError::invalid_state("two_factor_not_enabled"));
  }
  match check_code(&mut tx, config, user_id, code, now, false).await? {
    CodeCheck::Accepted => {}
    rejected => {
      tx.commit()
        .await
        .map_err(|error| RuntimeError::database("commit recovery code regeneration failure", error))?;
      return Err(rejected.into_error());
    }
  }
  let codes = replace_recovery_codes(&mut tx, user_id).await?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit recovery code regeneration", error))?;
  Ok(TwoFactorRecoveryCodes { recovery_codes: codes })
}

/// Removes a user's second factor without a code (administrators, lost device).
pub(super) async fn reset(pool: &PgPool, user_id: &str) -> RuntimeResult<bool> {
  let mut tx = pool
    .begin()
    .await
    .map_err(|error| RuntimeError::database("begin two factor reset", error))?;
  lock_user(&mut tx, user_id).await?;
  let removed = delete(&mut tx, user_id).await?;
  tx.commit()
    .await
    .map_err(|error| RuntimeError::database("commit two factor reset", error))?;
  Ok(removed)
}

async fn delete(tx: &mut Transaction<'_, Postgres>, user_id: &str) -> RuntimeResult<bool> {
  let deleted = sqlx::query("DELETE FROM user_two_factors WHERE user_id=$1")
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| RuntimeError::database("delete two factor", error))?;
  // Pending sign-in challenges of this user can not complete any more.
  sqlx::query(
    "UPDATE runtime_states SET consumed_at=clock_timestamp(),updated_at=clock_timestamp() WHERE purpose=$1 AND \
     lookup_key=$2 AND consumed_at IS NULL",
  )
  .bind(LOGIN_PURPOSE)
  .bind(user_id)
  .execute(&mut **tx)
  .await
  .map_err(|error| RuntimeError::database("consume two factor login challenges", error))?;
  Ok(deleted.rows_affected() > 0)
}

pub(super) async fn enabled(tx: &mut Transaction<'_, Postgres>, user_id: &str) -> RuntimeResult<bool> {
  let enabled: Option<bool> =
    sqlx::query_scalar("SELECT enabled_at IS NOT NULL FROM user_two_factors WHERE user_id=$1")
      .bind(user_id)
      .fetch_optional(&mut **tx)
      .await
      .map_err(|error| RuntimeError::database("load two factor enrollment", error))?;
  Ok(enabled.unwrap_or(false))
}

// ---------------------------------------------------------------------------
// Code checks

enum CodeCheck {
  Accepted,
  Rejected,
  Locked,
}

impl CodeCheck {
  fn into_error(self) -> RuntimeError {
    match self {
      Self::Locked => RuntimeError::invalid_state("two_factor_locked"),
      _ => RuntimeError::invalid_state("wrong_two_factor_code"),
    }
  }
}

/// Checks a TOTP code (or, with `allow_recovery`, a recovery code) against the
/// user's confirmed enrolment and records the outcome. The caller commits the
/// transaction in every case, so failures and lockouts are kept.
async fn check_code(
  tx: &mut Transaction<'_, Postgres>,
  config: &super::super::BackendRuntimeConfig,
  user_id: &str,
  code: &str,
  now: DateTime<Utc>,
  allow_recovery: bool,
) -> RuntimeResult<CodeCheck> {
  let row = sqlx::query(
    "SELECT totp_secret,last_used_step,failed_attempts,locked_until FROM user_two_factors WHERE user_id=$1 AND \
     enabled_at IS NOT NULL FOR UPDATE",
  )
  .bind(user_id)
  .fetch_optional(&mut **tx)
  .await
  .map_err(|error| RuntimeError::database("lock two factor", error))?
  .ok_or_else(|| RuntimeError::invalid_state("two_factor_not_enabled"))?;
  if row
    .get::<Option<DateTime<Utc>>, _>("locked_until")
    .is_some_and(|until| until > now)
  {
    return Ok(CodeCheck::Locked);
  }

  let accepted = if let Some(totp) = parse_totp(code) {
    let secret =
      SecretKey::derive(config.private_key.as_bytes())?.decrypt(&row.get::<String, _>("totp_secret"), user_id)?;
    match totp_match(&secret, totp, now, row.get("last_used_step")) {
      Some(step) => {
        sqlx::query("UPDATE user_two_factors SET last_used_step=$2 WHERE user_id=$1")
          .bind(user_id)
          .bind(step)
          .execute(&mut **tx)
          .await
          .map_err(|error| RuntimeError::database("record two factor step", error))?;
        true
      }
      None => false,
    }
  } else if allow_recovery {
    match normalize_recovery_code(code) {
      Some(normalized) => {
        sqlx::query(
          "UPDATE user_two_factor_recovery_codes SET used_at=$3 WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL",
        )
        .bind(user_id)
        .bind(super::super::token_hash(&normalized))
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|error| RuntimeError::database("use recovery code", error))?
        .rows_affected()
          == 1
      }
      None => false,
    }
  } else {
    false
  };

  if accepted {
    sqlx::query("UPDATE user_two_factors SET failed_attempts=0,locked_until=NULL,updated_at=$2 WHERE user_id=$1")
      .bind(user_id)
      .bind(now)
      .execute(&mut **tx)
      .await
      .map_err(|error| RuntimeError::database("reset two factor failures", error))?;
    return Ok(CodeCheck::Accepted);
  }

  let failures = row.get::<i32, _>("failed_attempts") + 1;
  let lock = failures >= LOCK_THRESHOLD;
  sqlx::query(
    "UPDATE user_two_factors SET failed_attempts=$2,locked_until=CASE WHEN $3 THEN $4 ELSE locked_until \
     END,updated_at=$5 WHERE user_id=$1",
  )
  .bind(user_id)
  .bind(if lock { 0 } else { failures })
  .bind(lock)
  .bind(now + Duration::seconds(LOCK_SECONDS))
  .bind(now)
  .execute(&mut **tx)
  .await
  .map_err(|error| RuntimeError::database("record two factor failure", error))?;
  Ok(if lock { CodeCheck::Locked } else { CodeCheck::Rejected })
}

async fn replace_recovery_codes(tx: &mut Transaction<'_, Postgres>, user_id: &str) -> RuntimeResult<Vec<String>> {
  sqlx::query("DELETE FROM user_two_factor_recovery_codes WHERE user_id=$1")
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(|error| RuntimeError::database("delete recovery codes", error))?;
  let codes = (0..RECOVERY_CODE_COUNT).map(|_| recovery_code()).collect::<Vec<_>>();
  for code in &codes {
    let normalized = normalize_recovery_code(code).expect("generated recovery codes are well-formed");
    sqlx::query("INSERT INTO user_two_factor_recovery_codes(user_id,code_hash) VALUES($1,$2)")
      .bind(user_id)
      .bind(super::super::token_hash(&normalized))
      .execute(&mut **tx)
      .await
      .map_err(|error| RuntimeError::database("store recovery code", error))?;
  }
  Ok(codes)
}

// ---------------------------------------------------------------------------
// TOTP, recovery codes, secret storage

pub(super) fn hotp(secret: &[u8], counter: u64) -> u32 {
  let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any length");
  mac.update(&counter.to_be_bytes());
  let digest = mac.finalize().into_bytes();
  let offset = usize::from(digest[digest.len() - 1] & 0x0f);
  let binary = u32::from_be_bytes([
    digest[offset] & 0x7f,
    digest[offset + 1],
    digest[offset + 2],
    digest[offset + 3],
  ]);
  binary % 10_u32.pow(TOTP_DIGITS)
}

/// The accepted step for `code` around `now`, if any. Steps at or before
/// `last_used_step` are refused, so one code can not be used twice.
fn totp_match(secret: &[u8], code: u32, now: DateTime<Utc>, last_used_step: Option<i64>) -> Option<i64> {
  let current = now.timestamp().div_euclid(TOTP_STEP_SECONDS);
  let mut accepted = None;
  // Compare every candidate, so the time taken does not depend on which
  // matched.
  for step in (current - TOTP_SKEW_STEPS)..=(current + TOTP_SKEW_STEPS) {
    if step < 0 || last_used_step.is_some_and(|last| step <= last) {
      continue;
    }
    let expected = hotp(secret, step as u64);
    if bool::from(expected.to_be_bytes()[..].ct_eq(&code.to_be_bytes()[..])) && accepted.is_none() {
      accepted = Some(step);
    }
  }
  accepted
}

fn parse_totp(code: &str) -> Option<u32> {
  let digits = code.chars().filter(|char| !char.is_whitespace()).collect::<String>();
  if digits.len() == TOTP_DIGITS as usize && digits.bytes().all(|byte| byte.is_ascii_digit()) {
    digits.parse().ok()
  } else {
    None
  }
}

fn recovery_code() -> String {
  let mut rng = rand::rng();
  let chars = (0..RECOVERY_CODE_LEN)
    .map(|_| char::from(RECOVERY_ALPHABET[rng.random_range(0..RECOVERY_ALPHABET.len())]))
    .collect::<String>();
  format!(
    "{}-{}",
    &chars[..RECOVERY_CODE_LEN / 2],
    &chars[RECOVERY_CODE_LEN / 2..]
  )
}

fn normalize_recovery_code(code: &str) -> Option<String> {
  let normalized = code
    .chars()
    .filter(|char| !char.is_whitespace() && *char != '-')
    .map(|char| char.to_ascii_lowercase())
    .collect::<String>();
  (normalized.len() == RECOVERY_CODE_LEN && normalized.bytes().all(|byte| RECOVERY_ALPHABET.contains(&byte)))
    .then_some(normalized)
}

fn base32(bytes: &[u8]) -> String {
  const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let mut output = String::with_capacity(bytes.len().div_ceil(5) * 8);
  let (mut buffer, mut bits) = (0_u32, 0_u32);
  for byte in bytes {
    buffer = (buffer << 8) | u32::from(*byte);
    bits += 8;
    while bits >= 5 {
      bits -= 5;
      output.push(char::from(ALPHABET[((buffer >> bits) & 0x1f) as usize]));
    }
    buffer &= (1 << bits) - 1;
  }
  if bits > 0 {
    output.push(char::from(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize]));
  }
  output
}

fn otpauth_uri(issuer: &str, account: &str, secret: &str) -> String {
  let encode = |value: &str| -> String { url::form_urlencoded::byte_serialize(value.as_bytes()).collect() };
  // Labels are path segments: a space must be %20, not '+'.
  let label = format!("{}:{}", encode(issuer), encode(account)).replace('+', "%20");
  format!(
    "otpauth://totp/{label}?secret={secret}&issuer={}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}",
    encode(issuer)
  )
}

struct SecretKey(Zeroizing<[u8; 32]>);

impl SecretKey {
  fn derive(private_key: &[u8]) -> RuntimeResult<Self> {
    if private_key.is_empty() {
      return Err(RuntimeError::invalid_state("two factor encryption key is unavailable"));
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(None, private_key)
      .expand(KEY_INFO, key.as_mut())
      .map_err(|_| RuntimeError::invalid_state("two factor encryption key is unavailable"))?;
    Ok(Self(key))
  }

  fn encrypt(&self, secret: &[u8], user_id: &str) -> RuntimeResult<String> {
    let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(self.0.as_slice())
      .map_err(|_| RuntimeError::invalid_state("two factor encryption key is unavailable"))?;
    let mut nonce = [0_u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let aad = aad(user_id);
    let ciphertext = cipher
      .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: &aad })
      .map_err(|_| RuntimeError::invalid_state("two factor encryption failed"))?;
    let mut body = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ciphertext);
    let encoded = URL_SAFE_NO_PAD.encode(&body);
    body.zeroize();
    Ok(format!("{SECRET_PREFIX}{encoded}"))
  }

  fn decrypt(&self, envelope: &str, user_id: &str) -> RuntimeResult<Zeroizing<Vec<u8>>> {
    let unavailable = || RuntimeError::invalid_state("two factor secret is unavailable");
    let encoded = envelope.strip_prefix(SECRET_PREFIX).ok_or_else(unavailable)?;
    let body = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| unavailable())?);
    if body.len() < NONCE_LEN + TAG_LEN {
      return Err(unavailable());
    }
    let (nonce, ciphertext) = body.split_at(NONCE_LEN);
    let aad = aad(user_id);
    let cipher = <Aes256Gcm as AeadKeyInit>::new_from_slice(self.0.as_slice())
      .map_err(|_| RuntimeError::invalid_state("two factor encryption key is unavailable"))?;
    cipher
      .decrypt(
        Nonce::from_slice(nonce),
        Payload {
          msg: ciphertext,
          aad: &aad,
        },
      )
      .map(Zeroizing::new)
      .map_err(|_| unavailable())
  }
}

fn aad(user_id: &str) -> Vec<u8> {
  format!("affine:two-factor:{user_id}").into_bytes()
}

#[cfg(test)]
mod unit_tests {
  use super::*;

  #[test]
  fn hotp_matches_rfc4226_vectors() {
    // RFC 4226, appendix D: secret "12345678901234567890".
    let secret = b"12345678901234567890";
    let expected = [
      755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489,
    ];
    for (counter, value) in expected.iter().enumerate() {
      assert_eq!(hotp(secret, counter as u64), *value);
    }
  }

  #[test]
  fn totp_matches_rfc6238_sha1_vector_and_refuses_reuse() {
    // RFC 6238, appendix B, SHA-1, T = 59 s: 94287082 (8 digits) -> 287082 (6
    // digits).
    let secret = b"12345678901234567890";
    let now = DateTime::from_timestamp(59, 0).unwrap();
    assert_eq!(totp_match(secret, 287082, now, None), Some(1));
    assert_eq!(totp_match(secret, 287082, now, Some(1)), None);
    assert_eq!(totp_match(secret, 287083, now, None), None);
    // One step of skew is accepted on either side.
    let later = DateTime::from_timestamp(59 + 30, 0).unwrap();
    assert_eq!(totp_match(secret, 287082, later, None), Some(1));
    let much_later = DateTime::from_timestamp(59 + 90, 0).unwrap();
    assert_eq!(totp_match(secret, 287082, much_later, None), None);
  }

  #[test]
  fn codes_are_parsed_and_normalized() {
    assert_eq!(parse_totp("123 456"), Some(123456));
    assert_eq!(parse_totp("012345"), Some(12345));
    assert_eq!(parse_totp("12345"), None);
    assert_eq!(parse_totp("abcdef"), None);
    let code = recovery_code();
    assert_eq!(code.len(), RECOVERY_CODE_LEN + 1);
    assert_eq!(
      normalize_recovery_code(&code.to_uppercase()),
      normalize_recovery_code(&code)
    );
    assert!(normalize_recovery_code(&code).is_some());
    assert_eq!(normalize_recovery_code("123456"), None);
  }

  #[test]
  fn base32_and_uri() {
    assert_eq!(base32(b"12345678901234567890"), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(base32(b"f"), "MY");
    assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    let uri = otpauth_uri("AFFiNE Cloud", "a+b@example.com", "ABC");
    assert_eq!(
      uri,
      "otpauth://totp/AFFiNE%20Cloud:a%2Bb%40example.com?secret=ABC&issuer=AFFiNE+Cloud&algorithm=SHA1&digits=6&\
       period=30"
    );
  }

  #[test]
  fn secrets_are_bound_to_the_user() {
    let key = SecretKey::derive(b"unit-test-private-key").unwrap();
    let envelope = key.encrypt(b"secret-bytes", "user-a").unwrap();
    assert!(envelope.starts_with(SECRET_PREFIX));
    assert_eq!(key.decrypt(&envelope, "user-a").unwrap().as_slice(), b"secret-bytes");
    assert!(key.decrypt(&envelope, "user-b").is_err());
    let other = SecretKey::derive(b"another-private-key").unwrap();
    assert!(other.decrypt(&envelope, "user-a").is_err());
  }
}
