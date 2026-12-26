//! `oms-storage-remote` — Opt-in remote PostgreSQL/MySQL and Redis fenced session storage
//! backends implementing `oms_sdk::SessionStore` (RFC-0001 §4.4 Slot 4, `R14`).
//!
//! # Security & Fencing Guarantees
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Classified as [`oms_contracts::TrustClass::PrivilegedService`]: rejects project-level
//!   configuration sources (`.oms/config.toml`), verifies trusted local user config roots via
//!   `oms-platform-user`, mandates TLS `Require` or `VerifyFull` on non-loopback endpoints,
//!   rejects plaintext credentials embedded in URLs, binds credentials through opaque
//!   [`oms_contracts::SecretHandleId`] and zeroized [`ProtectedSecret`] (`ZeroizeOnDrop` with
//!   redacted `Debug`), and applies SSRF hostname/IP validation.
//! - Every mutating operation drives fencing admission through the Verus-verified
//!   [`oms_kernel::check_fenced_cas`] predicate (`observed_rev == expected_rev && lease_holder
//!   == writer_id && lease_epoch == expected_lease_epoch && lease_valid && move_state == Active`),
//!   enforced atomically inside SQL transactions (`SqlSessionStore`) or Redis Lua CAS scripts
//!   (`RedisSessionStore`).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod config;
pub mod error;
pub mod fencing;
pub mod limits;
#[cfg(feature = "redis")]
pub mod redis;
#[cfg(feature = "sql")]
pub mod sql;

#[cfg(feature = "redis")]
pub use crate::redis::{
    RedisBackendPort, RedisKeyspace, RedisScanPage, RedisScript, RedisScriptId, RedisSessionStore,
    RedisValue, literal_redis_glob,
};
#[cfg(feature = "sql")]
pub use crate::sql::{
    SqlBackendPort, SqlDialect, SqlDialectQueries, SqlParam, SqlRow, SqlSessionStore, SqlStatement,
    SqlStatementId, SqlTableNames, SqlTransactionPort, SqlValue,
};
pub use crate::{
    config::{
        BackendNamespace, ConfigSource, CredentialBinding, DEFAULT_REDIS_KEY_PREFIX,
        DEFAULT_SQL_TABLE_PREFIX, EndpointSecurityPolicy, MAX_ENDPOINT_URL_BYTES, MAX_SECRET_BYTES,
        MAX_USERNAME_BYTES, ProtectedSecret, REMOTE_STORAGE_TRUST_CLASS, RemoteBackendKind,
        RemoteEndpoint, RemoteStorageConfig, RemoteStorageConfigSpec, TlsMode,
        validate_redis_key_prefix, validate_resolved_ip, validate_sql_table_prefix,
    },
    error::RemoteStorageError,
    fencing::{
        CONTEXT_BLOB_SCOPE_PREFIX, LeaseStatus, ObservedSessionFence, RemoteMoveState,
        SessionListItem, SessionPage, UNSCOPED_BLOB_SCOPE, context_blob_scope, evaluate_fenced_cas,
        evaluate_lease_only_fence, session_blob_scope,
    },
    limits::{
        DEFAULT_MAX_BLOB_BYTES, DEFAULT_MAX_JOURNAL_ENTRIES, DEFAULT_MAX_LIST_PAGE_SIZE,
        DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_TRANSCRIPT_MESSAGES, DEFAULT_OPERATION_TIMEOUT_MS,
        DEFAULT_REDIS_SCAN_COUNT, HARD_MAX_BLOB_BYTES, HARD_MAX_JOURNAL_ENTRIES,
        HARD_MAX_LIST_PAGE_SIZE, HARD_MAX_PAYLOAD_BYTES, HARD_MAX_TRANSCRIPT_MESSAGES,
        MAX_OPERATION_TIMEOUT_MS, MAX_REDIS_PREFIX_BYTES, MAX_REDIS_SCAN_COUNT,
        MAX_REDIS_SCAN_ITERATIONS, MAX_RETENTION_BATCH, MAX_SQL_IDENTIFIER_BYTES,
        MAX_SQL_TABLE_PREFIX_BYTES, MAX_TITLE_BYTES, StorageLimits,
    },
};
