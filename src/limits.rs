//! Named payload, collection, pagination, and timeout limits for remote storage.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::RemoteStorageError;

/// Default per-operation remote I/O deadline in milliseconds (`10s`).
pub const DEFAULT_OPERATION_TIMEOUT_MS: u64 = 10_000;

/// Maximum permitted per-operation remote I/O deadline in milliseconds (`120s`).
pub const MAX_OPERATION_TIMEOUT_MS: u64 = 120_000;

/// Default maximum serialized JSON payload size in bytes (`4 MiB`).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on serialized JSON payload size in bytes (`16 MiB`).
pub const HARD_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum immutable content blob size in bytes (`16 MiB`).
pub const DEFAULT_MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on immutable content blob size in bytes (`64 MiB`).
pub const HARD_MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum canonical transcript messages returned in one load.
pub const DEFAULT_MAX_TRANSCRIPT_MESSAGES: usize = 50_000;

/// Hard upper bound on canonical transcript messages returned in one load.
pub const HARD_MAX_TRANSCRIPT_MESSAGES: usize = 200_000;

/// Default maximum execution journal entries returned in one load.
pub const DEFAULT_MAX_JOURNAL_ENTRIES: usize = 100_000;

/// Hard upper bound on execution journal entries returned in one load.
pub const HARD_MAX_JOURNAL_ENTRIES: usize = 500_000;

/// Default maximum page size for paginated session listings.
pub const DEFAULT_MAX_LIST_PAGE_SIZE: usize = 200;

/// Hard upper bound on page size for paginated session listings.
pub const HARD_MAX_LIST_PAGE_SIZE: usize = 1_000;

/// Default Redis `SCAN COUNT` hint per iteration.
pub const DEFAULT_REDIS_SCAN_COUNT: u32 = 500;

/// Hard upper bound on Redis `SCAN COUNT` per iteration.
pub const MAX_REDIS_SCAN_COUNT: u32 = 5_000;

/// Maximum `SCAN` loop iterations permitted before aborting fail-closed.
pub const MAX_REDIS_SCAN_ITERATIONS: usize = 10_000;

/// Maximum byte length of a Redis namespace prefix.
pub const MAX_REDIS_PREFIX_BYTES: usize = 128;

/// Maximum byte length of a validated SQL table name (PostgreSQL `NAMEDATALEN - 1` / MySQL `64`).
pub const MAX_SQL_IDENTIFIER_BYTES: usize = 63;

/// Maximum byte length of a validated SQL table prefix so all suffixed table names fit within
/// [`MAX_SQL_IDENTIFIER_BYTES`].
pub const MAX_SQL_TABLE_PREFIX_BYTES: usize = 32;

/// Maximum byte length of a session title.
pub const MAX_TITLE_BYTES: usize = 1_024;

/// Maximum retention outbox records accepted in one atomic exchange commit.
pub const MAX_RETENTION_BATCH: usize = 256;

/// Validated operational bounds and deadlines enforced by remote storage backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLimits {
    /// Deadline applied to every remote backend request in milliseconds.
    pub operation_timeout_ms: u64,
    /// Maximum byte size of any single serialized header, message, journal, or retention JSON blob.
    pub max_payload_bytes: usize,
    /// Maximum byte size of any immutable content blob.
    pub max_blob_bytes: usize,
    /// Maximum number of canonical messages returned by `load_transcript`.
    pub max_transcript_messages: usize,
    /// Maximum number of journal entries returned by `load_journal`.
    pub max_journal_entries: usize,
    /// Maximum number of sessions returned per `list_sessions` page.
    pub max_list_page_size: usize,
    /// Redis `SCAN COUNT` batch size hint.
    pub redis_scan_count: u32,
}

impl Default for StorageLimits {
    fn default() -> Self {
        Self {
            operation_timeout_ms: DEFAULT_OPERATION_TIMEOUT_MS,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_transcript_messages: DEFAULT_MAX_TRANSCRIPT_MESSAGES,
            max_journal_entries: DEFAULT_MAX_JOURNAL_ENTRIES,
            max_list_page_size: DEFAULT_MAX_LIST_PAGE_SIZE,
            redis_scan_count: DEFAULT_REDIS_SCAN_COUNT,
        }
    }
}

impl StorageLimits {
    /// Validate that every configured limit is strictly positive and within compiled hard caps.
    pub fn validate(&self) -> Result<(), RemoteStorageError> {
        check_u64_range(
            "operation_timeout_ms",
            self.operation_timeout_ms,
            1,
            MAX_OPERATION_TIMEOUT_MS,
        )?;
        check_usize_range(
            "max_payload_bytes",
            self.max_payload_bytes,
            1,
            HARD_MAX_PAYLOAD_BYTES,
        )?;
        check_usize_range(
            "max_blob_bytes",
            self.max_blob_bytes,
            1,
            HARD_MAX_BLOB_BYTES,
        )?;
        check_usize_range(
            "max_transcript_messages",
            self.max_transcript_messages,
            1,
            HARD_MAX_TRANSCRIPT_MESSAGES,
        )?;
        check_usize_range(
            "max_journal_entries",
            self.max_journal_entries,
            1,
            HARD_MAX_JOURNAL_ENTRIES,
        )?;
        check_usize_range(
            "max_list_page_size",
            self.max_list_page_size,
            1,
            HARD_MAX_LIST_PAGE_SIZE,
        )?;
        check_u64_range(
            "redis_scan_count",
            u64::from(self.redis_scan_count),
            1,
            u64::from(MAX_REDIS_SCAN_COUNT),
        )?;
        Ok(())
    }

    /// Return the configured operation deadline as a [`Duration`].
    pub const fn operation_timeout(&self) -> Duration {
        Duration::from_millis(self.operation_timeout_ms)
    }

    /// Reject a serialized payload if its length exceeds `max_payload_bytes`.
    pub fn check_payload_bytes(
        &self,
        label: &'static str,
        actual: usize,
    ) -> Result<(), RemoteStorageError> {
        if actual > self.max_payload_bytes {
            return Err(RemoteStorageError::PayloadLimitExceeded {
                label,
                limit: self.max_payload_bytes,
                actual,
            });
        }
        Ok(())
    }

    /// Reject an immutable blob payload if its length exceeds `max_blob_bytes`.
    pub fn check_blob_bytes(&self, actual: usize) -> Result<(), RemoteStorageError> {
        if actual > self.max_blob_bytes {
            return Err(RemoteStorageError::PayloadLimitExceeded {
                label: "blob",
                limit: self.max_blob_bytes,
                actual,
            });
        }
        Ok(())
    }

    /// Reject a collection length if it exceeds `limit`.
    pub fn check_collection_len(
        label: &'static str,
        actual: usize,
        limit: usize,
    ) -> Result<(), RemoteStorageError> {
        if actual > limit {
            return Err(RemoteStorageError::PayloadLimitExceeded {
                label,
                limit,
                actual,
            });
        }
        Ok(())
    }

    /// Clamp a requested pagination limit to `[0, max_list_page_size]`.
    pub fn clamp_page_limit(&self, requested: usize) -> usize {
        requested.min(self.max_list_page_size)
    }
}

fn check_u64_range(
    field: &'static str,
    value: u64,
    min_value: u64,
    max_value: u64,
) -> Result<(), RemoteStorageError> {
    if value < min_value || value > max_value {
        return Err(RemoteStorageError::LimitOutOfBounds {
            field,
            reason: format!("expected value in [{min_value}, {max_value}], got {value}"),
        });
    }
    Ok(())
}

fn check_usize_range(
    field: &'static str,
    value: usize,
    min_value: usize,
    max_value: usize,
) -> Result<(), RemoteStorageError> {
    if value < min_value || value > max_value {
        return Err(RemoteStorageError::LimitOutOfBounds {
            field,
            reason: format!("expected value in [{min_value}, {max_value}], got {value}"),
        });
    }
    Ok(())
}
