//! PostgreSQL and MySQL wire/driver dialect DDL and parameterized fenced-CAS SQL statements.

use serde::{Deserialize, Serialize};

use crate::{
    config::{RemoteBackendKind, validate_sql_table_prefix},
    error::RemoteStorageError,
    limits::MAX_SQL_IDENTIFIER_BYTES,
};

/// Supported remote SQL dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlDialect {
    /// PostgreSQL (`$1..$N` placeholders, `BYTEA`, `ON CONFLICT`, `FOR UPDATE`).
    Postgres,
    /// MySQL / MariaDB (`?` placeholders, `LONGBLOB`, `InnoDB`, `utf8mb4_bin`, `FOR UPDATE`).
    MySql,
}

impl SqlDialect {
    /// Canonical lowercase dialect label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
        }
    }

    /// Corresponding [`RemoteBackendKind`].
    pub const fn backend_kind(self) -> RemoteBackendKind {
        match self {
            Self::Postgres => RemoteBackendKind::Postgres,
            Self::MySql => RemoteBackendKind::MySql,
        }
    }

    fn placeholder(self, position: usize) -> String {
        match self {
            Self::Postgres => format!("${position}"),
            Self::MySql => "?".to_owned(),
        }
    }
}

/// Stable identifier tagging every parameterized SQL statement issued by [`crate::SqlSessionStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlStatementId {
    /// Load `header_json` by `session_id`.
    LoadHeader,
    /// Acquire `FOR UPDATE` row lock on `sessions` for fenced CAS evaluation.
    LockSessionForFence,
    /// Insert a brand-new session header row with initial active lease.
    InsertSession,
    /// Atomic fenced CAS update requiring `move_state = 'Active'`.
    FencedCasUpdateActiveSession,
    /// Atomic fenced CAS update allowing `move_state IN ('Active', 'Frozen')` for freeze/unfreeze.
    FencedCasUpdateFreezeState,
    /// Atomic fenced CAS update setting an explicit `move_state` value.
    FencedCasUpdateMoveStateExplicit,
    /// Atomically replace active write lease with strictly greater `lease_epoch`.
    ReplaceLease,
    /// Invalidate active lease (`lease_valid = 0`).
    InvalidateLease,
    /// Update session title inside an already fenced transaction.
    UpdateTitle,
    /// Read optional session title by `session_id`.
    GetTitle,
    /// Read session lease & move-state metadata.
    GetLeaseStatus,
    /// Load ordered execution journal entries with row cap.
    LoadJournal,
    /// Read highest persisted `journal_seq` for a session.
    MaxJournalSeq,
    /// Insert one durable execution journal entry.
    InsertJournalEntry,
    /// Load ordered canonical transcript messages for `(session_id, branch_id)` with row cap.
    LoadTranscript,
    /// Verify that a referenced `parent_entry_id` exists in the session transcript.
    CheckParentEntryExists,
    /// Insert one canonical transcript message.
    InsertCanonicalMessage,
    /// Idempotently enqueue a retention outbox record.
    InsertRetentionRecord,
    /// Load unacknowledged (`Requested`) retention outbox records for a session.
    LoadPendingRetention,
    /// Load a single retention record for acknowledgment.
    LoadRetentionByKey,
    /// Transition a retention record from `Requested` to `Acknowledged` while session is `Active`.
    AckRetention,
    /// Read immutable blob bytes and SHA-256 hex digest by `blob_ref`.
    LoadBlob,
    /// Check whether a specific scope is authorized to read `blob_ref`.
    CheckBlobScope,
    /// Check whether any of three scopes (`session`, `context`, `unscoped`) is authorized for `blob_ref`.
    CheckBlobAnyScope,
    /// Insert a new immutable content-addressed blob.
    InsertBlob,
    /// Upsert an authorized scope grant for a blob.
    UpsertBlobScope,
    /// Paginated session index ordered by `session_id ASC` with canonical message counts.
    ListSessions,
    /// Count total sessions in the index.
    CountSessions,
}

/// Pair of a structured [`SqlStatementId`] and its concrete dialect SQL text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlStatement {
    /// Structured statement tag (useful for prepared-statement caches and test doubles).
    pub id: SqlStatementId,
    /// Exact dialect-specific parameterized SQL string.
    pub sql: String,
}

/// Validated physical table names derived from a [`SqlDialect`] and table prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlTableNames {
    /// Sessions metadata, lease fencing, revision, and move-state table.
    pub sessions: String,
    /// Execution journal table (History #1).
    pub execution_journal: String,
    /// Canonical transcript table (History #2).
    pub canonical_transcript: String,
    /// Atomic retention outbox table.
    pub retention_outbox: String,
    /// Immutable content-addressed blobs table.
    pub blobs: String,
    /// Per-scope blob authorization table.
    pub blob_scopes: String,
}

impl SqlTableNames {
    /// Construct and validate all table names from `prefix`.
    pub fn from_prefix(prefix: &str) -> Result<Self, RemoteStorageError> {
        validate_sql_table_prefix(prefix)?;
        let names = Self {
            sessions: format!("{prefix}sessions"),
            execution_journal: format!("{prefix}execution_journal"),
            canonical_transcript: format!("{prefix}canonical_transcript"),
            retention_outbox: format!("{prefix}retention_outbox"),
            blobs: format!("{prefix}blobs"),
            blob_scopes: format!("{prefix}blob_scopes"),
        };
        for table in [
            &names.sessions,
            &names.execution_journal,
            &names.canonical_transcript,
            &names.retention_outbox,
            &names.blobs,
            &names.blob_scopes,
        ] {
            if table.len() > MAX_SQL_IDENTIFIER_BYTES {
                return Err(RemoteStorageError::InvalidIdentifier {
                    field: "sql_table_name",
                    reason: format!(
                        "derived table `{table}` exceeds {MAX_SQL_IDENTIFIER_BYTES} bytes"
                    ),
                });
            }
        }
        Ok(names)
    }
}

/// Pre-built dialect-specific DDL and parameterized SQL statements for [`crate::SqlSessionStore`].
#[derive(Debug, Clone)]
pub struct SqlDialectQueries {
    dialect: SqlDialect,
    tables: SqlTableNames,
    schema_ddl: Vec<String>,
    load_header: SqlStatement,
    lock_session_for_fence: SqlStatement,
    insert_session: SqlStatement,
    fenced_cas_update_active: SqlStatement,
    fenced_cas_update_freeze: SqlStatement,
    fenced_cas_update_move_state_explicit: SqlStatement,
    replace_lease: SqlStatement,
    invalidate_lease: SqlStatement,
    update_title: SqlStatement,
    get_title: SqlStatement,
    get_lease_status: SqlStatement,
    load_journal: SqlStatement,
    max_journal_seq: SqlStatement,
    insert_journal_entry: SqlStatement,
    load_transcript: SqlStatement,
    check_parent_entry_exists: SqlStatement,
    insert_canonical_message: SqlStatement,
    insert_retention_record: SqlStatement,
    load_pending_retention: SqlStatement,
    load_retention_by_key: SqlStatement,
    ack_retention: SqlStatement,
    load_blob: SqlStatement,
    check_blob_scope: SqlStatement,
    check_blob_any_scope: SqlStatement,
    insert_blob: SqlStatement,
    upsert_blob_scope: SqlStatement,
    list_sessions: SqlStatement,
    count_sessions: SqlStatement,
}

impl SqlDialectQueries {
    /// Build all dialect-specific DDL and parameterized queries for `dialect` and `table_prefix`.
    pub fn build(dialect: SqlDialect, table_prefix: &str) -> Result<Self, RemoteStorageError> {
        let tables = SqlTableNames::from_prefix(table_prefix)?;
        let schema_ddl = build_schema_ddl(dialect, &tables);
        let ph = |pos: usize| dialect.placeholder(pos);

        let sessions = &tables.sessions;
        let journal = &tables.execution_journal;
        let transcript = &tables.canonical_transcript;
        let outbox = &tables.retention_outbox;
        let blobs = &tables.blobs;
        let blob_scopes = &tables.blob_scopes;

        let insert_retention_sql = match dialect {
            SqlDialect::Postgres => format!(
                "INSERT INTO {outbox} \
                 (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at) \
                 VALUES ({}, {}, {}, {}, {}, {}, {}, {}) \
                 ON CONFLICT (idempotency_key) DO NOTHING",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5),
                ph(6),
                ph(7),
                ph(8)
            ),
            SqlDialect::MySql => format!(
                "INSERT IGNORE INTO {outbox} \
                 (idempotency_key, session_id, branch_id, module_id, record_json, status, created_at, acked_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            ),
        };

        let upsert_blob_scope_sql = match dialect {
            SqlDialect::Postgres => format!(
                "INSERT INTO {blob_scopes} (blob_ref, session_scope, stored_at) \
                 VALUES ({}, {}, {}) \
                 ON CONFLICT (blob_ref, session_scope) DO UPDATE SET stored_at = EXCLUDED.stored_at",
                ph(1),
                ph(2),
                ph(3)
            ),
            SqlDialect::MySql => format!(
                "INSERT INTO {blob_scopes} (blob_ref, session_scope, stored_at) \
                 VALUES (?, ?, ?) \
                 ON DUPLICATE KEY UPDATE stored_at = VALUES(stored_at)"
            ),
        };

        Ok(Self {
            dialect,
            load_header: SqlStatement {
                id: SqlStatementId::LoadHeader,
                sql: format!(
                    "SELECT header_json FROM {sessions} WHERE session_id = {}",
                    ph(1)
                ),
            },
            lock_session_for_fence: SqlStatement {
                id: SqlStatementId::LockSessionForFence,
                sql: format!(
                    "SELECT header_json, revision, lease_holder, lease_epoch, lease_valid, move_state \
                     FROM {sessions} WHERE session_id = {} FOR UPDATE",
                    ph(1)
                ),
            },
            insert_session: SqlStatement {
                id: SqlStatementId::InsertSession,
                sql: format!(
                    "INSERT INTO {sessions} \
                     (session_id, header_json, title, revision, lease_holder, lease_epoch, lease_valid, move_state, created_at, updated_at) \
                     VALUES ({}, {}, NULL, {}, {}, {}, 1, 'Active', {}, {})",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6),
                    ph(7)
                ),
            },
            fenced_cas_update_active: SqlStatement {
                id: SqlStatementId::FencedCasUpdateActiveSession,
                sql: format!(
                    "UPDATE {sessions} \
                     SET revision = {}, header_json = {}, updated_at = {} \
                     WHERE session_id = {} \
                       AND revision = {} \
                       AND lease_holder = {} \
                       AND lease_epoch = {} \
                       AND lease_valid = 1 \
                       AND move_state = 'Active'",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6),
                    ph(7)
                ),
            },
            fenced_cas_update_freeze: SqlStatement {
                id: SqlStatementId::FencedCasUpdateFreezeState,
                sql: format!(
                    "UPDATE {sessions} \
                     SET revision = {}, header_json = {}, move_state = {}, updated_at = {} \
                     WHERE session_id = {} \
                       AND revision = {} \
                       AND lease_holder = {} \
                       AND lease_epoch = {} \
                       AND lease_valid = 1 \
                       AND move_state IN ('Active', 'Frozen')",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6),
                    ph(7),
                    ph(8)
                ),
            },
            fenced_cas_update_move_state_explicit: SqlStatement {
                id: SqlStatementId::FencedCasUpdateMoveStateExplicit,
                sql: format!(
                    "UPDATE {sessions} \
                     SET revision = {}, header_json = {}, move_state = {}, updated_at = {} \
                     WHERE session_id = {} \
                       AND revision = {} \
                       AND lease_holder = {} \
                       AND lease_epoch = {} \
                       AND lease_valid = 1 \
                       AND move_state = {}",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6),
                    ph(7),
                    ph(8),
                    ph(9)
                ),
            },
            replace_lease: SqlStatement {
                id: SqlStatementId::ReplaceLease,
                sql: format!(
                    "UPDATE {sessions} \
                     SET header_json = {}, lease_holder = {}, lease_epoch = {}, lease_valid = 1, updated_at = {} \
                     WHERE session_id = {} AND lease_epoch = {} AND move_state = 'Active'",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6)
                ),
            },
            invalidate_lease: SqlStatement {
                id: SqlStatementId::InvalidateLease,
                sql: format!(
                    "UPDATE {sessions} SET lease_valid = 0, updated_at = {} WHERE session_id = {}",
                    ph(1),
                    ph(2)
                ),
            },
            update_title: SqlStatement {
                id: SqlStatementId::UpdateTitle,
                sql: format!(
                    "UPDATE {sessions} SET title = {}, updated_at = {} WHERE session_id = {}",
                    ph(1),
                    ph(2),
                    ph(3)
                ),
            },
            get_title: SqlStatement {
                id: SqlStatementId::GetTitle,
                sql: format!("SELECT title FROM {sessions} WHERE session_id = {}", ph(1)),
            },
            get_lease_status: SqlStatement {
                id: SqlStatementId::GetLeaseStatus,
                sql: format!(
                    "SELECT revision, lease_holder, lease_epoch, lease_valid, move_state \
                     FROM {sessions} WHERE session_id = {}",
                    ph(1)
                ),
            },
            load_journal: SqlStatement {
                id: SqlStatementId::LoadJournal,
                sql: format!(
                    "SELECT entry_json FROM {journal} \
                     WHERE session_id = {} \
                     ORDER BY journal_seq ASC, seq ASC \
                     LIMIT {}",
                    ph(1),
                    ph(2)
                ),
            },
            max_journal_seq: SqlStatement {
                id: SqlStatementId::MaxJournalSeq,
                sql: format!(
                    "SELECT COALESCE(MAX(journal_seq), 0) FROM {journal} WHERE session_id = {}",
                    ph(1)
                ),
            },
            insert_journal_entry: SqlStatement {
                id: SqlStatementId::InsertJournalEntry,
                sql: format!(
                    "INSERT INTO {journal} \
                     (session_id, branch_id, journal_seq, entry_json, effect_id, logical_call_id, lifecycle_state, created_at) \
                     VALUES ({}, {}, {}, {}, {}, {}, {}, {})",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6),
                    ph(7),
                    ph(8)
                ),
            },
            load_transcript: SqlStatement {
                id: SqlStatementId::LoadTranscript,
                sql: format!(
                    "SELECT message_json FROM {transcript} \
                     WHERE session_id = {} AND branch_id = {} \
                     ORDER BY entry_id ASC, seq ASC \
                     LIMIT {}",
                    ph(1),
                    ph(2),
                    ph(3)
                ),
            },
            check_parent_entry_exists: SqlStatement {
                id: SqlStatementId::CheckParentEntryExists,
                sql: format!(
                    "SELECT 1 FROM {transcript} WHERE session_id = {} AND entry_id = {} LIMIT 1",
                    ph(1),
                    ph(2)
                ),
            },
            insert_canonical_message: SqlStatement {
                id: SqlStatementId::InsertCanonicalMessage,
                sql: format!(
                    "INSERT INTO {transcript} \
                     (session_id, branch_id, entry_id, parent_entry_id, message_json, created_at) \
                     VALUES ({}, {}, {}, {}, {}, {})",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4),
                    ph(5),
                    ph(6)
                ),
            },
            insert_retention_record: SqlStatement {
                id: SqlStatementId::InsertRetentionRecord,
                sql: insert_retention_sql,
            },
            load_pending_retention: SqlStatement {
                id: SqlStatementId::LoadPendingRetention,
                sql: format!(
                    "SELECT record_json FROM {outbox} \
                     WHERE session_id = {} AND status = 'Requested' \
                     ORDER BY created_at ASC, idempotency_key ASC",
                    ph(1)
                ),
            },
            load_retention_by_key: SqlStatement {
                id: SqlStatementId::LoadRetentionByKey,
                sql: format!(
                    "SELECT session_id, status, record_json FROM {outbox} \
                     WHERE idempotency_key = {} FOR UPDATE",
                    ph(1)
                ),
            },
            ack_retention: SqlStatement {
                id: SqlStatementId::AckRetention,
                sql: format!(
                    "UPDATE {outbox} \
                     SET status = 'Acknowledged', acked_at = {}, record_json = {} \
                     WHERE idempotency_key = {} AND status = 'Requested' \
                       AND EXISTS (SELECT 1 FROM {sessions} WHERE session_id = {} AND move_state = 'Active')",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4)
                ),
            },
            load_blob: SqlStatement {
                id: SqlStatementId::LoadBlob,
                sql: format!(
                    "SELECT bytes, sha256_hex FROM {blobs} WHERE blob_ref = {}",
                    ph(1)
                ),
            },
            check_blob_scope: SqlStatement {
                id: SqlStatementId::CheckBlobScope,
                sql: format!(
                    "SELECT 1 FROM {blob_scopes} WHERE blob_ref = {} AND session_scope = {}",
                    ph(1),
                    ph(2)
                ),
            },
            check_blob_any_scope: SqlStatement {
                id: SqlStatementId::CheckBlobAnyScope,
                sql: format!(
                    "SELECT 1 FROM {blob_scopes} \
                     WHERE blob_ref = {} AND session_scope IN ({}, {}, {}) LIMIT 1",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4)
                ),
            },
            insert_blob: SqlStatement {
                id: SqlStatementId::InsertBlob,
                sql: format!(
                    "INSERT INTO {blobs} (blob_ref, session_scope, bytes, sha256_hex) \
                     VALUES ({}, {}, {}, {})",
                    ph(1),
                    ph(2),
                    ph(3),
                    ph(4)
                ),
            },
            upsert_blob_scope: SqlStatement {
                id: SqlStatementId::UpsertBlobScope,
                sql: upsert_blob_scope_sql,
            },
            list_sessions: SqlStatement {
                id: SqlStatementId::ListSessions,
                sql: format!(
                    "SELECT s.session_id, s.header_json, s.title, s.revision, s.lease_holder, \
                            s.lease_epoch, s.lease_valid, s.move_state, \
                            COALESCE(ct.message_count, 0) AS message_count, \
                            s.created_at, s.updated_at \
                     FROM {sessions} s \
                     LEFT JOIN (\
                         SELECT session_id, COUNT(*) AS message_count \
                         FROM {transcript} \
                         GROUP BY session_id\
                     ) ct ON ct.session_id = s.session_id \
                     ORDER BY s.session_id ASC \
                     LIMIT {} OFFSET {}",
                    ph(1),
                    ph(2)
                ),
            },
            count_sessions: SqlStatement {
                id: SqlStatementId::CountSessions,
                sql: format!("SELECT COUNT(*) FROM {sessions}"),
            },
            tables,
            schema_ddl,
        })
    }

    /// SQL dialect for these statements.
    pub const fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    /// Validated physical table names.
    pub const fn tables(&self) -> &SqlTableNames {
        &self.tables
    }

    /// Ordered idempotent DDL statements creating all tables and indexes.
    pub fn schema_ddl(&self) -> &[String] {
        &self.schema_ddl
    }

    /// Statement for loading `header_json`.
    pub const fn load_header(&self) -> &SqlStatement {
        &self.load_header
    }

    /// Statement for acquiring a `FOR UPDATE` fence lock on `sessions`.
    pub const fn lock_session_for_fence(&self) -> &SqlStatement {
        &self.lock_session_for_fence
    }

    /// Statement for inserting a new session row.
    pub const fn insert_session(&self) -> &SqlStatement {
        &self.insert_session
    }

    /// Statement for fenced CAS update requiring `move_state = 'Active'`.
    pub const fn fenced_cas_update_active(&self) -> &SqlStatement {
        &self.fenced_cas_update_active
    }

    /// Statement for fenced CAS freeze/unfreeze (`Active <-> Frozen`).
    pub const fn fenced_cas_update_freeze(&self) -> &SqlStatement {
        &self.fenced_cas_update_freeze
    }

    /// Statement for fenced CAS explicit move-state transition.
    pub const fn fenced_cas_update_move_state_explicit(&self) -> &SqlStatement {
        &self.fenced_cas_update_move_state_explicit
    }

    /// Statement for replacing the active write lease.
    pub const fn replace_lease(&self) -> &SqlStatement {
        &self.replace_lease
    }

    /// Statement for invalidating the active write lease.
    pub const fn invalidate_lease(&self) -> &SqlStatement {
        &self.invalidate_lease
    }

    /// Statement for updating a session title.
    pub const fn update_title(&self) -> &SqlStatement {
        &self.update_title
    }

    /// Statement for reading a session title.
    pub const fn get_title(&self) -> &SqlStatement {
        &self.get_title
    }

    /// Statement for reading lease & move status.
    pub const fn get_lease_status(&self) -> &SqlStatement {
        &self.get_lease_status
    }

    /// Statement for loading execution journal entries.
    pub const fn load_journal(&self) -> &SqlStatement {
        &self.load_journal
    }

    /// Statement for querying max `journal_seq`.
    pub const fn max_journal_seq(&self) -> &SqlStatement {
        &self.max_journal_seq
    }

    /// Statement for inserting an execution journal entry.
    pub const fn insert_journal_entry(&self) -> &SqlStatement {
        &self.insert_journal_entry
    }

    /// Statement for loading canonical transcript messages.
    pub const fn load_transcript(&self) -> &SqlStatement {
        &self.load_transcript
    }

    /// Statement for checking parent entry existence.
    pub const fn check_parent_entry_exists(&self) -> &SqlStatement {
        &self.check_parent_entry_exists
    }

    /// Statement for inserting a canonical transcript message.
    pub const fn insert_canonical_message(&self) -> &SqlStatement {
        &self.insert_canonical_message
    }

    /// Statement for idempotently inserting a retention outbox record.
    pub const fn insert_retention_record(&self) -> &SqlStatement {
        &self.insert_retention_record
    }

    /// Statement for loading pending retention records.
    pub const fn load_pending_retention(&self) -> &SqlStatement {
        &self.load_pending_retention
    }

    /// Statement for locking and loading one retention record by key.
    pub const fn load_retention_by_key(&self) -> &SqlStatement {
        &self.load_retention_by_key
    }

    /// Statement for acknowledging a pending retention record.
    pub const fn ack_retention(&self) -> &SqlStatement {
        &self.ack_retention
    }

    /// Statement for reading blob bytes and SHA-256 hex digest.
    pub const fn load_blob(&self) -> &SqlStatement {
        &self.load_blob
    }

    /// Statement for checking a single blob authorization scope.
    pub const fn check_blob_scope(&self) -> &SqlStatement {
        &self.check_blob_scope
    }

    /// Statement for checking any of three authorized blob scopes.
    pub const fn check_blob_any_scope(&self) -> &SqlStatement {
        &self.check_blob_any_scope
    }

    /// Statement for inserting a new blob row.
    pub const fn insert_blob(&self) -> &SqlStatement {
        &self.insert_blob
    }

    /// Statement for upserting a blob scope authorization row.
    pub const fn upsert_blob_scope(&self) -> &SqlStatement {
        &self.upsert_blob_scope
    }

    /// Statement for paginated session listing.
    pub const fn list_sessions(&self) -> &SqlStatement {
        &self.list_sessions
    }

    /// Statement for counting indexed sessions.
    pub const fn count_sessions(&self) -> &SqlStatement {
        &self.count_sessions
    }
}

fn build_schema_ddl(dialect: SqlDialect, tables: &SqlTableNames) -> Vec<String> {
    let sessions = &tables.sessions;
    let journal = &tables.execution_journal;
    let transcript = &tables.canonical_transcript;
    let outbox = &tables.retention_outbox;
    let blobs = &tables.blobs;
    let blob_scopes = &tables.blob_scopes;

    match dialect {
        SqlDialect::Postgres => vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {sessions} (\
                    session_id BIGINT PRIMARY KEY CHECK (session_id >= 1), \
                    header_json TEXT NOT NULL, \
                    title TEXT NULL, \
                    revision BIGINT NOT NULL CHECK (revision >= 0), \
                    lease_holder BIGINT NOT NULL CHECK (lease_holder >= 1), \
                    lease_epoch BIGINT NOT NULL CHECK (lease_epoch >= 1), \
                    lease_valid SMALLINT NOT NULL CHECK (lease_valid IN (0, 1)), \
                    move_state VARCHAR(32) NOT NULL CHECK (move_state IN (\
                        'Active', 'Frozen', 'PreparingMove', 'MovedOut', 'PreparedInbound', 'AbortedInbound'\
                    )), \
                    created_at BIGINT NOT NULL CHECK (created_at >= 0), \
                    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)\
                )"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {journal} (\
                    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
                    session_id BIGINT NOT NULL REFERENCES {sessions}(session_id) ON DELETE CASCADE, \
                    branch_id BIGINT NOT NULL CHECK (branch_id >= 1), \
                    journal_seq BIGINT NOT NULL CHECK (journal_seq >= 1), \
                    entry_json TEXT NOT NULL, \
                    effect_id BIGINT NULL, \
                    logical_call_id BIGINT NULL, \
                    lifecycle_state VARCHAR(32) NOT NULL, \
                    created_at BIGINT NOT NULL CHECK (created_at >= 0), \
                    UNIQUE (session_id, journal_seq)\
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS idx_{journal}_session_seq \
                 ON {journal} (session_id, journal_seq, seq)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {transcript} (\
                    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
                    session_id BIGINT NOT NULL REFERENCES {sessions}(session_id) ON DELETE CASCADE, \
                    branch_id BIGINT NOT NULL CHECK (branch_id >= 1), \
                    entry_id BIGINT NOT NULL CHECK (entry_id >= 1), \
                    parent_entry_id BIGINT NULL CHECK (parent_entry_id IS NULL OR parent_entry_id < entry_id), \
                    message_json TEXT NOT NULL, \
                    created_at BIGINT NOT NULL CHECK (created_at >= 0), \
                    UNIQUE (session_id, branch_id, entry_id)\
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS idx_{transcript}_branch_entry \
                 ON {transcript} (session_id, branch_id, entry_id)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (\
                    idempotency_key VARCHAR(256) PRIMARY KEY, \
                    session_id BIGINT NOT NULL REFERENCES {sessions}(session_id) ON DELETE CASCADE, \
                    branch_id BIGINT NOT NULL CHECK (branch_id >= 1), \
                    module_id VARCHAR(256) NOT NULL, \
                    record_json TEXT NOT NULL, \
                    status VARCHAR(32) NOT NULL CHECK (status IN ('Requested', 'Acknowledged', 'Deleted')), \
                    created_at BIGINT NOT NULL CHECK (created_at >= 0), \
                    acked_at BIGINT NULL, \
                    CHECK (status != 'Acknowledged' OR acked_at IS NOT NULL)\
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS idx_{outbox}_pending \
                 ON {outbox} (session_id, status, created_at)"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {blobs} (\
                    blob_ref VARCHAR(256) PRIMARY KEY, \
                    session_scope VARCHAR(256) NOT NULL, \
                    bytes BYTEA NOT NULL, \
                    sha256_hex CHAR(64) NOT NULL\
                )"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {blob_scopes} (\
                    blob_ref VARCHAR(256) NOT NULL REFERENCES {blobs}(blob_ref) ON DELETE CASCADE, \
                    session_scope VARCHAR(256) NOT NULL, \
                    stored_at BIGINT NOT NULL CHECK (stored_at >= 0), \
                    PRIMARY KEY (blob_ref, session_scope)\
                )"
            ),
        ],
        SqlDialect::MySql => vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {sessions} (\
                    session_id BIGINT NOT NULL PRIMARY KEY, \
                    header_json LONGTEXT NOT NULL, \
                    title TEXT NULL, \
                    revision BIGINT NOT NULL, \
                    lease_holder BIGINT NOT NULL, \
                    lease_epoch BIGINT NOT NULL, \
                    lease_valid TINYINT NOT NULL, \
                    move_state VARCHAR(32) NOT NULL, \
                    created_at BIGINT NOT NULL, \
                    updated_at BIGINT NOT NULL, \
                    CHECK (session_id >= 1), \
                    CHECK (revision >= 0), \
                    CHECK (lease_holder >= 1), \
                    CHECK (lease_epoch >= 1), \
                    CHECK (lease_valid IN (0, 1)), \
                    CHECK (move_state IN (\
                        'Active', 'Frozen', 'PreparingMove', 'MovedOut', 'PreparedInbound', 'AbortedInbound'\
                    ))\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {journal} (\
                    seq BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, \
                    session_id BIGINT NOT NULL, \
                    branch_id BIGINT NOT NULL, \
                    journal_seq BIGINT NOT NULL, \
                    entry_json LONGTEXT NOT NULL, \
                    effect_id BIGINT NULL, \
                    logical_call_id BIGINT NULL, \
                    lifecycle_state VARCHAR(32) NOT NULL, \
                    created_at BIGINT NOT NULL, \
                    UNIQUE KEY uq_{journal}_seq (session_id, journal_seq), \
                    INDEX idx_{journal}_session_seq (session_id, journal_seq, seq), \
                    CONSTRAINT fk_{journal}_session FOREIGN KEY (session_id) \
                        REFERENCES {sessions}(session_id) ON DELETE CASCADE\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {transcript} (\
                    seq BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, \
                    session_id BIGINT NOT NULL, \
                    branch_id BIGINT NOT NULL, \
                    entry_id BIGINT NOT NULL, \
                    parent_entry_id BIGINT NULL, \
                    message_json LONGTEXT NOT NULL, \
                    created_at BIGINT NOT NULL, \
                    UNIQUE KEY uq_{transcript}_entry (session_id, branch_id, entry_id), \
                    INDEX idx_{transcript}_branch_entry (session_id, branch_id, entry_id), \
                    CHECK (parent_entry_id IS NULL OR parent_entry_id < entry_id), \
                    CONSTRAINT fk_{transcript}_session FOREIGN KEY (session_id) \
                        REFERENCES {sessions}(session_id) ON DELETE CASCADE\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (\
                    idempotency_key VARCHAR(256) NOT NULL PRIMARY KEY, \
                    session_id BIGINT NOT NULL, \
                    branch_id BIGINT NOT NULL, \
                    module_id VARCHAR(256) NOT NULL, \
                    record_json LONGTEXT NOT NULL, \
                    status VARCHAR(32) NOT NULL, \
                    created_at BIGINT NOT NULL, \
                    acked_at BIGINT NULL, \
                    INDEX idx_{outbox}_pending (session_id, status, created_at), \
                    CHECK (status IN ('Requested', 'Acknowledged', 'Deleted')), \
                    CHECK (status != 'Acknowledged' OR acked_at IS NOT NULL), \
                    CONSTRAINT fk_{outbox}_session FOREIGN KEY (session_id) \
                        REFERENCES {sessions}(session_id) ON DELETE CASCADE\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {blobs} (\
                    blob_ref VARCHAR(256) NOT NULL PRIMARY KEY, \
                    session_scope VARCHAR(256) NOT NULL, \
                    bytes LONGBLOB NOT NULL, \
                    sha256_hex CHAR(64) NOT NULL\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {blob_scopes} (\
                    blob_ref VARCHAR(256) NOT NULL, \
                    session_scope VARCHAR(256) NOT NULL, \
                    stored_at BIGINT NOT NULL, \
                    PRIMARY KEY (blob_ref, session_scope), \
                    CONSTRAINT fk_{blob_scopes}_blob FOREIGN KEY (blob_ref) \
                        REFERENCES {blobs}(blob_ref) ON DELETE CASCADE\
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
        ],
    }
}
