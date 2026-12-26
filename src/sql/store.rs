//! `SqlSessionStore` — Fenced transactional PostgreSQL/MySQL implementation of
//! `oms_sdk::SessionStore` over [`SqlBackendPort`].

mod blobs_retention;
mod lease;

use std::{fmt, future::Future, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, EngineId, JournalEntry,
    LeaseEpoch, RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence,
};
use oms_sdk::{SdkError, SessionStore};

use crate::{
    config::RemoteStorageConfig,
    error::RemoteStorageError,
    fencing::{
        ObservedSessionFence, RemoteMoveState, UNSCOPED_BLOB_SCOPE, checked_i64_to_u64,
        checked_u64_to_i64, context_blob_scope, evaluate_fenced_cas, lifecycle_state_to_db,
        now_unix_ms, retention_status_to_db, session_blob_scope, validate_exchange_commit_inputs,
        validate_journal_entry_for_fence, validate_session_header_ids,
    },
    limits::StorageLimits,
    sql::{
        dialect::{SqlDialect, SqlDialectQueries},
        port::{SqlBackendPort, SqlParam, SqlRow, SqlTransactionPort},
    },
};

/// Remote PostgreSQL/MySQL session store implementing [`oms_sdk::SessionStore`] with
/// RFC-0001 `R14` fenced transactional CAS.
#[derive(Clone)]
pub struct SqlSessionStore {
    config: RemoteStorageConfig,
    backend: Arc<dyn SqlBackendPort>,
    queries: Arc<SqlDialectQueries>,
}

impl fmt::Debug for SqlSessionStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SqlSessionStore")
            .field("dialect", &self.queries.dialect())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SqlSessionStore {
    /// Construct a new [`SqlSessionStore`] after verifying that `config` matches `backend.dialect()`.
    pub fn new(
        config: RemoteStorageConfig,
        backend: Arc<dyn SqlBackendPort>,
    ) -> Result<Self, RemoteStorageError> {
        let dialect = backend.dialect();
        if config.backend_kind() != dialect.backend_kind() {
            return Err(RemoteStorageError::BackendMismatch {
                expected: config.backend_kind().as_str(),
                actual: dialect.as_str(),
            });
        }
        let table_prefix =
            config
                .sql_table_prefix()
                .ok_or(RemoteStorageError::BackendMismatch {
                    expected: "sql_table_prefix",
                    actual: "redis_key_prefix",
                })?;
        let queries = SqlDialectQueries::build(dialect, table_prefix)?;
        Ok(Self {
            config,
            backend,
            queries: Arc::new(queries),
        })
    }

    /// Execute the dialect-specific idempotent schema DDL statements on the remote database.
    pub async fn initialize_schema(&self) -> Result<(), RemoteStorageError> {
        self.with_timeout(
            "sql.initialize_schema",
            self.backend.execute_ddl(self.queries.schema_ddl()),
        )
        .await
    }

    /// SQL dialect spoken by this store.
    pub fn dialect(&self) -> SqlDialect {
        self.queries.dialect()
    }

    /// Validated `PrivilegedService` configuration bound to this store.
    pub const fn config(&self) -> &RemoteStorageConfig {
        &self.config
    }

    /// Pre-built dialect-specific DDL and parameterized SQL statements.
    pub fn queries(&self) -> &SqlDialectQueries {
        &self.queries
    }

    pub(super) async fn with_timeout<T, Fut>(
        &self,
        operation: &'static str,
        future: Fut,
    ) -> Result<T, RemoteStorageError>
    where
        Fut: Future<Output = Result<T, RemoteStorageError>>,
    {
        let timeout_ms = self.config.limits().operation_timeout_ms;
        tokio::time::timeout(self.config.limits().operation_timeout(), future)
            .await
            .map_err(|_| RemoteStorageError::TimedOut {
                operation,
                timeout_ms,
            })?
    }

    pub(super) async fn begin_tx(
        &self,
        operation: &'static str,
    ) -> Result<Box<dyn SqlTransactionPort>, SdkError> {
        self.with_timeout(operation, self.backend.begin_transaction())
            .await
            .map_err(SdkError::from)
    }

    pub(super) async fn commit_tx(
        &self,
        operation: &'static str,
        tx: Box<dyn SqlTransactionPort>,
    ) -> Result<(), SdkError> {
        self.with_timeout(operation, tx.commit())
            .await
            .map_err(SdkError::from)
    }

    pub(super) async fn load_locked_session_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        session_id: SessionId,
        session_id_i64: i64,
    ) -> Result<LockedSessionState, SdkError> {
        let rows = self
            .with_timeout(
                "sql.lock_session",
                tx.query(
                    self.queries.lock_session_for_fence(),
                    &[SqlParam::Int64(session_id_i64)],
                ),
            )
            .await?;

        let row = rows
            .first()
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;

        let header_json = row.string_at(0, "header_json")?;
        let header: SessionHeader =
            deserialize_bounded(&header_json, "session_header", self.config.limits())?;
        let observed = parse_observed_fence_columns(row, 1)?;
        if header.session_id != session_id {
            return Err(SdkError::Internal(format!(
                "corrupt SQL session metadata: row {session_id} holds header for {}",
                header.session_id
            )));
        }
        if observed.lease_epoch.as_u64() == 0
            || header.revision != observed.revision
            || header.lease_holder != observed.lease_holder
            || header.lease_epoch != observed.lease_epoch
        {
            return Err(SdkError::Internal(format!(
                "corrupt SQL session metadata mismatch between row columns and header_json for session {session_id}"
            )));
        }
        Ok(LockedSessionState { header, observed })
    }

    pub(super) async fn check_and_bump_fence_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        fence: &StorageFence,
        replacement_header: Option<&SessionHeader>,
    ) -> Result<u64, SdkError> {
        let session_id_i64 = checked_u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let locked = self
            .load_locked_session_tx(tx, fence.session_id, session_id_i64)
            .await?;
        self.bump_locked_fence_tx(tx, locked, fence, replacement_header)
            .await
    }

    pub(super) async fn bump_locked_fence_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        locked: LockedSessionState,
        fence: &StorageFence,
        replacement_header: Option<&SessionHeader>,
    ) -> Result<u64, SdkError> {
        let session_id_i64 = checked_u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let next_rev = evaluate_fenced_cas(locked.observed, fence, true)?;

        let updated_at = now_unix_ms();
        let mut header = replacement_header.cloned().unwrap_or(locked.header);
        header.revision = next_rev;
        header.updated_at_unix_ms = updated_at;

        let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;
        let affected = self
            .with_timeout(
                "sql.fenced_cas_update",
                tx.execute(
                    self.queries.fenced_cas_update_active(),
                    &[
                        SqlParam::Int64(checked_u64_to_i64(next_rev, "revision")?),
                        SqlParam::Text(updated_json),
                        SqlParam::Int64(checked_u64_to_i64(updated_at, "updated_at_unix_ms")?),
                        SqlParam::Int64(session_id_i64),
                        SqlParam::Int64(checked_u64_to_i64(locked.observed.revision, "revision")?),
                        SqlParam::Int64(checked_u64_to_i64(
                            locked.observed.lease_holder.as_u64(),
                            "lease_holder",
                        )?),
                        SqlParam::Int64(checked_u64_to_i64(
                            locked.observed.lease_epoch.as_u64(),
                            "lease_epoch",
                        )?),
                    ],
                ),
            )
            .await?;

        if affected != 1 {
            return Err(SdkError::FenceConflict(format!(
                "atomic fence CAS update failed for session {}",
                fence.session_id
            )));
        }

        Ok(next_rev)
    }

    async fn insert_journal_entry_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        mut entry: JournalEntry,
    ) -> Result<(), SdkError> {
        let session_id_i64 = checked_u64_to_i64(entry.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = checked_u64_to_i64(entry.branch_id.as_u64(), "branch_id")?;

        let max_rows = self
            .with_timeout(
                "sql.max_journal_seq",
                tx.query(
                    self.queries.max_journal_seq(),
                    &[SqlParam::Int64(session_id_i64)],
                ),
            )
            .await?;
        let max_seq_i64 = match max_rows.first() {
            Some(row) => row.i64_at(0, "max_journal_seq")?,
            None => 0,
        };
        let max_seq = checked_i64_to_u64(max_seq_i64, "max_journal_seq")?;

        let assigned_seq = if entry.journal_seq == 0 {
            let next = max_seq
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow("journal_seq")))?;
            entry.journal_seq = next;
            checked_u64_to_i64(next, "journal_seq")?
        } else {
            if entry.journal_seq <= max_seq {
                return Err(SdkError::FenceConflict(format!(
                    "journal_seq {} must be strictly greater than existing max {max_seq} for session {}",
                    entry.journal_seq, entry.session_id
                )));
            }
            checked_u64_to_i64(entry.journal_seq, "journal_seq")?
        };

        let effect_param = match entry.effect_id {
            Some(eid) => SqlParam::Int64(checked_u64_to_i64(eid.as_u64(), "effect_id")?),
            None => SqlParam::Null,
        };
        let logical_call_param = match entry.logical_call_id {
            Some(lcid) => SqlParam::Int64(checked_u64_to_i64(lcid.as_u64(), "logical_call_id")?),
            None => SqlParam::Null,
        };
        let created_at_i64 = checked_u64_to_i64(entry.recorded_at_unix_ms, "recorded_at_unix_ms")?;
        let entry_json = serialize_bounded(&entry, "journal_entry", self.config.limits())?;

        let _affected = self
            .with_timeout(
                "sql.insert_journal_entry",
                tx.execute(
                    self.queries.insert_journal_entry(),
                    &[
                        SqlParam::Int64(session_id_i64),
                        SqlParam::Int64(branch_id_i64),
                        SqlParam::Int64(assigned_seq),
                        SqlParam::Text(entry_json),
                        effect_param,
                        logical_call_param,
                        SqlParam::Text(lifecycle_state_to_db(entry.state).to_owned()),
                        SqlParam::Int64(created_at_i64),
                    ],
                ),
            )
            .await?;

        Ok(())
    }

    async fn commit_exchange_body_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        fence: &StorageFence,
        message: &CanonicalMessage,
        message_json: String,
        journal_entry: JournalEntry,
        retention_outbox: &[RetentionRecord],
    ) -> Result<u64, SdkError> {
        let session_id_i64 = checked_u64_to_i64(fence.session_id.as_u64(), "session_id")?;
        let branch_id_i64 = checked_u64_to_i64(fence.branch_id.as_u64(), "branch_id")?;
        let entry_id_i64 = checked_u64_to_i64(message.entry_id, "entry_id")?;
        let parent_param = match message.parent_entry_id {
            Some(pid) => SqlParam::Int64(checked_u64_to_i64(pid, "parent_entry_id")?),
            None => SqlParam::Null,
        };
        let created_at_i64 = checked_u64_to_i64(message.created_at_unix_ms, "created_at_unix_ms")?;

        let locked = self
            .load_locked_session_tx(tx, fence.session_id, session_id_i64)
            .await?;
        let ctx_scope = context_blob_scope(&locked.header.context_scope);
        let sess_scope = session_blob_scope(fence.session_id);
        let next_rev = self.bump_locked_fence_tx(tx, locked, fence, None).await?;

        if let Some(parent_id) = message.parent_entry_id {
            let parent_i64 = checked_u64_to_i64(parent_id, "parent_entry_id")?;
            let parent_rows = self
                .with_timeout(
                    "sql.check_parent_entry",
                    tx.query(
                        self.queries.check_parent_entry_exists(),
                        &[SqlParam::Int64(session_id_i64), SqlParam::Int64(parent_i64)],
                    ),
                )
                .await?;
            if parent_rows.is_empty() {
                return Err(SdkError::InvalidArgument(format!(
                    "parent_entry_id {parent_id} not found in canonical_transcript for session {}",
                    fence.session_id
                )));
            }
        }

        if !retention_outbox.is_empty() {
            let msg_bytes = message_json.as_bytes();
            let msg_digest = ContentDigest::sha256_of(msg_bytes);
            let msg_blob_ref = BlobRef::from_sha256_digest(&msg_digest);
            self.persist_verified_blob_tx(
                tx,
                &msg_blob_ref,
                &sess_scope,
                msg_bytes,
                msg_digest.as_hex(),
            )
            .await?;
        }

        let _inserted_msg = self
            .with_timeout(
                "sql.insert_canonical_message",
                tx.execute(
                    self.queries.insert_canonical_message(),
                    &[
                        SqlParam::Int64(session_id_i64),
                        SqlParam::Int64(branch_id_i64),
                        SqlParam::Int64(entry_id_i64),
                        parent_param,
                        SqlParam::Text(message_json),
                        SqlParam::Int64(created_at_i64),
                    ],
                ),
            )
            .await?;

        self.insert_journal_entry_tx(tx, journal_entry).await?;

        for record in retention_outbox {
            if record.status != RetentionStatus::Deleted {
                self.verify_retention_blob_authorized_tx(
                    tx,
                    &record.payload_ref,
                    &sess_scope,
                    &ctx_scope,
                )
                .await?;
            }
            let record_json = serialize_bounded(record, "retention_record", self.config.limits())?;
            let acked_param = match record.acknowledged_at_unix_ms {
                Some(ts) => SqlParam::Int64(checked_u64_to_i64(ts, "acknowledged_at_unix_ms")?),
                None => SqlParam::Null,
            };
            let _inserted_ret = self
                .with_timeout(
                    "sql.insert_retention_record",
                    tx.execute(
                        self.queries.insert_retention_record(),
                        &[
                            SqlParam::Text(record.idempotency_key.as_str().to_owned()),
                            SqlParam::Int64(checked_u64_to_i64(
                                record.session_id.as_u64(),
                                "session_id",
                            )?),
                            SqlParam::Int64(checked_u64_to_i64(
                                record.branch_id.as_u64(),
                                "branch_id",
                            )?),
                            SqlParam::Text(record.module_id.as_str().to_owned()),
                            SqlParam::Text(record_json),
                            SqlParam::Text(retention_status_to_db(record.status).to_owned()),
                            SqlParam::Int64(checked_u64_to_i64(
                                record.created_at_unix_ms,
                                "created_at_unix_ms",
                            )?),
                            acked_param,
                        ],
                    ),
                )
                .await?;
        }

        Ok(next_rev)
    }
}

#[async_trait]
impl SessionStore for SqlSessionStore {
    async fn load_header(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let rows = self
            .with_timeout(
                "sql.load_header",
                self.backend.query(
                    self.queries.load_header(),
                    &[SqlParam::Int64(session_id_i64)],
                ),
            )
            .await?;

        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let json = row.string_at(0, "header_json")?;
        let header: SessionHeader =
            deserialize_bounded(&json, "session_header", self.config.limits())?;
        Ok(Some(header))
    }

    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError> {
        validate_session_header_ids(&header)?;

        let session_id_i64 = checked_u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let mut tx = self.begin_tx("sql.upsert_header").await?;

        let outcome = async {
            let existing = self
                .with_timeout(
                    "sql.upsert_header.lock",
                    tx.query(
                        self.queries.lock_session_for_fence(),
                        &[SqlParam::Int64(session_id_i64)],
                    ),
                )
                .await?;

            if existing.is_empty() {
                let header_json =
                    serialize_bounded(&header, "session_header", self.config.limits())?;
                let _inserted = self
                    .with_timeout(
                        "sql.upsert_header.insert",
                        tx.execute(
                            self.queries.insert_session(),
                            &[
                                SqlParam::Int64(session_id_i64),
                                SqlParam::Text(header_json),
                                SqlParam::Int64(checked_u64_to_i64(header.revision, "revision")?),
                                SqlParam::Int64(checked_u64_to_i64(
                                    header.lease_holder.as_u64(),
                                    "lease_holder",
                                )?),
                                SqlParam::Int64(checked_u64_to_i64(
                                    header.lease_epoch.as_u64(),
                                    "lease_epoch",
                                )?),
                                SqlParam::Int64(checked_u64_to_i64(
                                    header.created_at_unix_ms,
                                    "created_at_unix_ms",
                                )?),
                                SqlParam::Int64(checked_u64_to_i64(
                                    header.updated_at_unix_ms,
                                    "updated_at_unix_ms",
                                )?),
                            ],
                        ),
                    )
                    .await?;
            } else {
                let fence = StorageFence {
                    session_id: header.session_id,
                    branch_id: header.active_branch_id,
                    writer_id: header.lease_holder,
                    expected_rev: header.revision,
                    expected_lease_epoch: header.lease_epoch,
                };
                let _rev = self
                    .check_and_bump_fence_tx(tx.as_mut(), &fence, Some(&header))
                    .await?;
            }
            Ok::<(), SdkError>(())
        }
        .await;

        match outcome {
            Ok(()) => self.commit_tx("sql.upsert_header.commit", tx).await,
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let branch_id_i64 = checked_u64_to_i64(branch_id.as_u64(), "branch_id")?;
        let limit_plus_one = self
            .config
            .limits()
            .max_transcript_messages
            .checked_add(1)
            .ok_or_else(|| SdkError::Internal("transcript limit overflow".to_owned()))?;
        let limit_i64 = i64::try_from(limit_plus_one)
            .map_err(|_| SdkError::Internal("transcript limit exceeds i64".to_owned()))?;

        let rows = self
            .with_timeout(
                "sql.load_transcript",
                self.backend.query(
                    self.queries.load_transcript(),
                    &[
                        SqlParam::Int64(session_id_i64),
                        SqlParam::Int64(branch_id_i64),
                        SqlParam::Int64(limit_i64),
                    ],
                ),
            )
            .await?;

        StorageLimits::check_collection_len(
            "canonical_transcript",
            rows.len(),
            self.config.limits().max_transcript_messages,
        )?;

        let mut messages = Vec::with_capacity(rows.len());
        for row in &rows {
            let json = row.string_at(0, "message_json")?;
            let msg: CanonicalMessage =
                deserialize_bounded(&json, "canonical_message", self.config.limits())?;
            messages.push(msg);
        }
        Ok(messages)
    }

    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let limit_plus_one = self
            .config
            .limits()
            .max_journal_entries
            .checked_add(1)
            .ok_or_else(|| SdkError::Internal("journal limit overflow".to_owned()))?;
        let limit_i64 = i64::try_from(limit_plus_one)
            .map_err(|_| SdkError::Internal("journal limit exceeds i64".to_owned()))?;

        let rows = self
            .with_timeout(
                "sql.load_journal",
                self.backend.query(
                    self.queries.load_journal(),
                    &[SqlParam::Int64(session_id_i64), SqlParam::Int64(limit_i64)],
                ),
            )
            .await?;

        StorageLimits::check_collection_len(
            "execution_journal",
            rows.len(),
            self.config.limits().max_journal_entries,
        )?;

        let mut entries = Vec::with_capacity(rows.len());
        for row in &rows {
            let json = row.string_at(0, "entry_json")?;
            let entry: JournalEntry =
                deserialize_bounded(&json, "journal_entry", self.config.limits())?;
            entries.push(entry);
        }
        Ok(entries)
    }

    async fn append_journal_entry(
        &self,
        fence: &StorageFence,
        entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        validate_journal_entry_for_fence(fence, &entry)?;

        let mut tx = self.begin_tx("sql.append_journal_entry").await?;
        let outcome = async {
            let next_rev = self
                .check_and_bump_fence_tx(tx.as_mut(), fence, None)
                .await?;
            self.insert_journal_entry_tx(tx.as_mut(), entry).await?;
            Ok::<u64, SdkError>(next_rev)
        }
        .await;

        match outcome {
            Ok(next_rev) => {
                self.commit_tx("sql.append_journal_entry.commit", tx)
                    .await?;
                Ok(next_rev)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    async fn commit_exchange_atomic(
        &self,
        fence: &StorageFence,
        message: CanonicalMessage,
        journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        validate_exchange_commit_inputs(fence, &message, &journal_entry, &retention_outbox)?;
        let message_json = serialize_bounded(&message, "canonical_message", self.config.limits())?;

        let mut tx = self.begin_tx("sql.commit_exchange_atomic").await?;
        let outcome = self
            .commit_exchange_body_tx(
                tx.as_mut(),
                fence,
                &message,
                message_json,
                journal_entry,
                &retention_outbox,
            )
            .await;

        match outcome {
            Ok(next_rev) => {
                self.commit_tx("sql.commit_exchange_atomic.commit", tx)
                    .await?;
                Ok(next_rev)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError> {
        self.store_blob_scoped(UNSCOPED_BLOB_SCOPE, digest, bytes)
            .await
    }

    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE).await
    }
}

pub(super) struct LockedSessionState {
    pub(super) header: SessionHeader,
    pub(super) observed: ObservedSessionFence,
}

pub(super) fn parse_observed_fence_columns(
    row: &SqlRow,
    start_col: usize,
) -> Result<ObservedSessionFence, SdkError> {
    let col_holder = start_col
        .checked_add(1)
        .ok_or_else(|| SdkError::Internal("column index overflow".to_owned()))?;
    let col_epoch = start_col
        .checked_add(2)
        .ok_or_else(|| SdkError::Internal("column index overflow".to_owned()))?;
    let col_valid = start_col
        .checked_add(3)
        .ok_or_else(|| SdkError::Internal("column index overflow".to_owned()))?;
    let col_move = start_col
        .checked_add(4)
        .ok_or_else(|| SdkError::Internal("column index overflow".to_owned()))?;

    let revision = checked_i64_to_u64(row.i64_at(start_col, "revision")?, "revision")?;
    let lease_holder = EngineId::new(checked_i64_to_u64(
        row.i64_at(col_holder, "lease_holder")?,
        "lease_holder",
    )?);
    let lease_epoch = LeaseEpoch::new(checked_i64_to_u64(
        row.i64_at(col_epoch, "lease_epoch")?,
        "lease_epoch",
    )?);
    let lease_valid = parse_lease_valid_flag(row.i64_at(col_valid, "lease_valid")?)?;
    let move_state = RemoteMoveState::from_db_str(&row.string_at(col_move, "move_state")?)?;

    Ok(ObservedSessionFence {
        revision,
        lease_holder,
        lease_epoch,
        lease_valid,
        move_state,
    })
}

pub(super) fn parse_lease_valid_flag(raw: i64) -> Result<bool, SdkError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(SdkError::Internal(format!(
            "corrupt lease_valid flag in remote storage: {other}"
        ))),
    }
}

pub(super) fn serialize_bounded<T: serde::Serialize>(
    value: &T,
    label: &'static str,
    limits: &StorageLimits,
) -> Result<String, SdkError> {
    let encoded = serde_json::to_string(value)
        .map_err(|error| SdkError::Internal(format!("failed to serialize {label}: {error}")))?;
    limits.check_payload_bytes(label, encoded.len())?;
    Ok(encoded)
}

pub(super) fn deserialize_bounded<T: serde::de::DeserializeOwned>(
    json: &str,
    label: &'static str,
    limits: &StorageLimits,
) -> Result<T, SdkError> {
    limits.check_payload_bytes(label, json.len())?;
    serde_json::from_str(json)
        .map_err(|error| SdkError::Internal(format!("corrupt {label}: {error}")))
}

pub(super) async fn rollback_best_effort(tx: Box<dyn SqlTransactionPort>) {
    if let Err(_rollback_err) = tx.rollback().await {
        // Primary error is returned to caller after explicit rollback attempt.
    }
}
