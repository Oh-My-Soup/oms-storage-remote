//! Offline driver-backed integration tests for `SqlSessionStore` covering PostgreSQL and MySQL
//! dialect DDL/SQL, `oms_sdk::SessionStore` contract parity, lease-epoch fencing, stale CAS
//! rejection, concurrent writer conflicts, move-state freeze/transitions, session index
//! pagination, scoped blobs, retention outbox, payload limits, and deadlines.

#![cfg(feature = "sql")]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentBlock, ContentDigest, EffectLifecycleState,
    EngineId, ExecutionContextScope, IdempotencyKey, JournalEntry, LeaseEpoch, MessageRole,
    ModuleId, RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence, TurnId,
};
use oms_sdk::{SdkError, SessionStore};
use oms_storage_remote::{
    BackendNamespace, ConfigSource, CredentialBinding, EndpointSecurityPolicy, RemoteMoveState,
    RemoteStorageConfig, RemoteStorageConfigSpec, RemoteStorageError, SqlBackendPort, SqlDialect,
    SqlParam, SqlRow, SqlSessionStore, SqlStatement, SqlStatementId, SqlTransactionPort, SqlValue,
    StorageLimits, TlsMode, session_blob_scope,
};
use tokio::sync::{Barrier, Mutex, OwnedMutexGuard};

// ============================================================================
// Transactional In-Memory SQL Driver Engine (PostgreSQL + MySQL dialect-aware)
// ============================================================================

#[derive(Clone, Default)]
struct SqlState {
    ddl_executed: Vec<String>,
    sessions: BTreeMap<i64, SessionRow>,
    journal: Vec<JournalRow>,
    transcript: Vec<TranscriptRow>,
    retention: BTreeMap<String, RetentionRow>,
    blobs: BTreeMap<String, BlobRow>,
    blob_scopes: BTreeSet<(String, String)>,
    next_seq: i64,
}

#[derive(Clone)]
struct SessionRow {
    header_json: String,
    title: Option<String>,
    revision: i64,
    lease_holder: i64,
    lease_epoch: i64,
    lease_valid: i64,
    move_state: String,
    created_at: i64,
    updated_at: i64,
}

#[derive(Clone)]
struct JournalRow {
    seq: i64,
    session_id: i64,
    journal_seq: i64,
    entry_json: String,
}

#[derive(Clone)]
struct TranscriptRow {
    seq: i64,
    session_id: i64,
    branch_id: i64,
    entry_id: i64,
    message_json: String,
}

#[derive(Clone)]
struct RetentionRow {
    session_id: i64,
    status: String,
    record_json: String,
    created_at: i64,
    idempotency_key: String,
}

#[derive(Clone)]
struct BlobRow {
    bytes: Vec<u8>,
    sha256_hex: String,
}

struct InMemorySqlBackend {
    dialect: SqlDialect,
    state: Arc<Mutex<SqlState>>,
    artificial_delay: Mutex<Option<Duration>>,
    blob_data_queries: AtomicUsize,
}

impl InMemorySqlBackend {
    fn new(dialect: SqlDialect) -> Arc<Self> {
        Arc::new(Self {
            dialect,
            state: Arc::new(Mutex::new(SqlState::default())),
            artificial_delay: Mutex::new(None),
            blob_data_queries: AtomicUsize::new(0),
        })
    }

    async fn set_delay(&self, delay: Option<Duration>) {
        *self.artificial_delay.lock().await = delay;
    }

    async fn corrupt_blob_bytes(&self, blob_ref: &BlobRef, tampered: Vec<u8>) {
        let mut state = self.state.lock().await;
        if let Some(row) = state.blobs.get_mut(blob_ref.as_str()) {
            row.bytes = tampered;
        }
    }

    async fn corrupt_session_revision(&self, session_id: SessionId, bad_revision: i64) {
        let mut state = self.state.lock().await;
        if let Some(row) = state
            .sessions
            .get_mut(&i64::try_from(session_id.as_u64()).unwrap())
        {
            row.revision = bad_revision;
        }
    }

    fn blob_data_query_count(&self) -> usize {
        self.blob_data_queries.load(Ordering::SeqCst)
    }

    fn reset_blob_data_query_count(&self) {
        self.blob_data_queries.store(0, Ordering::SeqCst);
    }

    async fn ddl_count(&self) -> usize {
        self.state.lock().await.ddl_executed.len()
    }

    async fn maybe_delay(&self) {
        let delay = *self.artificial_delay.lock().await;
        if let Some(duration) = delay {
            tokio::time::sleep(duration).await;
        }
    }
}

struct InMemorySqlTx {
    guard: OwnedMutexGuard<SqlState>,
    working: SqlState,
}

fn param_i64(params: &[SqlParam], idx: usize) -> Result<i64, RemoteStorageError> {
    match params.get(idx) {
        Some(SqlParam::Int64(val)) => Ok(*val),
        other => Err(RemoteStorageError::BackendFailure {
            backend: "sql",
            reason: format!("expected Int64 param at {idx}, got {other:?}"),
        }),
    }
}

fn param_str(params: &[SqlParam], idx: usize) -> Result<&str, RemoteStorageError> {
    match params.get(idx) {
        Some(SqlParam::Text(val)) => Ok(val.as_str()),
        other => Err(RemoteStorageError::BackendFailure {
            backend: "sql",
            reason: format!("expected Text param at {idx}, got {other:?}"),
        }),
    }
}

fn param_bytes(params: &[SqlParam], idx: usize) -> Result<&[u8], RemoteStorageError> {
    match params.get(idx) {
        Some(SqlParam::Bytes(val)) => Ok(val.as_slice()),
        other => Err(RemoteStorageError::BackendFailure {
            backend: "sql",
            reason: format!("expected Bytes param at {idx}, got {other:?}"),
        }),
    }
}

fn run_query(
    state: &SqlState,
    statement: &SqlStatement,
    params: &[SqlParam],
) -> Result<Vec<SqlRow>, RemoteStorageError> {
    match statement.id {
        SqlStatementId::LoadHeader => {
            let sid = param_i64(params, 0)?;
            Ok(state.sessions.get(&sid).map_or_default(|row| {
                vec![SqlRow::new(vec![SqlValue::Text(row.header_json.clone())])]
            }))
        }
        SqlStatementId::LockSessionForFence => {
            let sid = param_i64(params, 0)?;
            Ok(state.sessions.get(&sid).map_or_default(|row| {
                vec![SqlRow::new(vec![
                    SqlValue::Text(row.header_json.clone()),
                    SqlValue::Int64(row.revision),
                    SqlValue::Int64(row.lease_holder),
                    SqlValue::Int64(row.lease_epoch),
                    SqlValue::Int64(row.lease_valid),
                    SqlValue::Text(row.move_state.clone()),
                ])]
            }))
        }
        SqlStatementId::GetTitle => {
            let sid = param_i64(params, 0)?;
            Ok(state.sessions.get(&sid).map_or_default(|row| {
                let val = row
                    .title
                    .as_ref()
                    .map_or(SqlValue::Null, |title| SqlValue::Text(title.clone()));
                vec![SqlRow::new(vec![val])]
            }))
        }
        SqlStatementId::GetLeaseStatus => {
            let sid = param_i64(params, 0)?;
            Ok(state.sessions.get(&sid).map_or_default(|row| {
                vec![SqlRow::new(vec![
                    SqlValue::Int64(row.revision),
                    SqlValue::Int64(row.lease_holder),
                    SqlValue::Int64(row.lease_epoch),
                    SqlValue::Int64(row.lease_valid),
                    SqlValue::Text(row.move_state.clone()),
                ])]
            }))
        }
        SqlStatementId::LoadJournal => {
            let sid = param_i64(params, 0)?;
            let limit = usize::try_from(param_i64(params, 1)?).unwrap_or(0);
            let mut rows: Vec<&JournalRow> = state
                .journal
                .iter()
                .filter(|row| row.session_id == sid)
                .collect();
            rows.sort_by_key(|row| (row.journal_seq, row.seq));
            Ok(rows
                .into_iter()
                .take(limit)
                .map(|row| SqlRow::new(vec![SqlValue::Text(row.entry_json.clone())]))
                .collect())
        }
        SqlStatementId::MaxJournalSeq => {
            let sid = param_i64(params, 0)?;
            let max_seq = state
                .journal
                .iter()
                .filter(|row| row.session_id == sid)
                .map(|row| row.journal_seq)
                .max()
                .unwrap_or(0);
            Ok(vec![SqlRow::new(vec![SqlValue::Int64(max_seq)])])
        }
        SqlStatementId::LoadTranscript => {
            let sid = param_i64(params, 0)?;
            let bid = param_i64(params, 1)?;
            let limit = usize::try_from(param_i64(params, 2)?).unwrap_or(0);
            let mut rows: Vec<&TranscriptRow> = state
                .transcript
                .iter()
                .filter(|row| row.session_id == sid && row.branch_id == bid)
                .collect();
            rows.sort_by_key(|row| (row.entry_id, row.seq));
            Ok(rows
                .into_iter()
                .take(limit)
                .map(|row| SqlRow::new(vec![SqlValue::Text(row.message_json.clone())]))
                .collect())
        }
        SqlStatementId::CheckParentEntryExists => {
            let sid = param_i64(params, 0)?;
            let parent_id = param_i64(params, 1)?;
            let found = state
                .transcript
                .iter()
                .any(|row| row.session_id == sid && row.entry_id == parent_id);
            Ok(if found {
                vec![SqlRow::new(vec![SqlValue::Int64(1)])]
            } else {
                Vec::new()
            })
        }
        SqlStatementId::LoadPendingRetention => {
            let sid = param_i64(params, 0)?;
            let mut rows: Vec<&RetentionRow> = state
                .retention
                .values()
                .filter(|row| row.session_id == sid && row.status == "Requested")
                .collect();
            rows.sort_by(|left, right| {
                left.created_at
                    .cmp(&right.created_at)
                    .then_with(|| left.idempotency_key.cmp(&right.idempotency_key))
            });
            Ok(rows
                .into_iter()
                .map(|row| SqlRow::new(vec![SqlValue::Text(row.record_json.clone())]))
                .collect())
        }
        SqlStatementId::LoadRetentionByKey => {
            let key = param_str(params, 0)?;
            Ok(state.retention.get(key).map_or_default(|row| {
                vec![SqlRow::new(vec![
                    SqlValue::Int64(row.session_id),
                    SqlValue::Text(row.status.clone()),
                    SqlValue::Text(row.record_json.clone()),
                ])]
            }))
        }
        SqlStatementId::LoadBlob => {
            let blob_ref = param_str(params, 0)?;
            Ok(state.blobs.get(blob_ref).map_or_default(|row| {
                vec![SqlRow::new(vec![
                    SqlValue::Bytes(row.bytes.clone()),
                    SqlValue::Text(row.sha256_hex.clone()),
                ])]
            }))
        }
        SqlStatementId::CheckBlobScope => {
            let blob_ref = param_str(params, 0)?;
            let scope = param_str(params, 1)?;
            let ok = state
                .blob_scopes
                .contains(&(blob_ref.to_owned(), scope.to_owned()));
            Ok(if ok {
                vec![SqlRow::new(vec![SqlValue::Int64(1)])]
            } else {
                Vec::new()
            })
        }
        SqlStatementId::CheckBlobAnyScope => {
            let blob_ref = param_str(params, 0)?;
            let ok = [1, 2, 3].into_iter().any(|idx| {
                param_str(params, idx).is_ok_and(|scope| {
                    state
                        .blob_scopes
                        .contains(&(blob_ref.to_owned(), scope.to_owned()))
                })
            });
            Ok(if ok {
                vec![SqlRow::new(vec![SqlValue::Int64(1)])]
            } else {
                Vec::new()
            })
        }
        SqlStatementId::ListSessions => {
            let limit = usize::try_from(param_i64(params, 0)?).unwrap_or(0);
            let offset = usize::try_from(param_i64(params, 1)?).unwrap_or(0);
            let out = state
                .sessions
                .iter()
                .skip(offset)
                .take(limit)
                .map(|(&sid, row)| {
                    let msg_count = i64::try_from(
                        state
                            .transcript
                            .iter()
                            .filter(|msg| msg.session_id == sid)
                            .count(),
                    )
                    .unwrap_or(0);
                    SqlRow::new(vec![
                        SqlValue::Int64(sid),
                        SqlValue::Text(row.header_json.clone()),
                        row.title
                            .as_ref()
                            .map_or(SqlValue::Null, |title| SqlValue::Text(title.clone())),
                        SqlValue::Int64(row.revision),
                        SqlValue::Int64(row.lease_holder),
                        SqlValue::Int64(row.lease_epoch),
                        SqlValue::Int64(row.lease_valid),
                        SqlValue::Text(row.move_state.clone()),
                        SqlValue::Int64(msg_count),
                        SqlValue::Int64(row.created_at),
                        SqlValue::Int64(row.updated_at),
                    ])
                })
                .collect();
            Ok(out)
        }
        SqlStatementId::CountSessions => {
            let count = i64::try_from(state.sessions.len()).unwrap_or(0);
            Ok(vec![SqlRow::new(vec![SqlValue::Int64(count)])])
        }
        other => Err(RemoteStorageError::BackendFailure {
            backend: "sql",
            reason: format!("unexpected query statement {other:?}"),
        }),
    }
}

fn run_execute(
    state: &mut SqlState,
    statement: &SqlStatement,
    params: &[SqlParam],
) -> Result<u64, RemoteStorageError> {
    match statement.id {
        SqlStatementId::InsertSession => {
            let sid = param_i64(params, 0)?;
            if state.sessions.contains_key(&sid) {
                return Err(RemoteStorageError::BackendFailure {
                    backend: "sql",
                    reason: format!("duplicate primary key session_id={sid}"),
                });
            }
            state.sessions.insert(
                sid,
                SessionRow {
                    header_json: param_str(params, 1)?.to_owned(),
                    title: None,
                    revision: param_i64(params, 2)?,
                    lease_holder: param_i64(params, 3)?,
                    lease_epoch: param_i64(params, 4)?,
                    lease_valid: 1,
                    move_state: "Active".to_owned(),
                    created_at: param_i64(params, 5)?,
                    updated_at: param_i64(params, 6)?,
                },
            );
            Ok(1)
        }
        SqlStatementId::FencedCasUpdateActiveSession => {
            let next_rev = param_i64(params, 0)?;
            let header_json = param_str(params, 1)?;
            let updated_at = param_i64(params, 2)?;
            let sid = param_i64(params, 3)?;
            let expected_rev = param_i64(params, 4)?;
            let expected_holder = param_i64(params, 5)?;
            let expected_epoch = param_i64(params, 6)?;

            if let Some(row) = state.sessions.get_mut(&sid) {
                if row.revision == expected_rev
                    && row.lease_holder == expected_holder
                    && row.lease_epoch == expected_epoch
                    && row.lease_valid == 1
                    && row.move_state == "Active"
                {
                    row.revision = next_rev;
                    row.header_json = header_json.to_owned();
                    row.updated_at = updated_at;
                    return Ok(1);
                }
            }
            Ok(0)
        }
        SqlStatementId::FencedCasUpdateFreezeState => {
            let next_rev = param_i64(params, 0)?;
            let header_json = param_str(params, 1)?;
            let target_move_state = param_str(params, 2)?;
            let updated_at = param_i64(params, 3)?;
            let sid = param_i64(params, 4)?;
            let expected_rev = param_i64(params, 5)?;
            let expected_holder = param_i64(params, 6)?;
            let expected_epoch = param_i64(params, 7)?;

            if let Some(row) = state.sessions.get_mut(&sid) {
                if row.revision == expected_rev
                    && row.lease_holder == expected_holder
                    && row.lease_epoch == expected_epoch
                    && row.lease_valid == 1
                    && matches!(row.move_state.as_str(), "Active" | "Frozen")
                {
                    row.revision = next_rev;
                    row.header_json = header_json.to_owned();
                    row.move_state = target_move_state.to_owned();
                    row.updated_at = updated_at;
                    return Ok(1);
                }
            }
            Ok(0)
        }
        SqlStatementId::FencedCasUpdateMoveStateExplicit => {
            let next_rev = param_i64(params, 0)?;
            let header_json = param_str(params, 1)?;
            let target_move_state = param_str(params, 2)?;
            let updated_at = param_i64(params, 3)?;
            let sid = param_i64(params, 4)?;
            let expected_rev = param_i64(params, 5)?;
            let expected_holder = param_i64(params, 6)?;
            let expected_epoch = param_i64(params, 7)?;
            let expected_move_state = param_str(params, 8)?;

            if let Some(row) = state.sessions.get_mut(&sid) {
                if row.revision == expected_rev
                    && row.lease_holder == expected_holder
                    && row.lease_epoch == expected_epoch
                    && row.lease_valid == 1
                    && row.move_state == expected_move_state
                {
                    row.revision = next_rev;
                    row.header_json = header_json.to_owned();
                    row.move_state = target_move_state.to_owned();
                    row.updated_at = updated_at;
                    return Ok(1);
                }
            }
            Ok(0)
        }
        SqlStatementId::ReplaceLease => {
            let header_json = param_str(params, 0)?;
            let new_holder = param_i64(params, 1)?;
            let new_epoch = param_i64(params, 2)?;
            let updated_at = param_i64(params, 3)?;
            let sid = param_i64(params, 4)?;
            let current_epoch = param_i64(params, 5)?;

            if let Some(row) = state.sessions.get_mut(&sid) {
                if row.lease_epoch == current_epoch && row.move_state == "Active" {
                    row.header_json = header_json.to_owned();
                    row.lease_holder = new_holder;
                    row.lease_epoch = new_epoch;
                    row.lease_valid = 1;
                    row.updated_at = updated_at;
                    return Ok(1);
                }
            }
            Ok(0)
        }
        SqlStatementId::InvalidateLease => {
            let updated_at = param_i64(params, 0)?;
            let sid = param_i64(params, 1)?;
            if let Some(row) = state.sessions.get_mut(&sid) {
                row.lease_valid = 0;
                row.updated_at = updated_at;
                return Ok(1);
            }
            Ok(0)
        }
        SqlStatementId::UpdateTitle => {
            let title = param_str(params, 0)?;
            let updated_at = param_i64(params, 1)?;
            let sid = param_i64(params, 2)?;
            if let Some(row) = state.sessions.get_mut(&sid) {
                row.title = Some(title.to_owned());
                row.updated_at = updated_at;
                return Ok(1);
            }
            Ok(0)
        }
        SqlStatementId::InsertJournalEntry => {
            let sid = param_i64(params, 0)?;
            let journal_seq = param_i64(params, 2)?;
            let entry_json = param_str(params, 3)?;
            if state
                .journal
                .iter()
                .any(|row| row.session_id == sid && row.journal_seq == journal_seq)
            {
                return Err(RemoteStorageError::Sdk(SdkError::FenceConflict(format!(
                    "duplicate journal_seq {journal_seq} for session {sid}"
                ))));
            }
            state.next_seq += 1;
            let seq = state.next_seq;
            state.journal.push(JournalRow {
                seq,
                session_id: sid,
                journal_seq,
                entry_json: entry_json.to_owned(),
            });
            Ok(1)
        }
        SqlStatementId::InsertCanonicalMessage => {
            let sid = param_i64(params, 0)?;
            let bid = param_i64(params, 1)?;
            let entry_id = param_i64(params, 2)?;
            let message_json = param_str(params, 4)?;
            if state.transcript.iter().any(|row| {
                row.session_id == sid && row.branch_id == bid && row.entry_id == entry_id
            }) {
                return Err(RemoteStorageError::Sdk(SdkError::FenceConflict(format!(
                    "duplicate canonical transcript entry_id {entry_id}"
                ))));
            }
            state.next_seq += 1;
            let seq = state.next_seq;
            state.transcript.push(TranscriptRow {
                seq,
                session_id: sid,
                branch_id: bid,
                entry_id,
                message_json: message_json.to_owned(),
            });
            Ok(1)
        }
        SqlStatementId::InsertRetentionRecord => {
            let key = param_str(params, 0)?;
            if state.retention.contains_key(key) {
                return Ok(0);
            }
            state.retention.insert(
                key.to_owned(),
                RetentionRow {
                    session_id: param_i64(params, 1)?,
                    status: param_str(params, 5)?.to_owned(),
                    record_json: param_str(params, 4)?.to_owned(),
                    created_at: param_i64(params, 6)?,
                    idempotency_key: key.to_owned(),
                },
            );
            Ok(1)
        }
        SqlStatementId::AckRetention => {
            let updated_json = param_str(params, 1)?;
            let key = param_str(params, 2)?;
            let sid = param_i64(params, 3)?;
            let active = state
                .sessions
                .get(&sid)
                .is_some_and(|row| row.move_state == "Active");
            if !active {
                return Ok(0);
            }
            if let Some(row) = state.retention.get_mut(key) {
                if row.status == "Requested" {
                    row.status = "Acknowledged".to_owned();
                    row.record_json = updated_json.to_owned();
                    return Ok(1);
                }
            }
            Ok(0)
        }
        SqlStatementId::InsertBlob => {
            let blob_ref = param_str(params, 0)?;
            let bytes = param_bytes(params, 2)?;
            let sha256_hex = param_str(params, 3)?;
            state.blobs.insert(
                blob_ref.to_owned(),
                BlobRow {
                    bytes: bytes.to_vec(),
                    sha256_hex: sha256_hex.to_owned(),
                },
            );
            Ok(1)
        }
        SqlStatementId::UpsertBlobScope => {
            let blob_ref = param_str(params, 0)?;
            let scope = param_str(params, 1)?;
            state
                .blob_scopes
                .insert((blob_ref.to_owned(), scope.to_owned()));
            Ok(1)
        }
        other => Err(RemoteStorageError::BackendFailure {
            backend: "sql",
            reason: format!("unexpected execute statement {other:?}"),
        }),
    }
}

#[async_trait]
impl SqlTransactionPort for InMemorySqlTx {
    async fn query(
        &mut self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<Vec<SqlRow>, RemoteStorageError> {
        run_query(&self.working, statement, params)
    }

    async fn execute(
        &mut self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<u64, RemoteStorageError> {
        run_execute(&mut self.working, statement, params)
    }

    async fn commit(mut self: Box<Self>) -> Result<(), RemoteStorageError> {
        *self.guard = self.working;
        Ok(())
    }

    async fn rollback(self: Box<Self>) -> Result<(), RemoteStorageError> {
        Ok(())
    }
}

#[async_trait]
impl SqlBackendPort for InMemorySqlBackend {
    fn dialect(&self) -> SqlDialect {
        self.dialect
    }

    async fn execute_ddl(&self, statements: &[String]) -> Result<(), RemoteStorageError> {
        self.maybe_delay().await;
        let mut state = self.state.lock().await;
        state.ddl_executed.extend(statements.iter().cloned());
        Ok(())
    }

    async fn query(
        &self,
        statement: &SqlStatement,
        params: &[SqlParam],
    ) -> Result<Vec<SqlRow>, RemoteStorageError> {
        self.maybe_delay().await;
        if statement.id == SqlStatementId::LoadBlob {
            self.blob_data_queries.fetch_add(1, Ordering::SeqCst);
        }
        let state = self.state.lock().await;
        run_query(&state, statement, params)
    }

    async fn begin_transaction(&self) -> Result<Box<dyn SqlTransactionPort>, RemoteStorageError> {
        self.maybe_delay().await;
        let guard = Arc::clone(&self.state).lock_owned().await;
        let working = guard.clone();
        Ok(Box::new(InMemorySqlTx { guard, working }))
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn build_sql_store(
    dialect: SqlDialect,
    limits: StorageLimits,
) -> (SqlSessionStore, Arc<InMemorySqlBackend>) {
    let url = match dialect {
        SqlDialect::Postgres => "postgres://127.0.0.1:5432/oms_test",
        SqlDialect::MySql => "mysql://127.0.0.1:3306/oms_test",
    };
    let config = RemoteStorageConfig::build_with_trusted_roots(
        RemoteStorageConfigSpec {
            source: ConfigSource::OperatorOverride,
            backend_kind: dialect.backend_kind(),
            endpoint_url: url.to_owned(),
            tls_mode: TlsMode::DisableLoopbackOnly,
            credentials: CredentialBinding::LoopbackUnauthenticated,
            security_policy: EndpointSecurityPolicy::default(),
            namespace: Some(BackendNamespace::SqlTablePrefix("oms_".to_owned())),
            limits,
        },
        &[],
    )
    .unwrap();
    let backend = InMemorySqlBackend::new(dialect);
    let store = SqlSessionStore::new(config, backend.clone()).unwrap();
    (store, backend)
}

fn make_header(session_id: u64, writer_id: u64, epoch: u64) -> SessionHeader {
    SessionHeader {
        session_id: SessionId::new(session_id),
        active_branch_id: BranchId::initial(),
        revision: 0,
        lease_holder: EngineId::new(writer_id),
        lease_epoch: LeaseEpoch::new(epoch),
        context_scope: ExecutionContextScope::UserGlobal,
        schema_version: semver::Version::new(0, 1, 0),
        created_at_unix_ms: 1_700_000_000_000 + session_id,
        updated_at_unix_ms: 1_700_000_000_000 + session_id,
    }
}

fn make_journal_entry(session_id: u64, seq: u64, state: EffectLifecycleState) -> JournalEntry {
    let payload = serde_json::json!({ "step": seq });
    let digest = ContentDigest::sha256_of(payload.to_string().as_bytes());
    JournalEntry {
        journal_seq: seq,
        session_id: SessionId::new(session_id),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        effect_id: None,
        logical_call_id: None,
        state,
        payload_digest: digest,
        payload_json: payload,
        recorded_at_unix_ms: 1_700_000_001_000 + seq,
    }
}

fn make_message(entry_id: u64, parent_entry_id: Option<u64>, text: &str) -> CanonicalMessage {
    CanonicalMessage {
        entry_id,
        parent_entry_id,
        turn_id: TurnId::initial(),
        role: MessageRole::User,
        content: vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        created_at_unix_ms: 1_700_000_002_000 + entry_id,
        injection_receipts: Vec::new(),
    }
}

// ============================================================================
// Tests (behavior-named per CS-84)
// ============================================================================

#[tokio::test]
async fn postgres_and_mysql_dialects_generate_valid_ddl_and_fenced_cas_queries() {
    let (pg_store, pg_backend) = build_sql_store(SqlDialect::Postgres, StorageLimits::default());
    pg_store.initialize_schema().await.unwrap();
    assert!(pg_backend.ddl_count().await >= 6);
    assert!(
        pg_store
            .queries()
            .schema_ddl()
            .iter()
            .any(|ddl| ddl.contains("BYTEA") && ddl.contains("oms_blobs"))
    );
    assert!(
        pg_store
            .queries()
            .fenced_cas_update_active()
            .sql
            .contains("$7")
    );
    assert!(
        pg_store
            .queries()
            .fenced_cas_update_active()
            .sql
            .contains("lease_valid = 1 AND move_state = 'Active'")
    );
    assert!(
        pg_store
            .queries()
            .lock_session_for_fence()
            .sql
            .contains("FOR UPDATE")
    );

    let (mysql_store, mysql_backend) = build_sql_store(SqlDialect::MySql, StorageLimits::default());
    mysql_store.initialize_schema().await.unwrap();
    assert!(mysql_backend.ddl_count().await >= 6);
    assert!(
        mysql_store
            .queries()
            .schema_ddl()
            .iter()
            .any(|ddl| ddl.contains("LONGBLOB") && ddl.contains("ENGINE=InnoDB"))
    );
    assert!(
        mysql_store
            .queries()
            .fenced_cas_update_active()
            .sql
            .contains("WHERE session_id = ?")
    );
    assert!(
        !mysql_store
            .queries()
            .fenced_cas_update_active()
            .sql
            .contains("$1")
    );
    // list_sessions must pre-aggregate transcript counts in a derived subquery (no GROUP BY on
    // LONGTEXT/TEXT columns such as header_json or title).
    let list_sql = &mysql_store.queries().list_sessions().sql;
    assert!(list_sql.contains("LEFT JOIN (SELECT session_id, COUNT(*) AS message_count"));
    assert!(!list_sql.contains("GROUP BY s.session_id, s.header_json"));

    // Dialect mismatch between config and backend fails closed.
    let pg_config = pg_store.config().clone();
    let mismatch = SqlSessionStore::new(pg_config, mysql_backend).unwrap_err();
    assert!(matches!(
        mismatch,
        RemoteStorageError::BackendMismatch { .. }
    ));
}

#[tokio::test]
async fn sql_session_store_satisfies_sdk_session_store_trait_for_both_dialects() {
    for dialect in [SqlDialect::Postgres, SqlDialect::MySql] {
        let (store, _backend) = build_sql_store(dialect, StorageLimits::default());
        store.initialize_schema().await.unwrap();
        let trait_obj: Arc<dyn SessionStore> = Arc::new(store.clone());

        let header = make_header(1, 10, 1);
        trait_obj.upsert_header(header.clone()).await.unwrap();
        let loaded = trait_obj
            .load_header(SessionId::new(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.session_id, SessionId::new(1));
        assert_eq!(loaded.revision, 0);

        let fence0 = StorageFence {
            session_id: SessionId::new(1),
            branch_id: BranchId::initial(),
            writer_id: EngineId::new(10),
            expected_rev: 0,
            expected_lease_epoch: LeaseEpoch::new(1),
        };
        let rev1 = trait_obj
            .append_journal_entry(
                &fence0,
                make_journal_entry(1, 0, EffectLifecycleState::DispatchCommitted),
            )
            .await
            .unwrap();
        assert_eq!(rev1, 1);

        let fence1 = StorageFence {
            expected_rev: rev1,
            ..fence0
        };
        let payload = b"immutable-exchange-blob";
        let digest = ContentDigest::sha256_of(payload);
        let blob_ref = trait_obj.store_blob(&digest, payload).await.unwrap();
        assert_eq!(trait_obj.load_blob(&blob_ref).await.unwrap(), payload);

        let retention = RetentionRecord {
            idempotency_key: IdempotencyKey::new("s1:e1:mem").unwrap(),
            exchange_entry_id: 1,
            module_id: ModuleId::new("oms-memory-local").unwrap(),
            session_id: SessionId::new(1),
            branch_id: BranchId::initial(),
            status: RetentionStatus::RetentionRequested,
            payload_ref: blob_ref,
            created_at_unix_ms: 1_700_000_005_000,
            acknowledged_at_unix_ms: None,
        };
        let rev2 = trait_obj
            .commit_exchange_atomic(
                &fence1,
                make_message(1, None, "hello remote sql"),
                make_journal_entry(1, 0, EffectLifecycleState::Recorded),
                vec![retention],
            )
            .await
            .unwrap();
        assert_eq!(rev2, 2);

        let journal = trait_obj.load_journal(SessionId::new(1)).await.unwrap();
        assert_eq!(journal.len(), 2);
        assert_eq!(journal[0].journal_seq, 1);
        assert_eq!(journal[1].journal_seq, 2);

        let transcript = trait_obj
            .load_transcript(SessionId::new(1), BranchId::initial())
            .await
            .unwrap();
        assert_eq!(transcript.len(), 1);
        assert_eq!(transcript[0].entry_id, 1);

        // Idempotent retention acknowledgment does not advance revision.
        let pending = store
            .load_pending_retention(SessionId::new(1))
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        let key = IdempotencyKey::new("s1:e1:mem").unwrap();
        let fence2 = StorageFence {
            expected_rev: rev2,
            ..fence1
        };
        assert!(
            store
                .ack_retention(&fence2, &key, 1_700_000_009_000)
                .await
                .unwrap()
        );
        assert!(
            !store
                .ack_retention(&fence2, &key, 1_700_000_009_500)
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .lease_status(SessionId::new(1))
                .await
                .unwrap()
                .revision,
            rev2
        );
    }
}

#[tokio::test]
async fn sql_lease_epoch_replacement_and_invalidation_fence_prior_writer() {
    let (store, _backend) = build_sql_store(SqlDialect::Postgres, StorageLimits::default());
    let created = store
        .create_session(
            make_header(7, 100, 1),
            EngineId::new(100),
            LeaseEpoch::new(1),
        )
        .await
        .unwrap();
    assert_eq!(created.lease_epoch, LeaseEpoch::new(1));

    // Duplicate create fails closed.
    assert!(matches!(
        store
            .create_session(
                make_header(7, 100, 1),
                EngineId::new(100),
                LeaseEpoch::new(1)
            )
            .await,
        Err(SdkError::FenceConflict(_))
    ));

    // Non-increasing lease epoch is rejected.
    assert!(matches!(
        store
            .replace_lease(SessionId::new(7), EngineId::new(200), LeaseEpoch::new(1))
            .await,
        Err(SdkError::StaleEpoch(_))
    ));

    // Replacing lease with epoch 2 fences out writer 100.
    let replaced = store
        .replace_lease(SessionId::new(7), EngineId::new(200), LeaseEpoch::new(2))
        .await
        .unwrap();
    assert_eq!(replaced.lease_holder, EngineId::new(200));
    assert_eq!(replaced.lease_epoch, LeaseEpoch::new(2));

    let stale_writer_fence = StorageFence {
        session_id: SessionId::new(7),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(100),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    assert!(matches!(
        store
            .append_journal_entry(
                &stale_writer_fence,
                make_journal_entry(7, 1, EffectLifecycleState::Prepared),
            )
            .await,
        Err(SdkError::StaleEpoch(_))
    ));

    // New holder succeeds.
    let new_writer_fence = StorageFence {
        session_id: SessionId::new(7),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(200),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(2),
    };
    let rev1 = store
        .append_journal_entry(
            &new_writer_fence,
            make_journal_entry(7, 1, EffectLifecycleState::Prepared),
        )
        .await
        .unwrap();
    assert_eq!(rev1, 1);

    // Invalidating lease blocks even the current holder until replaced at epoch 3.
    store.invalidate_lease(SessionId::new(7)).await.unwrap();
    let rev1_fence = StorageFence {
        expected_rev: rev1,
        ..new_writer_fence
    };
    assert!(matches!(
        store.validate_fence(&rev1_fence).await,
        Err(SdkError::StaleEpoch(_))
    ));
    assert!(matches!(
        store.update_title(&rev1_fence, "blocked").await,
        Err(SdkError::StaleEpoch(_))
    ));

    let recovered = store
        .replace_lease(SessionId::new(7), EngineId::new(200), LeaseEpoch::new(3))
        .await
        .unwrap();
    assert_eq!(recovered.lease_epoch, LeaseEpoch::new(3));
    let rev2 = store
        .update_title(
            &StorageFence {
                expected_lease_epoch: LeaseEpoch::new(3),
                ..rev1_fence
            },
            "recovered title",
        )
        .await
        .unwrap();
    assert_eq!(rev2, 2);
    assert_eq!(
        store.get_title(SessionId::new(7)).await.unwrap().as_deref(),
        Some("recovered title")
    );
}

#[tokio::test]
async fn sql_stale_cas_and_concurrent_writers_admit_strictly_one_commit() {
    let (store, _backend) = build_sql_store(SqlDialect::Postgres, StorageLimits::default());
    store
        .create_session(make_header(9, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
        .await
        .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let fence = StorageFence {
        session_id: SessionId::new(9),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };

    let store_a = store.clone();
    let barrier_a = Arc::clone(&barrier);
    let fence_a = fence.clone();
    let task_a = tokio::spawn(async move {
        barrier_a.wait().await;
        store_a
            .commit_exchange_atomic(
                &fence_a,
                make_message(1, None, "writer A"),
                make_journal_entry(9, 0, EffectLifecycleState::Recorded),
                Vec::new(),
            )
            .await
    });

    let store_b = store.clone();
    let barrier_b = Arc::clone(&barrier);
    let fence_b = fence.clone();
    let task_b = tokio::spawn(async move {
        barrier_b.wait().await;
        store_b
            .commit_exchange_atomic(
                &fence_b,
                make_message(1, None, "writer B"),
                make_journal_entry(9, 0, EffectLifecycleState::Recorded),
                Vec::new(),
            )
            .await
    });

    let (res_a, res_b) = tokio::join!(task_a, task_b);
    let outcomes = [res_a.unwrap(), res_b.unwrap()];
    let ok_count = outcomes.iter().filter(|res| matches!(res, Ok(1))).count();
    let conflict_count = outcomes
        .iter()
        .filter(|res| matches!(res, Err(SdkError::FenceConflict(_))))
        .count();

    assert_eq!(ok_count, 1, "strictly one racing CAS writer may succeed");
    assert_eq!(
        conflict_count, 1,
        "losing racing CAS writer must receive FenceConflict"
    );

    // Exactly one transcript row and one journal row exist (loser rolled back cleanly).
    assert_eq!(
        store
            .load_transcript(SessionId::new(9), BranchId::initial())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.load_journal(SessionId::new(9)).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn sql_move_state_freeze_and_moved_out_block_all_fenced_mutations() {
    let (store, _backend) = build_sql_store(SqlDialect::MySql, StorageLimits::default());
    store
        .create_session(make_header(12, 5, 1), EngineId::new(5), LeaseEpoch::new(1))
        .await
        .unwrap();

    let fence0 = StorageFence {
        session_id: SessionId::new(12),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(5),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };

    // Freeze session under fenced CAS.
    let rev1 = store
        .set_move_state(SessionId::new(12), &fence0, true)
        .await
        .unwrap();
    assert_eq!(rev1, 1);
    assert_eq!(
        store
            .lease_status(SessionId::new(12))
            .await
            .unwrap()
            .move_state,
        RemoteMoveState::Frozen
    );

    let fence1 = StorageFence {
        expected_rev: rev1,
        ..fence0
    };
    // Journal append, exchange commit, title update, lease replacement, and scoped blob writes blocked.
    assert!(matches!(
        store
            .append_journal_entry(
                &fence1,
                make_journal_entry(12, 1, EffectLifecycleState::Prepared),
            )
            .await,
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store.update_title(&fence1, "frozen write").await,
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store
            .replace_lease(SessionId::new(12), EngineId::new(6), LeaseEpoch::new(2))
            .await,
        Err(SdkError::FenceConflict(_))
    ));
    let blob_bytes = b"session-scoped-payload";
    assert!(matches!(
        store
            .store_blob_scoped(
                &session_blob_scope(SessionId::new(12)),
                &ContentDigest::sha256_of(blob_bytes),
                blob_bytes,
            )
            .await,
        Err(SdkError::FenceConflict(_))
    ));

    // Unfreezing restores normal writes.
    let rev2 = store
        .set_move_state(SessionId::new(12), &fence1, false)
        .await
        .unwrap();
    assert_eq!(rev2, 2);
    let fence2 = StorageFence {
        expected_rev: rev2,
        ..fence1
    };
    let rev3 = store.update_title(&fence2, "active again").await.unwrap();
    assert_eq!(rev3, 3);

    // PreparingMove -> MovedOut permanently freezes session and refuses unfreeze.
    let fence3 = StorageFence {
        expected_rev: rev3,
        ..fence2
    };
    let rev4 = store
        .transition_move_state(SessionId::new(12), &fence3, RemoteMoveState::PreparingMove)
        .await
        .unwrap();
    let fence4 = StorageFence {
        expected_rev: rev4,
        ..fence3
    };
    let rev5 = store
        .transition_move_state(SessionId::new(12), &fence4, RemoteMoveState::MovedOut)
        .await
        .unwrap();
    let fence5 = StorageFence {
        expected_rev: rev5,
        ..fence4
    };
    assert!(matches!(
        store
            .set_move_state(SessionId::new(12), &fence5, false)
            .await,
        Err(SdkError::FenceConflict(_))
    ));
}

#[tokio::test]
async fn sql_session_index_pagination_orders_sparse_ids_with_counts_and_page_limits() {
    let limits = StorageLimits {
        max_list_page_size: 2,
        ..StorageLimits::default()
    };
    let (store, _backend) = build_sql_store(SqlDialect::Postgres, limits);

    for sid in [42_u64, 5, 10_005, 2, 10] {
        store
            .create_session(make_header(sid, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
            .await
            .unwrap();
    }

    // Add 2 canonical messages and a title to session 10.
    let fence0 = StorageFence {
        session_id: SessionId::new(10),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let rev1 = store
        .commit_exchange_atomic(
            &fence0,
            make_message(1, None, "first"),
            make_journal_entry(10, 0, EffectLifecycleState::Recorded),
            Vec::new(),
        )
        .await
        .unwrap();
    let rev2 = store
        .commit_exchange_atomic(
            &StorageFence {
                expected_rev: rev1,
                ..fence0.clone()
            },
            make_message(2, Some(1), "second"),
            make_journal_entry(10, 0, EffectLifecycleState::Recorded),
            Vec::new(),
        )
        .await
        .unwrap();
    let _rev3 = store
        .update_title(
            &StorageFence {
                expected_rev: rev2,
                ..fence0
            },
            "Session Ten",
        )
        .await
        .unwrap();

    // Requesting limit=100 is clamped to max_list_page_size=2.
    let page1 = store.list_sessions(100, 0).await.unwrap();
    assert_eq!(page1.total_count, 5);
    assert_eq!(page1.items.len(), 2);
    assert_eq!(page1.items[0].session_id, SessionId::new(2));
    assert_eq!(page1.items[1].session_id, SessionId::new(5));
    assert_eq!(page1.next_offset, Some(2));

    let page2 = store
        .list_sessions(100, page1.next_offset.unwrap())
        .await
        .unwrap();
    assert_eq!(page2.items.len(), 2);
    assert_eq!(page2.items[0].session_id, SessionId::new(10));
    assert_eq!(page2.items[0].message_count, 2);
    assert_eq!(page2.items[0].title.as_deref(), Some("Session Ten"));
    assert_eq!(page2.items[1].session_id, SessionId::new(42));
    assert_eq!(page2.next_offset, Some(4));

    let page3 = store
        .list_sessions(100, page2.next_offset.unwrap())
        .await
        .unwrap();
    assert_eq!(page3.items.len(), 1);
    assert_eq!(page3.items[0].session_id, SessionId::new(10_005));
    assert_eq!(page3.next_offset, None);
}

#[tokio::test]
async fn sql_scoped_blobs_enforce_authorization_integrity_caps_and_timeouts() {
    let limits = StorageLimits {
        operation_timeout_ms: 40,
        max_blob_bytes: 64,
        ..StorageLimits::default()
    };
    let (store, backend) = build_sql_store(SqlDialect::Postgres, limits);

    let data = b"authorized-blob-bytes";
    let digest = ContentDigest::sha256_of(data);
    let blob_ref = store
        .store_blob_scoped(&session_blob_scope(SessionId::new(1)), &digest, data)
        .await
        .unwrap();

    // Cross-session read denied fail-closed WITHOUT fetching blob bytes (no pre-auth download)
    // and nonexistent blob returns the same CapabilityDenied (no existence oracle).
    backend.reset_blob_data_query_count();
    assert!(matches!(
        store
            .load_blob_scoped(&blob_ref, &session_blob_scope(SessionId::new(2)))
            .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    assert!(matches!(
        store.load_blob(&blob_ref).await,
        Err(SdkError::CapabilityDenied(_))
    ));
    let missing_ref = BlobRef::from_sha256_digest(&ContentDigest::sha256_of(b"never-stored"));
    assert!(matches!(
        store
            .load_blob_scoped(&missing_ref, &session_blob_scope(SessionId::new(2)))
            .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        backend.blob_data_query_count(),
        0,
        "unauthorized blob loads must never download blob bytes"
    );

    // Oversized blob rejected before write.
    let oversized = vec![b'x'; 65];
    assert!(matches!(
        store
            .store_blob(&ContentDigest::sha256_of(&oversized), &oversized)
            .await,
        Err(SdkError::InvalidArgument(_))
    ));

    // Tampered persisted blob rejected on read via SHA-256 verification.
    backend
        .corrupt_blob_bytes(&blob_ref, b"corrupted-bytes-xxxx!".to_vec())
        .await;
    assert!(matches!(
        store
            .load_blob_scoped(&blob_ref, &session_blob_scope(SessionId::new(1)))
            .await,
        Err(SdkError::InvalidArgument(_) | SdkError::Internal(_))
    ));

    // Backend exceeding operation_timeout_ms fails with SdkError::TimedOut.
    backend.set_delay(Some(Duration::from_millis(120))).await;
    assert!(matches!(
        store.load_header(SessionId::new(1)).await,
        Err(SdkError::TimedOut(_))
    ));
}

#[tokio::test]
async fn sql_locked_session_rejects_corrupt_header_column_divergence_fail_closed() {
    let (store, backend) = build_sql_store(SqlDialect::Postgres, StorageLimits::default());
    store
        .create_session(make_header(88, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
        .await
        .unwrap();

    // Tamper the SQL row revision column so it diverges from header_json.revision.
    backend
        .corrupt_session_revision(SessionId::new(88), 42)
        .await;

    let fence = StorageFence {
        session_id: SessionId::new(88),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 42,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    assert!(matches!(
        store.update_title(&fence, "should fail").await,
        Err(SdkError::Internal(_))
    ));
}
