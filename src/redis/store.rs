//! `RedisSessionStore` — Atomic Lua CAS Redis implementation of `oms_sdk::SessionStore`
//! over [`RedisBackendPort`].

mod blobs_retention;
mod lease;
mod parse;

use std::{fmt, future::Future, sync::Arc};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, JournalEntry,
    RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence,
};
use oms_sdk::{SdkError, SessionStore};

use self::parse::{
    ParsedSessionMeta, deserialize_bounded_bytes, parse_lua_rev_reply, parse_session_meta_hash,
    serialize_bounded,
};
use crate::{
    config::{RemoteBackendKind, RemoteStorageConfig},
    error::RemoteStorageError,
    fencing::{
        UNSCOPED_BLOB_SCOPE, context_blob_scope, evaluate_fenced_cas, extract_blob_ref_sha256,
        now_unix_ms, retention_status_to_db, session_blob_scope, validate_exchange_commit_inputs,
        validate_journal_entry_for_fence, validate_session_header_ids,
    },
    limits::StorageLimits,
    redis::{
        port::RedisBackendPort,
        scripts::{
            RedisKeyspace, SCRIPT_APPEND_JOURNAL, SCRIPT_COMMIT_EXCHANGE, SCRIPT_UPSERT_HEADER,
        },
    },
};

/// Remote Redis session store implementing [`oms_sdk::SessionStore`] with atomic Lua CAS scripts,
/// bounded payload caps, and strict keyspace prefix isolation.
#[derive(Clone)]
pub struct RedisSessionStore {
    config: RemoteStorageConfig,
    backend: Arc<dyn RedisBackendPort>,
    keyspace: RedisKeyspace,
}

impl fmt::Debug for RedisSessionStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisSessionStore")
            .field("prefix", &self.keyspace.prefix())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RedisSessionStore {
    /// Construct a new [`RedisSessionStore`] after verifying `config` targets Redis.
    pub fn new(
        config: RemoteStorageConfig,
        backend: Arc<dyn RedisBackendPort>,
    ) -> Result<Self, RemoteStorageError> {
        if config.backend_kind() != RemoteBackendKind::Redis {
            return Err(RemoteStorageError::BackendMismatch {
                expected: "redis",
                actual: config.backend_kind().as_str(),
            });
        }
        let prefix = config
            .redis_key_prefix()
            .ok_or(RemoteStorageError::BackendMismatch {
                expected: "redis_key_prefix",
                actual: "sql_table_prefix",
            })?;
        let keyspace = RedisKeyspace::new(prefix)?;
        Ok(Self {
            config,
            backend,
            keyspace,
        })
    }

    /// Validated `PrivilegedService` configuration bound to this store.
    pub const fn config(&self) -> &RemoteStorageConfig {
        &self.config
    }

    /// Prefix-isolated Redis keyspace helper.
    pub const fn keyspace(&self) -> &RedisKeyspace {
        &self.keyspace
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

    async fn load_meta_optional(
        &self,
        session_id: SessionId,
    ) -> Result<Option<ParsedSessionMeta>, SdkError> {
        let meta_key = self.keyspace.session_meta_key(session_id);
        let fields = self
            .with_timeout("redis.load_meta", self.backend.hgetall(&meta_key))
            .await?;
        if fields.is_empty() {
            return Ok(None);
        }
        parse_session_meta_hash(session_id, &fields, self.config.limits()).map(Some)
    }

    async fn load_meta_required(
        &self,
        session_id: SessionId,
    ) -> Result<ParsedSessionMeta, SdkError> {
        self.load_meta_optional(session_id)
            .await?
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))
    }
}

#[async_trait]
impl SessionStore for RedisSessionStore {
    async fn load_header(&self, session_id: SessionId) -> Result<Option<SessionHeader>, SdkError> {
        let meta = self.load_meta_optional(session_id).await?;
        Ok(meta.map(|parsed| parsed.header))
    }

    async fn upsert_header(&self, header: SessionHeader) -> Result<(), SdkError> {
        validate_session_header_ids(&header)?;

        let initial_json = serialize_bounded(&header, "session_header", self.config.limits())?;
        let next_rev = header
            .revision
            .checked_add(1)
            .ok_or(SdkError::Contract(ContractError::IdOverflow("revision")))?;
        let updated_at = now_unix_ms();

        let mut updated = header.clone();
        updated.revision = next_rev;
        updated.updated_at_unix_ms = updated_at;
        let updated_json = serialize_bounded(&updated, "session_header", self.config.limits())?;

        if let Some(current) = self.load_meta_optional(header.session_id).await? {
            let fence = StorageFence {
                session_id: header.session_id,
                branch_id: header.active_branch_id,
                writer_id: header.lease_holder,
                expected_rev: header.revision,
                expected_lease_epoch: header.lease_epoch,
            };
            let _checked_next = evaluate_fenced_cas(current.observed, &fence, true)?;
        }

        let keys = [self.keyspace.session_meta_key(header.session_id)];
        let args = [
            initial_json.into_bytes(),
            updated_json.into_bytes(),
            header.revision.to_string().into_bytes(),
            next_rev.to_string().into_bytes(),
            header.lease_holder.as_u64().to_string().into_bytes(),
            header.lease_epoch.as_u64().to_string().into_bytes(),
            header.created_at_unix_ms.to_string().into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.upsert_header",
                self.backend
                    .eval_script(&SCRIPT_UPSERT_HEADER, &keys, &args),
            )
            .await?;
        let _rev = parse_lua_rev_reply(&reply, header.session_id)?;
        Ok(())
    }

    async fn load_transcript(
        &self,
        session_id: SessionId,
        branch_id: BranchId,
    ) -> Result<Vec<CanonicalMessage>, SdkError> {
        let max_msgs = self.config.limits().max_transcript_messages;
        let stop_i64 = i64::try_from(max_msgs)
            .map_err(|_| SdkError::Internal("transcript limit exceeds i64".to_owned()))?;
        let key = self.keyspace.session_transcript_key(session_id, branch_id);

        let raw_items = self
            .with_timeout(
                "redis.load_transcript",
                self.backend.lrange(&key, 0, stop_i64),
            )
            .await?;
        StorageLimits::check_collection_len("canonical_transcript", raw_items.len(), max_msgs)?;

        let mut messages = Vec::with_capacity(raw_items.len());
        for raw in &raw_items {
            let msg: CanonicalMessage =
                deserialize_bounded_bytes(raw, "canonical_message", self.config.limits())?;
            messages.push(msg);
        }
        messages.sort_by_key(|msg| msg.entry_id);
        Ok(messages)
    }

    async fn load_journal(&self, session_id: SessionId) -> Result<Vec<JournalEntry>, SdkError> {
        let max_entries = self.config.limits().max_journal_entries;
        let stop_i64 = i64::try_from(max_entries)
            .map_err(|_| SdkError::Internal("journal limit exceeds i64".to_owned()))?;
        let key = self.keyspace.session_journal_key(session_id);

        let raw_items = self
            .with_timeout("redis.load_journal", self.backend.lrange(&key, 0, stop_i64))
            .await?;
        StorageLimits::check_collection_len("execution_journal", raw_items.len(), max_entries)?;

        let mut entries = Vec::with_capacity(raw_items.len());
        for raw in &raw_items {
            let entry: JournalEntry =
                deserialize_bounded_bytes(raw, "journal_entry", self.config.limits())?;
            entries.push(entry);
        }
        Ok(entries)
    }

    async fn append_journal_entry(
        &self,
        fence: &StorageFence,
        mut entry: JournalEntry,
    ) -> Result<u64, SdkError> {
        validate_journal_entry_for_fence(fence, &entry)?;

        let current = self.load_meta_required(fence.session_id).await?;
        let next_rev = evaluate_fenced_cas(current.observed, fence, true)?;

        let assigned_seq = if entry.journal_seq == 0 {
            let next = current
                .journal_max_seq
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow("journal_seq")))?;
            entry.journal_seq = next;
            next
        } else {
            if entry.journal_seq <= current.journal_max_seq {
                return Err(SdkError::FenceConflict(format!(
                    "journal_seq {} must be strictly greater than existing max {} for session {}",
                    entry.journal_seq, current.journal_max_seq, entry.session_id
                )));
            }
            entry.journal_seq
        };

        let entry_json = serialize_bounded(&entry, "journal_entry", self.config.limits())?;
        let updated_at = now_unix_ms();
        let mut updated_header = current.header;
        updated_header.revision = next_rev;
        updated_header.updated_at_unix_ms = updated_at;
        let updated_header_json =
            serialize_bounded(&updated_header, "session_header", self.config.limits())?;

        let keys = [
            self.keyspace.session_meta_key(fence.session_id),
            self.keyspace.session_journal_key(fence.session_id),
        ];
        let args = [
            fence.expected_rev.to_string().into_bytes(),
            next_rev.to_string().into_bytes(),
            fence.writer_id.as_u64().to_string().into_bytes(),
            fence.expected_lease_epoch.as_u64().to_string().into_bytes(),
            assigned_seq.to_string().into_bytes(),
            entry_json.into_bytes(),
            updated_header_json.into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.append_journal_entry",
                self.backend
                    .eval_script(&SCRIPT_APPEND_JOURNAL, &keys, &args),
            )
            .await?;
        parse_lua_rev_reply(&reply, fence.session_id)
    }

    async fn commit_exchange_atomic(
        &self,
        fence: &StorageFence,
        message: CanonicalMessage,
        mut journal_entry: JournalEntry,
        retention_outbox: Vec<RetentionRecord>,
    ) -> Result<u64, SdkError> {
        validate_exchange_commit_inputs(fence, &message, &journal_entry, &retention_outbox)?;

        let current = self.load_meta_required(fence.session_id).await?;
        let next_rev = evaluate_fenced_cas(current.observed, fence, true)?;

        let assigned_seq = if journal_entry.journal_seq == 0 {
            let next = current
                .journal_max_seq
                .checked_add(1)
                .ok_or(SdkError::Contract(ContractError::IdOverflow("journal_seq")))?;
            journal_entry.journal_seq = next;
            next
        } else {
            if journal_entry.journal_seq <= current.journal_max_seq {
                return Err(SdkError::FenceConflict(format!(
                    "journal_seq {} must be strictly greater than existing max {} for session {}",
                    journal_entry.journal_seq, current.journal_max_seq, journal_entry.session_id
                )));
            }
            journal_entry.journal_seq
        };

        let message_json = serialize_bounded(&message, "canonical_message", self.config.limits())?;
        let journal_json =
            serialize_bounded(&journal_entry, "journal_entry", self.config.limits())?;
        let updated_at = now_unix_ms();
        let mut updated_header = current.header.clone();
        updated_header.revision = next_rev;
        updated_header.updated_at_unix_ms = updated_at;
        let updated_header_json =
            serialize_bounded(&updated_header, "session_header", self.config.limits())?;

        let sess_scope = session_blob_scope(fence.session_id);
        let ctx_scope = context_blob_scope(&current.header.context_scope);

        let persist_msg_blob = !retention_outbox.is_empty();
        let msg_digest = ContentDigest::sha256_of(message_json.as_bytes());
        let msg_blob_ref = BlobRef::from_sha256_digest(&msg_digest);

        let extra_keys = retention_outbox.len().checked_mul(3).ok_or_else(|| {
            SdkError::Internal("retention key vector capacity overflow".to_owned())
        })?;
        let total_keys = 10usize
            .checked_add(extra_keys)
            .ok_or_else(|| SdkError::Internal("redis key vector capacity overflow".to_owned()))?;
        let mut keys = Vec::with_capacity(total_keys);
        keys.push(self.keyspace.session_meta_key(fence.session_id));
        keys.push(self.keyspace.session_journal_key(fence.session_id));
        keys.push(
            self.keyspace
                .session_transcript_key(fence.session_id, fence.branch_id),
        );
        keys.push(
            self.keyspace
                .session_branch_entries_key(fence.session_id, fence.branch_id),
        );
        keys.push(self.keyspace.session_all_entries_key(fence.session_id));
        keys.push(self.keyspace.session_retention_key(fence.session_id));
        keys.push(self.keyspace.session_retention_status_key(fence.session_id));
        keys.push(self.keyspace.blob_data_key(&msg_blob_ref));
        keys.push(self.keyspace.blob_sha256_key(&msg_blob_ref));
        keys.push(self.keyspace.blob_scopes_key(&msg_blob_ref));

        let extra_args = retention_outbox.len().checked_mul(4).ok_or_else(|| {
            SdkError::Internal("retention argument vector capacity overflow".to_owned())
        })?;
        let total_args = 18usize.checked_add(extra_args).ok_or_else(|| {
            SdkError::Internal("redis argument vector capacity overflow".to_owned())
        })?;
        let mut args = Vec::with_capacity(total_args);
        args.push(fence.expected_rev.to_string().into_bytes());
        args.push(next_rev.to_string().into_bytes());
        args.push(fence.writer_id.as_u64().to_string().into_bytes());
        args.push(fence.expected_lease_epoch.as_u64().to_string().into_bytes());
        args.push(message.entry_id.to_string().into_bytes());
        args.push(
            message
                .parent_entry_id
                .map_or_else(Vec::new, |parent_id| parent_id.to_string().into_bytes()),
        );
        args.push(message_json.into_bytes());
        args.push(assigned_seq.to_string().into_bytes());
        args.push(journal_json.into_bytes());
        args.push(updated_header_json.into_bytes());
        args.push(updated_at.to_string().into_bytes());
        args.push(
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        );
        args.push(if persist_msg_blob {
            b"1".to_vec()
        } else {
            b"0".to_vec()
        });
        args.push(msg_digest.as_hex().as_bytes().to_vec());
        args.push(sess_scope.into_bytes());
        args.push(ctx_scope.into_bytes());
        args.push(UNSCOPED_BLOB_SCOPE.as_bytes().to_vec());
        args.push(retention_outbox.len().to_string().into_bytes());

        for record in &retention_outbox {
            let expected_sha = if record.status == RetentionStatus::Deleted {
                String::new()
            } else {
                extract_blob_ref_sha256(&record.payload_ref)?
                    .as_hex()
                    .to_owned()
            };
            keys.push(self.keyspace.blob_data_key(&record.payload_ref));
            keys.push(self.keyspace.blob_sha256_key(&record.payload_ref));
            keys.push(self.keyspace.blob_scopes_key(&record.payload_ref));

            let record_json = serialize_bounded(record, "retention_record", self.config.limits())?;
            args.push(record.idempotency_key.as_str().as_bytes().to_vec());
            args.push(retention_status_to_db(record.status).as_bytes().to_vec());
            args.push(record_json.into_bytes());
            args.push(expected_sha.into_bytes());
        }

        let reply = self
            .with_timeout(
                "redis.commit_exchange_atomic",
                self.backend
                    .eval_script(&SCRIPT_COMMIT_EXCHANGE, &keys, &args),
            )
            .await?;
        parse_lua_rev_reply(&reply, fence.session_id)
    }

    async fn store_blob(&self, digest: &ContentDigest, bytes: &[u8]) -> Result<BlobRef, SdkError> {
        self.store_blob_scoped(UNSCOPED_BLOB_SCOPE, digest, bytes)
            .await
    }

    async fn load_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, SdkError> {
        self.load_blob_scoped(blob_ref, UNSCOPED_BLOB_SCOPE).await
    }
}
