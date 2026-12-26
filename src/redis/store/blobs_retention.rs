//! Scoped content-addressed blobs and retention outbox management for [`RedisSessionStore`].

use oms_contracts::{
    BlobRef, ContentDigest, IdempotencyKey, RetentionRecord, RetentionStatus, SessionId,
    StorageFence,
};
use oms_sdk::SdkError;

use super::{
    RedisSessionStore,
    parse::{
        deserialize_bounded_bytes, parse_lua_ack_reply, parse_lua_ok_reply, serialize_bounded,
    },
};
use crate::{
    fencing::{
        evaluate_lease_only_fence, session_id_from_blob_scope, validate_blob_scope,
        verify_blob_ref_bytes, verify_digest_and_blob_ref,
    },
    redis::scripts::{SCRIPT_ACK_RETENTION, SCRIPT_STORE_BLOB},
};

impl RedisSessionStore {
    /// Persist a scoped immutable content blob after checking `max_blob_bytes` and SHA-256 digest.
    pub async fn store_blob_scoped(
        &self,
        session_scope: &str,
        digest: &ContentDigest,
        bytes: &[u8],
    ) -> Result<BlobRef, SdkError> {
        validate_blob_scope(session_scope, "session_scope")?;
        self.config.limits().check_blob_bytes(bytes.len())?;
        let blob_ref = verify_digest_and_blob_ref(digest, bytes)?;

        let mut keys = vec![
            self.keyspace.blob_data_key(&blob_ref),
            self.keyspace.blob_sha256_key(&blob_ref),
            self.keyspace.blob_scopes_key(&blob_ref),
        ];
        let check_session_flag = if let Some(session_id) = session_id_from_blob_scope(session_scope)
        {
            keys.push(self.keyspace.session_meta_key(session_id));
            b"1".to_vec()
        } else {
            b"0".to_vec()
        };

        let args = [
            bytes.to_vec(),
            digest.as_hex().as_bytes().to_vec(),
            session_scope.as_bytes().to_vec(),
            self.config.limits().max_blob_bytes.to_string().into_bytes(),
            check_session_flag,
        ];

        let reply = self
            .with_timeout(
                "redis.store_blob_scoped",
                self.backend.eval_script(&SCRIPT_STORE_BLOB, &keys, &args),
            )
            .await?;
        parse_lua_ok_reply(&reply, SessionId::initial())?;
        Ok(blob_ref)
    }

    /// Load an immutable blob ONLY if `authorized_scope` is authorized for `blob_ref`,
    /// checking scope authorization BEFORE fetching blob bytes to avoid pre-auth large downloads
    /// and content-addressed existence oracles, then enforcing `max_blob_bytes` and SHA-256.
    pub async fn load_blob_scoped(
        &self,
        blob_ref: &BlobRef,
        authorized_scope: &str,
    ) -> Result<Vec<u8>, SdkError> {
        validate_blob_scope(authorized_scope, "authorized_scope")?;

        let data_key = self.keyspace.blob_data_key(blob_ref);
        let sha_key = self.keyspace.blob_sha256_key(blob_ref);
        let scopes_key = self.keyspace.blob_scopes_key(blob_ref);

        let authorized = self
            .with_timeout(
                "redis.load_blob.scope",
                self.backend.sismember(&scopes_key, authorized_scope),
            )
            .await?;
        if !authorized {
            return Err(SdkError::CapabilityDenied(format!(
                "scope `{authorized_scope}` is not authorized to load blob `{blob_ref}`; digest is not ambient permission"
            )));
        }

        let bytes = self
            .with_timeout("redis.load_blob.data", self.backend.get_bytes(&data_key))
            .await?
            .ok_or_else(|| SdkError::NotFound(format!("blob `{blob_ref}` not found")))?;

        self.config.limits().check_blob_bytes(bytes.len())?;

        let sha_bytes = self
            .with_timeout("redis.load_blob.sha", self.backend.get_bytes(&sha_key))
            .await?
            .ok_or_else(|| {
                SdkError::Internal(format!(
                    "corrupt blob metadata: missing sha256 for `{blob_ref}`"
                ))
            })?;
        let sha_str = String::from_utf8(sha_bytes).map_err(|_| {
            SdkError::Internal(format!(
                "corrupt non-UTF-8 sha256 metadata for `{blob_ref}`"
            ))
        })?;

        let stored_digest = ContentDigest::from_hex(&sha_str)?;
        let canonical_ref = verify_digest_and_blob_ref(&stored_digest, &bytes)?;
        if &canonical_ref != blob_ref {
            return Err(SdkError::Internal(format!(
                "stored blob `{blob_ref}` does not match canonical ref `{canonical_ref}`"
            )));
        }
        verify_blob_ref_bytes(blob_ref, &bytes)?;
        Ok(bytes)
    }

    /// Load all unacknowledged (`RetentionRequested`) retention outbox records for `session_id`.
    pub async fn load_pending_retention(
        &self,
        session_id: SessionId,
    ) -> Result<Vec<RetentionRecord>, SdkError> {
        let retention_key = self.keyspace.session_retention_key(session_id);
        let entries = self
            .with_timeout(
                "redis.load_pending_retention",
                self.backend.hgetall(&retention_key),
            )
            .await?;

        let mut pending = Vec::new();
        for raw_bytes in entries.values() {
            let record: RetentionRecord =
                deserialize_bounded_bytes(raw_bytes, "retention_record", self.config.limits())?;
            if record.status == RetentionStatus::RetentionRequested {
                pending.push(record);
            }
        }
        pending.sort_by(|left, right| {
            left.created_at_unix_ms
                .cmp(&right.created_at_unix_ms)
                .then_with(|| left.idempotency_key.cmp(&right.idempotency_key))
        });
        Ok(pending)
    }

    /// Idempotently acknowledge a pending retention outbox record under active lease + `move_state`.
    pub async fn ack_retention(
        &self,
        fence: &StorageFence,
        idempotency_key: &IdempotencyKey,
        acked_at_unix_ms: u64,
    ) -> Result<bool, SdkError> {
        let meta = self.load_meta_required(fence.session_id).await?;
        evaluate_lease_only_fence(meta.observed, fence)?;

        let retention_key = self.keyspace.session_retention_key(fence.session_id);
        let existing_map = self
            .with_timeout(
                "redis.ack_retention.load",
                self.backend.hgetall(&retention_key),
            )
            .await?;
        let Some(raw) = existing_map.get(idempotency_key.as_str()) else {
            return Err(SdkError::NotFound(format!(
                "retention outbox record `{idempotency_key}` not found"
            )));
        };

        let mut record: RetentionRecord =
            deserialize_bounded_bytes(raw, "retention_record", self.config.limits())?;
        if record.session_id != fence.session_id {
            return Err(SdkError::InvalidArgument(format!(
                "retention record `{idempotency_key}` does not belong to session {}",
                fence.session_id
            )));
        }
        if record.status == RetentionStatus::BackendAcknowledged {
            return Ok(false);
        }
        if record.status == RetentionStatus::Deleted {
            return Err(SdkError::FenceConflict(format!(
                "retention outbox record `{idempotency_key}` was deleted"
            )));
        }

        record.status = RetentionStatus::BackendAcknowledged;
        record.acknowledged_at_unix_ms = Some(acked_at_unix_ms);
        let updated_json = serialize_bounded(&record, "retention_record", self.config.limits())?;

        let keys = [
            self.keyspace.session_meta_key(fence.session_id),
            retention_key,
            self.keyspace.session_retention_status_key(fence.session_id),
        ];
        let args = [
            fence.writer_id.as_u64().to_string().into_bytes(),
            fence.expected_lease_epoch.as_u64().to_string().into_bytes(),
            idempotency_key.as_str().as_bytes().to_vec(),
            updated_json.into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.ack_retention.eval",
                self.backend
                    .eval_script(&SCRIPT_ACK_RETENTION, &keys, &args),
            )
            .await?;
        parse_lua_ack_reply(&reply, fence.session_id, idempotency_key)
    }
}
