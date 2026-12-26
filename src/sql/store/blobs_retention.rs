//! Scoped content-addressed blobs and retention outbox management for [`SqlSessionStore`].

use oms_contracts::{
    BlobRef, ContentDigest, IdempotencyKey, RetentionRecord, RetentionStatus, SessionId,
    StorageFence,
};
use oms_sdk::SdkError;

use super::{
    SqlSessionStore, deserialize_bounded, parse_observed_fence_columns, rollback_best_effort,
    serialize_bounded,
};
use crate::{
    fencing::{
        UNSCOPED_BLOB_SCOPE, checked_u64_to_i64, evaluate_lease_only_fence,
        extract_blob_ref_sha256, now_unix_ms, session_id_from_blob_scope, validate_blob_scope,
        verify_blob_ref_bytes, verify_digest_and_blob_ref,
    },
    sql::port::{SqlParam, SqlTransactionPort},
};

impl SqlSessionStore {
    /// Persist a scoped immutable content blob after verifying `SHA-256(bytes) == digest`
    /// and checking `max_blob_bytes` before transmission.
    pub async fn store_blob_scoped(
        &self,
        session_scope: &str,
        digest: &ContentDigest,
        bytes: &[u8],
    ) -> Result<BlobRef, SdkError> {
        validate_blob_scope(session_scope, "session_scope")?;
        self.config.limits().check_blob_bytes(bytes.len())?;
        let blob_ref = verify_digest_and_blob_ref(digest, bytes)?;

        let mut tx = self.begin_tx("sql.store_blob_scoped").await?;
        let outcome = async {
            if let Some(session_id) = session_id_from_blob_scope(session_scope) {
                let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
                let rows = self
                    .with_timeout(
                        "sql.store_blob_scoped.check_move_state",
                        tx.query(
                            self.queries.lock_session_for_fence(),
                            &[SqlParam::Int64(session_id_i64)],
                        ),
                    )
                    .await?;
                if let Some(row) = rows.first() {
                    let observed = parse_observed_fence_columns(row, 1)?;
                    if !observed.move_state.permits_mutation() {
                        return Err(SdkError::FenceConflict(format!(
                            "cannot store blob in scope `{session_scope}` while session {session_id} move_state is {}",
                            observed.move_state.as_str()
                        )));
                    }
                }
            }
            self.persist_verified_blob_tx(
                tx.as_mut(),
                &blob_ref,
                session_scope,
                bytes,
                digest.as_hex(),
            )
            .await
        }
        .await;

        match outcome {
            Ok(()) => {
                self.commit_tx("sql.store_blob_scoped.commit", tx).await?;
                Ok(blob_ref)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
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

        let auth_rows = self
            .with_timeout(
                "sql.load_blob_scoped.scope",
                self.backend.query(
                    self.queries.check_blob_scope(),
                    &[
                        SqlParam::Text(blob_ref.as_str().to_owned()),
                        SqlParam::Text(authorized_scope.to_owned()),
                    ],
                ),
            )
            .await?;
        if auth_rows.is_empty() {
            return Err(SdkError::CapabilityDenied(format!(
                "scope `{authorized_scope}` is not authorized to load blob `{blob_ref}`; digest is not ambient permission"
            )));
        }

        let rows = self
            .with_timeout(
                "sql.load_blob_scoped.data",
                self.backend.query(
                    self.queries.load_blob(),
                    &[SqlParam::Text(blob_ref.as_str().to_owned())],
                ),
            )
            .await?;
        let row = rows
            .first()
            .ok_or_else(|| SdkError::NotFound(format!("blob `{blob_ref}` not found")))?;

        let bytes = row.bytes_at(0, "bytes")?;
        self.config.limits().check_blob_bytes(bytes.len())?;
        let stored_sha256 = row.string_at(1, "sha256_hex")?;

        let expected_digest = ContentDigest::from_hex(&stored_sha256)?;
        let canonical_ref = verify_digest_and_blob_ref(&expected_digest, &bytes)?;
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
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let rows = self
            .with_timeout(
                "sql.load_pending_retention",
                self.backend.query(
                    self.queries.load_pending_retention(),
                    &[SqlParam::Int64(session_id_i64)],
                ),
            )
            .await?;
        let mut records = Vec::with_capacity(rows.len());
        for row in &rows {
            let json = row.string_at(0, "record_json")?;
            let record: RetentionRecord =
                deserialize_bounded(&json, "retention_record", self.config.limits())?;
            records.push(record);
        }
        Ok(records)
    }

    /// Idempotently acknowledge a pending retention outbox record (`Requested -> Acknowledged`).
    ///
    /// Verifies that `fence` holds the active write lease and `move_state == Active` without
    /// advancing the session revision.
    pub async fn ack_retention(
        &self,
        fence: &StorageFence,
        idempotency_key: &IdempotencyKey,
        acked_at_unix_ms: u64,
    ) -> Result<bool, SdkError> {
        let acked_at_i64 = checked_u64_to_i64(acked_at_unix_ms, "acked_at_unix_ms")?;
        let session_id_i64 = checked_u64_to_i64(fence.session_id.as_u64(), "session_id")?;

        let mut tx = self.begin_tx("sql.ack_retention").await?;
        let outcome = async {
            let locked = self
                .load_locked_session_tx(tx.as_mut(), fence.session_id, session_id_i64)
                .await?;
            evaluate_lease_only_fence(locked.observed, fence)?;

            let rows = self
                .with_timeout(
                    "sql.ack_retention.load",
                    tx.query(
                        self.queries.load_retention_by_key(),
                        &[SqlParam::Text(idempotency_key.as_str().to_owned())],
                    ),
                )
                .await?;
            let row = rows.first().ok_or_else(|| {
                SdkError::NotFound(format!(
                    "retention outbox record `{idempotency_key}` not found"
                ))
            })?;

            if row.i64_at(0, "session_id")? != session_id_i64 {
                return Err(SdkError::InvalidArgument(format!(
                    "retention record `{idempotency_key}` does not belong to session {}",
                    fence.session_id
                )));
            }

            let status = row.string_at(1, "status")?;
            if status == "Acknowledged" {
                return Ok(false);
            }
            if status == "Deleted" {
                return Err(SdkError::FenceConflict(format!(
                    "retention outbox record `{idempotency_key}` was deleted"
                )));
            }

            let record_json = row.string_at(2, "record_json")?;
            let mut record: RetentionRecord =
                deserialize_bounded(&record_json, "retention_record", self.config.limits())?;
            record.status = RetentionStatus::BackendAcknowledged;
            record.acknowledged_at_unix_ms = Some(acked_at_unix_ms);
            let updated_json = serialize_bounded(&record, "retention_record", self.config.limits())?;

            let affected = self
                .with_timeout(
                    "sql.ack_retention.update",
                    tx.execute(
                        self.queries.ack_retention(),
                        &[
                            SqlParam::Int64(acked_at_i64),
                            SqlParam::Text(updated_json),
                            SqlParam::Text(idempotency_key.as_str().to_owned()),
                            SqlParam::Int64(session_id_i64),
                        ],
                    ),
                )
                .await?;
            if affected != 1 {
                return Err(SdkError::FenceConflict(format!(
                    "retention record `{idempotency_key}` could not be acknowledged under active fence"
                )));
            }
            Ok::<bool, SdkError>(true)
        }
        .await;

        match outcome {
            Ok(transitioned) => {
                self.commit_tx("sql.ack_retention.commit", tx).await?;
                Ok(transitioned)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    pub(super) async fn persist_verified_blob_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        blob_ref: &BlobRef,
        session_scope: &str,
        bytes: &[u8],
        sha256_hex: &str,
    ) -> Result<(), SdkError> {
        let existing = self
            .with_timeout(
                "sql.load_blob_for_persist",
                tx.query(
                    self.queries.load_blob(),
                    &[SqlParam::Text(blob_ref.as_str().to_owned())],
                ),
            )
            .await?;

        if let Some(row) = existing.first() {
            let stored_bytes = row.bytes_at(0, "bytes")?;
            let stored_hex = row.string_at(1, "sha256_hex")?;
            if stored_hex != sha256_hex || stored_bytes != bytes {
                return Err(SdkError::Internal(format!(
                    "blob integrity collision detected for `{blob_ref}`"
                )));
            }
        } else {
            let _inserted = self
                .with_timeout(
                    "sql.insert_blob",
                    tx.execute(
                        self.queries.insert_blob(),
                        &[
                            SqlParam::Text(blob_ref.as_str().to_owned()),
                            SqlParam::Text(session_scope.to_owned()),
                            SqlParam::Bytes(bytes.to_vec()),
                            SqlParam::Text(sha256_hex.to_owned()),
                        ],
                    ),
                )
                .await?;
        }

        let stored_at_i64 = checked_u64_to_i64(now_unix_ms(), "stored_at")?;
        let _upserted = self
            .with_timeout(
                "sql.upsert_blob_scope",
                tx.execute(
                    self.queries.upsert_blob_scope(),
                    &[
                        SqlParam::Text(blob_ref.as_str().to_owned()),
                        SqlParam::Text(session_scope.to_owned()),
                        SqlParam::Int64(stored_at_i64),
                    ],
                ),
            )
            .await?;

        Ok(())
    }

    pub(super) async fn verify_retention_blob_authorized_tx(
        &self,
        tx: &mut dyn SqlTransactionPort,
        payload_ref: &BlobRef,
        sess_scope: &str,
        ctx_scope: &str,
    ) -> Result<(), SdkError> {
        let expected_digest = extract_blob_ref_sha256(payload_ref)?;
        let blob_rows = self
            .with_timeout(
                "sql.verify_retention_blob",
                tx.query(
                    self.queries.load_blob(),
                    &[SqlParam::Text(payload_ref.as_str().to_owned())],
                ),
            )
            .await?;
        let row = blob_rows.first().ok_or_else(|| {
            SdkError::NotFound(format!(
                "referenced blob `{payload_ref}` must be persisted and verified before committing"
            ))
        })?;
        let stored_bytes = row.bytes_at(0, "bytes")?;
        let stored_hex = row.string_at(1, "sha256_hex")?;
        if stored_hex != expected_digest.as_hex() {
            return Err(SdkError::InvalidArgument(format!(
                "persisted blob `{payload_ref}` digest mismatch: expected {}, stored {stored_hex}",
                expected_digest.as_hex()
            )));
        }
        let _canonical = verify_digest_and_blob_ref(&expected_digest, &stored_bytes)?;

        let auth_rows = self
            .with_timeout(
                "sql.verify_retention_blob_scope",
                tx.query(
                    self.queries.check_blob_any_scope(),
                    &[
                        SqlParam::Text(payload_ref.as_str().to_owned()),
                        SqlParam::Text(sess_scope.to_owned()),
                        SqlParam::Text(ctx_scope.to_owned()),
                        SqlParam::Text(UNSCOPED_BLOB_SCOPE.to_owned()),
                    ],
                ),
            )
            .await?;
        if auth_rows.is_empty() {
            return Err(SdkError::CapabilityDenied(format!(
                "retention payload blob `{payload_ref}` is not authorized for scope `{sess_scope}`"
            )));
        }
        Ok(())
    }
}
