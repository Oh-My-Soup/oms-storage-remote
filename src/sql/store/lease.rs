//! Session creation, write-lease fencing, move-state transitions, title updates, and paginated
//! session index listing for [`SqlSessionStore`].

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId, StorageFence};
use oms_sdk::SdkError;

use super::{
    SqlSessionStore, deserialize_bounded, parse_lease_valid_flag, parse_observed_fence_columns,
    rollback_best_effort, serialize_bounded,
};
use crate::{
    fencing::{
        LeaseStatus, ObservedSessionFence, RemoteMoveState, SessionListItem, SessionPage,
        checked_i64_to_u64, checked_u64_to_i64, compute_next_offset, evaluate_fenced_cas,
        now_unix_ms, validate_session_header_ids, validate_session_title,
    },
    limits::StorageLimits,
    sql::port::SqlParam,
};

impl SqlSessionStore {
    /// Create a new session with an initial active write lease.
    ///
    /// Fails with [`SdkError::FenceConflict`] if `header.session_id` already exists.
    pub async fn create_session(
        &self,
        mut header: SessionHeader,
        initial_writer_id: EngineId,
        lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        header.lease_holder = initial_writer_id;
        header.lease_epoch = lease_epoch;
        validate_session_header_ids(&header)?;

        let header_json = serialize_bounded(&header, "session_header", self.config.limits())?;
        let session_id_i64 = checked_u64_to_i64(header.session_id.as_u64(), "session_id")?;
        let revision_i64 = checked_u64_to_i64(header.revision, "revision")?;
        let holder_i64 = checked_u64_to_i64(initial_writer_id.as_u64(), "lease_holder")?;
        let epoch_i64 = checked_u64_to_i64(lease_epoch.as_u64(), "lease_epoch")?;
        let created_i64 = checked_u64_to_i64(header.created_at_unix_ms, "created_at_unix_ms")?;
        let updated_i64 = checked_u64_to_i64(header.updated_at_unix_ms, "updated_at_unix_ms")?;

        let mut tx = self.begin_tx("sql.create_session").await?;
        let outcome = async {
            let existing = self
                .with_timeout(
                    "sql.create_session.lock",
                    tx.query(
                        self.queries.lock_session_for_fence(),
                        &[SqlParam::Int64(session_id_i64)],
                    ),
                )
                .await?;
            if !existing.is_empty() {
                return Err(SdkError::FenceConflict(format!(
                    "session {} already exists",
                    header.session_id
                )));
            }

            let _inserted = self
                .with_timeout(
                    "sql.create_session.insert",
                    tx.execute(
                        self.queries.insert_session(),
                        &[
                            SqlParam::Int64(session_id_i64),
                            SqlParam::Text(header_json),
                            SqlParam::Int64(revision_i64),
                            SqlParam::Int64(holder_i64),
                            SqlParam::Int64(epoch_i64),
                            SqlParam::Int64(created_i64),
                            SqlParam::Int64(updated_i64),
                        ],
                    ),
                )
                .await?;
            Ok::<(), SdkError>(())
        }
        .await;

        match outcome {
            Ok(()) => {
                self.commit_tx("sql.create_session.commit", tx).await?;
                Ok(header)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Atomically replace the active write lease, immediately fencing off prior writers.
    ///
    /// Enforces strictly increasing `new_lease_epoch > current_lease_epoch` and `move_state == Active`.
    pub async fn replace_lease(
        &self,
        session_id: SessionId,
        new_writer_id: EngineId,
        new_lease_epoch: LeaseEpoch,
    ) -> Result<SessionHeader, SdkError> {
        if new_writer_id.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_holder",
            )));
        }
        if new_lease_epoch.as_u64() == 0 {
            return Err(SdkError::Contract(ContractError::ZeroIdentifier(
                "lease_epoch",
            )));
        }

        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let new_holder_i64 = checked_u64_to_i64(new_writer_id.as_u64(), "lease_holder")?;
        let new_epoch_i64 = checked_u64_to_i64(new_lease_epoch.as_u64(), "lease_epoch")?;

        let mut tx = self.begin_tx("sql.replace_lease").await?;
        let outcome = async {
            let locked = self
                .load_locked_session_tx(tx.as_mut(), session_id, session_id_i64)
                .await?;
            if !locked.observed.move_state.permits_mutation() {
                return Err(SdkError::FenceConflict(format!(
                    "cannot replace lease for session {session_id}: move_state is {}",
                    locked.observed.move_state.as_str()
                )));
            }
            if new_lease_epoch.as_u64() <= locked.observed.lease_epoch.as_u64() {
                return Err(SdkError::StaleEpoch(format!(
                    "replace_lease requires strictly greater lease_epoch: requested {}, current {}",
                    new_lease_epoch.as_u64(),
                    locked.observed.lease_epoch.as_u64()
                )));
            }

            let updated_at = now_unix_ms();
            let mut header = locked.header;
            header.lease_holder = new_writer_id;
            header.lease_epoch = new_lease_epoch;
            header.revision = locked.observed.revision;
            header.updated_at_unix_ms = updated_at;

            let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;
            let affected = self
                .with_timeout(
                    "sql.replace_lease.update",
                    tx.execute(
                        self.queries.replace_lease(),
                        &[
                            SqlParam::Text(updated_json),
                            SqlParam::Int64(new_holder_i64),
                            SqlParam::Int64(new_epoch_i64),
                            SqlParam::Int64(checked_u64_to_i64(updated_at, "updated_at_unix_ms")?),
                            SqlParam::Int64(session_id_i64),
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
                    "concurrent lease modification on session {session_id}"
                )));
            }
            Ok::<SessionHeader, SdkError>(header)
        }
        .await;

        match outcome {
            Ok(header) => {
                self.commit_tx("sql.replace_lease.commit", tx).await?;
                Ok(header)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Explicitly invalidate a session's active lease (`lease_valid = 0`), blocking all writes
    /// until [`Self::replace_lease`] establishes a higher epoch.
    pub async fn invalidate_lease(&self, session_id: SessionId) -> Result<(), SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let updated_at_i64 = checked_u64_to_i64(now_unix_ms(), "updated_at_unix_ms")?;

        let mut tx = self.begin_tx("sql.invalidate_lease").await?;
        let outcome = async {
            let affected = self
                .with_timeout(
                    "sql.invalidate_lease.update",
                    tx.execute(
                        self.queries.invalidate_lease(),
                        &[
                            SqlParam::Int64(updated_at_i64),
                            SqlParam::Int64(session_id_i64),
                        ],
                    ),
                )
                .await?;
            if affected == 0 {
                return Err(SdkError::NotFound(format!(
                    "session {session_id} not found"
                )));
            }
            Ok::<(), SdkError>(())
        }
        .await;

        match outcome {
            Ok(()) => self.commit_tx("sql.invalidate_lease.commit", tx).await,
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Toggle session `move_state` between `Active` and `Frozen` under atomic fenced CAS.
    pub async fn set_move_state(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        frozen: bool,
    ) -> Result<u64, SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {session_id}",
                fence.session_id
            )));
        }

        let target_state = if frozen {
            RemoteMoveState::Frozen
        } else {
            RemoteMoveState::Active
        };
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;

        let mut tx = self.begin_tx("sql.set_move_state").await?;
        let outcome = async {
            let locked = self
                .load_locked_session_tx(tx.as_mut(), session_id, session_id_i64)
                .await?;
            let next_rev = evaluate_fenced_cas(locked.observed, fence, false)?;

            let updated_at = now_unix_ms();
            let mut header = locked.header;
            header.revision = next_rev;
            header.updated_at_unix_ms = updated_at;
            let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;

            let affected = self
                .with_timeout(
                    "sql.set_move_state.update",
                    tx.execute(
                        self.queries.fenced_cas_update_freeze(),
                        &[
                            SqlParam::Int64(checked_u64_to_i64(next_rev, "revision")?),
                            SqlParam::Text(updated_json),
                            SqlParam::Text(target_state.as_str().to_owned()),
                            SqlParam::Int64(checked_u64_to_i64(updated_at, "updated_at_unix_ms")?),
                            SqlParam::Int64(session_id_i64),
                            SqlParam::Int64(checked_u64_to_i64(
                                locked.observed.revision,
                                "revision",
                            )?),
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
                    "atomic move_state CAS update failed for session {session_id}"
                )));
            }
            Ok::<u64, SdkError>(next_rev)
        }
        .await;

        match outcome {
            Ok(next_rev) => {
                self.commit_tx("sql.set_move_state.commit", tx).await?;
                Ok(next_rev)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Transition session `move_state` along legal migration transitions under atomic fenced CAS.
    pub async fn transition_move_state(
        &self,
        session_id: SessionId,
        fence: &StorageFence,
        target_state: RemoteMoveState,
    ) -> Result<u64, SdkError> {
        if fence.session_id != session_id {
            return Err(SdkError::InvalidArgument(format!(
                "fence session_id {} does not match target session_id {session_id}",
                fence.session_id
            )));
        }

        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let mut tx = self.begin_tx("sql.transition_move_state").await?;
        let outcome = async {
            let locked = self
                .load_locked_session_tx(tx.as_mut(), session_id, session_id_i64)
                .await?;
            let legal_transition = matches!(
                (locked.observed.move_state, target_state),
                (
                    RemoteMoveState::Active,
                    RemoteMoveState::Frozen | RemoteMoveState::PreparingMove
                ) | (RemoteMoveState::Frozen, RemoteMoveState::Active)
                    | (
                        RemoteMoveState::PreparingMove,
                        RemoteMoveState::Active | RemoteMoveState::MovedOut
                    )
            );
            if !legal_transition {
                return Err(SdkError::FenceConflict(format!(
                    "illegal move_state transition for session {session_id}: {} -> {}",
                    locked.observed.move_state.as_str(),
                    target_state.as_str()
                )));
            }

            let next_rev = evaluate_fenced_cas(
                ObservedSessionFence {
                    move_state: RemoteMoveState::Active,
                    ..locked.observed
                },
                fence,
                true,
            )?;

            let updated_at = now_unix_ms();
            let mut header = locked.header;
            header.revision = next_rev;
            header.updated_at_unix_ms = updated_at;
            let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;

            let affected = self
                .with_timeout(
                    "sql.transition_move_state.update",
                    tx.execute(
                        self.queries.fenced_cas_update_move_state_explicit(),
                        &[
                            SqlParam::Int64(checked_u64_to_i64(next_rev, "revision")?),
                            SqlParam::Text(updated_json),
                            SqlParam::Text(target_state.as_str().to_owned()),
                            SqlParam::Int64(checked_u64_to_i64(updated_at, "updated_at_unix_ms")?),
                            SqlParam::Int64(session_id_i64),
                            SqlParam::Int64(checked_u64_to_i64(
                                locked.observed.revision,
                                "revision",
                            )?),
                            SqlParam::Int64(checked_u64_to_i64(
                                locked.observed.lease_holder.as_u64(),
                                "lease_holder",
                            )?),
                            SqlParam::Int64(checked_u64_to_i64(
                                locked.observed.lease_epoch.as_u64(),
                                "lease_epoch",
                            )?),
                            SqlParam::Text(locked.observed.move_state.as_str().to_owned()),
                        ],
                    ),
                )
                .await?;
            if affected != 1 {
                return Err(SdkError::FenceConflict(format!(
                    "atomic move_state transition failed for session {session_id}"
                )));
            }
            Ok::<u64, SdkError>(next_rev)
        }
        .await;

        match outcome {
            Ok(next_rev) => {
                self.commit_tx("sql.transition_move_state.commit", tx)
                    .await?;
                Ok(next_rev)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Read current lease and move-state status for `session_id`.
    pub async fn lease_status(&self, session_id: SessionId) -> Result<LeaseStatus, SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let rows = self
            .with_timeout(
                "sql.lease_status",
                self.backend.query(
                    self.queries.get_lease_status(),
                    &[SqlParam::Int64(session_id_i64)],
                ),
            )
            .await?;

        let row = rows
            .first()
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        let observed = parse_observed_fence_columns(row, 0)?;

        Ok(LeaseStatus {
            session_id,
            revision: observed.revision,
            lease_holder: observed.lease_holder,
            lease_epoch: observed.lease_epoch,
            lease_valid: observed.lease_valid,
            move_state: observed.move_state,
        })
    }

    /// Read-only pre-I/O validation confirming that `fence` holds a live active write lease
    /// at the expected revision without mutating storage.
    pub async fn validate_fence(&self, fence: &StorageFence) -> Result<(), SdkError> {
        let status = self.lease_status(fence.session_id).await?;
        let observed = ObservedSessionFence {
            revision: status.revision,
            lease_holder: status.lease_holder,
            lease_epoch: status.lease_epoch,
            lease_valid: status.lease_valid,
            move_state: status.move_state,
        };
        let _next_rev = evaluate_fenced_cas(observed, fence, true)?;
        Ok(())
    }

    /// Fenced mutation updating the human-readable session title.
    pub async fn update_title(
        &self,
        fence: &StorageFence,
        title: impl Into<String>,
    ) -> Result<u64, SdkError> {
        let title = title.into();
        validate_session_title(&title)?;
        let session_id_i64 = checked_u64_to_i64(fence.session_id.as_u64(), "session_id")?;

        let mut tx = self.begin_tx("sql.update_title").await?;
        let outcome = async {
            let next_rev = self
                .check_and_bump_fence_tx(tx.as_mut(), fence, None)
                .await?;
            let updated_at_i64 = checked_u64_to_i64(now_unix_ms(), "updated_at_unix_ms")?;
            let _updated = self
                .with_timeout(
                    "sql.update_title.update",
                    tx.execute(
                        self.queries.update_title(),
                        &[
                            SqlParam::Text(title),
                            SqlParam::Int64(updated_at_i64),
                            SqlParam::Int64(session_id_i64),
                        ],
                    ),
                )
                .await?;
            Ok::<u64, SdkError>(next_rev)
        }
        .await;

        match outcome {
            Ok(next_rev) => {
                self.commit_tx("sql.update_title.commit", tx).await?;
                Ok(next_rev)
            }
            Err(error) => {
                rollback_best_effort(tx).await;
                Err(error)
            }
        }
    }

    /// Read the optional human-readable title of `session_id`.
    pub async fn get_title(&self, session_id: SessionId) -> Result<Option<String>, SdkError> {
        let session_id_i64 = checked_u64_to_i64(session_id.as_u64(), "session_id")?;
        let rows = self
            .with_timeout(
                "sql.get_title",
                self.backend
                    .query(self.queries.get_title(), &[SqlParam::Int64(session_id_i64)]),
            )
            .await?;
        let row = rows
            .first()
            .ok_or_else(|| SdkError::NotFound(format!("session {session_id} not found")))?;
        row.opt_string_at(0, "title").map_err(SdkError::from)
    }

    /// Paginated session index ordered by `session_id ASC` with canonical message counts.
    pub async fn list_sessions(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<SessionPage, SdkError> {
        let bounded_limit = self.config.limits().clamp_page_limit(limit);
        let limit_i64 = i64::try_from(bounded_limit)
            .map_err(|_| SdkError::InvalidArgument("pagination limit exceeds i64".to_owned()))?;
        let offset_i64 = i64::try_from(offset)
            .map_err(|_| SdkError::InvalidArgument("pagination offset exceeds i64".to_owned()))?;

        let count_rows = self
            .with_timeout(
                "sql.list_sessions.count",
                self.backend.query(self.queries.count_sessions(), &[]),
            )
            .await?;
        let total_count = match count_rows.first() {
            Some(row) => checked_i64_to_u64(row.i64_at(0, "session_count")?, "session_count")?,
            None => 0,
        };

        if bounded_limit == 0 {
            return Ok(SessionPage {
                items: Vec::new(),
                next_offset: None,
                total_count,
            });
        }

        let rows = self
            .with_timeout(
                "sql.list_sessions.query",
                self.backend.query(
                    self.queries.list_sessions(),
                    &[SqlParam::Int64(limit_i64), SqlParam::Int64(offset_i64)],
                ),
            )
            .await?;
        StorageLimits::check_collection_len("list_sessions", rows.len(), bounded_limit)?;

        let mut items = Vec::with_capacity(rows.len());
        for row in &rows {
            let sid = SessionId::new(checked_i64_to_u64(
                row.i64_at(0, "session_id")?,
                "session_id",
            )?);
            let header_json = row.string_at(1, "header_json")?;
            let header: SessionHeader =
                deserialize_bounded(&header_json, "session_header", self.config.limits())?;
            let title = row.opt_string_at(2, "title")?;
            let revision = checked_i64_to_u64(row.i64_at(3, "revision")?, "revision")?;
            let lease_holder = EngineId::new(checked_i64_to_u64(
                row.i64_at(4, "lease_holder")?,
                "lease_holder",
            )?);
            let lease_epoch = LeaseEpoch::new(checked_i64_to_u64(
                row.i64_at(5, "lease_epoch")?,
                "lease_epoch",
            )?);
            let lease_valid = parse_lease_valid_flag(row.i64_at(6, "lease_valid")?)?;
            let move_state = RemoteMoveState::from_db_str(&row.string_at(7, "move_state")?)?;
            let message_count =
                checked_i64_to_u64(row.i64_at(8, "message_count")?, "message_count")?;
            let created_at_unix_ms =
                checked_i64_to_u64(row.i64_at(9, "created_at")?, "created_at")?;
            let updated_at_unix_ms =
                checked_i64_to_u64(row.i64_at(10, "updated_at")?, "updated_at")?;

            items.push(SessionListItem {
                session_id: sid,
                active_branch_id: header.active_branch_id,
                revision,
                lease_holder,
                lease_epoch,
                lease_valid,
                move_state,
                title,
                message_count,
                created_at_unix_ms,
                updated_at_unix_ms,
            });
        }

        let next_offset = compute_next_offset(offset, items.len(), total_count)?;
        Ok(SessionPage {
            items,
            next_offset,
            total_count,
        })
    }
}
