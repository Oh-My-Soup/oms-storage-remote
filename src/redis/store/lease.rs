//! Session creation, write-lease fencing, move-state transitions, title updates, and escaped-glob
//! `SCAN` pagination for [`RedisSessionStore`].

use std::collections::BTreeSet;

use oms_contracts::{ContractError, EngineId, LeaseEpoch, SessionHeader, SessionId, StorageFence};
use oms_sdk::SdkError;

use super::{
    RedisSessionStore,
    parse::{parse_lua_ok_reply, parse_lua_rev_reply, serialize_bounded},
};
use crate::{
    fencing::{
        LeaseStatus, ObservedSessionFence, RemoteMoveState, SessionListItem, SessionPage,
        compute_next_offset, evaluate_fenced_cas, now_unix_ms, validate_session_header_ids,
        validate_session_title,
    },
    limits::MAX_REDIS_SCAN_ITERATIONS,
    redis::scripts::{
        SCRIPT_CREATE_SESSION, SCRIPT_INVALIDATE_LEASE, SCRIPT_REPLACE_LEASE,
        SCRIPT_SET_MOVE_STATE, SCRIPT_UPDATE_TITLE,
    },
};

impl RedisSessionStore {
    /// Create a brand-new session with an initial active write lease.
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
        let keys = [self.keyspace.session_meta_key(header.session_id)];
        let args = [
            header_json.into_bytes(),
            header.revision.to_string().into_bytes(),
            initial_writer_id.as_u64().to_string().into_bytes(),
            lease_epoch.as_u64().to_string().into_bytes(),
            header.created_at_unix_ms.to_string().into_bytes(),
            header.updated_at_unix_ms.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.create_session",
                self.backend
                    .eval_script(&SCRIPT_CREATE_SESSION, &keys, &args),
            )
            .await?;
        let _rev = parse_lua_rev_reply(&reply, header.session_id)?;
        Ok(header)
    }

    /// Atomically replace the active write lease, immediately fencing off prior writers.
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

        let current = self.load_meta_required(session_id).await?;
        if !current.observed.move_state.permits_mutation() {
            return Err(SdkError::FenceConflict(format!(
                "cannot replace lease for session {session_id}: move_state is {}",
                current.observed.move_state.as_str()
            )));
        }
        if new_lease_epoch.as_u64() <= current.observed.lease_epoch.as_u64() {
            return Err(SdkError::StaleEpoch(format!(
                "replace_lease requires strictly greater lease_epoch: requested {}, current {}",
                new_lease_epoch.as_u64(),
                current.observed.lease_epoch.as_u64()
            )));
        }

        let updated_at = now_unix_ms();
        let mut updated_header = current.header;
        updated_header.lease_holder = new_writer_id;
        updated_header.lease_epoch = new_lease_epoch;
        updated_header.revision = current.observed.revision;
        updated_header.updated_at_unix_ms = updated_at;

        let updated_json =
            serialize_bounded(&updated_header, "session_header", self.config.limits())?;
        let keys = [self.keyspace.session_meta_key(session_id)];
        let args = [
            new_writer_id.as_u64().to_string().into_bytes(),
            new_lease_epoch.as_u64().to_string().into_bytes(),
            current.observed.revision.to_string().into_bytes(),
            current
                .observed
                .lease_epoch
                .as_u64()
                .to_string()
                .into_bytes(),
            updated_json.into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.replace_lease",
                self.backend
                    .eval_script(&SCRIPT_REPLACE_LEASE, &keys, &args),
            )
            .await?;
        let committed_rev = parse_lua_rev_reply(&reply, session_id)?;
        updated_header.revision = committed_rev;
        Ok(updated_header)
    }

    /// Explicitly invalidate a session's active lease (`lease_valid = 0`).
    pub async fn invalidate_lease(&self, session_id: SessionId) -> Result<(), SdkError> {
        let keys = [self.keyspace.session_meta_key(session_id)];
        let args = [now_unix_ms().to_string().into_bytes()];
        let reply = self
            .with_timeout(
                "redis.invalidate_lease",
                self.backend
                    .eval_script(&SCRIPT_INVALIDATE_LEASE, &keys, &args),
            )
            .await?;
        parse_lua_ok_reply(&reply, session_id)
    }

    /// Toggle session `move_state` between `Active` and `Frozen` under atomic Lua CAS.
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
        let current = self.load_meta_required(session_id).await?;
        let next_rev = evaluate_fenced_cas(current.observed, fence, false)?;

        let updated_at = now_unix_ms();
        let mut header = current.header;
        header.revision = next_rev;
        header.updated_at_unix_ms = updated_at;
        let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;

        let keys = [self.keyspace.session_meta_key(session_id)];
        let args = [
            fence.expected_rev.to_string().into_bytes(),
            next_rev.to_string().into_bytes(),
            fence.writer_id.as_u64().to_string().into_bytes(),
            fence.expected_lease_epoch.as_u64().to_string().into_bytes(),
            target_state.as_str().as_bytes().to_vec(),
            b"Active,Frozen".to_vec(),
            updated_json.into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.set_move_state",
                self.backend
                    .eval_script(&SCRIPT_SET_MOVE_STATE, &keys, &args),
            )
            .await?;
        parse_lua_rev_reply(&reply, session_id)
    }

    /// Transition session `move_state` along legal migration transitions under atomic Lua CAS.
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

        let current = self.load_meta_required(session_id).await?;
        let legal_transition = matches!(
            (current.observed.move_state, target_state),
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
                current.observed.move_state.as_str(),
                target_state.as_str()
            )));
        }

        let next_rev = evaluate_fenced_cas(
            ObservedSessionFence {
                move_state: RemoteMoveState::Active,
                ..current.observed
            },
            fence,
            true,
        )?;

        let updated_at = now_unix_ms();
        let mut header = current.header;
        header.revision = next_rev;
        header.updated_at_unix_ms = updated_at;
        let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;

        let keys = [self.keyspace.session_meta_key(session_id)];
        let args = [
            fence.expected_rev.to_string().into_bytes(),
            next_rev.to_string().into_bytes(),
            fence.writer_id.as_u64().to_string().into_bytes(),
            fence.expected_lease_epoch.as_u64().to_string().into_bytes(),
            target_state.as_str().as_bytes().to_vec(),
            current.observed.move_state.as_str().as_bytes().to_vec(),
            updated_json.into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.transition_move_state",
                self.backend
                    .eval_script(&SCRIPT_SET_MOVE_STATE, &keys, &args),
            )
            .await?;
        parse_lua_rev_reply(&reply, session_id)
    }

    /// Read current lease and move-state status for `session_id`.
    pub async fn lease_status(&self, session_id: SessionId) -> Result<LeaseStatus, SdkError> {
        let meta = self.load_meta_required(session_id).await?;
        Ok(LeaseStatus {
            session_id,
            revision: meta.observed.revision,
            lease_holder: meta.observed.lease_holder,
            lease_epoch: meta.observed.lease_epoch,
            lease_valid: meta.observed.lease_valid,
            move_state: meta.observed.move_state,
        })
    }

    /// Read-only pre-I/O fence check driven through the Verus-verified `oms-kernel`.
    pub async fn validate_fence(&self, fence: &StorageFence) -> Result<(), SdkError> {
        let meta = self.load_meta_required(fence.session_id).await?;
        let _next_rev = evaluate_fenced_cas(meta.observed, fence, true)?;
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

        let current = self.load_meta_required(fence.session_id).await?;
        let next_rev = evaluate_fenced_cas(current.observed, fence, true)?;

        let updated_at = now_unix_ms();
        let mut header = current.header;
        header.revision = next_rev;
        header.updated_at_unix_ms = updated_at;
        let updated_json = serialize_bounded(&header, "session_header", self.config.limits())?;

        let keys = [self.keyspace.session_meta_key(fence.session_id)];
        let args = [
            fence.expected_rev.to_string().into_bytes(),
            next_rev.to_string().into_bytes(),
            fence.writer_id.as_u64().to_string().into_bytes(),
            fence.expected_lease_epoch.as_u64().to_string().into_bytes(),
            title.into_bytes(),
            updated_json.into_bytes(),
            updated_at.to_string().into_bytes(),
            self.config
                .limits()
                .max_payload_bytes
                .to_string()
                .into_bytes(),
        ];

        let reply = self
            .with_timeout(
                "redis.update_title",
                self.backend.eval_script(&SCRIPT_UPDATE_TITLE, &keys, &args),
            )
            .await?;
        parse_lua_rev_reply(&reply, fence.session_id)
    }

    /// Read the optional human-readable title of `session_id`.
    pub async fn get_title(&self, session_id: SessionId) -> Result<Option<String>, SdkError> {
        let meta = self.load_meta_required(session_id).await?;
        Ok(meta.title)
    }

    /// Paginated session index discovered via escaped prefix `SCAN` and ordered deterministically
    /// by `session_id ASC`.
    pub async fn list_sessions(
        &self,
        limit: usize,
        offset: usize,
    ) -> Result<SessionPage, SdkError> {
        let bounded_limit = self.config.limits().clamp_page_limit(limit);
        let pattern = self.keyspace.session_meta_scan_pattern();
        let scan_count = self.config.limits().redis_scan_count;

        let mut discovered_ids = BTreeSet::new();
        let mut cursor = "0".to_owned();
        let mut iterations: usize = 0;

        loop {
            iterations = iterations.checked_add(1).ok_or_else(|| {
                SdkError::Internal("redis scan iteration counter overflow".to_owned())
            })?;
            if iterations > MAX_REDIS_SCAN_ITERATIONS {
                return Err(SdkError::Internal(format!(
                    "redis SCAN exceeded max iterations ({MAX_REDIS_SCAN_ITERATIONS})"
                )));
            }

            let page = self
                .with_timeout(
                    "redis.list_sessions.scan",
                    self.backend.scan(&cursor, &pattern, scan_count),
                )
                .await?;
            for key in page.keys {
                if let Some(session_id) = self.keyspace.parse_session_id_from_meta_key(&key) {
                    let _inserted = discovered_ids.insert(session_id);
                }
            }
            if page.next_cursor == "0" {
                break;
            }
            cursor = page.next_cursor;
        }

        let total_count = u64::try_from(discovered_ids.len())
            .map_err(|_| SdkError::Internal("session count exceeds u64".to_owned()))?;
        if bounded_limit == 0 {
            return Ok(SessionPage {
                items: Vec::new(),
                next_offset: None,
                total_count,
            });
        }

        let mut items = Vec::with_capacity(bounded_limit);
        for session_id in discovered_ids.into_iter().skip(offset).take(bounded_limit) {
            if let Some(meta) = self.load_meta_optional(session_id).await? {
                items.push(SessionListItem {
                    session_id,
                    active_branch_id: meta.header.active_branch_id,
                    revision: meta.observed.revision,
                    lease_holder: meta.observed.lease_holder,
                    lease_epoch: meta.observed.lease_epoch,
                    lease_valid: meta.observed.lease_valid,
                    move_state: meta.observed.move_state,
                    title: meta.title,
                    message_count: meta.message_count,
                    created_at_unix_ms: meta.created_at_unix_ms,
                    updated_at_unix_ms: meta.updated_at_unix_ms,
                });
            }
        }

        let next_offset = compute_next_offset(offset, items.len(), total_count)?;
        Ok(SessionPage {
            items,
            next_offset,
            total_count,
        })
    }
}
