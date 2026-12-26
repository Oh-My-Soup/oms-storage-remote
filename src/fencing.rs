//! Verified `oms-kernel` fencing CAS admission bridge, shared session metadata types,
//! and RFC-0001 Slot 4 blob/receipt/retention validation helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use oms_contracts::{
    BlobRef, BranchId, CanonicalMessage, ContentDigest, ContractError, DeliveryState,
    EffectLifecycleState, EngineId, ExecutionContextScope, JournalEntry, LeaseEpoch,
    RetentionRecord, RetentionStatus, SessionHeader, SessionId, StorageFence,
};
use oms_kernel::{
    FencedWriteGuard, KernelError, LeaseEpoch as KernelLeaseEpoch, LeaseState as KernelLeaseState,
    MoveState as KernelMoveState, Revision as KernelRevision, WriterId as KernelWriterId,
    check_fenced_cas,
};
use oms_sdk::SdkError;
use serde::{Deserialize, Serialize};

use crate::limits::{MAX_RETENTION_BATCH, MAX_TITLE_BYTES};

/// Scope identifier used by unscoped `SessionStore::store_blob` / `load_blob`.
///
/// Blobs stored under a session or context scope are never accessible under this tag
/// because content digests are identifiers rather than ambient read authorization.
pub const UNSCOPED_BLOB_SCOPE: &str = "unscoped";

/// Prefix prepended to `ExecutionContextScope::scope_key()` for context blob scopes.
pub const CONTEXT_BLOB_SCOPE_PREFIX: &str = "scope:";

/// Session move state gating fenced storage mutations (RFC-0001 §3.2, §4.4 Slot 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RemoteMoveState {
    /// Normal active session permitting fenced mutations.
    Active,
    /// Session is frozen for migration or export; normal mutations are rejected.
    Frozen,
    /// Source node is fenced for outbound two-phase move preparation; mutations are blocked.
    PreparingMove,
    /// Authority transferred to another store; mutations are permanently blocked here.
    MovedOut,
    /// Destination node holds staged inbound snapshot awaiting commit; mutations are blocked.
    PreparedInbound,
    /// Destination node aborted inbound staging; mutations are blocked.
    AbortedInbound,
}

impl RemoteMoveState {
    /// Canonical persisted string representation matching `oms-storage-sqlite`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Frozen => "Frozen",
            Self::PreparingMove => "PreparingMove",
            Self::MovedOut => "MovedOut",
            Self::PreparedInbound => "PreparedInbound",
            Self::AbortedInbound => "AbortedInbound",
        }
    }

    /// Parse a persisted move-state string fail-closed.
    pub fn from_db_str(raw: &str) -> Result<Self, SdkError> {
        match raw {
            "Active" => Ok(Self::Active),
            "Frozen" => Ok(Self::Frozen),
            "PreparingMove" => Ok(Self::PreparingMove),
            "MovedOut" => Ok(Self::MovedOut),
            "PreparedInbound" => Ok(Self::PreparedInbound),
            "AbortedInbound" => Ok(Self::AbortedInbound),
            other => Err(SdkError::Internal(format!(
                "corrupt move_state in remote storage: `{other}`"
            ))),
        }
    }

    /// Returns `true` only when normal fenced mutations are permitted.
    pub const fn permits_mutation(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Map onto the Verus-verified [`oms_kernel::MoveState`].
    pub const fn to_kernel_move_state(self) -> KernelMoveState {
        match self {
            Self::Active => KernelMoveState::Active,
            Self::Frozen | Self::PreparingMove | Self::PreparedInbound => {
                KernelMoveState::PreparingMove
            }
            Self::MovedOut | Self::AbortedInbound => KernelMoveState::MovedOut,
        }
    }
}

/// Observed authoritative lease, revision, and move state for a persisted session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedSessionFence {
    /// Current persisted session revision.
    pub revision: u64,
    /// Active lease holder engine identifier.
    pub lease_holder: EngineId,
    /// Active monotonic lease epoch (`>= 1`).
    pub lease_epoch: LeaseEpoch,
    /// Whether the active lease is currently valid.
    pub lease_valid: bool,
    /// Current session move state.
    pub move_state: RemoteMoveState,
}

/// Public snapshot of a session's lease and move status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseStatus {
    /// Target session identifier.
    pub session_id: SessionId,
    /// Current persisted revision.
    pub revision: u64,
    /// Active lease holder.
    pub lease_holder: EngineId,
    /// Active lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Whether the active lease is currently valid.
    pub lease_valid: bool,
    /// Current move state.
    pub move_state: RemoteMoveState,
}

/// Indexed session summary returned inside [`SessionPage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListItem {
    /// Unique session identifier.
    pub session_id: SessionId,
    /// Currently active conversation branch.
    pub active_branch_id: BranchId,
    /// Current persisted revision.
    pub revision: u64,
    /// Active lease holder.
    pub lease_holder: EngineId,
    /// Active lease epoch.
    pub lease_epoch: LeaseEpoch,
    /// Whether the active lease is currently valid.
    pub lease_valid: bool,
    /// Current move state.
    pub move_state: RemoteMoveState,
    /// Optional human-readable session title.
    pub title: Option<String>,
    /// Total persisted canonical transcript message count across the session.
    pub message_count: u64,
    /// Session creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Paginated session index response ordered by `session_id ASC`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPage {
    /// Page items ordered by ascending `session_id`.
    pub items: Vec<SessionListItem>,
    /// Offset to pass for the next page, or `None` if no further rows exist.
    pub next_offset: Option<usize>,
    /// Total number of indexed sessions known to the backend.
    pub total_count: u64,
}

/// Evaluate exact RFC-0001 `R14` fenced CAS admission through the Verus-verified
/// [`oms_kernel::check_fenced_cas`].
///
/// Checks:
/// `observed.lease_valid && observed.lease_holder == fence.writer_id
///  && observed.lease_epoch == fence.expected_lease_epoch
///  && (!require_active_move_state || observed.move_state == Active)
///  && observed.revision == fence.expected_rev`
/// and returns the checked non-wrapping next revision (`observed.revision + 1`).
pub fn evaluate_fenced_cas(
    observed: ObservedSessionFence,
    fence: &StorageFence,
    require_active_move_state: bool,
) -> Result<u64, SdkError> {
    if !require_active_move_state
        && !matches!(
            observed.move_state,
            RemoteMoveState::Active | RemoteMoveState::Frozen
        )
    {
        return Err(SdkError::FenceConflict(format!(
            "fence rejected for session {}: cannot toggle move_state `{}` via freeze/unfreeze",
            fence.session_id,
            observed.move_state.as_str()
        )));
    }

    // Report invalidated/replaced lease errors with `SdkError::StaleEpoch` before checking
    // move-state or revision conflicts, matching `oms-storage-sqlite` precedence.
    if !observed.lease_valid {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease is invalidated",
            fence.session_id
        )));
    }
    if observed.lease_epoch != fence.expected_lease_epoch {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: stale lease_epoch (expected {}, active {})",
            fence.session_id,
            fence.expected_lease_epoch.as_u64(),
            observed.lease_epoch.as_u64()
        )));
    }
    if observed.lease_holder != fence.writer_id {
        return Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {}: lease_holder mismatch (writer {}, active holder {})",
            fence.session_id, fence.writer_id, observed.lease_holder
        )));
    }

    let effective_move_state = if require_active_move_state {
        observed.move_state.to_kernel_move_state()
    } else {
        KernelMoveState::Active
    };
    let kernel_lease = KernelLeaseState {
        holder: KernelWriterId::new(observed.lease_holder.as_u64()),
        epoch: KernelLeaseEpoch::new(observed.lease_epoch.as_u64()),
        is_valid: observed.lease_valid,
    };
    let kernel_guard = FencedWriteGuard {
        expected_rev: KernelRevision::new(fence.expected_rev),
        writer_id: KernelWriterId::new(fence.writer_id.as_u64()),
        expected_epoch: KernelLeaseEpoch::new(fence.expected_lease_epoch.as_u64()),
    };

    match check_fenced_cas(
        KernelRevision::new(observed.revision),
        &kernel_lease,
        effective_move_state,
        &kernel_guard,
    ) {
        Ok(next_rev) => Ok(next_rev.as_u64()),
        Err(KernelError::SessionMoveBlocksMutation) => Err(SdkError::FenceConflict(format!(
            "fence rejected for session {}: move_state is {}",
            fence.session_id,
            observed.move_state.as_str()
        ))),
        Err(KernelError::RevisionMismatch) => Err(SdkError::FenceConflict(format!(
            "fence rejected for session {}: revision CAS mismatch (expected {}, observed {})",
            fence.session_id, fence.expected_rev, observed.revision
        ))),
        Err(KernelError::IdExhausted) => {
            Err(SdkError::Contract(ContractError::IdOverflow("revision")))
        }
        Err(other) => Err(SdkError::StaleEpoch(format!(
            "fence rejected for session {} by verified kernel: {other:?}",
            fence.session_id
        ))),
    }
}

/// Evaluate lease-holder/epoch/move-state admission without requiring an exact revision match
/// (used for background retention acknowledgments running alongside turns).
pub fn evaluate_lease_only_fence(
    observed: ObservedSessionFence,
    fence: &StorageFence,
) -> Result<(), SdkError> {
    let aligned_fence = StorageFence {
        expected_rev: observed.revision,
        ..fence.clone()
    };
    let _next_rev = evaluate_fenced_cas(observed, &aligned_fence, true)?;
    Ok(())
}

/// Canonical session scope key for blob authorization (`"session:<id>"`).
pub fn session_blob_scope(session_id: SessionId) -> String {
    format!("session:{}", session_id.as_u64())
}

/// Canonical execution context scope key for scoped blob authorization (`"scope:<key>"`).
pub fn context_blob_scope(scope: &ExecutionContextScope) -> String {
    format!("{CONTEXT_BLOB_SCOPE_PREFIX}{}", scope.scope_key())
}

/// Verify that `bytes` matches `expected_digest` and return the canonical `blob:sha256:<hex>` ref.
pub fn verify_digest_and_blob_ref(
    expected_digest: &ContentDigest,
    bytes: &[u8],
) -> Result<BlobRef, SdkError> {
    let actual_digest = ContentDigest::sha256_of(bytes);
    if &actual_digest != expected_digest {
        return Err(SdkError::InvalidArgument(format!(
            "blob SHA-256 digest mismatch: expected {}, computed {}",
            expected_digest.as_hex(),
            actual_digest.as_hex()
        )));
    }
    Ok(BlobRef::from_sha256_digest(expected_digest))
}

/// Verify that `bytes` matches the SHA-256 digest embedded in `blob_ref`.
pub fn verify_blob_ref_bytes(blob_ref: &BlobRef, bytes: &[u8]) -> Result<(), SdkError> {
    blob_ref
        .verify_sha256_bytes(bytes)
        .map_err(|error| SdkError::Internal(format!("blob integrity check failed: {error}")))
}

/// Extract the validated lowercase 64-character SHA-256 hex digest from a canonical [`BlobRef`].
pub fn extract_blob_ref_sha256(blob_ref: &BlobRef) -> Result<ContentDigest, SdkError> {
    match blob_ref.sha256_digest()? {
        Some(digest) => Ok(digest),
        None => Err(SdkError::InvalidArgument(format!(
            "blob_ref `{blob_ref}` must use canonical `blob:sha256:<hex>` format"
        ))),
    }
}

/// Parse the owning [`SessionId`] from a session-scoped blob scope (`"session:<id>"` or
/// `"scope:session:<id>:branch:<bid>"`).
pub fn session_id_from_blob_scope(scope: &str) -> Option<SessionId> {
    if let Some(id_str) = scope.strip_prefix("session:") {
        return id_str
            .parse::<u64>()
            .ok()
            .filter(|&id| id >= 1)
            .map(SessionId::new);
    }
    if let Some(rest) = scope.strip_prefix("scope:session:") {
        let (id_str, branch_part) = rest.split_once(":branch:")?;
        if !branch_part.is_empty() && branch_part.bytes().all(|byte| byte.is_ascii_digit()) {
            return id_str
                .parse::<u64>()
                .ok()
                .filter(|&id| id >= 1)
                .map(SessionId::new);
        }
    }
    None
}

/// Validate a journal entry against its guarding [`StorageFence`].
pub fn validate_journal_entry_for_fence(
    fence: &StorageFence,
    entry: &JournalEntry,
) -> Result<(), SdkError> {
    if entry.session_id != fence.session_id || entry.branch_id != fence.branch_id {
        return Err(SdkError::InvalidArgument(format!(
            "journal entry ({}, {}) does not match storage fence ({}, {})",
            entry.session_id, entry.branch_id, fence.session_id, fence.branch_id
        )));
    }
    Ok(())
}

/// Validate all structural, acyclicity, receipt, and retention invariants for an atomic exchange
/// commit prior to starting the backend transaction or Lua script.
pub fn validate_exchange_commit_inputs(
    fence: &StorageFence,
    message: &CanonicalMessage,
    journal_entry: &JournalEntry,
    retention_outbox: &[RetentionRecord],
) -> Result<(), SdkError> {
    validate_journal_entry_for_fence(fence, journal_entry)?;

    if message.entry_id == 0 {
        return Err(SdkError::InvalidArgument(
            "canonical message entry_id must be >= 1".to_owned(),
        ));
    }
    if let Some(parent_id) = message.parent_entry_id {
        if parent_id >= message.entry_id {
            return Err(SdkError::InvalidArgument(format!(
                "canonical transcript acyclicity violated: parent_entry_id ({parent_id}) must be < entry_id ({})",
                message.entry_id
            )));
        }
    }

    for receipt in &message.injection_receipts {
        receipt.validate_delivery_invariants()?;
        if !matches!(
            receipt.delivery_state,
            DeliveryState::Acknowledged | DeliveryState::CanonicallyAdopted
        ) {
            return Err(SdkError::Contract(ContractError::InvalidDeliveryState(
                format!(
                    "cannot canonically adopt injection receipt `{}` in state {:?}; requires Acknowledged",
                    receipt.injection_id, receipt.delivery_state
                ),
            )));
        }
    }

    if retention_outbox.len() > MAX_RETENTION_BATCH {
        return Err(SdkError::InvalidArgument(format!(
            "retention outbox batch size {} exceeds max {MAX_RETENTION_BATCH}",
            retention_outbox.len()
        )));
    }

    for record in retention_outbox {
        if record.session_id != fence.session_id {
            return Err(SdkError::InvalidArgument(format!(
                "retention record `{}` session_id {} does not match fence {}",
                record.idempotency_key, record.session_id, fence.session_id
            )));
        }
        if record.status == RetentionStatus::BackendAcknowledged
            && record.acknowledged_at_unix_ms.is_none()
        {
            return Err(SdkError::InvalidArgument(format!(
                "retention record `{}` is BackendAcknowledged without acknowledged_at_unix_ms",
                record.idempotency_key
            )));
        }
        if record.status != RetentionStatus::Deleted {
            let _digest = extract_blob_ref_sha256(&record.payload_ref)?;
        }
    }

    Ok(())
}

/// Validate that all typed numeric identifiers on a [`SessionHeader`] are non-zero.
pub fn validate_session_header_ids(header: &SessionHeader) -> Result<(), SdkError> {
    if header.session_id.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "session_id",
        )));
    }
    if header.active_branch_id.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "branch_id",
        )));
    }
    if header.lease_holder.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "lease_holder",
        )));
    }
    if header.lease_epoch.as_u64() == 0 {
        return Err(SdkError::Contract(ContractError::ZeroIdentifier(
            "lease_epoch",
        )));
    }
    Ok(())
}

/// Validate a blob authorization scope string (`1..=256` bytes, no NUL or control characters).
pub fn validate_blob_scope(scope: &str, field: &'static str) -> Result<(), SdkError> {
    if scope.is_empty() {
        return Err(SdkError::InvalidArgument(format!(
            "{field} must not be empty"
        )));
    }
    if scope.len() > 256 {
        return Err(SdkError::InvalidArgument(format!(
            "{field} length {} exceeds max 256",
            scope.len()
        )));
    }
    if scope.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(SdkError::InvalidArgument(format!(
            "{field} must not contain NUL or ASCII control characters"
        )));
    }
    Ok(())
}

/// Validate a human-readable session title against length and control-character constraints.
pub fn validate_session_title(title: &str) -> Result<(), SdkError> {
    if title.len() > MAX_TITLE_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "session title length {} exceeds max {MAX_TITLE_BYTES}",
            title.len()
        )));
    }
    if title.bytes().any(|byte| byte == 0) {
        return Err(SdkError::InvalidArgument(
            "session title must not contain NUL bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Convert `EffectLifecycleState` to its canonical database string representation.
pub const fn lifecycle_state_to_db(state: EffectLifecycleState) -> &'static str {
    match state {
        EffectLifecycleState::Proposed => "proposed",
        EffectLifecycleState::Prepared => "prepared",
        EffectLifecycleState::Authorized => "authorized",
        EffectLifecycleState::DispatchCommitted => "dispatch_committed",
        EffectLifecycleState::Dispatched => "dispatched",
        EffectLifecycleState::Completed => "completed",
        EffectLifecycleState::Failed => "failed",
        EffectLifecycleState::Denied => "denied",
        EffectLifecycleState::Cancelled => "cancelled",
        EffectLifecycleState::OutcomeUnknown => "outcome_unknown",
        EffectLifecycleState::Recorded => "recorded",
    }
}

/// Convert `RetentionStatus` to its canonical database string representation.
pub const fn retention_status_to_db(status: RetentionStatus) -> &'static str {
    match status {
        RetentionStatus::RetentionRequested => "Requested",
        RetentionStatus::BackendAcknowledged => "Acknowledged",
        RetentionStatus::Deleted => "Deleted",
    }
}

/// Convert a `u64` to a non-negative `i64` for signed-64-bit SQL wire protocols.
pub fn checked_u64_to_i64(value: u64, field: &'static str) -> Result<i64, SdkError> {
    i64::try_from(value).map_err(|_| {
        SdkError::InvalidArgument(format!("field `{field}` value {value} exceeds i64::MAX"))
    })
}

/// Convert a signed `i64` from storage back into a non-negative `u64`.
pub fn checked_i64_to_u64(value: i64, field: &'static str) -> Result<u64, SdkError> {
    u64::try_from(value).map_err(|_| {
        SdkError::Internal(format!(
            "corrupt negative integer in field `{field}`: {value}"
        ))
    })
}

/// Compute `next_offset` for paginated listing with checked arithmetic.
pub fn compute_next_offset(
    offset: usize,
    returned_len: usize,
    total_count: u64,
) -> Result<Option<usize>, SdkError> {
    let advanced = offset
        .checked_add(returned_len)
        .ok_or_else(|| SdkError::InvalidArgument("pagination offset overflow".to_owned()))?;
    let advanced_u64 = u64::try_from(advanced)
        .map_err(|_| SdkError::InvalidArgument("pagination offset exceeds u64".to_owned()))?;
    if returned_len > 0 && advanced_u64 < total_count {
        Ok(Some(advanced))
    } else {
        Ok(None)
    }
}

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
