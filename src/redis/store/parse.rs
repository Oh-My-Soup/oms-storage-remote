//! Strict fail-closed parsing for Redis session metadata hashes, atomic Lua CAS replies,
//! and bounded JSON serialization.

use std::collections::BTreeMap;

use oms_contracts::{
    ContractError, EngineId, IdempotencyKey, LeaseEpoch, SessionHeader, SessionId,
};
use oms_sdk::SdkError;

use crate::{
    fencing::{ObservedSessionFence, RemoteMoveState},
    limits::StorageLimits,
    redis::port::RedisValue,
};

pub(super) struct ParsedSessionMeta {
    pub(super) header: SessionHeader,
    pub(super) observed: ObservedSessionFence,
    pub(super) title: Option<String>,
    pub(super) created_at_unix_ms: u64,
    pub(super) updated_at_unix_ms: u64,
    pub(super) journal_max_seq: u64,
    pub(super) message_count: u64,
}

pub(super) fn parse_session_meta_hash(
    session_id: SessionId,
    fields: &BTreeMap<String, Vec<u8>>,
    limits: &StorageLimits,
) -> Result<ParsedSessionMeta, SdkError> {
    let header_bytes = required_field_bytes(fields, "header_json", session_id)?;
    let header: SessionHeader = deserialize_bounded_bytes(header_bytes, "session_header", limits)?;
    if header.session_id != session_id {
        return Err(SdkError::Internal(format!(
            "corrupt Redis session metadata: key session {session_id} holds header for {}",
            header.session_id
        )));
    }

    let revision = parse_u64_field(fields, "revision", session_id)?;
    let lease_holder = EngineId::new(parse_u64_field(fields, "lease_holder", session_id)?);
    let lease_epoch = LeaseEpoch::new(parse_u64_field(fields, "lease_epoch", session_id)?);
    if lease_epoch.as_u64() == 0 {
        return Err(SdkError::Internal(format!(
            "corrupt Redis session metadata for {session_id}: zero lease_epoch"
        )));
    }
    let lease_valid = match required_field_str(fields, "lease_valid", session_id)? {
        "1" => true,
        "0" => false,
        other => {
            return Err(SdkError::Internal(format!(
                "corrupt lease_valid `{other}` for session {session_id}"
            )));
        }
    };
    let move_state =
        RemoteMoveState::from_db_str(required_field_str(fields, "move_state", session_id)?)?;

    if header.revision != revision
        || header.lease_holder != lease_holder
        || header.lease_epoch != lease_epoch
    {
        return Err(SdkError::Internal(format!(
            "corrupt Redis session metadata mismatch between hash fields and header_json for session {session_id}"
        )));
    }

    let created_at_unix_ms = parse_u64_field(fields, "created_at", session_id)?;
    let updated_at_unix_ms = parse_u64_field(fields, "updated_at", session_id)?;
    let journal_max_seq = parse_u64_field(fields, "journal_max_seq", session_id)?;
    let message_count = parse_u64_field(fields, "message_count", session_id)?;
    let title = match fields.get("title") {
        Some(raw) => Some(String::from_utf8(raw.clone()).map_err(|_| {
            SdkError::Internal(format!(
                "corrupt non-UTF-8 title in Redis metadata for session {session_id}"
            ))
        })?),
        None => None,
    };

    Ok(ParsedSessionMeta {
        header,
        observed: ObservedSessionFence {
            revision,
            lease_holder,
            lease_epoch,
            lease_valid,
            move_state,
        },
        title,
        created_at_unix_ms,
        updated_at_unix_ms,
        journal_max_seq,
        message_count,
    })
}

fn required_field_bytes<'map>(
    fields: &'map BTreeMap<String, Vec<u8>>,
    field: &'static str,
    session_id: SessionId,
) -> Result<&'map [u8], SdkError> {
    fields.get(field).map(Vec::as_slice).ok_or_else(|| {
        SdkError::Internal(format!(
            "corrupt Redis session metadata for {session_id}: missing `{field}`"
        ))
    })
}

fn required_field_str<'map>(
    fields: &'map BTreeMap<String, Vec<u8>>,
    field: &'static str,
    session_id: SessionId,
) -> Result<&'map str, SdkError> {
    let raw = required_field_bytes(fields, field, session_id)?;
    std::str::from_utf8(raw).map_err(|_| {
        SdkError::Internal(format!(
            "corrupt Redis session metadata for {session_id}: non-UTF-8 `{field}`"
        ))
    })
}

fn parse_u64_field(
    fields: &BTreeMap<String, Vec<u8>>,
    field: &'static str,
    session_id: SessionId,
) -> Result<u64, SdkError> {
    let raw = required_field_str(fields, field, session_id)?;
    raw.parse::<u64>().map_err(|_| {
        SdkError::Internal(format!(
            "corrupt Redis session metadata for {session_id}: invalid u64 `{raw}` in `{field}`"
        ))
    })
}

pub(super) fn parse_lua_rev_reply(
    reply: &RedisValue,
    session_id: SessionId,
) -> Result<u64, SdkError> {
    let items = reply.as_array().ok_or_else(|| {
        SdkError::Internal(format!(
            "unexpected non-array Redis Lua reply for session {session_id}: {reply:?}"
        ))
    })?;
    let status = items
        .first()
        .and_then(RedisValue::as_str)
        .ok_or_else(|| SdkError::Internal("missing status tag in Redis Lua reply".to_owned()))?;
    if status == "OK" {
        let rev_str = items.get(1).and_then(RedisValue::as_str).ok_or_else(|| {
            SdkError::Internal("missing revision value in Redis Lua OK reply".to_owned())
        })?;
        return rev_str.parse::<u64>().map_err(|_| {
            SdkError::Internal(format!(
                "corrupt revision `{rev_str}` in Redis Lua reply for session {session_id}"
            ))
        });
    }
    Err(map_lua_error(items, session_id))
}

pub(super) fn parse_lua_ok_reply(
    reply: &RedisValue,
    session_id: SessionId,
) -> Result<(), SdkError> {
    let items = reply.as_array().ok_or_else(|| {
        SdkError::Internal(format!("unexpected non-array Redis Lua reply: {reply:?}"))
    })?;
    let status = items
        .first()
        .and_then(RedisValue::as_str)
        .ok_or_else(|| SdkError::Internal("missing status tag in Redis Lua reply".to_owned()))?;
    if status == "OK" {
        return Ok(());
    }
    Err(map_lua_error(items, session_id))
}

pub(super) fn parse_lua_ack_reply(
    reply: &RedisValue,
    session_id: SessionId,
    idempotency_key: &IdempotencyKey,
) -> Result<bool, SdkError> {
    let items = reply.as_array().ok_or_else(|| {
        SdkError::Internal(format!(
            "unexpected non-array Redis Lua ack reply for `{idempotency_key}`: {reply:?}"
        ))
    })?;
    let status = items.first().and_then(RedisValue::as_str).ok_or_else(|| {
        SdkError::Internal("missing status tag in Redis Lua ack reply".to_owned())
    })?;
    if status == "OK" {
        let outcome = items.get(1).and_then(RedisValue::as_str).unwrap_or("");
        return match outcome {
            "ACKED" => Ok(true),
            "ALREADY_ACKED" => Ok(false),
            other => Err(SdkError::Internal(format!(
                "unexpected Redis Lua ack outcome `{other}`"
            ))),
        };
    }
    Err(map_lua_error(items, session_id))
}

fn map_lua_error(items: &[RedisValue], session_id: SessionId) -> SdkError {
    let code = items
        .get(1)
        .and_then(RedisValue::as_str)
        .unwrap_or("UNKNOWN");
    let detail = items.get(2).and_then(RedisValue::as_str).unwrap_or("");

    match code {
        "NOT_FOUND" | "RETENTION_NOT_FOUND" | "BLOB_NOT_FOUND" => SdkError::NotFound(format!(
            "remote Redis resource not found ({code}: {detail})"
        )),
        "LEASE_INVALID" => SdkError::StaleEpoch(format!(
            "fence rejected for session {session_id}: lease is invalidated"
        )),
        "STALE_EPOCH" => SdkError::StaleEpoch(format!(
            "fence rejected for session {session_id}: stale lease_epoch (active {detail})"
        )),
        "HOLDER_MISMATCH" => SdkError::StaleEpoch(format!(
            "fence rejected for session {session_id}: lease_holder mismatch (active {detail})"
        )),
        "MOVE_BLOCKED" => SdkError::FenceConflict(format!(
            "fence rejected for session {session_id}: move_state is {detail}"
        )),
        "REV_MISMATCH" => SdkError::FenceConflict(format!(
            "fence rejected for session {session_id}: revision CAS mismatch (observed {detail})"
        )),
        "ALREADY_EXISTS" => SdkError::FenceConflict(format!("session {session_id} already exists")),
        "JOURNAL_SEQ_CONFLICT" => SdkError::FenceConflict(format!(
            "journal_seq conflict for session {session_id} (existing max {detail})"
        )),
        "DUPLICATE_ENTRY_ID" => SdkError::FenceConflict(format!(
            "duplicate canonical entry_id {detail} for session {session_id}"
        )),
        "RETENTION_DELETED" => {
            SdkError::FenceConflict("retention outbox record was deleted".to_owned())
        }
        "MISSING_PARENT" => SdkError::InvalidArgument(format!(
            "parent_entry_id {detail} not found in canonical transcript for session {session_id}"
        )),
        "PAYLOAD_LIMIT" => SdkError::InvalidArgument(format!(
            "Redis Lua script rejected oversized payload ({detail})"
        )),
        "BLOB_DIGEST_MISMATCH" => SdkError::InvalidArgument(format!(
            "persisted blob digest mismatch for retention record `{detail}`"
        )),
        "BLOB_SCOPE_DENIED" => SdkError::CapabilityDenied(format!(
            "retention payload blob for `{detail}` is not authorized for session {session_id}"
        )),
        "OVERFLOW" => SdkError::Contract(ContractError::IdOverflow("journal_seq")),
        "CORRUPT_META" | "BLOB_COLLISION" => SdkError::Internal(format!(
            "corrupt Redis storage state for session {session_id}: {code} {detail}"
        )),
        other => SdkError::Internal(format!(
            "unexpected Redis Lua error for session {session_id}: {other} ({detail})"
        )),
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

pub(super) fn deserialize_bounded_bytes<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    label: &'static str,
    limits: &StorageLimits,
) -> Result<T, SdkError> {
    limits.check_payload_bytes(label, bytes.len())?;
    serde_json::from_slice(bytes)
        .map_err(|error| SdkError::Internal(format!("corrupt {label}: {error}")))
}
