//! Atomic Redis Lua CAS scripts and prefix-isolated keyspace helpers for [`crate::RedisSessionStore`].

use oms_contracts::{BlobRef, BranchId, SessionId};

use crate::{config::validate_redis_key_prefix, error::RemoteStorageError};

/// Stable identifier tagging every atomic Redis Lua script executed by [`crate::RedisSessionStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RedisScriptId {
    /// Atomically create a new session metadata hash with initial active lease.
    CreateSession,
    /// Atomically insert a missing session header or fenced-CAS update an existing header.
    UpsertHeader,
    /// Atomically validate fence, bump revision, and append a monotonic journal entry.
    AppendJournal,
    /// Atomically validate fence, bump revision, verify parent/blobs, and commit canonical
    /// message + journal entry + idempotent retention outbox records.
    CommitExchange,
    /// Atomically replace active write lease with strictly greater `lease_epoch`.
    ReplaceLease,
    /// Atomically invalidate active write lease (`lease_valid = 0`).
    InvalidateLease,
    /// Atomically transition session `move_state` under fenced CAS.
    SetMoveState,
    /// Atomically update session title under fenced CAS.
    UpdateTitle,
    /// Atomically store verified immutable blob bytes + SHA-256 digest + authorized scope.
    StoreBlob,
    /// Atomically acknowledge a pending retention outbox record under active lease + `move_state`.
    AckRetention,
}

/// Pair of a structured [`RedisScriptId`] and its concrete Redis Lua source text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedisScript {
    /// Structured script tag (useful for `EVALSHA` caches and offline simulation backends).
    pub id: RedisScriptId,
    /// Redis Lua 5.1 script source executed via `EVAL` / `EVALSHA`.
    pub source: &'static str,
}

/// Atomic Lua script: create a brand-new session metadata hash if absent.
///
/// KEYS: `[meta_key]`
/// ARGV: `[header_json, revision, lease_holder, lease_epoch, created_at, updated_at, max_payload_bytes]`
pub const SCRIPT_CREATE_SESSION: RedisScript = RedisScript {
    id: RedisScriptId::CreateSession,
    source: r#"-- OMS_REDIS_CREATE_SESSION
local max_bytes = tonumber(ARGV[7])
if #ARGV[1] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT", tostring(#ARGV[1])}
end
if redis.call("EXISTS", KEYS[1]) == 1 then
    return {"ERR", "ALREADY_EXISTS"}
end
redis.call("HSET", KEYS[1],
    "header_json", ARGV[1],
    "revision", ARGV[2],
    "lease_holder", ARGV[3],
    "lease_epoch", ARGV[4],
    "lease_valid", "1",
    "move_state", "Active",
    "created_at", ARGV[5],
    "updated_at", ARGV[6],
    "journal_max_seq", "0",
    "message_count", "0"
)
return {"OK", ARGV[2]}"#,
};

/// Atomic Lua script: insert missing session header or fenced-CAS update existing session header.
///
/// KEYS: `[meta_key]`
/// ARGV: `[header_json, updated_header_json, expected_rev, next_rev, writer_id, expected_epoch, created_at, updated_at, max_payload_bytes]`
pub const SCRIPT_UPSERT_HEADER: RedisScript = RedisScript {
    id: RedisScriptId::UpsertHeader,
    source: r#"-- OMS_REDIS_UPSERT_HEADER
local max_bytes = tonumber(ARGV[9])
if #ARGV[1] > max_bytes or #ARGV[2] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    redis.call("HSET", KEYS[1],
        "header_json", ARGV[1],
        "revision", ARGV[3],
        "lease_holder", ARGV[5],
        "lease_epoch", ARGV[6],
        "lease_valid", "1",
        "move_state", "Active",
        "created_at", ARGV[7],
        "updated_at", ARGV[8],
        "journal_max_seq", "0",
        "message_count", "0"
    )
    return {"OK", ARGV[3]}
end
local vals = redis.call("HMGET", KEYS[1], "revision", "lease_holder", "lease_epoch", "lease_valid", "move_state")
local obs_rev, obs_holder, obs_epoch, obs_valid, obs_move = vals[1], vals[2], vals[3], vals[4], vals[5]
if not obs_rev or not obs_holder or not obs_epoch or not obs_valid or not obs_move then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[6] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[5] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
if obs_move ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
if obs_rev ~= ARGV[3] then
    return {"ERR", "REV_MISMATCH", obs_rev}
end
redis.call("HSET", KEYS[1],
    "header_json", ARGV[2],
    "revision", ARGV[4],
    "updated_at", ARGV[8]
)
return {"OK", ARGV[4]}"#,
};

/// Atomic Lua script: fenced CAS journal append with strict monotonic `journal_seq`.
///
/// KEYS: `[meta_key, journal_key]`
/// ARGV: `[expected_rev, next_rev, writer_id, expected_epoch, requested_seq, entry_json, updated_header_json, updated_at, max_payload_bytes]`
pub const SCRIPT_APPEND_JOURNAL: RedisScript = RedisScript {
    id: RedisScriptId::AppendJournal,
    source: r#"-- OMS_REDIS_APPEND_JOURNAL
local function cmp_uint(a, b)
    if #a ~= #b then
        return (#a < #b) and -1 or 1
    end
    if a == b then return 0 end
    return (a < b) and -1 or 1
end
local function inc_uint(s)
    local n = tonumber(s)
    if n and n < 9007199254740991 then
        return tostring(n + 1)
    end
    return nil
end
local max_bytes = tonumber(ARGV[9])
if #ARGV[6] > max_bytes or #ARGV[7] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "revision", "lease_holder", "lease_epoch", "lease_valid", "move_state", "journal_max_seq")
local obs_rev, obs_holder, obs_epoch, obs_valid, obs_move, max_seq = vals[1], vals[2], vals[3], vals[4], vals[5], vals[6]
if not obs_rev or not obs_holder or not obs_epoch or not obs_valid or not obs_move or not max_seq then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[4] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[3] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
if obs_move ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
if obs_rev ~= ARGV[1] then
    return {"ERR", "REV_MISMATCH", obs_rev}
end
local assigned_seq = ARGV[5]
if assigned_seq == "0" then
    assigned_seq = inc_uint(max_seq)
    if not assigned_seq then
        return {"ERR", "OVERFLOW"}
    end
elseif cmp_uint(assigned_seq, max_seq) <= 0 then
    return {"ERR", "JOURNAL_SEQ_CONFLICT", max_seq}
end
redis.call("HSET", KEYS[1],
    "revision", ARGV[2],
    "header_json", ARGV[7],
    "updated_at", ARGV[8],
    "journal_max_seq", assigned_seq
)
redis.call("RPUSH", KEYS[2], ARGV[6])
return {"OK", ARGV[2], assigned_seq}"#,
};

/// Atomic Lua script: fenced CAS exchange commit covering canonical transcript, execution journal,
/// optional canonical message blob persistence, and verified idempotent retention outbox records.
///
/// Validates EVERY precondition read-only before issuing any Redis mutation so failures leave zero
/// partial writes.
///
/// KEYS: `[meta_key, journal_key, transcript_key, branch_entries_key, session_entries_key, retention_key, retention_status_key, msg_blob_data_key, msg_blob_sha_key, msg_blob_scopes_key, ...retention_blob_triples]`
/// ARGV: `[expected_rev, next_rev, writer_id, expected_epoch, entry_id, parent_entry_id, message_json, requested_journal_seq, journal_json, updated_header_json, updated_at, max_payload_bytes, persist_msg_blob, msg_blob_sha, sess_scope, ctx_scope, unscoped_scope, retention_count, ...(idempotency_key, status, record_json, expected_sha)]`
pub const SCRIPT_COMMIT_EXCHANGE: RedisScript = RedisScript {
    id: RedisScriptId::CommitExchange,
    source: r#"-- OMS_REDIS_COMMIT_EXCHANGE
local function cmp_uint(a, b)
    if #a ~= #b then
        return (#a < #b) and -1 or 1
    end
    if a == b then return 0 end
    return (a < b) and -1 or 1
end
local max_bytes = tonumber(ARGV[12])
if #ARGV[7] > max_bytes or #ARGV[9] > max_bytes or #ARGV[10] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "revision", "lease_holder", "lease_epoch", "lease_valid", "move_state", "journal_max_seq", "message_count")
local obs_rev, obs_holder, obs_epoch, obs_valid, obs_move, max_seq, msg_count = vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7]
if not obs_rev or not obs_holder or not obs_epoch or not obs_valid or not obs_move or not max_seq or not msg_count then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[4] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[3] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
if obs_move ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
if obs_rev ~= ARGV[1] then
    return {"ERR", "REV_MISMATCH", obs_rev}
end
if redis.call("SISMEMBER", KEYS[4], ARGV[5]) == 1 then
    return {"ERR", "DUPLICATE_ENTRY_ID", ARGV[5]}
end
if ARGV[6] ~= "" and redis.call("SISMEMBER", KEYS[5], ARGV[6]) == 0 then
    return {"ERR", "MISSING_PARENT", ARGV[6]}
end
local assigned_seq = ARGV[8]
if cmp_uint(assigned_seq, max_seq) <= 0 then
    return {"ERR", "JOURNAL_SEQ_CONFLICT", max_seq}
end
if ARGV[13] == "1" then
    local existing_sha = redis.call("GET", KEYS[9])
    if existing_sha then
        if existing_sha ~= ARGV[14] or redis.call("GET", KEYS[8]) ~= ARGV[7] then
            return {"ERR", "BLOB_COLLISION"}
        end
    end
end
local ret_count = tonumber(ARGV[18]) or 0
for idx = 0, ret_count - 1 do
    local base_arg = 19 + idx * 4
    local status = ARGV[base_arg + 1]
    local record_json = ARGV[base_arg + 2]
    local expected_sha = ARGV[base_arg + 3]
    if #record_json > max_bytes then
        return {"ERR", "PAYLOAD_LIMIT"}
    end
    if status ~= "Deleted" then
        local base_key = 11 + idx * 3
        local blob_data_exists = redis.call("EXISTS", KEYS[base_key]) == 1
        local blob_sha = redis.call("GET", KEYS[base_key + 1])
        local is_new_msg_blob = (ARGV[13] == "1" and KEYS[base_key + 1] == KEYS[9] and expected_sha == ARGV[14])
        if (not blob_data_exists) or (not blob_sha) then
            if not is_new_msg_blob then
                return {"ERR", "BLOB_NOT_FOUND", ARGV[base_arg]}
            end
        else
            if blob_sha ~= expected_sha then
                return {"ERR", "BLOB_DIGEST_MISMATCH", ARGV[base_arg]}
            end
            local scopes_key = KEYS[base_key + 2]
            local ok_scope = is_new_msg_blob
                or redis.call("SISMEMBER", scopes_key, ARGV[15]) == 1
                or redis.call("SISMEMBER", scopes_key, ARGV[16]) == 1
                or redis.call("SISMEMBER", scopes_key, ARGV[17]) == 1
            if not ok_scope then
                return {"ERR", "BLOB_SCOPE_DENIED", ARGV[base_arg]}
            end
        end
    end
end
-- All preconditions verified read-only; apply all writes atomically.
if ARGV[13] == "1" then
    if not redis.call("GET", KEYS[9]) then
        redis.call("SET", KEYS[8], ARGV[7])
        redis.call("SET", KEYS[9], ARGV[14])
    end
    redis.call("SADD", KEYS[10], ARGV[15])
end
redis.call("HSET", KEYS[1],
    "revision", ARGV[2],
    "header_json", ARGV[10],
    "updated_at", ARGV[11],
    "journal_max_seq", assigned_seq,
    "message_count", tostring((tonumber(msg_count) or 0) + 1)
)
redis.call("RPUSH", KEYS[3], ARGV[7])
redis.call("SADD", KEYS[4], ARGV[5])
redis.call("SADD", KEYS[5], ARGV[5])
redis.call("RPUSH", KEYS[2], ARGV[9])
for idx = 0, ret_count - 1 do
    local base_arg = 19 + idx * 4
    if redis.call("HSETNX", KEYS[6], ARGV[base_arg], ARGV[base_arg + 2]) == 1 then
        redis.call("HSET", KEYS[7], ARGV[base_arg], ARGV[base_arg + 1])
    end
end
return {"OK", ARGV[2]}"#,
};

/// Atomic Lua script: replace active write lease with strictly greater `lease_epoch` while
/// verifying observed revision and epoch so `header_json` never diverges from hash metadata.
///
/// KEYS: `[meta_key]`
/// ARGV: `[new_holder, new_epoch, expected_rev, expected_epoch, updated_header_json, updated_at, max_payload_bytes]`
pub const SCRIPT_REPLACE_LEASE: RedisScript = RedisScript {
    id: RedisScriptId::ReplaceLease,
    source: r#"-- OMS_REDIS_REPLACE_LEASE
local function cmp_uint(a, b)
    if #a ~= #b then
        return (#a < #b) and -1 or 1
    end
    if a == b then return 0 end
    return (a < b) and -1 or 1
end
local max_bytes = tonumber(ARGV[7])
if #ARGV[5] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "lease_epoch", "move_state", "revision")
local cur_epoch, move_state, cur_rev = vals[1], vals[2], vals[3]
if not cur_epoch or not move_state or not cur_rev then
    return {"ERR", "CORRUPT_META"}
end
if move_state ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", move_state}
end
if cmp_uint(ARGV[2], cur_epoch) <= 0 then
    return {"ERR", "STALE_EPOCH", cur_epoch}
end
if cur_epoch ~= ARGV[4] then
    return {"ERR", "STALE_EPOCH", cur_epoch}
end
if cur_rev ~= ARGV[3] then
    return {"ERR", "REV_MISMATCH", cur_rev}
end
redis.call("HSET", KEYS[1],
    "lease_holder", ARGV[1],
    "lease_epoch", ARGV[2],
    "lease_valid", "1",
    "header_json", ARGV[5],
    "updated_at", ARGV[6]
)
return {"OK", cur_rev}"#,
};

/// Atomic Lua script: invalidate active write lease (`lease_valid = 0`).
///
/// KEYS: `[meta_key]`
/// ARGV: `[updated_at]`
pub const SCRIPT_INVALIDATE_LEASE: RedisScript = RedisScript {
    id: RedisScriptId::InvalidateLease,
    source: r#"-- OMS_REDIS_INVALIDATE_LEASE
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
redis.call("HSET", KEYS[1], "lease_valid", "0", "updated_at", ARGV[1])
return {"OK"}"#,
};

/// Atomic Lua script: fenced CAS transition of `move_state`.
///
/// KEYS: `[meta_key]`
/// ARGV: `[expected_rev, next_rev, writer_id, expected_epoch, target_move_state, allowed_source_states_csv, updated_header_json, updated_at, max_payload_bytes]`
pub const SCRIPT_SET_MOVE_STATE: RedisScript = RedisScript {
    id: RedisScriptId::SetMoveState,
    source: r#"-- OMS_REDIS_SET_MOVE_STATE
local max_bytes = tonumber(ARGV[9])
if #ARGV[7] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "revision", "lease_holder", "lease_epoch", "lease_valid", "move_state")
local obs_rev, obs_holder, obs_epoch, obs_valid, obs_move = vals[1], vals[2], vals[3], vals[4], vals[5]
if not obs_rev or not obs_holder or not obs_epoch or not obs_valid or not obs_move then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[4] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[3] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
local allowed = false
for token in string.gmatch(ARGV[6], "[^,]+") do
    if token == obs_move then
        allowed = true
        break
    end
end
if not allowed then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
if obs_rev ~= ARGV[1] then
    return {"ERR", "REV_MISMATCH", obs_rev}
end
redis.call("HSET", KEYS[1],
    "revision", ARGV[2],
    "move_state", ARGV[5],
    "header_json", ARGV[7],
    "updated_at", ARGV[8]
)
return {"OK", ARGV[2]}"#,
};

/// Atomic Lua script: fenced CAS session title update.
///
/// KEYS: `[meta_key]`
/// ARGV: `[expected_rev, next_rev, writer_id, expected_epoch, title, updated_header_json, updated_at, max_payload_bytes]`
pub const SCRIPT_UPDATE_TITLE: RedisScript = RedisScript {
    id: RedisScriptId::UpdateTitle,
    source: r#"-- OMS_REDIS_UPDATE_TITLE
local max_bytes = tonumber(ARGV[8])
if #ARGV[6] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "revision", "lease_holder", "lease_epoch", "lease_valid", "move_state")
local obs_rev, obs_holder, obs_epoch, obs_valid, obs_move = vals[1], vals[2], vals[3], vals[4], vals[5]
if not obs_rev or not obs_holder or not obs_epoch or not obs_valid or not obs_move then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[4] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[3] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
if obs_move ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
if obs_rev ~= ARGV[1] then
    return {"ERR", "REV_MISMATCH", obs_rev}
end
redis.call("HSET", KEYS[1],
    "revision", ARGV[2],
    "title", ARGV[5],
    "header_json", ARGV[6],
    "updated_at", ARGV[7]
)
return {"OK", ARGV[2]}"#,
};

/// Atomic Lua script: store verified content-addressed blob and grant scope authorization.
///
/// KEYS: `[blob_data_key, blob_sha_key, blob_scopes_key, optional_session_meta_key]`
/// ARGV: `[bytes, sha256_hex, session_scope, max_blob_bytes, check_session_move_state]`
pub const SCRIPT_STORE_BLOB: RedisScript = RedisScript {
    id: RedisScriptId::StoreBlob,
    source: r#"-- OMS_REDIS_STORE_BLOB
local max_bytes = tonumber(ARGV[4])
if #ARGV[1] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT", tostring(#ARGV[1])}
end
if ARGV[5] == "1" and KEYS[4] and redis.call("EXISTS", KEYS[4]) == 1 then
    local move_state = redis.call("HGET", KEYS[4], "move_state")
    if not move_state then
        return {"ERR", "CORRUPT_META"}
    end
    if move_state ~= "Active" then
        return {"ERR", "MOVE_BLOCKED", move_state}
    end
end
local existing_sha = redis.call("GET", KEYS[2])
if existing_sha then
    if existing_sha ~= ARGV[2] or redis.call("GET", KEYS[1]) ~= ARGV[1] then
        return {"ERR", "BLOB_COLLISION"}
    end
else
    redis.call("SET", KEYS[1], ARGV[1])
    redis.call("SET", KEYS[2], ARGV[2])
end
redis.call("SADD", KEYS[3], ARGV[3])
return {"OK"}"#,
};

/// Atomic Lua script: acknowledge a pending retention outbox record under active lease + `move_state`.
///
/// KEYS: `[meta_key, retention_key, retention_status_key]`
/// ARGV: `[writer_id, expected_epoch, idempotency_key, updated_record_json, max_payload_bytes]`
pub const SCRIPT_ACK_RETENTION: RedisScript = RedisScript {
    id: RedisScriptId::AckRetention,
    source: r#"-- OMS_REDIS_ACK_RETENTION
local max_bytes = tonumber(ARGV[5])
if #ARGV[4] > max_bytes then
    return {"ERR", "PAYLOAD_LIMIT"}
end
if redis.call("EXISTS", KEYS[1]) == 0 then
    return {"ERR", "NOT_FOUND"}
end
local vals = redis.call("HMGET", KEYS[1], "lease_holder", "lease_epoch", "lease_valid", "move_state")
local obs_holder, obs_epoch, obs_valid, obs_move = vals[1], vals[2], vals[3], vals[4]
if not obs_holder or not obs_epoch or not obs_valid or not obs_move then
    return {"ERR", "CORRUPT_META"}
end
if obs_valid ~= "1" then
    return {"ERR", "LEASE_INVALID"}
end
if obs_epoch ~= ARGV[2] then
    return {"ERR", "STALE_EPOCH", obs_epoch}
end
if obs_holder ~= ARGV[1] then
    return {"ERR", "HOLDER_MISMATCH", obs_holder}
end
if obs_move ~= "Active" then
    return {"ERR", "MOVE_BLOCKED", obs_move}
end
local current = redis.call("HGET", KEYS[2], ARGV[3])
if not current then
    return {"ERR", "RETENTION_NOT_FOUND"}
end
local status = redis.call("HGET", KEYS[3], ARGV[3])
if status == "Acknowledged" then
    return {"OK", "ALREADY_ACKED"}
end
if status == "Deleted" then
    return {"ERR", "RETENTION_DELETED"}
end
if status ~= "Requested" then
    return {"ERR", "CORRUPT_META"}
end
redis.call("HSET", KEYS[2], ARGV[3], ARGV[4])
redis.call("HSET", KEYS[3], ARGV[3], "Acknowledged")
return {"OK", "ACKED"}"#,
};

/// Escape Redis glob metacharacters (`\`, `*`, `?`, `[`, `]`) so `SCAN MATCH` treats `text`
/// strictly as a literal prefix.
pub fn literal_redis_glob(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '\\' | '*' | '?' | '[' | ']') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Prefix-isolated Redis key derivation helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisKeyspace {
    prefix: String,
}

impl RedisKeyspace {
    /// Construct a validated [`RedisKeyspace`] enforcing prefix isolation rules.
    pub fn new(prefix: impl Into<String>) -> Result<Self, RemoteStorageError> {
        let prefix = prefix.into();
        validate_redis_key_prefix(&prefix)?;
        Ok(Self { prefix })
    }

    /// Validated namespace prefix.
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Session metadata hash key (`<prefix>session:<id>:meta`).
    pub fn session_meta_key(&self, session_id: SessionId) -> String {
        format!("{}session:{}:meta", self.prefix, session_id.as_u64())
    }

    /// Execution journal list key (`<prefix>session:<id>:journal`).
    pub fn session_journal_key(&self, session_id: SessionId) -> String {
        format!("{}session:{}:journal", self.prefix, session_id.as_u64())
    }

    /// Canonical transcript list key (`<prefix>session:<id>:branch:<bid>:transcript`).
    pub fn session_transcript_key(&self, session_id: SessionId, branch_id: BranchId) -> String {
        format!(
            "{}session:{}:branch:{}:transcript",
            self.prefix,
            session_id.as_u64(),
            branch_id.as_u64()
        )
    }

    /// Branch entry-ID uniqueness set (`<prefix>session:<id>:branch:<bid>:entries`).
    pub fn session_branch_entries_key(&self, session_id: SessionId, branch_id: BranchId) -> String {
        format!(
            "{}session:{}:branch:{}:entries",
            self.prefix,
            session_id.as_u64(),
            branch_id.as_u64()
        )
    }

    /// Session-wide entry-ID set used for cross-branch parent validation (`<prefix>session:<id>:entries`).
    pub fn session_all_entries_key(&self, session_id: SessionId) -> String {
        format!("{}session:{}:entries", self.prefix, session_id.as_u64())
    }

    /// Retention outbox hash key (`<prefix>session:<id>:retention`).
    pub fn session_retention_key(&self, session_id: SessionId) -> String {
        format!("{}session:{}:retention", self.prefix, session_id.as_u64())
    }

    /// Retention outbox status hash key (`<prefix>session:<id>:retention_status`).
    pub fn session_retention_status_key(&self, session_id: SessionId) -> String {
        format!(
            "{}session:{}:retention_status",
            self.prefix,
            session_id.as_u64()
        )
    }

    /// Immutable content blob bytes key (`<prefix>blob:<ref>:data`).
    pub fn blob_data_key(&self, blob_ref: &BlobRef) -> String {
        format!("{}blob:{}:data", self.prefix, blob_ref.as_str())
    }

    /// Immutable content blob SHA-256 hex digest key (`<prefix>blob:<ref>:sha256`).
    pub fn blob_sha256_key(&self, blob_ref: &BlobRef) -> String {
        format!("{}blob:{}:sha256", self.prefix, blob_ref.as_str())
    }

    /// Authorized scopes set key for an immutable blob (`<prefix>blob:<ref>:scopes`).
    pub fn blob_scopes_key(&self, blob_ref: &BlobRef) -> String {
        format!("{}blob:{}:scopes", self.prefix, blob_ref.as_str())
    }

    /// Escaped `SCAN MATCH` pattern matching ONLY session metadata hashes under `self.prefix`.
    pub fn session_meta_scan_pattern(&self) -> String {
        format!("{}session:*:meta", literal_redis_glob(&self.prefix))
    }

    /// Extract a validated [`SessionId`] from a key returned by [`Self::session_meta_scan_pattern`].
    pub fn parse_session_id_from_meta_key(&self, key: &str) -> Option<SessionId> {
        let rest = key.strip_prefix(&self.prefix)?;
        let rest = rest.strip_prefix("session:")?;
        let id_str = rest.strip_suffix(":meta")?;
        if id_str.is_empty() || !id_str.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        id_str
            .parse::<u64>()
            .ok()
            .filter(|&id| id >= 1)
            .map(SessionId::new)
    }
}
