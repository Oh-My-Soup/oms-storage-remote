//! Offline integration tests for `RedisSessionStore` simulating atomic Redis Lua CAS script
//! semantics, lease-epoch fencing, concurrent writers, move-state freeze, prefix isolation with
//! glob metacharacters, bounded payload caps, corruption/stale-rev rejection, SCAN pagination,
//! scoped blobs, retention outbox, and deadlines.

#![cfg(feature = "redis")]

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
    BackendNamespace, ConfigSource, CredentialBinding, EndpointSecurityPolicy, RedisBackendPort,
    RedisScanPage, RedisScript, RedisScriptId, RedisSessionStore, RedisValue, RemoteBackendKind,
    RemoteStorageConfig, RemoteStorageConfigSpec, RemoteStorageError, StorageLimits, TlsMode,
    literal_redis_glob,
    redis::{SCRIPT_COMMIT_EXCHANGE, SCRIPT_UPSERT_HEADER},
    session_blob_scope,
};
use tokio::sync::{Barrier, Mutex};

// ============================================================================
// Faithful In-Memory Atomic Redis Simulator
// ============================================================================

#[derive(Default)]
struct RedisState {
    hashes: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    strings: BTreeMap<String, Vec<u8>>,
    lists: BTreeMap<String, Vec<Vec<u8>>>,
    sets: BTreeMap<String, BTreeSet<String>>,
    force_non_terminating_scan: bool,
}

impl RedisState {
    fn all_keys(&self) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        keys.extend(self.hashes.keys().cloned());
        keys.extend(self.strings.keys().cloned());
        keys.extend(self.lists.keys().cloned());
        keys.extend(self.sets.keys().cloned());
        keys
    }
}

struct InMemoryRedisBackend {
    state: Mutex<RedisState>,
    scan_page_size: usize,
    artificial_delay: Mutex<Option<Duration>>,
    get_bytes_calls: AtomicUsize,
}

impl InMemoryRedisBackend {
    fn new(scan_page_size: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RedisState::default()),
            scan_page_size: scan_page_size.max(1),
            artificial_delay: Mutex::new(None),
            get_bytes_calls: AtomicUsize::new(0),
        })
    }

    async fn set_delay(&self, delay: Option<Duration>) {
        *self.artificial_delay.lock().await = delay;
    }

    async fn maybe_delay(&self) {
        let delay = *self.artificial_delay.lock().await;
        if let Some(duration) = delay {
            tokio::time::sleep(duration).await;
        }
    }

    async fn corrupt_hash_field(&self, key: &str, field: &str, value: Vec<u8>) {
        let mut state = self.state.lock().await;
        if let Some(map) = state.hashes.get_mut(key) {
            map.insert(field.to_owned(), value);
        }
    }

    async fn remove_hash_field(&self, key: &str, field: &str) {
        let mut state = self.state.lock().await;
        if let Some(map) = state.hashes.get_mut(key) {
            map.remove(field);
        }
    }

    async fn corrupt_string(&self, key: &str, value: Vec<u8>) {
        let mut state = self.state.lock().await;
        state.strings.insert(key.to_owned(), value);
    }

    async fn delete_string(&self, key: &str) {
        let mut state = self.state.lock().await;
        state.strings.remove(key);
    }

    fn get_bytes_call_count(&self) -> usize {
        self.get_bytes_calls.load(Ordering::SeqCst)
    }

    fn reset_get_bytes_call_count(&self) {
        self.get_bytes_calls.store(0, Ordering::SeqCst);
    }

    async fn set_non_terminating_scan(&self, enabled: bool) {
        self.state.lock().await.force_non_terminating_scan = enabled;
    }
}

fn arg_str(args: &[Vec<u8>], idx: usize) -> Result<String, RemoteStorageError> {
    let raw = args
        .get(idx)
        .ok_or_else(|| RemoteStorageError::BackendFailure {
            backend: "redis",
            reason: format!("missing Lua ARGV[{idx}]"),
        })?;
    String::from_utf8(raw.clone()).map_err(|_| RemoteStorageError::BackendFailure {
        backend: "redis",
        reason: format!("non-UTF-8 Lua ARGV[{idx}]"),
    })
}

fn key_str(keys: &[String], idx: usize) -> Result<&str, RemoteStorageError> {
    keys.get(idx)
        .map(String::as_str)
        .ok_or_else(|| RemoteStorageError::BackendFailure {
            backend: "redis",
            reason: format!("missing Lua KEYS[{idx}]"),
        })
}

fn lua_err(code: &str, detail: &str) -> RedisValue {
    if detail.is_empty() {
        RedisValue::Array(vec![
            RedisValue::Text("ERR".to_owned()),
            RedisValue::Text(code.to_owned()),
        ])
    } else {
        RedisValue::Array(vec![
            RedisValue::Text("ERR".to_owned()),
            RedisValue::Text(code.to_owned()),
            RedisValue::Text(detail.to_owned()),
        ])
    }
}

fn lua_ok(items: &[&str]) -> RedisValue {
    let mut out = Vec::with_capacity(items.len() + 1);
    out.push(RedisValue::Text("OK".to_owned()));
    for item in items {
        out.push(RedisValue::Text((*item).to_owned()));
    }
    RedisValue::Array(out)
}

fn cmp_uint_dec(left: &str, right: &str) -> std::cmp::Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn hash_str(map: &BTreeMap<String, Vec<u8>>, field: &str) -> Option<String> {
    map.get(field)
        .and_then(|bytes| String::from_utf8(bytes.clone()).ok())
}

/// Faithful Redis glob pattern matcher supporting `\`, `*`, `?`, and `[...]` character classes.
fn redis_glob_matches(pattern: &str, candidate: &str) -> bool {
    let pat_chars: Vec<char> = pattern.chars().collect();
    let cand_chars: Vec<char> = candidate.chars().collect();
    glob_match_slice(&pat_chars, &cand_chars)
}

fn glob_match_slice(pat: &[char], txt: &[char]) -> bool {
    match pat.first() {
        None => txt.is_empty(),
        Some(&'\\') => match (pat.get(1), txt.first()) {
            (Some(&escaped), Some(&ch)) if escaped == ch => glob_match_slice(&pat[2..], &txt[1..]),
            _ => false,
        },
        Some(&'*') => {
            glob_match_slice(&pat[1..], txt)
                || (!txt.is_empty() && glob_match_slice(pat, &txt[1..]))
        }
        Some(&'?') => !txt.is_empty() && glob_match_slice(&pat[1..], &txt[1..]),
        Some(&'[') => {
            let Some(&ch) = txt.first() else {
                return false;
            };
            let mut idx = 1;
            let mut matched = false;
            while idx < pat.len() && pat[idx] != ']' {
                if pat[idx] == ch {
                    matched = true;
                }
                idx += 1;
            }
            if idx < pat.len() && pat[idx] == ']' && matched {
                glob_match_slice(&pat[idx + 1..], &txt[1..])
            } else {
                false
            }
        }
        Some(&literal) => match txt.first() {
            Some(&ch) if ch == literal => glob_match_slice(&pat[1..], &txt[1..]),
            _ => false,
        },
    }
}

fn execute_lua_script(
    state: &mut RedisState,
    script: &RedisScript,
    keys: &[String],
    args: &[Vec<u8>],
) -> Result<RedisValue, RemoteStorageError> {
    match script.id {
        RedisScriptId::CreateSession => {
            let meta_key = key_str(keys, 0)?;
            let header_json = arg_str(args, 0)?;
            let rev = arg_str(args, 1)?;
            let holder = arg_str(args, 2)?;
            let epoch = arg_str(args, 3)?;
            let created = arg_str(args, 4)?;
            let updated = arg_str(args, 5)?;
            let max_bytes: usize = arg_str(args, 6)?.parse().unwrap_or(0);
            if header_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", &header_json.len().to_string()));
            }
            if state.hashes.contains_key(meta_key) {
                return Ok(lua_err("ALREADY_EXISTS", ""));
            }
            let mut map = BTreeMap::new();
            map.insert("header_json".to_owned(), header_json.into_bytes());
            map.insert("revision".to_owned(), rev.as_bytes().to_vec());
            map.insert("lease_holder".to_owned(), holder.into_bytes());
            map.insert("lease_epoch".to_owned(), epoch.into_bytes());
            map.insert("lease_valid".to_owned(), b"1".to_vec());
            map.insert("move_state".to_owned(), b"Active".to_vec());
            map.insert("created_at".to_owned(), created.into_bytes());
            map.insert("updated_at".to_owned(), updated.into_bytes());
            map.insert("journal_max_seq".to_owned(), b"0".to_vec());
            map.insert("message_count".to_owned(), b"0".to_vec());
            state.hashes.insert(meta_key.to_owned(), map);
            Ok(lua_ok(&[&rev]))
        }
        RedisScriptId::UpsertHeader => {
            let meta_key = key_str(keys, 0)?;
            let initial_json = arg_str(args, 0)?;
            let updated_json = arg_str(args, 1)?;
            let expected_rev = arg_str(args, 2)?;
            let next_rev = arg_str(args, 3)?;
            let writer_id = arg_str(args, 4)?;
            let expected_epoch = arg_str(args, 5)?;
            let created = arg_str(args, 6)?;
            let updated = arg_str(args, 7)?;
            let max_bytes: usize = arg_str(args, 8)?.parse().unwrap_or(0);
            if initial_json.len() > max_bytes || updated_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get_mut(meta_key) else {
                let mut map = BTreeMap::new();
                map.insert("header_json".to_owned(), initial_json.into_bytes());
                map.insert("revision".to_owned(), expected_rev.as_bytes().to_vec());
                map.insert("lease_holder".to_owned(), writer_id.into_bytes());
                map.insert("lease_epoch".to_owned(), expected_epoch.into_bytes());
                map.insert("lease_valid".to_owned(), b"1".to_vec());
                map.insert("move_state".to_owned(), b"Active".to_vec());
                map.insert("created_at".to_owned(), created.into_bytes());
                map.insert("updated_at".to_owned(), updated.into_bytes());
                map.insert("journal_max_seq".to_owned(), b"0".to_vec());
                map.insert("message_count".to_owned(), b"0".to_vec());
                state.hashes.insert(meta_key.to_owned(), map);
                return Ok(lua_ok(&[&expected_rev]));
            };
            if let Some(rejection) =
                check_lua_fence(map, &expected_rev, &writer_id, &expected_epoch, &["Active"])
            {
                return Ok(rejection);
            }
            map.insert("header_json".to_owned(), updated_json.into_bytes());
            map.insert("revision".to_owned(), next_rev.as_bytes().to_vec());
            map.insert("updated_at".to_owned(), updated.into_bytes());
            Ok(lua_ok(&[&next_rev]))
        }
        RedisScriptId::AppendJournal => {
            let meta_key = key_str(keys, 0)?;
            let journal_key = key_str(keys, 1)?;
            let expected_rev = arg_str(args, 0)?;
            let next_rev = arg_str(args, 1)?;
            let writer_id = arg_str(args, 2)?;
            let expected_epoch = arg_str(args, 3)?;
            let requested_seq = arg_str(args, 4)?;
            let entry_json = arg_str(args, 5)?;
            let updated_header_json = arg_str(args, 6)?;
            let updated_at = arg_str(args, 7)?;
            let max_bytes: usize = arg_str(args, 8)?.parse().unwrap_or(0);
            if entry_json.len() > max_bytes || updated_header_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get_mut(meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            if let Some(rejection) =
                check_lua_fence(map, &expected_rev, &writer_id, &expected_epoch, &["Active"])
            {
                return Ok(rejection);
            }
            let Some(max_seq) = hash_str(map, "journal_max_seq") else {
                return Ok(lua_err("CORRUPT_META", ""));
            };
            if cmp_uint_dec(&requested_seq, &max_seq) != std::cmp::Ordering::Greater {
                return Ok(lua_err("JOURNAL_SEQ_CONFLICT", &max_seq));
            }
            map.insert("revision".to_owned(), next_rev.as_bytes().to_vec());
            map.insert("header_json".to_owned(), updated_header_json.into_bytes());
            map.insert("updated_at".to_owned(), updated_at.into_bytes());
            map.insert(
                "journal_max_seq".to_owned(),
                requested_seq.as_bytes().to_vec(),
            );
            state
                .lists
                .entry(journal_key.to_owned())
                .or_default()
                .push(entry_json.into_bytes());
            Ok(lua_ok(&[&next_rev, &requested_seq]))
        }
        RedisScriptId::CommitExchange => {
            let meta_key = key_str(keys, 0)?.to_owned();
            let journal_key = key_str(keys, 1)?.to_owned();
            let transcript_key = key_str(keys, 2)?.to_owned();
            let branch_entries_key = key_str(keys, 3)?.to_owned();
            let session_entries_key = key_str(keys, 4)?.to_owned();
            let retention_key = key_str(keys, 5)?.to_owned();
            let retention_status_key = key_str(keys, 6)?.to_owned();
            let msg_blob_data_key = key_str(keys, 7)?.to_owned();
            let msg_blob_sha_key = key_str(keys, 8)?.to_owned();
            let msg_blob_scopes_key = key_str(keys, 9)?.to_owned();

            let expected_rev = arg_str(args, 0)?;
            let next_rev = arg_str(args, 1)?;
            let writer_id = arg_str(args, 2)?;
            let expected_epoch = arg_str(args, 3)?;
            let entry_id = arg_str(args, 4)?;
            let parent_entry_id = arg_str(args, 5)?;
            let message_json = arg_str(args, 6)?;
            let assigned_seq = arg_str(args, 7)?;
            let journal_json = arg_str(args, 8)?;
            let updated_header_json = arg_str(args, 9)?;
            let updated_at = arg_str(args, 10)?;
            let max_bytes: usize = arg_str(args, 11)?.parse().unwrap_or(0);
            let persist_msg_blob = arg_str(args, 12)? == "1";
            let msg_blob_sha = arg_str(args, 13)?;
            let sess_scope = arg_str(args, 14)?;
            let ctx_scope = arg_str(args, 15)?;
            let unscoped_scope = arg_str(args, 16)?;
            let ret_count: usize = arg_str(args, 17)?.parse().unwrap_or(0);

            if message_json.len() > max_bytes
                || journal_json.len() > max_bytes
                || updated_header_json.len() > max_bytes
            {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }

            // Read & validate everything before mutating anything (atomic Lua transaction).
            let Some(map) = state.hashes.get(&meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            if let Some(rejection) =
                check_lua_fence(map, &expected_rev, &writer_id, &expected_epoch, &["Active"])
            {
                return Ok(rejection);
            }
            let (Some(max_seq), Some(msg_count_str)) = (
                hash_str(map, "journal_max_seq"),
                hash_str(map, "message_count"),
            ) else {
                return Ok(lua_err("CORRUPT_META", ""));
            };
            if state
                .sets
                .get(&branch_entries_key)
                .is_some_and(|set| set.contains(&entry_id))
            {
                return Ok(lua_err("DUPLICATE_ENTRY_ID", &entry_id));
            }
            if !parent_entry_id.is_empty()
                && !state
                    .sets
                    .get(&session_entries_key)
                    .is_some_and(|set| set.contains(&parent_entry_id))
            {
                return Ok(lua_err("MISSING_PARENT", &parent_entry_id));
            }
            if cmp_uint_dec(&assigned_seq, &max_seq) != std::cmp::Ordering::Greater {
                return Ok(lua_err("JOURNAL_SEQ_CONFLICT", &max_seq));
            }
            if persist_msg_blob {
                if let Some(existing_sha) = state.strings.get(&msg_blob_sha_key) {
                    if existing_sha.as_slice() != msg_blob_sha.as_bytes()
                        || state.strings.get(&msg_blob_data_key).map(Vec::as_slice)
                            != Some(message_json.as_bytes())
                    {
                        return Ok(lua_err("BLOB_COLLISION", ""));
                    }
                }
            }

            // Pre-verify all retention blobs before performing writes.
            let mut retention_writes: Vec<(String, String, Vec<u8>)> =
                Vec::with_capacity(ret_count);
            for idx in 0..ret_count {
                let base_arg = 18 + idx * 4;
                let idem_key = arg_str(args, base_arg)?;
                let status = arg_str(args, base_arg + 1)?;
                let record_json = arg_str(args, base_arg + 2)?;
                let expected_sha = arg_str(args, base_arg + 3)?;
                if record_json.len() > max_bytes {
                    return Ok(lua_err("PAYLOAD_LIMIT", ""));
                }
                if status != "Deleted" {
                    let base_key = 10 + idx * 3;
                    let data_key = key_str(keys, base_key)?;
                    let sha_key = key_str(keys, base_key + 1)?;
                    let scopes_key = key_str(keys, base_key + 2)?;
                    let is_new_msg_blob = persist_msg_blob
                        && sha_key == msg_blob_sha_key
                        && expected_sha == msg_blob_sha;
                    let data_exists = state.strings.contains_key(data_key);
                    let stored_sha = state.strings.get(sha_key);
                    if !data_exists || stored_sha.is_none() {
                        if !is_new_msg_blob {
                            return Ok(lua_err("BLOB_NOT_FOUND", &idem_key));
                        }
                        retention_writes.push((idem_key, status, record_json.into_bytes()));
                        continue;
                    }
                    if stored_sha.map(Vec::as_slice) != Some(expected_sha.as_bytes()) {
                        return Ok(lua_err("BLOB_DIGEST_MISMATCH", &idem_key));
                    }
                    let authorized = is_new_msg_blob
                        || state.sets.get(scopes_key).is_some_and(|set| {
                            set.contains(&sess_scope)
                                || set.contains(&ctx_scope)
                                || set.contains(&unscoped_scope)
                        });
                    if !authorized {
                        return Ok(lua_err("BLOB_SCOPE_DENIED", &idem_key));
                    }
                }
                retention_writes.push((idem_key, status, record_json.into_bytes()));
            }

            // All preconditions passed: commit atomically.
            if persist_msg_blob {
                state
                    .strings
                    .entry(msg_blob_data_key)
                    .or_insert_with(|| message_json.as_bytes().to_vec());
                state
                    .strings
                    .entry(msg_blob_sha_key)
                    .or_insert_with(|| msg_blob_sha.into_bytes());
                state
                    .sets
                    .entry(msg_blob_scopes_key)
                    .or_default()
                    .insert(sess_scope);
            }
            let next_msg_count = msg_count_str.parse::<u64>().unwrap_or(0) + 1;
            if let Some(map_mut) = state.hashes.get_mut(&meta_key) {
                map_mut.insert("revision".to_owned(), next_rev.as_bytes().to_vec());
                map_mut.insert("header_json".to_owned(), updated_header_json.into_bytes());
                map_mut.insert("updated_at".to_owned(), updated_at.into_bytes());
                map_mut.insert("journal_max_seq".to_owned(), assigned_seq.into_bytes());
                map_mut.insert(
                    "message_count".to_owned(),
                    next_msg_count.to_string().into_bytes(),
                );
            }
            state
                .lists
                .entry(transcript_key)
                .or_default()
                .push(message_json.into_bytes());
            state
                .sets
                .entry(branch_entries_key)
                .or_default()
                .insert(entry_id.clone());
            state
                .sets
                .entry(session_entries_key)
                .or_default()
                .insert(entry_id);
            state
                .lists
                .entry(journal_key)
                .or_default()
                .push(journal_json.into_bytes());
            let mut inserted_keys = Vec::new();
            {
                let retention_hash = state.hashes.entry(retention_key).or_default();
                for (idem_key, status, record_bytes) in retention_writes {
                    if !retention_hash.contains_key(&idem_key) {
                        retention_hash.insert(idem_key.clone(), record_bytes);
                        inserted_keys.push((idem_key, status));
                    }
                }
            }
            let status_hash = state.hashes.entry(retention_status_key).or_default();
            for (idem_key, status) in inserted_keys {
                status_hash.insert(idem_key, status.into_bytes());
            }
            Ok(lua_ok(&[&next_rev]))
        }
        RedisScriptId::ReplaceLease => {
            let meta_key = key_str(keys, 0)?;
            let new_holder = arg_str(args, 0)?;
            let new_epoch = arg_str(args, 1)?;
            let expected_rev = arg_str(args, 2)?;
            let expected_epoch = arg_str(args, 3)?;
            let updated_json = arg_str(args, 4)?;
            let updated_at = arg_str(args, 5)?;
            let max_bytes: usize = arg_str(args, 6)?.parse().unwrap_or(0);
            if updated_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get_mut(meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            let (Some(cur_epoch), Some(move_state), Some(cur_rev)) = (
                hash_str(map, "lease_epoch"),
                hash_str(map, "move_state"),
                hash_str(map, "revision"),
            ) else {
                return Ok(lua_err("CORRUPT_META", ""));
            };
            if move_state != "Active" {
                return Ok(lua_err("MOVE_BLOCKED", &move_state));
            }
            if cmp_uint_dec(&new_epoch, &cur_epoch) != std::cmp::Ordering::Greater {
                return Ok(lua_err("STALE_EPOCH", &cur_epoch));
            }
            if cur_epoch != expected_epoch {
                return Ok(lua_err("STALE_EPOCH", &cur_epoch));
            }
            if cur_rev != expected_rev {
                return Ok(lua_err("REV_MISMATCH", &cur_rev));
            }
            map.insert("lease_holder".to_owned(), new_holder.into_bytes());
            map.insert("lease_epoch".to_owned(), new_epoch.into_bytes());
            map.insert("lease_valid".to_owned(), b"1".to_vec());
            map.insert("header_json".to_owned(), updated_json.into_bytes());
            map.insert("updated_at".to_owned(), updated_at.into_bytes());
            Ok(lua_ok(&[&cur_rev]))
        }
        RedisScriptId::InvalidateLease => {
            let meta_key = key_str(keys, 0)?;
            let updated_at = arg_str(args, 0)?;
            let Some(map) = state.hashes.get_mut(meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            map.insert("lease_valid".to_owned(), b"0".to_vec());
            map.insert("updated_at".to_owned(), updated_at.into_bytes());
            Ok(lua_ok(&[]))
        }
        RedisScriptId::SetMoveState => {
            let meta_key = key_str(keys, 0)?;
            let expected_rev = arg_str(args, 0)?;
            let next_rev = arg_str(args, 1)?;
            let writer_id = arg_str(args, 2)?;
            let expected_epoch = arg_str(args, 3)?;
            let target_state = arg_str(args, 4)?;
            let allowed_csv = arg_str(args, 5)?;
            let updated_json = arg_str(args, 6)?;
            let updated_at = arg_str(args, 7)?;
            let max_bytes: usize = arg_str(args, 8)?.parse().unwrap_or(0);
            if updated_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get_mut(meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            let allowed: Vec<&str> = allowed_csv.split(',').collect();
            if let Some(rejection) =
                check_lua_fence(map, &expected_rev, &writer_id, &expected_epoch, &allowed)
            {
                return Ok(rejection);
            }
            map.insert("revision".to_owned(), next_rev.as_bytes().to_vec());
            map.insert("move_state".to_owned(), target_state.into_bytes());
            map.insert("header_json".to_owned(), updated_json.into_bytes());
            map.insert("updated_at".to_owned(), updated_at.into_bytes());
            Ok(lua_ok(&[&next_rev]))
        }
        RedisScriptId::UpdateTitle => {
            let meta_key = key_str(keys, 0)?;
            let expected_rev = arg_str(args, 0)?;
            let next_rev = arg_str(args, 1)?;
            let writer_id = arg_str(args, 2)?;
            let expected_epoch = arg_str(args, 3)?;
            let title = arg_str(args, 4)?;
            let updated_json = arg_str(args, 5)?;
            let updated_at = arg_str(args, 6)?;
            let max_bytes: usize = arg_str(args, 7)?.parse().unwrap_or(0);
            if updated_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get_mut(meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            if let Some(rejection) =
                check_lua_fence(map, &expected_rev, &writer_id, &expected_epoch, &["Active"])
            {
                return Ok(rejection);
            }
            map.insert("revision".to_owned(), next_rev.as_bytes().to_vec());
            map.insert("title".to_owned(), title.into_bytes());
            map.insert("header_json".to_owned(), updated_json.into_bytes());
            map.insert("updated_at".to_owned(), updated_at.into_bytes());
            Ok(lua_ok(&[&next_rev]))
        }
        RedisScriptId::StoreBlob => {
            let data_key = key_str(keys, 0)?.to_owned();
            let sha_key = key_str(keys, 1)?.to_owned();
            let scopes_key = key_str(keys, 2)?.to_owned();
            let bytes = args
                .first()
                .ok_or_else(|| RemoteStorageError::BackendFailure {
                    backend: "redis",
                    reason: "missing blob bytes arg".to_owned(),
                })?;
            let sha = arg_str(args, 1)?;
            let scope = arg_str(args, 2)?;
            let max_bytes: usize = arg_str(args, 3)?.parse().unwrap_or(0);
            let check_session = arg_str(args, 4)? == "1";

            if bytes.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", &bytes.len().to_string()));
            }
            if check_session {
                if let Some(meta_key) = keys.get(3) {
                    if let Some(map) = state.hashes.get(meta_key) {
                        let Some(move_state) = hash_str(map, "move_state") else {
                            return Ok(lua_err("CORRUPT_META", ""));
                        };
                        if move_state != "Active" {
                            return Ok(lua_err("MOVE_BLOCKED", &move_state));
                        }
                    }
                }
            }
            if let Some(existing_sha) = state.strings.get(&sha_key) {
                if existing_sha.as_slice() != sha.as_bytes()
                    || state.strings.get(&data_key).map(Vec::as_slice) != Some(bytes.as_slice())
                {
                    return Ok(lua_err("BLOB_COLLISION", ""));
                }
            } else {
                state.strings.insert(data_key, bytes.clone());
                state.strings.insert(sha_key, sha.into_bytes());
            }
            state.sets.entry(scopes_key).or_default().insert(scope);
            Ok(lua_ok(&[]))
        }
        RedisScriptId::AckRetention => {
            let meta_key = key_str(keys, 0)?.to_owned();
            let retention_key = key_str(keys, 1)?.to_owned();
            let retention_status_key = key_str(keys, 2)?.to_owned();
            let writer_id = arg_str(args, 0)?;
            let expected_epoch = arg_str(args, 1)?;
            let idem_key = arg_str(args, 2)?;
            let updated_json = arg_str(args, 3)?;
            let max_bytes: usize = arg_str(args, 4)?.parse().unwrap_or(0);
            if updated_json.len() > max_bytes {
                return Ok(lua_err("PAYLOAD_LIMIT", ""));
            }
            let Some(map) = state.hashes.get(&meta_key) else {
                return Ok(lua_err("NOT_FOUND", ""));
            };
            let Some(obs_rev) = hash_str(map, "revision") else {
                return Ok(lua_err("CORRUPT_META", ""));
            };
            if let Some(rejection) =
                check_lua_fence(map, &obs_rev, &writer_id, &expected_epoch, &["Active"])
            {
                return Ok(rejection);
            }
            let exists = state
                .hashes
                .get(&retention_key)
                .is_some_and(|ret_map| ret_map.contains_key(&idem_key));
            if !exists {
                return Ok(lua_err("RETENTION_NOT_FOUND", ""));
            }
            let status = state
                .hashes
                .get(&retention_status_key)
                .and_then(|status_map| hash_str(status_map, &idem_key));
            match status.as_deref() {
                Some("Acknowledged") => return Ok(lua_ok(&["ALREADY_ACKED"])),
                Some("Deleted") => return Ok(lua_err("RETENTION_DELETED", "")),
                Some("Requested") => {}
                _ => return Ok(lua_err("CORRUPT_META", "")),
            }
            if let Some(ret_map) = state.hashes.get_mut(&retention_key) {
                ret_map.insert(idem_key.clone(), updated_json.into_bytes());
            }
            if let Some(status_map) = state.hashes.get_mut(&retention_status_key) {
                status_map.insert(idem_key, b"Acknowledged".to_vec());
            }
            Ok(lua_ok(&["ACKED"]))
        }
    }
}

fn check_lua_fence(
    map: &BTreeMap<String, Vec<u8>>,
    expected_rev: &str,
    writer_id: &str,
    expected_epoch: &str,
    allowed_move_states: &[&str],
) -> Option<RedisValue> {
    let (Some(obs_rev), Some(obs_holder), Some(obs_epoch), Some(obs_valid), Some(obs_move)) = (
        hash_str(map, "revision"),
        hash_str(map, "lease_holder"),
        hash_str(map, "lease_epoch"),
        hash_str(map, "lease_valid"),
        hash_str(map, "move_state"),
    ) else {
        return Some(lua_err("CORRUPT_META", ""));
    };
    if obs_valid != "1" {
        return Some(lua_err("LEASE_INVALID", ""));
    }
    if obs_epoch != expected_epoch {
        return Some(lua_err("STALE_EPOCH", &obs_epoch));
    }
    if obs_holder != writer_id {
        return Some(lua_err("HOLDER_MISMATCH", &obs_holder));
    }
    if !allowed_move_states.contains(&obs_move.as_str()) {
        return Some(lua_err("MOVE_BLOCKED", &obs_move));
    }
    if obs_rev != expected_rev {
        return Some(lua_err("REV_MISMATCH", &obs_rev));
    }
    None
}

#[async_trait]
impl RedisBackendPort for InMemoryRedisBackend {
    async fn eval_script(
        &self,
        script: &RedisScript,
        keys: &[String],
        args: &[Vec<u8>],
    ) -> Result<RedisValue, RemoteStorageError> {
        self.maybe_delay().await;
        let mut state = self.state.lock().await;
        execute_lua_script(&mut state, script, keys, args)
    }

    async fn hgetall(&self, key: &str) -> Result<BTreeMap<String, Vec<u8>>, RemoteStorageError> {
        self.maybe_delay().await;
        let state = self.state.lock().await;
        Ok(state.hashes.get(key).cloned().unwrap_or_default())
    }

    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, RemoteStorageError> {
        self.maybe_delay().await;
        self.get_bytes_calls.fetch_add(1, Ordering::SeqCst);
        let state = self.state.lock().await;
        Ok(state.strings.get(key).cloned())
    }

    async fn lrange(
        &self,
        key: &str,
        start: i64,
        stop: i64,
    ) -> Result<Vec<Vec<u8>>, RemoteStorageError> {
        self.maybe_delay().await;
        let state = self.state.lock().await;
        let Some(list) = state.lists.get(key) else {
            return Ok(Vec::new());
        };
        let start_idx = usize::try_from(start).unwrap_or(0);
        let stop_inclusive = usize::try_from(stop).unwrap_or(0);
        if start_idx >= list.len() || stop < start {
            return Ok(Vec::new());
        }
        let end_exclusive = stop_inclusive.saturating_add(1).min(list.len());
        Ok(list[start_idx..end_exclusive].to_vec())
    }

    async fn sismember(&self, key: &str, member: &str) -> Result<bool, RemoteStorageError> {
        self.maybe_delay().await;
        let state = self.state.lock().await;
        Ok(state
            .sets
            .get(key)
            .is_some_and(|members| members.contains(member)))
    }

    async fn scan(
        &self,
        cursor: &str,
        match_pattern: &str,
        _count: u32,
    ) -> Result<RedisScanPage, RemoteStorageError> {
        self.maybe_delay().await;
        let state = self.state.lock().await;
        if state.force_non_terminating_scan {
            return Ok(RedisScanPage {
                next_cursor: "1".to_owned(),
                keys: Vec::new(),
            });
        }
        let matching: Vec<String> = state
            .all_keys()
            .into_iter()
            .filter(|key| redis_glob_matches(match_pattern, key))
            .collect();
        let offset: usize = cursor.parse().unwrap_or(0);
        let end = (offset + self.scan_page_size).min(matching.len());
        let batch = if offset < matching.len() {
            matching[offset..end].to_vec()
        } else {
            Vec::new()
        };
        let next_cursor = if end >= matching.len() {
            "0".to_owned()
        } else {
            end.to_string()
        };
        Ok(RedisScanPage {
            next_cursor,
            keys: batch,
        })
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn build_redis_store(
    backend: Arc<InMemoryRedisBackend>,
    prefix: &str,
    limits: StorageLimits,
) -> RedisSessionStore {
    let config = RemoteStorageConfig::build_with_trusted_roots(
        RemoteStorageConfigSpec {
            source: ConfigSource::OperatorOverride,
            backend_kind: RemoteBackendKind::Redis,
            endpoint_url: "redis://127.0.0.1:6379/0".to_owned(),
            tls_mode: TlsMode::DisableLoopbackOnly,
            credentials: CredentialBinding::LoopbackUnauthenticated,
            security_policy: EndpointSecurityPolicy::default(),
            namespace: Some(BackendNamespace::RedisKeyPrefix(prefix.to_owned())),
            limits,
        },
        &[],
    )
    .unwrap();
    RedisSessionStore::new(config, backend).unwrap()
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
async fn redis_lua_scripts_and_glob_escaping_preserve_atomicity_and_literal_prefixes() {
    assert!(SCRIPT_UPSERT_HEADER.source.contains("REV_MISMATCH"));
    assert!(SCRIPT_COMMIT_EXCHANGE.source.contains("STALE_EPOCH"));
    assert!(SCRIPT_COMMIT_EXCHANGE.source.contains("MOVE_BLOCKED"));
    assert!(SCRIPT_COMMIT_EXCHANGE.source.contains("HSETNX"));
    assert_eq!(literal_redis_glob(r"proj[qa]*?\:"), r"proj\[qa\]\*\?\\:");
}

#[tokio::test]
async fn redis_session_store_satisfies_sdk_session_store_trait_and_retention_outbox() {
    let backend = InMemoryRedisBackend::new(2);
    let store = build_redis_store(backend, "oms:sessions:", StorageLimits::default());
    let trait_obj: Arc<dyn SessionStore> = Arc::new(store.clone());

    let header = make_header(1, 7, 1);
    trait_obj.upsert_header(header).await.unwrap();
    let loaded = trait_obj
        .load_header(SessionId::new(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.revision, 0);

    let fence0 = StorageFence {
        session_id: SessionId::new(1),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(7),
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

    let payload = b"redis-retention-payload";
    let digest = ContentDigest::sha256_of(payload);
    let blob_ref = trait_obj.store_blob(&digest, payload).await.unwrap();
    assert_eq!(trait_obj.load_blob(&blob_ref).await.unwrap(), payload);

    let retention = RetentionRecord {
        idempotency_key: IdempotencyKey::new("redis:s1:e1").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: SessionId::new(1),
        branch_id: BranchId::initial(),
        status: RetentionStatus::RetentionRequested,
        payload_ref: blob_ref,
        created_at_unix_ms: 1_700_000_010_000,
        acknowledged_at_unix_ms: None,
    };
    let fence1 = StorageFence {
        expected_rev: rev1,
        ..fence0
    };
    let rev2 = trait_obj
        .commit_exchange_atomic(
            &fence1,
            make_message(1, None, "hello redis lua cas"),
            make_journal_entry(1, 0, EffectLifecycleState::Recorded),
            vec![retention],
        )
        .await
        .unwrap();
    assert_eq!(rev2, 2);

    let journal = trait_obj.load_journal(SessionId::new(1)).await.unwrap();
    assert_eq!(journal.len(), 2);
    let transcript = trait_obj
        .load_transcript(SessionId::new(1), BranchId::initial())
        .await
        .unwrap();
    assert_eq!(transcript.len(), 1);

    // Idempotent ack_retention does not advance revision.
    let key = IdempotencyKey::new("redis:s1:e1").unwrap();
    let fence2 = StorageFence {
        expected_rev: rev2,
        ..fence1
    };
    assert!(
        store
            .ack_retention(&fence2, &key, 1_700_000_020_000)
            .await
            .unwrap()
    );
    assert!(
        !store
            .ack_retention(&fence2, &key, 1_700_000_021_000)
            .await
            .unwrap()
    );
    assert_eq!(
        store
            .load_pending_retention(SessionId::new(1))
            .await
            .unwrap()
            .len(),
        0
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

#[tokio::test]
async fn redis_lua_cas_enforces_lease_fencing_stale_rev_rejection_and_concurrency() {
    let backend = InMemoryRedisBackend::new(4);
    let store = build_redis_store(backend, "oms:fence:", StorageLimits::default());

    store
        .create_session(make_header(3, 10, 1), EngineId::new(10), LeaseEpoch::new(1))
        .await
        .unwrap();

    // Concurrent writers racing on rev 0: strictly one succeeds.
    let barrier = Arc::new(Barrier::new(2));
    let fence0 = StorageFence {
        session_id: SessionId::new(3),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(10),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };

    let s1 = store.clone();
    let b1 = Arc::clone(&barrier);
    let f1 = fence0.clone();
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        s1.commit_exchange_atomic(
            &f1,
            make_message(1, None, "race 1"),
            make_journal_entry(3, 0, EffectLifecycleState::Recorded),
            Vec::new(),
        )
        .await
    });

    let s2 = store.clone();
    let b2 = Arc::clone(&barrier);
    let f2 = fence0.clone();
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        s2.commit_exchange_atomic(
            &f2,
            make_message(1, None, "race 2"),
            make_journal_entry(3, 0, EffectLifecycleState::Recorded),
            Vec::new(),
        )
        .await
    });

    let (r1, r2) = tokio::join!(t1, t2);
    let results = [r1.unwrap(), r2.unwrap()];
    assert_eq!(results.iter().filter(|res| matches!(res, Ok(1))).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|res| matches!(res, Err(SdkError::FenceConflict(_))))
            .count(),
        1
    );

    // Replace lease to epoch 2: writer 10 at epoch 1 is immediately fenced off with StaleEpoch.
    store
        .replace_lease(SessionId::new(3), EngineId::new(20), LeaseEpoch::new(2))
        .await
        .unwrap();
    let old_fence = StorageFence {
        expected_rev: 1,
        ..fence0
    };
    assert!(matches!(
        store
            .append_journal_entry(
                &old_fence,
                make_journal_entry(3, 0, EffectLifecycleState::Prepared),
            )
            .await,
        Err(SdkError::StaleEpoch(_))
    ));

    // Freeze session under new holder -> blocks normal mutations and blob writes.
    let new_fence = StorageFence {
        session_id: SessionId::new(3),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(20),
        expected_rev: 1,
        expected_lease_epoch: LeaseEpoch::new(2),
    };
    let rev2 = store
        .set_move_state(SessionId::new(3), &new_fence, true)
        .await
        .unwrap();
    assert_eq!(rev2, 2);
    let frozen_fence = StorageFence {
        expected_rev: rev2,
        ..new_fence
    };
    assert!(matches!(
        store.update_title(&frozen_fence, "frozen").await,
        Err(SdkError::FenceConflict(_))
    ));
    assert!(matches!(
        store
            .store_blob_scoped(
                &session_blob_scope(SessionId::new(3)),
                &ContentDigest::sha256_of(b"blocked"),
                b"blocked",
            )
            .await,
        Err(SdkError::FenceConflict(_))
    ));

    // Invalidating lease blocks even unfreeze until epoch 3.
    store.invalidate_lease(SessionId::new(3)).await.unwrap();
    assert!(matches!(
        store
            .set_move_state(SessionId::new(3), &frozen_fence, false)
            .await,
        Err(SdkError::StaleEpoch(_))
    ));
}

#[tokio::test]
async fn redis_prefix_isolation_and_scan_pagination_keep_glob_prefixes_disjoint() {
    let backend = InMemoryRedisBackend::new(2);
    let limits = StorageLimits {
        max_list_page_size: 2,
        ..StorageLimits::default()
    };
    // Glob metacharacters in prefix `tenant[a]*:` MUST be treated literally so `tenant_a:`
    // or `tenanta:` never collide or bleed across SCAN pages.
    let store_glob = build_redis_store(Arc::clone(&backend), "tenant[a]*:", limits);
    let store_other = build_redis_store(Arc::clone(&backend), "tenanta_other:", limits);

    for sid in [30_u64, 1, 100] {
        store_glob
            .create_session(make_header(sid, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
            .await
            .unwrap();
    }
    for sid in [1_u64, 2, 3, 4] {
        store_other
            .create_session(make_header(sid, 2, 1), EngineId::new(2), LeaseEpoch::new(1))
            .await
            .unwrap();
    }

    // Store distinct titles under same session_id=1 in both namespaces.
    store_glob
        .update_title(
            &StorageFence {
                session_id: SessionId::new(1),
                branch_id: BranchId::initial(),
                writer_id: EngineId::new(1),
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::new(1),
            },
            "glob-tenant-title",
        )
        .await
        .unwrap();
    store_other
        .update_title(
            &StorageFence {
                session_id: SessionId::new(1),
                branch_id: BranchId::initial(),
                writer_id: EngineId::new(2),
                expected_rev: 0,
                expected_lease_epoch: LeaseEpoch::new(1),
            },
            "other-tenant-title",
        )
        .await
        .unwrap();

    assert_eq!(
        store_glob
            .get_title(SessionId::new(1))
            .await
            .unwrap()
            .as_deref(),
        Some("glob-tenant-title")
    );
    assert_eq!(
        store_other
            .get_title(SessionId::new(1))
            .await
            .unwrap()
            .as_deref(),
        Some("other-tenant-title")
    );

    // Multi-page SCAN pagination sees strictly its own 3 sessions in ascending order.
    let page1 = store_glob.list_sessions(50, 0).await.unwrap();
    assert_eq!(page1.total_count, 3);
    assert_eq!(page1.items.len(), 2);
    assert_eq!(page1.items[0].session_id, SessionId::new(1));
    assert_eq!(page1.items[1].session_id, SessionId::new(30));
    assert_eq!(page1.next_offset, Some(2));

    let page2 = store_glob
        .list_sessions(50, page1.next_offset.unwrap())
        .await
        .unwrap();
    assert_eq!(page2.items.len(), 1);
    assert_eq!(page2.items[0].session_id, SessionId::new(100));
    assert_eq!(page2.next_offset, None);

    // Other namespace sees its own 4 sessions.
    let other_page = store_other.list_sessions(2, 0).await.unwrap();
    assert_eq!(other_page.total_count, 4);
}

#[tokio::test]
async fn redis_rejects_oversized_payloads_corrupt_metadata_tampered_blobs_and_runaway_scan() {
    let backend = InMemoryRedisBackend::new(2);
    let limits = StorageLimits {
        operation_timeout_ms: 40,
        max_payload_bytes: 512,
        max_blob_bytes: 32,
        ..StorageLimits::default()
    };
    let store = build_redis_store(Arc::clone(&backend), "oms:hardening:", limits);

    store
        .create_session(make_header(1, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
        .await
        .unwrap();

    // Oversized canonical message rejected before Lua execution.
    let huge_text = "A".repeat(600);
    let fence0 = StorageFence {
        session_id: SessionId::new(1),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    assert!(matches!(
        store
            .commit_exchange_atomic(
                &fence0,
                make_message(1, None, &huge_text),
                make_journal_entry(1, 0, EffectLifecycleState::Recorded),
                Vec::new(),
            )
            .await,
        Err(SdkError::InvalidArgument(_))
    ));

    // Oversized blob rejected fail-closed.
    let huge_blob = vec![b'z'; 33];
    assert!(matches!(
        store
            .store_blob(&ContentDigest::sha256_of(&huge_blob), &huge_blob)
            .await,
        Err(SdkError::InvalidArgument(_))
    ));

    // Tampered blob bytes rejected on read via SHA-256 verification.
    let good_blob = b"small-good-blob";
    let blob_ref = store
        .store_blob_scoped(
            &session_blob_scope(SessionId::new(1)),
            &ContentDigest::sha256_of(good_blob),
            good_blob,
        )
        .await
        .unwrap();
    // Unauthorized scope rejected BEFORE downloading blob bytes, and nonexistent blob returns the
    // same CapabilityDenied (zero existence oracle, zero pre-auth download).
    backend.reset_get_bytes_call_count();
    assert!(matches!(
        store
            .load_blob_scoped(&blob_ref, &session_blob_scope(SessionId::new(2)))
            .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    let nonexistent_ref = BlobRef::from_sha256_digest(&ContentDigest::sha256_of(b"absent"));
    assert!(matches!(
        store
            .load_blob_scoped(&nonexistent_ref, &session_blob_scope(SessionId::new(2)))
            .await,
        Err(SdkError::CapabilityDenied(_))
    ));
    assert_eq!(
        backend.get_bytes_call_count(),
        0,
        "unauthorized blob loads must never fetch blob bytes"
    );
    backend
        .corrupt_string(
            &store.keyspace().blob_data_key(&blob_ref),
            b"tampered-payload".to_vec(),
        )
        .await;
    assert!(matches!(
        store
            .load_blob_scoped(&blob_ref, &session_blob_scope(SessionId::new(1)))
            .await,
        Err(SdkError::InvalidArgument(_) | SdkError::Internal(_))
    ));

    // Corrupting hash `revision` so it diverges from `header_json` fails closed on read & write.
    let meta_key = store.keyspace().session_meta_key(SessionId::new(1));
    backend
        .corrupt_hash_field(&meta_key, "revision", b"999".to_vec())
        .await;
    assert!(matches!(
        store.load_header(SessionId::new(1)).await,
        Err(SdkError::Internal(_))
    ));

    // Non-terminating SCAN cursor is bounded fail-closed instead of looping forever.
    backend.set_non_terminating_scan(true).await;
    assert!(matches!(
        store.list_sessions(10, 0).await,
        Err(SdkError::Internal(_))
    ));
    backend.set_non_terminating_scan(false).await;

    // Backend exceeding operation_timeout_ms returns SdkError::TimedOut.
    backend.set_delay(Some(Duration::from_millis(120))).await;
    assert!(matches!(
        store.load_header(SessionId::new(1)).await,
        Err(SdkError::TimedOut(_))
    ));
}

#[tokio::test]
async fn redis_commit_exchange_aborts_without_partial_blob_writes_on_unauthorized_retention() {
    let backend = InMemoryRedisBackend::new(4);
    let store = build_redis_store(
        Arc::clone(&backend),
        "oms:atomic:",
        StorageLimits::default(),
    );

    store
        .create_session(make_header(5, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
        .await
        .unwrap();

    // Persist a blob strictly authorized for session 99 (NOT session 5).
    let other_blob = b"secret-from-session-99";
    let other_ref = store
        .store_blob_scoped(
            &session_blob_scope(SessionId::new(99)),
            &ContentDigest::sha256_of(other_blob),
            other_blob,
        )
        .await
        .unwrap();

    let message = make_message(1, None, "must roll back completely");
    let message_json = serde_json::to_string(&message).unwrap();
    let msg_blob_ref =
        BlobRef::from_sha256_digest(&ContentDigest::sha256_of(message_json.as_bytes()));

    let bad_retention = RetentionRecord {
        idempotency_key: IdempotencyKey::new("bad:ret:1").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: SessionId::new(5),
        branch_id: BranchId::initial(),
        status: RetentionStatus::RetentionRequested,
        payload_ref: other_ref,
        created_at_unix_ms: 1_700_000_050_000,
        acknowledged_at_unix_ms: None,
    };

    let fence0 = StorageFence {
        session_id: SessionId::new(5),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    let err = store
        .commit_exchange_atomic(
            &fence0,
            message,
            make_journal_entry(5, 0, EffectLifecycleState::Recorded),
            vec![bad_retention],
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    // Confirm zero partial writes: revision stays 0, transcript/journal empty, and message blob
    // was NOT leaked into Redis.
    assert_eq!(
        store
            .lease_status(SessionId::new(5))
            .await
            .unwrap()
            .revision,
        0
    );
    assert_eq!(
        store.load_journal(SessionId::new(5)).await.unwrap().len(),
        0
    );
    assert_eq!(
        store
            .load_transcript(SessionId::new(5), BranchId::initial())
            .await
            .unwrap()
            .len(),
        0
    );
    assert!(
        backend
            .get_bytes(&store.keyspace().blob_data_key(&msg_blob_ref))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn redis_lua_scripts_fail_closed_on_missing_retention_blob_data_and_corrupt_move_state() {
    let backend = InMemoryRedisBackend::new(4);
    let store = build_redis_store(
        Arc::clone(&backend),
        "oms:lua_hardening:",
        StorageLimits::default(),
    );

    store
        .create_session(make_header(11, 1, 1), EngineId::new(1), LeaseEpoch::new(1))
        .await
        .unwrap();

    // Store a valid blob under session 11, then delete ONLY its `:data` key while leaving
    // `:sha256` and `:scopes` intact: SCRIPT_COMMIT_EXCHANGE must fail closed with NotFound.
    let payload = b"retention-data-missing-test";
    let blob_ref = store
        .store_blob_scoped(
            &session_blob_scope(SessionId::new(11)),
            &ContentDigest::sha256_of(payload),
            payload,
        )
        .await
        .unwrap();
    backend
        .delete_string(&store.keyspace().blob_data_key(&blob_ref))
        .await;

    let retention = RetentionRecord {
        idempotency_key: IdempotencyKey::new("missing-data:1").unwrap(),
        exchange_entry_id: 1,
        module_id: ModuleId::new("oms-memory-local").unwrap(),
        session_id: SessionId::new(11),
        branch_id: BranchId::initial(),
        status: RetentionStatus::RetentionRequested,
        payload_ref: blob_ref,
        created_at_unix_ms: 1_700_000_060_000,
        acknowledged_at_unix_ms: None,
    };
    let fence0 = StorageFence {
        session_id: SessionId::new(11),
        branch_id: BranchId::initial(),
        writer_id: EngineId::new(1),
        expected_rev: 0,
        expected_lease_epoch: LeaseEpoch::new(1),
    };
    assert!(matches!(
        store
            .commit_exchange_atomic(
                &fence0,
                make_message(1, None, "must fail on missing blob data"),
                make_journal_entry(11, 0, EffectLifecycleState::Recorded),
                vec![retention],
            )
            .await,
        Err(SdkError::NotFound(_))
    ));

    // Delete `move_state` from session 11's metadata hash: SCRIPT_STORE_BLOB must fail closed
    // with CORRUPT_META (`SdkError::Internal`) rather than silently treating it as Active.
    backend
        .remove_hash_field(
            &store.keyspace().session_meta_key(SessionId::new(11)),
            "move_state",
        )
        .await;
    let blocked = b"corrupt-session-blob";
    assert!(matches!(
        store
            .store_blob_scoped(
                &session_blob_scope(SessionId::new(11)),
                &ContentDigest::sha256_of(blocked),
                blocked,
            )
            .await,
        Err(SdkError::Internal(_))
    ));
}
