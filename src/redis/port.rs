//! Pluggable Redis driver/protocol port trait (`RedisBackendPort`) and RESP value model.

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::{error::RemoteStorageError, redis::scripts::RedisScript};

/// Typed subset of RESP reply values returned by atomic Lua scripts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisValue {
    /// RESP null / nil reply.
    Nil,
    /// RESP 64-bit signed integer reply.
    Int(i64),
    /// RESP bulk string / binary reply.
    Bulk(Vec<u8>),
    /// RESP simple string / UTF-8 status reply.
    Text(String),
    /// RESP array reply.
    Array(Vec<RedisValue>),
}

impl RedisValue {
    /// Interpret a [`RedisValue::Text`] or UTF-8 [`RedisValue::Bulk`] as a string slice.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text.as_str()),
            Self::Bulk(bytes) => std::str::from_utf8(bytes).ok(),
            Self::Nil | Self::Int(_) | Self::Array(_) => None,
        }
    }

    /// Borrow array elements if this value is [`RedisValue::Array`].
    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            Self::Nil | Self::Int(_) | Self::Bulk(_) | Self::Text(_) => None,
        }
    }
}

/// One page returned by Redis `SCAN cursor MATCH pattern COUNT count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisScanPage {
    /// Next cursor token (`"0"` signals end of scan).
    pub next_cursor: String,
    /// Keys discovered in this batch.
    pub keys: Vec<String>,
}

/// Pluggable Redis connection/pool port backing [`crate::RedisSessionStore`].
#[async_trait]
pub trait RedisBackendPort: Send + Sync {
    /// Execute an atomic Redis Lua script (`EVAL` / `EVALSHA`) with bound `KEYS` and `ARGV`.
    async fn eval_script(
        &self,
        script: &RedisScript,
        keys: &[String],
        args: &[Vec<u8>],
    ) -> Result<RedisValue, RemoteStorageError>;

    /// Fetch all field/value pairs from a Redis hash (`HGETALL`).
    async fn hgetall(&self, key: &str) -> Result<BTreeMap<String, Vec<u8>>, RemoteStorageError>;

    /// Fetch raw bytes from a Redis string key (`GET`).
    async fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>, RemoteStorageError>;

    /// Fetch an inclusive index range from a Redis list (`LRANGE key start stop`).
    async fn lrange(
        &self,
        key: &str,
        start: i64,
        stop: i64,
    ) -> Result<Vec<Vec<u8>>, RemoteStorageError>;

    /// Check whether `member` belongs to a Redis set (`SISMEMBER`).
    async fn sismember(&self, key: &str, member: &str) -> Result<bool, RemoteStorageError>;

    /// Incrementally scan keys matching `match_pattern` (`SCAN cursor MATCH pattern COUNT count`).
    async fn scan(
        &self,
        cursor: &str,
        match_pattern: &str,
        count: u32,
    ) -> Result<RedisScanPage, RemoteStorageError>;
}
