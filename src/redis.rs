//! Opt-in Redis atomic Lua CAS session storage backend (`feature = "redis"`).

mod port;
mod scripts;
mod store;

pub use self::{
    port::{RedisBackendPort, RedisScanPage, RedisValue},
    scripts::{
        RedisKeyspace, RedisScript, RedisScriptId, SCRIPT_ACK_RETENTION, SCRIPT_APPEND_JOURNAL,
        SCRIPT_COMMIT_EXCHANGE, SCRIPT_CREATE_SESSION, SCRIPT_INVALIDATE_LEASE,
        SCRIPT_REPLACE_LEASE, SCRIPT_SET_MOVE_STATE, SCRIPT_STORE_BLOB, SCRIPT_UPDATE_TITLE,
        SCRIPT_UPSERT_HEADER, literal_redis_glob,
    },
    store::RedisSessionStore,
};
