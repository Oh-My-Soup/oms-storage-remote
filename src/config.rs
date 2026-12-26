//! `RemoteStorageConfig` — `PrivilegedService` configuration, TLS enforcement, SSRF defense,
//! and zeroized `SecretHandleId` / `ProtectedSecret` credential binding (RFC-0001 `R14`, `CS-54`).

mod endpoint;
mod secret;
mod source;

use std::{fmt, path::PathBuf};

use oms_contracts::TrustClass;

pub use self::{
    endpoint::{
        EndpointSecurityPolicy, MAX_ENDPOINT_URL_BYTES, RemoteBackendKind, RemoteEndpoint, TlsMode,
        validate_resolved_ip,
    },
    secret::{CredentialBinding, MAX_SECRET_BYTES, MAX_USERNAME_BYTES, ProtectedSecret},
    source::ConfigSource,
};
use crate::{
    error::RemoteStorageError,
    limits::{MAX_REDIS_PREFIX_BYTES, MAX_SQL_TABLE_PREFIX_BYTES, StorageLimits},
};

/// Default SQL table prefix applied to remote storage tables.
pub const DEFAULT_SQL_TABLE_PREFIX: &str = "oms_";

/// Default Redis keyspace prefix isolating OMS sessions from unrelated keys.
pub const DEFAULT_REDIS_KEY_PREFIX: &str = "oms:sessions:";

/// Enforceable trust class for remote storage backends (RFC-0001 `R14`).
pub const REMOTE_STORAGE_TRUST_CLASS: TrustClass = TrustClass::PrivilegedService;

/// Backend-specific namespace configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendNamespace {
    /// Table prefix for SQL storage (`[A-Za-z_][A-Za-z0-9_]{0,31}`).
    SqlTablePrefix(String),
    /// Keyspace prefix for Redis storage (non-empty, bounded, control-char free).
    RedisKeyPrefix(String),
}

/// Validated `PrivilegedService` configuration for a remote SQL or Redis session store.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteStorageConfig {
    source: ConfigSource,
    endpoint: RemoteEndpoint,
    credentials: CredentialBinding,
    security_policy: EndpointSecurityPolicy,
    namespace: BackendNamespace,
    limits: StorageLimits,
}

/// Builder input for constructing a validated [`RemoteStorageConfig`].
#[derive(Clone)]
pub struct RemoteStorageConfigSpec {
    /// Provenance of the configuration (`ProjectConfig` is always rejected fail-closed).
    pub source: ConfigSource,
    /// Target remote backend (`Postgres`, `MySql`, or `Redis`).
    pub backend_kind: RemoteBackendKind,
    /// Credential-free endpoint URL (e.g. `postgres://db.example.com:5432/oms` or `rediss://cache.example.com:6379/0`).
    pub endpoint_url: String,
    /// Required TLS mode (`Require` or `VerifyFull` mandatory for non-loopback endpoints).
    pub tls_mode: TlsMode,
    /// Credential binding (`SecretHandle`, `Protected`, or `LoopbackUnauthenticated` on loopback only).
    pub credentials: CredentialBinding,
    /// SSRF & private-network reachability policy.
    pub security_policy: EndpointSecurityPolicy,
    /// Optional SQL table prefix or Redis key prefix override.
    pub namespace: Option<BackendNamespace>,
    /// Operational payload caps and timeouts.
    pub limits: StorageLimits,
}

impl fmt::Debug for RemoteStorageConfigSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteStorageConfigSpec")
            .field("source", &self.source)
            .field("backend_kind", &self.backend_kind)
            .field("tls_mode", &self.tls_mode)
            .field("credentials", &self.credentials)
            .field("security_policy", &self.security_policy)
            .field("namespace", &self.namespace)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl RemoteStorageConfig {
    /// Construct and validate a [`RemoteStorageConfig`] using the current user's trusted OMS
    /// config root directories from `oms-platform-user`.
    pub fn build(spec: RemoteStorageConfigSpec) -> Result<Self, RemoteStorageError> {
        let trusted_roots = ConfigSource::trusted_user_config_roots();
        Self::build_with_trusted_roots(spec, &trusted_roots)
    }

    /// Construct and validate a [`RemoteStorageConfig`] against explicit trusted user config roots.
    pub fn build_with_trusted_roots(
        spec: RemoteStorageConfigSpec,
        trusted_user_roots: &[PathBuf],
    ) -> Result<Self, RemoteStorageError> {
        // 1. Enforce PrivilegedService provenance (R14): reject project-level configs.
        spec.source
            .validate_against_trusted_roots(trusted_user_roots)?;

        // 2. Validate operational limits and timeouts (CS-37).
        spec.limits.validate()?;

        // 3. Validate endpoint URL, plaintext-credential ban, SSRF rules, and TLS enforcement.
        let endpoint = RemoteEndpoint::parse(
            &spec.endpoint_url,
            spec.backend_kind,
            spec.tls_mode,
            spec.security_policy,
        )?;

        // 4. Validate credential binding against loopback vs remote rules (CS-54).
        spec.credentials
            .validate_for_endpoint(endpoint.is_loopback())?;

        // 5. Validate namespace matching backend kind.
        let namespace = resolve_and_validate_namespace(spec.backend_kind, spec.namespace)?;

        Ok(Self {
            source: spec.source,
            endpoint,
            credentials: spec.credentials,
            security_policy: spec.security_policy,
            namespace,
            limits: spec.limits,
        })
    }

    /// Enforceable trust class of remote storage (`TrustClass::PrivilegedService`).
    pub const fn trust_class(&self) -> TrustClass {
        REMOTE_STORAGE_TRUST_CLASS
    }

    /// Provenance of this configuration.
    pub const fn source(&self) -> &ConfigSource {
        &self.source
    }

    /// Validated credential-free remote endpoint.
    pub const fn endpoint(&self) -> &RemoteEndpoint {
        &self.endpoint
    }

    /// Target remote backend kind.
    pub const fn backend_kind(&self) -> RemoteBackendKind {
        self.endpoint.backend_kind()
    }

    /// Validated credential binding.
    pub const fn credentials(&self) -> &CredentialBinding {
        &self.credentials
    }

    /// Active SSRF and private-network policy.
    pub const fn security_policy(&self) -> EndpointSecurityPolicy {
        self.security_policy
    }

    /// Validated SQL table prefix or Redis key prefix.
    pub const fn namespace(&self) -> &BackendNamespace {
        &self.namespace
    }

    /// Validated operational limits and deadlines.
    pub const fn limits(&self) -> &StorageLimits {
        &self.limits
    }

    /// Return the validated SQL table prefix if configured for PostgreSQL or MySQL.
    pub fn sql_table_prefix(&self) -> Option<&str> {
        match &self.namespace {
            BackendNamespace::SqlTablePrefix(prefix) => Some(prefix.as_str()),
            BackendNamespace::RedisKeyPrefix(_) => None,
        }
    }

    /// Return the validated Redis key prefix if configured for Redis.
    pub fn redis_key_prefix(&self) -> Option<&str> {
        match &self.namespace {
            BackendNamespace::RedisKeyPrefix(prefix) => Some(prefix.as_str()),
            BackendNamespace::SqlTablePrefix(_) => None,
        }
    }
}

impl fmt::Debug for RemoteStorageConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteStorageConfig")
            .field("trust_class", &self.trust_class())
            .field("source", &self.source)
            .field("endpoint", &self.endpoint)
            .field("credentials", &self.credentials)
            .field("security_policy", &self.security_policy)
            .field("namespace", &self.namespace)
            .field("limits", &self.limits)
            .finish()
    }
}

/// Validate a SQL table prefix identifier (`[A-Za-z_][A-Za-z0-9_]{0,31}`).
pub fn validate_sql_table_prefix(prefix: &str) -> Result<(), RemoteStorageError> {
    if prefix.is_empty() {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "sql_table_prefix",
            reason: "SQL table prefix must not be empty".to_owned(),
        });
    }
    if prefix.len() > MAX_SQL_TABLE_PREFIX_BYTES {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "sql_table_prefix",
            reason: format!(
                "length {} exceeds max {MAX_SQL_TABLE_PREFIX_BYTES}",
                prefix.len()
            ),
        });
    }
    let mut bytes = prefix.bytes();
    let Some(first) = bytes.next() else {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "sql_table_prefix",
            reason: "SQL table prefix must not be empty".to_owned(),
        });
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "sql_table_prefix",
            reason: "SQL table prefix must start with an ASCII letter or `_`".to_owned(),
        });
    }
    if !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "sql_table_prefix",
            reason: "SQL table prefix may contain only ASCII letters, digits, and `_`".to_owned(),
        });
    }
    Ok(())
}

/// Validate a Redis keyspace prefix (non-empty, bounded, no whitespace or control bytes).
pub fn validate_redis_key_prefix(prefix: &str) -> Result<(), RemoteStorageError> {
    if prefix.is_empty() {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "redis_key_prefix",
            reason: "Redis key prefix must not be empty".to_owned(),
        });
    }
    if prefix.len() > MAX_REDIS_PREFIX_BYTES {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "redis_key_prefix",
            reason: format!(
                "length {} exceeds max {MAX_REDIS_PREFIX_BYTES}",
                prefix.len()
            ),
        });
    }
    if prefix
        .bytes()
        .any(|byte| byte < 0x21 || byte == 0x7F || byte.is_ascii_whitespace())
    {
        return Err(RemoteStorageError::InvalidIdentifier {
            field: "redis_key_prefix",
            reason: "Redis key prefix must not contain whitespace or control characters".to_owned(),
        });
    }
    Ok(())
}

fn resolve_and_validate_namespace(
    backend_kind: RemoteBackendKind,
    provided: Option<BackendNamespace>,
) -> Result<BackendNamespace, RemoteStorageError> {
    match (backend_kind, provided) {
        (RemoteBackendKind::Postgres | RemoteBackendKind::MySql, None) => Ok(
            BackendNamespace::SqlTablePrefix(DEFAULT_SQL_TABLE_PREFIX.to_owned()),
        ),
        (
            RemoteBackendKind::Postgres | RemoteBackendKind::MySql,
            Some(BackendNamespace::SqlTablePrefix(prefix)),
        ) => {
            validate_sql_table_prefix(&prefix)?;
            Ok(BackendNamespace::SqlTablePrefix(prefix))
        }
        (
            RemoteBackendKind::Postgres | RemoteBackendKind::MySql,
            Some(BackendNamespace::RedisKeyPrefix(_)),
        ) => Err(RemoteStorageError::BackendMismatch {
            expected: "sql_table_prefix",
            actual: "redis_key_prefix",
        }),
        (RemoteBackendKind::Redis, None) => Ok(BackendNamespace::RedisKeyPrefix(
            DEFAULT_REDIS_KEY_PREFIX.to_owned(),
        )),
        (RemoteBackendKind::Redis, Some(BackendNamespace::RedisKeyPrefix(prefix))) => {
            validate_redis_key_prefix(&prefix)?;
            Ok(BackendNamespace::RedisKeyPrefix(prefix))
        }
        (RemoteBackendKind::Redis, Some(BackendNamespace::SqlTablePrefix(_))) => {
            Err(RemoteStorageError::BackendMismatch {
                expected: "redis_key_prefix",
                actual: "sql_table_prefix",
            })
        }
    }
}
