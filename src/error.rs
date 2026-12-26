//! Typed error definitions for `oms-storage-remote`.

use oms_contracts::ContractError;
use oms_sdk::SdkError;
use thiserror::Error;

/// Unified typed error enum for remote session storage configuration, security policy,
/// wire/driver adapters, and fenced storage execution.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RemoteStorageError {
    /// Remote storage is classified as `PrivilegedService` and cannot be configured from
    /// untrusted project or repository config files.
    #[error(
        "privileged remote storage configuration rejected from project-level source `{config_source}`"
    )]
    ProjectConfigForbidden {
        /// Human-readable description of the rejected project configuration source.
        config_source: String,
    },

    /// Configuration path failed trusted-root containment or lexical path validation.
    #[error("untrusted remote storage configuration path `{path}`: {reason}")]
    UntrustedConfigPath {
        /// Path that failed validation.
        path: String,
        /// Specific policy reason for rejection.
        reason: String,
    },

    /// Endpoint URL contained plaintext credentials in userinfo or query parameters.
    #[error("plaintext credentials are forbidden in remote storage endpoint URL ({field})")]
    PlaintextCredentialInUrl {
        /// URL component where credentials were detected.
        field: &'static str,
    },

    /// Non-loopback remote endpoint attempted to use plaintext transport or weak TLS mode.
    #[error("insecure transport for non-loopback host `{host}`: {reason}")]
    InsecureTransport {
        /// Target hostname or IP literal.
        host: String,
        /// Explanation of the missing TLS requirement.
        reason: String,
    },

    /// Target host or resolved IP address failed SSRF / hostname validation.
    #[error("remote storage host `{host}` rejected by SSRF policy: {reason}")]
    SsrfHostRejected {
        /// Hostname or IP literal that failed validation.
        host: String,
        /// Specific SSRF or syntax reason for rejection.
        reason: String,
    },

    /// Endpoint URL was syntactically invalid or used an unsupported scheme/port.
    #[error("invalid remote storage endpoint URL: {reason}")]
    InvalidUrl {
        /// Validation failure detail (never contains raw credentials).
        reason: String,
    },

    /// SQL identifier or Redis key prefix failed strict validation.
    #[error("invalid identifier for `{field}`: {reason}")]
    InvalidIdentifier {
        /// Name of the validated identifier field.
        field: &'static str,
        /// Validation failure detail.
        reason: String,
    },

    /// Credential binding was missing or supplied an empty secret payload.
    #[error("invalid credential binding for `{field}`: {reason}")]
    InvalidCredential {
        /// Credential field name.
        field: &'static str,
        /// Sanitized failure detail (never contains secret material).
        reason: String,
    },

    /// Configured backend kind did not match the driver port or endpoint scheme.
    #[error("backend mismatch: expected `{expected}`, got `{actual}`")]
    BackendMismatch {
        /// Expected backend label.
        expected: &'static str,
        /// Observed backend label.
        actual: &'static str,
    },

    /// Payload or collection exceeded its configured hard byte or element limit.
    #[error("payload limit exceeded for `{label}`: {actual} exceeds max {limit}")]
    PayloadLimitExceeded {
        /// Name of the bounded payload or collection.
        label: &'static str,
        /// Configured ceiling.
        limit: usize,
        /// Observed size that exceeded the ceiling.
        actual: usize,
    },

    /// Configured limit or timeout was zero or exceeded the compiled hard ceiling.
    #[error("storage limit `{field}` out of bounds: {reason}")]
    LimitOutOfBounds {
        /// Limit parameter name.
        field: &'static str,
        /// Bounds violation detail.
        reason: String,
    },

    /// Checked arithmetic overflow on revision, epoch, sequence, pagination, or size calculation.
    #[error("checked arithmetic overflow on `{field}`")]
    ArithmeticOverflow {
        /// Counter or index field name.
        field: &'static str,
    },

    /// Persisted remote payload or metadata failed structural or integrity checks.
    #[error("corrupt remote storage data ({context})")]
    CorruptData {
        /// Diagnostic description of the corruption.
        context: String,
    },

    /// Underlying SQL or Redis backend operation failed.
    #[error("{backend} backend error: {reason}")]
    BackendFailure {
        /// Backend name (`"sql"` or `"redis"`).
        backend: &'static str,
        /// Sanitized error message.
        reason: String,
    },

    /// Remote storage operation exceeded its configured execution deadline.
    #[error("remote storage operation `{operation}` timed out after {timeout_ms}ms")]
    TimedOut {
        /// Operation name.
        operation: &'static str,
        /// Deadline in milliseconds.
        timeout_ms: u64,
    },

    /// Domain contract validation error.
    #[error(transparent)]
    Contract(#[from] ContractError),

    /// Underlying `oms-sdk` storage or fencing error.
    #[error(transparent)]
    Sdk(#[from] SdkError),
}

impl From<RemoteStorageError> for SdkError {
    fn from(error: RemoteStorageError) -> Self {
        match error {
            RemoteStorageError::Sdk(sdk_error) => sdk_error,
            RemoteStorageError::Contract(contract_error) => Self::Contract(contract_error),
            RemoteStorageError::ProjectConfigForbidden { .. }
            | RemoteStorageError::UntrustedConfigPath { .. }
            | RemoteStorageError::InsecureTransport { .. }
            | RemoteStorageError::SsrfHostRejected { .. } => {
                Self::CapabilityDenied(error.to_string())
            }
            RemoteStorageError::PlaintextCredentialInUrl { .. }
            | RemoteStorageError::InvalidUrl { .. }
            | RemoteStorageError::InvalidIdentifier { .. }
            | RemoteStorageError::InvalidCredential { .. }
            | RemoteStorageError::BackendMismatch { .. }
            | RemoteStorageError::PayloadLimitExceeded { .. }
            | RemoteStorageError::LimitOutOfBounds { .. } => {
                Self::InvalidArgument(error.to_string())
            }
            RemoteStorageError::TimedOut { .. } => Self::TimedOut(error.to_string()),
            RemoteStorageError::ArithmeticOverflow { .. }
            | RemoteStorageError::CorruptData { .. }
            | RemoteStorageError::BackendFailure { .. } => Self::Internal(error.to_string()),
        }
    }
}
