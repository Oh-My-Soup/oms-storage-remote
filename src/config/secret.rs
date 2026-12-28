//! Zeroized credential wrappers and opaque `SecretHandleId` bindings.
//!
//! Secret material is never rendered in [`fmt::Debug`], [`fmt::Display`], error messages,
//! or serialized configuration documents, and is zeroized on drop.

use std::fmt;

use oms_contracts::SecretHandleId;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::RemoteStorageError;

/// Maximum permitted length of a username in a credential binding.
pub const MAX_USERNAME_BYTES: usize = 256;

/// Maximum permitted length of a secret payload in bytes (`64 KiB`).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// In-memory credential bytes that are scrubbed via [`ZeroizeOnDrop`] and redacted in all
/// formatting traits.
///
/// Intentionally does not implement `serde::Serialize` so secret material cannot leak into
/// configuration dumps or structured logs.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ProtectedSecret {
    bytes: Vec<u8>,
}

impl ProtectedSecret {
    /// Construct a validated non-empty [`ProtectedSecret`] from raw bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, RemoteStorageError> {
        let raw = bytes.into();
        if raw.is_empty() {
            return Err(RemoteStorageError::InvalidCredential {
                field: "secret",
                reason: "secret material must not be empty".to_owned(),
            });
        }
        if raw.len() > MAX_SECRET_BYTES {
            return Err(RemoteStorageError::PayloadLimitExceeded {
                label: "protected_secret",
                limit: MAX_SECRET_BYTES,
                actual: raw.len(),
            });
        }
        Ok(Self { bytes: raw })
    }

    /// Construct a validated non-empty [`ProtectedSecret`] from a UTF-8 string.
    pub fn from_utf8(secret: impl Into<String>) -> Result<Self, RemoteStorageError> {
        Self::new(secret.into().into_bytes())
    }

    /// Borrow the raw secret bytes solely at the transport authentication boundary.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Borrow the secret as UTF-8 solely at the transport authentication boundary.
    pub fn expose_str(&self) -> Result<&str, RemoteStorageError> {
        std::str::from_utf8(&self.bytes).map_err(|_| RemoteStorageError::InvalidCredential {
            field: "secret",
            reason: "secret payload is not valid UTF-8".to_owned(),
        })
    }

    /// Return the byte length of the secret payload.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if the secret has zero bytes (always `false` for validated instances).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for ProtectedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtectedSecret")
            .field("len", &self.bytes.len())
            .field("value", &"<REDACTED>")
            .finish()
    }
}

impl fmt::Display for ProtectedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<REDACTED>")
    }
}

/// Credential binding for a remote SQL or Redis endpoint.
///
/// Remote (non-loopback) endpoints must bind credentials via an opaque [`SecretHandleId`]
/// or an in-memory [`ProtectedSecret`] associated with a [`SecretHandleId`].
#[derive(Clone, PartialEq, Eq)]
pub enum CredentialBinding {
    /// Opaque host-brokered secret handle resolved by the transport connector at dial time.
    SecretHandle {
        /// Opaque identifier registered with the host secret vault / broker.
        handle: SecretHandleId,
        /// Optional non-secret database or ACL username.
        username: Option<String>,
    },
    /// Handle-tagged in-memory zeroized secret supplied directly to an authenticated driver.
    Protected {
        /// Opaque handle identifying the logical credential slot for audit logs.
        handle: SecretHandleId,
        /// Optional non-secret database or ACL username.
        username: Option<String>,
        /// Zeroized secret payload (redacted in `Debug` and `Display`).
        secret: ProtectedSecret,
    },
    /// Explicit unauthenticated mode allowed exclusively for loopback endpoints.
    LoopbackUnauthenticated,
}

impl CredentialBinding {
    /// Create a brokered opaque [`SecretHandleId`] credential binding.
    pub fn from_handle(
        handle: SecretHandleId,
        username: Option<String>,
    ) -> Result<Self, RemoteStorageError> {
        validate_optional_username(username.as_deref())?;
        Ok(Self::SecretHandle { handle, username })
    }

    /// Create a handle-tagged [`ProtectedSecret`] credential binding.
    pub fn from_protected(
        handle: SecretHandleId,
        username: Option<String>,
        secret: ProtectedSecret,
    ) -> Result<Self, RemoteStorageError> {
        validate_optional_username(username.as_deref())?;
        Ok(Self::Protected {
            handle,
            username,
            secret,
        })
    }

    /// Return the bound [`SecretHandleId`], if authenticated.
    pub const fn secret_handle(&self) -> Option<&SecretHandleId> {
        match self {
            Self::SecretHandle { handle, .. } | Self::Protected { handle, .. } => Some(handle),
            Self::LoopbackUnauthenticated => None,
        }
    }

    /// Return the optional non-secret username, if configured.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::SecretHandle { username, .. } | Self::Protected { username, .. } => {
                username.as_deref()
            }
            Self::LoopbackUnauthenticated => None,
        }
    }

    /// Return the in-memory [`ProtectedSecret`], if this binding carries one directly.
    pub const fn protected_secret(&self) -> Option<&ProtectedSecret> {
        match self {
            Self::Protected { secret, .. } => Some(secret),
            Self::SecretHandle { .. } | Self::LoopbackUnauthenticated => None,
        }
    }

    /// Validate that the binding satisfies authentication requirements for `is_loopback`.
    pub fn validate_for_endpoint(&self, is_loopback: bool) -> Result<(), RemoteStorageError> {
        match self {
            Self::SecretHandle { username, .. } => {
                validate_optional_username(username.as_deref())?;
                Ok(())
            }
            Self::Protected {
                username, secret, ..
            } => {
                validate_optional_username(username.as_deref())?;
                if secret.is_empty() {
                    return Err(RemoteStorageError::InvalidCredential {
                        field: "secret",
                        reason: "protected secret must not be empty".to_owned(),
                    });
                }
                Ok(())
            }
            Self::LoopbackUnauthenticated => {
                if !is_loopback {
                    return Err(RemoteStorageError::InvalidCredential {
                        field: "credentials",
                        reason: "non-loopback endpoints require a SecretHandleId or ProtectedSecret binding".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for CredentialBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretHandle { handle, username } => formatter
                .debug_struct("CredentialBinding::SecretHandle")
                .field("handle", handle)
                .field("username", username)
                .finish(),
            Self::Protected {
                handle,
                username,
                secret,
            } => formatter
                .debug_struct("CredentialBinding::Protected")
                .field("handle", handle)
                .field("username", username)
                .field("secret", secret)
                .finish(),
            Self::LoopbackUnauthenticated => {
                formatter.write_str("CredentialBinding::LoopbackUnauthenticated")
            }
        }
    }
}

fn validate_optional_username(username: Option<&str>) -> Result<(), RemoteStorageError> {
    let Some(name) = username else {
        return Ok(());
    };
    if name.is_empty() {
        return Err(RemoteStorageError::InvalidCredential {
            field: "username",
            reason: "username must not be empty when specified".to_owned(),
        });
    }
    if name.len() > MAX_USERNAME_BYTES {
        return Err(RemoteStorageError::PayloadLimitExceeded {
            label: "username",
            limit: MAX_USERNAME_BYTES,
            actual: name.len(),
        });
    }
    if name.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(RemoteStorageError::InvalidCredential {
            field: "username",
            reason: "username must not contain NUL or ASCII control characters".to_owned(),
        });
    }
    Ok(())
}
