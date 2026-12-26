//! Trusted configuration source enforcement for `PrivilegedService` remote storage.
//!
//! Per RFC-0001 `R14`, remote storage backends are classified as
//! [`oms_contracts::TrustClass::PrivilegedService`] and may ONLY be configured via trusted
//! local user/system configuration or explicit operator overrides — NEVER from project-level
//! configuration files (such as `.oms/config.toml`).

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::RemoteStorageError;

/// Provenance of a [`crate::RemoteStorageConfig`] document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigSource {
    /// Trusted local per-user config file beneath an OMS directory in `oms_platform_user::config_home()`.
    UserLocalFile {
        /// Absolute path to the user-owned configuration file.
        path: PathBuf,
    },
    /// Trusted system-level config file managed by the host administrator.
    SystemTrustedFile {
        /// Absolute path to the system-managed configuration file.
        path: PathBuf,
    },
    /// Explicit operator CLI or trusted host-process configuration override.
    OperatorOverride,
    /// Project/repository-scoped configuration (e.g. `.oms/config.toml`).
    ///
    /// Always rejected fail-closed for `PrivilegedService` remote storage.
    ProjectConfig {
        /// Path of the untrusted project configuration file.
        path: PathBuf,
    },
}

impl ConfigSource {
    /// Return the list of trusted local per-user OMS configuration root directories resolved
    /// via `oms-platform-user`.
    pub fn trusted_user_config_roots() -> Vec<PathBuf> {
        let Some(base_dir) = oms_platform_user::config_home() else {
            return Vec::new();
        };
        oms_platform_user::oms_dir_names()
            .map(|dir_name| base_dir.join(dir_name))
            .collect()
    }

    /// Enforce RFC-0001 `R14` trust boundaries using the host user's trusted OMS config roots.
    pub fn validate_privileged_storage(&self) -> Result<(), RemoteStorageError> {
        let trusted_roots = Self::trusted_user_config_roots();
        self.validate_against_trusted_roots(&trusted_roots)
    }

    /// Enforce RFC-0001 `R14` trust boundaries against an explicit list of trusted user config
    /// root directories (enabling deterministic offline testing without mutating environment state).
    pub fn validate_against_trusted_roots(
        &self,
        trusted_user_roots: &[PathBuf],
    ) -> Result<(), RemoteStorageError> {
        match self {
            Self::ProjectConfig { path } => Err(RemoteStorageError::ProjectConfigForbidden {
                config_source: path.display().to_string(),
            }),
            Self::OperatorOverride => Ok(()),
            Self::UserLocalFile { path } => validate_user_local_path(path, trusted_user_roots),
            Self::SystemTrustedFile { path } => validate_system_trusted_path(path),
        }
    }
}

fn validate_user_local_path(
    path: &Path,
    trusted_user_roots: &[PathBuf],
) -> Result<(), RemoteStorageError> {
    check_lexical_config_path(path)?;
    if trusted_user_roots.is_empty() {
        return Err(RemoteStorageError::UntrustedConfigPath {
            path: path.display().to_string(),
            reason: "no trusted user config root directory is available".to_owned(),
        });
    }

    let resolved_path = resolve_existing_prefix(path)?;
    check_no_project_config_segment(&resolved_path)?;

    let mut resolved_roots = Vec::with_capacity(trusted_user_roots.len());
    for root in trusted_user_roots {
        if root.as_os_str().is_empty()
            || !root.is_absolute()
            || root
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(RemoteStorageError::UntrustedConfigPath {
                path: root.display().to_string(),
                reason: "trusted user config root must be a normalized absolute path".to_owned(),
            });
        }
        let resolved_root = resolve_existing_prefix(root)?;
        check_no_project_config_segment(&resolved_root)?;
        resolved_roots.push(resolved_root);
    }

    let in_trusted_root = resolved_roots.iter().any(|resolved_root| {
        resolved_path.starts_with(resolved_root) && resolved_path != *resolved_root
    });

    if !in_trusted_root {
        return Err(RemoteStorageError::UntrustedConfigPath {
            path: path.display().to_string(),
            reason: "user config path is outside trusted OMS user config directories".to_owned(),
        });
    }

    Ok(())
}

fn validate_system_trusted_path(path: &Path) -> Result<(), RemoteStorageError> {
    check_lexical_config_path(path)?;
    let resolved_path = resolve_existing_prefix(path)?;
    check_no_project_config_segment(&resolved_path)?;
    Ok(())
}

fn check_lexical_config_path(path: &Path) -> Result<(), RemoteStorageError> {
    let display = path.display().to_string();
    if display.is_empty() {
        return Err(RemoteStorageError::UntrustedConfigPath {
            path: display,
            reason: "configuration path must not be empty".to_owned(),
        });
    }
    if display.bytes().any(|byte| byte == 0) {
        return Err(RemoteStorageError::UntrustedConfigPath {
            path: display,
            reason: "configuration path must not contain NUL bytes".to_owned(),
        });
    }
    if !path.is_absolute() {
        return Err(RemoteStorageError::UntrustedConfigPath {
            path: display,
            reason: "privileged storage config path must be absolute".to_owned(),
        });
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(RemoteStorageError::UntrustedConfigPath {
                path: display,
                reason: "parent directory traversal (`..`) is forbidden in config paths".to_owned(),
            });
        }
    }
    check_no_project_config_segment(path)?;
    Ok(())
}

fn check_no_project_config_segment(path: &Path) -> Result<(), RemoteStorageError> {
    for component in path.components() {
        if let Component::Normal(segment) = component {
            let text = segment.to_string_lossy();
            if text.eq_ignore_ascii_case(".oms") {
                return Err(RemoteStorageError::ProjectConfigForbidden {
                    config_source: path.display().to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Resolve symlinks on the longest existing ancestor of `path` using `std::fs::symlink_metadata`
/// and `oms_platform_user::canonicalize` so both live symlinks escaping a trusted root and
/// dangling symlinks (whose targets do not yet exist) fail closed.
fn resolve_existing_prefix(path: &Path) -> Result<PathBuf, RemoteStorageError> {
    let mut current = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();

    loop {
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                let mut canonical = oms_platform_user::canonicalize(&current).map_err(|error| {
                    let reason = if metadata.file_type().is_symlink() {
                        format!(
                            "dangling or unresolvable symlink in config path is forbidden: {error}"
                        )
                    } else {
                        format!("failed to canonicalize config path: {error}")
                    };
                    RemoteStorageError::UntrustedConfigPath {
                        path: path.display().to_string(),
                        reason,
                    }
                })?;
                for segment in tail.into_iter().rev() {
                    canonical.push(segment);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = current.file_name() else {
                    return Ok(oms_platform_user::shell_path(path));
                };
                tail.push(name.to_os_string());
                if !current.pop() {
                    return Ok(oms_platform_user::shell_path(path));
                }
            }
            Err(error) => {
                return Err(RemoteStorageError::UntrustedConfigPath {
                    path: path.display().to_string(),
                    reason: format!("failed to inspect config path metadata: {error}"),
                });
            }
        }
    }
}
