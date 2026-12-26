//! Remote storage endpoint parsing, TLS enforcement, credential-in-URL rejection, and SSRF
//! hostname/IP validation.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::error::RemoteStorageError;

/// Maximum permitted raw endpoint URL length in bytes.
pub const MAX_ENDPOINT_URL_BYTES: usize = 2_048;

/// Maximum DNS hostname length per RFC 1035.
const MAX_DNS_HOSTNAME_BYTES: usize = 253;

/// Maximum DNS label length per RFC 1035.
const MAX_DNS_LABEL_BYTES: usize = 63;

/// Query parameter keys that indicate plaintext credential leakage in a URL.
const FORBIDDEN_CREDENTIAL_QUERY_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pass",
    "pwd",
    "passphrase",
    "secret",
    "secret_key",
    "client_secret",
    "private_key",
    "token",
    "access_token",
    "auth_token",
    "auth",
    "apikey",
    "api_key",
    "access_key",
    "credential",
    "credentials",
    "sslkey",
    "sslkeypass",
    "sslpassword",
];

/// Query parameter keys that configure TLS or certificate verification inside connection URLs.
const TLS_MODE_QUERY_KEYS: &[&str] = &[
    "sslmode",
    "ssl-mode",
    "ssl_mode",
    "tls",
    "ssl",
    "ssl_verify",
    "sslverify",
    "insecure",
    "verify",
    "verify_ca",
    "verify_full",
    "trust_server_certificate",
    "trustservercertificate",
];

/// Cloud metadata hostnames always rejected regardless of private-network policy.
const FORBIDDEN_METADATA_HOSTS: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.aws.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Non-public DNS suffixes rejected unless `allow_private_network` is explicitly opted in.
const INTERNAL_HOST_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".localdomain",
    ".arpa",
    ".lan",
    ".corp",
    ".intranet",
];

/// Supported remote storage backend kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteBackendKind {
    /// PostgreSQL wire/SQL dialect.
    Postgres,
    /// MySQL / MariaDB wire/SQL dialect.
    MySql,
    /// Redis protocol with atomic Lua CAS scripts.
    Redis,
}

impl RemoteBackendKind {
    /// Canonical lowercase backend identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::MySql => "mysql",
            Self::Redis => "redis",
        }
    }

    /// Default TCP port for this backend kind.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::MySql => 3306,
            Self::Redis => 6379,
        }
    }
}

/// Transport TLS enforcement policy for remote storage endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Plaintext transport — permitted ONLY when the endpoint resolves strictly to loopback.
    DisableLoopbackOnly,
    /// Encrypted TLS connection required (certificate chain verified).
    Require,
    /// Encrypted TLS connection with strict certificate chain + hostname/SAN verification.
    VerifyFull,
}

impl TlsMode {
    /// Canonical snake-case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisableLoopbackOnly => "disable_loopback_only",
            Self::Require => "require",
            Self::VerifyFull => "verify_full",
        }
    }

    /// Returns `true` when this mode mandates TLS (`Require` or `VerifyFull`).
    pub const fn enforces_tls(self) -> bool {
        matches!(self, Self::Require | Self::VerifyFull)
    }
}

/// Network SSRF policy governing loopback and RFC 1918 private network reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSecurityPolicy {
    /// Whether loopback destinations (`127.0.0.0/8`, `::1`, `localhost`) are permitted.
    pub allow_loopback: bool,
    /// Whether RFC 1918 / ULA / CGNAT private network destinations are permitted.
    ///
    /// Defaults to `false` (fail closed against SSRF). Even when `true`, link-local,
    /// cloud-metadata, unspecified, broadcast, and multicast addresses remain unconditionally
    /// rejected, and TLS `Require`/`VerifyFull` remains mandatory.
    pub allow_private_network: bool,
}

impl Default for EndpointSecurityPolicy {
    fn default() -> Self {
        Self {
            allow_loopback: true,
            allow_private_network: false,
        }
    }
}

/// Validated, credential-free remote storage endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct RemoteEndpoint {
    backend_kind: RemoteBackendKind,
    scheme: String,
    host: String,
    port: u16,
    database: Option<String>,
    is_loopback: bool,
    tls_mode: TlsMode,
}

impl RemoteEndpoint {
    /// Parse and validate a remote storage endpoint URL under `tls_mode` and `policy`.
    ///
    /// Enforces:
    /// - valid scheme matching `expected_backend`,
    /// - zero plaintext credentials in URL userinfo or query parameters,
    /// - strict hostname syntax and SSRF IP/metadata blocking,
    /// - mandatory TLS (`Require` or `VerifyFull`, plus `rediss://` for remote Redis) on every
    ///   non-loopback endpoint.
    pub fn parse(
        raw_url: &str,
        expected_backend: RemoteBackendKind,
        tls_mode: TlsMode,
        policy: EndpointSecurityPolicy,
    ) -> Result<Self, RemoteStorageError> {
        if raw_url.is_empty() {
            return Err(RemoteStorageError::InvalidUrl {
                reason: "endpoint URL must not be empty".to_owned(),
            });
        }
        if raw_url.len() > MAX_ENDPOINT_URL_BYTES {
            return Err(RemoteStorageError::PayloadLimitExceeded {
                label: "endpoint_url",
                limit: MAX_ENDPOINT_URL_BYTES,
                actual: raw_url.len(),
            });
        }
        if raw_url
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7F || byte.is_ascii_whitespace())
        {
            return Err(RemoteStorageError::InvalidUrl {
                reason: "endpoint URL must not contain whitespace or control characters".to_owned(),
            });
        }

        let parsed = Url::parse(raw_url).map_err(|error| RemoteStorageError::InvalidUrl {
            reason: format!("URL parse failed: {error}"),
        })?;

        let scheme = parsed.scheme().to_ascii_lowercase();
        validate_scheme_matches_backend(&scheme, expected_backend)?;

        // Reject plaintext credentials embedded in URL userinfo.
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(RemoteStorageError::PlaintextCredentialInUrl { field: "userinfo" });
        }

        // Reject URL fragments.
        if parsed.fragment().is_some() {
            return Err(RemoteStorageError::InvalidUrl {
                reason: "URL fragments are forbidden in remote storage endpoints".to_owned(),
            });
        }

        // Reject credential-bearing query parameters and enforce a strict TLS query-param allowlist.
        for (raw_key, raw_value) in parsed.query_pairs() {
            let key = raw_key.to_ascii_lowercase();
            if is_forbidden_credential_query_key(&key) {
                return Err(RemoteStorageError::PlaintextCredentialInUrl {
                    field: "query_param",
                });
            }
            if TLS_MODE_QUERY_KEYS.contains(&key.as_str()) {
                validate_tls_query_param(
                    &key,
                    &raw_value,
                    tls_mode,
                    parsed.host_str().unwrap_or("<missing>"),
                )?;
            }
        }

        let parsed_host = parsed
            .host()
            .ok_or_else(|| RemoteStorageError::InvalidUrl {
                reason: "endpoint URL must include an explicit host".to_owned(),
            })?;

        let (canonical_host, is_loopback) = validate_parsed_host(&parsed_host, policy)?;

        // Explicit port 0 is invalid; otherwise default by backend kind.
        if parsed.port() == Some(0) {
            return Err(RemoteStorageError::InvalidUrl {
                reason: "port 0 is forbidden".to_owned(),
            });
        }
        let port = parsed
            .port()
            .unwrap_or_else(|| expected_backend.default_port());

        // Enforce TLS for all non-loopback endpoints.
        if !is_loopback {
            if !tls_mode.enforces_tls() {
                return Err(RemoteStorageError::InsecureTransport {
                    host: canonical_host,
                    reason: format!(
                        "non-loopback endpoint requires TlsMode::Require or TlsMode::VerifyFull, got `{}`",
                        tls_mode.as_str()
                    ),
                });
            }
            if expected_backend == RemoteBackendKind::Redis && scheme != "rediss" {
                return Err(RemoteStorageError::InsecureTransport {
                    host: canonical_host,
                    reason: "non-loopback Redis endpoint must use the `rediss://` TLS scheme"
                        .to_owned(),
                });
            }
        } else if expected_backend == RemoteBackendKind::Redis
            && tls_mode.enforces_tls()
            && scheme != "rediss"
        {
            return Err(RemoteStorageError::InsecureTransport {
                host: canonical_host,
                reason: "Redis endpoint configured with TLS requires the `rediss://` scheme"
                    .to_owned(),
            });
        }

        let database = parse_database_path(parsed.path())?;

        Ok(Self {
            backend_kind: expected_backend,
            scheme,
            host: canonical_host,
            port,
            database,
            is_loopback,
            tls_mode,
        })
    }

    /// Backend kind validated for this endpoint.
    pub const fn backend_kind(&self) -> RemoteBackendKind {
        self.backend_kind
    }

    /// Validated lowercase URL scheme.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Validated canonical hostname or IP literal.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Validated destination TCP port.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Optional database name or Redis DB index path segment.
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    /// Whether this endpoint targets loopback (`127.0.0.0/8`, `::1`, or `localhost`).
    pub const fn is_loopback(&self) -> bool {
        self.is_loopback
    }

    /// Validated TLS enforcement mode.
    pub const fn tls_mode(&self) -> TlsMode {
        self.tls_mode
    }

    /// Sanitized `scheme://host:port[/database]` display string safe for logs (zero credentials,
    /// zero query parameters).
    pub fn sanitized_uri(&self) -> String {
        let host_part = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match &self.database {
            Some(db_name) => format!("{}://{host_part}:{}/{db_name}", self.scheme, self.port),
            None => format!("{}://{host_part}:{}", self.scheme, self.port),
        }
    }
}

impl fmt::Debug for RemoteEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RemoteEndpoint")
            .field("backend_kind", &self.backend_kind)
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("is_loopback", &self.is_loopback)
            .field("tls_mode", &self.tls_mode)
            .finish()
    }
}

impl fmt::Display for RemoteEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.sanitized_uri())
    }
}

/// Validate a post-DNS-resolution IP address against SSRF & DNS-rebinding rules before dialing.
///
/// When `expect_loopback` is `false` (i.e. a non-loopback hostname was configured), resolving to
/// a loopback IP is rejected fail-closed to defeat DNS-rebinding attacks against local services.
pub fn validate_resolved_ip(
    address: IpAddr,
    policy: EndpointSecurityPolicy,
    expect_loopback: bool,
) -> Result<bool, RemoteStorageError> {
    let host_label = address.to_string();
    match address {
        IpAddr::V4(v4) => validate_ipv4(v4, &host_label, policy, Some(expect_loopback)),
        IpAddr::V6(v6) => validate_ipv6(v6, &host_label, policy, Some(expect_loopback)),
    }
}

fn validate_scheme_matches_backend(
    scheme: &str,
    backend: RemoteBackendKind,
) -> Result<(), RemoteStorageError> {
    let valid = match backend {
        RemoteBackendKind::Postgres => matches!(scheme, "postgres" | "postgresql"),
        RemoteBackendKind::MySql => matches!(scheme, "mysql" | "mysqls"),
        RemoteBackendKind::Redis => matches!(scheme, "redis" | "rediss"),
    };
    if !valid {
        return Err(RemoteStorageError::InvalidUrl {
            reason: format!(
                "URL scheme `{scheme}` is not valid for `{}` backend",
                backend.as_str()
            ),
        });
    }
    Ok(())
}

fn parse_database_path(path: &str) -> Result<Option<String>, RemoteStorageError> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains('/') || trimmed.contains("..") {
        return Err(RemoteStorageError::InvalidUrl {
            reason: "endpoint database path must be a single path segment without `/` or `..`"
                .to_owned(),
        });
    }
    if trimmed.len() > 128 {
        return Err(RemoteStorageError::PayloadLimitExceeded {
            label: "database_name",
            limit: 128,
            actual: trimmed.len(),
        });
    }
    if trimmed
        .bytes()
        .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')))
    {
        return Err(RemoteStorageError::InvalidUrl {
            reason: "endpoint database path contains unsupported characters".to_owned(),
        });
    }
    Ok(Some(trimmed.to_owned()))
}

fn validate_parsed_host(
    host: &Host<&str>,
    policy: EndpointSecurityPolicy,
) -> Result<(String, bool), RemoteStorageError> {
    match host {
        Host::Ipv4(v4) => {
            let label = v4.to_string();
            let is_loopback = validate_ipv4(*v4, &label, policy, None)?;
            Ok((label, is_loopback))
        }
        Host::Ipv6(v6) => {
            let label = v6.to_string();
            let is_loopback = validate_ipv6(*v6, &label, policy, None)?;
            Ok((label, is_loopback))
        }
        Host::Domain(domain) => validate_domain_host(domain, policy),
    }
}

fn validate_domain_host(
    domain: &str,
    policy: EndpointSecurityPolicy,
) -> Result<(String, bool), RemoteStorageError> {
    let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty() {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: domain.to_owned(),
            reason: "hostname must not be empty".to_owned(),
        });
    }
    if lowered.len() > MAX_DNS_HOSTNAME_BYTES {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: domain.to_owned(),
            reason: format!(
                "hostname length {} exceeds RFC 1035 max {MAX_DNS_HOSTNAME_BYTES}",
                lowered.len()
            ),
        });
    }

    // For non-special URL schemes (`postgres://`, `mysql://`, `redis://`), WHATWG URL parsers
    // return IPv4 literals as `Host::Domain`. Parse canonical dotted-quad IPv4 literals explicitly
    // and enforce full IPv4 SSRF checks.
    if let Ok(v4) = lowered.parse::<Ipv4Addr>() {
        let label = v4.to_string();
        let is_loopback = validate_ipv4(v4, &label, policy, None)?;
        return Ok((label, is_loopback));
    }

    if lowered.starts_with('-') || lowered.contains('%') {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: domain.to_owned(),
            reason: "hostname starts with `-` or contains percent-encoding".to_owned(),
        });
    }
    let mut last_label = "";
    let mut all_numeric_ipv4_like = true;
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: domain.to_owned(),
                reason: "hostname contains an empty or overlong DNS label".to_owned(),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: domain.to_owned(),
                reason: "DNS labels must not start or end with `-`".to_owned(),
            });
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: domain.to_owned(),
                reason: "DNS labels may contain only ASCII letters, digits, and `-`".to_owned(),
            });
        }
        if !is_numeric_ipv4_part(label) {
            all_numeric_ipv4_like = false;
        }
        last_label = label;
    }

    // Reject decimal, hex, octal, or shorthand numeric IPv4 hostnames (e.g. `2852039166`,
    // `0x7f000001`, `0177.0.0.1`, `127.1`) that OS resolvers may interpret as IPv4 addresses.
    if all_numeric_ipv4_like || last_label.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: lowered,
            reason: "numeric or obfuscated IPv4 host notation is forbidden".to_owned(),
        });
    }

    if FORBIDDEN_METADATA_HOSTS.contains(&lowered.as_str())
        || lowered.starts_with("metadata.")
        || lowered.ends_with(".metadata.google.internal")
        || lowered.ends_with(".metadata.goog")
        || lowered.ends_with(".metadata.azure.internal")
        || lowered.ends_with(".metadata.aws.internal")
    {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: lowered,
            reason: "cloud metadata hostnames are unconditionally forbidden".to_owned(),
        });
    }

    let is_loopback = lowered == "localhost" || lowered.ends_with(".localhost");
    if is_loopback {
        if !policy.allow_loopback {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: lowered,
                reason: "loopback endpoints are disabled by security policy".to_owned(),
            });
        }
        return Ok((lowered, true));
    }

    if !policy.allow_private_network {
        if !lowered.contains('.') {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: lowered,
                reason:
                    "single-label internal hostnames require explicit allow_private_network opt-in"
                        .to_owned(),
            });
        }
        if INTERNAL_HOST_SUFFIXES
            .iter()
            .any(|suffix| lowered.ends_with(suffix))
        {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: lowered,
                reason: "internal/local DNS suffixes require explicit allow_private_network opt-in"
                    .to_owned(),
            });
        }
    }

    Ok((lowered, false))
}

fn is_forbidden_credential_query_key(key: &str) -> bool {
    FORBIDDEN_CREDENTIAL_QUERY_KEYS.contains(&key)
        || key.contains("password")
        || key.contains("passphrase")
        || key.contains("secret")
        || key.contains("token")
}

fn validate_tls_query_param(
    key: &str,
    raw_value: &str,
    tls_mode: TlsMode,
    host: &str,
) -> Result<(), RemoteStorageError> {
    if !tls_mode.enforces_tls() {
        return Ok(());
    }
    let value = raw_value.to_ascii_lowercase();
    let permitted = match key {
        "insecure" | "trust_server_certificate" | "trustservercertificate" => {
            matches!(value.as_str(), "false" | "0" | "no" | "off")
        }
        "ssl_verify" | "sslverify" | "verify" | "verify_ca" | "verify_full" => {
            matches!(value.as_str(), "true" | "1" | "yes" | "on")
        }
        "ssl" => match tls_mode {
            TlsMode::DisableLoopbackOnly => true,
            TlsMode::Require => matches!(
                value.as_str(),
                "true"
                    | "1"
                    | "yes"
                    | "on"
                    | "require"
                    | "required"
                    | "verify-ca"
                    | "verify_ca"
                    | "verify-full"
                    | "verify_full"
                    | "verify-identity"
                    | "verify_identity"
            ),
            TlsMode::VerifyFull => matches!(
                value.as_str(),
                "true"
                    | "1"
                    | "yes"
                    | "on"
                    | "verify-full"
                    | "verify_full"
                    | "verify-identity"
                    | "verify_identity"
            ),
        },
        _ => match tls_mode {
            TlsMode::DisableLoopbackOnly => true,
            TlsMode::Require => matches!(
                value.as_str(),
                "require"
                    | "required"
                    | "verify-ca"
                    | "verify_ca"
                    | "verify-full"
                    | "verify_full"
                    | "verify-identity"
                    | "verify_identity"
                    | "true"
                    | "1"
            ),
            TlsMode::VerifyFull => matches!(
                value.as_str(),
                "verify-full" | "verify_full" | "verify-identity" | "verify_identity"
            ),
        },
    };
    if !permitted {
        return Err(RemoteStorageError::InsecureTransport {
            host: host.to_owned(),
            reason: format!(
                "query parameter `{key}` is not permitted under TLS mode `{}`",
                tls_mode.as_str()
            ),
        });
    }
    Ok(())
}

fn is_numeric_ipv4_part(label: &str) -> bool {
    if label.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    if let Some(hex_body) = label.strip_prefix("0x") {
        return !hex_body.is_empty() && hex_body.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    false
}

fn validate_ipv4(
    v4: Ipv4Addr,
    host_label: &str,
    policy: EndpointSecurityPolicy,
    expected_loopback: Option<bool>,
) -> Result<bool, RemoteStorageError> {
    let octets = v4.octets();
    let is_unspecified = octets[0] == 0;
    let is_link_local = v4.is_link_local();
    let is_multicast = v4.is_multicast();
    let is_broadcast = v4.is_broadcast();
    let is_documentation = v4.is_documentation();
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_6to4_relay_anycast = octets[0] == 192 && octets[1] == 88 && octets[2] == 99;
    let is_reserved = octets[0] >= 240;
    let is_benchmark = octets[0] == 198 && matches!(octets[1], 18 | 19);
    let is_alibaba_metadata = v4 == Ipv4Addr::new(100, 100, 100, 200);

    if is_unspecified
        || is_link_local
        || is_multicast
        || is_broadcast
        || is_documentation
        || is_ietf_protocol
        || is_6to4_relay_anycast
        || is_reserved
        || is_benchmark
        || is_alibaba_metadata
    {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: host_label.to_owned(),
            reason: "address lies in a forbidden unspecified, link-local, metadata, multicast, or reserved range".to_owned(),
        });
    }

    if v4.is_loopback() {
        if !policy.allow_loopback {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: host_label.to_owned(),
                reason: "loopback IP addresses are disabled by security policy".to_owned(),
            });
        }
        if expected_loopback == Some(false) {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: host_label.to_owned(),
                reason: "non-loopback hostname resolved to a loopback IP (DNS rebinding blocked)"
                    .to_owned(),
            });
        }
        return Ok(true);
    }

    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    if (v4.is_private() || is_cgnat) && !policy.allow_private_network {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: host_label.to_owned(),
            reason: "private/CGNAT IP ranges require explicit allow_private_network opt-in"
                .to_owned(),
        });
    }

    Ok(false)
}

fn validate_ipv6(
    v6: Ipv6Addr,
    host_label: &str,
    policy: EndpointSecurityPolicy,
    expected_loopback: Option<bool>,
) -> Result<bool, RemoteStorageError> {
    // Only literal `::1` and dual-stack IPv4-mapped `::ffff:127.0.0.0/104` may be treated as
    // loopback. All other transition addresses pass `Some(false)` so transition-embedded loopback
    // addresses can never spoof `is_loopback = true` to bypass TLS or authentication.
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return validate_ipv4(mapped_v4, host_label, policy, expected_loopback);
    }

    let segments = v6.segments();

    // RFC 8215 local-use NAT64 (`64:ff9b:1::/48`) is unconditionally forbidden.
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001 {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: host_label.to_owned(),
            reason: "local-use NAT64 (64:ff9b:1::/48) addresses are forbidden".to_owned(),
        });
    }

    // Unwrap NAT64 well-known (64:ff9b::/96), SIIT (::ffff:0:0:0/96), 6to4 (2002::/16),
    // Teredo (2001::/32), and deprecated IPv4-compatible (::/96 other than :: and ::1)
    // with `expected_loopback = Some(false)` so embedded loopback is always rejected.
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let embedded = ipv4_from_two_segments(segments[6], segments[7]);
        return validate_ipv4(embedded, host_label, policy, Some(false));
    }
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0xffff
        && segments[5] == 0
    {
        let embedded = ipv4_from_two_segments(segments[6], segments[7]);
        return validate_ipv4(embedded, host_label, policy, Some(false));
    }
    if segments[0] == 0x2002 {
        let embedded = ipv4_from_two_segments(segments[1], segments[2]);
        return validate_ipv4(embedded, host_label, policy, Some(false));
    }
    if segments[0] == 0x2001 && segments[1] == 0x0000 {
        let embedded = ipv4_from_two_segments(!segments[6], !segments[7]);
        return validate_ipv4(embedded, host_label, policy, Some(false));
    }
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
        && !v6.is_unspecified()
        && !v6.is_loopback()
    {
        let embedded = ipv4_from_two_segments(segments[6], segments[7]);
        return validate_ipv4(embedded, host_label, policy, Some(false));
    }

    if v6.is_loopback() {
        if !policy.allow_loopback {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: host_label.to_owned(),
                reason: "loopback IPv6 addresses are disabled by security policy".to_owned(),
            });
        }
        if expected_loopback == Some(false) {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: host_label.to_owned(),
                reason: "non-loopback hostname resolved to ::1 (DNS rebinding blocked)".to_owned(),
            });
        }
        return Ok(true);
    }

    let is_ec2_metadata = segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
    if is_ec2_metadata {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: host_label.to_owned(),
            reason: "cloud metadata IPv6 addresses are unconditionally forbidden".to_owned(),
        });
    }

    let is_ula = (segments[0] & 0xfe00) == 0xfc00;
    if is_ula {
        if !policy.allow_private_network {
            return Err(RemoteStorageError::SsrfHostRejected {
                host: host_label.to_owned(),
                reason: "IPv6 unique-local ranges require explicit allow_private_network opt-in"
                    .to_owned(),
            });
        }
        return Ok(false);
    }

    // Fail closed on all non-global prefixes outside 2000::/3 (including ::, ff00::/8, fe80::/10,
    // fec0::/10, 0100::/64, 0200::/7, 1000::/4, 4000::/2, fe00::/9, etc.) and special-purpose
    // ranges inside 2000::/3.
    let is_global_unicast = (segments[0] & 0xe000) == 0x2000;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
    let is_benchmark = segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0;
    let is_orchid = segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0010;
    let is_orchid2 = segments[0] == 0x2001 && (segments[1] & 0xfff0) == 0x0020;

    if !is_global_unicast || is_documentation || is_benchmark || is_orchid || is_orchid2 {
        return Err(RemoteStorageError::SsrfHostRejected {
            host: host_label.to_owned(),
            reason: "IPv6 address lies outside permitted global unicast ranges".to_owned(),
        });
    }

    Ok(false)
}

fn ipv4_from_two_segments(high: u16, low: u16) -> Ipv4Addr {
    let [b0, b1] = high.to_be_bytes();
    let [b2, b3] = low.to_be_bytes();
    Ipv4Addr::new(b0, b1, b2, b3)
}
