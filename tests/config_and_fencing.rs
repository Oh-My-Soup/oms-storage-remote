//! Integration tests for `RemoteStorageConfig` (`PrivilegedService` provenance, TLS, SSRF,
//! zeroized `ProtectedSecret`), `oms-module.toml`, `StorageLimits`, and verified `oms-kernel`
//! fencing evaluation. Runs under all Cargo feature subsets including `--no-default-features`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use oms_contracts::{
    ContractError, ContractSlot, EngineId, LeaseEpoch, ModuleManifest, ModuleTransport,
    SecretHandleId, SessionId, StorageFence, TrustClass,
};
use oms_sdk::SdkError;
use oms_storage_remote::{
    BackendNamespace, ConfigSource, CredentialBinding, EndpointSecurityPolicy,
    HARD_MAX_PAYLOAD_BYTES, MAX_OPERATION_TIMEOUT_MS, ObservedSessionFence, ProtectedSecret,
    REMOTE_STORAGE_TRUST_CLASS, RemoteBackendKind, RemoteEndpoint, RemoteMoveState,
    RemoteStorageConfig, RemoteStorageConfigSpec, RemoteStorageError, StorageLimits, TlsMode,
    evaluate_fenced_cas, evaluate_lease_only_fence, validate_redis_key_prefix,
    validate_resolved_ip, validate_sql_table_prefix,
};
use zeroize::Zeroize;

fn sample_secret_handle() -> SecretHandleId {
    SecretHandleId::new("vault/storage-remote-primary").unwrap()
}

fn base_remote_postgres_spec() -> RemoteStorageConfigSpec {
    RemoteStorageConfigSpec {
        source: ConfigSource::OperatorOverride,
        backend_kind: RemoteBackendKind::Postgres,
        endpoint_url: "postgres://db.example.com:5432/oms_sessions".to_owned(),
        tls_mode: TlsMode::VerifyFull,
        credentials: CredentialBinding::from_handle(
            sample_secret_handle(),
            Some("oms_writer".to_owned()),
        )
        .unwrap(),
        security_policy: EndpointSecurityPolicy::default(),
        namespace: Some(BackendNamespace::SqlTablePrefix("oms_".to_owned())),
        limits: StorageLimits::default(),
    }
}

#[test]
fn module_manifest_declares_privileged_service_storage_slot() {
    let manifest_raw = include_str!("../oms-module.toml");
    let manifest = ModuleManifest::from_toml_str(manifest_raw).unwrap();
    manifest.check_host_compatibility().unwrap();
    assert_eq!(manifest.trust_class, TrustClass::PrivilegedService);
    assert_eq!(manifest.transport, ModuleTransport::ServiceEndpoint);
    let iface = manifest
        .compatible_interface(ContractSlot::Storage)
        .unwrap();
    assert_eq!(iface.slot, ContractSlot::Storage);
    assert_eq!(REMOTE_STORAGE_TRUST_CLASS, TrustClass::PrivilegedService);
}

#[test]
fn project_level_config_source_is_rejected_fail_closed() {
    let mut spec = base_remote_postgres_spec();
    spec.source = ConfigSource::ProjectConfig {
        path: PathBuf::from("/workspace/repo/.oms/config.toml"),
    };

    let err = RemoteStorageConfig::build_with_trusted_roots(spec, &[]).unwrap_err();
    assert!(matches!(
        err,
        RemoteStorageError::ProjectConfigForbidden { .. }
    ));

    let sdk_err: SdkError = err.into();
    assert!(matches!(sdk_err, SdkError::CapabilityDenied(_)));
}

#[test]
fn user_local_config_must_stay_inside_trusted_roots_and_rejects_dot_oms_and_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let trusted_root = temp.path().join("user_config").join("oms");
    let project_dir = temp.path().join("untrusted_repo").join(".oms");
    std::fs::create_dir_all(&trusted_root).unwrap();
    std::fs::create_dir_all(&project_dir).unwrap();

    let good_file = trusted_root.join("storage.toml");
    std::fs::write(&good_file, "# trusted").unwrap();
    let mut ok_spec = base_remote_postgres_spec();
    ok_spec.source = ConfigSource::UserLocalFile {
        path: good_file.clone(),
    };
    let built =
        RemoteStorageConfig::build_with_trusted_roots(ok_spec, std::slice::from_ref(&trusted_root))
            .unwrap();
    assert_eq!(built.trust_class(), TrustClass::PrivilegedService);

    // Outside trusted root is rejected.
    let outside_file = temp.path().join("other").join("storage.toml");
    let mut outside_spec = base_remote_postgres_spec();
    outside_spec.source = ConfigSource::UserLocalFile { path: outside_file };
    let outside_err = RemoteStorageConfig::build_with_trusted_roots(
        outside_spec,
        std::slice::from_ref(&trusted_root),
    )
    .unwrap_err();
    assert!(matches!(
        outside_err,
        RemoteStorageError::UntrustedConfigPath { .. }
    ));

    // Traversal `..` is rejected.
    let mut traversal_spec = base_remote_postgres_spec();
    traversal_spec.source = ConfigSource::UserLocalFile {
        path: trusted_root.join("..").join("storage.toml"),
    };
    let traversal_err = RemoteStorageConfig::build_with_trusted_roots(
        traversal_spec,
        std::slice::from_ref(&trusted_root),
    )
    .unwrap_err();
    assert!(matches!(
        traversal_err,
        RemoteStorageError::UntrustedConfigPath { .. }
    ));

    // Path containing `.oms` segment inside system config is rejected.
    let project_file = project_dir.join("config.toml");
    std::fs::write(&project_file, "# project").unwrap();
    let mut dot_oms_spec = base_remote_postgres_spec();
    dot_oms_spec.source = ConfigSource::SystemTrustedFile {
        path: project_file.clone(),
    };
    let dot_oms_err = RemoteStorageConfig::build_with_trusted_roots(dot_oms_spec, &[]).unwrap_err();
    assert!(matches!(
        dot_oms_err,
        RemoteStorageError::ProjectConfigForbidden { .. }
    ));

    // Symlink inside trusted root escaping into a project directory is rejected fail-closed,
    // and a dangling symlink whose target does not yet exist is also rejected fail-closed.
    #[cfg(unix)]
    {
        let symlink_path = trusted_root.join("linked.toml");
        std::os::unix::fs::symlink(&project_file, &symlink_path).unwrap();
        let mut symlink_spec = base_remote_postgres_spec();
        symlink_spec.source = ConfigSource::UserLocalFile { path: symlink_path };
        let symlink_err = RemoteStorageConfig::build_with_trusted_roots(
            symlink_spec,
            std::slice::from_ref(&trusted_root),
        )
        .unwrap_err();
        assert!(matches!(
            symlink_err,
            RemoteStorageError::ProjectConfigForbidden { .. }
                | RemoteStorageError::UntrustedConfigPath { .. }
        ));

        let dangling_path = trusted_root.join("dangling.toml");
        let nonexistent_target = project_dir.join("future_config.toml");
        std::os::unix::fs::symlink(&nonexistent_target, &dangling_path).unwrap();
        let mut dangling_spec = base_remote_postgres_spec();
        dangling_spec.source = ConfigSource::UserLocalFile {
            path: dangling_path,
        };
        let dangling_err = RemoteStorageConfig::build_with_trusted_roots(
            dangling_spec,
            std::slice::from_ref(&trusted_root),
        )
        .unwrap_err();
        assert!(matches!(
            dangling_err,
            RemoteStorageError::UntrustedConfigPath { .. }
        ));
    }

    // Empty or relative trusted_user_roots MUST fail closed (never act as a wildcard prefix).
    for bad_root in [PathBuf::new(), PathBuf::from("relative/oms")] {
        let mut bad_root_spec = base_remote_postgres_spec();
        bad_root_spec.source = ConfigSource::UserLocalFile {
            path: good_file.clone(),
        };
        let err =
            RemoteStorageConfig::build_with_trusted_roots(bad_root_spec, &[bad_root]).unwrap_err();
        assert!(matches!(
            err,
            RemoteStorageError::UntrustedConfigPath { .. }
        ));
    }
}

#[test]
fn non_loopback_endpoints_mandate_tls_and_reject_downgrade_params() {
    // Plaintext TLS mode rejected for non-loopback PostgreSQL.
    let mut insecure_pg = base_remote_postgres_spec();
    insecure_pg.tls_mode = TlsMode::DisableLoopbackOnly;
    let pg_err = RemoteStorageConfig::build_with_trusted_roots(insecure_pg, &[]).unwrap_err();
    assert!(matches!(
        pg_err,
        RemoteStorageError::InsecureTransport { .. }
    ));

    // TLS downgrade query parameter rejected even when TlsMode::Require or VerifyFull is set.
    let mut downgrade_pg = base_remote_postgres_spec();
    downgrade_pg.tls_mode = TlsMode::Require;
    downgrade_pg.endpoint_url = "postgres://db.example.com:5432/oms?sslmode=disable".to_owned();
    let downgrade_err =
        RemoteStorageConfig::build_with_trusted_roots(downgrade_pg, &[]).unwrap_err();
    assert!(matches!(
        downgrade_err,
        RemoteStorageError::InsecureTransport { .. }
    ));

    let mut verify_full_downgrade = base_remote_postgres_spec();
    verify_full_downgrade.tls_mode = TlsMode::VerifyFull;
    for bad_query in [
        "sslmode=require",
        "sslmode=no",
        "sslmode=off",
        "ssl=false",
        "tls=skip-verify",
        "ssl_verify=false",
        "sslverify=0",
        "verify=off",
        "insecure=true",
        "trust_server_certificate=true",
    ] {
        let mut spec = verify_full_downgrade.clone();
        spec.endpoint_url = format!("postgres://db.example.com:5432/oms?{bad_query}");
        let err = RemoteStorageConfig::build_with_trusted_roots(spec, &[]).unwrap_err();
        assert!(
            matches!(err, RemoteStorageError::InsecureTransport { .. }),
            "expected InsecureTransport for ?{bad_query}, got {err:?}"
        );
        // Error message must not echo raw query values.
        assert!(!err.to_string().contains("skip-verify"));
    }

    // Strict allowlisted TLS query params succeed under VerifyFull.
    let mut allowed_tls_query = base_remote_postgres_spec();
    allowed_tls_query.tls_mode = TlsMode::VerifyFull;
    allowed_tls_query.endpoint_url =
        "postgres://db.example.com:5432/oms?sslmode=verify-full&insecure=false&ssl_verify=true"
            .to_owned();
    assert!(RemoteStorageConfig::build_with_trusted_roots(allowed_tls_query, &[]).is_ok());

    // Non-loopback Redis MUST use rediss:// scheme.
    let mut plain_redis = base_remote_postgres_spec();
    plain_redis.backend_kind = RemoteBackendKind::Redis;
    plain_redis.endpoint_url = "redis://cache.example.com:6379/0".to_owned();
    plain_redis.tls_mode = TlsMode::VerifyFull;
    plain_redis.namespace = Some(BackendNamespace::RedisKeyPrefix("oms:prod:".to_owned()));
    let redis_err = RemoteStorageConfig::build_with_trusted_roots(plain_redis, &[]).unwrap_err();
    assert!(matches!(
        redis_err,
        RemoteStorageError::InsecureTransport { .. }
    ));

    // Non-loopback rediss:// with VerifyFull succeeds.
    let mut secure_redis = base_remote_postgres_spec();
    secure_redis.backend_kind = RemoteBackendKind::Redis;
    secure_redis.endpoint_url = "rediss://cache.example.com:6379/0".to_owned();
    secure_redis.tls_mode = TlsMode::VerifyFull;
    secure_redis.namespace = Some(BackendNamespace::RedisKeyPrefix("oms:prod:".to_owned()));
    let built = RemoteStorageConfig::build_with_trusted_roots(secure_redis, &[]).unwrap();
    assert_eq!(built.endpoint().scheme(), "rediss");
    assert!(!built.endpoint().is_loopback());

    // Loopback endpoint permits DisableLoopbackOnly and LoopbackUnauthenticated.
    let loopback_spec = RemoteStorageConfigSpec {
        source: ConfigSource::OperatorOverride,
        backend_kind: RemoteBackendKind::Postgres,
        endpoint_url: "postgres://127.0.0.1:5432/oms_dev".to_owned(),
        tls_mode: TlsMode::DisableLoopbackOnly,
        credentials: CredentialBinding::LoopbackUnauthenticated,
        security_policy: EndpointSecurityPolicy::default(),
        namespace: None,
        limits: StorageLimits::default(),
    };
    let loopback_cfg = RemoteStorageConfig::build_with_trusted_roots(loopback_spec, &[]).unwrap();
    assert!(loopback_cfg.endpoint().is_loopback());

    // Non-loopback rejects LoopbackUnauthenticated.
    let mut unauth_remote = base_remote_postgres_spec();
    unauth_remote.credentials = CredentialBinding::LoopbackUnauthenticated;
    let unauth_err = RemoteStorageConfig::build_with_trusted_roots(unauth_remote, &[]).unwrap_err();
    assert!(matches!(
        unauth_err,
        RemoteStorageError::InvalidCredential { .. }
    ));
}

#[test]
fn plaintext_credentials_in_url_userinfo_or_query_are_rejected() {
    for url in [
        "postgres://admin:supersecret@db.example.com:5432/oms",
        "postgres://admin@db.example.com:5432/oms",
        "postgres://db.example.com:5432/oms?password=leak",
        "mysql://db.example.com:3306/oms?token=abc123",
        "rediss://:redis-pass@cache.example.com:6379/0",
        "rediss://cache.example.com:6379/0?auth=secret",
        "postgres://db.example.com:5432/oms?access_token=abc",
        "postgres://db.example.com:5432/oms?auth_token=abc",
        "postgres://db.example.com:5432/oms?client_secret=abc",
        "postgres://db.example.com:5432/oms?passphrase=abc",
        "postgres://db.example.com:5432/oms?private_key=abc",
        "postgres://db.example.com:5432/oms?secret_key=abc",
        "postgres://db.example.com:5432/oms?sslkeypass=abc",
    ] {
        let backend = if url.starts_with("mysql") {
            RemoteBackendKind::MySql
        } else if url.starts_with("redis") {
            RemoteBackendKind::Redis
        } else {
            RemoteBackendKind::Postgres
        };
        let err = RemoteEndpoint::parse(
            url,
            backend,
            TlsMode::VerifyFull,
            EndpointSecurityPolicy::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, RemoteStorageError::PlaintextCredentialInUrl { .. }),
            "expected PlaintextCredentialInUrl for {url}, got {err:?}"
        );
    }
}

#[test]
fn protected_secret_and_config_debug_redact_secret_bytes_and_zeroize() {
    let raw_secret = "s3cr3t-db-password-never-log-me";
    let mut secret = ProtectedSecret::from_utf8(raw_secret).unwrap();
    assert_eq!(secret.expose_str().unwrap(), raw_secret);

    let secret_debug = format!("{secret:?}");
    let secret_display = format!("{secret}");
    assert!(!secret_debug.contains(raw_secret));
    assert!(secret_debug.contains("<REDACTED>"));
    assert_eq!(secret_display, "<REDACTED>");

    let binding = CredentialBinding::from_protected(
        sample_secret_handle(),
        Some("oms_user".to_owned()),
        secret.clone(),
    )
    .unwrap();
    assert!(!format!("{binding:?}").contains(raw_secret));

    let mut spec = base_remote_postgres_spec();
    spec.credentials = binding;
    let config = RemoteStorageConfig::build_with_trusted_roots(spec, &[]).unwrap();
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains(raw_secret));
    assert!(config_debug.contains("<REDACTED>"));

    // Verify zeroize scrubs in-memory secret bytes.
    secret.zeroize();
    assert!(secret.is_empty());

    // Empty secret rejected fail-closed.
    let empty_err = ProtectedSecret::new(Vec::new()).unwrap_err();
    assert!(matches!(
        empty_err,
        RemoteStorageError::InvalidCredential { .. }
    ));
}

#[test]
fn ssrf_host_and_resolved_ip_validation_blocks_metadata_private_and_rebinding() {
    let strict_policy = EndpointSecurityPolicy::default();
    let private_opt_in = EndpointSecurityPolicy {
        allow_loopback: true,
        allow_private_network: true,
    };

    for blocked_url in [
        "postgres://169.254.169.254:5432/oms",
        "postgres://metadata:5432/oms",
        "postgres://metadata.custom.internal:5432/oms",
        "postgres://metadata.google.internal:5432/oms",
        "postgres://[fd00:ec2::254]:5432/oms",
        "postgres://100.100.100.200:5432/oms",
        "postgres://192.0.0.1:5432/oms",
        "postgres://192.88.99.1:5432/oms",
        "postgres://0.0.0.0:5432/oms",
        "postgres://[::]:5432/oms",
        "postgres://[0200::1]:5432/oms",
        "postgres://[1000::1]:5432/oms",
        "postgres://[4000::1]:5432/oms",
        "postgres://[fe00::1]:5432/oms",
        "postgres://[fe80::1]:5432/oms",
        "postgres://[::ffff:169.254.169.254]:5432/oms",
        "postgres://[64:ff9b::169.254.169.254]:5432/oms",
        "postgres://[64:ff9b:1::7f00:1:0:0]:5432/oms",
        "postgres://[::ffff:0:169.254.169.254]:5432/oms",
        "postgres://[2002:a9fe:a9fe::1]:5432/oms",
        "postgres://[2001:0000:4136:e378:8000:63bf:5601:5601]:5432/oms",
        "postgres://[::169.254.169.254]:5432/oms",
        "postgres://224.0.0.1:5432/oms",
        "postgres://255.255.255.255:5432/oms",
        "postgres://2852039166:5432/oms",
        "postgres://0xa9fea9fe:5432/oms",
        "postgres://0177.0.0.1:5432/oms",
        "postgres://127.1:5432/oms",
        "postgres://-bad-host.example.com:5432/oms",
    ] {
        // Blocked under both strict and private-opt-in policies.
        for policy in [strict_policy, private_opt_in] {
            let err = RemoteEndpoint::parse(
                blocked_url,
                RemoteBackendKind::Postgres,
                TlsMode::VerifyFull,
                policy,
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    RemoteStorageError::SsrfHostRejected { .. }
                        | RemoteStorageError::InvalidUrl { .. }
                ),
                "expected SSRF rejection for {blocked_url}, got {err:?}"
            );
        }
    }

    // IPv6 transition-embedded loopback addresses MUST NEVER spoof `is_loopback = true` to bypass
    // TLS or authentication.
    for spoofed_loopback in [
        "postgres://[2002:7f00:0001::1]:5432/oms",
        "postgres://[64:ff9b::127.0.0.1]:5432/oms",
        "postgres://[::ffff:0:127.0.0.1]:5432/oms",
        "postgres://[2001:0:4136:e378:8000:63bf:80ff:fffe]:5432/oms",
        "postgres://[::127.0.0.1]:5432/oms",
        "postgres://[64:ff9b:1::127.0.0.1]:5432/oms",
    ] {
        let err = RemoteEndpoint::parse(
            spoofed_loopback,
            RemoteBackendKind::Postgres,
            TlsMode::DisableLoopbackOnly,
            strict_policy,
        )
        .unwrap_err();
        assert!(
            matches!(err, RemoteStorageError::SsrfHostRejected { .. }),
            "expected transition loopback spoof rejection for {spoofed_loopback}, got {err:?}"
        );
    }

    // Single-label internal hostnames and `.internal`/`.local`/`.arpa` suffixes are blocked
    // unless `allow_private_network` is explicitly opted in.
    for internal_url in [
        "postgres://db:5432/oms",
        "postgres://redis:5432/oms",
        "postgres://db.internal:5432/oms",
        "postgres://cache.local:5432/oms",
        "postgres://1.0.0.127.in-addr.arpa:5432/oms",
    ] {
        assert!(matches!(
            RemoteEndpoint::parse(
                internal_url,
                RemoteBackendKind::Postgres,
                TlsMode::VerifyFull,
                strict_policy,
            ),
            Err(RemoteStorageError::SsrfHostRejected { .. })
        ));
        assert!(
            RemoteEndpoint::parse(
                internal_url,
                RemoteBackendKind::Postgres,
                TlsMode::VerifyFull,
                private_opt_in,
            )
            .is_ok(),
            "expected private-opt-in to permit {internal_url}"
        );
    }

    // RFC 1918 private IPs blocked by default, permitted only with explicit allow_private_network + TLS.
    let private_url = "postgres://10.20.30.40:5432/oms";
    assert!(matches!(
        RemoteEndpoint::parse(
            private_url,
            RemoteBackendKind::Postgres,
            TlsMode::VerifyFull,
            strict_policy,
        ),
        Err(RemoteStorageError::SsrfHostRejected { .. })
    ));
    let allowed_private = RemoteEndpoint::parse(
        private_url,
        RemoteBackendKind::Postgres,
        TlsMode::VerifyFull,
        private_opt_in,
    )
    .unwrap();
    assert!(!allowed_private.is_loopback());

    // DNS rebinding: non-loopback hostname resolving to 127.0.0.1 or ::1 or ::ffff:127.0.0.1 fails closed.
    for rebound_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
    ] {
        let err = validate_resolved_ip(rebound_ip, private_opt_in, false).unwrap_err();
        assert!(matches!(err, RemoteStorageError::SsrfHostRejected { .. }));
    }
}

#[test]
fn identifiers_and_limits_reject_invalid_values_fail_closed() {
    assert!(validate_sql_table_prefix("oms_").is_ok());
    assert!(validate_sql_table_prefix("1_bad").is_err());
    assert!(validate_sql_table_prefix("oms;drop").is_err());
    assert!(validate_sql_table_prefix("").is_err());

    assert!(validate_redis_key_prefix("oms:sessions:").is_ok());
    assert!(validate_redis_key_prefix("tenant[qa]:").is_ok());
    assert!(validate_redis_key_prefix("has space:").is_err());
    assert!(validate_redis_key_prefix("").is_err());

    let zero_timeout = StorageLimits {
        operation_timeout_ms: 0,
        ..StorageLimits::default()
    };
    assert!(matches!(
        zero_timeout.validate(),
        Err(RemoteStorageError::LimitOutOfBounds { .. })
    ));

    let excessive_timeout = StorageLimits {
        operation_timeout_ms: MAX_OPERATION_TIMEOUT_MS + 1,
        ..StorageLimits::default()
    };
    assert!(matches!(
        excessive_timeout.validate(),
        Err(RemoteStorageError::LimitOutOfBounds { .. })
    ));

    let excessive_payload = StorageLimits {
        max_payload_bytes: HARD_MAX_PAYLOAD_BYTES + 1,
        ..StorageLimits::default()
    };
    assert!(matches!(
        excessive_payload.validate(),
        Err(RemoteStorageError::LimitOutOfBounds { .. })
    ));
}

#[test]
fn verified_kernel_fencing_checks_lease_epoch_holder_move_state_revision_and_overflow() {
    let observed = ObservedSessionFence {
        revision: 7,
        lease_holder: EngineId::new(10),
        lease_epoch: LeaseEpoch::new(3),
        lease_valid: true,
        move_state: RemoteMoveState::Active,
    };
    let valid_fence = StorageFence {
        session_id: SessionId::new(1),
        branch_id: oms_contracts::BranchId::initial(),
        writer_id: EngineId::new(10),
        expected_rev: 7,
        expected_lease_epoch: LeaseEpoch::new(3),
    };

    assert_eq!(evaluate_fenced_cas(observed, &valid_fence, true), Ok(8));
    assert_eq!(evaluate_lease_only_fence(observed, &valid_fence), Ok(()));

    // Invalidated lease -> StaleEpoch.
    let invalid_lease = ObservedSessionFence {
        lease_valid: false,
        ..observed
    };
    assert!(matches!(
        evaluate_fenced_cas(invalid_lease, &valid_fence, true),
        Err(SdkError::StaleEpoch(_))
    ));

    // Stale lease epoch -> StaleEpoch.
    let stale_epoch_fence = StorageFence {
        expected_lease_epoch: LeaseEpoch::new(2),
        ..valid_fence.clone()
    };
    assert!(matches!(
        evaluate_fenced_cas(observed, &stale_epoch_fence, true),
        Err(SdkError::StaleEpoch(_))
    ));

    // Wrong lease holder -> StaleEpoch.
    let wrong_holder_fence = StorageFence {
        writer_id: EngineId::new(99),
        ..valid_fence.clone()
    };
    assert!(matches!(
        evaluate_fenced_cas(observed, &wrong_holder_fence, true),
        Err(SdkError::StaleEpoch(_))
    ));

    // Stale revision -> FenceConflict.
    let stale_rev_fence = StorageFence {
        expected_rev: 6,
        ..valid_fence.clone()
    };
    assert!(matches!(
        evaluate_fenced_cas(observed, &stale_rev_fence, true),
        Err(SdkError::FenceConflict(_))
    ));

    // Frozen / PreparingMove / MovedOut -> FenceConflict when Active required.
    for blocked_state in [
        RemoteMoveState::Frozen,
        RemoteMoveState::PreparingMove,
        RemoteMoveState::MovedOut,
        RemoteMoveState::PreparedInbound,
        RemoteMoveState::AbortedInbound,
    ] {
        let blocked = ObservedSessionFence {
            move_state: blocked_state,
            ..observed
        };
        assert!(matches!(
            evaluate_fenced_cas(blocked, &valid_fence, true),
            Err(SdkError::FenceConflict(_))
        ));
    }

    // Frozen permits unfreeze when require_active_move_state = false, whereas MovedOut does not.
    let frozen = ObservedSessionFence {
        move_state: RemoteMoveState::Frozen,
        ..observed
    };
    assert_eq!(evaluate_fenced_cas(frozen, &valid_fence, false), Ok(8));
    let moved_out = ObservedSessionFence {
        move_state: RemoteMoveState::MovedOut,
        ..observed
    };
    assert!(matches!(
        evaluate_fenced_cas(moved_out, &valid_fence, false),
        Err(SdkError::FenceConflict(_))
    ));

    // Checked arithmetic overflow at u64::MAX.
    let max_rev = ObservedSessionFence {
        revision: u64::MAX,
        ..observed
    };
    let max_fence = StorageFence {
        expected_rev: u64::MAX,
        ..valid_fence
    };
    assert_eq!(
        evaluate_fenced_cas(max_rev, &max_fence, true),
        Err(SdkError::Contract(ContractError::IdOverflow("revision")))
    );
}
