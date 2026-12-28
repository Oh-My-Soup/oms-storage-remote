# oms-storage-remote

Standalone opt-in crate providing remote PostgreSQL/MySQL and Redis fenced session storage backends implementing `oms_sdk::SessionStore` for [OMS](https://github.com/Oh-My-Soup/oms-next).

## Features

- **`sql`** (enabled by default): `SqlSessionStore` over the pluggable `SqlBackendPort` / `SqlTransactionPort` traits, with PostgreSQL and MySQL dialect DDL and parameterized fenced-CAS SQL statements enforcing `observed_rev == expected_rev && lease_holder == writer_id && lease_epoch == expected_lease_epoch && lease_valid == 1 && move_state == 'Active'` inside transactions.
- **`redis`** (enabled by default): `RedisSessionStore` over the pluggable `RedisBackendPort` trait, with atomic Redis Lua CAS scripts covering fenced header upsert, monotonic journal append, atomic exchange/transcript/retention commits, lease replacement/invalidation, move-state transitions, scoped blobs, and escaped-glob `SCAN` pagination with strict keyspace prefix isolation.

Both features are independently selectable (`--no-default-features`, `--features sql`, `--features redis`, or `--all-features`).

## Security Model

- **`#![forbid(unsafe_code)]`**: Zero `unsafe` code across the entire crate.
- **`PrivilegedService` Provenance (`RFC-0001 R14`)**: `RemoteStorageConfig` explicitly rejects project-level configuration sources (`.oms/config.toml`) and validates user-local config files against trusted OMS user config directories resolved through `oms-platform-user`.
- **Mandatory TLS & Credential Protection (`CS-54`)**: Non-loopback endpoints require `TlsMode::Require` or `TlsMode::VerifyFull` (plus `rediss://` for remote Redis). Plaintext credentials in URLs or query parameters are rejected fail-closed. Credentials bind through opaque `SecretHandleId` handles and `ProtectedSecret` values zeroized on drop with redacted `Debug` and `Display`.
- **SSRF Defense**: Hostname and IP validation rejects cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`, `100.100.100.200`), link-local, unspecified, broadcast, multicast, reserved, and IPv4-mapped IPv6 bypass ranges, and blocks RFC 1918/ULA/CGNAT private ranges unless explicitly opted in.
- **Verified Fencing & Hard Limits (`CS-36`, `CS-37`)**: All fencing admission flows through `oms_kernel::check_fenced_cas` with checked non-wrapping revision/epoch/sequence arithmetic, pre-allocation payload/blob caps, bounded `SCAN` iterations, and per-operation timeouts.

## Development

Requires Rust `1.100.1` with `oms-contracts`, `oms-engine`, and `oms-platform` checked out alongside this repository.

```bash
cargo test --workspace --all-features
```

## License

[MIT](LICENSE)
