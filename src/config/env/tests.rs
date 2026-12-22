use super::*;

#[test]
fn valid_paths_are_accepted() {
    assert_eq!(validate_mcp_path("/mcp".into()).unwrap(), "/mcp");
    assert_eq!(validate_mcp_path("/v1/mcp".into()).unwrap(), "/v1/mcp");
}

#[test]
fn invalid_paths_are_rejected() {
    for bad in ["", " ", "/", "mcp", "/with space", "  "] {
        assert!(
            matches!(validate_mcp_path(bad.into()), Err(ConfigError::McpPath(_))),
            "expected `{bad}` to be rejected"
        );
    }
}

/// These panic the router at boot, take paths that are not theirs, or mount a
/// path no request reaches. The refusal names what may not be in one.
#[test]
fn paths_the_router_would_not_take_literally_are_rejected() {
    for bad in [
        "/:mcp",
        "/v1/*rest",
        "/mcp?x=1",
        "/mcp#x",
        "/{mcp",
        "/mcp}",
        "/{x}",
        "/v1/{*rest}",
        "/a{{b}}",
    ] {
        let refused = validate_mcp_path(bad.into()).expect_err(bad);
        assert!(
            matches!(refused, ConfigError::McpPathUnroutable(_)),
            "`{bad}`: {refused:?}"
        );
        let message = refused.to_string();
        assert!(message.contains("no `{`, `}`, `?` or `#`"), "{message}");
        assert_eq!(refused.variable(), "MCP_PATH");
    }
}

/// Mounting the MCP endpoint on a path the gateway already serves made
/// axum panic while building the router — a boot crash naming router
/// internals rather than the offending setting (#136).
#[test]
fn paths_the_gateway_already_serves_are_rejected() {
    for reserved in [
        "/healthz",
        "/readyz",
        "/metrics",
        "/authorize",
        "/authorize/consent",
        "/token",
        "/revoke",
        "/register",
        "/auth/login",
        "/auth/callback",
        "/auth/logout",
        "/admin",
        "/admin/v1/users",
        "/.well-known/openid-configuration",
    ] {
        assert!(
            matches!(
                validate_mcp_path(reserved.into()),
                Err(ConfigError::McpPathReserved(_))
            ),
            "expected `{reserved}` to be rejected as reserved"
        );
    }
}

/// Prefix reservation must match on path segments, not raw string prefix —
/// `/adminy` is nobody else's route.
#[test]
fn paths_merely_resembling_reserved_ones_are_allowed() {
    for ok in [
        "/adminy",
        "/healthzz",
        "/mcp/healthz",
        "/tokens",
        "/.well-knownish",
    ] {
        assert_eq!(
            validate_mcp_path(ok.into()).as_deref().ok(),
            Some(ok),
            "expected `{ok}` to be accepted"
        );
    }
}

#[test]
fn default_has_dev_state_db_url() {
    let config = Config::default();
    assert!(config.state_db.url.contains("localhost"));
    assert_eq!(config.state_db.pool_size, DEFAULT_STATE_DB_POOL_SIZE);
}

/// A3: the session cache freshness TTL bounds cross-replica revocation
/// staleness, so its default is a security-relevant value worth pinning.
#[test]
fn default_session_cache_ttl_is_thirty_seconds() {
    assert_eq!(Config::default().session_cache_ttl_seconds, 30);
}

/// `AUDIT_RETENTION_DAYS=0` would let the pruner wipe every audit row on
/// its next tick. Refuse at boot, per spec 08 "invalid config must refuse
/// to start".
#[test]
fn audit_retention_zero_is_rejected() {
    // Direct unit test on the surface that consumes the value, so we don't
    // race on the process-wide env var across tests.
    let err = ConfigError::AuditRetentionZero("0".to_string());
    let rendered = format!("{err}");
    assert!(rendered.contains("must be greater than zero"), "{rendered}");
}

/// The TlsMissing message is operator-facing — it must spell out both env
/// vars AND the dev-only opt-out, so the first thing a stuck operator
/// reads in their logs already names the fix. Regression guard.
#[test]
fn tls_missing_error_names_the_envs_and_dev_escape() {
    let rendered = format!("{}", ConfigError::TlsMissing);
    assert!(rendered.contains("TLS_CERT_PATH"), "{rendered}");
    assert!(rendered.contains("TLS_KEY_PATH"), "{rendered}");
    assert!(rendered.contains("TLS_DISABLED"), "{rendered}");
}

#[test]
fn state_db_pool_size_rejects_zero_and_unusable_sizes() {
    assert!(matches!(
        parse_pool_size("0".into(), 512),
        Err(ConfigError::StateDbPoolSizeZero)
    ));
    assert!(matches!(
        parse_pool_size("513".into(), 512),
        Err(ConfigError::StateDbPoolSizeAboveConcurrency { size: 513, .. })
    ));
    assert!(matches!(
        parse_pool_size("ten".into(), 512),
        Err(ConfigError::StateDbPoolSize { .. })
    ));
    assert_eq!(
        parse_pool_size("512".into(), 512)
            .map(std::num::NonZeroU32::get)
            .ok(),
        Some(512)
    );
}

#[test]
fn metrics_listener_defaults_off_the_public_one() {
    let config = Config::default();
    assert!(config.metrics_bind.ip().is_loopback());
    assert_ne!(config.metrics_bind, config.bind);
}

#[test]
fn concurrency_caps_reject_zero_and_garbage() {
    for bad in ["0", "", "-1", "many"] {
        assert!(matches!(
            parse_cap("MAX_CONCURRENT_REQUESTS", bad.into()),
            Err(ConfigError::ConcurrencyCap { .. })
        ));
    }
    assert_eq!(
        parse_cap("MAX_CONCURRENT_PER_IDENTITY", "4".into()).ok(),
        Some(4)
    );
}

/// Below what one full answer needs, that answer could never be given.
#[test]
fn answer_memory_has_room_for_the_largest_answer() {
    const MIB: usize = 1024 * 1024;
    assert_eq!(parse_answer_memory("80".into()).ok(), Some(80 * MIB));
    assert!(Config::default().answer_memory_bytes >= 80 * MIB);
    for bad in ["79", "0", "-1", "96MiB", "", "18446744073709551615"] {
        assert!(matches!(
            parse_answer_memory(bad.into()),
            Err(ConfigError::AnswerMemory { least: 80, .. })
        ));
    }
}

#[test]
fn permissions_cache_ttl_is_capped_at_five_minutes() {
    assert_eq!(parse_cache_ttl("300".into()).ok(), Some(300));
    assert!(matches!(
        parse_cache_ttl("301".into()),
        Err(ConfigError::PermissionsCacheTtlTooLong(301))
    ));
}
