//! What a probe of a pool leaves in the metrics. No database: each address
//! here is one where a connection fails in its own way.

use std::future::Future;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use super::*;

/// What is exported once `emit` has run.
fn exported(emit: impl Future<Output = ()>) -> String {
    exported_by(|_| emit)
}

/// The same for an `emit` that reads the metrics while it runs.
fn exported_by<Emit: Future<Output = ()>>(emit: impl FnOnce(PrometheusHandle) -> Emit) -> String {
    let recorder = PrometheusBuilder::new().build_recorder();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    metrics::with_local_recorder(&recorder, || runtime.block_on(emit(recorder.handle())));
    recorder.handle().render()
}

fn pool_at(port: u16, acquire_timeout: Duration) -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(acquire_timeout)
        .connect_lazy(&format!("postgres://app@127.0.0.1:{port}/app"))
        .unwrap()
}

/// Nothing answers at the address: the probe waits out the acquire timeout
/// and that wait is what the histogram shows.
#[test]
fn a_wait_that_times_out_is_a_wait_and_a_failure_and_a_closed_pool_is_neither() {
    let body = exported(async {
        let pool = pool_at(1, Duration::from_millis(50));
        probe_wait("request", &pool).await;
        pool.close().await;
        probe_wait("closed", &pool).await;
    });
    for sample in [
        r#"state_db_pool_acquire_wait_seconds_count{pool="request"} 1"#,
        r#"state_db_pool_acquire_failures_total{pool="request"} 1"#,
    ] {
        assert!(body.contains(sample), "missing `{sample}`:\n{body}");
    }
    assert!(!body.contains(r#"pool="closed""#), "{body}");
}

/// As after a password rotation: the answer comes at once, and it is no. In
/// the histogram that would be the fastest pool there is.
#[test]
fn a_connection_refused_at_once_is_a_failure_and_no_short_wait() {
    let body = exported(async {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let hangs_up = async {
            loop {
                drop(server.accept().await);
            }
        };
        let pool = pool_at(port, Duration::from_secs(60));
        tokio::select! {
            () = probe_wait("request", &pool) => {}
            () = hangs_up => {}
        }
    });
    assert!(
        body.contains(r#"state_db_pool_acquire_failures_total{pool="request"} 1"#),
        "{body}"
    );
    assert!(!body.contains("acquire_wait_seconds"), "{body}");
}

/// The fence pool of a gateway nobody sends a fenced write to: its size is
/// known, and it still holds no connection.
#[test]
fn a_lazy_pool_shows_its_gauges_and_is_not_opened_for_them() {
    const LAST: &str = r#"state_db_pool_connections_idle{pool="fence"} 0"#;
    let body = exported_by(|metrics| async move {
        let pool = pool_at(1, Duration::from_secs(1));
        let shutdown = CancellationToken::new();
        let sampling = sample("fence", pool.clone(), Probe::None, shutdown.clone());
        let sampling = tokio::spawn(sampling);
        let started = Instant::now();
        while !metrics.render().contains(LAST) {
            assert!(started.elapsed() < Duration::from_secs(60), "no sample");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown.cancel();
        sampling.await.unwrap();
        assert_eq!(pool.size(), 0);
    });
    for sample in [
        r#"state_db_pool_size{pool="fence"} 10"#,
        r#"state_db_pool_connections_in_use{pool="fence"} 0"#,
        LAST,
    ] {
        assert!(body.contains(sample), "missing `{sample}`:\n{body}");
    }
    assert!(!body.contains("state_db_pool_acquire"), "{body}");
}
