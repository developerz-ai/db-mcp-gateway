//! The Prometheus recorder and its own listener. `/metrics` is served on
//! `METRICS_BIND`, never on the public listener: the series name every
//! configured database, and the scrape is cluster-internal traffic. The same
//! listener answers `/healthz` and `/readyz` ([`probes`]).

pub(crate) mod catalogue;
mod cert;
pub(crate) mod held;
pub(crate) mod loaded;
pub(crate) mod preregister;
pub(crate) mod probes;
pub(crate) mod state_pools;

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderValue, header};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use db_mcp_gateway::tools::audit_dispatch::failure_hold::audit_failures;
use db_mcp_gateway::transport::{ReadDeadlines, cut_off_unread};
use metrics_exporter_prometheus::{BuildError, Matcher, PrometheusBuilder, PrometheusHandle};
use metrics_util::MetricKindMask;
use tokio_util::sync::CancellationToken;

use super::boot_error::BindError;
use super::serve::{IDLE_BOUNDS, bounded, http, log_accept_errors};

/// Fixed buckets so the series aggregate across replicas (summaries do not).
/// Spans a fast catalog read to the slowest statement timeout.
const QUERY_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
/// From an idle connection handed straight over to the 5 s acquire timeout,
/// which target and state DB pools share.
const POOL_ACQUIRE_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];
/// The synchronous audit insert sits on every response; resolve the low end.
const AUDIT_WRITE_BUCKETS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];
/// A gauge or histogram not touched for this long leaves the scrape output, so
/// an evicted database's labels do not linger forever. Counters are exempt:
/// `increase()` alerts must not see a reset because a series went quiet. A
/// live gauge never gets here: pool gauges are sampled every 15 s and the
/// rest are held ([`held`]).
const IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
/// `install_recorder` starts no upkeep task; without one, histogram samples
/// recorded between scrapes accumulate unbounded.
const UPKEEP_INTERVAL: Duration = Duration::from_secs(5);
const PROM_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// The recorder configuration the gateway ships with.
fn builder() -> Result<PrometheusBuilder, BuildError> {
    builder_with_idle_timeout(IDLE_TIMEOUT)
}

fn builder_with_idle_timeout(idle: Duration) -> Result<PrometheusBuilder, BuildError> {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("query_duration_seconds".to_owned()),
            QUERY_DURATION_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("audit_write_duration_seconds".to_owned()),
            AUDIT_WRITE_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("pool_acquire_wait_seconds".to_owned()),
            POOL_ACQUIRE_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("state_db_pool_acquire_wait_seconds".to_owned()),
            POOL_ACQUIRE_BUCKETS,
        )
        .map(|b| {
            b.idle_timeout(
                MetricKindMask::GAUGE | MetricKindMask::HISTOGRAM,
                Some(idle),
            )
        })
}

/// Install the process-wide recorder, describe and pre-register the
/// catalogue, and start the upkeep and held-gauge loops.
pub(crate) fn install_recorder(shutdown: CancellationToken) -> anyhow::Result<PrometheusHandle> {
    let handle = builder()?
        .install_recorder()
        .map_err(|err| anyhow::anyhow!("failed to install Prometheus recorder: {err}"))?;
    register_boot_series();
    let refresher_stop = shutdown.clone();
    tokio::spawn(async move {
        held::run_refresher(held::held(), held::REFRESH_EVERY, refresher_stop).await;
    });
    let upkeep = handle.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(UPKEEP_INTERVAL);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => upkeep.run_upkeep(),
            }
        }
    });
    Ok(handle)
}

/// Bind the metrics listener now (a taken port fails boot) and serve it until
/// `shutdown` fires, when the process ends: a scrape under way is cut off.
pub(crate) async fn spawn_listener(
    bind: SocketAddr,
    handle: PrometheusHandle,
    shutdown: CancellationToken,
) -> anyhow::Result<SocketAddr> {
    let deadlines = ReadDeadlines::default();
    spawn_listener_with(bind, handle, probes::probe_state(), deadlines, shutdown).await
}

async fn spawn_listener_with(
    bind: SocketAddr,
    handle: PrometheusHandle,
    probe: &'static probes::ProbeState,
    deadlines: ReadDeadlines,
    shutdown: CancellationToken,
) -> anyhow::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|source| BindError {
            var: "METRICS_BIND",
            addr: bind,
            source,
        })?;
    let local = listener.local_addr()?;
    let running = axum_server::Handle::new();
    let server = bounded(http(listener.into_std()?)?, IDLE_BOUNDS)
        .accept_error_handler(log_accept_errors("METRICS_BIND"))
        .handle(running.clone());
    tokio::spawn(async move {
        shutdown.cancelled().await;
        running.shutdown();
    });
    let app = router(handle, probe).layer(from_fn_with_state(deadlines, cut_off_unread));
    tokio::spawn(async move {
        if let Err(error) = server.serve(app.into_make_service()).await {
            tracing::error!(%error, "metrics listener stopped");
        }
    });
    tracing::info!(addr = %local, "metrics listening");
    Ok(local)
}

/// What the recorder exports from the moment it is installed: the catalogue's
/// descriptions, the pre-registered counters and the build and start gauges.
fn register_boot_series() {
    describe_catalogue();
    preregister::register_static();
    loaded::record_build_info();
    loaded::record_process_start();
    audit_failures().publish();
}

/// `# HELP` and `# TYPE` for every catalogued series.
fn describe_catalogue() {
    use catalogue::{CATALOGUE, Kind};
    for metric in CATALOGUE {
        match metric.kind {
            Kind::Counter => metrics::describe_counter!(metric.name, metric.help),
            Kind::Gauge => metrics::describe_gauge!(metric.name, metric.help),
            Kind::Histogram => metrics::describe_histogram!(metric.name, metric.help),
        }
    }
}

fn router(handle: PrometheusHandle, probe: &'static probes::ProbeState) -> Router {
    let probe_routes = Router::new()
        .route("/healthz", get(probes::healthz))
        .route("/readyz", get(probes::readyz))
        .with_state(probe);
    Router::new()
        .route("/metrics", get(move || render(handle.clone())))
        .merge(probe_routes)
}

/// One render at a time: two overlapping scrapes could otherwise publish out
/// of order, the older one clearing a failure the newer one had just set.
static RENDERING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn render(handle: PrometheusHandle) -> Response {
    let _rendering = RENDERING.lock().await;
    audit_failures().publish();
    let mut response = handle.render().into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROM_CONTENT_TYPE),
    );
    response
}

#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod docs_tests;
#[cfg(test)]
mod tests;
