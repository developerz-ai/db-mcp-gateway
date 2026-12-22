//! Paired mode: two gateway builds, one host, interleaved.
//!
//! The load gate's question is "did this build get slower than that one", and
//! two runs on two machines cannot answer it. Here both gateways are up at
//! once, each on its own state database, and every round measures both in
//! mirrored order (`R C C R`, next round `C R R C`), so a host that speeds up
//! or slows down during a round does it to both. [`crate::verdict`] turns the
//! per-round ratios into a verdict.
//!
//! Two loads, because each hides what the other shows:
//!
//! - **One caller**, on every shape: what a call costs when nothing queues.
//!   This is where waiting shows. Callers that queue for a CPU or a pooled
//!   connection do not see it: they get their answer after `callers /
//!   throughput` whatever the call waited for, so an extra 5 ms of waiting
//!   only shortens the queue.
//! - **A crowd**, on the first shape: how long the gateway takes per call when
//!   it is kept busy. A lock that makes calls take turns costs one caller
//!   nothing and shows only here.

use std::sync::Arc;

use serde::Serialize;

use crate::driver::{self, Path, PhaseResult, Plan};
use crate::env::Environment;
use crate::report::EffectiveConfig;
use crate::stats::Summary;
use crate::verdict::{LIMIT, MIN_ROUNDS, NOISE_FLOOR, RatioEstimate, Verdict};
use crate::workload::Shape;

/// The crowd's rounds and requests per build and round: enough for an
/// interval as tight as the lone caller's, in about 20 s on a CI runner.
const CROWD_ROUNDS: u32 = 40;
const CROWD_REQUESTS: u64 = 200;
/// Peak memory moves by up to 10% between runs of one build and has no
/// interval, so its limit sits well above that.
const RSS_LIMIT: f64 = 1.20;

/// The three paths of a round.
pub struct Paths {
    pub direct: Arc<dyn Path>,
    pub reference: Arc<dyn Path>,
    pub candidate: Arc<dyn Path>,
}

/// The gateway processes, for their peak memory.
#[derive(Debug, Clone, Copy)]
pub struct Pids {
    pub reference: u32,
    pub candidate: u32,
}

/// One load on the gateways.
#[derive(Debug, Clone, Copy)]
struct Load {
    callers: u32,
    rounds: u32,
    /// Per path and round; each build's are split over two blocks.
    requests: u64,
    warmup: u64,
}

#[derive(Debug, Serialize)]
pub struct PairedReport {
    pub environment: Environment,
    /// What the reference gateway was built from, as the runner named it.
    pub reference: String,
    pub effective_config: EffectiveConfig,
    /// The thresholds this verdict was reached with ([`crate::verdict`]).
    pub noise_floor: f64,
    pub limit: f64,
    pub shapes: Vec<ShapeComparison>,
    pub peak_rss: PeakRss,
    pub verdict: Verdict,
}

/// One shape under one load.
#[derive(Debug, Serialize)]
pub struct ShapeComparison {
    pub shape: Shape,
    pub callers: u32,
    /// Requests per path in one round.
    pub requests_per_round: u64,
    pub comparisons: Vec<Comparison>,
    pub reference_errors: u64,
    pub candidate_errors: u64,
    pub first_error: Option<String>,
    /// Every round's distributions, so the ratios can be re-derived.
    pub rounds: Vec<Round>,
}

/// One figure, reference against candidate.
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub metric: Metric,
    /// Medians over the rounds.
    pub reference_ms: f64,
    pub candidate_ms: f64,
    /// Candidate/reference, per round. `None`: too few usable rounds.
    pub ratio: Option<RatioEstimate>,
    pub verdict: Verdict,
    /// Whether an open question here keeps the run from passing. A proven
    /// regression always counts.
    pub must_conclude: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    /// What the gateway adds over the direct path at p50.
    AddedP50,
    /// The same at p95. The tail of one round is a request or two, so it is
    /// too wide to have to conclude; when it does, it counts.
    AddedP95,
    /// Mean latency. With a fixed number of callers and no pause between
    /// calls it is inversely proportional to throughput.
    Mean,
}

impl Metric {
    fn of(self, side: &Summary, direct: &Summary) -> f64 {
        match self {
            Metric::AddedP50 => side.p50_ms - direct.p50_ms,
            Metric::AddedP95 => side.p95_ms - direct.p95_ms,
            Metric::Mean => side.mean_ms,
        }
    }

    fn must_conclude(self) -> bool {
        self != Metric::AddedP95
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Round {
    pub direct: Summary,
    pub reference: Summary,
    pub candidate: Summary,
}

/// `VmHWM` of each gateway process: its high-water mark since boot.
#[derive(Debug, Serialize)]
pub struct PeakRss {
    pub reference_bytes: u64,
    pub candidate_bytes: u64,
    pub ratio: f64,
    pub verdict: Verdict,
}

/// Measure the first shape with `plan`'s callers, then every shape with one.
/// `plan.requests` is the lone caller's total per path and shape, spread
/// evenly over `rounds`.
///
/// The crowd goes first because it opens every connection the gateways' pools
/// allow, and the pools hand them out in turn. On a pool with one connection a
/// lone caller measures that one server process for the whole run, an offset
/// that more rounds do not average out.
pub async fn measure(
    paths: &Paths,
    shapes: &[Shape],
    plan: Plan,
    rounds: u32,
) -> Result<Vec<ShapeComparison>, String> {
    let alone = Load {
        callers: 1,
        rounds,
        requests: (plan.requests / u64::from(rounds.max(1)) / 2).max(1) * 2,
        warmup: plan.warmup,
    };
    let crowd = Load {
        callers: plan.concurrency,
        rounds: CROWD_ROUNDS,
        requests: CROWD_REQUESTS,
        warmup: plan.warmup,
    };
    let loads = shapes
        .first()
        .map(|&shape| (shape, crowd))
        .into_iter()
        .chain(shapes.iter().map(|&shape| (shape, alone)));

    let mut compared = Vec::with_capacity(shapes.len() + 1);
    for (shape, load) in loads {
        eprintln!("── {} ── {} caller(s)", shape.name(), load.callers);
        let shape = compare_shape(paths, shape, load).await?;
        for c in &shape.comparisons {
            eprintln!("  {}", c.line());
        }
        compared.push(shape);
    }
    Ok(compared)
}

async fn compare_shape(paths: &Paths, shape: Shape, load: Load) -> Result<ShapeComparison, String> {
    let block = Plan {
        concurrency: load.callers,
        requests: load.requests / 2,
        warmup: load.warmup,
    };
    for path in [&paths.direct, &paths.reference, &paths.candidate] {
        driver::warm_up(Arc::clone(path), shape, block).await;
    }
    let mut comparison = ShapeComparison {
        shape,
        callers: load.callers,
        requests_per_round: load.requests,
        comparisons: Vec::new(),
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        rounds: Vec::with_capacity(load.rounds as usize),
    };
    for round in 0..load.rounds {
        let run = |path: &Arc<dyn Path>| driver::run_block(Arc::clone(path), shape, block);
        let (reference, candidate) = (&paths.reference, &paths.candidate);
        let direct = [run(&paths.direct).await?, run(&paths.direct).await?];
        let (reference, candidate) = if round % 2 == 0 {
            let first = run(reference).await?;
            let inner = [run(candidate).await?, run(candidate).await?];
            ([first, run(reference).await?], inner)
        } else {
            let first = run(candidate).await?;
            let inner = [run(reference).await?, run(reference).await?];
            (inner, [first, run(candidate).await?])
        };
        comparison.reference_errors += errors(&reference);
        comparison.candidate_errors += errors(&candidate);
        for block in reference.iter().chain(&candidate) {
            if comparison.first_error.is_none() {
                comparison.first_error.clone_from(&block.first_error);
            }
        }
        comparison.rounds.push(Round {
            direct: pooled(direct)?,
            reference: pooled(reference)?,
            candidate: pooled(candidate)?,
        });
    }
    let metrics: &[Metric] = if load.callers == 1 {
        &[Metric::AddedP50, Metric::AddedP95]
    } else {
        &[Metric::Mean]
    };
    comparison.comparisons = metrics
        .iter()
        .map(|&metric| Comparison::of(metric, &comparison.rounds))
        .collect();
    Ok(comparison)
}

fn errors(blocks: &[PhaseResult]) -> u64 {
    blocks.iter().map(|block| block.errors).sum()
}

fn pooled(blocks: [PhaseResult; 2]) -> Result<Summary, String> {
    let samples = blocks.into_iter().flat_map(|b| b.samples_ms).collect();
    Summary::from_samples(samples).ok_or_else(|| "a round completed no request".to_string())
}

impl Comparison {
    fn of(metric: Metric, rounds: &[Round]) -> Self {
        let side = |pick: fn(&Round) -> &Summary| -> Vec<f64> {
            rounds
                .iter()
                .map(|round| metric.of(pick(round), &round.direct))
                .collect()
        };
        let reference = side(|round| &round.reference);
        let candidate = side(|round| &round.candidate);
        // A reference that added nothing measurable has no ratio.
        let ratios: Vec<f64> = reference
            .iter()
            .zip(&candidate)
            .map(|(r, c)| if *r > 0.0 { c / r } else { f64::NAN })
            .collect();
        let ratio = RatioEstimate::from_ratios(&ratios);
        Comparison {
            metric,
            reference_ms: median(reference),
            candidate_ms: median(candidate),
            ratio,
            verdict: ratio.map_or(Verdict::Inconclusive, |r| r.verdict()),
            must_conclude: metric.must_conclude(),
        }
    }

    /// What this comparison contributes to the run's verdict.
    fn counted(&self) -> Verdict {
        match self.verdict {
            Verdict::Inconclusive if !self.must_conclude => Verdict::Pass,
            verdict => verdict,
        }
    }

    fn line(&self) -> String {
        let ratio = self.ratio.map_or("no estimate".to_string(), |r| {
            format!("{:.2}x [{:.2}, {:.2}]", r.median, r.low, r.high)
        });
        format!(
            "{:?} {:.2}ms -> {:.2}ms, {ratio}: {:?}",
            self.metric, self.reference_ms, self.candidate_ms, self.verdict
        )
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    match values.len() {
        0 => f64::NAN,
        n => (values[(n - 1) / 2] + values[n / 2]) / 2.0,
    }
}

impl PeakRss {
    pub fn of(pids: Pids) -> Result<Self, String> {
        let read = |pid: u32| {
            driver::peak_rss_bytes(pid).ok_or_else(|| format!("cannot read VmHWM of pid {pid}"))
        };
        Ok(Self::between(read(pids.reference)?, read(pids.candidate)?))
    }

    fn between(reference_bytes: u64, candidate_bytes: u64) -> Self {
        let ratio = candidate_bytes as f64 / reference_bytes as f64;
        PeakRss {
            reference_bytes,
            candidate_bytes,
            ratio,
            verdict: if ratio > RSS_LIMIT {
                Verdict::Regressed
            } else {
                Verdict::Pass
            },
        }
    }
}

/// A failed candidate request is a regression whatever the latencies say; a
/// failed reference request leaves nothing to compare with.
fn shape_verdict(shape: &ShapeComparison) -> Verdict {
    let errors = if shape.candidate_errors > 0 {
        Verdict::Regressed
    } else if shape.reference_errors > 0 {
        Verdict::Inconclusive
    } else {
        Verdict::Pass
    };
    Verdict::worst(
        shape
            .comparisons
            .iter()
            .map(Comparison::counted)
            .chain([errors]),
    )
}

impl PairedReport {
    pub fn new(
        environment: Environment,
        reference: String,
        effective_config: EffectiveConfig,
        shapes: Vec<ShapeComparison>,
        peak_rss: PeakRss,
    ) -> Self {
        let verdict = Verdict::worst(shapes.iter().map(shape_verdict).chain([peak_rss.verdict]));
        PairedReport {
            environment,
            reference,
            effective_config,
            noise_floor: NOISE_FLOOR,
            limit: LIMIT,
            shapes,
            peak_rss,
            verdict,
        }
    }
}

/// Rejects a run too short to reach any verdict before it takes the time.
pub fn check_rounds(rounds: u32) -> Result<(), String> {
    if (rounds as usize) < MIN_ROUNDS {
        return Err(format!("--rounds must be at least {MIN_ROUNDS}"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "paired_tests.rs"]
mod tests;
