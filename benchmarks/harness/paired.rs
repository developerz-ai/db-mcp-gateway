//! Paired mode: two gateway builds, one host, interleaved.
//!
//! The load gate's question is "did this build get slower than that one", and
//! two runs on two machines cannot answer it. Here both gateways are up at
//! once, each on its own state database, and every round measures both in
//! mirrored order (`R C C R`, next round `C R R C`), so a host that speeds up
//! or slows down during a round does it to both. The direct path runs half
//! before and half after them, so what is subtracted saw the same change.
//! [`crate::verdict`] turns the per-round ratios into a verdict.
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

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::Serialize;

use crate::driver::{self, Block, Path, Plan};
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

/// What a run may spend before it has to come to a verdict: a job that is
/// killed at its own limit has none.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// How long callers may wait, in total, for requests of one path that then
    /// fail, before it counts as down.
    pub patience: Duration,
    /// How long all of it may take. No request starts after that, and the
    /// rounds that are complete are judged.
    pub budget: Duration,
}

/// A healthy run has no failed request, and measures for 2 minutes on a CI
/// runner. The second request that runs into the client's timeout of 30 s uses
/// the patience up. The job builds for about 15 minutes and ends at 60.
pub const LIMITS: Limits = Limits {
    patience: Duration::from_secs(60),
    budget: Duration::from_secs(30 * 60),
};

/// The three paths of a round.
pub struct Paths {
    pub direct: Arc<dyn Path>,
    pub reference: Arc<dyn Path>,
    pub candidate: Arc<dyn Path>,
}

/// A path that is not asked again once its failed requests, warm-up included,
/// have cost `patience`: from then on it fails at once, with the error that
/// used the patience up. A gateway that hangs would otherwise hold every
/// request for the client's whole timeout, 100 minutes in one warm-up, and the
/// job would be killed before it had a verdict.
struct Bounded {
    path: Arc<dyn Path>,
    patience: Duration,
    wasted_us: AtomicU64,
    down: OnceLock<String>,
}

impl Bounded {
    fn wrap(path: &Arc<dyn Path>, patience: Duration) -> Arc<dyn Path> {
        Arc::new(Bounded {
            path: Arc::clone(path),
            patience,
            wasted_us: AtomicU64::new(0),
            down: OnceLock::new(),
        })
    }
}

#[async_trait]
impl Path for Bounded {
    async fn run(&self, shape: Shape, iteration: u64) -> Result<f64, String> {
        if let Some(error) = self.down.get() {
            return Err(error.clone());
        }
        let started = Instant::now();
        let result = self.path.run(shape, iteration).await;
        if let Err(error) = &result {
            let cost = started.elapsed().as_micros() as u64;
            let wasted = self.wasted_us.fetch_add(cost, Ordering::Relaxed) + cost;
            if u128::from(wasted) >= self.patience.as_micros() {
                self.down
                    .get_or_init(|| format!("{error} (not asked again after {:?})", self.patience));
            }
        }
        result
    }

    fn label(&self) -> &'static str {
        self.path.label()
    }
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
    /// Rounds the lone caller's requests were to be spread over.
    pub rounds: u32,
    /// Why the candidate never served, when the reference beside it did. There
    /// are no `shapes` then.
    pub candidate_down: Option<String>,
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
    /// Failed requests, those of the warm-up included.
    pub direct_errors: u64,
    pub reference_errors: u64,
    pub candidate_errors: u64,
    /// The first of them, led by the path it came from. One of the warm-up only
    /// when no measured request failed.
    pub first_error: Option<String>,
    pub planned_rounds: u32,
    /// Every complete round's distributions, so the ratios can be re-derived.
    /// Fewer than planned when a path stopped answering or the time was up.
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

/// `VmHWM` of each gateway process: its high-water mark since boot. `None`
/// for a process that is gone.
#[derive(Debug, Serialize)]
pub struct PeakRss {
    pub reference_bytes: Option<u64>,
    pub candidate_bytes: Option<u64>,
    pub ratio: Option<f64>,
    pub verdict: Verdict,
}

/// Measure the first shape with `plan`'s callers, then every shape with one.
/// `plan.requests` is the lone caller's total per path and shape, spread
/// evenly over `rounds` (see [`whole_rounds`]). With one caller in `plan` there
/// is no crowd to measure.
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
    limits: Limits,
) -> Result<Vec<ShapeComparison>, String> {
    let until = Instant::now() + limits.budget;
    let paths = Paths {
        direct: Bounded::wrap(&paths.direct, limits.patience),
        reference: Bounded::wrap(&paths.reference, limits.patience),
        candidate: Bounded::wrap(&paths.candidate, limits.patience),
    };
    let alone = Load {
        callers: 1,
        rounds,
        requests: whole_rounds(plan.requests, rounds) / u64::from(rounds),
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
        .filter(|_| crowd.callers > 1)
        .map(|&shape| (shape, crowd))
        .into_iter()
        .chain(shapes.iter().map(|&shape| (shape, alone)));

    let mut compared = Vec::with_capacity(shapes.len() + 1);
    for (shape, load) in loads {
        eprintln!("── {} ── {} caller(s)", shape.name(), load.callers);
        let shape = compare_shape(&paths, shape, load, until).await?;
        for c in &shape.comparisons {
            eprintln!("  {}", c.line());
        }
        if let Some(error) = &shape.first_error {
            eprintln!("  failed requests, first {error}");
        }
        let unfinished = shape.is_unfinished();
        if unfinished {
            let complete = shape.rounds.len();
            eprintln!("  {complete} of {} rounds complete", load.rounds);
        }
        compared.push(shape);
        // A path that answers nothing is down, and the verdict is in. When it
        // is the time that is up, the shapes left are listed as open questions.
        if unfinished && Instant::now() < until {
            break;
        }
    }
    Ok(compared)
}

async fn compare_shape(
    paths: &Paths,
    shape: Shape,
    load: Load,
    until: Instant,
) -> Result<ShapeComparison, String> {
    let block = Plan {
        concurrency: load.callers,
        requests: load.requests / 2,
        warmup: load.warmup,
    };
    let mut comparison = ShapeComparison {
        shape,
        callers: load.callers,
        requests_per_round: load.requests,
        comparisons: Vec::new(),
        direct_errors: 0,
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        planned_rounds: load.rounds,
        rounds: Vec::with_capacity(load.rounds as usize),
    };
    let mut warm_up_error = None;
    for (name, path, errors) in [
        ("direct", &paths.direct, &mut comparison.direct_errors),
        (
            "reference",
            &paths.reference,
            &mut comparison.reference_errors,
        ),
        (
            "candidate",
            &paths.candidate,
            &mut comparison.candidate_errors,
        ),
    ] {
        let warm_up = driver::warm_up(Arc::clone(path), shape, block, Some(until)).await?;
        *errors = warm_up.errors;
        let error = warm_up.first_error;
        warm_up_error = warm_up_error.or(error.map(|e| format!("{name}, warm-up: {e}")));
    }
    for round in 0..load.rounds {
        // Block `nth` of a round asks the same questions on all three paths,
        // and no two blocks of a path ask the same ones.
        let run = |path: &Arc<dyn Path>, nth: u64| {
            let first = load.warmup + u64::from(round) * load.requests + nth * block.requests;
            driver::run_block(Arc::clone(path), shape, block, first, Some(until))
        };
        let (reference, candidate) = (&paths.reference, &paths.candidate);
        let direct = run(&paths.direct, 0).await?;
        let (reference, candidate) = if round % 2 == 0 {
            let first = run(reference, 0).await?;
            let inner = [run(candidate, 0).await?, run(candidate, 1).await?];
            ([first, run(reference, 1).await?], inner)
        } else {
            let first = run(candidate, 0).await?;
            let inner = [run(reference, 0).await?, run(reference, 1).await?];
            (inner, [first, run(candidate, 1).await?])
        };
        let direct = [direct, run(&paths.direct, 1).await?];
        comparison.direct_errors += comparison.count_errors("direct", &direct);
        comparison.reference_errors += comparison.count_errors("reference", &reference);
        comparison.candidate_errors += comparison.count_errors("candidate", &candidate);
        let mut blocks = direct.iter().chain(&reference).chain(&candidate);
        if blocks.any(|b| b.asked() < block.requests) {
            break;
        }
        let (Some(direct), Some(reference), Some(candidate)) =
            (pooled(direct), pooled(reference), pooled(candidate))
        else {
            break;
        };
        comparison.rounds.push(Round {
            direct,
            reference,
            candidate,
        });
    }
    comparison.first_error = comparison.first_error.or(warm_up_error);
    let metrics: &[Metric] = if load.callers == 1 {
        &[Metric::AddedP50, Metric::AddedP95]
    } else {
        &[Metric::Mean]
    };
    comparison.comparisons = metrics
        .iter()
        .map(|&metric| comparison.compare(metric))
        .collect();
    Ok(comparison)
}

impl ShapeComparison {
    /// The failed requests of one path's blocks; keeps the first of the run.
    fn count_errors(&mut self, path: &str, blocks: &[Block]) -> u64 {
        for error in blocks.iter().filter_map(|b| b.first_error.as_deref()) {
            self.first_error
                .get_or_insert_with(|| format!("{path}: {error}"));
        }
        blocks.iter().map(|block| block.errors).sum()
    }

    /// Whether both sides of the scale held: the samples that survive a failed
    /// direct or reference request are a selection, and a ratio against them
    /// proves nothing in either direction.
    fn has_baseline(&self) -> bool {
        self.direct_errors + self.reference_errors == 0
    }

    fn is_unfinished(&self) -> bool {
        self.rounds.len() < self.planned_rounds as usize
    }

    /// An unfinished shape can prove a slowdown, never that there is none: the
    /// rounds it did not get to may be the slow ones that used the time up.
    fn compare(&self, metric: Metric) -> Comparison {
        let mut comparison = Comparison::of(metric, &self.rounds);
        let too_early = self.is_unfinished() && comparison.verdict == Verdict::Pass;
        if !self.has_baseline() || too_early {
            comparison.verdict = Verdict::Inconclusive;
        }
        comparison
    }

    /// A failed candidate request is a regression whatever else happened.
    /// Without a baseline the comparisons are open questions, not verdicts.
    fn verdict(&self) -> Verdict {
        if self.candidate_errors > 0 {
            return Verdict::Regressed;
        }
        Verdict::worst(self.comparisons.iter().map(Comparison::counted))
    }
}

/// `None` when neither block completed a request.
fn pooled(blocks: [Block; 2]) -> Option<Summary> {
    Summary::from_samples(blocks.into_iter().flat_map(|b| b.samples_ms).collect())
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
    /// `read` is [`driver::peak_rss_bytes`], which needs a `/proc`.
    pub fn of(pids: Pids, read: impl Fn(u32) -> Option<u64>) -> Self {
        Self::between(read(pids.reference), read(pids.candidate))
    }

    /// A candidate that did not live to the end of the run is a regression, a
    /// reference that did not leaves nothing to compare with.
    fn between(reference_bytes: Option<u64>, candidate_bytes: Option<u64>) -> Self {
        let ratio = reference_bytes
            .zip(candidate_bytes)
            .map(|(reference, candidate)| candidate as f64 / reference as f64);
        PeakRss {
            reference_bytes,
            candidate_bytes,
            ratio,
            verdict: match ratio {
                Some(ratio) if ratio <= RSS_LIMIT => Verdict::Pass,
                None if reference_bytes.is_none() => Verdict::Inconclusive,
                _ => Verdict::Regressed,
            },
        }
    }
}

impl PairedReport {
    pub fn new(
        environment: Environment,
        reference: String,
        effective_config: EffectiveConfig,
        rounds: u32,
        candidate_down: Option<String>,
        shapes: Vec<ShapeComparison>,
        peak_rss: PeakRss,
    ) -> Self {
        let verdict = Verdict::worst(
            shapes
                .iter()
                .map(ShapeComparison::verdict)
                .chain([peak_rss.verdict])
                .chain(candidate_down.iter().map(|_| Verdict::Regressed)),
        );
        PairedReport {
            environment,
            reference,
            effective_config,
            rounds,
            candidate_down,
            noise_floor: NOISE_FLOOR,
            limit: LIMIT,
            shapes,
            peak_rss,
            verdict,
        }
    }
}

/// `requests` rounded up to what `rounds` rounds of two equal blocks can hold:
/// what the lone caller sends, and so what the result has to record.
pub fn whole_rounds(requests: u64, rounds: u32) -> u64 {
    let blocks = u64::from(rounds) * 2;
    requests.div_ceil(blocks).max(1) * blocks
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
