//! Paired mode: two gateway builds, one host, interleaved.
//!
//! The load gate's question is "did this build get slower than that one", and
//! two runs on two machines cannot answer it. Here both gateways are up at
//! once, each on its own state database, and every round measures the direct
//! path and then both builds in mirrored order (`R C C R`, next round
//! `C R R C`), so a host that speeds up or slows down during a round does it
//! to both. [`crate::verdict`] turns the per-round ratios into a verdict.

use std::sync::Arc;

use serde::Serialize;

use crate::driver::{self, Path, PhaseResult, Plan};
use crate::env::Environment;
use crate::report::EffectiveConfig;
use crate::stats::Summary;
use crate::verdict::{MIN_ROUNDS, NOISE_FLOOR, REGRESSION, RatioEstimate, Verdict};
use crate::workload::Shape;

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

#[derive(Debug, Serialize)]
pub struct PairedReport {
    pub environment: Environment,
    /// What the reference gateway was built from, as the runner named it.
    pub reference: String,
    pub effective_config: EffectiveConfig,
    pub rounds: u32,
    /// Requests per path in one round; each build's are split over two blocks.
    pub requests_per_round: u64,
    /// The thresholds this verdict was reached with ([`crate::verdict`]).
    pub noise_floor: f64,
    pub regression: f64,
    pub shapes: Vec<ShapeComparison>,
    pub peak_rss: PeakRss,
    pub verdict: Verdict,
}

#[derive(Debug, Serialize)]
pub struct ShapeComparison {
    pub shape: Shape,
    pub overhead: Vec<Comparison>,
    pub reference_errors: u64,
    pub candidate_errors: u64,
    pub first_error: Option<String>,
    /// Every round's distributions, so the ratios can be re-derived.
    pub rounds: Vec<Round>,
}

/// One percentile of what the gateway adds, reference against candidate.
#[derive(Debug, Serialize)]
pub struct Comparison {
    pub percentile: &'static str,
    /// Medians over the rounds of (gateway - direct) at this percentile.
    pub reference_ms: f64,
    pub candidate_ms: f64,
    /// Candidate/reference, per round. `None`: too few usable rounds.
    pub ratio: Option<RatioEstimate>,
    pub verdict: Verdict,
    /// Whether an open question here keeps the run from passing. A proven
    /// regression always counts.
    pub must_conclude: bool,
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

/// Measure every shape. `plan.requests` is the total per path and shape,
/// spread evenly over `rounds`.
pub async fn measure(
    paths: &Paths,
    shapes: &[Shape],
    plan: Plan,
    rounds: u32,
) -> Result<Vec<ShapeComparison>, String> {
    let block = Plan {
        requests: requests_per_round(plan, rounds) / 2,
        ..plan
    };
    let mut compared = Vec::with_capacity(shapes.len());
    for &shape in shapes {
        eprintln!("── {} ── {}", shape.name(), shape.description());
        for path in [&paths.direct, &paths.reference, &paths.candidate] {
            driver::warm_up(Arc::clone(path), shape, plan).await;
        }
        let shape = compare_shape(paths, shape, block, rounds).await?;
        for c in &shape.overhead {
            eprintln!("  {}", c.line());
        }
        compared.push(shape);
    }
    Ok(compared)
}

/// Even, so both builds get two equal blocks.
pub fn requests_per_round(plan: Plan, rounds: u32) -> u64 {
    (plan.requests / u64::from(rounds.max(1)) / 2).max(1) * 2
}

async fn compare_shape(
    paths: &Paths,
    shape: Shape,
    block: Plan,
    rounds: u32,
) -> Result<ShapeComparison, String> {
    let mut comparison = ShapeComparison {
        shape,
        overhead: Vec::new(),
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        rounds: Vec::with_capacity(rounds as usize),
    };
    for round in 0..rounds {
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
    comparison.overhead = compare_rounds(shape, &comparison.rounds);
    Ok(comparison)
}

fn errors(blocks: &[PhaseResult]) -> u64 {
    blocks.iter().map(|block| block.errors).sum()
}

fn pooled(blocks: [PhaseResult; 2]) -> Result<Summary, String> {
    let samples = blocks.into_iter().flat_map(|b| b.samples_ms).collect();
    Summary::from_samples(samples).ok_or_else(|| "a round completed no request".to_string())
}

/// The comparisons of one shape. p95 must reach a conclusion only where the
/// gateway is most of the measurement: under a scan or an aggregate the
/// database's own tail is as wide as what the gateway adds, and the
/// difference of the two tails swings by more than any limit worth setting.
fn compare_rounds(shape: Shape, rounds: &[Round]) -> Vec<Comparison> {
    let p95_must_conclude = shape == Shape::PointLookup;
    vec![
        Comparison::of("p50", rounds, |s| s.p50_ms, true),
        Comparison::of("p95", rounds, |s| s.p95_ms, p95_must_conclude),
    ]
}

impl Comparison {
    fn of(
        percentile: &'static str,
        rounds: &[Round],
        at: impl Fn(&Summary) -> f64,
        must_conclude: bool,
    ) -> Self {
        let added = |side: &Summary, round: &Round| at(side) - at(&round.direct);
        let reference: Vec<f64> = rounds.iter().map(|r| added(&r.reference, r)).collect();
        let candidate: Vec<f64> = rounds.iter().map(|r| added(&r.candidate, r)).collect();
        // A reference that added nothing measurable has no ratio.
        let ratios: Vec<f64> = reference
            .iter()
            .zip(&candidate)
            .map(|(r, c)| if *r > 0.0 { c / r } else { f64::NAN })
            .collect();
        let ratio = RatioEstimate::from_ratios(&ratios);
        Comparison {
            percentile,
            reference_ms: median(reference),
            candidate_ms: median(candidate),
            ratio,
            verdict: ratio.map_or(Verdict::Inconclusive, |r| r.verdict()),
            must_conclude,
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
            "{} overhead {:.2}ms -> {:.2}ms, {ratio}: {:?}",
            self.percentile, self.reference_ms, self.candidate_ms, self.verdict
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
    /// One number per process, so no interval: it moves by about 3% between
    /// runs of one build, and the noise floor is far above that.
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
            verdict: if ratio > NOISE_FLOOR {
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
            .overhead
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
        rounds: u32,
        requests_per_round: u64,
        shapes: Vec<ShapeComparison>,
        peak_rss: PeakRss,
    ) -> Self {
        let verdict = Verdict::worst(shapes.iter().map(shape_verdict).chain([peak_rss.verdict]));
        PairedReport {
            environment,
            reference,
            effective_config,
            rounds,
            requests_per_round,
            noise_floor: NOISE_FLOOR,
            regression: REGRESSION,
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
