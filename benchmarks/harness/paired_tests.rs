use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;

use super::*;

/// A path that answers with a fixed latency and records whose turn it was.
struct Scripted {
    name: &'static str,
    latency_ms: f64,
    calls: Arc<Mutex<Vec<&'static str>>>,
    fail_first: AtomicU64,
}

#[async_trait]
impl Path for Scripted {
    async fn run(&self, _shape: Shape, iteration: u64) -> Result<f64, String> {
        self.calls.lock().expect("not poisoned").push(self.name);
        if self
            .fail_first
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err("refused".to_string());
        }
        // A spread, so p50 and p95 are different numbers.
        Ok(self.latency_ms * (1.0 + (iteration % 10) as f64 / 10.0))
    }

    fn label(&self) -> &'static str {
        self.name
    }
}

struct Fleet {
    paths: Paths,
    calls: Arc<Mutex<Vec<&'static str>>>,
}

fn fleet(candidate_ms: f64, candidate_failures: u64) -> Fleet {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let path = |name, latency_ms, failures| -> Arc<dyn Path> {
        Arc::new(Scripted {
            name,
            latency_ms,
            calls: Arc::clone(&calls),
            fail_first: AtomicU64::new(failures),
        })
    };
    Fleet {
        paths: Paths {
            direct: path("direct", 1.0, 0),
            reference: path("reference", 5.0, 0),
            candidate: path("candidate", candidate_ms, candidate_failures),
        },
        calls,
    }
}

const ROUNDS: u32 = 8;
const PLAN: Plan = Plan {
    concurrency: 1,
    requests: 160,
    warmup: 0,
};

async fn compared(fleet: &Fleet) -> ShapeComparison {
    measure(&fleet.paths, &[Shape::PointLookup], PLAN, ROUNDS)
        .await
        .expect("measured")
        .remove(0)
}

#[tokio::test]
async fn equal_builds_pass_and_a_fifty_percent_slower_one_regresses() {
    let same = compared(&fleet(5.0, 0)).await;
    assert_eq!(shape_verdict(&same), Verdict::Pass);

    // Reference adds 4 ms at p50 over a 1 ms direct path, this one adds 6 ms.
    let slower = compared(&fleet(7.0, 0)).await;
    let ratio = slower.overhead[0].ratio.expect("estimated");
    assert!((ratio.median - 1.5).abs() < 1e-9, "{ratio:?}");
    assert_eq!(shape_verdict(&slower), Verdict::Regressed);
}

/// Mirrored within a round, swapped between rounds: neither build always
/// runs first, last, or right after the direct path.
#[tokio::test]
async fn rounds_interleave_both_builds_in_mirrored_order() {
    let fleet = fleet(5.0, 0);
    compared(&fleet).await;
    let mut calls = fleet.calls.lock().expect("not poisoned").clone();
    calls.dedup();
    let (r, c, d) = ("reference", "candidate", "direct");
    assert_eq!(calls[..8], [d, r, c, r, d, c, r, c]);
}

#[tokio::test]
async fn every_path_gets_the_same_number_of_requests_per_round() {
    let compared = compared(&fleet(5.0, 0)).await;
    assert_eq!(compared.rounds.len(), ROUNDS as usize);
    for round in &compared.rounds {
        let per_path = [round.direct.n, round.reference.n, round.candidate.n];
        assert_eq!(per_path, [20; 3]);
    }
    assert_eq!(requests_per_round(PLAN, ROUNDS), 20);
}

#[tokio::test]
async fn one_failed_candidate_request_is_a_regression() {
    let failed = compared(&fleet(5.0, 1)).await;
    assert_eq!(failed.candidate_errors, 1);
    assert_eq!(failed.first_error.as_deref(), Some("refused"));
    assert_eq!(shape_verdict(&failed), Verdict::Regressed);
}

fn summary(p50_ms: f64, p95_ms: f64) -> Summary {
    Summary {
        p50_ms,
        p95_ms,
        ..Summary::from_samples(vec![p50_ms]).expect("one sample")
    }
}

/// p95 of the candidate swings from half to three times the reference's, p50
/// holds still.
fn wild_tails() -> Vec<Round> {
    [0.5, 0.6, 0.8, 1.0, 1.4, 1.9, 2.6, 3.0]
        .map(|swing| Round {
            direct: summary(1.0, 2.0),
            reference: summary(5.0, 12.0),
            candidate: summary(5.0, 2.0 + 10.0 * swing),
        })
        .to_vec()
}

fn verdict_of(shape: Shape, rounds: Vec<Round>) -> Verdict {
    shape_verdict(&ShapeComparison {
        shape,
        overhead: compare_rounds(shape, &rounds),
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        rounds,
    })
}

#[test]
fn an_undecided_tail_blocks_a_pass_only_where_the_gateway_dominates() {
    let point = verdict_of(Shape::PointLookup, wild_tails());
    assert_eq!(point, Verdict::Inconclusive);
    assert_eq!(verdict_of(Shape::Aggregate, wild_tails()), Verdict::Pass);
}

#[test]
fn a_proven_tail_regression_counts_on_every_shape() {
    let slow_tail = Round {
        direct: summary(1.0, 2.0),
        reference: summary(5.0, 12.0),
        candidate: summary(5.0, 18.0),
    };
    for shape in [Shape::PointLookup, Shape::RangeScan, Shape::Aggregate] {
        let rounds = vec![slow_tail.clone(); 8];
        assert_eq!(verdict_of(shape, rounds), Verdict::Regressed, "{shape:?}");
    }
}

#[test]
fn a_reference_that_adds_nothing_measurable_is_no_basis_for_a_pass() {
    let round = Round {
        direct: summary(5.0, 9.0),
        reference: summary(5.0, 9.0),
        candidate: summary(9.0, 14.0),
    };
    let verdict = verdict_of(Shape::PointLookup, vec![round; 8]);
    assert_eq!(verdict, Verdict::Inconclusive);
}

#[test]
fn memory_growth_beyond_the_noise_floor_is_a_regression() {
    const MIB: u64 = 1024 * 1024;
    assert_eq!(PeakRss::between(34 * MIB, 35 * MIB).verdict, Verdict::Pass);
    let grown = PeakRss::between(34 * MIB, 51 * MIB);
    assert_eq!(grown.verdict, Verdict::Regressed);
}

#[test]
fn a_run_too_short_to_decide_is_refused_up_front() {
    assert!(check_rounds(MIN_ROUNDS as u32 - 1).is_err());
    assert!(check_rounds(MIN_ROUNDS as u32).is_ok());
}
