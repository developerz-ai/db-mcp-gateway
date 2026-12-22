use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;

use super::*;

/// A path on a host that can only serve so fast: a call takes `cost_ms`, or
/// its turn in the queue when `busy` callers at `service_ms` each take longer.
struct Scripted {
    name: &'static str,
    cost_ms: f64,
    service_ms: f64,
    fail_first: u64,
    served: AtomicU64,
    in_flight: AtomicU64,
    /// Whose turn it was, and with how many callers in flight.
    calls: Arc<Mutex<Vec<(&'static str, u64)>>>,
}

#[async_trait]
impl Path for Scripted {
    async fn run(&self, _shape: Shape, iteration: u64) -> Result<f64, String> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        // Lets the other callers of a crowd arrive.
        tokio::task::yield_now().await;
        let busy = self.in_flight.load(Ordering::Relaxed);
        self.calls
            .lock()
            .expect("not poisoned")
            .push((self.name, busy));
        tokio::task::yield_now().await;
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        if self.served.fetch_add(1, Ordering::Relaxed) < self.fail_first {
            return Err("refused".to_string());
        }
        // A spread, so p50 and p95 are different numbers.
        let spread = 1.0 + (iteration % 10) as f64 / 100.0;
        Ok(self.cost_ms.max(busy as f64 * self.service_ms) * spread)
    }

    fn label(&self) -> &'static str {
        self.name
    }
}

#[derive(Clone, Copy)]
struct Candidate {
    cost_ms: f64,
    service_ms: f64,
    failures: u64,
}

/// What the reference does: 5 ms for a lone caller; eight keep it saturated
/// at 2 ms each.
const SAME: Candidate = Candidate {
    cost_ms: 5.0,
    service_ms: 2.0,
    failures: 0,
};

struct Fleet {
    paths: Paths,
    calls: Arc<Mutex<Vec<(&'static str, u64)>>>,
}

fn fleet(candidate: Candidate) -> Fleet {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let path = |name, side: Candidate| -> Arc<dyn Path> {
        Arc::new(Scripted {
            name,
            cost_ms: side.cost_ms,
            service_ms: side.service_ms,
            fail_first: side.failures,
            served: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            calls: Arc::clone(&calls),
        })
    };
    let direct = Candidate {
        cost_ms: 1.0,
        service_ms: 0.0,
        failures: 0,
    };
    Fleet {
        paths: Paths {
            direct: path("direct", direct),
            reference: path("reference", SAME),
            candidate: path("candidate", candidate),
        },
        calls,
    }
}

const ROUNDS: u32 = 8;
const CROWD: u32 = 8;
const PLAN: Plan = Plan {
    concurrency: CROWD,
    requests: 160,
    warmup: 0,
};

async fn measured(fleet: &Fleet, shapes: &[Shape]) -> Vec<ShapeComparison> {
    measure(&fleet.paths, shapes, PLAN, ROUNDS)
        .await
        .expect("measured")
}

/// The lone caller's comparison and the crowd's.
async fn both_loads(candidate: Candidate) -> [ShapeComparison; 2] {
    let mut compared = measured(&fleet(candidate), &[Shape::PointLookup]).await;
    compared.reverse();
    compared.try_into().expect("one shape under two loads")
}

#[tokio::test]
async fn the_same_build_passes_under_both_loads() {
    for load in both_loads(SAME).await {
        assert_eq!(shape_verdict(&load), Verdict::Pass, "{}", load.callers);
    }
}

/// The gate once drove eight callers only and passed a build that slept 5 ms
/// in every call: the queue hid it.
#[tokio::test]
async fn waiting_that_a_saturated_host_hides_is_a_regression() {
    let waits = Candidate {
        cost_ms: SAME.cost_ms + 5.0,
        ..SAME
    };
    let [alone, crowd] = both_loads(waits).await;
    assert_eq!(shape_verdict(&crowd), Verdict::Pass, "the queue hides it");
    assert_eq!(shape_verdict(&alone), Verdict::Regressed);
    let added = &alone.comparisons[0];
    let moved = added.candidate_ms - added.reference_ms;
    assert!((moved - 5.0).abs() < 0.3, "moved by {moved} ms");
}

/// A lock that makes calls take turns costs a lone caller nothing.
#[tokio::test]
async fn calls_that_take_turns_are_a_regression_only_the_crowd_shows() {
    let takes_turns = Candidate {
        service_ms: SAME.cost_ms,
        ..SAME
    };
    let [alone, crowd] = both_loads(takes_turns).await;
    assert_eq!(shape_verdict(&alone), Verdict::Pass);
    assert_eq!(shape_verdict(&crowd), Verdict::Regressed);
}

/// The crowd first: it fills the pools the lone caller then rotates through.
#[tokio::test]
async fn the_crowd_runs_the_first_shape_then_one_caller_runs_them_all() {
    let shapes = [Shape::PointLookup, Shape::RangeScan, Shape::Aggregate];
    let fleet = fleet(SAME);
    let compared = measured(&fleet, &shapes).await;
    let loads: Vec<(Shape, u32)> = compared.iter().map(|c| (c.shape, c.callers)).collect();
    let mut expected = vec![(Shape::PointLookup, CROWD)];
    expected.extend(shapes.map(|shape| (shape, 1)));
    assert_eq!(loads, expected);

    let calls = fleet.calls.lock().expect("not poisoned");
    let (crowd, lone) = calls.split_at(calls.len() - 3 * 3 * PLAN.requests as usize);
    assert!(lone.iter().all(|(_, busy)| *busy == 1));
    let most = crowd.iter().map(|(_, busy)| *busy).max();
    assert_eq!(most, Some(u64::from(CROWD)));
}

/// Mirrored within a round, swapped between rounds: neither build always
/// runs first, last, or right after the direct path.
#[tokio::test]
async fn rounds_interleave_both_builds_in_mirrored_order() {
    let fleet = fleet(SAME);
    let compared = measured(&fleet, &[Shape::PointLookup]).await;
    let lone = compared.last().expect("measured");
    let mut order: Vec<&str> = fleet
        .calls
        .lock()
        .expect("not poisoned")
        .iter()
        .map(|(name, _)| *name)
        .collect();
    order.dedup();
    let (r, c, d) = ("reference", "candidate", "direct");
    assert_eq!(order[..8], [d, r, c, r, d, c, r, c]);

    assert_eq!(lone.rounds.len(), ROUNDS as usize);
    for round in &lone.rounds {
        let per_path = [round.direct.n, round.reference.n, round.candidate.n];
        assert_eq!(per_path, [20; 3]);
    }
}

#[tokio::test]
async fn one_failed_candidate_request_is_a_regression() {
    let [_, failed] = both_loads(Candidate {
        failures: 1,
        ..SAME
    })
    .await;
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

fn verdict_of(rounds: Vec<Round>) -> Verdict {
    let metrics = [Metric::AddedP50, Metric::AddedP95];
    shape_verdict(&ShapeComparison {
        shape: Shape::PointLookup,
        callers: 1,
        requests_per_round: 20,
        comparisons: metrics.map(|metric| Comparison::of(metric, &rounds)).into(),
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        rounds,
    })
}

#[test]
fn an_undecided_tail_does_not_block_and_a_proven_one_counts() {
    let round = |candidate_p95| Round {
        direct: summary(1.0, 2.0),
        reference: summary(5.0, 12.0),
        candidate: summary(5.0, candidate_p95),
    };
    let wild = [7.0, 8.0, 10.0, 12.0, 16.0, 21.0, 28.0, 32.0].map(round);
    assert_eq!(verdict_of(wild.to_vec()), Verdict::Pass);
    assert_eq!(verdict_of(vec![round(18.0); 8]), Verdict::Regressed);
}

#[test]
fn a_reference_that_adds_nothing_measurable_is_no_basis_for_a_pass() {
    let round = Round {
        direct: summary(5.0, 9.0),
        reference: summary(5.0, 9.0),
        candidate: summary(9.0, 14.0),
    };
    assert_eq!(verdict_of(vec![round; 8]), Verdict::Inconclusive);
}

#[test]
fn memory_growth_beyond_what_one_build_varies_by_is_a_regression() {
    const MIB: u64 = 1024 * 1024;
    assert_eq!(PeakRss::between(34 * MIB, 38 * MIB).verdict, Verdict::Pass);
    let grown = PeakRss::between(34 * MIB, 51 * MIB);
    assert_eq!(grown.verdict, Verdict::Regressed);
}

#[test]
fn a_run_too_short_to_decide_is_refused_up_front() {
    assert!(check_rounds(MIN_ROUNDS as u32 - 1).is_err());
    assert!(check_rounds(MIN_ROUNDS as u32).is_ok());
}
