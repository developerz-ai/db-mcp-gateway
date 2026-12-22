use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;

use super::*;

/// One request as a path saw it.
#[derive(Debug, Clone, Copy)]
struct Call {
    path: &'static str,
    iteration: u64,
    /// Callers in flight, this one included.
    busy: u64,
}

/// A path on a host that can only serve so fast: a call takes `cost_ms`, or
/// its turn in the queue when `busy` callers at `service_ms` each take longer.
struct Scripted {
    name: &'static str,
    side: Side,
    served: AtomicU64,
    in_flight: AtomicU64,
    calls: Arc<Mutex<Vec<Call>>>,
}

#[async_trait]
impl Path for Scripted {
    async fn run(&self, _shape: Shape, iteration: u64) -> Result<f64, String> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        // Lets the other callers of a crowd arrive.
        tokio::task::yield_now().await;
        let busy = self.in_flight.load(Ordering::Relaxed);
        self.calls.lock().expect("not poisoned").push(Call {
            path: self.name,
            iteration,
            busy,
        });
        tokio::task::yield_now().await;
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
        let nth = self.served.fetch_add(1, Ordering::Relaxed);
        if nth >= self.side.answers && nth - self.side.answers < self.side.failures {
            if !self.side.hangs.is_zero() {
                tokio::time::sleep(self.side.hangs).await;
            }
            return Err("refused".to_string());
        }
        if !self.side.takes.is_zero() {
            tokio::time::sleep(self.side.takes).await;
        }
        // A spread, so p50 and p95 are different numbers.
        let spread = 1.0 + (iteration % 10) as f64 / 100.0;
        Ok(self.side.cost_ms.max(busy as f64 * self.side.service_ms) * spread)
    }

    fn label(&self) -> &'static str {
        self.name
    }
}

#[derive(Clone, Copy)]
struct Side {
    cost_ms: f64,
    service_ms: f64,
    /// How many requests it answers before the first one that fails.
    answers: u64,
    /// How many fail in a row then.
    failures: u64,
    /// How long each of those takes to fail.
    hangs: Duration,
    /// How long an answer takes on the clock, whatever latency it reports.
    takes: Duration,
}

const DIRECT: Side = Side {
    cost_ms: 1.0,
    service_ms: 0.0,
    answers: 0,
    failures: 0,
    hangs: Duration::ZERO,
    takes: Duration::ZERO,
};
/// What the reference does: 5 ms for a lone caller; eight keep it saturated
/// at 2 ms each.
const SAME: Side = Side {
    cost_ms: 5.0,
    service_ms: 2.0,
    answers: 0,
    failures: 0,
    hangs: Duration::ZERO,
    takes: Duration::ZERO,
};

impl Side {
    fn failing(self, failures: u64) -> Self {
        Side { failures, ..self }
    }
}

struct Fleet {
    paths: Paths,
    calls: Arc<Mutex<Vec<Call>>>,
}

fn fleet(direct: Side, reference: Side, candidate: Side) -> Fleet {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let path = |name, side: Side| -> Arc<dyn Path> {
        Arc::new(Scripted {
            name,
            side,
            served: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            calls: Arc::clone(&calls),
        })
    };
    Fleet {
        paths: Paths {
            direct: path("direct", direct),
            reference: path("reference", reference),
            candidate: path("candidate", candidate),
        },
        calls,
    }
}

impl Fleet {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("not poisoned").clone()
    }
}

const ROUNDS: u32 = 8;
const CROWD: u32 = 8;
const PLAN: Plan = Plan {
    concurrency: CROWD,
    requests: 160,
    warmup: 0,
};
/// One caller, as [`PLAN`] over [`ROUNDS`] drives it.
const ALONE: Load = Load {
    callers: 1,
    rounds: ROUNDS,
    requests: 20,
    warmup: 0,
};

async fn measured(fleet: &Fleet, shapes: &[Shape]) -> Vec<ShapeComparison> {
    measure(&fleet.paths, shapes, PLAN, ROUNDS, LIMITS)
        .await
        .expect("measured")
}

async fn compared(fleet: &Fleet, load: Load) -> ShapeComparison {
    let until = Instant::now() + LIMITS.budget;
    compare_shape(&fleet.paths, Shape::PointLookup, load, until)
        .await
        .expect("measured")
}

/// The lone caller's comparison and the crowd's.
async fn both_loads(candidate: Side) -> [ShapeComparison; 2] {
    let fleet = fleet(DIRECT, SAME, candidate);
    let mut compared = measured(&fleet, &[Shape::PointLookup]).await;
    compared.reverse();
    compared.try_into().expect("one shape under two loads")
}

async fn alone(direct: Side, reference: Side, candidate: Side) -> ShapeComparison {
    compared(&fleet(direct, reference, candidate), ALONE).await
}

#[tokio::test]
async fn the_same_build_passes_under_both_loads() {
    for load in both_loads(SAME).await {
        assert_eq!(load.verdict(), Verdict::Pass, "{}", load.callers);
    }
}

/// The gate once drove eight callers only and passed a build that slept 5 ms
/// in every call: the queue hid it.
#[tokio::test]
async fn waiting_that_a_saturated_host_hides_is_a_regression() {
    let waits = Side {
        cost_ms: SAME.cost_ms + 5.0,
        ..SAME
    };
    let [alone, crowd] = both_loads(waits).await;
    assert_eq!(crowd.verdict(), Verdict::Pass, "the queue hides it");
    assert_eq!(alone.verdict(), Verdict::Regressed);
    let added = &alone.comparisons[0];
    let moved = added.candidate_ms - added.reference_ms;
    assert!((moved - 5.0).abs() < 0.3, "moved by {moved} ms");
}

/// A lock that makes calls take turns costs a lone caller nothing.
#[tokio::test]
async fn calls_that_take_turns_are_a_regression_only_the_crowd_shows() {
    let takes_turns = Side {
        service_ms: SAME.cost_ms,
        ..SAME
    };
    let [alone, crowd] = both_loads(takes_turns).await;
    assert_eq!(alone.verdict(), Verdict::Pass);
    assert_eq!(crowd.verdict(), Verdict::Regressed);
}

/// The crowd first: it fills the pools the lone caller then rotates through.
#[tokio::test]
async fn the_crowd_runs_the_first_shape_then_one_caller_runs_them_all() {
    let shapes = [Shape::PointLookup, Shape::RangeScan, Shape::Aggregate];
    let fleet = fleet(DIRECT, SAME, SAME);
    let compared = measured(&fleet, &shapes).await;
    let loads: Vec<(Shape, u32)> = compared.iter().map(|c| (c.shape, c.callers)).collect();
    let mut expected = vec![(Shape::PointLookup, CROWD)];
    expected.extend(shapes.map(|shape| (shape, 1)));
    assert_eq!(loads, expected);

    let calls = fleet.calls();
    let (crowd, lone) = calls.split_at(calls.len() - 3 * 3 * PLAN.requests as usize);
    assert!(lone.iter().all(|call| call.busy == 1));
    let most = crowd.iter().map(|call| call.busy).max();
    assert_eq!(most, Some(u64::from(CROWD)));
}

/// One caller is no crowd: the first shape would come out twice, and
/// `load_gate.sh` would count one runner's figure as two.
#[tokio::test]
async fn one_caller_measures_each_shape_once() {
    let fleet = fleet(DIRECT, SAME, SAME);
    let plan = Plan {
        concurrency: 1,
        ..PLAN
    };
    let shapes = [Shape::PointLookup, Shape::RangeScan];
    let compared = measure(&fleet.paths, &shapes, plan, ROUNDS, LIMITS)
        .await
        .expect("measured");
    let loads: Vec<(Shape, u32)> = compared.iter().map(|c| (c.shape, c.callers)).collect();
    assert_eq!(loads, shapes.map(|shape| (shape, 1)));
}

/// 250 requests over 100 rounds once ran as 200 and were recorded as 250.
#[tokio::test]
async fn the_lone_caller_sends_as_many_requests_as_are_recorded() {
    for (asked, recorded) in [(2_000, 2_000), (250, 400), (100, 200), (0, 200)] {
        assert_eq!(whole_rounds(asked, 100), recorded, "{asked} asked");
    }
    let fleet = fleet(DIRECT, SAME, SAME);
    let plan = Plan {
        concurrency: 1,
        requests: 50,
        warmup: 0,
    };
    measure(&fleet.paths, &[Shape::PointLookup], plan, ROUNDS, LIMITS)
        .await
        .expect("measured");
    let sent = fleet
        .calls()
        .iter()
        .filter(|c| c.path == "candidate")
        .count();
    assert_eq!(sent as u64, whole_rounds(plan.requests, ROUNDS));
}

/// Mirrored within a round, swapped between rounds, in every round of both
/// loads: neither build always runs first, last, or right after the direct
/// path. That one runs on both sides of them: all of it before them once let a
/// host that slowed down meanwhile add its own share to both overheads.
#[tokio::test]
async fn rounds_interleave_both_builds_in_mirrored_order() {
    let fleet = fleet(DIRECT, SAME, SAME);
    let compared = measured(&fleet, &[Shape::PointLookup]).await;
    let calls = fleet.calls();
    let (crowd, lone) = calls.split_at(calls.len() - 3 * PLAN.requests as usize);
    let blocks = [
        ("crowd", CROWD_ROUNDS, CROWD_REQUESTS / 2, crowd),
        ("lone", ROUNDS, ALONE.requests / 2, lone),
    ];
    for (load, rounds, block, calls) in blocks {
        let order: Vec<&str> = calls
            .chunks(block as usize)
            .map(|block| {
                let path = block[0].path;
                assert!(block.iter().all(|call| call.path == path), "{load}");
                path
            })
            .collect();
        let (d, r, c) = ("direct", "reference", "candidate");
        let expected = [d, r, c, c, r, d, d, c, r, r, c, d].repeat(rounds as usize / 2);
        assert_eq!(order, expected, "{load}");
    }
    for load in &compared {
        for round in &load.rounds {
            let per_path = [round.direct.n, round.reference.n, round.candidate.n];
            assert_eq!(per_path, [load.requests_per_round as usize; 3]);
        }
    }
}

/// The gate once restarted the iterations in every block, so 2,000 requests
/// asked ten different questions.
#[tokio::test]
async fn no_request_repeats_and_all_three_paths_ask_the_same_ones() {
    for callers in [1, CROWD] {
        let load = Load {
            callers,
            warmup: 10,
            ..ALONE
        };
        let fleet = fleet(DIRECT, SAME, SAME);
        compared(&fleet, load).await;
        let calls = fleet.calls();
        let asked = load.warmup + u64::from(load.rounds) * load.requests;
        for path in ["direct", "reference", "candidate"] {
            let mut iterations: Vec<u64> = calls
                .iter()
                .filter(|call| call.path == path)
                .map(|call| call.iteration)
                .collect();
            if callers > 1 {
                // Within a block a crowd's requests overtake one another.
                iterations.sort_unstable();
            }
            let expected: Vec<u64> = (0..asked).collect();
            assert_eq!(iterations, expected, "{path}, {callers} caller(s)");
        }
    }
}

#[tokio::test]
async fn one_failed_candidate_request_is_a_regression() {
    let failed = alone(DIRECT, SAME, SAME.failing(1)).await;
    assert_eq!(failed.candidate_errors, 1);
    assert_eq!(failed.first_error.as_deref(), Some("candidate: refused"));
    assert_eq!(failed.rounds.len(), ROUNDS as usize);
    assert_eq!(failed.verdict(), Verdict::Regressed);
}

/// No sample is left to compare, and the run still has to say so.
#[tokio::test]
async fn a_candidate_that_answers_nothing_is_a_regression_not_a_missing_result() {
    let shapes = [Shape::PointLookup, Shape::RangeScan];
    let fleet = fleet(DIRECT, SAME, SAME.failing(u64::MAX));
    let compared = measured(&fleet, &shapes).await;
    let [only] = compared.as_slice() else {
        panic!("a path that is down is not asked again: {}", compared.len());
    };
    assert_eq!(only.candidate_errors, CROWD_REQUESTS);
    assert!(only.rounds.is_empty());
    assert_eq!(only.verdict(), Verdict::Regressed);
}

/// A gateway that hangs once held every request of a warm-up for the client's
/// whole timeout, and the job ended before the verdict.
#[tokio::test]
async fn a_candidate_that_hangs_is_given_up_on_and_reported() {
    let plan = Plan {
        warmup: 200,
        ..PLAN
    };
    // Healthy until the lone caller's warm-up starts.
    let crowd = plan.warmup + u64::from(CROWD_ROUNDS) * CROWD_REQUESTS;
    let hangs = Side {
        answers: crowd,
        failures: u64::MAX,
        hangs: Duration::from_millis(20),
        ..SAME
    };
    let fleet = fleet(DIRECT, SAME, hangs);
    let shapes = [Shape::PointLookup, Shape::RangeScan];
    let limits = Limits {
        patience: Duration::from_millis(50),
        ..LIMITS
    };
    let compared = measure(&fleet.paths, &shapes, plan, ROUNDS, limits)
        .await
        .expect("measured");

    let asked = fleet
        .calls()
        .iter()
        .filter(|c| c.path == "candidate")
        .count() as u64;
    assert!(asked <= crowd + 3, "asked {} more times", asked - crowd);
    let [healthy, hung] = compared.as_slice() else {
        panic!("a path that is down is not asked again: {}", compared.len());
    };
    assert_eq!(healthy.verdict(), Verdict::Pass);
    assert_eq!(hung.verdict(), Verdict::Regressed);
    let error = hung.first_error.as_deref();
    assert_eq!(
        error,
        Some("candidate: refused (not asked again after 50ms)")
    );
}

/// A lone caller on two shapes, far more rounds than `budget` has time for when
/// each of the candidate's answers takes 5 ms.
async fn out_of_time(candidate: Side, warmup: u64, budget: Duration) -> [ShapeComparison; 2] {
    let candidate = Side {
        takes: Duration::from_millis(5),
        ..candidate
    };
    let rounds = 100_000;
    let plan = Plan {
        concurrency: 1,
        requests: whole_rounds(1, rounds),
        warmup,
    };
    let limits = Limits { budget, ..LIMITS };
    let shapes = [Shape::PointLookup, Shape::RangeScan];
    let fleet = fleet(DIRECT, SAME, candidate);
    let run = measure(&fleet.paths, &shapes, plan, rounds, limits);
    let compared = tokio::time::timeout(budget + Duration::from_secs(10), run)
        .await
        .expect("ends when its time is up")
        .expect("measured");
    for shape in &compared {
        let errors = shape.direct_errors + shape.reference_errors + shape.candidate_errors;
        assert_eq!(errors, 0, "a request that was not sent did not fail");
        for round in &shape.rounds {
            let per_path = [round.direct.n, round.reference.n, round.candidate.n];
            assert_eq!(per_path, [2; 3], "a round that was cut off is not judged");
        }
    }
    compared.try_into().expect("every shape is listed")
}

/// A candidate that answered 2 s late once ran into the end of the job, which
/// left no verdict at all.
#[tokio::test]
async fn when_the_time_is_up_the_complete_rounds_are_judged() {
    let budget = Duration::from_secs(1);
    let slower = Side {
        cost_ms: SAME.cost_ms * 2.0,
        ..SAME
    };
    let [first, second] = out_of_time(slower, 0, budget).await;
    assert!(first.rounds.len() >= MIN_ROUNDS && first.is_unfinished());
    assert_eq!(first.verdict(), Verdict::Regressed);
    assert!(second.rounds.is_empty());
    assert_eq!(second.verdict(), Verdict::Inconclusive);

    // What used the time up may be in the rounds that are missing.
    let [first, _] = out_of_time(SAME, 0, budget).await;
    assert!(first.rounds.len() >= MIN_ROUNDS && first.is_unfinished());
    assert_eq!(first.verdict(), Verdict::Inconclusive);
}

#[tokio::test]
async fn too_few_rounds_in_time_are_no_verdict() {
    let slower = Side {
        cost_ms: SAME.cost_ms * 2.0,
        ..SAME
    };
    // Used up in the warm-up already.
    for shape in out_of_time(slower, 100_000, Duration::from_millis(50)).await {
        assert!(shape.rounds.is_empty());
        assert_eq!(shape.verdict(), Verdict::Inconclusive);
    }
}

/// They were once dropped with the warm-up's latencies.
#[tokio::test]
async fn a_request_that_fails_in_the_warm_up_counts_and_its_latencies_do_not() {
    let load = Load {
        warmup: 10,
        ..ALONE
    };
    let one = SAME.failing(1);
    let candidate = compared(&fleet(DIRECT, SAME, one), load).await;
    assert_eq!(candidate.candidate_errors, 1);
    let error = candidate.first_error.as_deref();
    assert_eq!(error, Some("candidate, warm-up: refused"));
    assert_eq!(candidate.verdict(), Verdict::Regressed);
    assert_eq!(candidate.rounds.len(), ROUNDS as usize);
    for round in &candidate.rounds {
        assert_eq!(round.candidate.n as u64, load.requests);
    }

    let reference = compared(&fleet(DIRECT, one, SAME), load).await;
    assert_eq!(reference.reference_errors, 1);
    assert_eq!(reference.verdict(), Verdict::Inconclusive);
    let direct = compared(&fleet(DIRECT.failing(1), SAME, SAME), load).await;
    assert_eq!(direct.direct_errors, 1);
    assert_eq!(direct.verdict(), Verdict::Inconclusive);
}

/// What is left of a side whose requests fail is a selection: it proves
/// neither a pass nor a regression.
#[tokio::test]
async fn a_failed_direct_or_reference_request_leaves_the_shape_undecided() {
    let slower = Side {
        cost_ms: SAME.cost_ms * 1.2,
        ..SAME
    };
    for candidate in [SAME, slower] {
        let reference = alone(DIRECT, SAME.failing(1), candidate).await;
        assert_eq!(reference.reference_errors, 1);
        assert_eq!(reference.verdict(), Verdict::Inconclusive);
        for c in &reference.comparisons {
            assert_eq!(c.verdict, Verdict::Inconclusive, "{:?}", c.metric);
        }

        let direct = alone(DIRECT.failing(1), SAME, candidate).await;
        assert_eq!(direct.direct_errors, 1);
        assert_eq!(direct.first_error.as_deref(), Some("direct: refused"));
        assert_eq!(direct.verdict(), Verdict::Inconclusive);
    }
    let down = alone(DIRECT, SAME.failing(u64::MAX), SAME).await;
    assert_eq!(down.verdict(), Verdict::Inconclusive);
}

#[tokio::test]
async fn a_failed_candidate_request_counts_even_without_a_baseline() {
    let all = alone(DIRECT.failing(1), SAME.failing(1), SAME.failing(1)).await;
    assert_eq!(all.verdict(), Verdict::Regressed);
}

fn summary(p50_ms: f64, p95_ms: f64) -> Summary {
    Summary {
        p50_ms,
        p95_ms,
        ..Summary::from_samples(vec![p50_ms]).expect("one sample")
    }
}

fn verdict_of(rounds: Vec<Round>) -> Verdict {
    let mut shape = ShapeComparison {
        shape: Shape::PointLookup,
        callers: 1,
        requests_per_round: 20,
        comparisons: Vec::new(),
        direct_errors: 0,
        reference_errors: 0,
        candidate_errors: 0,
        first_error: None,
        planned_rounds: rounds.len() as u32,
        rounds,
    };
    shape.comparisons = [Metric::AddedP50, Metric::AddedP95]
        .map(|metric| shape.compare(metric))
        .into();
    shape.verdict()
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

/// Rounds in which the reference added nothing measurable were once dropped,
/// and the rest passed a build that was slower in every one of them.
#[test]
fn rounds_the_reference_adds_nothing_in_cannot_be_outvoted_by_the_rest() {
    let round = |direct, reference, candidate| Round {
        direct: summary(direct, direct),
        reference: summary(reference, reference),
        candidate: summary(candidate, candidate),
    };
    let equal = round(1.0, 5.0, 5.0);
    for (hidden, dropped) in [(round(5.0, 5.0, 9.0), 60), (round(6.0, 5.0, 10.0), 94)] {
        let mut rounds = vec![hidden.clone(); dropped];
        rounds.resize(100, equal.clone());
        assert_eq!(verdict_of(rounds), Verdict::Inconclusive, "{dropped}");

        // One such round is ordinary noise on a real host and decides nothing.
        let mut rounds = vec![hidden];
        rounds.resize(100, equal.clone());
        assert_eq!(verdict_of(rounds), Verdict::Pass);
    }
}

#[test]
fn memory_growth_beyond_what_one_build_varies_by_is_a_regression() {
    let verdict = |reference, candidate| PeakRss::between(reference, candidate).verdict;
    assert_eq!(verdict(Some(34), Some(38)), Verdict::Pass);
    assert_eq!(verdict(Some(34), Some(51)), Verdict::Regressed);
}

#[test]
fn a_gateway_that_died_during_the_run_is_part_of_the_verdict() {
    let pids = Pids {
        reference: 1,
        candidate: 2,
    };
    let verdict_without = |gone: u32| PeakRss::of(pids, |pid| (pid != gone).then_some(34)).verdict;
    assert_eq!(verdict_without(pids.candidate), Verdict::Regressed);
    assert_eq!(verdict_without(pids.reference), Verdict::Inconclusive);
}

#[test]
fn a_run_too_short_to_decide_is_refused_up_front() {
    assert!(check_rounds(MIN_ROUNDS as u32 - 1).is_err());
    assert!(check_rounds(MIN_ROUNDS as u32).is_ok());
}
