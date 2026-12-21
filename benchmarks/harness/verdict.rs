//! The load gate's decision: did the candidate build get slower than the
//! reference build, measured side by side on one host?
//!
//! Milliseconds from one machine say nothing about milliseconds from another,
//! so the gate never compares with a stored number. Each round measures both
//! builds and yields one **ratio** of what they add over the direct path; the
//! host's speed divides out of it. The verdict is about the median of those
//! ratios and its confidence interval, not about one lucky or unlucky round.
//!
//! | interval | verdict |
//! |---|---|
//! | entirely above [`NOISE_FLOOR`] | `regressed` — slower beyond host noise |
//! | entirely below [`REGRESSION`] | `pass` — a 50% regression is ruled out |
//! | anything else | `inconclusive` — too noisy to rule one out |
//!
//! `inconclusive` is never a pass: a gate that turns green because the host
//! was noisy catches nothing.

use serde::Serialize;

/// Candidate/reference ratio below which a difference is not claimed to be
/// real. Two runs of the *same* build differ by up to 10% in the median ratio
/// on GitHub-hosted runners (`benchmarks/README.md`, "Load gate"); the floor
/// is twice that.
pub const NOISE_FLOOR: f64 = 1.20;
/// The regression the gate promises to catch: `pass` means the interval
/// excludes it.
pub const REGRESSION: f64 = 1.50;
/// Two-sided chance that the true median ratio lies outside the interval.
const ALPHA: f64 = 0.05;
/// Fewest rounds whose full range already reaches 1 - [`ALPHA`] coverage.
pub const MIN_ROUNDS: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Regressed,
    Inconclusive,
}

impl Verdict {
    /// The verdict of a whole run: one proven regression decides it, and a
    /// run passes only when nothing was left open.
    pub fn worst(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
        verdicts
            .into_iter()
            .fold(Verdict::Pass, |worst, next| match (worst, next) {
                (Verdict::Regressed, _) | (_, Verdict::Regressed) => Verdict::Regressed,
                (Verdict::Inconclusive, _) | (_, Verdict::Inconclusive) => Verdict::Inconclusive,
                _ => Verdict::Pass,
            })
    }
}

/// The median candidate/reference ratio over the rounds, with a
/// distribution-free confidence interval.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct RatioEstimate {
    pub median: f64,
    pub low: f64,
    pub high: f64,
    /// Rounds the estimate rests on.
    pub rounds: usize,
}

impl RatioEstimate {
    /// `None` with fewer than [`MIN_ROUNDS`] finite ratios.
    ///
    /// The interval is the sign-test one: the k-th smallest and k-th largest
    /// ratio. It assumes nothing about the noise, which on a shared runner is
    /// bursts, not a bell curve — a burst that ruins one round moves the ends
    /// by one rank, never by its own size.
    pub fn from_ratios(ratios: &[f64]) -> Option<Self> {
        let mut sorted: Vec<f64> = ratios.iter().copied().filter(|r| r.is_finite()).collect();
        if sorted.len() < MIN_ROUNDS {
            return None;
        }
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let rank = interval_rank(n);
        Some(RatioEstimate {
            median: (sorted[(n - 1) / 2] + sorted[n / 2]) / 2.0,
            low: sorted[rank - 1],
            high: sorted[n - rank],
            rounds: n,
        })
    }

    pub fn verdict(&self) -> Verdict {
        if self.low > NOISE_FLOOR {
            Verdict::Regressed
        } else if self.high < REGRESSION {
            Verdict::Pass
        } else {
            Verdict::Inconclusive
        }
    }
}

/// The largest k for which the k-th smallest and k-th largest of `n` samples
/// bracket the true median with at least 1 - [`ALPHA`] confidence: the median
/// falls below the k-th smallest only when fewer than k samples do, which is
/// a Binomial(n, 1/2) tail.
fn interval_rank(n: usize) -> usize {
    let mut term = 0.5_f64.powi(n as i32);
    let mut tail = term;
    let mut rank = 0;
    while tail <= ALPHA / 2.0 {
        rank += 1;
        term *= (n - rank + 1) as f64 / rank as f64;
        tail += term;
    }
    rank.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A/A ratios of real GitHub-hosted runs: one leg's gateway samples split
    /// into alternating blocks of 50 (`point_lookup`, p50), so both "builds" are
    /// the same process. From the week the absolute gate failed 3 of 3 legs.
    const SAME_BUILD_ON_CI: [[f64; 10]; 3] = [
        [
            1.083, 0.963, 1.159, 1.017, 1.005, 1.040, 1.043, 0.931, 1.118, 0.973,
        ],
        [
            1.142, 0.958, 0.918, 0.992, 1.047, 1.012, 0.884, 0.813, 1.072, 0.970,
        ],
        [
            1.337, 1.035, 1.197, 1.011, 1.032, 1.011, 0.996, 1.020, 1.008, 1.384,
        ],
    ];

    fn verdict(ratios: &[f64]) -> Verdict {
        RatioEstimate::from_ratios(ratios)
            .expect("enough rounds")
            .verdict()
    }

    fn slower(ratios: &[f64], by: f64) -> Vec<f64> {
        ratios.iter().map(|r| r * by).collect()
    }

    #[test]
    fn the_same_build_passes_on_the_runners_that_failed_the_absolute_gate() {
        for ratios in &SAME_BUILD_ON_CI {
            assert_eq!(verdict(ratios), Verdict::Pass, "{ratios:?}");
        }
    }

    #[test]
    fn a_fifty_percent_regression_fails_on_those_same_runners() {
        for ratios in &SAME_BUILD_ON_CI {
            let slowed = slower(ratios, 1.5);
            assert_eq!(verdict(&slowed), Verdict::Regressed, "{slowed:?}");
        }
    }

    #[test]
    fn noise_wide_enough_to_hide_a_regression_is_never_a_pass() {
        let noisy = [0.4, 0.5, 0.7, 0.9, 1.0, 1.1, 1.6, 2.0, 2.4, 3.0];
        assert_eq!(verdict(&noisy), Verdict::Inconclusive);
    }

    /// A burst that ruins a round or two must not decide a 20-round run in
    /// either direction.
    #[test]
    fn a_few_ruined_rounds_do_not_decide_the_run() {
        let mut ratios = vec![1.02; 16];
        ratios.extend([9.0, 7.5, 0.1, 6.0]);
        assert_eq!(verdict(&ratios), Verdict::Pass);
        let mut slowed = vec![1.5; 16];
        slowed.extend([0.2, 0.3, 0.1, 6.0]);
        assert_eq!(verdict(&slowed), Verdict::Regressed);
    }

    #[test]
    fn too_few_usable_rounds_give_no_estimate() {
        assert!(RatioEstimate::from_ratios(&[1.0; MIN_ROUNDS - 1]).is_none());
        let mut ratios = vec![1.0; MIN_ROUNDS - 1];
        ratios.push(f64::NAN);
        assert!(RatioEstimate::from_ratios(&ratios).is_none());
        ratios.push(1.0);
        assert!(RatioEstimate::from_ratios(&ratios).is_some());
    }

    /// Ranks from the published sign-test tables (two-sided 95%).
    #[test]
    fn the_interval_uses_the_sign_test_ranks() {
        for (n, rank) in [(6, 1), (8, 1), (9, 2), (12, 3), (15, 4), (20, 6), (30, 10)] {
            assert_eq!(interval_rank(n), rank, "n = {n}");
        }
    }

    #[test]
    fn one_regression_decides_a_run_and_an_open_question_blocks_a_pass() {
        use Verdict::{Inconclusive, Pass, Regressed};
        assert_eq!(Verdict::worst([Pass, Pass]), Pass);
        assert_eq!(Verdict::worst([Pass, Inconclusive]), Inconclusive);
        assert_eq!(Verdict::worst([Inconclusive, Regressed, Pass]), Regressed);
    }
}
