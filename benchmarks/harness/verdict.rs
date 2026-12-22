//! The load gate's decision: did the candidate build get slower than the
//! reference build, measured side by side on one host?
//!
//! Milliseconds from one machine say nothing about milliseconds from another,
//! so the gate never compares with a stored number. Each round measures both
//! builds and yields one **ratio**; the host's speed divides out of it. The
//! verdict is about the median of those ratios and its confidence interval,
//! not about one lucky or unlucky round.
//!
//! | interval | verdict |
//! |---|---|
//! | entirely above [`NOISE_FLOOR`] | `regressed` — slower beyond host noise |
//! | entirely below [`LIMIT`] | `pass` — a slowdown of that size is ruled out |
//! | anything else | `inconclusive` — too noisy to rule one out |
//!
//! `inconclusive` is never a pass: a gate that turns green because the host
//! was noisy catches nothing.

use serde::Serialize;

/// Ratio up to which a difference is not claimed to be real: the same code
/// against itself comes out up to 5% apart in the median ratio
/// (`benchmarks/README.md`, "Load gate").
pub const NOISE_FLOOR: f64 = 1.05;
/// The slowdown the gate promises to catch: `pass` means the interval
/// excludes it.
pub const LIMIT: f64 = 1.15;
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
    /// The interval's ends. Infinite (`null` in the result file) when too many
    /// rounds have no ratio to bound that side.
    pub low: f64,
    pub high: f64,
    /// Rounds that have a ratio.
    pub rounds: usize,
}

impl RatioEstimate {
    /// `None` with fewer than [`MIN_ROUNDS`] finite ratios.
    ///
    /// The interval is the sign-test one: the k-th smallest and k-th largest
    /// ratio. It assumes nothing about the noise, which on a shared runner is
    /// bursts, not a bell curve — a burst that ruins one round moves the ends
    /// by one rank, never by its own size.
    ///
    /// A round without a finite ratio is not left out, which would let the
    /// rest decide without it. It may lie anywhere, so it counts as below all
    /// others for the lower end and as above all others for the upper one: a
    /// few widen the interval, many leave it open.
    pub fn from_ratios(ratios: &[f64]) -> Option<Self> {
        let mut known: Vec<f64> = ratios.iter().copied().filter(|r| r.is_finite()).collect();
        if known.len() < MIN_ROUNDS {
            return None;
        }
        known.sort_by(f64::total_cmp);
        let unknown = ratios.len() - known.len();
        let rank = interval_rank(ratios.len());
        let end = |index: Option<usize>| index.and_then(|i| known.get(i)).copied();
        Some(RatioEstimate {
            median: (known[(known.len() - 1) / 2] + known[known.len() / 2]) / 2.0,
            low: end((rank - 1).checked_sub(unknown)).unwrap_or(f64::NEG_INFINITY),
            high: end(Some(ratios.len() - rank)).unwrap_or(f64::INFINITY),
            rounds: known.len(),
        })
    }

    pub fn verdict(&self) -> Verdict {
        if self.low > NOISE_FLOOR {
            Verdict::Regressed
        } else if self.high < LIMIT {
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
///
/// Its terms are kept as logarithms: the first one is `0.5^n`, which is zero
/// as an `f64` from 1,075 rounds on, and every product of it stays zero.
fn interval_rank(n: usize) -> usize {
    let mut ln_term = -(n as f64) * std::f64::consts::LN_2;
    let mut tail = ln_term.exp();
    let mut rank = 0;
    while tail <= ALPHA / 2.0 {
        rank += 1;
        ln_term += ((n - rank + 1) as f64 / rank as f64).ln();
        tail += ln_term.exp();
    }
    rank.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(ratios: &[f64]) -> Verdict {
        RatioEstimate::from_ratios(ratios)
            .expect("enough rounds")
            .verdict()
    }

    /// Rounds of one build against itself on a busy host: most within a few
    /// percent, some far off in either direction.
    fn same_build() -> Vec<f64> {
        let near = (0..80).map(|i| 0.92 + 0.002 * f64::from(i));
        let bursts = [0.3, 0.5, 0.6, 0.7, 0.8, 1.2, 1.4, 1.7, 2.5, 6.0];
        near.chain(bursts).chain(bursts).collect()
    }

    fn slower(by: f64) -> Vec<f64> {
        same_build().iter().map(|ratio| ratio * by).collect()
    }

    #[test]
    fn the_same_build_passes_and_a_slowdown_at_the_limit_regresses() {
        assert_eq!(verdict(&same_build()), Verdict::Pass);
        assert_eq!(verdict(&slower(LIMIT)), Verdict::Regressed);
        assert_eq!(verdict(&slower(2.0)), Verdict::Regressed);
        assert_eq!(
            verdict(&slower(0.5)),
            Verdict::Pass,
            "faster is no regression"
        );
    }

    #[test]
    fn noise_wide_enough_to_hide_a_slowdown_is_never_a_pass() {
        let noisy = [0.4, 0.5, 0.7, 0.9, 1.0, 1.1, 1.6, 2.0, 2.4, 3.0];
        assert_eq!(verdict(&noisy), Verdict::Inconclusive);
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

    /// Dropping them once let six ties out of 100 rounds pass a slower build.
    #[test]
    fn rounds_without_a_ratio_widen_the_interval_instead_of_dropping_out() {
        let with_unknown = |ratio: f64, unknown: usize| {
            let mut ratios = vec![ratio; 100 - unknown];
            ratios.extend(vec![f64::NAN; unknown]);
            verdict(&ratios)
        };
        // 40 is the rank of 100 rounds: fewer unknown ones move neither end
        // past the known ratios.
        for (unknown, same, slower) in [
            (0, Verdict::Pass, Verdict::Regressed),
            (39, Verdict::Pass, Verdict::Regressed),
            (40, Verdict::Inconclusive, Verdict::Inconclusive),
            (94, Verdict::Inconclusive, Verdict::Inconclusive),
        ] {
            assert_eq!(with_unknown(1.0, unknown), same, "{unknown} unknown");
            assert_eq!(with_unknown(1.5, unknown), slower, "{unknown} unknown");
        }
    }

    /// Ranks from the published sign-test tables (two-sided 95%).
    #[test]
    fn the_interval_uses_the_sign_test_ranks() {
        for (n, rank) in [
            (6, 1),
            (8, 1),
            (9, 2),
            (12, 3),
            (20, 6),
            (40, 14),
            (100, 40),
        ] {
            assert_eq!(interval_rank(n), rank, "n = {n}");
        }
    }

    /// Exact ranks, from integer arithmetic.
    #[test]
    fn the_interval_is_found_for_any_number_of_rounds() {
        for (n, rank) in [(1_000, 469), (1_100, 518), (2_000, 956), (5_000, 2_431)] {
            assert_eq!(interval_rank(n), rank, "n = {n}");
        }
        assert_eq!(verdict(&vec![1.0; 2_000]), Verdict::Pass);
    }

    #[test]
    fn one_regression_decides_a_run_and_an_open_question_blocks_a_pass() {
        use Verdict::{Inconclusive, Pass, Regressed};
        assert_eq!(Verdict::worst([Pass, Pass]), Pass);
        assert_eq!(Verdict::worst([Pass, Inconclusive]), Inconclusive);
        assert_eq!(Verdict::worst([Inconclusive, Regressed, Pass]), Regressed);
    }
}
