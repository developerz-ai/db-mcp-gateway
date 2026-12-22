//! Warnings for a memory limit that what the gateway may come to use can pass.
//! Nothing is sized from the limit: which answers are refused must not depend
//! on where a pod happens to run.

use std::path::Path;

use db_mcp_gateway::exec::answer_memory::BESIDE_ANSWERS_BYTES;

const MIB: usize = 1024 * 1024;
const CGROUPS: &str = "/sys/fs/cgroup";

/// glibc's: a buffer from this size on goes back to the system when freed. Set,
/// it stays; unset, it rises to 32 MiB, and what is smaller is kept.
const MMAP_THRESHOLD: &str = "MALLOC_MMAP_THRESHOLD_";
const MAX_THRESHOLD: usize = 4 * MIB;
/// glibc's: how many heaps it spreads small buffers over, 8 for each core by
/// default. Each keeps what it once had, and results made of tiny values are
/// nothing but small buffers: measured, two callers reading such results left
/// 440 MiB in use with the default and 180 with two heaps.
const ARENA_MAX: &str = "MALLOC_ARENA_MAX";
const MAX_ARENAS: usize = 2;
/// Under this limit what glibc keeps can be what is missing.
const ROOMY: usize = 1024 * MIB;

/// Warn when `answer_memory` and what the gateway needs beside answers pass
/// the memory limit of its cgroup, or when a small one has to hold what glibc
/// keeps as well.
pub(crate) fn warn_if_tight(answer_memory: usize) {
    let Some(limit) = cgroup_limit() else {
        return;
    };
    if cfg!(target_env = "gnu") && limit < ROOMY && !gives_back(|name| std::env::var(name).ok()) {
        tracing::warn!(
            limit_mib = limit / MIB,
            "{MMAP_THRESHOLD} is not set or above 4 MiB, or {ARENA_MAX} is not set or above 2: \
             glibc then keeps freed buffers, and ANSWER_MEMORY_MIB no longer bounds what answers \
             take. Set {MMAP_THRESHOLD}=1048576 and {ARENA_MAX}=2"
        );
    }
    let needed = answer_memory.saturating_add(BESIDE_ANSWERS_BYTES);
    if needed > limit {
        tracing::warn!(
            limit_mib = limit / MIB,
            needed_mib = needed / MIB,
            answer_memory_mib = answer_memory / MIB,
            "the memory limit leaves no room for ANSWER_MEMORY_MIB, the SQL guard and the rows \
             databases send: raise the limit, or the kernel may kill the gateway under load"
        );
    }
}

/// Whether the environment makes glibc return large buffers, and keep few
/// heaps of small ones.
fn gives_back(var: impl Fn(&str) -> Option<String>) -> bool {
    let tunables = var("GLIBC_TUNABLES").unwrap_or_default();
    let set = |name: &str, tunable: &str| -> Option<usize> {
        let tunable = tunables.split(':').find_map(|t| t.strip_prefix(tunable));
        var(name).as_deref().or(tunable)?.parse().ok()
    };
    let threshold = set(MMAP_THRESHOLD, "glibc.malloc.mmap_threshold=");
    // 0 is glibc's word for its default.
    let arenas = set(ARENA_MAX, "glibc.malloc.arena_max=");
    threshold.is_some_and(|bytes| bytes <= MAX_THRESHOLD)
        && arenas.is_some_and(|count| (1..=MAX_ARENAS).contains(&count))
}

/// The memory limit of this process's cgroup (v2), if it has one. In a
/// container that is the root it sees.
fn cgroup_limit() -> Option<usize> {
    let membership = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let own = Path::new(CGROUPS).join(own_cgroup(&membership)?);
    [own.as_path(), Path::new(CGROUPS)]
        .iter()
        .find_map(|dir| limit_of(&std::fs::read_to_string(dir.join("memory.max")).ok()?))
}

/// The path in `/proc/self/cgroup`'s v2 line, `0::/path`.
fn own_cgroup(membership: &str) -> Option<&str> {
    let v2 = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?;
    Some(v2.trim_start_matches('/'))
}

/// A `memory.max`: bytes, or `max` for no limit.
fn limit_of(memory_max: &str) -> Option<usize> {
    memory_max.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_low_threshold_and_few_arenas_give_buffers_back() {
        let with = |vars: &[(&str, &str)]| {
            gives_back(|asked| {
                let (_, value) = vars.iter().find(|(name, _)| *name == asked)?;
                Some((*value).to_string())
            })
        };
        let threshold = |value| with(&[(MMAP_THRESHOLD, value), (ARENA_MAX, "2")]);
        assert!(threshold("1048576"));
        assert!(!threshold("33554432"), "keeps what is smaller");
        assert!(!threshold("1M"), "glibc reads a number");
        let arenas = |value| with(&[(MMAP_THRESHOLD, "1048576"), (ARENA_MAX, value)]);
        assert!(arenas("1"));
        assert!(!arenas("64"), "each keeps its own");
        assert!(!arenas("0"), "the default");
        assert!(!with(&[(MMAP_THRESHOLD, "1048576")]));
        assert!(!with(&[(ARENA_MAX, "2")]));
        let tunables = "glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576";
        assert!(with(&[("GLIBC_TUNABLES", tunables)]));
        assert!(!with(&[("GLIBC_TUNABLES", "glibc.malloc.arena_max=2")]));
    }

    #[test]
    fn a_limit_is_read_and_none_is_none() {
        assert_eq!(limit_of("536870912\n"), Some(512 * MIB));
        assert_eq!(limit_of("max\n"), None);
        assert_eq!(own_cgroup("0::/\n"), Some(""));
        assert_eq!(
            own_cgroup("0::/user.slice/a.scope\n"),
            Some("user.slice/a.scope")
        );
        assert_eq!(own_cgroup("4:memory:/docker/1\n"), None);
    }
}
