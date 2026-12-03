//! D8 (deployability): the task heartbeat staleness — a dead background
//! loop is visible. Before, a dead refresh loop froze the catalog with
//! `/healthz` "ok" (last_error stays None when the loop is dead, not
//! when the registry errs); the beat is the loop's pulse.

use siros_issuer_service::api::TaskBeats;
use std::sync::atomic::AtomicI64;
use std::sync::atomic::Ordering;

fn beats(now: i64, refresh_age: i64, sweep_age: i64, refresh_interval: i64) -> TaskBeats {
    TaskBeats {
        refresh: AtomicI64::new(now - refresh_age),
        sweep: AtomicI64::new(now - sweep_age),
        refresh_interval_seconds: refresh_interval,
        sweep_interval_seconds: 60,
    }
}

#[test]
fn a_beat_older_than_twice_the_interval_is_stale() {
    let now = 1_000_000;
    // The refresh beat is 11s old with a 5s interval: the loop died
    // mid-flight (a live loop beats every 5s).
    assert!(beats(now, 11, 1, 5).stale(now), "11 > 2×5: dead");
    // 3s old with a 5s interval: alive (the first tick sleeps the
    // full interval before beating, so up to 2× is within life).
    assert!(!beats(now, 3, 1, 5).stale(now), "3 < 2×5: alive");
}

#[test]
fn a_disabled_loop_is_never_stale() {
    let now = 1_000_000;
    // refresh off (interval 0), the sweep beat fresh.
    assert!(!beats(now, 999_999, 1, 0).stale(now));
    // The sweep loop died instead (beat ancient, interval 60).
    let dead_sweep = TaskBeats {
        refresh: AtomicI64::new(now),
        sweep: AtomicI64::new(0),
        refresh_interval_seconds: 0,
        sweep_interval_seconds: 60,
    };
    assert!(dead_sweep.stale(now), "the sweeper died: nothing purges");
}

#[test]
fn the_ordering_is_relaxed_but_consistent() {
    // The beats use Relaxed ordering everywhere; a concurrent store
    // then read on the same atomic is still coherent (atomicity holds;
    // staleness only needs an approximate clock).
    let tasks = TaskBeats::default();
    assert_eq!(tasks.refresh.load(Ordering::Relaxed), 0);
    tasks.refresh.store(42, Ordering::Relaxed);
    assert_eq!(tasks.refresh.load(Ordering::Relaxed), 42);
}
