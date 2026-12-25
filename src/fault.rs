//! The test-faults hook (spec 7.3). Only a build with the cargo feature `test-faults`
//! reads the variable; the released program does not contain its name.

#[cfg(feature = "test-faults")]
pub fn raw_stage(rel: &str) -> bool {
    std::env::var("PIISCRUB_TEST_FAULT")
        .ok()
        .and_then(|v| v.strip_prefix("raw-stage:").map(|p| p == rel))
        .unwrap_or(false)
}

#[cfg(not(feature = "test-faults"))]
pub fn raw_stage(_rel: &str) -> bool {
    false
}

/// A value to add to the map at `point` of a strip, after convergence, to test that the
/// publish gate does not depend on the order of work (ruling R35 a): `names` once the
/// names are final, `publish` just before the gate.
#[cfg(feature = "test-faults")]
pub fn late_value(point: &str) -> Option<String> {
    let v = std::env::var("PIISCRUB_TEST_FAULT").ok()?;
    let rest = v.strip_prefix("late-")?.strip_prefix(point)?;
    Some(rest.strip_prefix(':')?.to_string())
}

#[cfg(not(feature = "test-faults"))]
pub fn late_value(_point: &str) -> Option<String> {
    None
}

/// Panic while processing the item `rel`, to test the panic hook (spec 13, R24): at
/// once for `panic:`, or only after every file has been read (`names_final`) for
/// `panic-final:`.
#[cfg(feature = "test-faults")]
pub fn panic_point(rel: &str, names_final: bool) {
    let hit = std::env::var("PIISCRUB_TEST_FAULT").is_ok_and(|v| {
        v.strip_prefix("panic:") == Some(rel)
            || names_final && v.strip_prefix("panic-final:") == Some(rel)
    });
    if hit {
        panic!("test fault");
    }
}

#[cfg(not(feature = "test-faults"))]
pub fn panic_point(_rel: &str, _names_final: bool) {}

/// Panic in a worker of `--jobs` while it reads a file whose path ends in the parts
/// after `panic-worker:`.
#[cfg(feature = "test-faults")]
pub fn panic_in_job(path: &std::path::Path) {
    let hit = std::env::var("PIISCRUB_TEST_FAULT").is_ok_and(|v| {
        v.strip_prefix("panic-worker:")
            .is_some_and(|p| path.ends_with(p))
    });
    if hit {
        panic!("test fault");
    }
}

#[cfg(not(feature = "test-faults"))]
pub fn panic_in_job(_path: &std::path::Path) {}

/// The schedules `PIISCRUB_TEST_SCHED` forces on the workers of `--jobs`, so that a
/// fault in the order shows every time and not once in many runs: `head-slow` (each
/// list's first job ends last), `tail-first` (the later a job, the sooner it ends),
/// `seed:<n>` (a delay made from the seed and the job's place) and `ahead` (every job
/// given out has ended before the run takes its next item).
#[cfg(feature = "test-faults")]
fn schedule() -> Option<String> {
    std::env::var("PIISCRUB_TEST_SCHED").ok()
}

/// Called by a worker before the job at place `at` of its list.
#[cfg(feature = "test-faults")]
pub fn schedule_job(at: usize) {
    let micros = match schedule().as_deref() {
        Some("head-slow") if at == 0 => 300_000,
        Some("tail-first") => 300 * (16 - at as u64 % 16),
        Some(s) => match s.strip_prefix("seed:").and_then(|n| n.parse::<u64>().ok()) {
            Some(n) => {
                (at as u64 + 1)
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(n.wrapping_mul(0xbf58_476d_1ce4_e5b9))
                    .rotate_left(29)
                    .wrapping_mul(0x94d0_49bb_1331_11eb)
                    >> 53
            }
            None => 0,
        },
        None => 0,
    };
    std::thread::sleep(std::time::Duration::from_micros(micros));
}

#[cfg(not(feature = "test-faults"))]
pub fn schedule_job(_at: usize) {}

/// Called by the run before it takes an item.
#[cfg(feature = "test-faults")]
pub fn schedule_turn() {
    if schedule().as_deref() == Some("ahead") {
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[cfg(not(feature = "test-faults"))]
pub fn schedule_turn() {}
