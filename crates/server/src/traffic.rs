//! Bounded, paced traffic against an explicitly selected synthetic TLS service.
//!
//! Results describe client observations, not platform or recovery qualification.

use std::{
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use moirai_network::{AdministrationRequest, AdministrationResponse, AdmissionRejection};
use moirai_query_language::{StatementKind, parse};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{config::read_secret_file, operator};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    schema_version: u32,
    duration_millis: u64,
    rate_per_second: u64,
    concurrency: usize,
    request_timeout_millis: u64,
    max_start_lag_millis: u64,
    queries: Vec<WorkItem>,
    #[serde(default, deserialize_with = "decode_maintenance")]
    maintenance: Option<Maintenance>,
    #[serde(default, deserialize_with = "decode_cycles")]
    connection_cycles: Option<u64>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Maintenance {
    Snapshot,
}

fn decode_maintenance<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Maintenance>, D::Error> {
    Maintenance::deserialize(decoder).map(Some)
}

fn decode_cycles<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(decoder).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkItem {
    category: Category,
    weight: u64,
    query: String,
    expected_count: usize,
    expected_sha256: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Category {
    Read,
    Write,
    Analytical,
}

impl Spec {
    fn validate(&self) -> Result<u64, ()> {
        if !matches!(
            (
                self.schema_version,
                self.maintenance,
                self.connection_cycles
            ),
            (1 | 5, None, None)
                | (2, Some(Maintenance::Snapshot), None)
                | (3, None, Some(1..=10_000_000))
        ) || !(50..=86_400_000).contains(&self.duration_millis)
            || !(1..=100_000).contains(&self.rate_per_second)
            || !(1..=128).contains(&self.concurrency)
            || !(1..=60_000).contains(&self.request_timeout_millis)
            || !(1..=1000).contains(&self.max_start_lag_millis)
            || self.queries.is_empty()
            || self.queries.len() > 32
        {
            return Err(());
        }
        let count = self
            .duration_millis
            .checked_mul(self.rate_per_second)
            .ok_or(())?
            .div_ceil(1000);
        if count > 10_000_000 || (self.maintenance.is_some() && (count < 3 || self.concurrency < 2))
        {
            return Err(());
        }
        if self.connection_cycles.is_some() && self.concurrency > 127 {
            return Err(());
        }
        let mut weight = 0;
        for query in &self.queries {
            if !(1..=100).contains(&query.weight)
                || query.query.len() > 4096
                || query.expected_count > 32
                || query.expected_sha256.len() != 64
                || !query
                    .expected_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(());
            }
            let statement = parse(&query.query).map_err(|_| ())?.kind;
            let valid = match query.category {
                Category::Write => matches!(
                    statement,
                    StatementKind::Insert { .. } | StatementKind::EmbedStore { .. }
                ),
                Category::Read | Category::Analytical => matches!(
                    statement,
                    StatementKind::Select { .. }
                        | StatementKind::Neighbors { .. }
                        | StatementKind::Similar { .. }
                        | StatementKind::FindNode { .. }
                ),
            };
            if !valid {
                return Err(());
            }
            weight += query.weight;
        }
        if weight != 100 {
            return Err(());
        }
        Ok(count)
    }

    fn query(&self, index: u64) -> &WorkItem {
        // Coprime permutation spreads categories over each exact 100-slot cycle.
        let slot = (index % 100 * 37) % 100;
        let mut upper = 0;
        for query in &self.queries {
            upper += query.weight;
            if slot < upper {
                return query;
            }
        }
        unreachable!("validated weights cover every slot")
    }
}

#[derive(Default)]
struct Measurements {
    succeeded: u64,
    failed: u64,
    mismatched: u64,
    admission_rejections: [u64; 2],
    categories: [u64; 3],
    latencies: Vec<u64>,
    max_start_lag_micros: u64,
}

impl Measurements {
    fn merge(&mut self, values: Self) {
        self.succeeded += values.succeeded;
        self.failed += values.failed;
        self.mismatched += values.mismatched;
        for (destination, value) in self
            .admission_rejections
            .iter_mut()
            .zip(values.admission_rejections)
        {
            *destination += value;
        }
        for (destination, value) in self.categories.iter_mut().zip(values.categories) {
            *destination += value;
        }
        self.latencies.extend(values.latencies);
        self.max_start_lag_micros = self.max_start_lag_micros.max(values.max_start_lag_micros);
    }
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

#[derive(serde::Serialize)]
struct SnapshotObservation {
    started_micros: u64,
    finished_micros: u64,
    successful_before_start: u64,
    successful_at_finish: u64,
    wal_position: u64,
}

fn observe_snapshot(
    start: Instant,
    end: Instant,
    aborted: &AtomicBool,
    successful: &AtomicU64,
    snapshot: &impl Fn() -> Result<u64, ()>,
) -> Result<SnapshotObservation, ()> {
    let before = loop {
        if aborted.load(Ordering::Relaxed) || Instant::now() >= end {
            return Err(());
        }
        let count = successful.load(Ordering::Acquire);
        if count > 0 {
            break count;
        }
        thread::sleep(Duration::from_millis(1));
    };
    let started = micros(start.elapsed());
    let wal_position = snapshot()?;
    let finished = micros(start.elapsed());
    let after = successful.load(Ordering::Acquire);
    if Instant::now() >= end {
        return Err(());
    }
    Ok(SnapshotObservation {
        started_micros: started,
        finished_micros: finished,
        successful_before_start: before,
        successful_at_finish: after,
        wal_position,
    })
}

#[derive(serde::Serialize)]
struct ChurnObservation {
    scope: &'static str,
    request_timeout_millis: u64,
    first_started_micros: Option<u64>,
    last_started_micros: u64,
    last_returned_micros: u64,
    planned_cycles: u64,
    attempted_cycles: u64,
    successful_cycles: u64,
    failed_or_uncertain_cycles: u64,
    returned_cycles: u64,
    max_start_lag_micros: u64,
}

fn wait_until(deadline: Instant, aborted: &AtomicBool) {
    while Instant::now() < deadline && !aborted.load(Ordering::Relaxed) {
        thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10)),
        );
    }
}

fn observe_churn(
    spec: &Spec,
    start: Instant,
    end: Instant,
    aborted: &AtomicBool,
    cycle: &(impl Fn(u64) -> Result<(), ()> + Sync),
) -> ChurnObservation {
    let planned = spec.connection_cycles.unwrap_or(0);
    let mut result = ChurnObservation {
        scope: "fresh_tls_liveness_client_calls",
        request_timeout_millis: spec.request_timeout_millis,
        first_started_micros: None,
        last_started_micros: 0,
        last_returned_micros: 0,
        planned_cycles: planned,
        attempted_cycles: 0,
        successful_cycles: 0,
        failed_or_uncertain_cycles: 0,
        returned_cycles: 0,
        max_start_lag_micros: 0,
    };
    for index in 0..planned {
        // Bounds validated by Spec keep both products below u64::MAX.
        let slot_millis = index * spec.duration_millis;
        let due = start
            + Duration::from_nanos(
                (slot_millis / planned) * 1_000_000 + (slot_millis % planned) * 1_000_000 / planned,
            );
        wait_until(due, aborted);
        let now = Instant::now();
        if aborted.load(Ordering::Relaxed) {
            break;
        }
        let lag = now.saturating_duration_since(due);
        result.max_start_lag_micros = result.max_start_lag_micros.max(micros(lag));
        if now >= end || lag > Duration::from_millis(spec.max_start_lag_millis) {
            aborted.store(true, Ordering::Relaxed);
            break;
        }
        result
            .first_started_micros
            .get_or_insert(micros(now.saturating_duration_since(start)));
        result.last_started_micros = micros(now.saturating_duration_since(start));
        result.attempted_cycles += 1;
        if cycle(index).is_ok() {
            result.successful_cycles += 1;
        } else {
            result.failed_or_uncertain_cycles += 1;
        }
        result.returned_cycles += 1;
        result.last_returned_micros = micros(start.elapsed());
    }
    result
}

#[cfg(test)]
fn generate(
    spec: &Spec,
    perform: &(impl Fn(u64, &WorkItem) -> Result<bool, ()> + Sync),
    snapshot: &(impl Fn() -> Result<u64, ()> + Sync),
) -> Result<Value, ()> {
    generate_with_churn(spec, perform, snapshot, &|_| Err(()))
}

#[cfg(test)]
fn generate_with_churn(
    spec: &Spec,
    perform: &(impl Fn(u64, &WorkItem) -> Result<bool, ()> + Sync),
    snapshot: &(impl Fn() -> Result<u64, ()> + Sync),
    cycle: &(impl Fn(u64) -> Result<(), ()> + Sync),
) -> Result<Value, ()> {
    generate_with_outcomes(
        spec,
        &|index, query| perform(index, query).map_err(|()| None),
        snapshot,
        cycle,
    )
}

fn observe_queries(
    spec: &Spec,
    worker: usize,
    planned: u64,
    window: (Instant, Instant),
    aborted: &AtomicBool,
    successful: &AtomicU64,
    perform: &(impl Fn(u64, &WorkItem) -> Result<bool, Option<AdmissionRejection>> + Sync),
) -> Result<Measurements, ()> {
    let (start, end) = window;
    let mut values = Measurements::default();
    for index in (u64::try_from(worker).map_err(|_| ())?..planned).step_by(spec.concurrency) {
        let due = start + Duration::from_nanos(index * 1_000_000_000 / spec.rate_per_second);
        wait_until(due, aborted);
        let now = Instant::now();
        if aborted.load(Ordering::Relaxed) {
            break;
        }
        let lag = now.saturating_duration_since(due);
        values.max_start_lag_micros = values.max_start_lag_micros.max(micros(lag));
        if now >= end || lag > Duration::from_millis(spec.max_start_lag_millis) {
            aborted.store(true, Ordering::Relaxed);
            break;
        }
        let query = spec.query(index);
        let category = match query.category {
            Category::Read => 0,
            Category::Write => 1,
            Category::Analytical => 2,
        };
        values.categories[category] += 1;
        match perform(index, query) {
            Ok(true) => {
                values.succeeded += 1;
                successful.fetch_add(1, Ordering::Release);
            }
            Ok(false) => values.mismatched += 1,
            Err(Some(reason)) if spec.schema_version == 5 => {
                let index = match reason {
                    AdmissionRejection::ConcurrencyLimit => 0,
                    AdmissionRejection::RateLimit => 1,
                };
                values.admission_rejections[index] += 1;
            }
            Err(_) => values.failed += 1,
        }
        // Scheduled-to-terminal latency includes generator queueing.
        values.latencies.push(micros(due.elapsed()));
    }
    Ok::<_, ()>(values)
}

fn generate_with_outcomes(
    spec: &Spec,
    perform: &(impl Fn(u64, &WorkItem) -> Result<bool, Option<AdmissionRejection>> + Sync),
    snapshot: &(impl Fn() -> Result<u64, ()> + Sync),
    cycle: &(impl Fn(u64) -> Result<(), ()> + Sync),
) -> Result<Value, ()> {
    let planned = spec.validate()?;
    let start = Instant::now()
        .checked_add(Duration::from_millis(50))
        .ok_or(())?;
    let end = start
        .checked_add(Duration::from_millis(spec.duration_millis))
        .ok_or(())?;
    let aborted = AtomicBool::new(false);
    let successful = AtomicU64::new(0);
    let (measurements, maintenance, churn) = thread::scope(|scope| {
        let churn = if spec.connection_cycles.is_some() {
            Some(
                thread::Builder::new()
                    .spawn_scoped(scope, || observe_churn(spec, start, end, &aborted, cycle))
                    .map_err(|_| ())?,
            )
        } else {
            None
        };
        let maintenance = if spec.maintenance.is_some() {
            Some(
                thread::Builder::new()
                    .spawn_scoped(scope, || {
                        let result = observe_snapshot(start, end, &aborted, &successful, snapshot);
                        if result.is_err() {
                            aborted.store(true, Ordering::Relaxed);
                        }
                        result
                    })
                    .map_err(|_| ())?,
            )
        } else {
            None
        };
        let mut workers = Vec::with_capacity(spec.concurrency);
        for worker in 0..spec.concurrency {
            let aborted = &aborted;
            let successful = &successful;
            workers.push(
                thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        observe_queries(
                            spec,
                            worker,
                            planned,
                            (start, end),
                            aborted,
                            successful,
                            perform,
                        )
                    })
                    .map_err(|_| {
                        aborted.store(true, Ordering::Relaxed);
                    })?,
            );
        }
        let mut total = Measurements::default();
        for worker in workers {
            let values = worker.join().map_err(|_| ())??;
            total.merge(values);
        }
        let maintenance = maintenance
            .map(|worker| worker.join().map_err(|_| ())?)
            .transpose()?;
        if maintenance
            .as_ref()
            .is_some_and(|value| value.successful_at_finish >= total.succeeded)
        {
            return Err(());
        }
        let churn = churn
            .map(|worker| worker.join().map_err(|_| ()))
            .transpose()?;
        Ok::<_, ()>((total, maintenance, churn))
    })?;
    wait_until(end, &aborted);
    let rejections = measurements.admission_rejections;
    let mut report = traffic_report(start, planned, measurements, maintenance)?;
    if spec.schema_version == 5 {
        retain_admission_rejections(&mut report, rejections);
    }
    if let Some(churn) = churn {
        let passed = report["passed"] == true
            && churn.successful_cycles == churn.planned_cycles
            && churn.failed_or_uncertain_cycles == 0
            && churn.last_returned_micros
                <= (spec.duration_millis + spec.request_timeout_millis) * 1000;
        report["schema_version"] = json!(3);
        report["connection_churn"] = json!(churn);
        report["passed"] = json!(passed);
    }
    Ok(report)
}

fn retain_admission_rejections(report: &mut Value, rejections: [u64; 2]) {
    report["schema_version"] = json!(5);
    report["admission_rejections"] =
        json!({"concurrency_limit": rejections[0], "rate_limit": rejections[1]});
    report["passed"] = json!(
        report["passed"] == true
            && report["successful_requests"]
                .as_u64()
                .is_some_and(|count| count > 0)
            && rejections.iter().sum::<u64>() > 0
    );
}

fn traffic_report(
    start: Instant,
    planned: u64,
    measurements: Measurements,
    maintenance: Option<SnapshotObservation>,
) -> Result<Value, ()> {
    let mut latencies = measurements.latencies;
    latencies.sort_unstable();
    let percentile = |percent: usize| {
        latencies
            .get((latencies.len() * percent).div_ceil(100).saturating_sub(1))
            .copied()
            .unwrap_or(0)
    };
    let completed = measurements.succeeded
        + measurements.failed
        + measurements.mismatched
        + measurements.admission_rejections.iter().sum::<u64>();
    let mut report = json!({
        "schema_version": 1, "kind": "moirai-traffic-result",
        "scope": "client_observations", "planned_requests": planned,
        "offered_requests": completed, "completed_requests": completed,
        "successful_requests": measurements.succeeded,
        "failed_or_uncertain_requests": measurements.failed,
        "result_mismatches": measurements.mismatched,
        "unoffered_requests": planned - completed,
        "read_requests": measurements.categories[0], "write_requests": measurements.categories[1],
        "analytical_requests": measurements.categories[2],
        "elapsed_millis": u64::try_from(start.elapsed().as_millis()).map_err(|_| ())?,
        "max_start_lag_micros": measurements.max_start_lag_micros,
        "latency_micros": {"count": completed, "p50": percentile(50), "p95": percentile(95), "p99": percentile(99), "maximum": latencies.last().copied().unwrap_or(0)},
        "passed": completed == planned && measurements.failed == 0 && measurements.mismatched == 0
    });
    if let Some(maintenance) = maintenance {
        report["schema_version"] = json!(2);
        report["snapshot"] = json!(maintenance);
    }
    Ok(report)
}

/// Runs paced synthetic queries with protected configuration and expected results.
///
/// Arguments are an operator TLS configuration path and a protected traffic spec.
/// Returns 0 for a completed matching workload, 1 for incomplete/mismatching or
/// uncertain work, 2 for invalid input/execution, and 3 for output failure.
/// No request is retried, including a write with an uncertain terminal outcome.
pub fn run(arguments: impl IntoIterator<Item = OsString>) -> u8 {
    let execute = || -> Result<Value, ()> {
        let mut arguments = arguments.into_iter();
        let config = PathBuf::from(arguments.next().ok_or(())?);
        let path = PathBuf::from(arguments.next().ok_or(())?);
        if arguments.next().is_some() || !operator::absolute(&path) {
            return Err(());
        }
        let bytes = read_secret_file(&path).map_err(|_| ())?;
        if bytes.expose_secret().len() > 128 * 1024 {
            return Err(());
        }
        let spec: Spec = serde_json::from_slice(bytes.expose_secret()).map_err(|_| ())?;
        spec.validate()?;
        let connection = operator::client(&config)?;
        let client = connection.traffic_client(Duration::from_millis(spec.request_timeout_millis));
        generate_with_outcomes(
            &spec,
            &|index, query| {
                let items = client
                    .execute(format!("traffic-{index}"), query.query.clone())
                    .map_err(|error| error.admission_rejection())?;
                let digest = format!(
                    "{:x}",
                    Sha256::digest(serde_json::to_vec(&items).map_err(|_| None)?)
                );
                Ok(items.len() == query.expected_count && digest == query.expected_sha256)
            },
            &|| match client
                .administer("traffic-snapshot", AdministrationRequest::Snapshot {})
                .map_err(|_| ())?
            {
                AdministrationResponse::Snapshot { wal_position } => Ok(wal_position),
                _ => Err(()),
            },
            &|index| {
                // Client::liveness creates one fresh TLS socket and drops it before
                // returning. These client observations do not establish server cleanup.
                let status = client
                    .liveness(format!("traffic-churn-{index}"))
                    .map_err(|_| ())?;
                if status.live { Ok(()) } else { Err(()) }
            },
        )
    };
    let Ok(report) = execute() else {
        eprintln!("moirai-server: traffic configuration or execution rejected");
        return 2;
    };
    let mut output = io::stdout().lock();
    if serde_json::to_writer(&mut output, &report).is_err()
        || writeln!(output).is_err()
        || output.flush().is_err()
    {
        return 3;
    }
    u8::from(report["passed"] != true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        serde_json::from_value(json!({"schema_version": 1, "duration_millis": 1000,
            "rate_per_second": 100, "concurrency": 4, "request_timeout_millis": 100,
            "max_start_lag_millis": 1000, "queries": [{"category": "read", "weight": 100,
            "query": "SELECT * FROM records", "expected_count": 0, "expected_sha256": "0".repeat(64)}]})).unwrap()
    }

    #[test]
    fn saturation_accepts_only_explicit_admission_rejections_and_never_retries() {
        let mut spec = spec();
        spec.schema_version = 5;
        spec.duration_millis = 50;
        spec.rate_per_second = 100;
        let calls = AtomicU64::new(0);
        let report = generate_with_outcomes(
            &spec,
            &|index, _| {
                calls.fetch_add(1, Ordering::Relaxed);
                match index {
                    0 | 1 => Ok(true),
                    2 => Err(Some(AdmissionRejection::ConcurrencyLimit)),
                    _ => Err(Some(AdmissionRejection::RateLimit)),
                }
            },
            &|| Err(()),
            &|_| Err(()),
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 5);
        assert_eq!(report["passed"], true);
        assert_eq!(report["successful_requests"], 2);
        assert_eq!(
            report["admission_rejections"],
            json!({"concurrency_limit":1,"rate_limit":2})
        );
        assert_eq!(report["completed_requests"], 5);
    }

    #[test]
    fn saturation_fails_uncertain_or_mismatching_work_and_requires_observed_overload() {
        let mut spec = spec();
        spec.schema_version = 5;
        spec.duration_millis = 50;
        for outcome in [
            Ok(false),
            Err(None),
            Ok(true),
            Err(Some(AdmissionRejection::RateLimit)),
        ] {
            let report =
                generate_with_outcomes(&spec, &|_, _| outcome, &|| Err(()), &|_| Err(())).unwrap();
            assert_eq!(report["passed"], false);
        }
        spec.schema_version = 1;
        let report = generate_with_outcomes(
            &spec,
            &|_, _| Err(Some(AdmissionRejection::RateLimit)),
            &|| Err(()),
            &|_| Err(()),
        )
        .unwrap();
        assert_eq!(report["passed"], false);
        assert_eq!(report["failed_or_uncertain_requests"], 5);
        assert!(report.get("admission_rejections").is_none());
    }

    #[test]
    fn churn_counts_each_call_once_and_does_not_retry_failures() {
        let mut spec = spec();
        spec.schema_version = 3;
        spec.duration_millis = 100;
        spec.connection_cycles = Some(4);
        let calls = AtomicU64::new(0);
        let report = generate_with_churn(&spec, &|_, _| Ok(true), &|| Err(()), &|index| {
            calls.fetch_add(1, Ordering::Relaxed);
            if index == 1 { Err(()) } else { Ok(()) }
        })
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 4);
        assert_eq!(report["connection_churn"]["successful_cycles"], 3);
        assert_eq!(report["connection_churn"]["failed_or_uncertain_cycles"], 1);
        assert_eq!(report["connection_churn"]["returned_cycles"], 4);
        assert_eq!(report["passed"], false);
    }

    #[test]
    fn sparse_churn_observes_abort_before_a_twelve_hour_slot() {
        use std::sync::{Arc, mpsc};
        let mut spec = spec();
        spec.schema_version = 3;
        spec.duration_millis = 86_400_000;
        spec.connection_cycles = Some(2);
        let aborted = Arc::new(AtomicBool::new(false));
        let worker_abort = Arc::clone(&aborted);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = std::sync::Mutex::new(release_rx);
        let (done_tx, done_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let start = Instant::now();
            let observation = observe_churn(
                &spec,
                start,
                start + Duration::from_secs(86_400),
                &worker_abort,
                &|_| {
                    started_tx.send(()).unwrap();
                    release_rx.lock().unwrap().recv().unwrap();
                    Ok(())
                },
            );
            done_tx.send(observation).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        aborted.store(true, Ordering::Relaxed);
        release_tx.send(()).unwrap();
        let observation = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("abort must not wait for next sparse slot");
        worker.join().unwrap();
        assert_eq!(observation.attempted_cycles, 1);
        assert_eq!(observation.returned_cycles, 1);
    }

    #[test]
    fn campaign_abort_interrupts_query_slots_and_final_duration_wait() {
        use std::sync::mpsc;
        let mut spec = spec();
        spec.schema_version = 3;
        spec.duration_millis = 86_400_000;
        spec.rate_per_second = 1;
        spec.concurrency = 4;
        spec.connection_cycles = Some(10_000_000);
        spec.max_start_lag_millis = 1;
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let report = generate_with_churn(&spec, &|_, _| Ok(true), &|| Err(()), &|_| {
                // The next churn slot is 8.64ms away. This guarantees a missed
                // scheduling budget even if initial admission has no delay.
                thread::sleep(Duration::from_millis(30));
                Ok(())
            })
            .unwrap();
            tx.send(report).unwrap();
        });
        let report = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("aborted campaign must not wait for distant query slots or campaign end");
        worker.join().unwrap();
        assert_eq!(report["passed"], false);
        assert!(report["unoffered_requests"].as_u64().unwrap() > 0);
        assert!(report["elapsed_millis"].as_u64().unwrap() < 2000);
    }

    #[test]
    fn churn_reports_completion_grace_and_rejects_overrun() {
        let mut spec = spec();
        spec.schema_version = 3;
        spec.duration_millis = 50;
        spec.request_timeout_millis = 100;
        spec.connection_cycles = Some(1);
        for (delay, passed) in [(70, true), (200, false)] {
            let report = generate_with_churn(&spec, &|_, _| Ok(true), &|| Err(()), &|_| {
                thread::sleep(Duration::from_millis(delay));
                Ok(())
            })
            .unwrap();
            assert!(
                report["connection_churn"]["last_returned_micros"]
                    .as_u64()
                    .unwrap()
                    >= 50_000
            );
            assert_eq!(report["passed"], passed);
        }
    }

    #[test]
    fn churn_rejects_unsupported_schema_and_action_combinations() {
        let mut value = serde_json::to_value(json!({"schema_version":3,"duration_millis":100,
            "rate_per_second":100,"concurrency":2,"request_timeout_millis":100,
            "max_start_lag_millis":1000,"connection_cycles":4,"queries":[{"category":"read",
            "weight":100,"query":"SELECT * FROM records","expected_count":0,"expected_sha256":"0".repeat(64)}]})).unwrap();
        for bad in [json!(0), json!(10_000_001), json!(null), json!(true)] {
            value["connection_cycles"] = bad;
            assert!(
                serde_json::from_value::<Spec>(value.clone())
                    .map_or(true, |spec| spec.validate().is_err())
            );
        }
        value["connection_cycles"] = json!(4);
        value["maintenance"] = json!("snapshot");
        assert!(
            serde_json::from_value::<Spec>(value)
                .unwrap()
                .validate()
                .is_err()
        );
    }

    #[test]
    fn snapshot_occurs_once_between_successful_traffic_observations() {
        let mut spec = spec();
        spec.schema_version = 2;
        spec.maintenance = Some(Maintenance::Snapshot);
        let calls = AtomicU64::new(0);
        let report = generate(&spec, &|_, _| Ok(true), &|| {
            calls.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(50));
            Ok(17)
        })
        .unwrap();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(report["schema_version"], 2);
        assert_eq!(report["passed"], true);
        assert_eq!(report["snapshot"]["wal_position"], 17);
        assert!(
            report["snapshot"]["successful_before_start"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(report["snapshot"]["successful_at_finish"].as_u64().unwrap() < 100);
    }

    #[test]
    fn snapshot_failure_or_expiry_is_not_retried_or_reported_as_success() {
        let mut spec = spec();
        spec.schema_version = 2;
        spec.maintenance = Some(Maintenance::Snapshot);
        spec.duration_millis = 250;
        let calls = AtomicU64::new(0);
        assert!(
            generate(&spec, &|_, _| Ok(true), &|| {
                calls.fetch_add(1, Ordering::Relaxed);
                Err(())
            })
            .is_err()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert!(
            generate(&spec, &|_, _| Ok(true), &|| {
                thread::sleep(Duration::from_millis(300));
                Ok(17)
            })
            .is_err()
        );
        assert!(generate(&spec, &|_, _| Err(()), &|| panic!("no successful traffic")).is_err());
    }

    #[test]
    fn maintenance_is_explicit_versioned_and_requires_room_for_concurrent_traffic() {
        let mut spec = spec();
        spec.maintenance = Some(Maintenance::Snapshot);
        assert!(spec.validate().is_err());
        spec.schema_version = 2;
        assert!(spec.validate().is_ok());
        spec.concurrency = 1;
        assert!(spec.validate().is_err());
        spec.concurrency = 2;
        spec.duration_millis = 50;
        spec.rate_per_second = 1;
        assert!(spec.validate().is_err());
        assert!(serde_json::from_str::<Maintenance>("null").is_err());
        assert!(serde_json::from_str::<Maintenance>("\"backup\"").is_err());
        let mut shape = json!({"schema_version": 1, "duration_millis": 50,
            "rate_per_second": 100, "concurrency": 2, "request_timeout_millis": 100,
            "max_start_lag_millis": 100, "queries": []});
        assert!(serde_json::from_value::<Spec>(shape.clone()).is_ok());
        shape["maintenance"] = Value::Null;
        assert!(serde_json::from_value::<Spec>(shape).is_err());
    }

    #[test]
    fn paced_workers_reconcile_results_without_retries() {
        let report = generate(
            &spec(),
            &|index, _| match index % 3 {
                0 => Ok(true),
                1 => Ok(false),
                _ => Err(()),
            },
            &|| Err(()),
        )
        .unwrap();
        assert_eq!(report["completed_requests"], 100);
        assert_eq!(report["successful_requests"], 34);
        assert_eq!(report["result_mismatches"], 33);
        assert_eq!(report["failed_or_uncertain_requests"], 33);
        assert_eq!(report["passed"], false);
        assert!(report["elapsed_millis"].as_u64().unwrap() >= 1000);
    }

    #[test]
    fn slow_generator_does_not_claim_unoffered_work() {
        let mut spec = spec();
        spec.concurrency = 1;
        let report = generate(
            &spec,
            &|_, _| {
                thread::sleep(Duration::from_millis(1100));
                Ok(true)
            },
            &|| Err(()),
        )
        .unwrap();
        assert_eq!(report["completed_requests"], 1);
        assert_eq!(report["unoffered_requests"], 99);
        assert_eq!(report["passed"], false);
    }

    #[test]
    fn validation_rejects_unbounded_and_misclassified_inputs() {
        let mut spec = spec();
        spec.queries[0].query = "INSERT INTO records (value) VALUES (7)".into();
        assert!(spec.validate().is_err());
        spec.queries[0].category = Category::Write;
        assert!(spec.validate().is_ok());
        spec.rate_per_second = u64::MAX;
        assert!(spec.validate().is_err());
        spec.rate_per_second = 100_000;
        spec.duration_millis = 86_400_000;
        assert!(spec.validate().is_err());
    }

    #[test]
    fn canonical_normal_campaign_fits_the_request_budget() {
        let mut spec = spec();
        spec.duration_millis = 3_600_000;
        spec.rate_per_second = 400;
        assert_eq!(spec.validate(), Ok(1_440_000));
    }

    #[test]
    fn weighted_schedule_is_exact_per_hundred_slots() {
        let mut spec = spec();
        let second: WorkItem = serde_json::from_value(json!({"category": "analytical", "weight": 25,
            "query": "SELECT * FROM records", "expected_count": 0, "expected_sha256": "0".repeat(64)})).unwrap();
        spec.queries[0].weight = 75;
        spec.queries.push(second);
        spec.validate().unwrap();
        let reads = (0..100)
            .filter(|index| matches!(spec.query(*index).category, Category::Read))
            .count();
        assert_eq!(reads, 75);
        assert!(matches!(spec.query(100).category, Category::Read));
        spec.queries[0].weight = 74;
        assert!(spec.validate().is_err());
    }

    #[test]
    fn concurrent_requests_never_exceed_worker_limit() {
        use std::sync::atomic::AtomicUsize;
        let active = AtomicUsize::new(0);
        let maximum = AtomicUsize::new(0);
        let report = generate(
            &spec(),
            &|_, _| {
                let current = active.fetch_add(1, Ordering::Relaxed) + 1;
                maximum.fetch_max(current, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(20));
                active.fetch_sub(1, Ordering::Relaxed);
                Ok(true)
            },
            &|| Err(()),
        )
        .unwrap();
        assert_eq!(report["passed"], true);
        assert_eq!(active.load(Ordering::Relaxed), 0);
        assert!(maximum.load(Ordering::Relaxed) <= spec().concurrency);
    }
}
