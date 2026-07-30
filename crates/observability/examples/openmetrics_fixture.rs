//! Emit a deterministic, non-sensitive catalog sample for external parser checks.

use std::{error::Error, fs::OpenOptions, io::Write, num::NonZeroUsize};

use moirai_observability::{
    Correlation, EventName, Labels, Layer, Measurement, MetricName, Observation, ObservationSink,
    OpenMetricsConfig, OpenMetricsSink, Operation, Outcome,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("supply a new fixture output path")?;
    if args.next().is_some() {
        return Err("expected exactly one output path".into());
    }
    let sink = OpenMetricsSink::new(OpenMetricsConfig::new(
        NonZeroUsize::new(128).ok_or("invalid series bound")?,
        NonZeroUsize::new(1024 * 1024).ok_or("invalid output bound")?,
    ));
    for metric in MetricName::ALL {
        for value in [0, 50_000, 50_001, 2_000_000_000] {
            sink.record(Observation::with_measurements(
                EventName::NetworkRequest,
                Labels::new(Layer::Network, Operation::Probe, Outcome::Success),
                Correlation::none(),
                [Measurement::new(*metric, value)],
            )?)?;
        }
    }
    let mut output = OpenOptions::new().write(true).create_new(true).open(path)?;
    // Offline TSDB import requires timestamps. Preserve every emitted metadata,
    // label, and value byte, adding only a fixed sample timestamp in seconds.
    for line in sink.snapshot()?.as_str().lines() {
        if line.starts_with('#') {
            writeln!(output, "{line}")?;
        } else {
            writeln!(output, "{line} 1700000000")?;
        }
    }
    output.sync_all()?;
    Ok(())
}
