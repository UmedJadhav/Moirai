//! Structured JSON-lines encoding; the delivery worker follows.

use std::io::{self, Write};

use serde_json::{Map, Value};

use crate::Observation;

fn write_observation(writer: &mut impl Write, observation: &Observation) -> io::Result<()> {
    let labels = observation.labels();
    let correlation = observation.correlation();
    let mut record = Map::new();
    record.insert(
        "event".to_owned(),
        Value::String(observation.event().as_str().to_owned()),
    );
    record.insert(
        "layer".to_owned(),
        Value::String(labels.layer().as_str().to_owned()),
    );
    record.insert(
        "operation".to_owned(),
        Value::String(labels.operation().as_str().to_owned()),
    );
    record.insert(
        "outcome".to_owned(),
        Value::String(labels.outcome().as_str().to_owned()),
    );
    record.insert(
        "durability".to_owned(),
        Value::String(labels.durability().as_str().to_owned()),
    );
    record.insert(
        "subject".to_owned(),
        Value::String(labels.subject().as_str().to_owned()),
    );
    if let Some(request) = correlation.request_id() {
        record.insert(
            "request_correlation".to_owned(),
            Value::String(request.to_string()),
        );
    }
    if let Some(transaction) = correlation.transaction_id() {
        record.insert(
            "transaction_correlation".to_owned(),
            Value::String(transaction.to_string()),
        );
    }
    if let Some(span) = observation.span() {
        let context = span.context();
        record.insert(
            "span_name".to_owned(),
            Value::String(span.name().as_str().to_owned()),
        );
        record.insert(
            "span_boundary".to_owned(),
            Value::String(span.boundary().as_str().to_owned()),
        );
        record.insert(
            "span_id".to_owned(),
            Value::String(context.span_id().to_string()),
        );
        if let Some(parent) = context.parent_span_id() {
            record.insert(
                "parent_span_id".to_owned(),
                Value::String(parent.to_string()),
            );
        }
    }
    let measurements = observation
        .measurements()
        .iter()
        .map(|measurement| {
            let mut sample = Map::new();
            sample.insert(
                "name".to_owned(),
                Value::String(measurement.name().as_str().to_owned()),
            );
            sample.insert(
                "unit".to_owned(),
                Value::String(measurement.unit().as_str().to_owned()),
            );
            sample.insert("value".to_owned(), Value::from(measurement.value()));
            Value::Object(sample)
        })
        .collect();
    record.insert("measurements".to_owned(), Value::Array(measurements));
    let mut encoded = Vec::with_capacity(512);
    serde_json::to_writer(&mut encoded, &Value::Object(record))?;
    encoded.push(b'\n');
    writer.write_all(&encoded)
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, sync::Arc};

    use crate::{
        Correlation, EventName, InMemorySink, Labels, Layer, Measurement, MetricName, Observer,
        Operation, Outcome, SpanName, SpanOutcome, SpanSpec,
    };

    use super::*;

    #[test]
    fn encoder_emits_complete_lines_with_closed_schema_and_opaque_correlations() {
        let observer = Observer::default();
        let request = observer.next_request_correlation();
        let transaction = observer.transaction_correlation(42);
        let observation = Observation::with_measurements(
            EventName::StorageTransaction,
            Labels::new(Layer::Storage, Operation::Commit, Outcome::Success),
            Correlation::request(request).with_transaction(transaction),
            [Measurement::new(MetricName::SpanDuration, 17)],
        )
        .expect("bounded measurement");
        let mut bytes = Vec::new();
        write_observation(&mut bytes, &observation).expect("encode first line");
        write_observation(&mut bytes, &observation).expect("encode second line");
        assert_eq!(bytes.last(), Some(&b'\n'));
        let text = std::str::from_utf8(&bytes).expect("UTF-8");
        let records = text
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("complete JSON"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0], records[1]);
        let object = records[0].as_object().expect("object");
        let keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(
            keys,
            [
                "durability",
                "event",
                "layer",
                "measurements",
                "operation",
                "outcome",
                "request_correlation",
                "subject",
                "transaction_correlation",
            ]
        );
        assert_eq!(records[0]["event"], "moirai.storage.transaction");
        assert_eq!(records[0]["layer"], "storage");
        assert_eq!(records[0]["operation"], "commit");
        assert_eq!(records[0]["outcome"], "success");
        assert_eq!(records[0]["request_correlation"], request.to_string());
        assert_eq!(
            records[0]["transaction_correlation"],
            transaction.to_string()
        );
        assert_eq!(
            records[0]["measurements"],
            serde_json::json!([
                {"name": "moirai.span.duration", "unit": "us", "value": 17}
            ])
        );
        for forbidden in ["query", "credential", "filesystem", "record_content"] {
            assert!(!text.contains(forbidden));
        }
    }

    #[test]
    fn encoder_omits_absent_correlations_and_preserves_nested_span_identity() {
        let sink = Arc::new(InMemorySink::new(NonZeroUsize::new(4).expect("nonzero")));
        let observer = Observer::new(sink.clone()).expect("namespace");
        let spec = SpanSpec::new(SpanName::ServiceStartup, Layer::Server, Operation::Startup);
        let mut parent = observer.start_span(spec, Correlation::none());
        let parent_id = parent.context().span_id().to_string();
        {
            let mut child = observer.start_span(spec, Correlation::none());
            child.finish(SpanOutcome::Success);
        }
        parent.finish(SpanOutcome::Success);
        drop(parent);
        let mut bytes = Vec::new();
        for observation in sink.observations().expect("snapshot") {
            write_observation(&mut bytes, &observation).expect("encode");
        }
        let records = std::str::from_utf8(&bytes)
            .expect("UTF-8")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON"))
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 4);
        assert_eq!(records[0]["span_id"], parent_id);
        assert_eq!(records[3]["span_id"], parent_id);
        assert_eq!(records[1]["parent_span_id"], parent_id);
        assert_eq!(records[1]["span_id"], records[2]["span_id"]);
        assert_ne!(records[0]["span_id"], records[1]["span_id"]);
        assert!(records[0].get("parent_span_id").is_none());
        assert_eq!(records[0]["span_boundary"], "started");
        assert_eq!(records[2]["span_boundary"], "finished");
        assert_eq!(records[0]["measurements"], serde_json::json!([]));
        assert_eq!(records[2]["measurements"][0]["unit"], "us");
        for record in records {
            assert!(record.get("request_correlation").is_none());
            assert!(record.get("transaction_correlation").is_none());
            assert_eq!(record["span_name"], "moirai.service.startup");
        }
    }

    #[test]
    fn encoder_propagates_write_failure_without_retrying() {
        struct FailingWriter(usize);
        impl Write for FailingWriter {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = FailingWriter(0);
        let observation = Observation::new(
            EventName::ServiceLifecycle,
            Labels::new(Layer::Server, Operation::Startup, Outcome::Success),
            Correlation::none(),
        );
        assert_eq!(
            write_observation(&mut writer, &observation)
                .expect_err("failure")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(writer.0, 1);
    }
}
