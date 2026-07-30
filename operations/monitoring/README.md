# Monitoring contract

These files define the backend-neutral monitoring contract:

- `signals.json` permits only names from the observability catalog, exporter
  health, and measurement evidence named by the service objectives. Evidence
  marked `adapter_required` is not claimed to be emitted natively.
- `objectives.json` is the complete objective-to-panel and objective-to-alert
  map.
- `dashboards.json` defines required panels and their signal inputs.
- `alerts.json` defines bounded evaluation windows, thresholds, ownership, and
  runbook links.
- `runbooks.json` supplies machine-validated incident procedures; the
  operator-facing form is `docs/production/incident-response.md`.

Validate the contract and its negative tests with:

```sh
python3 operations/monitoring/validate.py
python3 -m unittest discover -s operations/monitoring/tests -v
```

The documents are provider-neutral. A deployment adapter may translate them to
its dashboard and alerting backend, but must preserve signal meaning, filters,
windows, thresholds, objective mappings, ownership, and runbook identifiers.
Passing repository validation does not prove that an adapter is installed or
that an operational exercise succeeded.

Under configuration `5`, live exporter delivery signals are available as fixed
unlabeled `moirai_exporter_*` OpenMetrics families. Counter samples use the
`_total` suffix; `pending`, `destination_healthy`, and `worker_running` are
gauges. The server withdraws monitoring before exporter shutdown, so
`shutdown_timeouts` and the normal terminal worker transition must be sourced
from the final process diagnostic rather than a scrape. The semantic names in
`signals.json` deliberately remain backend-neutral so an adapter can combine
the live pull and terminal diagnostic without changing the contract.
