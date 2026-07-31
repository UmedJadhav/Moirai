# Moirai fuzzing

This package is intentionally excluded from the Rust 1.85 workspace. It uses
`cargo-fuzz` and libFuzzer on a pinned nightly toolchain while the production
workspace keeps its stated minimum compiler.

## Targets and bounds

| Target | Public boundary | Per-input limit |
| --- | --- | ---: |
| `wal_decode` | `inspect_wal` and `inspect_wal_checked` | 1 MiB |
| `snapshot_decode` | `DurableStore::open` in a disposable directory | 1 MiB |
| `store_state_decode` | `DurableStore::open` with the immutable snapshot fixture | 64 KiB |
| `identity_decode` | `verify_backup` over a disposable fixture copy | 64 KiB |
| `backup_manifest_decode` | `verify_backup` over a disposable fixture copy | 1 MiB |
| `query_parser` | `parse_bytes` | 64 KiB |
| `protocol_frame` | JSON decoding of public request and response envelopes | 64 KiB |
| `transport_length` | transport frame allocation admission | 8 bytes |
| `engine_records` | bounded whole-store validation of one stored record | 64 KiB |

The protocol target covers the serialized payload accepted after length
framing. The transport target independently exercises every byte of the
four-byte declared length and a four-byte allocation bound without allocating
the declared payload. File-backed targets never operate on the
checked-in fixtures. They copy fixture state into a temporary directory and
assert that the fuzz-selected input file is unchanged by inspection. The WAL,
query, protocol, and validator targets are memory-only.

## Local runs

Install the pinned `cargo-fuzz` release and nightly toolchain, then run the
deterministic smoke suite:

```console
$ cargo install --locked --version 0.12.0 cargo-fuzz
$ rustup toolchain install nightly-2025-02-20 --profile minimal --no-self-update
$ bash fuzz/run-smoke.sh
```

The smoke script uses 32 mutations per target and a fixed libFuzzer seed. The
input limit is 1 MiB for stored binary formats and the backup manifest, and 64
KiB for text/protocol and stored-record targets. Override the bounded defaults
when reproducing a run:

```console
$ MOIRAI_FUZZ_RUNS=1000 MOIRAI_FUZZ_SEED=12345 bash fuzz/run-smoke.sh
```

Run a longer local campaign with a per-target time budget:

```console
$ MOIRAI_FUZZ_SECONDS=600 MOIRAI_FUZZ_SEED=12345 bash fuzz/run-campaign.sh
```

The scheduled workflow uses its run identifier as the campaign seed and prints
it before execution, so a campaign can explore a different deterministic path
and still be reproduced exactly.

`seed-corpus.sh` derives stored-format seeds from the repository's immutable
fixtures at run time. It deliberately does not copy certificate or private-key
fixtures. Its generated files are ignored because the immutable source fixtures
remain authoritative.

## Regression-corpus policy

When libFuzzer finds a failure:

1. reproduce it against the exact commit and record the toolchain and command;
2. minimize it with `cargo fuzz tmin <target> <artifact>`;
3. add the minimized input under `fuzz/regressions/<target>/` using its SHA-256
   digest as the filename; `seed-corpus.sh` automatically includes reviewed
   regression inputs in future runs;
4. add a deterministic non-fuzz regression test when the public API permits;
5. keep the input only when review confirms it contains no credential, private
   key, customer value, or other sensitive material.

Generated coverage corpora are campaign artifacts, not source history. CI
retains scheduled corpora and crash artifacts for 30 days; reviewed minimized
regressions are retained in Git indefinitely.
