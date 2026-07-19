# Stored-format fixtures

These files pin the byte-level version 1 WAL, snapshot, and store-state marker
formats. Binary bytes are represented as lowercase hexadecimal text so changes
remain visible in source review. Tests decode the text before opening the files.

`SHA256SUMS` covers the checked-in fixture files themselves, including their
trailing newline. Changing a fixture requires an explicit manifest update.

After hexadecimal decoding, `wal-v1.hex` is a clean 25-byte stream containing
transaction `1` with an empty atomic batch. `snapshot-v1.hex` is a 69-byte
empty snapshot at log position `0` with next transaction identifier `2`.
`store-state-v1.hex` is an 11-byte marker requiring an authoritative snapshot.
